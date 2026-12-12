"""The gate itself: check, install, uninstall, list, audit (M7).

Every side effect (network, clock, user name, scanner subprocess) is injected
through ``Runtime`` so unit tests need no network and no scanner binary.
"""

from __future__ import annotations

import hashlib
import shutil
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from datetime import datetime
from pathlib import Path

from .model import Finding, GateError, LockError, UnsafeArchiveError, validate_skill_name
from .policy import Verdict, evaluate, override_blockers, validate_override_reason
from . import scanner_pin
from .rules import scan_rules
from .scanners import run_skillspector
from .source import fetch_skill, parse_source, resolve_sha
from .state import append_ledger, load_lock, make_backup, save_lock
from .structure import check_structure
from .treehash import tree_hash


class InstallRefused(GateError):
    """The owner is not allowed to install what was checked (token, verdict)."""


@dataclass(frozen=True)
class Runtime:
    paths: object
    policy: dict
    ls_remote: Callable[[str], str]
    download: Callable[[str, int], bytes]
    scanner_runner: Callable[[list[str], int], tuple[int, str, str]]
    now: Callable[[], datetime]
    user: str
    scanner_identity: Callable[[str], dict] = scanner_pin.identify


@dataclass
class CheckResult:
    name: str
    source: str
    sha: str
    skill_path: str
    tree_hash: str
    token: str
    verdict: Verdict
    findings: list[Finding] = field(default_factory=list)
    files: list[str] = field(default_factory=list)
    urls: list[str] = field(default_factory=list)
    quarantine: Path = Path()
    scanners: list[dict] = field(default_factory=list)
    override_blockers: tuple[str, ...] = ()

    @property
    def overridable(self) -> bool:
        return self.verdict.verdict == "BLOCK" and not self.override_blockers

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "source": self.source,
            "sha": self.sha,
            "skill_path": self.skill_path,
            "tree_hash": self.tree_hash,
            "token": None if self.verdict.verdict == "BLOCK" and not self.overridable else self.token,
            "overridable": self.overridable,
            "override_blockers": list(self.override_blockers),
            "verdict": self.verdict.verdict,
            "reasons": list(self.verdict.reasons),
            "groups": self.verdict.to_dict()["groups"],
            "findings": [f.to_dict() for f in self.findings],
            "files": list(self.files),
            "urls": list(self.urls),
            "quarantine": str(self.quarantine),
            "scanners": list(self.scanners),
        }


def make_token(name: str, sha: str, tree_hash: str) -> str:
    digest = hashlib.sha256(f"skill-gate-v1\0{name}\0{sha}\0{tree_hash}".encode("utf-8")).hexdigest()
    return "sg1-" + digest[:32]


def _contained_dir(path: Path, base: Path) -> Path:
    """Create path's parent and make sure no symlink below base redirects it (review fix, Claude).

    Without this an agent could plant e.g. quarantine/<sha> -> ~/.claude/skills and make `check` extract
    (or rmtree) inside a real skill folder.
    """
    relative = path.relative_to(base)
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.parent.resolve() != base.resolve() / relative.parent:
        raise GateError(f"refusing to use {path}: a symlink below {base} redirects it")
    return path


def _no_links(rt: Runtime, scope: str, target: Path, project_path: Path, files: tuple[Path, ...]) -> None:
    """Refuse if any part of target below the scope base, or any state file, is a symlink (G2 fix, Claude).

    Checking only the final folder is not enough: a linked `.claude` or `.claude/skills` would make install
    copy, and uninstall rmtree, outside the folder the gate computed. A linked ledger would append elsewhere.
    """
    base = project_path if scope == "project" else rt.paths.home
    current = base
    for part in target.relative_to(base).parts:
        current = current / part
        if current.is_symlink():
            raise GateError(f"refusing to use {target}: {current} is a symlink")
    for path in files:
        if path.is_symlink():
            raise GateError(f"refusing to use {path}: it is a symlink")


def collapse_findings(findings: list[Finding]) -> list[Finding]:
    """One finding per (rule, file, severity, category, source); the first occurrence wins (G4d task 6).

    Repeated identical findings are counted into the first one's message, keeping its position and line.
    """
    counts: dict[tuple, int] = {}
    firsts: list[Finding] = []
    for finding in findings:
        key = (finding.rule, finding.file, finding.severity, finding.category, finding.source)
        if key in counts:
            counts[key] += 1
        else:
            counts[key] = 1
            firsts.append(finding)
    collapsed = []
    for finding in firsts:
        n = counts[(finding.rule, finding.file, finding.severity, finding.category, finding.source)]
        if n > 1:
            suffix = f"+{n - 1} more in this file" if finding.file is not None else f"+{n - 1} more"
            finding = replace(finding, message=f"{finding.message} ({suffix})")
        collapsed.append(finding)
    return collapsed


def check(source_text: str, name: str, rt: Runtime, path: str | None = None) -> CheckResult:
    validate_skill_name(name)
    src = parse_source(source_text)
    sha = resolve_sha(src, rt.ls_remote)

    quarantine = _contained_dir(rt.paths.quarantine(sha, name), rt.paths.cache)
    if quarantine.is_symlink() or quarantine.exists():
        if quarantine.is_symlink() or not quarantine.is_dir():
            quarantine.unlink()
        else:
            shutil.rmtree(quarantine)
    quarantine.parent.mkdir(parents=True, exist_ok=True)

    findings: list[Finding] = []
    skill_path = ""
    digest = ""
    files: list[str] = []
    urls: list[str] = []
    scanners: list[dict] = []
    try:
        skill_path = fetch_skill(src, sha, name, quarantine, rt.download, rt.policy["limits"]["max_download_bytes"],
                                 path=path)
    except UnsafeArchiveError as error:
        findings.append(Finding("source.unsafe_archive", "CRITICAL", "structure", str(error)))
    else:
        digest = tree_hash(quarantine)
        report = check_structure(quarantine, name, rt.policy["limits"])
        findings.extend(report.findings)
        if report.frontmatter:
            findings.extend(scan_rules(quarantine, report.frontmatter))
        files = report.files
        urls = report.urls
        spector = rt.policy["scanners"]["skillspector"]
        if spector["required"]:
            workdir = _contained_dir(rt.paths.cache / "scan" / f"{sha}-{name}", rt.paths.cache)
            if workdir.is_symlink():
                workdir.unlink()
            if workdir.exists():
                shutil.rmtree(workdir)
            workdir.mkdir(parents=True)
            result = run_skillspector(quarantine, spector["command"], spector["timeout_seconds"], rt.scanner_runner, workdir,
                                     spector["pin"], rt.scanner_identity)
            findings.extend(result.findings)
            scanners = [result.scanner]

    findings = collapse_findings(findings)
    verdict = evaluate(findings, rt.policy)
    blockers = override_blockers(findings, rt.policy) if verdict.verdict == "BLOCK" else ()
    token = make_token(name, sha, digest)
    return CheckResult(
        name=name,
        source=src.canonical,
        sha=sha,
        skill_path=skill_path,
        tree_hash=digest,
        token=token,
        verdict=verdict,
        findings=findings,
        files=files,
        urls=urls,
        quarantine=quarantine,
        scanners=scanners,
        override_blockers=blockers,
    )


def install(source_text: str, name: str, scope: str, token: str, rt: Runtime, project, accept_review: bool = False,
            path: str | None = None, override: str | None = None) -> dict:
    reason = validate_override_reason(override) if override is not None else None
    result = check(source_text, name, rt, path=path)
    if result.token != token:
        raise InstallRefused(f"token does not match the checked content of {name!r}; run check again")
    if reason is not None:
        blockers = override_blockers(result.findings, rt.policy)
        if blockers:
            detail = "; ".join(blockers[:5])
            if len(blockers) > 5:
                detail += f"; +{len(blockers) - 5} more"
            raise InstallRefused(f"override is not possible for {name!r}: {detail}")
    else:
        if result.verdict.verdict == "BLOCK":
            raise InstallRefused(f"{name!r} is blocked and cannot be installed")
        if result.verdict.verdict == "REVIEW" and not accept_review:
            raise InstallRefused(f"{name!r} needs review; pass --accept-review to install it")

    project_path = Path(project).resolve()
    target = rt.paths.skill_dir(scope, name, project_path)
    lock_path = rt.paths.lock_file(scope, project_path)
    ledger_path = rt.paths.ledger_file(scope, project_path)
    _no_links(rt, scope, target, project_path, (lock_path, ledger_path))
    lock = load_lock(lock_path)

    stamp = rt.now().strftime("%Y%m%dT%H%M%SZ")
    backup = None
    if target.exists():
        _contained_dir(rt.paths.backups / f"{name}-{stamp}", rt.paths.cache)
        backup = make_backup(target, rt.paths.backups, name, stamp)

    def rollback() -> None:
        if target.is_symlink():
            target.unlink()
        elif target.exists():
            shutil.rmtree(target)
        if backup is not None:
            shutil.move(str(backup), str(target))

    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copytree(result.quarantine, target, symlinks=True)
    except BaseException:
        # Review fix (Claude): a failed copy must not leave a half-installed skill behind.
        rollback()
        raise
    if tree_hash(target) != result.tree_hash:
        rollback()
        raise GateError(f"tree hash at {target} does not match the checked content; installation rolled back")

    installed_at = rt.now().strftime("%Y-%m-%dT%H:%M:%SZ")
    entry = {
        "name": name,
        "source": result.source,
        "sha": result.sha,
        "skill_path": result.skill_path,
        "tree_hash": result.tree_hash,
        "scope": scope,
        "path": str(target),
        "installed_at": installed_at,
        "verdict": result.verdict.verdict,
        "accept_review": bool(accept_review),
        "scanners": result.scanners,
        "backup": str(backup) if backup is not None else None,
    }
    if reason is not None:
        entry["override"] = {"reason": reason, "user": rt.user, "at": installed_at,
                             "rules": sorted({f.rule for f in result.verdict.blocking})}
    lock["skills"][name] = entry
    save_lock(lock_path, lock)
    if reason is not None:
        note = f"override: {reason}"
    else:
        note = "accept-review" if accept_review else ""
    append_ledger(ledger_path, installed_at, "install", name, result.source, result.sha,
                  result.verdict.verdict, rt.user, note=note)
    return entry


def uninstall(name: str, scope: str, rt: Runtime, project) -> dict:
    project_path = Path(project).resolve()
    expected = rt.paths.skill_dir(scope, name, project_path)
    lock_path = rt.paths.lock_file(scope, project_path)
    ledger_path = rt.paths.ledger_file(scope, project_path)
    _no_links(rt, scope, expected, project_path, (lock_path, ledger_path))
    lock = load_lock(lock_path)
    entry = lock["skills"].get(name)
    if entry is None:
        raise GateError(f"{name!r} is not in the {scope} lock; refusing to remove anything")
    if entry.get("path") != str(expected):
        raise GateError(f"lock entry path does not match the expected path {expected}; refusing to remove anything")

    if expected.exists():
        shutil.rmtree(expected)
    restored = False
    backup = entry.get("backup")
    if backup:
        backup_path = Path(backup)
        if backup_path.exists() and backup_path.resolve().is_relative_to(rt.paths.backups.resolve()):
            shutil.move(str(backup_path), str(expected))
            restored = True

    del lock["skills"][name]
    save_lock(lock_path, lock)
    append_ledger(ledger_path, rt.now().strftime("%Y-%m-%dT%H:%M:%SZ"), "uninstall", name,
                  entry["source"], entry["sha"], entry["verdict"], rt.user,
                  note="backup restored" if restored else "")
    return {"name": name, "scope": scope, "restored_backup": restored}


def list_installed(scope: str, rt: Runtime, project) -> list[dict]:
    project_path = Path(project).resolve()
    lock = load_lock(rt.paths.lock_file(scope, project_path))
    return [lock["skills"][name] for name in sorted(lock["skills"])]


def audit_report(scopes, rt: Runtime, project) -> dict:
    project_path = Path(project).resolve()
    # G3b (Claude): exact home-relative paths from the policy; a missing or malformed section exempts nothing.
    section = (getattr(rt, "policy", None) or {}).get("audit")
    entries = section.get("host_managed") if isinstance(section, dict) else None
    host_paths = {rt.paths.home / e[2:] for e in entries if isinstance(e, str) and e.startswith("~/")} if isinstance(entries, list) else set()
    problems: list[dict] = []
    host_managed: list[dict] = []
    for scope in scopes:
        lock = load_lock(rt.paths.lock_file(scope, project_path))
        tracked = {entry.get("path") for entry in lock["skills"].values()}
        for root in rt.paths.skill_roots(scope, project_path):
            if not root.is_dir():
                continue
            for child in sorted(root.iterdir()):
                if scope == "user" and child in host_paths and not child.is_symlink() and child.is_dir():
                    try:
                        entries = len(list(child.iterdir()))
                    except OSError:
                        entries = 0
                    host_managed.append({"scope": scope, "name": child.name, "path": str(child), "entries": entries})
                elif (child.is_dir() or child.is_symlink()) and str(child) not in tracked:
                    problems.append({"kind": "untracked", "scope": scope, "name": child.name, "path": str(child)})
        for name, entry in lock["skills"].items():
            if not isinstance(entry.get("path"), str) or not isinstance(entry.get("tree_hash"), str):
                raise LockError(f"lock entry {name!r} has no path or tree_hash")
            path = Path(entry["path"])
            if not path.exists():
                problems.append({"kind": "missing", "scope": scope, "name": name, "path": entry["path"]})
            elif tree_hash(path) != entry["tree_hash"]:
                problems.append({"kind": "drifted", "scope": scope, "name": name, "path": entry["path"]})
    return {"problems": problems, "host_managed": host_managed}


def audit(scopes, rt: Runtime, project) -> list[dict]:
    return audit_report(scopes, rt, project)["problems"]

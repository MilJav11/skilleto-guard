"""The gate itself: check, install, uninstall, list, audit (M7).

Every side effect (network, clock, user name, scanner subprocess) is injected
through ``Runtime`` so unit tests need no network and no scanner binary.
"""

from __future__ import annotations

import hashlib
import os
import shutil
import stat
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from datetime import datetime
from pathlib import Path

from .frontmatter import parse_frontmatter
from .model import Finding, GateError, LockError, UnsafeArchiveError, validate_skill_name
from .policy import Verdict, evaluate, override_blockers, validate_override_reason
from . import scanner_pin
from .rules import scan_rules
from .scanners import run_skillspector
from .source import fetch_skill, parse_source, resolve_sha
from .state import append_ledger, load_lock, make_backup, save_lock
from .structure import check_structure
from .treehash import tree_hash
from .unicode_check import hidden_text_problem


class InstallRefused(GateError):
    """The owner is not allowed to install what was checked (token, verdict)."""


class AdoptRefused(InstallRefused):
    """A refused `adopt`; carries the CheckResult so the owner can re-run with its token (G4e)."""

    def __init__(self, message: str, result: CheckResult):
        super().__init__(message)
        self.result = result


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
    skill_name: str | None = None

    @property
    def overridable(self) -> bool:
        return self.verdict.verdict == "BLOCK" and not self.override_blockers

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "skill_name": self.skill_name,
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


def make_adopt_token(name: str, tree_hash: str) -> str:
    """Token for `adopt` (G4e): bound to folder name + tree hash only, in its own domain so it never matches make_token."""
    digest = hashlib.sha256(f"skill-gate-adopt-v1\0{name}\0{tree_hash}".encode("utf-8")).hexdigest()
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


def _read_frontmatter_name(folder: Path) -> str | None:
    """Read folder/SKILL.md as untrusted data and return its frontmatter name, or None (G4e E3).

    A symlinked folder or SKILL.md is never followed; anything unreadable or malformed is None.
    """
    folder = Path(folder)
    if os.path.islink(folder) or not folder.is_dir():
        return None
    fd = None
    try:
        fd = os.open(folder / "SKILL.md", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size > 65536:
            return None
        data = os.read(fd, 65537)
    except OSError:
        return None
    finally:
        if fd is not None:
            os.close(fd)
    try:
        fm = parse_frontmatter(data.decode("utf-8"))
    except Exception:
        return None
    name = fm.get("name")
    if isinstance(name, str) and name.strip():
        return name.strip()
    return None


def _name_collision(rt: Runtime, scope: str, name: str, skill_name: str | None, target: Path, project_path: Path) -> str | None:
    """Refuse when the new skill's names clash with another skill's names in either scope (G4e E3).

    "Other skills" are the lock entries and every folder in the skill roots of both scopes, except the
    target itself. Comparison is case-insensitive.
    """
    new_names = {name.lower()}
    if isinstance(skill_name, str) and skill_name:
        new_names.add(skill_name.lower())
    fm_part = f" (frontmatter name {skill_name!r})" if isinstance(skill_name, str) and skill_name else ""

    def message(other_label: str, other_path: object) -> str:
        return (f"name collision: {name!r}{fm_part} at {target} clashes with {other_label} at {other_path}; "
                f"remove or rename one of them first")

    target_str = str(target)
    for scope_i in ("project", "user"):
        lock = load_lock(rt.paths.lock_file(scope_i, project_path))
        for key, entry in lock["skills"].items():
            path = entry.get("path")
            if isinstance(path, str) and path == target_str:
                continue
            entry_skill_name = entry.get("skill_name")
            names = {key.lower()}
            label = repr(key)
            if isinstance(path, str):
                names.add(Path(path).name.lower())
            if isinstance(entry_skill_name, str) and entry_skill_name:
                names.add(entry_skill_name.lower())
                label += f" (frontmatter {entry_skill_name!r})"
            if names & new_names:
                return message(label, path)
        for root in rt.paths.skill_roots(scope_i, project_path):
            if not root.is_dir():
                continue
            for child in sorted(root.iterdir()):
                if str(child) == target_str:
                    continue
                fm_name = _read_frontmatter_name(child)
                names = {child.name.lower()}
                label = repr(child.name)
                if fm_name is not None:
                    names.add(fm_name.lower())
                    label += f" (frontmatter {fm_name!r})"
                if names & new_names:
                    return message(label, child)
    return None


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


def _check_folder(folder: Path, name: str, rt: Runtime, scan_key: str) -> tuple[list[Finding], str, list[str], list[str], list[dict], str | None]:
    """Run the folder checks (structure, own rules, SkillSpector incl. the hidden-text check) on an already
    extracted folder (G4e adopt checks a copy of a local folder the same way `check` checks a quarantine).

    Returns (findings before collapse, tree hash, files, urls, scanners, frontmatter skill name).
    """
    findings: list[Finding] = []
    digest = tree_hash(folder)
    report = check_structure(folder, name, rt.policy["limits"])
    findings.extend(report.findings)
    skill_name = None
    fm_name = report.frontmatter.get("name")
    if isinstance(fm_name, str) and fm_name:
        skill_name = fm_name
    if report.frontmatter:
        findings.extend(scan_rules(folder, report.frontmatter))
    files = report.files
    urls = report.urls
    scanners: list[dict] = []
    spector = rt.policy["scanners"]["skillspector"]
    if spector["required"]:
        workdir = _contained_dir(rt.paths.cache / "scan" / scan_key, rt.paths.cache)
        if workdir.is_symlink():
            workdir.unlink()
        if workdir.exists():
            shutil.rmtree(workdir)
        workdir.mkdir(parents=True)
        result = run_skillspector(folder, spector["command"], spector["timeout_seconds"], rt.scanner_runner, workdir,
                                 spector["pin"], rt.scanner_identity,
                                 hidden_text=lambda rel: hidden_text_problem(folder, rel, rt.policy["limits"]["max_file_bytes"]))
        findings.extend(result.findings)
        scanners = [result.scanner]
    return findings, digest, files, urls, scanners, skill_name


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
    skill_name: str | None = None
    try:
        skill_path = fetch_skill(src, sha, name, quarantine, rt.download, rt.policy["limits"]["max_download_bytes"],
                                 path=path)
    except UnsafeArchiveError as error:
        findings.append(Finding("source.unsafe_archive", "CRITICAL", "structure", str(error)))
    else:
        findings, digest, files, urls, scanners, skill_name = _check_folder(quarantine, name, rt, f"{sha}-{name}")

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
        skill_name=skill_name,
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
    collision = _name_collision(rt, scope, name, result.skill_name, target, project_path)
    if collision is not None:
        raise InstallRefused(collision)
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
        "skill_name": result.skill_name,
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


def adopt(path_text: str, rt: Runtime, project, token: str | None = None, accept_review: bool = False,
          override: str | None = None) -> dict:
    """Register a local skill folder in place (G4e): it must lie directly in `<project>/.claude/skills/<name>` or
    `~/.claude/skills/<name>`. A copy in the cache is checked like `check`; PASS registers at once, REVIEW/BLOCK
    need the token of a refused run plus --accept-review / --override. Nothing is written before the decision.
    """
    reason = validate_override_reason(override) if override is not None else None
    project_path = Path(project).resolve()
    folder = Path(os.path.abspath(path_text))
    name = folder.name
    skills_roots = {s: rt.paths.skill_dir(s, "x", project_path).parent for s in ("project", "user")}
    matches = [s for s, root in skills_roots.items() if folder.parent == root]
    if not matches:
        raise GateError(f"adopt takes a folder directly inside {skills_roots['project']} or {skills_roots['user']}, "
                        f"not {folder}")
    if len(matches) > 1:
        raise GateError(f"ambiguous adopt path {folder}: the project folder is the home folder")
    scope = matches[0]
    validate_skill_name(name)
    target = rt.paths.skill_dir(scope, name, project_path)
    if str(folder) != str(target):
        raise GateError(f"adopt takes a folder directly inside {skills_roots[scope]}, not {folder}")
    if any(ch in str(target) for ch in "|\n\r"):
        raise GateError(f"refusing to adopt {target}: the ledger cannot record that path")
    if scope == "user":
        # Same host-managed paths as audit_report: entries starting with "~/" from policy audit.host_managed.
        section = (getattr(rt, "policy", None) or {}).get("audit")
        entries = section.get("host_managed") if isinstance(section, dict) else None
        host_paths = ({rt.paths.home / e[2:] for e in entries if isinstance(e, str) and e.startswith("~/")}
                      if isinstance(entries, list) else set())
        if target in host_paths:
            raise GateError(f"refusing to adopt {target}: it is a host-managed folder")
    lock_path = rt.paths.lock_file(scope, project_path)
    ledger_path = rt.paths.ledger_file(scope, project_path)
    _no_links(rt, scope, target, project_path, (lock_path, ledger_path))
    if target.is_symlink() or not target.is_dir():
        raise GateError(f"{target} is not a folder")
    lock = load_lock(lock_path)
    if name in lock["skills"]:
        raise GateError(f"{name!r} is already in the {scope} lock; refusing to adopt it again")

    digest = tree_hash(target)
    copy = _contained_dir(rt.paths.cache / "adopt" / name, rt.paths.cache)
    if copy.is_symlink() or copy.is_file():
        copy.unlink()
    elif copy.exists():
        shutil.rmtree(copy)
    shutil.copytree(target, copy, symlinks=True)
    if tree_hash(copy) != digest:
        raise GateError(f"the copy of {target} changed during the copy; refusing to adopt")

    findings, copy_digest, files, urls, scanners, skill_name = _check_folder(copy, name, rt, f"adopt-{name}")
    findings = collapse_findings(findings)
    verdict = evaluate(findings, rt.policy)
    blockers = override_blockers(findings, rt.policy) if verdict.verdict == "BLOCK" else ()
    expected = make_adopt_token(name, digest)
    result = CheckResult(name=name, source=f"local:{target}", sha=digest, skill_path="", tree_hash=digest,
                         token=expected, verdict=verdict, findings=findings, files=files, urls=urls,
                         quarantine=copy, scanners=scanners, override_blockers=blockers, skill_name=skill_name)

    if token is not None and token != expected:
        raise AdoptRefused(f"token does not match the checked content of {name!r}; run adopt again without --token", result)
    if reason is not None:
        if token is None:
            raise AdoptRefused(f"an override needs the token of a refused adopt of {name!r}; run adopt again with --token", result)
        if blockers or verdict.verdict != "BLOCK":
            detail = "; ".join(blockers[:5])
            if len(blockers) > 5:
                detail += f"; +{len(blockers) - 5} more"
            raise AdoptRefused(f"override is not possible for {name!r}: {detail or 'the verdict is not BLOCK'}", result)
    else:
        if verdict.verdict == "BLOCK":
            raise AdoptRefused(f"{name!r} is blocked and cannot be adopted", result)
        if verdict.verdict == "REVIEW" and not (accept_review and token is not None):
            raise AdoptRefused(f"{name!r} needs review; run adopt again with --token {expected} --accept-review", result)

    message = _name_collision(rt, scope, name, skill_name, target, project_path)
    if message is not None:
        raise InstallRefused(message)
    if tree_hash(target) != digest:
        raise GateError(f"{target} changed during the check; refusing to adopt")

    installed_at = rt.now().strftime("%Y-%m-%dT%H:%M:%SZ")
    entry = {
        "name": name,
        "skill_name": skill_name,
        "source": f"local:{target}",
        "sha": digest,
        "skill_path": "",
        "tree_hash": digest,
        "scope": scope,
        "path": str(target),
        "installed_at": installed_at,
        "verdict": verdict.verdict,
        "accept_review": bool(accept_review),
        "scanners": scanners,
        "backup": None,
    }
    if reason is not None:
        entry["override"] = {"reason": reason, "user": rt.user, "at": installed_at,
                             "rules": sorted({f.rule for f in verdict.blocking})}
    lock["skills"][name] = entry
    save_lock(lock_path, lock)
    if reason is not None:
        note = f"override: {reason}"
    else:
        note = "accept-review" if accept_review else ""
    append_ledger(ledger_path, installed_at, "adopt", name, f"local:{target}", digest, verdict.verdict, rt.user, note=note)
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

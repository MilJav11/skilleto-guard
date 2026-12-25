"""The gate itself: check, install, uninstall, list, audit (M7).

Every side effect (network, clock, user name, scanner subprocess) is injected
through ``Runtime`` so unit tests need no network and no scanner binary.
"""

from __future__ import annotations

import functools
import hashlib
import json
import os
import re
import shlex
import shutil
import stat
import tempfile
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager, nullcontext
from dataclasses import dataclass, field, replace
from datetime import datetime
from pathlib import Path
from uuid import uuid4

from .claude_settings import enable as settings_enable
from .frontmatter import parse_frontmatter
from .model import Finding, GateError, LockError, UnsafeArchiveError, validate_skill_name
from .policy import Verdict, evaluate, override_blockers, validate_override_reason
from . import scanner_pin
from .rules import scan_rules
from .scanners import run_skillspector
from .source import fetch_skill, parse_source, resolve_sha
from .state import HOSTS, append_ledger, exclusive, holds_lock, host_key, load_lock, make_backup, save_lock
from .structure import check_structure
from .treehash import tree_hash
from .try_project import TRY_BASE, check_try_target, discard_try_project, make_try_project
from .unicode_check import hidden_text_problem


# G4f owner decision 5: the launcher the trial project's hooks call (same file as cli.LAUNCHER_PATH).
TRY_LAUNCHER = Path(__file__).resolve().parent.parent / "bin" / "skill-gate"

# The v1 SDK adapter accepts only this reviewed scanner, including on install's recheck.
SDK_SCANNER = {"name": "skillspector", "version": "2.13.9", "commit": "9af01233e8f77a83c230829787e243e56d5c24e7"}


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
            "findings_digest": findings_digest([f.to_dict() for f in self.findings]),
            "files": list(self.files),
            "urls": list(self.urls),
            "quarantine": str(self.quarantine),
            "scanners": list(self.scanners),
        }


def findings_digest(findings):
    """Bind all finding fields without depending on scan output order."""
    records = sorted(json.dumps(f, sort_keys=True, separators=(",", ":")) for f in findings)
    return hashlib.sha256("\n".join(records).encode()).hexdigest()


def _project_writer(scope, project):
    if scope == "project":
        return exclusive(Path(project).resolve(), wait=0, project_write=True)
    return nullcontext()


def _rename_checked(source, destination, verify):
    """Windows can briefly deny a rename after a scanner closes the tree."""
    for delay in (0, 0.02, 0.05, 0.1, 0.2):
        if delay:
            time.sleep(delay)
        verify()
        try:
            source.rename(destination)
            return
        except PermissionError as exc:
            if os.name != "nt" or exc.winerror not in (5, 32, 33) or delay == 0.2:
                raise


def _serialized(operation):
    """Run one gate operation at a time per cache folder (state.exclusive says why)."""
    @functools.wraps(operation)
    def run(*args, **kwargs):
        rt = next(value for value in (*args, *kwargs.values()) if isinstance(value, Runtime))
        with exclusive(rt.paths.cache):
            return operation(*args, **kwargs)
    return run


def _check_ledger_user(rt: Runtime) -> None:
    """Before anything is written: a user name the ledger refuses must not stop an install half way."""
    if any(ch in rt.user for ch in "|\n\r"):
        raise GateError(f"the ledger cannot record the user name {rt.user!r}; nothing was changed")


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
    canonical = base.resolve() / relative
    if path.parent.resolve() != canonical.parent:
        raise GateError(f"refusing to use {path}: a symlink below {base} redirects it")
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.parent.resolve() != canonical.parent:
        raise GateError(f"refusing to use {path}: a symlink below {base} redirects it")
    return canonical


def _make_folders_writable(path: Path) -> None:
    """v0.1.3: a read-only folder inside the tree must not stop shutil.rmtree. Only real folders get the owner
    write bit; symlinks (and what they point to) and files are never chmodded."""
    def chmod(folder) -> None:
        mode = stat.S_IMODE(os.lstat(folder).st_mode)
        if mode | stat.S_IRWXU != mode:
            os.chmod(folder, mode | stat.S_IRWXU)
    chmod(path)
    for root, dirnames, _ in os.walk(path, topdown=True, followlinks=False):
        for name in dirnames:
            folder = os.path.join(root, name)
            if not os.path.islink(folder):
                chmod(folder)


def _clear(path: Path) -> None:
    if path.is_junction():
        raise GateError(f"refusing a redirected workspace at {path}")
    if path.is_symlink() or path.is_file():
        path.unlink()
    elif path.exists():
        _make_folders_writable(path)
        shutil.rmtree(path)


@contextmanager
def _own_folder(final: Path, rt: Runtime) -> Iterator[Path]:
    """A folder that only this run knows, moved to `final` when the checks are done. Two runs can overlap when someone deletes the
    lock file: the older one may then empty `final`, but never the files the newer one is judging. `final` is only for
    reading and copying; install compares the tree hash of its copy with the checked one."""
    # Pass a physical cache root to the scanner. Linked descendants remain forbidden.
    final = _contained_dir(final, rt.paths.cache)
    _clear(final)
    with tempfile.TemporaryDirectory(dir=final.parent, prefix="run-", ignore_cleanup_errors=True) as work:
        folder = Path(work) / final.name
        yield folder
        if folder.exists():
            try:
                _clear(final)
                folder.chmod(stat.S_IMODE(folder.stat().st_mode) | stat.S_IRWXU)  # a read-only folder cannot be moved
                def verify_workspace():
                    if (final.parent.resolve() != final.parent or os.path.lexists(final)
                            or folder.resolve() != folder or not holds_lock(rt.paths.cache)):
                        raise GateError("cache changed during check")

                _rename_checked(folder, final, verify_workspace)
            except OSError as error:
                raise GateError(f"cannot replace {final}: {error}; run the command again") from None


def _no_links(rt: Runtime, scope: str, target: Path, project_path: Path, files: tuple[Path, ...]) -> None:
    """Refuse if any part of target below the scope base, or any state file, is a symlink (G2 fix, Claude).

    Checking only the final folder is not enough: a linked `.claude` or `.claude/skills` would make install
    copy, and uninstall rmtree, outside the folder the gate computed. A linked ledger would append elsewhere.
    """
    base = project_path if scope == "project" else rt.paths.home
    resolved_base = base.resolve()
    current = base
    for part in target.relative_to(base).parts:
        current = current / part
        if (current.is_symlink() or current.is_junction()
                or current.resolve() != resolved_base / current.relative_to(base)):
            raise GateError(f"refusing to use {target}: {current} is a symlink")
    data = project_path if scope == "project" else rt.paths.data
    for path in files:
        if (path.parent != data or path.is_symlink() or path.is_junction()
                or path.resolve() != data.resolve() / path.name
                or (path.exists() and (not path.is_file() or path.stat().st_nlink != 1))):
            raise GateError(f"refusing to use {path}: symlink or unsafe state file")


def _read_frontmatter_name(folder: Path) -> str | None:
    """Read folder/SKILL.md as untrusted data and return its frontmatter name, or None (G4e E3).

    A symlinked folder or SKILL.md is never followed; anything unreadable or malformed is None.
    """
    folder = Path(folder)
    if os.path.islink(folder) or folder.is_junction() or not folder.is_dir():
        return None
    fd = None
    try:
        path = folder / "SKILL.md"
        before = path.lstat()
        if not stat.S_ISREG(before.st_mode):
            return None
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
                     | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0))
        info = os.fstat(fd)
        if not os.path.samestat(info, before) or not stat.S_ISREG(info.st_mode) or info.st_size > 65536:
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


def _same_name_key(name: str) -> str:
    """v0.1.3: "Front End", "front_end" and "front-end" are one name for the collision check."""
    return re.sub(r"[ ._-]+", "-", name).strip("-").lower()


def _name_collision(rt: Runtime, scope: str, name: str, skill_name: str | None, target: Path, project_path: Path,
                    sibling: Path | None = None) -> str | None:
    """Refuse when the new skill's names clash with another skill's names in either scope (G4e E3).

    "Other skills" are the lock entries and every folder in the skill roots of both scopes, except the
    target itself. Comparison ignores case and treats spaces, dots, underscores and dashes as one separator.
    """
    new_names = {_same_name_key(name)}
    if isinstance(skill_name, str) and skill_name:
        new_names.add(_same_name_key(skill_name))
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
            if sibling and scope_i == "project" and path == str(sibling):
                continue
            entry_skill_name = entry.get("skill_name")
            names = {_same_name_key(key)}
            label = repr(key)
            if isinstance(path, str):
                names.add(_same_name_key(Path(path).name))
            if isinstance(entry_skill_name, str) and entry_skill_name:
                names.add(_same_name_key(entry_skill_name))
                label += f" (frontmatter {entry_skill_name!r})"
            if names & new_names:
                return message(label, path)
        for root in rt.paths.skill_roots(scope_i, project_path):
            if not root.is_dir():
                continue
            for child in sorted(root.iterdir()):
                if str(child) == target_str or child == sibling:
                    continue
                fm_name = _read_frontmatter_name(child)
                names = {_same_name_key(child.name)}
                label = repr(child.name)
                if fm_name is not None:
                    names.add(_same_name_key(fm_name))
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
        # A new folder per run: a scanner left over from a killed run must not supply this run's report.
        scans = _contained_dir(rt.paths.cache / "scan" / scan_key, rt.paths.cache).parent
        with tempfile.TemporaryDirectory(dir=scans, prefix=f"{scan_key}-", ignore_cleanup_errors=True) as workdir:
            result = run_skillspector(folder, spector["command"], spector["timeout_seconds"], rt.scanner_runner, workdir,
                                      spector["pin"], rt.scanner_identity,
                                      hidden_text=lambda rel: hidden_text_problem(folder, rel, rt.policy["limits"]["max_file_bytes"]),
                                      is_passive_asset=lambda rel: rel in report.assets)
        findings.extend(result.findings)
        scanners = [result.scanner]
    if tree_hash(folder) != digest:  # the verdict must belong to the files the token names
        raise GateError(f"{folder} changed while it was being checked; run the command again")
    if not holds_lock(rt.paths.cache):  # a second run could have emptied the folder and filled it with the same files
        raise GateError(f"the lock file in {rt.paths.cache} was removed during the check; run the command again")
    return findings, digest, files, urls, scanners, skill_name


@_serialized
def check(source_text: str, name: str, rt: Runtime, path: str | None = None) -> CheckResult:
    validate_skill_name(name)
    src = parse_source(source_text)
    sha = resolve_sha(src, rt.ls_remote)

    quarantine = rt.paths.quarantine(sha, name)
    findings: list[Finding] = []
    skill_path = ""
    digest = ""
    files: list[str] = []
    urls: list[str] = []
    scanners: list[dict] = []
    skill_name: str | None = None
    with _own_folder(quarantine, rt) as folder:
        try:
            skill_path = fetch_skill(src, sha, name, folder, rt.download, rt.policy["limits"]["max_download_bytes"], path=path)
        except UnsafeArchiveError as error:
            findings.append(Finding("source.unsafe_archive", "CRITICAL", "structure", str(error)))
        else:
            findings, digest, files, urls, scanners, skill_name = _check_folder(folder, name, rt, f"{sha}-{name}")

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


@_serialized
def install(source_text: str, name: str, scope: str, token: str, rt: Runtime, project, accept_review: bool = False,
            path: str | None = None, override: str | None = None, *, host=None, expected_verdict=None, install_id=None,
            expected_findings=None) -> dict:
    if install_id is not None and (not host or not re.fullmatch("[0-9a-f]{32}", install_id)):
        raise InstallRefused("invalid host install ID")
    if host is not None and (host not in HOSTS or scope != "project" or override is not None):
        raise InstallRefused("explicit host requires project scope without override")
    reason = validate_override_reason(override) if override is not None else None
    result = check(source_text, name, rt, path=path)
    if expected_verdict is not None and result.verdict.verdict != expected_verdict:
        raise InstallRefused("verdict changed since approval")
    if host and expected_findings != findings_digest([f.to_dict() for f in result.findings]):
        raise InstallRefused("findings changed since approval")
    if host and (not expected_verdict or result.scanners != [SDK_SCANNER] or any(
            f.severity in {"CRITICAL", "HIGH"} or f.category in {"scanner_partial", "scanner_error"}
            for f in result.findings)):
        raise InstallRefused("explicit host requires an approved verdict and complete scan")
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

    with _project_writer(scope, project):
        return _install_checked(result, scope, rt, project, accept_review, reason, host, install_id)


def _record_managed(ledger, rt, action, entry, operation, result, detail=""):
    """The directory and lock are already committed. Preserve that fact on ledger failure."""
    try:
        note = f"{entry['host']} {operation} {detail}".strip()
        append_ledger(ledger, rt.now().strftime("%Y-%m-%dT%H:%M:%SZ"), action, entry["name"],
                      entry["source"], entry["sha"], entry["verdict"], rt.user, note=note)
    except (OSError, GateError, UnicodeError):
        return {**result, "warnings": ["ledger_write_failed"]}
    return result


def _install_checked(result: CheckResult, scope: str, rt: Runtime, project, accept_review: bool,
                     reason: str | None, host=None, install_id=None) -> dict:
    """Install an already checked and accepted result into `project` (shared by install and try)."""
    _check_ledger_user(rt)
    name = result.name
    project_path = Path(project).resolve()
    target = rt.paths.skill_dir(scope, name, project_path, host or "claude-code")
    key = host_key(host or "claude-code", name)
    lock_path = rt.paths.lock_file(scope, project_path)
    ledger_path = rt.paths.ledger_file(scope, project_path)
    _no_links(rt, scope, target, project_path, (lock_path, ledger_path))
    lock = load_lock(lock_path)
    previous = {**lock, "skills": dict(lock["skills"])}
    sibling = None
    if host is not None:
        if (project_path == rt.paths.home.resolve() or target.exists() or key in lock["skills"]
                or any(item.get("path") == str(target) for item in lock["skills"].values())):
            raise InstallRefused("explicit host requires a fresh project target")
        # Allow one independently tracked identical copy on the other host.
        for other in HOSTS.keys() - {host}:
            peer = rt.paths.skill_dir(scope, name, project_path, other)
            _no_links(rt, scope, peer, project_path, ())
            record = lock["skills"].get(host_key(other, name))
            if record is None:
                continue
            match = {"source": result.source, "sha": result.sha, "skill_path": result.skill_path,
                     "tree_hash": result.tree_hash, "path": str(peer), "host": other, "scope": scope, "name": name}
            if "host" not in record:
                raise InstallRefused("legacy peer needs a separate migration before a second install")
            if not all(record.get(k) == v for k, v in match.items()):
                raise InstallRefused("other host has a different pin or lock entry")
            if not peer.is_dir() or tree_hash(peer) != result.tree_hash:
                raise InstallRefused("other host copy is missing or modified")
            sibling = peer
    elif lock["skills"].get(key, {}).get("host"):
        raise InstallRefused("a host-managed entry cannot be replaced by a legacy install")
    collision = _name_collision(rt, scope, name, result.skill_name, target, project_path, sibling)
    if collision is not None:
        raise InstallRefused(collision)
    stamp = rt.now().strftime("%Y%m%dT%H%M%SZ")
    backup = None
    if target.exists():
        if host is not None:
            raise InstallRefused("target changed before installation")
        _contained_dir(rt.paths.backups / f"{name}-{stamp}", rt.paths.cache)
        backup = make_backup(target, rt.paths.backups, name, stamp)

    def rollback() -> None:
        if host:
            # The directory may have acquired user files since promotion. Never delete it.
            _no_links(rt, scope, target, project_path, (lock_path, ledger_path))
            if not os.path.samestat(promoted_stat, target.stat()) or load_lock(lock_path) != previous:
                raise GateError(f"project changed, inspect {target} and {lock_path}")
            saved = Path(tempfile.mkdtemp(dir=target.parent.parent, prefix=".gate-recovery-")) / name
            target.rename(saved)
            raise GateError(f"installation rolled back, inspect the preserved tree at {saved}")
        if target.is_symlink():
            target.unlink()
        elif target.exists():
            shutil.rmtree(target)
        if backup is not None:
            shutil.move(str(backup), str(target))

    promoted = False
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        if host:
            with tempfile.TemporaryDirectory(dir=target.parent.parent, prefix=".gate-") as work:
                staged = Path(work) / name
                shutil.copytree(result.quarantine, staged, symlinks=True)
                promoted_stat = staged.stat()

                def verify_promotion():
                    _no_links(rt, scope, target, project_path, (lock_path, ledger_path))
                    if sibling:
                        _no_links(rt, scope, sibling, project_path, ())
                        if not sibling.is_dir() or tree_hash(sibling) != result.tree_hash:
                            raise InstallRefused("other host changed during staging")
                    if (not os.path.samestat(promoted_stat, staged.stat()) or tree_hash(staged) != result.tree_hash
                            or os.path.lexists(target) or load_lock(lock_path) != previous):
                        raise InstallRefused("project or staged content changed before installation")

                _rename_checked(staged, target, verify_promotion)
                promoted = True
        else:
            shutil.copytree(result.quarantine, target, symlinks=True)
    except BaseException:
        # Review fix (Claude): a failed copy must not leave a half-installed skill behind.
        if not host or promoted:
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
    if host:
        entry["host"] = host
        entry["install_id"] = install_id or uuid4().hex
        # Older CLIs must reject the entire lock before touching a managed Claude copy.
        lock["version"] = 2
    lock["skills"][key] = entry
    try:
        if host and load_lock(lock_path) != previous:
            raise GateError("project lock changed before commit")
        save_lock(lock_path, lock)
    except BaseException as error:
        if host and load_lock(lock_path) != previous:
            raise  # replacement may already have succeeded
        rollback()  # never a skill without its lock entry
        if not isinstance(error, OSError):
            raise
        raise GateError(f"cannot write {lock_path}: {error}; installation rolled back") from None
    if reason is not None:
        note = f"override: {reason}"
    else:
        note = "accept-review" if accept_review else ""
    if host:
        return _record_managed(ledger_path, rt, "install", entry, entry["install_id"], entry, note)
    append_ledger(ledger_path, installed_at, "install", name, result.source, result.sha,
                  result.verdict.verdict, rt.user, note=note)
    return entry


@_serialized
def try_skill(source_text: str, name: str, rt: Runtime, path: str | None = None, accept_review: bool = False,
              base=None) -> dict:
    """Check a skill and install it into a new throwaway project under TRY_BASE (G4f F2).

    Never installs a BLOCK and has no override; a REVIEW needs accept_review. The real project's and
    HOME's skill folders, the user lock and the user ledger are never touched.
    """
    result = check(source_text, name, rt, path=path)
    if result.verdict.verdict == "BLOCK":
        raise InstallRefused(f"{name!r} is BLOCK; try never installs a BLOCK (no override)")
    if result.verdict.verdict == "REVIEW" and not accept_review:
        raise InstallRefused(f"{name!r} needs review; pass --accept-review to try it")
    project, target = make_try_project(name, rt.paths, TRY_BASE if base is None else base)
    try:
        entry = _install_checked(result, "project", rt, project, accept_review, None)
        if entry["path"] != str(target):
            raise GateError(f"try installed into an unexpected path {entry['path']}; expected {target}")
        check_try_target(project, Path(entry["path"]), must_exist=True)
        # G4f owner decision 5 (Claude): the trial session gets skill-gate's hooks, ask and deny rules.
        settings = settings_enable(project, str(TRY_LAUNCHER), rt.now().strftime("%Y%m%dT%H%M%SZ"))
        expected_settings = project / ".claude" / "settings.json"
        if not settings.get("changed") or settings.get("path") != str(expected_settings):
            raise GateError(f"could not enable skill-gate enforcement in {project}; do not start a session there")
    except BaseException:
        discard_try_project(project)
        raise
    return {"project": str(project), "path": entry["path"], "verdict": entry["verdict"], "entry": entry,
            "settings": str(expected_settings),
            "start": [f"cd {shlex.quote(str(project))}", "claude"],
            "cleanup": f"rm -rf {shlex.quote(str(project))}"}


@_serialized
def adopt(path_text: str, rt: Runtime, project, token: str | None = None, accept_review: bool = False,
          override: str | None = None) -> dict:
    """Register a local skill folder in place (G4e): it must lie directly in `<project>/.claude/skills/<name>` or
    `~/.claude/skills/<name>`. A copy in the cache is checked like `check`; PASS registers at once, REVIEW/BLOCK
    need the token of a refused run plus --accept-review / --override. Nothing is written before the decision.
    """
    reason = validate_override_reason(override) if override is not None else None
    _check_ledger_user(rt)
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
    copy = rt.paths.cache / "adopt" / name
    with _own_folder(copy, rt) as folder_copy:
        shutil.copytree(target, folder_copy, symlinks=True)
        if tree_hash(folder_copy) != digest:
            raise GateError(f"the copy of {target} changed during the copy; refusing to adopt")
        findings, copy_digest, files, urls, scanners, skill_name = _check_folder(folder_copy, name, rt, f"adopt-{name}")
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
    with _project_writer(scope, project_path):
        if load_lock(lock_path) != lock:
            raise GateError("project lock changed before adoption")
        lock["skills"][name] = entry
        save_lock(lock_path, lock)
    if reason is not None:
        note = f"override: {reason}"
    else:
        note = "accept-review" if accept_review else ""
    append_ledger(ledger_path, installed_at, "adopt", name, f"local:{target}", digest, verdict.verdict, rt.user, note=note)
    return entry


def lock_digest(entry):
    return hashlib.sha256(json.dumps(entry, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def _archive_project(rt, project, name, host, target, lock_path, ledger_path, lock,
                     expected_tree, expected_lock, archive_id, recovery, forget_missing):
    """Keep the original directory, including local edits. Never delete or overwrite a backup."""
    key = host_key(host, name)
    entry = lock["skills"][key]
    if (entry.get("scope") != "project" or entry.get("name") != name or entry.get("host") != host
            or entry.get("backup", True) is not None or entry["source"].startswith("local:")
            or "override" in entry or lock_digest(entry) != expected_lock
            or not re.fullmatch("[0-9a-f]{32}", archive_id or "")):
        raise GateError("project ownership, recovery plan or approved tree changed")

    def commit_removal():
        remaining = {k: v for k, v in lock["skills"].items() if k != key}
        version = 2 if any("host" in item for item in remaining.values()) else 1
        if load_lock(lock_path) != lock:
            raise GateError("project lock changed before removal")
        save_lock(lock_path, {"version": version, "skills": remaining})

    result = {"name": name, "scope": "project", "host": host, "restored_backup": False}
    if forget_missing:
        if (recovery is not None or expected_tree is not None or load_lock(lock_path) != lock
                or os.path.lexists(target)):
            raise GateError("forget requires an absent target and an unchanged lock")
        commit_removal()
        return _record_managed(ledger_path, rt, "forget", entry, archive_id, {**result, "forgotten": True})

    if recovery not in ("atomic", "backup") or not target.is_dir() or tree_hash(target) != expected_tree:
        raise GateError("project recovery plan or approved tree changed")
    backup = project / ".skilleto" / "backups" / f"{archive_id}-{name}"
    _no_links(rt, "project", backup, project, ())
    backup.parent.mkdir(parents=True, exist_ok=True)
    if recovery == "backup":
        # Complete temporary file cleanup before the first irreversible state change.
        with tempfile.TemporaryDirectory(dir=backup.parent) as work:
            copy = Path(work) / name
            shutil.copytree(target, copy, symlinks=True)
            if tree_hash(copy) != expected_tree:
                raise GateError("backup verification failed")
    def verify_removal():
        _no_links(rt, "project", target, project, (lock_path, ledger_path))
        _no_links(rt, "project", backup, project, ())
        if os.path.lexists(backup) or tree_hash(target) != expected_tree or load_lock(lock_path) != lock:
            raise GateError("project changed during removal")

    _rename_checked(target, backup, verify_removal)
    try:
        if tree_hash(backup) != expected_tree:
            raise GateError("moved tree changed")
        commit_removal()
    except BaseException:
        if not os.path.lexists(target) and load_lock(lock_path) == lock:
            _no_links(rt, "project", target, project, (lock_path, ledger_path))
            _no_links(rt, "project", backup, project, ())
            backup.rename(target)
        raise
    return _record_managed(ledger_path, rt, "uninstall", entry, archive_id, {**result, "backup": str(backup)},
                           f"{recovery} .skilleto/backups/{backup.name}")


@_serialized
def uninstall(name: str, scope: str, rt: Runtime, project, *, host=None, expected_tree=None, expected_lock=None,
              archive_id=None, recovery=None, forget_missing=False) -> dict:
    with _project_writer(scope, project):
        return _uninstall(name, scope, rt, project, host, expected_tree, expected_lock, archive_id, recovery, forget_missing)


def _uninstall(name, scope, rt, project, host, expected_tree, expected_lock, archive_id, recovery, forget_missing):
    if ((host is not None and scope != "project") or
            (forget_missing and host is None) or
            (host is None and any(x is not None for x in (expected_tree, expected_lock, archive_id, recovery)))):
        raise GateError("managed removal requires a project and explicit host")
    project_path = Path(project).resolve()
    expected = rt.paths.skill_dir(scope, name, project_path, host or "claude-code")
    lock_path = rt.paths.lock_file(scope, project_path)
    ledger_path = rt.paths.ledger_file(scope, project_path)
    _no_links(rt, scope, expected, project_path, (lock_path, ledger_path))
    lock = load_lock(lock_path)
    entry = lock["skills"].get(host_key(host or "claude-code", name))
    if entry is None:
        raise GateError(f"{name!r} is not in the {scope} lock; refusing to remove anything")
    if entry.get("path") != str(expected):
        raise GateError(f"lock entry path does not match the expected path {expected}; refusing to remove anything")
    if not all(isinstance(entry.get(field), str) for field in ("source", "sha", "verdict")):
        raise GateError(f"the lock entry of {name!r} is incomplete; refusing to remove anything")
    _check_ledger_user(rt)
    if host is not None:
        return _archive_project(rt, project_path, name, host, expected, lock_path, ledger_path, lock,
                                expected_tree, expected_lock, archive_id, recovery, forget_missing)
    if "host" in entry:
        raise GateError("host-managed entries require an explicit host and approved archive plan")
    if entry["source"].startswith("local:"):
        return _uninstall_adopted(name, scope, entry, expected, lock, lock_path, ledger_path, rt)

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


def _uninstall_adopted(name: str, scope: str, entry: dict, folder: Path, lock: dict, lock_path: Path,
                       ledger_path: Path, rt: Runtime) -> dict:
    """G4f F1 (Claude, owner assignment): an adopted folder is the owner's own work, so uninstall never deletes it.

    The folder is moved to `<cache>/backups/<name>-<stamp>/` (same containment rules as install backups); only then
    are the lock entry and the ledger line written. If anything fails before the move completes, the lock and the
    ledger stay as they were. A drifted folder is moved too, never deleted; the ledger note says so. A folder that is
    already gone leaves nothing to keep: the entry is removed with a note.
    """
    for value in (str(rt.paths.backups), str(folder)):
        if any(ch in value for ch in "|\n\r"):
            raise GateError(f"refusing to uninstall {name!r}: the ledger cannot record {value!r}; nothing was changed")
    stamp = rt.now().strftime("%Y%m%dT%H%M%SZ")
    moved_to = None
    if folder.exists():
        if folder.is_symlink() or not folder.is_dir():
            raise GateError(f"{folder} is not a folder; refusing to uninstall {name!r}; nothing was changed")
        drifted = tree_hash(folder) != entry.get("tree_hash")
        _contained_dir(rt.paths.backups / f"{name}-{stamp}", rt.paths.cache)
        try:
            moved_to = make_backup(folder, rt.paths.backups, name, stamp)
        except Exception as error:  # noqa: BLE001 - any failure keeps the lock entry; nothing is deleted
            raise GateError(f"could not move {folder} to the backups folder ({type(error).__name__}: {error}); "
                            f"the lock entry stays and nothing was deleted") from None
        if (folder.exists() or moved_to.is_symlink()
                or moved_to.parent.resolve() != rt.paths.backups.resolve()):
            raise GateError(f"moving {folder} did not end inside {rt.paths.backups} (now at {moved_to}); "
                            f"the lock entry stays")
        note = f"moved to {moved_to}" + (" (it had drifted from the lock)" if drifted else "")
    else:
        note = "folder was already missing"

    del lock["skills"][name]
    save_lock(lock_path, lock)
    append_ledger(ledger_path, rt.now().strftime("%Y-%m-%dT%H:%M:%SZ"), "uninstall", name,
                  entry["source"], entry["sha"], entry["verdict"], rt.user, note=note)
    return {"name": name, "scope": scope, "restored_backup": False,
            "moved_to": str(moved_to) if moved_to is not None else None}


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
    plugin_managed: list[dict] = []
    if "user" in scopes:
        root = getattr(rt.paths, "plugins", None)
        if root is None:
            root = rt.paths.home / ".claude" / "plugins"
        plugin_managed = _plugin_skills(Path(root))
    return {"problems": problems, "host_managed": host_managed, "plugin_managed": plugin_managed}


def _plugin_skills(root: Path) -> list[dict]:
    """Plugin-provided skills under <root>/cache/<marketplace>/<plugin>/<version> (information only, G4f F4a)."""
    entries: list[dict] = []
    cache = root / "cache"

    def subdirs(folder: Path) -> list[Path]:
        try:
            return sorted(child for child in folder.iterdir() if child.is_dir())
        except OSError:
            return []

    for marketplace in subdirs(cache):
        for plugin in subdirs(marketplace):
            for version in subdirs(plugin):
                skills_dir = version / "skills"
                if not skills_dir.is_dir():
                    continue
                skills = sorted(child.name for child in subdirs(skills_dir) if (child / "SKILL.md").is_file())
                if skills:
                    entries.append({"marketplace": marketplace.name, "plugin": plugin.name, "version": version.name,
                                    "path": str(version), "skills": skills})
    # G4f owner decision 4 (Claude): `<root>/synced/<id>/<plugin>/skills/*/SKILL.md`, seen on the owner's machine for an
    # organization plugin; not in the official docs, so every entry says so.
    for sync_id in subdirs(root / "synced"):
        for plugin in subdirs(sync_id):
            skills_dir = plugin / "skills"
            if not skills_dir.is_dir():
                continue
            skills = sorted(child.name for child in subdirs(skills_dir) if (child / "SKILL.md").is_file())
            if skills:
                entries.append({"marketplace": "synced", "plugin": plugin.name, "version": sync_id.name,
                                "path": str(plugin), "skills": skills, "note": "layout not documented"})
    return entries


def audit(scopes, rt: Runtime, project) -> list[dict]:
    return audit_report(scopes, rt, project)["problems"]

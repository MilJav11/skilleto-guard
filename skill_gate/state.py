"""Filesystem locations and small persistent-state helpers of skill-gate."""

from __future__ import annotations

import json
import os
import re
import shutil
import sys
import tempfile
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping

from .model import GateError, LockError, validate_skill_name

if os.name == "nt":
    import msvcrt
else:
    import fcntl

_SCOPES = ("project", "user")
HOSTS = {"codex": ".agents", "claude-code": ".claude"}


def host_key(host, name):
    """Keep the original Claude key. Colon cannot occur in a valid skill name."""
    validate_skill_name(name)
    if host not in HOSTS:
        raise GateError("unknown host")
    return name if host == "claude-code" else f"{host}:{name}"


_SHA = re.compile(r"[0-9a-f]{40}")


@dataclass(frozen=True)
class Paths:
    home: Path
    cache: Path
    data: Path
    plugins: Path | None = None

    @classmethod
    def from_env(cls, env: Mapping[str, str]) -> "Paths":
        home = env.get("HOME") or (env.get("USERPROFILE") if os.name == "nt" else "")
        if not home:
            raise GateError("HOME is not set")
        home_path = Path(home)
        cache_base = env.get("XDG_CACHE_HOME") or ""
        data_base = env.get("XDG_DATA_HOME") or ""
        cache = Path(cache_base) / "skill-gate" if cache_base else home_path / ".cache" / "skill-gate"
        data = Path(data_base) / "skill-gate" if data_base else home_path / ".local" / "share" / "skill-gate"
        plugin_cache = env.get("CLAUDE_CODE_PLUGIN_CACHE_DIR") or ""
        plugins = Path(plugin_cache) if plugin_cache else home_path / ".claude" / "plugins"
        return cls(home=home_path, cache=cache, data=data, plugins=plugins)

    def quarantine(self, sha: str, name: str) -> Path:
        validate_skill_name(name)
        if not _SHA.fullmatch(sha):
            raise GateError(f"invalid commit sha: {sha!r}")
        return self.cache / "quarantine" / sha / name

    @property
    def backups(self) -> Path:
        return self.cache / "backups"

    def _check_scope(self, scope: str) -> str:
        if scope not in _SCOPES:
            raise GateError(f"invalid scope: {scope!r} (expected 'project' or 'user')")
        return scope

    def skill_dir(self, scope: str, name: str, project: Path, host: str = "claude-code") -> Path:
        self._check_scope(scope)
        validate_skill_name(name)
        if host not in HOSTS or (host != "claude-code" and scope != "project"):
            raise GateError("unsupported host or scope")
        base = project if scope == "project" else self.home
        return base / HOSTS[host] / "skills" / name

    def skill_roots(self, scope: str, project: Path) -> list[Path]:
        self._check_scope(scope)
        base = project if scope == "project" else self.home
        return [base / ".claude" / "skills", base / ".agents" / "skills"]

    def lock_file(self, scope: str, project: Path) -> Path:
        self._check_scope(scope)
        return (project if scope == "project" else self.data) / "skill-gate.lock.json"

    def ledger_file(self, scope: str, project: Path) -> Path:
        self._check_scope(scope)
        return (project if scope == "project" else self.data) / "skills-ledger.md"


LOCK_WAIT = 900  # seconds; longer than one check with a scan at its time limit
LOCK_NOTICE = 2  # seconds of silent waiting before the reason is printed
_IN_PROCESS = threading.RLock()
_HELD: dict[str, int] = {}  # lock path -> open file descriptor


def _same_file(fd: int, path) -> bool:
    try:
        return os.path.samestat(os.fstat(fd), os.lstat(path))
    except OSError:
        return False


def holds_lock(cache: Path) -> bool:
    """False when this process has no lock, or when someone removed or replaced the lock file: another run may work too."""
    path = str(Path(cache) / "gate.lock")
    return path in _HELD and _same_file(_HELD[path], path)


@contextmanager
def exclusive(cache: Path, wait: float = LOCK_WAIT):
    """One check, install, adopt, try or uninstall at a time per cache folder (flock on `<cache>/gate.lock`).

    Two runs share the quarantine, scan and lock files: a second `check` could empty the folder the first one was reading,
    and the first then gave PASS for files it had not seen. The same thread may enter again (install calls check).
    """
    started = time.monotonic()
    deadline, announced = started + wait, False
    if not _IN_PROCESS.acquire(timeout=wait):
        raise GateError("another skill-gate run is still working; try again later")
    try:
        path = Path(cache) / "gate.lock"
        if str(path) in _HELD:
            yield
            return
        def open_lock() -> int:
            try:
                path.parent.mkdir(parents=True, exist_ok=True)
                if path.is_symlink() or path.resolve() != path.parent.resolve() / path.name:
                    raise GateError(f"refusing redirected lock: {path}")
                return os.open(path, os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
                               | getattr(os, "O_CLOEXEC", 0), 0o600)
            except OSError as error:
                raise GateError(f"cannot open {path}: {error}") from None

        fd = open_lock()
        try:
            while True:
                try:
                    if os.name == "nt":
                        try:
                            msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                        except PermissionError as exc:
                            raise BlockingIOError from exc
                    else:
                        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    if _same_file(fd, path):
                        break
                    new = open_lock()  # the file was replaced while we waited: our lock would exclude nobody
                    os.close(fd)
                    fd = new
                except BlockingIOError:
                    if time.monotonic() >= deadline:
                        raise GateError("another skill-gate run is still working; try again later") from None
                    if not announced and time.monotonic() >= started + LOCK_NOTICE:
                        announced = True
                        print(f"skill-gate: waiting for another skill-gate run to finish (lock {path})", file=sys.stderr, flush=True)
                    time.sleep(0.1)
                except OSError as error:
                    raise GateError(f"cannot lock {path}: {error}") from None
            _HELD[str(path)] = fd
            try:
                yield
            finally:
                _HELD.pop(str(path), None)
        finally:
            os.close(fd)
    finally:
        _IN_PROCESS.release()


def load_lock(path: Path) -> dict:
    try:
        text = Path(path).read_text(encoding="utf-8")
    except FileNotFoundError:
        return {"version": 1, "skills": {}}
    except OSError as exc:
        raise LockError(f"cannot read lock file {path}: {exc}") from exc
    try:
        lock = json.loads(text)
    except json.JSONDecodeError as exc:
        raise LockError(f"invalid JSON in lock file {path}: {exc}") from exc
    if (not isinstance(lock, dict)
            or set(lock) != {"version", "skills"}
            or lock["version"] is True or not isinstance(lock["version"], int) or lock["version"] != 1
            or not isinstance(lock["skills"], dict)
            or any(not isinstance(value, dict) for value in lock["skills"].values())):
        raise LockError(f"unexpected lock file shape in {path}")
    return lock


def save_lock(path: Path, lock: dict) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_name = None
    try:
        with tempfile.NamedTemporaryFile("w", encoding="utf-8", dir=path.parent, delete=False) as tmp:
            tmp_name = tmp.name
            tmp.write(json.dumps(lock, indent=2, sort_keys=True) + "\n")
            tmp.flush()
            os.fsync(tmp.fileno())
        os.replace(tmp_name, path)
        tmp_name = None
    finally:
        if tmp_name is not None:
            os.unlink(tmp_name)


def append_ledger(path: Path, when: str, action: str, name: str, source: str,
                  sha: str, verdict: str, user: str, note: str = "") -> None:
    fields = (when, action, name, source, sha, verdict, user, note)
    for field in fields:
        if any(ch in field for ch in ("\n", "\r", "|")):
            raise GateError(f"ledger field contains a forbidden character: {field!r}")
    path = Path(path)
    line = f"- {when} | {action} | {name} | {source}@{sha} | {verdict} | by {user}"
    if note:
        line += f" | {note}"
    if not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("w", encoding="utf-8") as fh:
            fh.write("# skill-gate ledger\n\n")
    with path.open("a", encoding="utf-8") as fh:
        fh.write(line + "\n")


def make_backup(path: Path, backups: Path, name: str, stamp: str) -> Path:
    backups = Path(backups)
    backups.mkdir(parents=True, exist_ok=True)
    target = backups / f"{name}-{stamp}"
    suffix = 2
    while target.exists():
        target = backups / f"{name}-{stamp}-{suffix}"
        suffix += 1
    shutil.move(str(path), str(target))
    return target

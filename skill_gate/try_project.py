"""Throwaway project for `skill-gate try` (G4f F2, isolation part).

Written by Claude (owner assignment, G4f): this decides where `try` may write. The executor may call it, never edit it
(tool/executor.sh deny list).

`try` installs a checked skill into `<base>/skill-try-<random>/.claude/skills/<name>`, never into a real skill folder.
`base` is `/tmp`, resolved first (on macOS `/tmp` is a link to `/private/tmp`); symlinks are refused only below the new
folder, which this module creates itself. The new folder must not lie inside HOME or skill-gate's cache or data folder,
so the user scope (its skill folders, its lock and ledger) is never touched.
"""

from __future__ import annotations

import os
import stat
import tempfile
from pathlib import Path

from .model import GateError, validate_skill_name

TRY_BASE = "/tmp"
TRY_PREFIX = "skill-try-"


def _real(path) -> Path:
    return Path(os.path.realpath(path))


def check_try_target(project, target, must_exist: bool) -> None:
    """Refuse unless `target` is `<project>/.claude/skills/<valid name>`, `project` is a real `skill-try-*` folder, no
    component below `project` is a symlink, and `target` exists exactly when `must_exist` says so.

    Called before the copy (must_exist=False) and after it (must_exist=True).
    """
    project, target = Path(project), Path(target)
    if not project.is_absolute() or _real(project) != project:
        raise GateError(f"try project {project} is not an absolute path without links")
    if not project.name.startswith(TRY_PREFIX):
        raise GateError(f"try project {project} is not a {TRY_PREFIX}* folder")
    info = os.lstat(project)
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
        raise GateError(f"try project {project} is not a folder")
    if target.parent != project / ".claude" / "skills":
        raise GateError(f"try target {target} is not directly in {project / '.claude' / 'skills'}")
    validate_skill_name(target.name)
    current = project
    for part in target.relative_to(project).parts:
        current = current / part
        if current.is_symlink():
            raise GateError(f"refusing to use {target}: {current} is a symlink")
    if target.exists() != must_exist:
        state = "does not exist" if must_exist else "already exists"
        raise GateError(f"try target {target} {state}")
    if must_exist and not _real(target).is_relative_to(project):
        raise GateError(f"try target {target} resolves outside {project}")


def make_try_project(name: str, paths, base=TRY_BASE) -> tuple[Path, Path]:
    """Create a new empty `<real base>/skill-try-<random>/.claude/skills/` and return (project, target).

    `target` (`.../skills/<name>`) is not created. `paths` gives home, cache and data (state.Paths).
    """
    validate_skill_name(name)
    base_real = _real(base)
    if not base_real.is_dir():
        raise GateError(f"try base {base} is not a folder")
    protected = [_real(p) for p in (paths.home, paths.cache, paths.data)]
    if any(base_real == p or base_real.is_relative_to(p) for p in protected):
        raise GateError(f"try base {base_real} lies inside HOME or skill-gate state; refusing to create a project there")
    project = Path(tempfile.mkdtemp(prefix=TRY_PREFIX, dir=base_real))  # mode 0700, new and ours
    if os.listdir(project):
        raise GateError(f"new try project {project} is not empty; refusing to use it")
    if _real(project) != project or any(project == p or project.is_relative_to(p) for p in protected):
        raise GateError(f"new try project {project} resolves elsewhere; refusing to use it")
    os.mkdir(project / ".claude", 0o700)
    os.mkdir(project / ".claude" / "skills", 0o700)
    target = project / ".claude" / "skills" / name
    check_try_target(project, target, must_exist=False)
    return project, target


def discard_try_project(project) -> None:
    """Remove a try project that holds nothing yet (after a refusal). Only empty folders are removed (os.rmdir),
    never a tree: whatever is inside stays for the owner to look at."""
    project = Path(project)
    if not project.name.startswith(TRY_PREFIX) or project.is_symlink():
        return
    for folder in (project / ".claude" / "skills", project / ".claude", project):
        try:
            os.rmdir(folder)
        except OSError:
            return

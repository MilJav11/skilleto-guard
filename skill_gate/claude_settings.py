"""Claude Code settings fragment and `enable` (merge into <project>/.claude/settings.json) (G2 M9).

The fragment matches docs/G2-enforcement.md: `permissions.ask` for `skill-gate install|uninstall|enable|adopt`,
`permissions.deny` for skill folders, Claude settings and skill-gate state, and the PreToolUse / SessionStart
hooks that run bin/skill-gate. `enable` merges the fragment into an existing settings.json without touching
any other key, keeping a timestamped backup of the previous file.
"""

from __future__ import annotations

import copy
import json
import os
import shutil
import tempfile
from pathlib import Path

from .claude_hook import SKILL_PARENTS
from .model import GateError

_HOOK_ARGS_PREFIX = ["hook", "claude-code"]


def settings_fragment(launcher: str) -> dict:
    """The settings.json fragment for one launcher path. `launcher` must be absolute."""
    if not launcher or not os.path.isabs(launcher):
        raise GateError(f"launcher path must be absolute: {launcher!r}")
    deny = ([f"Edit(**/{p}/skills/**)" for p in SKILL_PARENTS]
            + [f"Edit(~/{p}/skills/**)" for p in SKILL_PARENTS]
            + [
                "Edit(~/.config/opencode/skills/**)",
                "Edit(**/.claude/settings.json)", "Edit(**/.claude/settings.local.json)", "Edit(~/.claude/settings.json)",
                "Edit(**/skill-gate.lock.json)", "Edit(**/skills-ledger.md)",
                "Edit(~/.local/share/skill-gate/**)", "Edit(~/.cache/skill-gate/**)",
                "Bash(npx skills add *)", "Bash(skills add *)",
                "Edit(~/.claude/plugins/**)",  # G4f owner decisions 2 and 3
                "Bash(claude plugin install *)", "Bash(claude plugin enable *)", "Bash(claude plugin update *)",
                "Bash(claude plugin marketplace add *)",
            ])
    return {
        "permissions": {
            "ask": ["Bash(skill-gate install *)", "Bash(skill-gate adopt *)", "Bash(skill-gate uninstall *)",
                    "Bash(skill-gate enable *)", "Bash(skill-gate try *)"],
            "deny": deny,
        },
        "hooks": {
            "PreToolUse": [{"matcher": "Bash|Write|Edit|MultiEdit|NotebookEdit", "hooks": [
                {"type": "command", "command": launcher, "args": ["hook", "claude-code", "pre-tool-use"],
                 "timeout": 30, "onFailure": "block"}]}],
            "SessionStart": [{"matcher": "startup|resume|clear|compact", "hooks": [
                {"type": "command", "command": launcher, "args": ["hook", "claude-code", "session-start"],
                 "timeout": 60}]}],
        },
    }


def _validate_shape(settings: dict, path: Path) -> None:
    def bad(what: str) -> GateError:
        return GateError(f"{path}: {what}")

    permissions = settings.get("permissions")
    if permissions is not None:
        if not isinstance(permissions, dict):
            raise bad("permissions must be an object")
        for key in ("ask", "deny", "allow"):
            if key in permissions and not isinstance(permissions[key], list):
                raise bad(f"permissions.{key} must be a list")
    hooks = settings.get("hooks")
    if hooks is not None:
        if not isinstance(hooks, dict):
            raise bad("hooks must be an object")
        for event in ("PreToolUse", "SessionStart"):
            if event in hooks and not isinstance(hooks[event], list):
                raise bad(f"hooks.{event} must be a list")


def _is_our_group(group) -> bool:
    """A hook group installed by skill-gate: a handler invoked as `<launcher> hook claude-code ...`."""
    if not isinstance(group, dict) or not isinstance(group.get("hooks"), list):
        return False
    for handler in group["hooks"]:
        if isinstance(handler, dict) and isinstance(handler.get("args"), list) and handler["args"][:2] == _HOOK_ARGS_PREFIX:
            return True
    return False


def _refuse_disabled_hooks(local: Path) -> None:
    """Review fix (Claude): settings.local.json wins over settings.json, so `disableAllHooks: true` there
    would switch the guard off while `enable` reports success."""
    if local.is_symlink():
        raise GateError(f"refusing to follow symlink: {local}")
    if not local.exists():
        return
    try:
        data = json.loads(local.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise GateError(f"cannot parse {local}: {exc}") from None
    if isinstance(data, dict) and data.get("disableAllHooks") is True:
        raise GateError(f"{local}: disableAllHooks is true, so the guard would never run; remove it first")


def _merge(project, launcher: str) -> tuple[Path, bool, dict, dict]:
    """Resolve the settings path, load and validate the existing file, merge the fragment.

    Returns (settings path, file existed, existing, merged).
    """
    project = Path(project)
    if not project.is_dir():
        raise GateError(f"project directory not found: {project}")
    project = project.resolve()
    claude_dir = project / ".claude"
    if claude_dir.is_symlink():
        raise GateError(f"refusing to follow symlink: {claude_dir}")
    settings = claude_dir / "settings.json"
    if settings.is_symlink():
        raise GateError(f"refusing to follow symlink: {settings}")
    _refuse_disabled_hooks(claude_dir / "settings.local.json")
    existed = settings.exists()
    if existed:
        try:
            existing = json.loads(settings.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise GateError(f"cannot parse {settings}: {exc}")
        if not isinstance(existing, dict):
            raise GateError(f"{settings}: top level must be a JSON object")
        _validate_shape(existing, settings)
        if existing.get("disableAllHooks") is True:
            raise GateError(f"{settings}: disableAllHooks is true, so the guard would never run; remove it first")
    else:
        existing = {}
    fragment = settings_fragment(launcher)
    merged = copy.deepcopy(existing)
    permissions = merged.setdefault("permissions", {})
    for key in ("ask", "deny"):
        rules = permissions.setdefault(key, [])
        for rule in fragment["permissions"][key]:
            if rule not in rules:
                rules.append(rule)
    hooks = merged.setdefault("hooks", {})
    for event in ("PreToolUse", "SessionStart"):
        hooks[event] = [g for g in hooks.setdefault(event, []) if not _is_our_group(g)] + copy.deepcopy(fragment["hooks"][event])
    return settings, existed, existing, merged


def preview(project, launcher: str) -> tuple[Path, dict]:
    """The settings path and the merged content, without writing anything."""
    settings, _, _, merged = _merge(project, launcher)
    return settings, merged


def enable(project, launcher: str, stamp: str) -> dict:
    """Merge the fragment into <project>/.claude/settings.json, backing up the previous file."""
    settings, existed, existing, merged = _merge(project, launcher)
    if existed and merged == existing:
        return {"path": str(settings), "changed": False, "backup": None}
    claude_dir = settings.parent
    claude_dir.mkdir(parents=True, exist_ok=True)
    backup = None
    if existed:
        backup = claude_dir / f"settings.json.skill-gate-{stamp}.bak"
        if backup.exists():
            raise GateError(f"backup already exists: {backup}")
        shutil.copy2(settings, backup)
    payload = json.dumps(merged, indent=2) + "\n"
    fd, tmp = tempfile.mkstemp(dir=claude_dir, prefix=".settings.json.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, settings)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    return {"path": str(settings), "changed": True, "backup": str(backup) if backup is not None else None}

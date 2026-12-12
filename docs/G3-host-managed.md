# Host-managed skill folders in `audit` (spec, found in a real session, 2026-12-12)

Finding (owner): the SessionStart audit warned about `~/.claude/skills/.trash` and `~/.claude/skills/synced`. Claude Code's own docs name
`~/.claude/skills/synced/` as the place for skills downloaded from claude.ai, so these folders are managed by the host app, not by skill-gate.

Rules (owner: do not silently ignore them, report them in a separate informational category, driven by a list in `policy/default.json`).
Updated at G3b (2026-12-12): entries are exact paths, as the owner wrote them, not folder names.

1. `policy/default.json` gets `"audit": {"host_managed": ["~/.claude/skills/.trash", "~/.claude/skills/synced"]}`.
2. A child is **host-managed** only if all hold: scope is `user`, its path equals `home / entry[2:]` for a listed entry (so it is a direct child of a
   user skill root), and it is a real directory (not a symlink). Anything else stays a normal `untracked` problem: a repository can contain
   `.claude/skills/synced`, `~/.agents/skills/synced` is not the host's folder, and a symlink named `synced` could point anywhere.
3. Host-managed entries are never problems: not in `problems`, no exit code 1, no warning wording. They are listed under `host_managed`
   with `{"scope", "name", "path", "entries"}` (`entries` = number of direct children, so growth is visible).
   They are **not** checked by skill-gate: the text says "host-managed, not gate-controlled", never "safe".
4. `gate.audit_report(scopes, rt, project) -> {"problems": [...], "host_managed": [...]}`; `gate.audit()` keeps returning only the problems.
   The list is read with `getattr(rt, "policy", None)`; a missing or malformed section exempts nothing.
5. CLI `skill-gate audit`: JSON `{"problems": [...], "host_managed": [...]}`; stderr one line per host-managed entry
   `skill-gate audit: host-managed (not gate-controlled) <scope> <name> <path> (<n> entries)`; exit 1 only for problems;
   `--quiet` prints nothing when there are no problems.
6. SessionStart hook: loads the runtime's own `policy/default.json` (fixed path, never from env or the project). Host-managed entries go to the
   owner only (`systemMessage`, block headed `skill-gate: host-managed skill folders (not gate-controlled):`), never to Claude
   (`additionalContext`). If the policy is missing or invalid: no exemptions (the folders appear as `untracked` problems), a one-line note
   "the policy could not be loaded" to the owner, exit 0, never "audit failed".
7. `validate_policy`: `audit` is a required top-level key with exactly `host_managed`: a list (max 20) of strings `~/<path>`, no empty, `.` or `..`
   segment, no `*`, `?`, `[`, `]`, backslash or NUL, no trailing slash.

## Who did what

- Part A (`gate.py`, `cli.py`): Mistral run g3-m11-a, Claude review fix. Committed in `a56bab5`.
- Part B (`policy.py`, `policy/default.json`, `claude_hook.py`) and the switch from names to paths in `gate.py`: Claude (G3b, security-critical
  exception, owner's instruction). Tests: `tests/test_audit_host_managed.py`, `tests/test_host_managed_hook_policy.py`.

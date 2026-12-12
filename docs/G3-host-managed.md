# Host-managed skill folders in `audit` (spec, found in a real session, 2026-12-12)

Finding (owner): the SessionStart audit warned about `~/.claude/skills/.trash` and `~/.claude/skills/synced`. Claude Code's own docs name
`~/.claude/skills/synced/` as the place for skills downloaded from claude.ai, so these folders are managed by the host app, not by skill-gate.

Rules (owner: do not silently ignore them, report them in a separate informational category, driven by a list in `policy/default.json`):

1. `policy/default.json` gets `"audit": {"host_managed": [".trash", "synced"]}`: names of direct children of a skill root.
2. A child is **host-managed** only if all hold: scope is `user`, it is a real directory (not a symlink), it sits directly under a skill root of
   that scope, and its name is in the list. Anything else stays a normal `untracked` problem. Reason: a repository can contain
   `.claude/skills/synced`, so project scope must never be exempt; a symlink named `synced` could point anywhere.
3. Host-managed entries are never problems: not in `problems`, no exit code 1, no warning wording. They are listed under `host_managed`
   with `{"scope", "name", "path", "entries"}` (`entries` = number of direct children, so growth is visible).
   They are **not** checked by skill-gate: the text says "host-managed, not gate-controlled", never "safe".
4. `gate.audit_report(scopes, rt, project) -> {"problems": [...], "host_managed": [...]}`; `gate.audit()` keeps returning only the problems.
   The list is read with `getattr(rt, "policy", None)`, so a runtime without a policy (the hook's) behaves as before.
5. CLI `skill-gate audit`: JSON `{"problems": [...], "host_managed": [...]}`; stderr one line per host-managed entry
   `skill-gate audit: host-managed (not gate-controlled) <scope> <name> <path> (<n> entries)`; exit 1 only for problems;
   `--quiet` prints nothing when there are no problems.
6. SessionStart hook: shows host-managed entries to the owner only (`systemMessage`, a separate block headed
   `skill-gate: host-managed skill folders (not gate-controlled):`), not to Claude (`additionalContext`), and never when there is nothing to show.
   The hook builds its runtime with the default policy. Problems keep their current output.
7. `validate_policy`: `audit` is a required top-level key with exactly `host_managed`: a list (max 20) of strings, each one path component
   (non-empty, no `/`, not `.` or `..`).

## Split of work

- Part A (Mistral, `gate.py` + `cli.py`): rules 2 to 5. Tests: `tests/test_audit_host_managed.py` (in the normal suite).
- Part B (**needs Opus**: `policy.py`, `claude_hook.py` and the policy file are the security-critical files): rules 1, 6, 7.
  Tests prepared in `tests/pending/test_host_managed_hook_policy.py` (not in the default `discover`, so the suite stays green); run with
  `~/.local/bin/python3.12 -m unittest tests.pending.test_host_managed_hook_policy`. Move the file to `tests/` when Part B lands.

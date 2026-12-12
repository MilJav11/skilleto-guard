# Handoff G2: enforcement for Claude Code

Branch `agent/20261212-093927`, base `0349579` (G1). Committed as "Add Claude Code enforcement (G2)" after the owner's OK.

Owner decisions at G2 approval: layout approved (hook in the package behind `skill-gate hook claude-code`, settings from `enable --dry-run`;
DESIGN sections 3 and 5 updated); install.sh tests allowed under the owner exception in CLAUDE.md (temporary HOME, local source, no network);
every Codex / Gemini CLI / OpenCode claim stays UNVERIFIED until Claude checks it. install.sh (M10) follows in G2b.

## Done

1. **Install-path symlink hole** (`skill_gate/gate.py`, Claude, review-fix size): install/uninstall refuse a symlink anywhere below the scope base
   (`.claude`, `.claude/skills`, the skill folder), a symlinked lock or ledger, and a symlinked backups folder. `tests/test_install_paths.py`
   (7 tests), mutation-checked.
2. **Facts first**: `docs/G2-host-capabilities.md`. Claude Code facts verified in the official docs' raw markdown (line numbers given);
   Codex CLI, Gemini CLI, OpenCode reported by a research agent from official docs, marked R, not re-checked.
3. **Hook** `skill_gate/claude_hook.py` (Claude wrote it: security-critical, DESIGN section 8; executor is forbidden to touch it):
   PreToolUse guard + SessionStart audit, fail closed (exit 2 on any error, `onFailure: "block"` in settings). `tests/test_claude_hook.py`
   (22 tests). 10 critical rules mutation-checked. Bypass probe: only `python3 -c` with a computed path and `base64 ... | sh` still pass
   (documented limit; `audit` catches the result).
4. **Settings + CLI** (M9, Mistral): `skill_gate/claude_settings.py`, `skill-gate enable claude-code [--project] [--dry-run]`,
   `skill-gate hook claude-code pre-tool-use|session-start`. `tests/test_claude_settings.py`, `tests/test_cli_g2.py` (hook through the real launcher).
5. DESIGN section 1: multi-tool, simplicity/token, credit goals (owner's text). `docs/G2-enforcement.md`: spec.

## Executor runs

| Run | Task | Exit | Tests | Claude change after review |
|---|---|---|---|---|
| g2-m9-a | claude_settings + CLI wiring | 0 | OK first run | refuse `enable` when `disableAllHooks` is true (settings.json or settings.local.json), +1 test |

1 run, passed its tests first time; 1 review fix (about 20 lines, tested, mutation-checked).

## Tests

`~/.local/bin/python3.12 -m unittest discover -s tests -t .` -> 188 tests OK, 15 skipped
(3 real SkillSpector, 12 `install.sh` tests behind `SKILL_GATE_TEST_INSTALL_SH=1`).

## Open

- Not verified live: no real Claude Code session has run the hook (would be a paid `claude -p` run). Unverified in docs: whether a hook `deny`
  applies in `bypassPermissions` (deny *rules* do), and whether Claude Code's own writes to `settings.local.json` ("don't ask again") are
  affected by the `Edit(**/.claude/settings.local.json)` deny rule.
- The hook command in project settings is an absolute path to the owner's runtime: a project shared with other people needs `enable` on each machine.
- `install` writes only `.claude/skills`; other tools are reported (UNVERIFIED) to read `.agents/skills`. Install targets per tool: later decision.

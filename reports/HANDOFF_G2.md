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

## G2b: install.sh (M10)

- `install.sh` rewritten by Mistral (run g2-m10-a: exit 0, its 12 tests passed on the first run). Runtime into
  `${XDG_DATA_HOME:-~/.local/share}/skill-gate/` (bin, skill_gate/*.py, policy, LICENSE + sha256 manifest), link `~/.local/bin/skill-gate`,
  upstream's check/update/force/backup logic kept, lock and ledger in the same folder never touched. No `| sh` anywhere; header documents
  download, read, then `sh install.sh`.
- Review fixes by Claude (about 12 lines, each with a test that failed first): with `SKILL_GATE_FORCE=1` a foreign `~/.local/bin/skill-gate`
  was moved to the backup but the new link was never created; `SKILL_GATE_UPDATE=check` said "not installed" for an older install.
- Pinning: the in-repo `install.sh` has `tag="unreleased"`, `commit=""` and refuses to download. A file cannot contain its own commit SHA,
  so the pinned installer is the copy attached to a release, with `tag` and `commit` filled in after tagging (download by commit SHA,
  stronger than a tag). Release step to define in G5. While the repo is private, codeload downloads fail anyway.
- Tests run under the owner exception: temporary HOME, `SKILL_GATE_SOURCE=<checkout>`, `curl`/`wget` replaced by stubs that log and fail;
  every run asserts no stub was called. 14 tests, OK.
- Not verified: the download path (`curl --proto =https`, tar extraction of the archive) has never run; macOS (`shasum`, BSD tools) untested.

**Rule breach (Claude):** before M10 replaced it, Claude ran `tests/test_install_sh.py` twice against the file that was still upstream's
`install.sh`. Contained: temporary HOME, local source, `curl` was the logging stub (every upstream download attempt went to the stub, none to the
network), no leftover temp dirs, real `~/.claude/skills` and `~/.local` unchanged (checked by listing and mtimes).

### Guard against running the wrong install.sh (owner request at G2b approval)

- `install.sh` line 2 is the marker `# skill-gate-fork-installer v1`. `tests/test_install_sh.py::require_fork_installer` runs before every
  `subprocess.run` and refuses (AssertionError, nothing started) unless: the file is exactly this repo's `install.sh`, the marker is an exact
  line within the first 5 lines, and the text does not mention `sgtkingo/Skilleto`. 9 guard tests (`ForkGuardTest`), each of the four checks
  mutation-checked, including a test that no `subprocess.run` of the script exists without the guard call above it.
- Review fixes in this round by Claude (tested, mutation-checked): the two `install.sh` bugs listed above and the marker; 25 lines of test code.

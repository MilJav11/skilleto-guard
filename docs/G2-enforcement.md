# G2: enforcement for Claude Code (spec)

Facts used here: `docs/G2-host-capabilities.md`. DESIGN sections 2, 5, 13.

## Layers (Claude Code)

| Layer | What it stops | Why it holds |
|---|---|---|
| `permissions.ask` rules for `skill-gate install|uninstall|enable|adopt|try` (adopt: G4e; try: G4f, owner decision) | the model approving its own install | ask rules prompt in every mode, even `bypassPermissions`, and a hook cannot override them |
| `permissions.deny` `Edit(...)` rules for skill folders and skill-gate state | Write/Edit/NotebookEdit and analyzable Bash redirects/`tee` into them | deny rules block in every mode and win over hooks |
| PreToolUse hook (`onFailure: "block"`) | Bash forms the rules cannot see: full paths, wrappers, `cp`/`mv`/`git clone`/`rm` into skill folders, `npx skills add` | runs on every Bash/file call; a crash blocks |
| SessionStart hook | anything that got past: `skill-gate audit` result shown to the owner and to Claude | read-only, never blocks the session |

Honest limit: a hook reads command text. `python3 -c` with a computed path, variables or `eval` can still write. `audit` catches it afterwards.

## Components

1. `skill_gate/claude_hook.py` (Claude writes it: security-critical, DESIGN section 8; protected from the executor).
   - `pre_tool_use(event, ctx) -> dict | None`: the JSON to print, or None (no opinion).
   - `session_start(event, ctx, audit_fn) -> dict | None`.
   - `main(argv, stdin, stdout, stderr, env) -> int`: any exception -> exit 2 with a reason (plus `onFailure: "block"` in settings).
2. `skill_gate/claude_settings.py` (executor): the settings fragment and `enable` (merge into `<project>/.claude/settings.json`).
3. CLI (executor): `skill-gate enable claude-code [--project DIR] [--dry-run]`, `skill-gate hook claude-code pre-tool-use|session-start`.
4. `install.sh` (executor): runtime into `~/.local/share/skill-gate/`, `~/.local/bin/skill-gate` link, pinned commit, upstream manifest/backup logic.

## Protected paths (hook and deny rules)

- Skill folders at any depth: `.claude/skills`, `.agents/skills`, `.gemini/skills`, `.opencode/skills`, `.codex/skills`; and `~/.config/opencode/skills`.
- Claude settings: `.claude/settings.json`, `.claude/settings.local.json` (any depth, includes `~/.claude/settings.json`).
- skill-gate state: `skill-gate.lock.json`, `skills-ledger.md` (any depth), the runtime/data dir and the cache dir.
- Claude Code plugins (G4f): any `.claude/plugins` (so `~/.claude/plugins`) and `CLAUDE_CODE_PLUGIN_CACHE_DIR`; deny rule
  `Edit(~/.claude/plugins/**)`. A SKILL.md written there would load as a plugin skill without the gate.

## Hook decisions (PreToolUse)

File tools (`Write`, `Edit`, `MultiEdit`, `NotebookEdit`): target from `file_path` / `notebook_path` (relative -> joined to `cwd`);
checked as written and with symlinks resolved. Protected -> deny. Missing target -> deny.

Bash, in this order:
1. Mentions skill-gate (`skill-gate`, `skill_gate`, any path to it) with a token `install`, `uninstall`, `enable`, `adopt` (G4e) or `try` (G4f):
   canonical form (one plain command, argv[0] exactly `skill-gate`, no `; & | && ||`, no redirect, no `$(`/backticks, no newline,
   no `$` anywhere in any quoting (G4e E1), `--override` rules of G4d R5) -> **ask**;
   anything else -> **deny** ("run it as one plain `skill-gate ...` command so Claude Code asks the owner").
2. A skills-CLI write (`skills add|install|update|remove`, also through `npx`, `bunx`, `pnpx`, `pnpm dlx`, `yarn dlx`, `bun x`) -> deny.
   G4f: `claude plugin install|enable|update` and `claude plugin marketplace add` (also `plugins`, `claude-code`, any path or letter case,
   inside `sh -c '...'`, a commit message quoting it) -> deny; also `Bash(claude plugin install|enable|update|marketplace add *)` in
   `permissions.deny`. `/plugin` typed by the owner and the owner's own shell are not affected.
3. Mentions a protected path (text match, also a `.claude`/`.agents`/... folder together with the word `skills` or `settings`):
   allowed only if every subcommand is read-only (`ls cat head tail wc stat du grep egrep fgrep diff cmp sha256sum sha1sum md5sum
   realpath readlink pwd cd echo test [`, `rg` without `--pre`, (`tree -o` and `file -C` write, so they are not listed), `find` without `-delete -exec -execdir -ok -okdir -fprint -fprint0 -fprintf -fls`,
   `skill-gate check|list|audit`), no redirect, no substitution; otherwise deny. If the command contains `$` or a backtick, the
   reason adds how to read instead: write each path out literally, or use the Read tool (G4f F4c; the decision stays deny).
4. Otherwise no opinion.
Unparseable command text (shlex error) counts as not read-only. Text checks are case-insensitive and also run on the dequoted tokens
(`.cl""aude/skills`); a glob right below a tool folder (`.claude/sk*`) counts as a protected mention; a launcher path ending in `/skill-gate`
is protected (a planted fake `skill-gate` would receive the owner's approval). Any text mention of skill-gate plus `install`/`uninstall`/`enable`
counts as an invocation (wrappers like `sh -c '...'` hide it in one token), so a commit message quoting it is denied too. Since G4f the
word `try` counts as well, so `skill-gate check owner/repo --skill try` is denied (known fail-closed cost).

## SessionStart

Runs audit for scopes project and user (project = `CLAUDE_PROJECT_DIR`, else `cwd`). Problems -> `systemMessage` for the owner and
`additionalContext` for Claude, one line per problem, capped. Audit error -> a warning, never exit 2. Clean -> no output.
Host-managed folders (G3b) and plugin skills (G4f F4a: `<plugins root>/cache/<marketplace>/<plugin>/<version>/skills/*/SKILL.md`,
root `~/.claude/plugins` or `CLAUDE_CODE_PLUGIN_CACHE_DIR`) go to the owner only, as information "not gate-controlled".
An owner-typed `/plugin` install is not a tool call and Claude Code documents no hook event for it, so plugin skills are
listed, never checked. A `claude plugin install|enable|update|marketplace add` that Claude runs through Bash is denied (rule 2).
Plugins under `<plugins root>/synced/<id>/<plugin>/skills/` (an organization plugin on the owner's machine; layout not in the
official docs) are listed too, marked "layout not documented".

## Executor tasks

- M9 `claude_settings.py` + CLI wiring (`enable`, `hook`). Tests: `tests/test_claude_settings.py`, `tests/test_cli_g2.py`.
- M10 `install.sh`. Tests: `tests/test_install_sh.py` (runs the fork's own install.sh with `SKILL_GATE_SOURCE=<checkout>` and a temporary HOME; no network).

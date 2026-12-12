# Host capabilities for skill-gate adapters (G2, 2026-12-12)

Purpose: the facts each per-tool adapter is built on (DESIGN section 1, multi-tool goal). Nothing here is assumed.

Verification levels:
- **V** verified by Claude in the official docs' raw markdown (downloaded `https://code.claude.com/docs/en/{hooks,permissions,permission-modes,settings,skills}.md`, line numbers below).
- **UNVERIFIED** not checked by Claude against the official docs. Owner rule (G2 approval): every Codex CLI, Gemini CLI and OpenCode claim stays
  UNVERIFIED until Claude checks it; no adapter is designed on an UNVERIFIED claim. Those rows were collected by a research subagent from the
  URLs given; treat them as leads, not facts.
- **U** the docs do not say it.

## Claude Code (local version 2.1.346) — adapter in v0.1

| Fact | Level | Source |
|---|---|---|
| PreToolUse stdin: `tool_name`, `tool_input`, `cwd`, `permission_mode`, `hook_event_name`, ... Bash `tool_input.command`; Write/Edit `file_path`. | V | hooks.md 786 ff. |
| Exit 2 blocks and stderr goes to Claude; JSON `hookSpecificOutput.permissionDecision` = allow / deny / ask / defer. Precedence deny > defer > ask > allow. | V | hooks.md 2120-2135 |
| **A failing or timed-out hook lets the action through** unless the handler sets `"onFailure": "block"` (v2.1.295+). | V | hooks.md "Block the action when a hook fails" |
| Deny and ask rules are evaluated regardless of what a PreToolUse hook returns. | V | permissions.md 679 |
| Deny rules block in every mode, including `bypassPermissions`; tools matched by an explicit ask rule prompt in every mode. | V | permission-modes.md 38, 44 |
| `Bash(x *)` rules do not match full paths (`/usr/bin/x`) or wrappers (`sh -c`); compound commands are split, ask/deny apply to each part. | V | permissions.md 242 ff. |
| `Edit` deny rules also cover Bash output redirects and `tee` targets of commands Claude Code can analyze. | V | permissions.md "Redirections" |
| Path rule anchors: `//abs`, `~/home`, `/relative-to-settings`, `path` relative to cwd; gitignore syntax. | V | permissions.md 409-416 |
| `~` and relative paths are expanded before hooks see file-tool paths. | V | hooks.md 1922 |
| SessionStart: plain stdout or `additionalContext` reaches Claude; `systemMessage` is shown to the user; exit 2 does not stop the session. | V | hooks.md 867, 1094, 1111, 1144 ff. |
| Skill folders: managed dir, `~/.claude/skills`, project `.claude/skills`, nested `<subdir>/.claude/skills`, `--add-dir`; `~/.claude/skills/synced` for claude.ai skills. `.agents/skills` is not mentioned. | V | skills.md 171-182 |
| Workspace trust is checked before any hook from a settings file runs. | V | hooks.md 4500-4502 |
| Whether a hook `deny` still applies in `bypassPermissions`; whether the `Edit(**/.claude/settings.local.json)` deny rule affects Claude Code's own writes to that file (settings.md 85). | U | — |

## OpenAI Codex CLI (version UNVERIFIED) — CLI only in v0.1

| Fact | Level | Source |
|---|---|---|
| Skills: `$CWD/.agents/skills` up to repo root, `~/.agents/skills`, `/etc/codex/skills`; symlinks followed. `.codex/skills` not documented. | UNVERIFIED | learn.chatgpt.com/docs/build-skills |
| Hooks: `PreToolUse`, `SessionStart`, ... in `hooks.json` or `config.toml [hooks]`; block = exit 2 or `permissionDecision: "deny"`; **no `ask`**; covers shell, apply_patch, MCP. | UNVERIFIED | learn.chatgpt.com/docs/hooks |
| Approval rules: `prefix_rule(pattern=[...], decision="prompt")` in `.codex/rules/` (experimental). | UNVERIFIED | learn.chatgpt.com/docs/agent-configuration/rules |
| Sandbox: workspace-write keeps `.agents` and `.codex` read-only (permission profiles, beta). | UNVERIFIED | learn.chatgpt.com/docs/sandboxing |

## Google Gemini CLI (version UNVERIFIED) — CLI only in v0.1

| Fact | Level | Source |
|---|---|---|
| Skills: `~/.gemini/skills`, `~/.agents/skills`, workspace `.gemini/skills`, `.agents/skills`. | UNVERIFIED | geminicli.com/docs/cli/skills/ |
| Hooks: `BeforeTool`, `SessionStart`; block = exit 2 or `{"decision":"deny"}`; no `ask`. | UNVERIFIED | geminicli.com/docs/hooks/reference/ |
| Policy `decision="ask_user"` in `~/.gemini/policies/*.toml`; workspace tier marked non-functional. | UNVERIFIED | geminicli.com/docs/reference/policy-engine/ |
| Docs banner: free-tier users moved to Antigravity CLI (2026-06-18). Owner rule: no `agy`. | UNVERIFIED | geminicli.com |

## OpenCode (version UNVERIFIED) — CLI only in v0.1

| Fact | Level | Source |
|---|---|---|
| Skills: `~/.config/opencode/skills`, `~/.claude/skills`, `~/.agents/skills`, project `.opencode/skills`, `.claude/skills`, `.agents/skills` up to filesystem root. | UNVERIFIED | opencode.ai/docs/skills/ |
| Hooks only via JS/TS plugins (`execute.before`); how a plugin blocks a call is not documented. | UNVERIFIED | opencode.ai/docs/plugins/ |
| Permissions: `{"action":"shell","resource":"git push *","effect":"ask"}`, last match wins; `edit` rules do not cover shell writes. | UNVERIFIED | opencode.ai/docs/permissions/ |

## Consequences for skill-gate

1. Other tools are reported (UNVERIFIED) to read `.agents/skills` and their own folders. Protecting more folders costs nothing and fails closed,
   so the Claude Code adapter protects all of them, not only `.claude/skills`:
   `.claude/skills`, `.agents/skills`, `.gemini/skills`, `.opencode/skills`, `.codex/skills` (any depth) and `~/.config/opencode/skills`.
2. `skill-gate install` writes only `.claude/skills` in v0.1. Install targets for other tools (`--target agents`) are a later decision.
3. No adapter for Codex, Gemini CLI or OpenCode is designed until Claude has verified their rows against the official docs (owner rule).

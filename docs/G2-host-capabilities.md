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

## G5a check of the Codex CLI, Gemini CLI and OpenCode rows (2026-12-14)

Each row below was checked against the tool's official documentation on 2026-12-14, by reading the pages only (no install,
no CLI run). A reading subagent fetched the pages first; then Claude downloaded the same pages as raw data (`curl`, into a
scratch folder, nothing run) and found every quoted sentence below in the page text (`grep`-style exact match after
stripping HTML tags), except where a row says otherwise. Levels:
**VERIFIED** (the page says it; URL, section, quote), **CONTRADICTED** (the page says something else), **NOT FOUND** (the
page does not say it). A row is split where its parts got different results. Page text is data; nothing was run.

## OpenAI Codex CLI — CLI only in v0.1

Docs version: no page states the CLI version it describes. The only version on the pages read: "until every client runs
Codex 0.138.0 or later" (permissions page, about permission profiles). No "last updated" date. The developers.openai.com
URLs now redirect (308) to learn.chatgpt.com; the `.md` variants of the pages were read.

| Claim (G2) | Level | Source and quote |
|---|---|---|
| Skills: `$CWD/.agents/skills` and every parent up to the repo root | VERIFIED | learn.chatgpt.com/docs/build-skills.md, "Where Codex loads local skills": "Codex scans `.agents/skills` in every directory from your current working directory up to the repository root." |
| Skills: `~/.agents/skills` (USER), `/etc/codex/skills` (ADMIN) | VERIFIED | same section, table rows `$HOME/.agents/skills` ("Any skills checked into the user's personal folder.") and `/etc/codex/skills` ("Any skills checked into the machine or container in a shared, system location.") |
| Skills: symlinked skill folders are followed | VERIFIED | same section: "Codex supports symlinked skill folders and follows the symlink target when scanning these locations." |
| `.codex/skills` is not a documented skill folder | NOT FOUND (as before) | the page names `.codex/` only for `.codex/config.toml` |
| Hooks: `PreToolUse`, `SessionStart` events | VERIFIED | learn.chatgpt.com/docs/hooks.md, event table and "### SessionStart" |
| Hooks: `hooks.json` or inline `[hooks]` in `config.toml` | VERIFIED | "Where Codex looks for hooks": "you can also declare hooks inline under `[hooks]` in `config.toml`." Locations `/etc/codex/hooks.json`, `$CODEX_HOME/hooks.json`, `.codex/hooks.json` (trusted project only: "loads hooks only from trusted project layers.") |
| Hooks: block with exit 2 or `permissionDecision: "deny"` | VERIFIED | "### PreToolUse": "You can also use exit code `2` and write the blocking reason to `stderr`." and "To deny a supported tool call, return this hook-specific shape:" with `"permissionDecision": "deny"` |
| Hooks: no `ask` | VERIFIED (nuance) | "### PreToolUse": "`permissionDecision: \"ask\"`, legacy `decision: \"approve\"`, ... are parsed but not supported yet." Codex then "marks the hook run as failed, reports the error, and continues the tool call." So a hook `ask` **fails open**. |
| Hooks: PreToolUse covers shell, apply_patch, MCP | VERIFIED | "Tool coverage": shell "Match as `Bash`", `apply_patch` "Match as `apply_patch`, `Edit`, or `Write`", MCP "Match the MCP tool name". Hosted tools (`WebSearch`) are not covered. Also: "A `PreToolUse` error, timeout, or malformed response can let the tool run." |
| Rules: `prefix_rule(pattern=[...], decision="prompt")` in `.codex/rules/`, experimental | VERIFIED | learn.chatgpt.com/docs/agent-configuration/rules: "Rules are experimental and may change."; "`prompt`: Prompt before each matching invocation."; "Project-local rules under `<repo>/.codex/rules/` load only when the project `.codex/` layer is trusted." Default decision is allow; most restrictive match wins ("`forbidden` > `prompt` > `allow`"). |
| Sandbox: legacy `workspace-write` keeps `.agents` and `.codex` read-only | NOT FOUND | learn.chatgpt.com/docs/sandboxing.md never names `.agents` or `.codex`; "`workspace-write`: The agent can read files, edit within the workspace, and run routine local commands inside that boundary." |
| Sandbox: permission profiles that extend `:workspace` keep `.agents` and `.codex` read-only; profiles are beta | VERIFIED (only that scope) | learn.chatgpt.com/docs/permissions.md: "Beta. Permission profiles are under active development and may change."; "Extend a profile": "keeps the workspace root's `.git`, `.agents`, `.codex`, and `.aws` paths read-only" ... "unless you explicitly override those rules." Profiles and `sandbox_mode` are exclusive: "Configure either `default_permissions` and `[permissions]`, or `sandbox_mode` / `sandbox_workspace_write`, but not both." |

## Google Gemini CLI — CLI only in v0.1

Docs version: no page states a Gemini CLI version. "Last updated": skills page Apr 30, 2026; hooks reference Dec 9, 2026;
policy engine Nov 18, 2026.

| Claim (G2) | Level | Source and quote |
|---|---|---|
| Skills: `~/.gemini/skills`, `~/.agents/skills`, workspace `.gemini/skills`, `.agents/skills` | VERIFIED | geminicli.com/docs/cli/skills/, "Discovery tiers": "User skills: Located in `~/.gemini/skills/` or the `~/.agents/skills/` alias." and "Workspace skills: Located in `.gemini/skills/` or the `.agents/skills/` alias." (`.agents/skills/` takes precedence within a tier) |
| Hooks: `BeforeTool`, `SessionStart` | VERIFIED | geminicli.com/docs/hooks/reference/, sections "BeforeTool" and "SessionStart". SessionStart is "**Advisory only**: `continue` and `decision` fields are **ignored**. Startup is never blocked." |
| Hooks: block with exit 2 or `{"decision":"deny"}` | VERIFIED | "Global hook mechanics": "`2`: System Block. The action is blocked; `stderr` is used as the rejection reason."; BeforeTool `decision`: "Set to `\"deny\"` (or `\"block\"`) to prevent the tool from executing." |
| Hooks: no `ask` | NOT FOUND | the page lists only allow, deny and block as hook decisions and never mentions `ask`; it does not say in words that there is no `ask` |
| Policy: `decision = "ask_user"`, user policies in `~/.gemini/policies/*.toml` | VERIFIED | geminicli.com/docs/reference/policy-engine/, "Decisions": "`ask_user`: The user is prompted to approve or deny the tool call."; "Policy locations": `~/.gemini/policies/*.toml` |
| Policy: workspace tier non-functional | VERIFIED | "Priority system and tiers": "The **Workspace** tier (project-level policies) is currently non-functional. Defining policies in a workspace's `.gemini/policies` directory will not have any effect." (issue #18186) |
| Banner: free tier moved to Antigravity CLI on 2026-06-18 | VERIFIED (wording) | docs banner: "Unpaid tier and Google One users: Gemini CLI was replaced by Antigravity CLI on June 18th, 2026." Home page: "Gemini CLI is being replaced by Antigravity." Owner rule unchanged: no `agy`. |

## OpenCode — CLI only in v0.1

Docs version: no page states the version it describes. The plugin server page says "The V1 object form is supported in
OpenCode 1.18.29." No "last updated" date. The docs describe "V1" and "V2" configuration.

| Claim (G2) | Level | Source and quote |
|---|---|---|
| Skills: `~/.config/opencode/skills`, `~/.claude/skills`, `~/.agents/skills`, `.opencode/skills`, `.claude/skills`, `.agents/skills`, up to the filesystem root | VERIFIED | opencode.ai/docs/skills/, "Discovery" table; "OpenCode searches from the current directory to the filesystem root and includes matching directories at every level." (filesystem root, not git root) |
| Hooks only via JS/TS plugins | NOT FOUND | opencode.ai/docs/plugins/: "Create plugins that add tools, hooks, integrations, commands, agents, and other behavior." No page says hooks exist only there; all examples are TS/JS. |
| Plugin tool hook `execute.before` | VERIFIED | opencode.ai/docs/build/plugins/server/, "Hooks" > "Tools": "Hooks intercept live operations." and "Inspect or replace tool input before execution." with `ctx.tool.hook("execute.before", ...)`; `interface ToolHooks { "execute.before": ...; "execute.after": ... }`. The V1 form is `"tool.execute.before"`. |
| How a plugin hook blocks or cancels a tool call | NOT FOUND | the Tools hook text says only "Inspect or replace tool input before execution."; no sentence says a hook can deny a call (a throwing hook is described only for notifications). The page's permission API (`ctx.permission`) blocks a plugin's own tool: "Any deny blocks the action; otherwise any ask prompts." |
| Permissions shape `{"action":"shell","resource":"git push *","effect":"ask"}` | VERIFIED (shape) | opencode.ai/docs/permissions/, "Configure": rules in a `permissions` array, e.g. `{ "action": "shell", "resource": "git push *", "effect": "deny" }`; "In V2, use `permissions`, `shell`, and `subagent` instead of `permission`, `bash`, and `task`." No match: default `ask`. |
| Permissions: last match wins | VERIFIED | "Configure": "The last matching rule wins, so the specific exceptions follow the broad rule." |
| `edit` rules do not cover shell writes | NOT FOUND (neither way) | "Actions": `edit` resource is "Target path for `edit`, `write`, and `patch`"; "Directories": "`shell` runs with the host user's filesystem, process, and network authority." Shell is its own action; nothing says `edit` rules govern shell writes. |

### What this changes (DESIGN section 5 wording approved by the owner on 2026-12-14 and applied)

- No row was CONTRADICTED. Everything the Claude Code adapter relies on for the other tools (the skill folders it protects,
  consequence 1 below) is now VERIFIED for all three tools.
- New facts that matter for a later adapter:
  - Codex documents a hook `ask` as parsed but unsupported, and such a hook run fails open; a `PreToolUse` error can also
    let the tool run. A human prompt would have to come from Codex rules (`decision="prompt"`, experimental).
  - Gemini lists only allow, deny and block for hooks. A human prompt would have to come from a policy `ask_user` in the
    user tier, because the workspace tier is disabled.
  - OpenCode: how a plugin hook blocks a call is not documented; its permission rules have `ask`.
- Proposed DESIGN section 5 wording ("Codex, Gemini CLI, OpenCode"): "SKILL.md and `skill-gate` work there, but host
  enforcement (hooks, permission prompt) exists only for Claude Code in v0.1. The other tools' skill folders and hook
  models were checked against their official docs on 2026-12-14 (`docs/G2-host-capabilities.md`); none of them documents
  a working hook-level `ask` (Codex: parsed but unsupported; Gemini: not listed; OpenCode: hook blocking not documented),
  so an adapter there would rely on their rule, policy or permission engines. Document it."

## Consequences for skill-gate

1. Other tools read `.agents/skills` and their own folders (VERIFIED in G5a, 2026-12-14; `.codex/skills` is not a documented folder). Protecting more folders costs nothing and fails closed,
   so the Claude Code adapter protects all of them, not only `.claude/skills`:
   `.claude/skills`, `.agents/skills`, `.gemini/skills`, `.opencode/skills`, `.codex/skills` (any depth) and `~/.config/opencode/skills`.
2. `skill-gate install` writes only `.claude/skills` in v0.1. Install targets for other tools (`--target agents`) are a later decision.
3. No adapter for Codex, Gemini CLI or OpenCode is designed until Claude has verified their rows against the official docs (owner rule).
   G5a checked the rows (above); the rows marked NOT FOUND stay unusable for an adapter.

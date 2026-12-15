# v0.1.0 release and final live test (2026-12-15)

The owner ran every command and pasted the output. Claude gave the commands and checked the results. Nothing was tuned
away. Steps follow `docs/G5c-live-test.md` (L1 to L6), shortened as agreed (L7 `audit` dropped: covered by the test suite).

## What was published

| Item | Value |
|---|---|
| Release commit R | `44f3e7e4c8e07b68ddcafb6d9858b0c8d4e85d51` (the code that `install.sh` downloads) |
| Pin commit P | `b4a4e31485735c3b5f72a0064c517e474a6e0bb5` (changes only `install.sh`: `tag="v0.1.0"`, `commit=<R>`) |
| `main` on origin | P (fast-forward from `ca452de`) |
| Tag | `v0.1.0`, annotated, tag object `fb76be4`, points at P |
| Refs on origin at publication | `main` and `v0.1.0` only (the owner deleted the `agent/...` branch before going public) |
| Release assets | `install.sh` (sha256 `cd162bcec4d6a4018207f9afb64283d52000abef2a74eedfed3da778edd29628`, 258 lines), `SHA256SUMS` (77 bytes) |
| Release notes | shortened by the owner; they credit sgtkingo/Skilleto |

`install.sh` never checks that the `tag` variable resolves to anything: it downloads `commit` from codeload and nothing
else. The tag sits on P because the asset is built with `git show v0.1.0:install.sh`, and only P carries the pin.

**Pre-publication scan** (history of all local refs, 75 commits, a superset of what origin holds): 0 hits for private
keys, `sk-` keys, GitHub, AWS, Google and Slack tokens, bearer headers and Mistral or Vibe keys; no `.env`, key or
credential file names. Details are in the conversation, not repeated here. Personal data that is public: the owner's
GitHub noreply address, the upstream author's commit e-mail (all in `upstream/main`), the name `Miloš`, the OS user name
in one HANDOFF sentence. Not checked: every hit of the plain words "token" or "secret" one by one, and binary blobs.

## R6: download test on a clean temporary HOME

- Both files were downloaded from the public release URL with `curl`. `sha256sum -c SHA256SUMS` printed `install.sh: OK`.
- `install.sh` ran with `HOME=<new mktemp -d>` and `XDG_*`, `SKILL_GATE_*` cleared. It installed the runtime, linked the
  command, installed the default radar list (192 bytes) and printed the PATH note.
- The runtime equals `git archive 44f3e7e` for `bin/skill-gate`, `policy/default.json`, `LICENSE` and `skill_gate/*.py`
  (`SAME`). `skill-gate --help` runs from the temporary HOME. The owner's real runtime and config folders were untouched.

## R7: live test with the released runtime (temporary HOME, throwaway project in `/tmp`)

| Step | Result |
|---|---|
| A. `enable claude-code` | exit 0, no backup (new file). Both hook commands point at the temporary runtime. |
| B. `check` of `vercel-labs/agent-skills@18e8440 --skill react-best-practices`, run by the agent in Claude Code | BLOCK, exit 20, overridable. Tree hash `6949df6f…0d55` (same as the calibration). 1 blocking finding, `skillspector.AE1` HIGH at `SKILL.md:149`, and 6 other findings (`structure.name_mismatch`, `scanner.partial`, `skillspector.OH1` HIGH x2, `skillspector.RP1` MEDIUM x2). No permission prompt for `check` (only `install` is an ask rule). |
| B. `install ... --override "live test, findings read by the owner"` through Claude Code | A permission prompt appeared even with auto mode on; the owner chose Yes once. Result: `installed react-best-practices (BLOCK, owner override)`, verdict BLOCK kept, override recorded with rule `skillspector.AE1`, the reason and the user, backup null. |
| C. `adopt` of a hand-made `live-note`, then `uninstall` | adopt: PASS, exit 0. uninstall: exit 0, "the folder was moved to .../backups/live-note-20261215T093422Z (not deleted)", `restored_backup` false. The skills folder then held only `react-best-practices`. |
| D. `try mattpocock/skills@8497ce4 --skill grill-me --path skills/productivity/grill-me` | PASS, exit 0, new project `/tmp/skill-try-<random>` with enforcement settings, lock and ledger. The throwaway project and the temporary HOME were unchanged. The try folder was removed afterwards. |
| E. `radar`, no flags | exit 0. It found the list in the temporary HOME's config folder. 4 repos read, 5 cards (all new), 12 of 20 API calls, 5 of 5 checks, rate limit left 48, no stop reason. Verdicts: PASS `academy-guide`, REVIEW `brainstorming` and `ask-matt`, BLOCK `composition-patterns` and `algorithmic-art`. The folder holds `sources.json`, `seen.json` and `radar-2026-12-15.md` (header "Nothing was installed … never safe", 5 cards with top findings, Repositories and Budget sections). |
| F. README "Uninstall skill-gate" order | Hooks and permissions removed from `settings.json` first (before: `hooks`, `permissions`; after: `{}`), then the link and runtime removed. Claude Code without the runtime: Bash, Write and Edit all worked, no hook error, no prompt. The skill folder was kept. |

Expected decisions (`docs/G5c-live-test.md`) matched in every step. The one wrong prediction was Claude's, not the gate's:
Claude named `PE3` as the blocker of `react-best-practices` (mixed up with `remotion-best-practices`); the calibration
(HANDOFF_G4, "AE1 HIGH restates an allowlisted partial scan and is the only blocker") and the run both say `AE1`.

### Why the override was allowed although `scanner.partial` is present (code, not memory)

- `scanner_map.py:77` maps AE1 to `obfuscation`; `policy/default.json` lists `obfuscation` in `high_in_categories`, so a HIGH is
  blocking (`policy.py:205`).
- `policy.py:252` allows an override for a SkillSpector rule whose category is not in `_NOT_OVERRIDABLE_CATEGORIES`
  (`policy.py:67`: the floor categories plus `scanner_partial` and `structure`). `obfuscation` is not in it.
- `scanner.partial` is MEDIUM (`scanners.py:384`). It is not blocking, and `override_blockers` only looks at blocking
  findings (`policy.py:266`). The partial reasons here (`static_parse_limit`, `reference_missing`) are in
  `PARTIAL_ALLOWED_REASONS` (`scanners.py:41`). A partial scan with any other reason is a scanner error: it blocks and
  cannot be overridden.
- So this matches the owner's calibration decision. It is not a policy bug. The README sentence is the imprecise part.

## Notes for the record

- **Prompt text.** The prompt did not show the hook's reason ("skill-gate install --override accepts a skill the gate rated
  BLOCK: the owner must approve it …"). It showed Claude Code's rule message: "Install the skill with the owner's override.
  Rule `Bash(skill-gate install *)` from shared project settings overrides auto mode. Do you want to proceed? 1. Yes 2. No".
  The `ask` rule did its job, including over auto mode. Why Claude Code showed its own text instead of the hook's reason was
  not investigated.
- **The token** used for `install` came from a second `check` run by Claude (same commit, same tree hash). It was accepted.
- **Real runtime.** The owner's own `~/.local/share/skill-gate` is older than `44f3e7e`: `claude_hook.py`, `cli.py` and
  `rules.py` differ (the other managed files are equal). It was not part of this test. Update procedure: see the handoff.

## Not verified

- The README claim that deleting the runtime before the hooks can stop the agent's Bash, Write and Edit calls. The optional
  wrong-order test was skipped by the owner's decision.
- macOS. `shasum -a 256 -c` and the other macOS forms were never run.
- Why Claude Code showed its own prompt text (see above).
- `--deep` and the Cisco scanner: out of v0.1.

## Backlog for v0.1.1 (nothing changed now)

1. `README.md:137` and `README.sk.md:138` say that "scanner errors or partial scans" can never be overridden. Precise
   wording: "scanner errors and partial scans outside a short allow-list". An allowed partial scan reaches the owner as
   `scanner.partial` (REVIEW) and, through AE1, can lead to an overridable BLOCK.
2. `install.sh` header, line 6: "the only path writing into skill folders" is stronger than the README ("the supported
   path"). Align it. The change touches the pinned file, so it needs a new commit and, for the release asset, a new tag.
3. Optionally record the observed permission prompt text in `docs/G2-enforcement.md`.
4. Optionally run the wrong-order uninstall test once and keep or soften the README sentence accordingly.

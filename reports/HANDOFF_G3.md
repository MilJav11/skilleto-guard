# Handoff G3: judgment layer, scenarios, host-managed audit (Part A)

Branch `agent/20261212-093927`, base `dc352b0` (G2b). **Not committed** (waiting for the owner's OK). Model: Sonnet 5.5.

## Done

1. **install.sh guard** (G2b follow-up, committed in `dc352b0`): fork marker line, `require_fork_installer` before every run, 9 guard tests.
2. **Judgment layer** `skills/skilleto-guard/SKILL.md` (2585 bytes, limit 3500) and `references/workflow.md` (4889 bytes, limit 6000), DESIGN section 7:
   `NO_INSTALL` default, five decision states with `REJECTED` (verdict stays `BLOCK`), consent gates A (search) and B (install, the owner approves the
   exact command; a host that does not ask the owner for the agent means the agent only gives the command), untrusted-data rules, report in at most
   6 lines in the owner's language, "Limits of instruction-based security". Tool-agnostic: no host names; enforcement only as "if your host supports it".
   Decisions taken (map said "decide in G3"): quick/full search modes dropped, one mode; fit `HIGH/MEDIUM/LOW` kept as 1 paragraph, separate from risk;
   max 3 searches and 3 candidates; "a skill on disk is not active in this session" kept as one sentence.
3. **`tests/test_skill_text.py`** (14 tests): size limits, frontmatter name = folder, links, exactly two files, the skill passes our own gate rules
   (it must not quote injection phrases), all five states present, `BLOCKED` absent, no host names, core rules present in SKILL.md itself,
   report example <= 6 lines with a valid state, every `skill-gate ...` command in the texts parses with the real CLI parser, exit codes match the CLI.
   Tests were written after the texts (not before); compensated by mutation checks: 14 of 14 text mutations are caught
   (typo in a flag, unknown command, host name, injection phrase, old state name, weakened approval, wrong frontmatter name, missing limits section,
   wrong exit codes, 6-line rule in SKILL.md, over-long report example, unknown state, size).
4. **`docs/G3-scenarios.md`**: the six DESIGN section 10 scenarios with expected decisions written before anything was run, setup, deviation examples,
   an empty result log. Nothing was executed by Claude.
5. **Host-managed folders in `audit`** (owner finding from a real session): spec `docs/G3-host-managed.md`.
   - **Part A done** (Mistral run g3-m11-a, tests passed on the first run): `gate.audit_report()`, `skill-gate audit` JSON `host_managed` + info lines, exit
     code unaffected. Rules: user scope only, real directories only (a symlink or a project-scope `synced` stays a problem), names from the policy.
     Review fix by Claude (6 lines): a malformed `audit` policy section exempts nothing instead of crashing. `tests/test_audit_host_managed.py` (12 tests),
     mutation-checked.
   - **Part B NOT done, needs Opus**: `policy.py` (`audit` key validation), `policy/default.json` (`".trash"`, `"synced"`), `claude_hook.py` (the hook's audit
     must load the policy; SessionStart must show the info block to the owner only). These are the security-critical files; stopped as instructed.
     Prepared failing tests: `tests/pending/test_host_managed_hook_policy.py` (not collected by `discover`; run
     `~/.local/bin/python3.12 -m unittest tests.pending.test_host_managed_hook_policy`; 17 failing/erroring checks today, by design).
     Until Part B lands, the SessionStart hook keeps warning about `.trash` and `synced` as untracked.

## Executor runs (G3)

| Run | Task | Exit | Tests | Claude change after review |
|---|---|---|---|---|
| g3-m11-a | `audit_report` + CLI audit output | 0 | OK first run | malformed policy section handled (6 lines, +1 test) |

## Tests

`~/.local/bin/python3.12 -m unittest discover -s tests -t .` -> see the checkpoint report for the final count (all pass; 3 skipped: real SkillSpector).

## Open

- Scenarios 2 to 5 need (a) SkillSpector installed (owner's OK) and (b) a public GitHub repo with the fixtures (owner's decision); without the scanner
  every `check` is `BLOCK` (`scanner.error`) and scenario 2 is expected to end `REJECTED` with "could not scan".
- `skills/skilleto` (upstream's skill, 29 kB, 6 files) is still in the tree next to `skills/skilleto-guard`; the G0 map says it is replaced.
  Recommended default: remove it in G5 together with the README, not now.
- `install.sh` installs the runtime only, not the skill. Getting `skilleto-guard` into a project is by hand today; once the repo is public it
  can go through `skill-gate install` itself (nice dogfooding test for G5).

## G3b: host-managed audit, Part B (Claude, Opus 5.5)

- Written by Claude under the security-critical exception (DESIGN section 8), on the owner's instruction ("you implement it yourself"):
  `policy.py` (`audit.host_managed` validation, about 10 lines), `policy/default.json` (`~/.claude/skills/.trash`, `~/.claude/skills/synced`),
  `claude_hook.py` (`session_start` takes the report dict, host-managed block to the owner only, fail-safe policy load in `_default_audit`),
  and 4 changed lines in `gate.py` (Mistral's Part A): exact paths instead of names, as the owner wrote them; with names `~/.agents/skills/synced`
  would have been exempt too.
- Fail safe: the hook reads only the runtime's own policy file. Missing, unreadable, invalid JSON or invalid schema: nothing is exempt, the folders
  are reported as `untracked`, the owner gets one line "the policy could not be loaded", exit 0.
- Tests: `tests/pending/` moved into the suite as `tests/test_host_managed_hook_policy.py` (17 tests), `tests/test_audit_host_managed.py` updated to
  paths (+2 tests: same name under `~/.agents/skills`, a listed path that is not a direct child). 13 of 13 mutations caught (user scope, symlink,
  name matching, max entries, `.`/`..`, glob/backslash/NUL, `~/` prefix, try/except removed, fallback exempting the defaults, missing error note,
  host-managed leaking to Claude, unsanitized block, policy path taken from the project); a no-op control mutation was not caught, as expected.
- Policy floor note: an owner can add more `~/...` paths (max 20). They are still shown every session, never silently ignored, and only user scope.

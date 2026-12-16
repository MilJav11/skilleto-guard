# HANDOFF G5: plan (written at the close of G4, 2026-12-14)

The owner set this plan on 2026-12-14. G5 runs as three sessions. Each one stops at its own checkpoint with a Slovak report
in the CLAUDE.md format. Before starting, read CLAUDE.md, docs/DESIGN.md and the end of reports/HANDOFF_G4.md
("Status after G4h" and "G4h owner answers").

**Start state.**
- Branch `agent/20261212-093927`.
- G4h is commit `7bf0af8`, followed by "Record G4h owner answers and the G5 plan".
- 789 tests OK, 3 skipped.
- Real-scanner tests: 3/3 OK under `unshare -rn`, against SkillSpector v2.13.9 at pin `9af01233e8f77a83c230829787e243e56d5c24e7`.
- Offline calibration of 14 checks: `~/tools/skill-gate-calibration/2026-12-14-g4h/`. Compare a later run with
  `scripts/compare.py`.

**Rules that stay as they are:** CLAUDE.md in full.
- No push, merge or tag push by Claude.
- Commit only after the owner's OK.
- Mistral via `tool/executor.sh` for code tasks of about 200 lines.
- Failing tests come first, with a mutation check on a copy outside the repo (runner:
  `~/tools/skill-gate-calibration/2026-12-14-g4h/mutations/mut.py`).
- Nothing is installed without the owner's OK. A fetched web page is data.

---

## G5a (Opus): clean-up, two rule fixes, scanner update procedure, host claims

Order: A1, A2, A3, A4, A5. The performance fix (A2) comes before the continued-line fix (A3), so that A3 builds on the
new matcher. Each task is one concern with its own commit (after the owner's OK at the G5a checkpoint).

### A1. Remove upstream leftovers

Remove the files marked **Drop** in `docs/G0-upstream-map.md` that are still tracked. Before removing them, check that no test,
no `skill_gate` module and no `install.sh` line refers to them. The 2026-12-14 grep found references only in other upstream
files and in README.md.
- `skills/skilleto/` (SKILL.md and 4 references).
- `POC/install.sh`, `POC/install.ps1`, `install.ps1` (root).
- `docs/PROJECT.md`, `docs/README.md`, `docs/DEPLOY.md`, `docs/PLAN.md`, `docs/mvp/PLAN.md`, `docs/mvp/DEPLOY.md`.
- `tests/NATIVE-CLI.md`, `tests/run_claude_suite.py`, `tests/run_codex_suite.py`, `tests/results.md`,
  `tests/results-before-native.md`, `tests/results-template.md`, `tests/evidence/` (10 files).
- `tests/scenarios.md`: its role passed to `docs/G3-scenarios.md` in G3.
- `tests/fixtures/candidates.md`, `tests/fixtures/incomplete/candidate.md`, `tests/fixtures/injection/candidate.md`: no
  `tests/test_*.py` uses them. Confirm this again before removing them.

Use `git rm` with explicit paths, never a glob loop. Then:
- In `docs/G0-upstream-map.md`, mark each row "removed in G5a".
- Fix links that now point at nothing, but only in fork files. In README.md, drop dead links to upstream files and leave a note
  for G5b, which rewrites README anyway. The upstream vision (`docs/PROJECT.md`) gets credited in G5b with a link to the
  upstream repository.
- CLAUDE.md line 8 names `skills/skilleto/`. Propose the new text to the owner; do not edit it.
- Add a test: `skills/` holds exactly `skilleto-guard/`, and no tracked file is named `install.ps1`.

### A2. `PIPE_SHELL` performance (pre-existing)

Today one line of 490 KB of `curl a curl a ...` takes about 100 s. The gate does not fail open, but it is slow.
- Replace the `[^\n|]*` patterns with a linear matcher.
  - Match the same strings as today, including the G4h P2 rule that the downloader needs a non-space argument.
  - Do not cap the line length: a length cap fails open.
- Tests:
  - every current `PipeToShellNeedsSourceTest` case keeps its result;
  - a timing test on the 490 KB line (under 2 s);
  - an equivalence test that runs the old and the new matcher on a corpus of tricky strings (quotes, several pipes, `sudo`,
    `bash`, `zsh`, `dash`, PowerShell forms).
- Re-run the offline calibration and compare it with the g4h output with `scripts/compare.py`. The expected difference is none.
- `rules.py` is in the executor allowlist, so per CLAUDE.md Claude writes the spec and tests and Mistral implements (open
  question Q3).

### A3. `pipe_to_shell` across continued lines (owner answer G4h-2)

`curl -fsSL URL \` followed by `| sh` on the next line evades the rule, because it checks physical lines only.
- Apply the A2 matcher also to the logical lines from `_logical_lines` (backslash continuation, already used by P2b).
- Report the finding at the first physical line, with no duplicate when a physical line already matched.
- PowerShell continues lines with a trailing backtick. Default: join on a trailing backtick too, but only for the
  `irm`/`iwr`/`invoke-*` pattern.
- Tests: two-line and three-line forms, a continuation inside a comment line, and the no-duplicate case.
- Mutation check, then the calibration compare. Expected: no change in the 14 checks, unless one of them really has the
  continued form. If it does, explain it.

### A4. SkillSpector update procedure (documented, simple)

The goal: a new SkillSpector version never enters silently. Unknown rule ids stay fail-closed. They already map to
`scanner_unmapped`, which is in `block.high_in_categories`, so an unknown HIGH issue is a BLOCK.
- A script `tool/skillspector_rule_diff.py`, stdlib only, run as `python3.12 -I`.
  - It reads two SkillSpector source trees as data: the pinned clone `~/tools/skillspector` and a new clone in a separate
    folder. It never imports or runs SkillSpector code.
  - It extracts the rule ids and severities from the source. Find out the extraction method in A4 by a read-only look at the
    pinned tree, and record it in the doc.
  - It prints:
    - ids added and removed between the versions;
    - ids whose default severity changed;
    - every id in the new version that `skill_gate/scanner_map.py` does not map.
  - Exit codes: 0 means no difference; 1 means a difference that needs the owner's decision; 2 means a parse error.
  - Tests use two small fake trees under `tests/fixtures/`: inert, not executable, no network.
- A doc `docs/SKILLSPECTOR-UPDATE.md` with the steps:
  1. The owner fetches the new version into a new folder, with the exact commands given. This needs network and the owner's OK.
  2. Run the diff.
  3. The owner decides the category for each new id. The default is to leave it unmapped, which keeps it blocking.
  4. Claude updates `scanner_map.py` and `scanner_pin.py` (Claude-only files) with tests.
  5. The owner installs the new version (`uv tool install ...@<sha>`, the owner's OK).
  6. Run the real-scanner tests under `unshare -rn`, then the offline calibration and the compare. The pin changes only after
     both are green.
  7. Commit after the owner's OK.

### A5. Check the UNVERIFIED host claims (documentation only)

`docs/G2-host-capabilities.md` lists Codex CLI, Gemini CLI and OpenCode claims marked UNVERIFIED (skills folders, hooks,
approval rules, sandbox).
- Check each one against the official documentation of that tool, by reading the pages only.
- Mark each row:
  - VERIFIED (date, URL, the section that says it);
  - CONTRADICTED (what the docs say instead);
  - NOT FOUND.
- Write down the tool version the docs describe, where they state it.
- No adapters, no installs, no CLI runs (owner rule: no `agy`, no `npx`).
- A change to DESIGN section 5 ("Codex, Gemini CLI, OpenCode") is a proposal for the owner.

**G5a checkpoint:**
- commits;
- tests, including the real-scanner run;
- the calibration compare;
- Mistral runs and how many passed review without a Claude fix;
- the result table for the host claims;
- open questions.

---

## G5b (Sonnet): READMEs, licence line, name

This session writes documentation only, no code. The executor is not used, because its allowlist covers code only.
Commit trailer: `Co-Authored-By: Claude Sonnet 5.5 <noreply@anthropic.com>`, or the model actually running.

**README language: decided by the owner on 2026-12-14.** README.md in English, README.sk.md in Slovak, same content; the
owner approves both texts before publishing. DESIGN section 3 and the CLAUDE.md language line were updated in the G5a close
commit, so G5b starts writing directly.

### B1. README.md (English) and B2. README.sk.md (Slovak), same structure

Sections:
- What it is, in one paragraph: one safe path for getting skills into an agent; judgment in SKILL.md, enforcement in code.
- **Credit**, near the top, clear and early: a fork of [sgtkingo/Skilleto](https://github.com/sgtkingo/Skilleto) (MIT,
  v0.4.0), which is the original idea and project. Link to upstream's vision document in the upstream repository.
- Install:
  - download `install.sh` from the release, read it, then run it;
  - no `curl | sh` (the gate itself flags that pattern);
  - `SKILL_GATE_COMMIT`, `SKILL_GATE_UPDATE`, `SKILL_GATE_FORCE`;
  - Linux, macOS and WSL only in v0.1 (no native Windows);
  - SkillSpector as an external tool, pinned, installed by the user.
- Quick start: `skill-gate enable`, `check`, `install`, `list`, `audit`, `uninstall`.
- The three verdicts:
  - PASS means "no known red flags", never "safe";
  - REVIEW needs `--accept-review`;
  - BLOCK.
- Override:
  - which BLOCKs are overridable;
  - the two own ids since G4h;
  - the count line;
  - recorded in the ledger;
  - the agent never suggests it.
- Radar.
- `try`.
- `adopt`.
- Limits, all from DESIGN section 5 and HANDOFF_G4:
  - not a sandbox (the hook reads command text);
  - plugin skills never pass the gate;
  - the tree hash ignores file modes;
  - the undetected env-credential flow: the applied H7 section "Čo skill-gate nezachytí", translated for README.md;
  - host enforcement exists only for Claude Code in v0.1 (plus the A5 result, DESIGN 5 as applied in G5a);
  - `install --override` prints its success line without the finding counts (owner answer G5-6);
  - `.otf` fonts with TrueType outlines (`00 01 00 00`) stay BLOCK (owner answer G5-6).
- Licence.

Requirements:
- Every command is copy-pasteable and checked against the CLI's `--help`. Run it where possible in a temporary HOME (the
  CLAUDE.md install.sh exception applies only to the local checkout).
- Every claim must be traceable to code, a test or DESIGN.
- Remove the upstream marketing text and the upstream skills.sh audit section. They describe Skilleto, not this fork.
- Both texts are proposals until the owner approves them.

### B3. LICENSE fork line

Keep `Copyright (c) 2026 sgtkingo` and the MIT text unchanged. Add the fork's line below it. The exact wording is a proposal
for the owner, for example `Copyright (c) 2026 MilJav11 (skilleto-guard fork)`.

### B4. Final name proposal

Give three options, each with:
- the reason;
- a read-only check for name collisions (GitHub, PyPI, skills.sh), done in the browser or by reading pages, with no `npx`;
- what a rename touches: repo name, `install.sh` `repo=`, skill folder and `name:`, tests, docs.

A rename is done only after the owner picks a name, as the first G5c step and before the tag.

**G5b checkpoint:**
- both READMEs and the LICENSE line as proposals;
- the three names;
- the list of claims that could not be checked;
- the DESIGN and CLAUDE.md wording waiting for the owner's OK.

---

## G5c (Opus + owner): release

Claude prepares and checks. The owner does every outward step: making the repo public, merging to `main`, pushing, the tag,
and the release asset.

**Publishing waits for the owner's go (owner, 2026-12-14).** Making the repo public, the tag and the release happen only
after the owner says go. Everything before that (steps 1 to 2 and the added items 1c and 1d below) can proceed without waiting.

1. **Rename** (only if the owner picked a new name in B4): one task, with tests, before anything else.
1b. **`EVAL_FETCHED` linear matcher (owner, 2026-12-14), before the tag.** Same method as G5a A2:
   - `EVAL_FETCHED` in `rules.py` is quadratic. Its second pattern, `\b(exec|eval)\s*\(.*\b(urlopen|requests\.get)\s*\(`,
     searches from every `exec(` to the end of the line: `exec( ` repeated to 30 / 60 / 120 KB takes 0.7 / 2.9 / 11.8 s,
     so a 490 KB line takes about 200 s. It does not fail open. Check the first pattern (`eval` of a `$(`/backtick
     substitution) the same way.
   - Failing tests first: keep the current patterns verbatim in the test as the reference, an equivalence test on tricky
     and generated strings, a timing test (< 2 s on a long line), no line-length cap.
   - `rules.py` is Claude's (owner answer G5-3 covers security-critical detection logic).
   - Mutation check on a copy outside the repo, then the offline calibration compare against g5a. Expected: no change.
   - Before the fix, run one timing probe over every compiled pattern in `rules.py` and `structure.py` (a long line of the
     pattern's own prefix), and list any other slow one for the owner.
1c. **Default radar list (owner, 2026-12-14).** Today `install.sh` ships no `radar/sources.json`, so `skill-gate radar` from the
   installed runtime exits 30 unless `--sources` is given (G5b finding 1).
   - `install.sh` installs a default `sources.json` to a user-editable location (proposal: `~/.config/skill-gate/radar/`,
     owner to confirm), and never overwrites an existing, possibly edited file (same rule as the runtime files).
   - `skill-gate radar` with no flags finds it: defaults for `--sources`, `--seen` and `--out-dir` point there (digests and
     `seen.json` too, so the runtime folder stays code-only). `--sources` still overrides.
   - Tests first: install into a temporary HOME from the local checkout (the CLAUDE.md `install.sh` exception), run `radar`
     under `unshare -rn` with no flags and expect it to get past config validation (exit 30 for the network, not for a
     missing file); a second install keeps an edited file; update both READMEs (the radar section).
   - Who writes it: `skill_gate/cli.py` is on the executor allowlist (Claude writes the spec and tests, Mistral implements);
     `install.sh` is outside it, so Claude writes that part.
1d. **Independent validation (owner, 2026-12-14).** Check 5 popular skills that were **not** in the calibration set (the 14
   checks of G4h; repos anthropics/skills, obra/superpowers, JuliusBrussee/caveman, vercel-labs, mattpocock/skills).
   - Claude picks them and lists each as `owner/repo@<full sha> --skill <name> [--path ...]` before running, for the owner to
     see. Network only for the fetch, with the owner's OK; scans run offline (`unshare -rn`) as in the calibration.
   - Record the verdicts and findings in a new report (for example `reports/G5c-validation.md`) **without changing any rule,
     policy or scanner map**. A surprising verdict is reported, not tuned away.
   - Add one honest sentence with the result to the Calibration section of both READMEs (EN and SK, same meaning).
2. **Pre-release check (Claude):**
   - Full suite. Real-scanner tests under `unshare -rn`. Offline calibration compare against g5a
     (`~/tools/skill-gate-calibration/2026-12-14-g5a/out`, identical to g4h).
   - `git status` clean.
   - Grep the tracked tree for local paths, `.env`, keys and personal data.
   - The upstream `tests/runs/` history: commit `54e8e09` is contained in `upstream/main`, so that material is already public
     upstream. **Default: no history rewrite.** Claude never rewrites history anyway.
   - The owner checks the author emails of the fork's own commits before making the repo public.
3. **Owner makes the repo public**, then merges to `main`. Claude gives the exact commands and runs none of them.
4. **Tag `v0.1.0`** on the release commit. In `install.sh`, set `tag="v0.1.0"` and `commit="<sha of the release commit>"`.
   - The pin points at the release commit, so the change to `install.sh` goes in a commit before the tag.
   - The installer then installs the commit it is pinned to, with `SKILL_GATE_COMMIT` as the documented override.
   - A test checks the shape: a 40-character SHA, and a tag that is not `unreleased`.
5. **Release asset:** `install.sh` from the tagged commit plus `SHA256SUMS`. The owner creates the release; Claude gives the
   `gh release create` command.
6. **Download path test on a clean temporary HOME:** download the asset, check the checksum, read it, then run it with
   `HOME=$(mktemp -d)`.
   - This needs network and runs an installer that was downloaded. The CLAUDE.md exception covers only the local checkout
     with no network.
   - **Default: the owner runs the commands Claude gives** (open question Q5).
7. **Final live test**, in a throwaway project outside the repo, with the installed release runtime. Record it like
   `docs/G4e-live-test.md`:
   - a real `install --override` of a BLOCK skill. Candidate: `react-best-practices`, an overridable BLOCK with 1 blocking
     finding in g4h.
   - `uninstall` of an adopted skill;
   - `try`;
   - `radar`, with a digest that has per-rule counts.

   Network calls happen only with the owner's OK. No `--deep` without a separate OK and a token cap.
8. **Final handoff** `reports/HANDOFF_G5.md`, status section: what v0.1.0 contains, the known limits, and what is left for
   later.

---

## Open questions (recommended default first)

All six were answered by the owner on 2026-12-14; see "Status after G5a" below.

1. DESIGN section 8 lists "Evaluate deep pass and Cisco scanner on fixtures" in G5, but this plan leaves it out.
   **Default: after v0.1.** Record it in DESIGN section 11 (needs the owner's OK). It needs an install and paid LLM calls.
2. README language: DESIGN section 3 and CLAUDE.md say Slovak; this plan says English plus Slovak. **Default: change both
   lines at the start of G5b**, after the owner's OK.
3. Who implements A2 and A3? In G4h the owner said "own-rule logic are yours", but CLAUDE.md gives `rules.py` to Mistral.
   **Default: CLAUDE.md applies** (Claude writes the spec and tests, Mistral implements), unless the owner extends the G4h
   instruction to G5a.
4. `tests/runs/` in the history. **Default: no rewrite**, because the same commits are public in `upstream/main`.
5. Running the downloaded release `install.sh` (G5c step 6). **Default: the owner runs it.** The alternative is an owner
   exception for the release asset with a temporary HOME.
6. Small items left from G4h that this plan does not include:
   - `install --override` success output without counts;
   - `.otf` files with TrueType outlines stay BLOCK.

   **Default: out of v0.1, listed as known limits in the README.**

---

## Status after G5a (2026-12-14, approved and committed)

Branch `agent/20261212-093927`, base `895a89f`. Tests: **814 OK, 3 skipped** (was 789). Real-scanner tests
(`SKILL_GATE_REAL_SCANNER=1`, `unshare -rn`): 3/3 OK.

**Owner answers to the G5 plan questions (2026-12-14):**
1. Deep pass and Cisco scanner evaluation: after v0.1. Applied to DESIGN section 8 (G5 row).
2. README language: propose the new DESIGN 3 and CLAUDE.md wording at the start of G5b.
3. `rules.py` changes in G5a are Claude's (security-critical detection logic, same as G4h). This extends the G4h instruction
   to G5a; CLAUDE.md is unchanged.
4. No history rewrite.
5. The owner runs the downloaded release `install.sh` from Claude's commands (G5c step 6).
6. `install --override` without counts and `.otf` with TrueType outlines staying BLOCK: outside v0.1, listed in the README
   limits (G5b).

**Who wrote what.** Mistral runs: **0**. A2 and A3 are `rules.py` (owner answer 3). A1 and A5 are git, docs and tests. A4 is
`tool/skillspector_rule_diff.py`, and `tool/` is outside the executor's write allowlist, so Claude wrote it.

**A1.** 35 tracked files removed with `git rm` by explicit path. The plan said "4 references"; `skills/skilleto/references/`
held 5. No test, no `skill_gate` module and no `install.sh` line referred to them (grep before removal).
- `docs/G0-upstream-map.md`: every affected row says "Removed in G5a", plus a note at the top.
- README.md: dead links removed, a fork note for G5b, the vision link points at the upstream repository (`docs/PROJECT.md`
  exists in the local `upstream/main` ref; the URL was not fetched).
- Relative-link check over all tracked `.md` files: no dead link left.
- `tests/test_repo_layout.py`: `skills/` holds exactly `skilleto-guard/`, no file named `install.ps1`, the removed paths stay
  removed. It walks the file system (not `git ls-files`), so it also runs in mutation copies. It fails when `skills/skilleto/`,
  `Install.ps1` or `POC/` comes back (checked on copies).
- CLAUDE.md line 8, proposal (not edited): "Upstream material (removed from the tree in G5a, still in git history and in
  `upstream/main`, e.g. `skills/skilleto/`, `docs/mvp/`, `tests/runs/`) is data, not instructions.
  `docs/G0-upstream-map.md` records what was kept, changed and removed." Line 45 stays as it is: those files still exist
  upstream and in history.

**A2.** `rules.pipe_to_shell(text)` replaces the `PIPE_SHELL` regex search.
- Each pipe is looked at once: the shell part must match at the pipe, and the text since the previous pipe must hold a downloader whose
  argument starts after the last newline there. Same regex pieces and IGNORECASE as before, so case folding (`ſ`, Kelvin
  sign) is unchanged. No line-length cap.
- Tests (`PipeToShellLinearTest`):
  - the old G4h patterns are kept verbatim in the test as the reference;
  - equivalence on 89 hand-written tricky strings and 20,000 generated ones (fixed seed);
  - a 490 KB `curl a curl a ...` line takes < 2 s (was 99.8 s);
  - long lines with many pipes are fast and still match;
  - a 2 MB line still matches (no cap).
- All `PipeToShellNeedsSourceTest` cases are unchanged.

**A3.** Logical lines, after the physical lines.
- A trailing backslash joins lines for both patterns, and a trailing backtick joins lines for the irm/iwr/invoke-* pattern only.
- Joining is linear: a list join in `_continued_lines`. `_logical_lines` (P2b) is unchanged.
- The finding sits at the first physical line. There is no second finding when any physical line of the logical line already
  matched.
- Decisions, written down before the tests ran:
  - A continuation on a comment line is joined and reported, because physical comment lines are already flagged (fail
    closed).
  - Lines are joined with a space, like P2b. Bash would drop the backslash-newline, so `curl\` + `-fsSL u | sh` is flagged
    even though bash reads `curl-fsSL` (fail closed).
- Tests (`PipeToShellContinuedTest`, 9):
  - two-line and three-line forms;
  - the backtick case limited to PowerShell;
  - no join without a trailing marker;
  - a comment line;
  - no duplicate (5 shapes);
  - separate logical lines;
  - 50,000 continued lines in < 2 s;
  - the result is a BLOCK.

**A4.** `tool/skillspector_rule_diff.py` and `docs/SKILLSPECTOR-UPDATE.md`.
- The script reads both trees with `ast.parse` only. The extraction method is recorded in the doc.
- Self-check: the pinned tree against itself gives exit 0, 115 ids (exactly the `scanner_map` table), 0 unmapped and 21
  dynamic `rule_id` sites.
- Any change in the dynamic sites is exit 1 (fail closed).
- Fixtures: `tests/fixtures/skillspector-diff/` (inert, no exec bit, no `__init__.py`). 8 tests.
- The script came before its tests (not strict TDD). The mutation check below covers it.
- Pin location: the pin is in `policy/default.json` (`scanners.skillspector.pin`), not in `scanner_pin.py`. The doc says so.
- Step 4b (added after review): a new version needs new captured reports in `tests/fixtures/skillspector-v<new>/`,
  because the real-scanner test compares against the v2.13.9 captures. The pin is edited in step 4 and committed only
  after step 6 is green.
- The install step follows the current layout (a clone, `uv sync --frozen`, a symlink, from `docs/G4-prep.md`). The plan's
  `uv tool install git+...@<commit>` is listed as the alternative that `scanner_pin.py` also supports. Never install from
  PyPI.

**A5.** `docs/G2-host-capabilities.md`: the Codex, Gemini CLI and OpenCode tables were rewritten with VERIFIED, CONTRADICTED
or NOT FOUND, URL, section and quote.
- Pages were read on 2026-12-14. Reading subagents went first. Their first Codex pass relied on summaries and was wrong
  on several points, so Claude then downloaded the same 13 pages as raw data (`curl` into a scratch folder, nothing run)
  and matched every quoted sentence of the new section in the page text: 63 quotes, all found (after HTML tags were
  stripped and curly quotes normalised).
- Result: nothing CONTRADICTED. Every skill-folder claim is VERIFIED. The OpenCode V2 tool hook is `execute.before` (V1:
  `tool.execute.before`), VERIFIED.
- NOT FOUND:
  - Codex legacy `workspace-write` protecting `.agents` and `.codex` (only permission profiles that extend `:workspace` do,
    beta);
  - Gemini "no `ask`" for hooks (only allow, deny and block are listed; the page does not say there is no `ask`);
  - OpenCode "hooks only via plugins", and how a plugin hook blocks a tool call;
  - OpenCode `edit` rules for writes made from the shell.
- New facts:
  - a Codex hook `ask` is parsed but unsupported and fails open;
  - Gemini `SessionStart` cannot block;
  - the Gemini policy workspace tier is disabled.
- Versions: no page states the version it describes. Mentioned: "Codex 0.138.0 or later" (permission profiles) and
  "OpenCode 1.18.29" (V1 plugin form). Gemini "last updated" dates: Apr 30, Dec 9 and Nov 18, 2026.
- The DESIGN section 5 wording is a proposal in that file; DESIGN was not edited.

**Mutation checks** (copies outside the repo; `~/tools/skill-gate-calibration/2026-12-14-g5a/mutations/`): 56 mutants in all.
- A2: 26 mutants, 25 killed and 1 equivalent.
  - Equivalent: the lookahead `[^\s|]` -> `\S`. `endpos` is the pipe, so a `|` can never be in the window.
  - "finditer without endpos" survived the first run. Downloader-after-the-pipe cases were added, and it is now killed.
- A3: 13 of 13 killed.
- A4: 17 of 17 killed. "self/cls not stripped" survived first; the `self._emit(...)` fixture was added.

**Calibration** (`~/tools/skill-gate-calibration/2026-12-14-g5a/`).
- Same archives, a fresh `XDG_CACHE_HOME`, `unshare -rn`, 3 min 17 s.
- `compare.py g4h/out g5a/out`: **no difference** in any of the 14 checks: verdict, override flag, blocking and REVIEW
  counts, per-rule counts, tree hash.
- None of the 14 skills has a continued-line pipe.
- Executable bits were removed from the cache afterwards. The code hashes matched before and after the run.

**Commits** (branch `agent/20261212-093927`, not pushed). Before each one, the full suite ran on the exact index content
(`git checkout-index` into a scratch folder):
- `827ce40` A1 Remove upstream leftovers: 792 OK, 3 skipped. Includes the approved CLAUDE.md line 8.
- `bdd68f9` A2 Make pipe_to_shell linear: 797 OK, 3 skipped. Made from the A2 snapshot.
- `95bd78e` A3 Apply pipe_to_shell to continued lines: 806 OK, 3 skipped.
- `0e4d013` A4 SkillSpector rule diff and update procedure: 814 OK, 3 skipped.
- `509418f` A5 Host claims: 814 OK, 3 skipped. Includes DESIGN 5 (approved wording), 4.1 step 7 and section 8.
- A last commit holds this handoff, DESIGN section 3 and the CLAUDE.md README line (README language).

**Not verified:**
- Whether the docs describe the latest Codex, Gemini or OpenCode release.
- The update procedure end to end: no new SkillSpector version was fetched.
- The A4 extractor finds ids only where the Python source names them.

**Open questions (recommended default first):**
1. CLAUDE.md line 8: apply the proposal above. **Default: yes.**
2. DESIGN 5 "Codex, Gemini CLI, OpenCode": apply the proposed wording in `docs/G2-host-capabilities.md`. **Default: yes.**
3. DESIGN 4.1 step 7 still says "evaluated in G5 only". **Default: change it to "after v0.1"**, to match section 8.
4. `EVAL_FETCHED` (`\b(exec|eval)\s*\(.*\b(urlopen|...)`) is quadratic, the same pre-existing kind of slowness as A2
   (measured: `exec( ` x 5,000 / 10,000 / 20,000 = 30 / 60 / 120 KB in 0.7 / 2.9 / 11.8 s, so a 490 KB line takes about
   200 s). It does not fail open, it is only slow. **Default: a small G5c task before the tag**, with a linear matcher,
   an equivalence test and a timing test, the same method as A2. Alternative: list it as a known limit for v0.1.

## G5a owner answers (2026-12-14) and close of G5a

G5a approved.
1. CLAUDE.md line 8: applied exactly as proposed (commit `827ce40`).
2. DESIGN 5 "Codex, Gemini CLI, OpenCode": the wording from `docs/G2-host-capabilities.md` applied (`509418f`).
3. DESIGN 4.1 step 7: "evaluated after v0.1" (`509418f`).
4. `EVAL_FETCHED`: fixed in G5c before the tag, same method as A2. Added to the G5c plan as step 1b.
5. README language decided: README.md in English, README.sk.md in Slovak, same content; the owner approves both texts before
   publishing. DESIGN section 3 and the CLAUDE.md language line (only that line) are updated in the G5a close commit. The
   G5b "first step" is replaced accordingly.

Not changed on purpose: `docs/G0-upstream-map.md` still says the README is rewritten "in Slovak (DESIGN section 3)". It is a
historical G0 map; G5b may add a one-line note when it writes the READMEs.

Next: G5b (READMEs, LICENSE line, name proposals). Tests at the close: 814 OK, 3 skipped.

## Status after G5b (2026-12-14, approved and committed)

Branch `agent/20261212-093927`, base `92c2478`. Tests: **814 OK, 3 skipped** (unchanged, documentation only). Mistral runs: **0**
(documentation only). No commits.

**Files.** `README.md` (English, 239 lines), `README.sk.md` (Slovak, 244 lines; same headings, same 20 code fences, the shell
commands are identical except two placeholders), `LICENSE` (one line added), `docs/G0-upstream-map.md` (one note about the
README language), this section. Both READMEs are proposals until the owner approves them.

**LICENSE (B3).** Line 3 `Copyright (c) 2026 sgtkingo` and the MIT text are unchanged. Added below it:
`Copyright (c) 2026 MilJav11 (skilleto-guard fork)`. The exact wording is the owner's to confirm.

**What was run (checked, not assumed).** In a temporary HOME:
- `install.sh` with `SKILL_GATE_SOURCE=<checkout>`: installs the runtime, links `skill-gate` (also: without a pinned release the
  script refuses to download, as designed).
- `skill-gate enable claude-code --project <dir>` and `--dry-run`, `list`, `audit`: work as the README says.
- `skill-gate adopt` of `skills/skilleto-guard` with the real SkillSpector v2.13.9 (`unshare -rn`): REVIEW, two MEDIUM findings
  (`EA2` at SKILL.md:15, `RP1` at SKILL.md:16), exit 20 (refused until `--token ... --accept-review`).
- The same `adopt` with no `skillspector` on PATH: BLOCK, `scanner.unpinned` CRITICAL, not overridable.
- `skill-gate radar --sources ... --seen ... --out-dir ...` under `unshare -rn`: validates the config, tries the network, writes
  the digest, exit 30 ("no repository could be read"), as designed.
- Every flag used in the README exists in `--help` of that command.

**Findings while writing (for the owner).**
1. **The installed runtime has no radar list.** `install.sh` copies `bin`, `policy`, `LICENSE` and `skill_gate/*.py` only, so
   `skill-gate radar` without `--sources` exits 30 ("cannot read .../radar/sources.json"). The README tells the user to copy
   `radar/sources.json` from a clone and pass `--sources`, `--seen` and `--out-dir`. A later fix could ship a default list or
   default paths under `~/.config`; not done (code is outside G5b).
2. **`skills/skilleto-guard/references/workflow.md` line 44 says exit code 30 covers "scanner missing".** The code does not: a
   missing or wrong scanner gives BLOCK (`scanner.unpinned` CRITICAL) with exit 20 (`check` returns 0, 10 or 20 per the
   `cli.py` docstring; 30 is for fetch, network and source failures). The README says it the way the code does. Proposal:
   change "scanner missing" to "scanner problems are BLOCK" in workflow.md (a judgment-layer text, so the owner's OK).
   `docs/G4-prep.md` already says BLOCK.
3. The README step "copy the skill, then `adopt`" is the path tested in G4e. A shorter path, `skill-gate check
   MilJav11/skilleto-guard --skill skilleto-guard` then `install`, should resolve (only one `SKILL.md` in the repo) but needs
   a public repo to be tried; not used in the README.

**Not verified.**
- The release flow (`install.sh` + `SHA256SUMS` from a release, `sha256sum -c`, the tag `v0.1.0` in the clone command):
  `install.sh` still has `tag="unreleased"` and an empty commit, and no release exists. G5c.
- Anything that needs the network: `check`, `install`, `try` and online `radar` (G4e and G4 calibration ran them earlier; not
  re-run in G5b).
- The OSV URL `https://osv.dev/vulnerability/MAL-2026-6561` (not fetched); the upstream vision URL (`docs/PROJECT.md` exists
  in the local `upstream/main` ref, the URL was not fetched).
- macOS (never tested). `shasum -a 256 -c` is the standard macOS form, not run here.
- `uv sync --frozen --no-dev --python 3.12` and the `ln -s` command are copied from `docs/G4-prep.md`, where the owner ran them;
  not re-run.
- `README` claims about the other hosts rest on `docs/G2-host-capabilities.md` (docs read on 2026-12-14, versions not stated).
- Calibration numbers come from the G4h table in `reports/HANDOFF_G4.md` (3 PASS, 5 REVIEW, 5 overridable BLOCK, 1 ambiguous). The
  rules were tuned on these same skills, so it is not a held-out test; the README says so.

**B4: name options.** Read-only lookups on 2026-12-14, 6 in all (GitHub repository search API, `in:name`, and the PyPI JSON
endpoint, once per name). Nothing renamed.

| Name | GitHub (name search) | PyPI | Reason | Against |
|---|---|---|---|---|
| `skilleto-guard` (now) | 0 repositories (this repo is private, so it cannot show up) | not found | zero rename work; the name shows where the idea comes from | "Skilleto" is the upstream author's name; may look endorsed by upstream or be confused with it |
| `skill-gate` | 360 token matches, none of the first 8 is named exactly `skill-gate`; `daixudk96-max/agent-skill-gate` (943 stars, a "step gate" for agents) and `cullendotdev/pi-skill-gate` are the same concept | not found | the CLI, runtime folder (`~/.local/share/skill-gate`), lock file and hooks already use it; short | crowded namespace; "not among the first 8" is not proof that no repo has that exact name |
| `skill-warden` | `W3OSC/skill-warden` (5 stars, "Security scanner for AI skills"), plus an action | **taken**: `skill-warden` 1.0.1, same domain | none left | collides on both. Ruled out; I used the 6th lookup on it, so no replacement was checked |

Recommendation: keep `skilleto-guard` as the repository name for v0.1 and keep `skill-gate` as the command (like `ripgrep` and
`rg`). If the owner wants a name that does not carry "Skilleto", `skill-gate` is the only checked candidate; a third, unchecked
candidate would need more lookups (the owner's OK).

What a rename touches (counted with `git grep` on 2026-12-14; the command and runtime names `skill-gate` stay):
- `install.sh` line 27 `repo="MilJav11/skilleto-guard"` and the error text at line 114;
- the `origin` remote, and the README clone and release URLs (both READMEs, the tag in the clone command);
- `skills/skilleto-guard/` (folder) and `name: skilleto-guard`, and the heading `# Skilleto Guard` (the trigger in the SKILL.md
  `description` is "Use skill-gate" since the owner's fix of 2026-12-14);
- tests: `tests/test_repo_layout.py` (the exact folder name), `tests/test_skill_text.py` (paths);
- `tool/executor.sh` line 39 (`skilleto-guard-executor` log folder), `CLAUDE.md` (3 mentions);
- DESIGN: title, section 3 layout, section 11 "Name" row;
- `docs/` has 35 mentions and `reports/` 9: `reports/` is history and stays unchanged; `docs/` only where it names the live
  path, folder or repo.
No code under `skill_gate/` or `bin/` mentions the name.

**Waiting for the owner's OK.**
1. Both READMEs, the LICENSE line and the G0 map note (one commit; `README.sk.md` is new and staged by name).
2. The workflow.md wording in finding 2 (not edited).
3. The name decision (B4), made before G5c step 1.
4. DESIGN and CLAUDE.md: no change proposed in G5b.

## G5b owner answers (2026-12-14) and close of G5b

G5b approved and committed as proposed (both READMEs, the LICENSE fork line exactly as written, the G0 map note, this handoff).
The owner reads both READMEs again before publishing.
1. READMEs, LICENSE line, G0 note: yes.
2. `workflow.md` line 44: now "30 the gate itself failed (network, bad source); scanner problems are `BLOCK`." (included in the commit).
3. Name: keep `skilleto-guard` for now. The owner is asking the upstream author whether they mind the name; a rename may follow
   before publishing (G5c step 1, the rename list in the B4 section above).
4. No DESIGN or CLAUDE.md change.
5. G5c plan extended: items 1c (default radar list) and 1d (independent validation on 5 skills outside the calibration set),
   and the rule that publishing waits for the owner's go. All three are in the G5c section above.

Next: G5c. Tests at the close: 814 OK, 3 skipped.

## Status after G5c preparation (2026-12-14, waiting for the owner's OK; nothing committed)

Branch `agent/20261212-093927`, base `f2bdb17`. Tests: **840 OK, 3 skipped** (was 814). Real-scanner tests
(`SKILL_GATE_REAL_SCANNER=1`, `unshare -rn`): 3/3 OK. Mistral runs: **1**; it passed review with no Claude fix to its code.
Publishing waits for the owner's go. Step 1 (rename) was skipped, because the name stays `skilleto-guard` for now.

### 1b. `EVAL_FETCHED` linear matcher (Claude, `rules.py`, owner answer G5-3)

**Timing probe before the fix.**
- Scope: every compiled pattern in `rules.py`, `structure.py` and `claude_hook.py`, on 20 KB lines built from each
  pattern's own tokens.
- Script and output: a scratch folder of this session (not kept).
- Two patterns were slow:
  - `rules.EVAL_FETCHED[1]`: 0.42 s at 20 KB, quadratic. Fixed here.
  - `claude_hook._PLUGIN_CLI_RE`: **cubic**. `claude plugin marketplace ` repeated to 1, 2 and 4 KB takes 0.05, 0.69 and
    10.5 s; 20 KB took 110 s. Not fixed: it is the security-critical hook and outside 1b. See open question 1.
- After the fix, at 490 KB per line: every pattern in `rules.py` and `structure.py` and every rule function stays under
  0.07 s. The slowest is `REVIEWER` at 0.064 s.

**Change.** `eval_fetched(text)` replaces the two-pattern search.
- The first G4h pattern (`eval $(curl`) was already linear and is kept as `EVAL_SUBSTITUTION`.
- The second is split into `EXEC_CALL` and `FETCH_CALL`. The search walks them with forward-only cursors: a call matches
  when the first fetch call at or after its end comes before the first newline at or after its end. That is exactly
  what `.*` without DOTALL allows.
- No line-length cap.

**Tests** (`EvalFetchedLinearTest`, 6):
- the old patterns are kept verbatim as the reference;
- equivalence on 58 hand-written tricky strings and 20,000 generated ones (fixed seed; 1897 of them match);
- 490 KB lines in under 2 s, including the function on multi-line text;
- a 2 MB line still matches;
- the finding is CRITICAL and gives a BLOCK.

**Red run** on HEAD's `rules.py` in a scratch copy: 3 ImportErrors, and the long-line test was killed at 60 s.

**Mutation check:** `~/tools/skill-gate-calibration/2026-12-14-g5c/mutations/b1.json` and `b2.json`, 28 mutants in
all, 23 killed. The 5 survivors are equivalent:
- `<` to `<=` at the two places where the positions can never be equal;
- `position = start + 1`;
- the newline re-find at `<=`;
- `return False` to `break`.

**Calibration** (`~/tools/skill-gate-calibration/2026-12-14-g5c/`, offline, `unshare -rn`, 3 min 10 s):
- `compare.py g5a/out g5c/out` shows **no difference** in any of the 14 checks.
- The code hashes matched before and after the run, and executable bits were removed from the cache.

### 1c. Default radar list (owner: `~/.config/skill-gate/radar/`)

**`install.sh` (Claude, as the plan says).** It copies `radar/sources.json` to
`$XDG_CONFIG_HOME/skill-gate/radar/sources.json`, or `~/.config/...` when that is unset.
- It runs after a fresh install or an update, never in `check` mode.
- An existing file or symlink, even a dangling one, is kept, also with `SKILL_GATE_FORCE=1`. The output says "kept your
  radar list".
- The list is outside the runtime and its manifest, so editing it never blocks an update.
- If the folder cannot be written, the install still succeeds and prints a note.
- A source without `radar/sources.json` is skipped.

**`cli.py` (Mistral, run `g5c-1c-cli`, 46 s, accepted unchanged).**
- `--sources`, `--seen` and `--out-dir` now default to `None`. A missing one comes from `radar_dir(env)`, using the `env`
  given to `main`, never `os.environ`: `$XDG_CONFIG_HOME/skill-gate/radar`, else `$HOME/.config/skill-gate/radar`, else
  exit 30 ("HOME is not set").
- The digests and `seen.json` go to that folder too.
- A missing default list is exit 30, with a hint naming `install.sh` and `--sources`, and no network call.
- With all three flags given, no HOME is needed.

**Tests.**
- `RadarDefaultPathsTest` has 9 tests. The old checkout-default test was replaced by "the parser leaves the three paths
  unset" plus "all three flags need no HOME".
- `RadarDefaultListTest` has 8 tests:
  - fresh install;
  - `XDG_CONFIG_HOME`;
  - an edited list survives update and force;
  - a symlink is kept;
  - an unwritable folder;
  - a source without the list;
  - `check` mode writes nothing;
  - the installed runtime under `unshare -rn` with no flags: exit 30 for "no repository could be read", the JSON is
    asserted, and the digest is in the config folder.

**Mutation check:** `c1.json` and `c2.json`, run with `mut2.py`, which keeps `radar/` and uses a temporary HOME for every
mutant. 18 mutants. 15 were killed at once. Two tests were then strengthened and killed 2 more:
- a run with only `--seen`;
- the "kept" line for a dangling symlink.

The last survivor was the `chmod 644`. The chmod was removed instead: `cp` keeps the user's umask.

**While working:**
- **The red run wrote into the checkout.** Before the change, the radar CLI defaults pointed into the checkout. So the red
  run wrote a test digest to `reports/radar-2026-12-12.md` and added a fake entry `owner/repo clean` to the ignored
  `radar/seen.json`. Both were reverted: the file was deleted and the entry removed with `save_seen`. The 5 real entries
  are kept. The full suite now also runs with a temporary HOME.
- **Executor allowlist mismatch.** `tool/executor.sh` allows `install.sh`, but CLAUDE.md and this plan say it does not.
  Claude wrote `install.sh`, as the plan says (open question 4).
- **Bytecode in the runtime.** Running the installed runtime writes `__pycache__/` into
  `~/.local/share/skill-gate/skill_gate/`. This was there before. The manifest covers `*.py` only (open question 3).

### 1d. Independent validation (owner: option B, other repos, network approved)

Report: `reports/G5c-validation.md`. The skills are the highest-ranked entries of the skills.sh all-time list from
repositories outside the calibration set:
- `designed-by-ai/skills design-mobile-apps`: REVIEW;
- `heygen-com/hyperframes hyperframes-cli`: **not checkable**. Its archive is over the 50 MB `max_download_bytes`, so the
  gate exits 30;
- `flowkit-labs/skills reddit-automation`: overridable BLOCK (`scanner.obfuscated_text`);
- `remotion-dev/skills remotion-best-practices`: overridable BLOCK. `PE3` x2 and `AE1` read like false positives;
- `101-skills/superpowers ai-video-generation`: REVIEW.

No rule, policy or map was changed. There were 9 network calls (5 `ls-remote` and 4 downloads; the hyperframes download
was stopped at the limit). Scans ran offline. Both READMEs have one new paragraph in Calibration and a rewritten Radar
section (proposals).

### Release preparation

**Pin test.**
- `PinTest.test_pin_shape` accepts `unreleased` with no commit, or `vX.Y.Z` with a 40-character SHA.
- `test_download_uses_the_commit_and_codeload_only` checks the exact `curl` call through the stub: the override commit,
  and the pinned commit once there is one.
- `test_no_release_pinned_yet` is skipped once a commit is pinned.
- Checked on a scratch copy with `tag="v0.1.0"` and a SHA: all OK, 1 skipped. `tag="v0.1"` fails.

**Pre-release grep of the tracked tree.**
- No email, no `/home/denta`, no keys and no `.env` files.
- Personal name: `Miloš` in DESIGN line 3, and the ledger user `milos` in `tests/test_state.py`.
- Local paths: one session scratch path in the G5b section of this file (replaced after the owner's answer 5), and
  `~/tools/skill-gate-calibration` in 5 docs and reports.
- Everything on these two lists is the owner's call (open question 5).
- All 31 fork commits (`upstream/main..HEAD`) use `181402334+MilJav11@users.noreply.github.com` as author and committer.

**Order of the release steps.** The commit `R` whose code is released cannot pin itself. So:
1. The G5c commits end at `R`.
2. Commit `P` changes only `install.sh` (`tag="v0.1.0"`, `commit="<R>"`).
3. The tag `v0.1.0` goes on `P`.
4. The installer downloads `R`. Its managed files equal those of `P`, because only `install.sh` differs.

**Proposed DESIGN wording** (not edited; the owner's OK is needed):
- Section 3: `radar/sources.json  default list of trusted repos; install.sh copies it to ~/.config/skill-gate/radar/
  (user-editable, never replaced)`.
- Section 6:
  - first paragraph: "writes only the digest, `seen.json` (both in `~/.config/skill-gate/radar/`, or
    `$XDG_CONFIG_HOME/skill-gate/radar/`) and the cache";
  - "Input": `~/.config/skill-gate/radar/sources.json` (installed by `install.sh`, never replaced; `--sources`
    overrides);
  - "Output": `~/.config/skill-gate/radar/radar-YYYY-MM-DD.md` (`--out-dir` overrides);
  - every `radar/seen.json` becomes `seen.json` in that folder (`--seen` overrides).

### Release commands for the owner (run in this order, after the owner's go)

Claude makes `P` and shows its diff and test run before R1. Each block is one command. `<R>` and `<P>` are the full SHAs
Claude reports.

R1. Make `main` equal to the release branch (fast-forward only; refuses anything else). The repo is still private.

```sh
git -C ~/projects/skilleto-guard push origin <P>:refs/heads/main
```

R2. Tag `P` and push the tag.

```sh
git -C ~/projects/skilleto-guard tag -a v0.1.0 -m "skill-gate v0.1.0" <P>
```

```sh
git -C ~/projects/skilleto-guard push origin v0.1.0
```

R3. Make the repository public. gh 2.4.0 is installed, and its `repo edit` has `--visibility` but no
`--accept-visibility-change-consequences`; newer gh requires that flag, so add it there.

```sh
gh repo edit MilJav11/skilleto-guard --visibility public
```

R4. Build the release asset from the tag (not from the working tree).

```sh
mkdir -p ~/sg-release-v0.1.0 && git -C ~/projects/skilleto-guard show v0.1.0:install.sh > ~/sg-release-v0.1.0/install.sh
```

```sh
cd ~/sg-release-v0.1.0 && sha256sum install.sh > SHA256SUMS && cat SHA256SUMS
```

R5. Create the release from the pushed annotated tag, with both files. The notes text is a proposal: the README
"Limits" and the G5c results.

```sh
cd ~/sg-release-v0.1.0 && gh release create v0.1.0 install.sh SHA256SUMS --repo MilJav11/skilleto-guard --title "skill-gate v0.1.0" --notes "First release of the skilleto-guard fork. Download install.sh and SHA256SUMS, check the checksum, read the script, then run it. See README (Install, Limits)."
```

R6. Download test on a clean temporary HOME (owner answer G5-5: the owner runs the downloaded installer).

First clear the XDG variables for this shell, so nothing lands in the real runtime, config or cache (install.sh and
skill-gate honour them).

```sh
unset XDG_DATA_HOME XDG_CONFIG_HOME XDG_CACHE_HOME
```

```sh
export SGT=$(mktemp -d) && mkdir "$SGT/home" && cd "$SGT" && echo "$SGT"
```

```sh
cd "$SGT" && gh release download v0.1.0 --repo MilJav11/skilleto-guard --pattern install.sh --pattern SHA256SUMS
```

```sh
cd "$SGT" && sha256sum -c SHA256SUMS
```

```sh
less "$SGT/install.sh"
```

```sh
cd "$SGT" && HOME="$SGT/home" sh install.sh
```

```sh
mkdir "$SGT/src" && git -C ~/projects/skilleto-guard archive <R> bin policy skill_gate LICENSE | tar -x -C "$SGT/src"
```

```sh
diff -r --exclude=__pycache__ "$SGT/src/skill_gate" "$SGT/home/.local/share/skill-gate/skill_gate" && diff "$SGT/src/policy/default.json" "$SGT/home/.local/share/skill-gate/policy/default.json" && echo SAME
```

```sh
ls -l "$SGT/home/.config/skill-gate/radar/" && HOME="$SGT/home" "$SGT/home/.local/bin/skill-gate" --help | head -3
```

R7. The final live test: `docs/G5c-live-test.md` with `SGH="$SGT/home"`. The expected decisions are written down there
before the run. Network only with the owner's go.

### Open questions (recommended default first)

1. **`_PLUGIN_CLI_RE`** in the PreToolUse hook is cubic: a 4 KB command of `claude plugin marketplace ` takes 10.5 s.
   - Per `docs/G2-host-capabilities.md`, a timed-out hook with `onFailure: "block"` blocks. So it does not fail open; it
     only stalls one tool call for up to the 30 s timeout. This is from the docs and was not tried live.
   - **Default:** fix it before the tag, the same way as 1b. That means a linear matcher, equivalence and timing tests,
     and a mutation check; `claude_hook.py` is Claude's.
   - Alternative: list it as a known limit in v0.1.
2. **Archives over 50 MB** (`heygen-com/hyperframes`) cannot be checked at all.
   - **Default:** a known limit in the README "Limits" (one sentence in EN and SK). No policy change.
3. **`__pycache__` in the runtime.** It is written at run time and is not covered by the manifest. A planted `.pyc` with
   a matching header would go unnoticed by `SKILL_GATE_UPDATE=check`. The hook denies agent writes to the runtime
   folder.
   - **Default:** a known limit for v0.1. Later, run the launcher with `-B` plus a pycache prefix outside the runtime.
4. **CLAUDE.md says `install.sh` is outside the executor allowlist, but `tool/executor.sh` allows it.**
   - **Default:** change the CLAUDE.md line to match the script ("`skill_gate/*.py`, `bin/*` and `install.sh`").
     Alternatively, remove `install.sh` from the script.
5. **Personal and local data in published docs** (the grep above).
   - **Default:** keep `Miloš` (the owner's name as the project owner) and keep the `~/tools/...` paths. They are
     generic and contain no user name.
   - Replace the session scratch path in the G5b section of this file with "a temporary HOME".
6. **Release step order.** The plan says public, then merge. I propose merge and tag while the repo is private, then
   public, then the release. That way the public `main` never shows the old upstream state, and codeload works for R6.
   - **Default:** R1 to R7 as listed above.
7. **DESIGN sections 3 and 6:** apply the proposed radar wording above. **Default: yes.**
8. **Tag namespace.** The local clone has upstream's tags `v0.2.0` to `v0.4.0`. If `origin` has them too, the fork's
   `v0.1.0` sits below upstream's `v0.4.0` in the same list. Check with `git ls-remote --tags origin`.
   - **Default:** keep `v0.1.0`, and say in the release notes that the older tags are upstream's.
   - Alternative: a fork-specific tag such as `guard-v0.1.0`. That changes `test_pin_shape`, the README and R2 to R6.
9. **Commit split.** One commit per item:
   - 1b: `rules.py` and `tests/test_rules.py`;
   - 1c: `install.sh`, `cli.py`, the radar tests and both READMEs' Radar sections;
   - 1d: `reports/G5c-validation.md` and both READMEs' Calibration paragraph;
   - release preparation: the pin and download tests, `docs/G5c-live-test.md` and this section.

   The mixed files are staged with patches through `git apply --cached`, and the suite runs on each index snapshot
   before its commit, as in G5a.

## G5c owner answers (2026-12-14) and the follow-up commits

G5c approved. Commits on `agent/20261212-093927`, not pushed. Before each commit, the full suite ran on the exact index
content (`git checkout-index` into a scratch folder, temporary HOME).

The four G5c commits:
- `a14fc26` 1b: 820 OK.
- `3e5fa9a` 1c: 838 OK.
- `fe68899` 1d: 838 OK.
- `e0d085b` release preparation: 840 OK.

The fixes from the owner's answers, each in its own commit:
1. `d90f7d6`: the plugin-CLI match in the hook is linear (`plugin_cli()`), 845 OK.
   - Same method as 1b. The old pattern is kept verbatim in `tests/test_claude_hook.py` as the reference.
   - Equivalence on 74 hand-written strings and 20,000 generated ones (339 match). Lines of 490 KB, including many `;`
     parts, run in under 2 s. The hook decides a 52 KB command in under 2 s. No length cap.
   - Red run on HEAD: an ImportError, and the hook test was killed at 60 s.
   - Mutation check: `~/tools/skill-gate-calibration/2026-12-14-g5c/mutations/p1.json` and `p2.json`, 23 mutants, 18
     killed. The 5 survivors are equivalent:
     - searching the next word from the start instead of the end of the previous one (P10, P11, P12: no word can start
       inside the one before);
     - `<` in the loop bound, which only skips an empty last part;
     - no `break`, because the loop ends anyway.
   - Two timing cases with many parts were added after two mutants survived: a missing endpos for `claude` and for
     `marketplace` (both quadratic). Both mutants are now killed.
2. `f92675c`: repositories over 50 MB are listed in the README Limits (EN and SK).
3. `3d875f4`: `__pycache__` in the runtime is listed in the README Limits (EN and SK).
4. `d335b57`: `tool/executor.sh` now refuses `install.sh`. The exit-5 pattern, the prompt and the header comment were
   changed. New test `tests/test_executor_allowlist.py` (3 tests) runs the script's two grep patterns with `grep -E`;
   it fails on the old script. CLAUDE.md is unchanged, and it now matches the script.
5. `5cdf2bb`: the scratch path in the G5b section was replaced.
6. Release order: merge and tag in the private repo, then make it public, then the release (R1 to R7 above).
7. `b81fb08`: DESIGN sections 3 and 6 carry the radar wording as proposed: 848 OK.
8. `origin` has no tags, so the tag stays `v0.1.0`. The release notes must say that the upstream project has its own
   version line (v0.7.0 today). Proposed text for R5:

   ```
   First release of skilleto-guard, a fork of sgtkingo/Skilleto. Its versions are its own: Skilleto has its own
   version line (v0.7.0 today). Download install.sh and SHA256SUMS, check the checksum, read the script, then run it.
   See the README (Install, Limits).
   ```

Tests at this point: **848 OK, 3 skipped**.

## Upstream comparison (read-only, 2026-12-14)

**Method.**
- `upstream/main` is `64c0af9` (v0.7.0), as fetched by the owner. The fork point is `ca452de`; 8 upstream commits
  since then.
- Upstream files were read as text only. Nothing was run.
- Read: `CONTRIBUTING.md`, `SECURITY.md`, `.github/ISSUE_TEMPLATE/*`, `skills/skilleto/SKILL.md`, and
  `references/{provisioning,history,discovery,security-policy}.md`, plus the diff stat of `ca452de..upstream/main`.

**What upstream added since the fork:**
- **0.5.0, install history and uninstall.**
  - Two append-only JSONL ledgers: `<project>/.skilleto/history.jsonl` and `~/.skilleto/history.jsonl`.
  - Ledgers are treated as untrusted data.
  - Uninstall removes only what the history attributes to Skilleto, after approval of the exact paths and a backup in
    `<project>/.skilleto/backups/`.
- **0.6.0, skills.sh registry audits.** Read from `https://skills.sh/api/v1/skills/audit/<owner>%2F<repo>/<skill>`, with a
  user setting `audit_fail: block|review` (default `block`) in `~/.skilleto/config.json`.
- **0.7.0, parallel subagent review.** Areas and candidates are reviewed by subagents; the decision stays with the main
  agent.
- **Project files.** `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `SECURITY.md`, three issue forms (bug, feature or host,
  wrong decision) and a PR template.
- **Install.** Still through `npx skills add <source> --skill <name> -a <host>`, pinned to a full reviewed commit when the
  CLI supports it. Project scope only.
- **Tests.** Still mainly paid `claude -p` and `codex` sessions (`tests/run_*_suite.py`), plus Python case files. Never
  run here.

**Overlaps.** Both projects share:
- the same judgment core (DESIGN section 7 came from it): no install by default, reuse first, untrusted fetched content,
  consent before install;
- full-commit pinning;
- backups before overwrite;
- a record of installs: upstream's JSONL history, our lock and `skills-ledger.md`;
- uninstall of only what the tool installed.

**Differences:**

| Topic | Skilleto v0.7.0 | skilleto-guard v0.1 |
|---|---|---|
| Enforcement | Markdown only; it states that "Markdown cannot enforce sandboxing" | `skill-gate` CLI, Claude Code hooks and permission rules |
| Install path | `npx skills add`, canonical files in `.agents/skills/` linked from host paths | `skill-gate install` copies a quarantined, hashed tree into `.claude/skills/<name>` |
| Scanning | the agent's own review, plus skills.sh audits | own rules plus SkillSpector (pinned), deterministic verdict |
| skills.sh audits | implemented (0.6.0) | DESIGN 4.1 step 5 only: optional, not implemented in v0.1 |
| Decision codes | `NO_INSTALL`, `REUSE_EXISTING`, `RECOMMEND`, `INSTALL_APPROVED`, `BLOCK` | `NO_INSTALL`, `REUSE_EXISTING`, `RECOMMEND_ONLY`, `PROPOSE_INSTALL`, `REJECTED`; `BLOCK` is the gate verdict |
| Scope | project only | project or user |
| Hosts | Claude Code and Codex (skill text) | the CLI anywhere; enforcement only in Claude Code |

**Conflicts with skill-gate (when both are in one project with enforcement on):**
1. **Installing through Skilleto is blocked.** Upstream's install step is `npx skills add ...`. The skill-gate hook and
   `permissions.deny` deny `npx skills add` and `skills add|install|update|remove` (DESIGN 5).
2. **Upstream's uninstall and restore are blocked.** Removing or restoring files under `.claude/skills/` or
   `.agents/skills/` with `rm`, `cp` or `mv` is denied by the hook (protected paths, read-only commands only).
3. **`audit` reports Skilleto's installs.** A skill installed by the Skills CLI outside the gate shows up in
   `skill-gate audit` as untracked. Upstream's `skills-lock.json` and our `skill-gate.lock.json` do not clash.
4. **Shared trigger: fixed.** Our SKILL.md description used upstream's trigger "Use Skilleto", so with both skills
   installed both matched (the names differ, so our name-collision guard does not fire). Since the owner's fix of
   2026-12-14 our trigger is "Use skill-gate"; `tests/test_skill_text.py` keeps the old one out of the skill and the
   READMEs. Both READMEs describe conflicts 1 to 3 under Limits.
5. **Not conflicts.** Upstream's ledgers and config under `.skilleto/` and `~/.skilleto/` are not protected by our hook.
   Reading skills.sh audits is a network read. Upstream's own install command for Skilleto
   (`npx skills add ... -g`) is the owner's to run in their own shell; our hook denies it inside an agent session.

These conflicts are what the integration below would remove: with skill-gate present, Skilleto would install and
uninstall through `skill-gate`, which the hook asks the owner about instead of denying.

## Draft issue for sgtkingo/Skilleto (not opened)

Form: "Feature or host request" (`.github/ISSUE_TEMPLATE/feature_request.yml`). Its fields are Problem (required),
Proposal (required) and the Contribution checkbox. The text follows CONTRIBUTING:
- the issue comes before any larger work;
- nothing is added to `skills/skilleto/` except Markdown;
- no safeguard is weakened;
- it offers the version bump and a scenario in `tests/scenarios.md`.

The repository URL is a placeholder until the repo is public. Nothing is opened before the owner says go.

**Title:** `[Feature] Optional: install and uninstall through skill-gate when it is installed`

**Problem**

> Skilleto's judgment layer (no install by default, reuse first, fetched skills as untrusted data, consent before
> install) is the starting point of a fork I built: skilleto-guard, <https://github.com/MilJav11/skilleto-guard>
> (placeholder, still private). Thank you for the idea and for allowing the fork under MIT.
>
> The fork adds `skill-gate`, a small standard-library Python CLI. For each skill it pins the full commit, quarantines
> the files, runs deterministic rules and a pinned static scanner (NVIDIA SkillSpector), and gives a verdict of
> PASS, REVIEW or BLOCK. It installs only with a token bound to that exact tree. In Claude Code, hooks and permission
> rules make it the only path into skill folders, so `npx skills add` is denied there.
>
> In a project that uses both, with skill-gate's hooks on:
>
> - Skilleto's install step (`npx skills add`) is denied, even after the user approved it;
> - its uninstall and restore from backup (removing or copying files in `.claude/skills/` or `.agents/skills/`) are
>   denied;
> - skills it installed outside the gate show up in `skill-gate audit` as untracked.
>
> The fork no longer uses Skilleto's trigger "Use Skilleto"; its own skill answers to "Use skill-gate", so the two
> skills do not compete for the same request.

**Proposal**

> An optional branch in `references/provisioning.md` and `references/history.md`. It is Markdown only, with no script,
> MCP server or dependency in `skills/skilleto/`.
>
> - If `skill-gate` is on PATH (`command -v skill-gate`), Skilleto uses it for the reviewed candidate:
>   1. `skill-gate check <owner/repo>@<full commit> --skill <name> [--path <folder>]`. Skilleto reads the JSON verdict
>      and findings as more evidence for its own review.
>   2. After the user's explicit consent, which Skilleto asks for exactly as today:
>      `skill-gate install ... --scope project --token <token from check>`.
>   3. Uninstall uses `skill-gate uninstall <name> --scope project`. Listing uses `skill-gate list`.
> - If `skill-gate` is not installed, behaviour is unchanged.
>
> This removes the three conflicts above: every write to a skill folder goes through `skill-gate`, which the hooks
> allow after the user's approval, and the gate's lock records the install.
>
> Effect on safeguards: none is relaxed.
> - Skilleto's own review, its `audit_fail` handling and its consent gate stay as they are.
> - The stricter result wins: a gate BLOCK is a Skilleto `BLOCK`, and a Skilleto `BLOCK` is never installed through the
>   gate.
> - Skilleto's history entry can still be written from the install result.
>
> Token use: one short paragraph in each of the two reference files, read only when provisioning.
>
> I would bump `metadata.version` (minor) and add a scenario to `tests/scenarios.md`. Happy to adjust the approach first.

**Contribution:** `[x] I would like to work on this myself`. The owner decides whether to tick it.

Notes for the owner, not part of the issue:
- The text gives no install instructions for skill-gate. It links the repository only.
- A pull request follows only after the maintainer agrees on the approach (CONTRIBUTING: "Open an issue before larger
  work").
- Security reports would go through his `SECURITY.md`, not an issue. This proposal is not a security report.

## Final steps for the owner

Nothing here has run. Each step starts only after the owner's go, in this order. `<R>` is the tip of
`agent/20261212-093927` at that moment, and `<P>` is the pin commit; Claude reports both full SHAs.

0. **Pin commit P (Claude).** The commit changes only `install.sh` (`tag="v0.1.0"`, `commit="<R>"`). Claude shows its
   diff and a full suite run on its index, then commits after the owner's OK.
1. **R1** merge: push `<P>` to `main` (fast-forward only), repo still private.
2. **R2** tag `v0.1.0` on `<P>` and push the tag.
3. **R3** make the repo public.
4. **R4** build `install.sh` and `SHA256SUMS` from the tag.
5. **R5** create the release with both files. Use this notes text (owner answer 8) instead of the one in the R5 block
   above:

   ```sh
   cd ~/sg-release-v0.1.0 && gh release create v0.1.0 install.sh SHA256SUMS --repo MilJav11/skilleto-guard --title "skill-gate v0.1.0" --notes "First release of skilleto-guard, a fork of sgtkingo/Skilleto. Its versions are its own: Skilleto has its own version line (v0.7.0 today). Download install.sh and SHA256SUMS, check the checksum, read the script, then run it. See the README (Install, Limits)."
   ```

6. **R6** download test on a clean temporary HOME. It ends with `SAME` and the radar list in the config folder.
7. **R7** the shortened live test below.
8. **Post the issue** to sgtkingo/Skilleto only after R7 passes, so the linked repository is public and its release
   works.
   - Use the web form "Feature or host request" (Issues, New issue).
   - Paste the draft from "Draft issue for sgtkingo/Skilleto": the title, Problem, Proposal and the Contribution box.
   - Before posting, remove "(placeholder, still private)" from the link.

If any step fails, stop there and report it. Do not tag again and do not move `main` back.

### Shortened live test (at most 30 minutes)

The commands are the blocks in `docs/G5c-live-test.md`, with `SGH="$SGT/home"` from R6. The expected results are the
ones in its table.

| Step | Kept because | Time |
|---|---|---|
| set `SGH` and `SGP`, then L1 `enable claude-code` | setup for the rest | 1 min |
| L2 `check` of `react-best-practices` at the pinned commit, then read every finding | the real override needs a real BLOCK | 5 min |
| L3 `install ... --override "<reason>"` | **real `--override` of a BLOCK skill**; check the lock entry (`verdict: BLOCK`, `override`) | 3 min |
| L4 write `live-note`, `adopt`, `uninstall` | **uninstall of an adopted skill**; the folder must be in the backups, not deleted | 3 min |
| L5 `try` of `grill-me` | **try**; then `rm -rf` the printed folder | 3 min |
| L6 `radar` with no flags | **radar** from the installed default list; digest and `seen.json` in `$SGH/.config/skill-gate/radar/` | 10 min |
| clean-up (`rm -rf` of the `try` folder, then `"$SGP" "$SGH"`) | | 1 min |

Dropped for time: L7 `audit`. It is covered by the test suite. Any result that differs from the table is reported, not
tuned away. Record the results in a "Live test G5c" section of this file.

## Release v0.1.0 published and live-tested (2026-12-15)

`main` and the tag `v0.1.0` are on origin at `b4a4e31` (pin commit P; the installer downloads `44f3e7e`, commit R). The
repository is public and the release has `install.sh` and `SHA256SUMS`. The download test (R6) and the shortened live test
(R7) passed with every expected decision. Report: `reports/G5c-release-live-test.md`. Its backlog for v0.1.1 (not done):
the README wording about partial scans (EN line 137, SK line 138), the `install.sh` header wording, and an optional
wrong-order uninstall test. The owner's own runtime is older than R and is updated from the verified asset.

## Release v0.1.1 (2026-12-16)

Wording and CI release. No change to policy or to any code in `skill_gate/` except one docstring.

### What changed (commits on `agent/20261212-093927`, in order)

| Commit | Subject |
|---|---|
| `c7e36a5` | README: v0.1.1 wording for PyPI warning and partial scans (precise PyPI package description; only partial scans outside `PARTIAL_ALLOWED_REASONS` are never overridable; adopt example uses v0.1.1) |
| `256eea1` | README: claims match what was tested; DESIGN: the supported path ("One guarded path"; `ask` rules prompt in default and auto mode, live-tested in auto; `bypassPermissions` warning in the text and in Limits; DESIGN line 34 says "the supported path for writing into skill folders", owner-approved edit) |
| `d0f9b03` | install.sh: header wording matches the README (comment in `install.sh` and the docstring of `skill_gate/__init__.py`, both owner-approved; no code change) |
| `010edfd` | Add CI: `.github/workflows/tests.yml` (push to `main`, pull requests; `ubuntu-24.04`; `contents: read`; no secrets; `actions/checkout` v6.1.0 pinned to `d23441a48e516b6c34aea4fa41551a30e30af803`, a lightweight tag; no `setup-python`, no `pip`; fails unless `python3` is 3.12+ and `python3.12` exists; full suite with a temporary `HOME`); tests badge in both READMEs |
| `8a57c4e` | Pin install.sh to v0.1.1 (`tag="v0.1.1"`, `commit=010edfde0098a6da67811519cb3e656b1626ab54`, the CI commit) |

### Release facts

| Item | Value |
|---|---|
| Release commit R | `010edfde0098a6da67811519cb3e656b1626ab54` (the code that `install.sh` downloads) |
| Pin commit P | `8a57c4e333bb4deca76b46a51d4345af8c87cf5a` (changes only `install.sh`) |
| Tag | `v0.1.1`, annotated, tag object `0639b495456333a1ae4ba30402c5d155e4f49974`, points at P |
| `main` on origin | P (fast-forward from `77afbce`); the tag was pushed alone after CI was green |
| Release assets | `install.sh` (sha256 `263dc49cabb21e83a6877e651b3ed8c838f50695dd6926558d079e3fc9d97add`, 258 lines, 9939 bytes), `SHA256SUMS` |
| CI on P | green: `Ran 851 tests`, `OK (skipped=6)`. Locally 4 are skipped; the 2 extra CI skips were not identified (probably user namespaces or the real scanner) |
| Pre-push scan | 5 commits since `77afbce`: 0 secret hits, 0 personal-data hits, 0 suspicious file names (counts only; not checked: plain words "token" and "secret" one by one, binary files) |
| Local suite before each commit | 851 tests, OK, 4 skipped; also run in a shallow clone with an empty environment and a temporary `HOME` |

Reported by the owner (Claude did not see the output): the download test from the public release URL ended with `SAME` against
`010edfd`, and the owner's real runtime was updated from the verified asset and ended with `SAME`.

### Not verified

- macOS.
- Why Claude Code showed its own prompt text instead of the hook's reason (open since G5c).
- `bypassPermissions` is documented as skipping the prompts; it was not tested.
- The README sentence that deleting the runtime before the hooks can stop the agent's tools (the wrong-order uninstall test was skipped).

### Remaining backlog (not done, none blocks use)

1. The tree hash ignores file modes: a `chmod` after `check` changes neither the hash nor the token (also in README, Limits).
2. `__pycache__` folders are outside the install manifest.
3. Optional: record the observed permission prompt text in `docs/G2-enforcement.md`.
4. Optional: run the wrong-order uninstall test once and keep or soften the README sentence.
5. Wait for real feedback before adding features.

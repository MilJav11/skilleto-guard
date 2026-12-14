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

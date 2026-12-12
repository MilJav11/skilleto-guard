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

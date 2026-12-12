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

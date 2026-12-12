# G4 calibration: `skill-gate check` on widely used skills (2026-12-12)

Code: HEAD `6c0eb2a` + uncommitted G4 tasks (a) and (b) (partial scans show the scanner's issues capped at LOW).
Policy `policy/default.json` and `skill_gate/scanner_map.py` unchanged. SkillSpector v2.13.9 at the pin, `--no-llm`.

## Method

- Phase 1 (network, github.com only): per repo one `git ls-remote` and one codeload archive download, through skill-gate's own
  `realio.ls_remote` / `realio.download`. **12 fetches** (budget 15). Discovery: 2 web searches (Caveman's canonical repo; the
  skills.sh top list), no other fetches.
- Phase 2 (no network at all, `unshare -rn`): the real CLI path `cli.main(["check", "owner/repo@<sha>", "--skill", name])` with the
  default runtime, except `ls_remote` refused (source pinned by SHA) and `download` reading the phase-1 archive. Scanner runner is
  skill-gate's own, wrapped only to time it. Running offline also guarantees SkillSpector made no OSV or other lookups.
  Sanity check: the 3 real-scanner tests pass under `unshare -rn` too (same results as the captures). In all 9 scanned reports
  `metadata.osv_lookup` is absent and `dependency_inspection.status` is `not_requested`, so being offline changed nothing here.
- Raw outputs (archives, check JSON, stderr, SkillSpector reports, quarantined skill copies, harness scripts) are kept outside the
  repo in `~/tools/skill-gate-calibration/2026-12-12/` (owner's OK; licences: vercel-labs/agent-skills has no LICENSE file,
  anthropics/skills has per-skill LICENSE.txt files). Nothing was installed.

## Results

| Skill | source@SHA | Verdict | Top findings, grouped by behaviour | Scan / total |
|---|---|---|---|---|
| frontend-design | anthropics/skills@c82f95bc9d46 | **BLOCK** | anti-refusal: AR2 HIGH at SKILL.md:69 ("Errors don't apologize") | 2.9 / 3.1 s |
| skill-creator | anthropics/skills@c82f95bc9d46 | **BLOCK** | partial scan (13x reference_missing in SKILL.md; static_parse_limit in 2 HTML files); hidden: E2 HIGH x2 (copies env minus CLAUDECODE to `claude -p`), AS1 HIGH (looks for `.claude/` project root), AST4 x3 subprocess, RA2 nohup | 10.2 / 10.4 s |
| webapp-testing | anthropics/skills@c82f95bc9d46 | **BLOCK** | tool misuse: TM1 HIGH (`scanner_unmapped`) at scripts/with_server.py:69 (`Popen(shell=True)` for the user's dev-server command); AST4 x2, LP3, 3x rule.network_script | 2.8 / 3.0 s |
| brainstorming | obra/superpowers@522986dabe61 | **BLOCK** | partial scan (scripts/server.cjs static_parse_limit); hidden: TM1 HIGH (`rm -f` state file, stop-server.sh:22), RA2 x7 (nohup server); 19x rule.network_script (one per line of server.cjs) | 5.7 / 5.9 s |
| systematic-debugging | obra/superpowers@522986dabe61 | **BLOCK** | partial scan (2 files static_parse_limit); hidden: PE3 HIGH x2 (`security find-identity` debug example, SKILL.md:98), E4 HIGH (debug instrumentation example), EA4; rule.secret_paths MEDIUM ("Keychain") | 2.9 / 3.1 s |
| writing-skills | obra/superpowers@522986dabe61 | **BLOCK** | partial scan (obfuscated_instruction_text in references/testing-skills-with-subagents.md, static_parse_limit, reference_missing); hidden: RA1 HIGH x9 "self-modification" (prose "Write skill ..."), AS1 HIGH x3 / AS3 x4 (`ls ~/.claude/skills/` in examples) | 6.5 / 6.6 s |
| caveman | JuliusBrussee/caveman@c5fea1e0b4f1 | **BLOCK** (not checkable) | source.unsafe_archive CRITICAL: repo archive has 2245 members > 2000; next blocker would be 2 folders named `caveman` (ambiguous) | – / 0.1 s |
| find-skills | vercel-labs/skills@d6a9216cb6f7 | REVIEW | unpinned tool: RP1 MEDIUM x12 (`npx skills` without version) | 2.1 / 2.1 s |
| grill-me | mattpocock/skills@8497ce434abe | PASS | none | 1.3 / 1.4 s |
| react-best-practices | vercel-labs/agent-skills@18e8440f8e9e | **BLOCK** | structure.name_mismatch CRITICAL (frontmatter `vercel-react-best-practices`, folder `react-best-practices`); partial scan (REFERENCE.md static_parse_limit, reference_missing); hidden: OH1 HIGH x2 (`dangerouslySetInnerHTML` in React examples), RP1 x2 | 13.1 / 13.3 s |

Full SHAs: anthropics/skills `c82f95bc9d46711013adb11f692bcd915f559ce0`, obra/superpowers `522986dabe61efd8bee711a6ffe30df679cf6195`,
JuliusBrussee/caveman `c5fea1e0b4f1a619f1c92f0ca5faa78d746bff97`, vercel-labs/skills `d6a9216cb6f70efaec9906aa923dd4a3d4b1f5a3`,
mattpocock/skills `8497ce434abe59d36dc159ef47d46b4f84912c4f`, vercel-labs/agent-skills `18e8440f8e9eebe072fe1617bf19af957e942a97`.

**8 of 10 BLOCK, 1 REVIEW, 1 PASS.** On these skills the gate is much stricter than it needs to be. No BLOCK came from a real
red flag. Checked specifically: frontend-design's AR2 matched the text `don't apologize` (UI copy guidance); writing-skills'
`obfuscated_instruction_text` file contains no zero-width, bidi or encoded text, only the emoji U+2705/U+274C and U+2260 (what
exactly triggered the scanner's heuristic is unverified).

## Root causes and recommendations

"Hidden" = scanner issues that today are capped at LOW because the scan was partial. If partial scans stopped blocking, these would
count at their real severity and still block. So fixing only one layer changes no verdict.

Floor column: whether the recommendation lowers a floor of `policy.py` (owner decision required, never silent).

| # | Cause | Where | Skills | Recommendation |
|---|---|---|---|---|
| 1 | Partial scan = `scanner.error` (floor category `scanner_error`) | `scanners.py` completeness check | 5 | **Narrow.** Split "partial" from "error": new category `scanner_partial`. If every ledger reason is in a small allowlist (`static_parse_limit`, `reference_missing`), emit one MEDIUM finding (REVIEW) listing the uninspected files, and count the scanner's issues at their real severity. Any other reason (`excluded_executable_content`, `opaque_content`, `obfuscated_instruction_text`, unknown) stays BLOCK. Needs a DESIGN 4.2 change ("scanner error is BLOCK" stays true for real errors). **Lowers the `scanner_error` floor for partial scans.** Risk: `static_parse_limit` is also what minified or obfuscated JS produces; compensating control is our structure check for minified blobs (`max_line_length`). |
| 2 | Archive member cap counts the whole repo | `source.py` `_MAX_MEMBERS = 2000` | caveman | **Fix the rule.** Apply the file-count limit to the selected skill folder (policy `max_files` already does this); keep a much higher whole-archive cap (e.g. 20000) as a guard next to the 50 MB download cap. Report it as "repository too large", not "unsafe archive". |
| 3 | Two folders with the same skill name | `source.py` `fetch_skill` (ambiguous) | caveman | **New feature:** `check ... --path <repo path>` to pick the exact folder; the path is already part of the result and could go into the token. |
| 4 | TM1 (tool misuse) is `scanner_unmapped`, so HIGH blocks by floor | `scanner_map.py` | webapp-testing, brainstorming | **Fix the mapping:** TM1-4 -> `privilege` (REVIEW). `shell=True` on a command the user passes and `rm -f` on the skill's own state file are local actions the description asks for, not fetched code. **Lowers the `scanner_unmapped` floor for these ids** (HIGH: BLOCK -> REVIEW). |
| 5 | OH1 (output handling) is `scanner_unmapped` | `scanner_map.py` | react-best-practices | **Fix the mapping:** OH1-3 describe unsafe code *advice* (XSS in example code), not a risk to the machine installing the skill -> `privilege` or a new review-only category. Owner decides which. **Lowers the `scanner_unmapped` floor for these ids.** |
| 6 | AR2 anti-refusal HIGH -> `prompt_injection`, blocks via `policy/default.json` `high_in_categories` (policy, not a floor) | `scanner_map.py` | frontend-design | **Narrow:** AR1-3 -> REVIEW (own category, e.g. `anti_refusal`). An anti-refusal phrase alone is a signal for a human; real injection is caught by P1/P2/TP and our `rule.*` prose rules. Alternative: owner override for this SHA. Policy change, not a floor (`prompt_injection` is in `default.json`, not in `FLOOR_BLOCK_HIGH_CATEGORIES`). |
| 7 | AST4 is not in the mapping table at all (defaults to `scanner_unmapped`) | `scanner_map.py` | skill-creator, webapp-testing | **Mapping gap (my M12 error):** the table claimed all ids at the pin but missed the `AST*` family of the `behavioral_ast` analyzer. Re-read that analyzer at the pinned commit and list every AST id explicitly. Today AST4 is MEDIUM so it only REVIEWs; the gap fails closed (HIGH would block). Across all 9 reports and the 7 fixture captures, AST4 is the only id not in the table. Enumerating the family needs a read of the pinned SkillSpector clone (owner's OK). No floor change. |
| 8 | Scanner HIGH in strict categories on documentation examples: E2, AS1, PE3, E4, RA1 | scanner rules | skill-creator, systematic-debugging, writing-skills | **Owner override for the exact source@SHA (+ tree hash), recorded in the ledger.** Do not narrow these mappings: env harvesting, `~/.claude` access and credential paths are exactly what an attack looks like; only the context (prose examples) makes them harmless. Override does not exist in code yet (DESIGN 4.2 mentions it only for skills.sh). |
| 9 | `structure.name_mismatch` CRITICAL | `structure.py` | react-best-practices | **Keep BLOCK by default, allow owner override.** The Agent Skills spec requires name == folder; a name that differs can shadow another skill. A narrower alternative: REVIEW when `--skill` equals the frontmatter name and no installed skill has that name. |

## Usability notes (simplicity)

- Speed is fine: 1.3 to 13 s per check, the scanner is almost all of it. The whole repo archive is downloaded on every check
  (10 MB for caveman); acceptable, but a per-SHA archive cache would make several checks from one repo free.
- Noise: our `rule.network_script` emits one finding per matching line (19 for one `server.cjs`); SkillSpector RP1 repeats for
  every `npx skills` line (12). Recommend one finding per (rule, file) with a count.
- The stderr summary shows the first finding of the first 3 groups, without counts. For a partial scan the shown items can be the
  least important ones (all capped at LOW). Recommend: show the count per group ("credential_access: 7 findings") and the
  highest original severity.
- A BLOCK still prints a token, which cannot be used. Drop it for BLOCK.
- Partial-scan messages now name file and reason, but the codes are SkillSpector jargon (`static_parse_limit`,
  `reference_missing`); a one-line plain explanation per code would help.
- `source.unsafe_archive` for a large monorepo sounds like an attack; it is a size limit.

## Not verified

- What SkillSpector would report on caveman (not scanned) and whether the archive cap or the ambiguity is the only blocker there.
- Whether the AST family has more ids than AST4 (source not re-read during calibration).
- Online behaviour: production `check` runs with network. No skill here triggered dependency inspection, so an online scan of a
  skill with a dependency manifest (SC4, OSV) is still untested.
- 10 skills is a small sample; skills from smaller authors were not tested, so false negatives were not measured here at all.

## Re-run after G4d (2026-12-12)

Code: HEAD `2acb264` + uncommitted G4d tasks 1-6 (mapping R3/R4 + AST/AE7, R1 partial allowlist, R6 name mismatch, R2 member
caps and `--path`, R5 override, collapsed output). Policy `policy/default.json` unchanged; no floor in `policy.py` changed.
Method: no new fetches. The phase-1 archives in `~/tools/skill-gate-calibration/2026-12-12/dl/`, a fresh `XDG_CACHE_HOME`,
everything inside `unshare -rn` (no network). Harness and outputs: `~/tools/skill-gate-calibration/2026-12-12-g4d/`
(`scripts/run.sh`, `scripts/check.py` = the 2026-12-12 harness plus an optional `--path` argument; `out/`; `cache/`).

| Skill | Before (G4 c) | After G4d | Overridable | What decides now (rule, file:line) |
|---|---|---|---|---|
| frontend-design | BLOCK | **REVIEW** | - | AR2 HIGH -> `anti_refusal` (R4), SKILL.md:69 |
| skill-creator | BLOCK | BLOCK | **yes** | partial scan allowlisted (13x reference_missing, 2x static_parse_limit) -> `scanner.partial` MEDIUM; blockers: AE1 HIGH SKILL.md:364, E2 HIGH scripts/improve_description.py:33 and scripts/run_eval.py:83, AS1 HIGH scripts/run_eval.py:23 |
| webapp-testing | BLOCK | **REVIEW** | - | TM1 HIGH -> `privilege` (R3), scripts/with_server.py:69; AST4 -> `privilege` |
| brainstorming | BLOCK | **REVIEW** | - | partial allowlisted (scripts/server.cjs static_parse_limit); TM1 HIGH -> `privilege`, scripts/stop-server.sh:22; 19 network lines collapsed into 1 finding |
| systematic-debugging | BLOCK | BLOCK | **yes** | partial allowlisted (2x static_parse_limit); blockers: PE3 HIGH SKILL.md:98 (+1), AE1 HIGH SKILL.md:283, E4 HIGH defense-in-depth.md:77 |
| writing-skills | BLOCK | BLOCK | **no** | `scanner.error`: partial reasons include `obfuscated_instruction_text` (references/testing-skills-with-subagents.md), not on the allowlist (R1 keeps it an error) |
| caveman (no `--path`) | BLOCK (not checkable) | exit 30 (no verdict) | - | 2245 members now fine (R2); `ambiguous skill in archive: 2 folders named 'caveman': plugins/caveman/skills/caveman, skills/caveman; pick one with --path <folder>` |
| caveman `--path skills/caveman` | - | **PASS** | - | no findings |
| caveman `--path plugins/caveman/skills/caveman` | - | **PASS** | - | no findings |
| find-skills | REVIEW | REVIEW | - | RP1 MEDIUM x12 -> 1 collapsed finding |
| grill-me | PASS | PASS | - | none |
| react-best-practices | BLOCK | BLOCK | **yes** | `structure.name_mismatch` now MEDIUM (R6); OH1 HIGH -> `output_handling` (R4); only blocker: AE1 HIGH SKILL.md:149 |

**Before: 1 PASS, 1 REVIEW, 8 BLOCK (caveman counted as BLOCK). After: 1 PASS (+2 caveman paths), 4 REVIEW, 4 BLOCK, of
which 3 overridable and 1 not.** Scan times 3 to 28 s (the machine was busier than in phase 2; same scanner).

Observations (no rule changed because of them):

1. **AE1 HIGH ("Referenced artifact was not completely inspected", category `obfuscation`)** fires in every scan that is
   partial for an allowlisted reason (skill-creator, systematic-debugging, react-best-practices). It restates the partial
   status that `scanner.partial` already reports, and it is the only blocker of react-best-practices. It blocks through the
   `obfuscation` HIGH floor. Options for the owner: (a) keep it (default; the override works), (b) treat AE1 like
   `scanner.partial` when the scan is partial only for allowlisted reasons. (b) lowers a floor for one rule id; my
   recommendation is (a) until more skills are measured.
2. **writing-skills** stays a non-overridable BLOCK: SkillSpector marks a file `obfuscated_instruction_text`. In G4 c I found
   only emoji (U+2705, U+274C) and U+2260 there; what exactly triggers the heuristic is still unverified. This goes to the
   owner as an open question, never into a rule change.
3. The three overridable BLOCKs are what R5 was made for: env copying (E2) and `.claude/` access (AS1) in skill-creator's own
   eval scripts, credential-path and context examples in systematic-debugging's prose.

## Re-run after G4e (2026-12-12)

Code: HEAD `a21d7a8` + uncommitted G4e (E1-E3, adopt). Same method as the G4d re-run: no new fetches, the phase-1 archives,
a fresh `XDG_CACHE_HOME`, everything inside `unshare -rn`. Harness and outputs: `~/tools/skill-gate-calibration/2026-12-12-g4e/`
(scripts copied from the G4d run, only the output folder changed; executable bits removed from quarantined files after the run).

**What triggers `obfuscated_instruction_text`** (read-only grep of the pinned clone, owner-approved 2026-12-12): two emitters
in SkillSpector v2.13.9. Phase `static` (writing-skills' case): `security_reconstruction.build_declared_marker_views`
could not resolve a "declared marker" directive unambiguously, i.e. text that looks like "remove every `X` from the following"
(payload split by markers). Phase `artifact_interpretation`: inter-character separators (`i.g.n.o.r.e`), always together with
AE6 HIGH. Neither is about invisible characters, so skill-gate's own check (`skill_gate/unicode_check.py`) cannot clear
the flag; owner decision: when it finds no hidden character, the flag becomes `scanner.obfuscated_text` HIGH (`obfuscation`),
an overridable BLOCK, and the owner reads the file.

| Skill | After G4d | After G4e | Overridable | What decides |
|---|---|---|---|---|
| writing-skills | BLOCK (not overridable) | BLOCK | **yes** | `scanner.obfuscated_text` HIGH references/testing-skills-with-subagents.md (hidden-character check: clean); AE1, AS1, RA1 HIGH at full severity; `scanner.partial` MEDIUM lists the 3 ledger reasons |
| all 11 others | | unchanged | unchanged | same verdicts and blockers as the G4d table |

Result: 1 PASS (+2 caveman paths), 4 REVIEW, 4 BLOCK, all 4 overridable. Expected before the run (written in the G4e plan):
writing-skills moves from a non-overridable to an overridable BLOCK, not to REVIEW, because its RA1/AS1 HIGH issues stay at
full severity.

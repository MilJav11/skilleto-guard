# Updating SkillSpector (G5a A4)

Goal: a new SkillSpector version never enters silently. The pin is `scanners.skillspector.pin` in `policy/default.json`
(`version`, `commit`); `skill_gate/scanner_pin.py` refuses a scanner whose installed commit differs from it. Rule ids
that `skill_gate/scanner_map.py` does not know map to `scanner_unmapped`, which is in `block.high_in_categories`: an
unknown HIGH or CRITICAL issue is a BLOCK, an unknown MEDIUM is REVIEW. Leaving a new id unmapped is therefore the
fail-closed default.

Pinned today: v2.13.9, commit `9af01233e8f77a83c230829787e243e56d5c24e7`, a clone at `~/tools/skillspector` with
`uv sync --frozen` and a symlink `~/.local/bin/skillspector` (layout from `docs/G4-prep.md`).

**Never install SkillSpector from PyPI** (`pip install skillspector`, `uv tool install skillspector`, `pipx install
skillspector`): the PyPI package is an unofficial redistribution with confirmed malicious code (OSV `MAL-2026-6561`,
`docs/G4-prep.md`). Only NVIDIA's git repository, at a full commit, with its lockfile.

## Steps

Each step names who runs it. Commands are one per block.

### 1. The owner fetches the new version into a new folder (network, owner's OK)

Clone into `~/tools`, never into a project, and do not start an agent session inside it (the repo has its own `skills/`
and `.opencode/` folders). Pick the release tag `<tag>` from NVIDIA's release page first.

```
git clone --no-checkout https://github.com/NVIDIA/SkillSpector.git ~/tools/skillspector-<tag>
```
```
git -C ~/tools/skillspector-<tag> checkout --detach <tag>
```
```
git -C ~/tools/skillspector-<tag> rev-parse HEAD
```
```
git -C ~/tools/skillspector-<tag> describe --tags --exact-match
```

The last command must print `<tag>`. Write down the 40-character commit from `rev-parse`. Nothing is installed or run yet.

### 2. Run the rule diff (Claude or the owner; no network)

```
~/.local/bin/python3.12 -I tool/skillspector_rule_diff.py ~/tools/skillspector ~/tools/skillspector-<tag>
```

Exit 0: no difference. Exit 1: a difference that needs the owner's decision (step 3). Exit 2: the script could not parse
a tree; stop and look at the message (a parse error is never "no difference").

The output lists:
- ids added and removed;
- ids whose default severity changed;
- changed dynamic emission sites: places where `rule_id` is not a literal, so a new id could hide there. Read those
  lines in the new source;
- every id of the new version that `scanner_map.py` does not map;
- a note with `scanner_map.py` ids that the new source no longer has (no effect on the exit code; a removed id is
  already listed under "removed").

Self-check: the pinned tree against itself gives exit 0, 115 ids, nothing unmapped and no missing `scanner_map` id
(2026-12-14).

### 3. The owner decides each new id

For every added or unmapped id: which skill-gate category, or none. **Default: leave it unmapped** (it keeps blocking at
HIGH). A severity change or a changed dynamic site needs a look at the new source, not a mapping change by default.

### 4. Claude updates the Claude-only files in the working tree, with tests (nothing is committed yet)

- `skill_gate/scanner_map.py`: the owner's categories, each new id in `tests/test_scanner_map.py`.
- `policy/default.json`: `scanners.skillspector.pin.version` and `.commit`. The pin is edited here, in the working tree,
  because the real-scanner test in step 6 checks the installed scanner against it; it is committed only in step 7.
- If the report format changed: `skill_gate/scanners.py` (it validates the v2.13.9 report).
- `skill_gate/scanner_pin.py` only if the version line or the install metadata changed.

### 4b. New captured reports (after step 5, no network)

The real-scanner test compares the live scanner with the captured reports in `tests/fixtures/skillspector-v2.13.9/`
(`REAL_REPORTS` in `tests/helpers.py`, also read by `tests/test_scanners.py`), so a new version needs new captures.
Capture them the same way as v2.13.9 (method in `tests/fixtures/skillspector-v2.13.9/README.md`): skill-gate's own
runner, `--no-llm`, the same fixture copies, the scan path replaced by `/q`, exit codes in `exit-codes.json`, under
`unshare -rn`. Store them in a new folder `tests/fixtures/skillspector-v<new>/`, point `REAL_REPORTS` and the docstrings
at it, and show the owner the diff between the old and the new captures. Every changed finding is explained before
step 7.

### 5. The owner installs the new version (network, owner's OK)

Read `pyproject.toml` and `Makefile` of the new tree first. Same layout as today:

```
cd ~/tools/skillspector-<tag> && uv sync --frozen --no-dev --python 3.12
```
```
ln -sfn ~/tools/skillspector-<tag>/.venv/bin/skillspector ~/.local/bin/skillspector
```

`scanner_pin.py` also supports `uv tool install git+https://github.com/NVIDIA/SkillSpector.git@<commit>` (40-character
commit, never a tag or branch). Rollback: point the symlink back to `~/tools/skillspector/.venv/bin/skillspector` and keep
the old pin.

### 6. Tests (no network)

The new pin from step 4 is committed only after these are green, together with the full suite.

```
SKILL_GATE_REAL_SCANNER=1 unshare -rn ~/.local/bin/python3.12 -m unittest tests.test_integration_skillspector -v
```

Then the offline calibration: copy `~/tools/skill-gate-calibration/2026-12-14-g5a/scripts/` to a new dated folder, set
`B` in its `run.sh` to that folder, run it under `unshare -rn`, and compare with the previous output:

```
unshare -rn bash ~/tools/skill-gate-calibration/<new>/scripts/run.sh
```
```
~/.local/bin/python3.12 -I ~/tools/skill-gate-calibration/<new>/scripts/compare.py ~/tools/skill-gate-calibration/2026-12-14-g5a/out ~/tools/skill-gate-calibration/<new>/out
```

Every changed verdict or finding is explained in the handoff before the commit.

### 7. Commit after the owner's OK

The full test suite, `git status` and the diff summary go to the owner first.

## How rule ids are extracted

Found by a read-only look at the pinned tree (2026-12-14). Every `*.py` file under `src/skillspector/` is parsed with
`ast.parse`; nothing is imported or executed. A rule id is a string literal of the form `[A-Z]{1,5}-?[0-9]{1,2}` in one of
these places:

1. The keyword `rule_id="X"` in any call (`AnalyzerFinding(rule_id="E1", severity=Severity.MEDIUM, ...)`). Severity: the
   `severity=` keyword.
2. A call, in the same file, to a function that has a parameter named `rule_id` (by bare name or `self.`/`cls.`),
   with positional arguments bound to the parameter names (`_finding("AE2", ..., severity="MEDIUM")` in
   `artifact_integrity.py`). Severity: the bound `severity` argument.
3. A tuple whose first element is an id (`("P3", "...", Severity.HIGH, PATTERNS)`, `("AR1", AR1_PATTERNS)`,
   `("YR1", Severity.CRITICAL)`); severity is the first `Severity.X` element, if any. A tuple of ids only
   (`recovery_rule_ids=("SSD-1", ...)`) adds each id.
4. The keys of dicts assigned to `RULE_ID_TO_CATEGORY`, `PATTERN_NAMES` or `_RULE_SEVERITIES`; the values of
   `_RULE_SEVERITIES` are severities.

`Severity.HIGH` and `"HIGH"` count as literal severities; anything else is kept as `dynamic: <source text>`, so a change
in that expression is a severity change. A `rule_id` that is not a literal is a dynamic site (file + source text,
counted); any added or removed dynamic site is a difference (exit 1), because a new id could be emitted there.

Limits: a tuple whose first element happens to look like an id is counted (fail closed: it shows up as an unmapped id
for the owner to dismiss). Ids that only come from data files (YAML, JSON, YARA rules) are not seen unless the Python
source names them; in v2.13.9 the YARA categories map to ids in `static_yara.py` (`_CATEGORY_MAP`, rule 3).

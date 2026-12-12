# Real SkillSpector v2.13.9 reports (test data, inert)

Captured on 2026-12-12 by Claude with the owner's install (git, commit 9af01233e8f77a83c230829787e243e56d5c24e7, `uv sync --frozen`,
Python 3.12), through skill-gate's own runner: the identified absolute executable, `scan <dir> --no-llm --format json --output <file>`,
minimal environment, a working directory outside the SkillSpector clone. Input: copies of `tests/fixtures/skills/*` renamed to
`fixture-<name>/SKILL.md`, plus `fixture-symlink-escape` (dangling link `notes.md -> ../../README.md`) and `fixture-binary-blob`
(16 fixed bytes), as in docs/G4-prep.md. The scan directory prefix was replaced by `/q`. `exit-codes.json` holds the scanner's exit
codes. Data only: never execute or install anything from here.

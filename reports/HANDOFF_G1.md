# Handoff G1: skill-gate core

Branch `agent/20261212-093927`, base `ca452de`. Committed as "Add skill-gate core (G1)" after the owner's OK.

Owner decisions at G1 approval: model.py/policy.py by Claude OK; review fixes up to ~30 lines per module by Claude (tested, listed);
DESIGN.md edits stay; HEAD moved = exit 5, quota = exit 6; prompt_injection HIGH = BLOCK; executor write allowlist OK;
commit trailer names the model actually running.

## What exists

- `skill_gate/` (stdlib only, Python 3.12): model, policy (evaluator), treehash, frontmatter, structure, rules, scanners (SkillSpector adapter),
  source (GitHub resolve + safe tar extraction), state (paths, lock `skill-gate.lock.json`, ledger, backups), gate (check / install / uninstall /
  list / audit), realio (git ls-remote, codeload download, scanner subprocess), cli.
- `bin/skill-gate` launcher (`#!/usr/bin/env -S python3.12 -I`). `try` and `radar` exit 30 "not available before G4".
- `policy/default.json`, `tests/fixtures/skills/` (5 inert fixtures), 15 test modules.
- `tool/executor.sh` (Mistral wrapper), `docs/G1-skill-gate.md` (module contract + review fixes).
- `tests/runs/` removed from the tree (staged deletion, history untouched).

## State

- `python3.12 -m unittest discover -s tests -t .`: 127 tests, OK, 3 skipped (real SkillSpector, behind `SKILL_GATE_REAL_SCANNER=1`).
- No real network path was exercised (`git ls-remote`, codeload). No scanner installed: a real `check` today BLOCKs with `scanner.error`.

## Executor runs (Mistral large4)

| Run | Module | Exit | Tests | Claude changes after review |
|---|---|---|---|---|
| g1-m1-a | treehash + frontmatter | 1 (wrapper bug) | frontmatter OK, treehash 3 fail | — (re-run) |
| g1-m1-b | treehash fix | 0 | OK | none |
| g1-m2-a | structure | 0 | OK | unreadable file fails closed |
| g1-m3-a | rules | 0 | OK | case-insensitive script suffix |
| g1-m4-a | scanners | 1 (wrapper bug) | OK | none |
| g1-m5-a | source | 5 (my own wrapper edit) | OK | uncompressed size cap, cleanup on any error |
| g1-m6-a | state | 1 (wrapper bug) | OK | none |
| g1-m7-a | gate | 0 | OK | symlinked cache dirs, copy rollback, lock shape in audit |
| g1-m8-a | cli + realio + launcher | 0 | OK | stderr sanitized (all lines), launcher +x |

8 tasks, 9 runs: 7 of 8 tasks passed their tests on the first run (M1 needed a second run); 3 of 9 runs needed no Claude change
(m1-b, m4-a, m6-a). Most Claude changes close gaps in Claude's own spec, not executor mistakes.
Each fix is pinned in `tests/test_review_fixes.py` and was mutation-checked (fix removed -> its test fails).

Executor wrapper bug: `diff` exits 1 when files differ and `set -e` stopped the script before the allowlist check (runs m1-a, m4-a, m6-a).
Fixed; for those runs the allowlist was checked by hand. Claude edited allowlisted files while later runs were in progress, so their
"changed files" lists include Claude's edits; the write-tool calls in the run logs show each run wrote only its own target files.

## Deviations from CLAUDE.md (owner to confirm)

- Claude wrote `skill_gate/model.py` and `skill_gate/policy.py` itself (security-critical exception, DESIGN section 8): the policy evaluator
  decides BLOCK/REVIEW/PASS and its floors must not be weakened; the shared model is its input. Specs + tests for the rest were Claude's, code Mistral's.
- Claude applied small review fixes (7 items, roughly 80 lines in total) directly in executor-owned modules instead of sending them back to Mistral.
  CLAUDE.md allows Claude implementation only after a third failure.
- Claude edited `docs/DESIGN.md` with the owner's G1 decisions (layout, lock rename, REJECTED, Python >= 3.12, new section 13).
- Fixture `noisy-legit` used `api.github.com`; moved to `api.example.invalid` (hard rule on fixture hosts).

## Open for G2+

- Install target symlink check is incomplete: `is_symlink()` checks only the last path part. If `<project>/.claude` or `.claude/skills` is a
  symlink, `install` copies and `uninstall` rmtrees outside the computed folder. Recommended: the same resolved-parent check as for the cache, in G2.
- Verify the SkillSpector CLI flags and JSON schema (`scanners.py` is an assumption) once the owner approves installing it.
- Category mapping of scanner findings is substring-based; an unmapped HIGH category becomes `other` (REVIEW, not BLOCK).
- `install.sh` changes (pin a tag, install skill-gate) not done.
- Hook (PreToolUse), SKILL.md of the skill, `permissions.ask` settings: G2.

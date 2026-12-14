# G0: upstream map (what is kept, changed, dropped)

Upstream: `sgtkingo/Skilleto` v0.4.0, HEAD `ca452de`. 1,109 tracked files: 1,069 are generated run evidence in `tests/runs/` (inventoried and pattern-scanned, two samples opened, not read) and 40 are hand-written or evidence notes. Of those 40: 30 read in full, 5 skimmed (head only: `results-before-native.md`, `evidence/controlled-*.md`, the two Codex logs), 5 not opened (`tests/evidence/behavior/*`, run outputs of the upstream fixtures).
Read against `docs/DESIGN.md` v0.1. Nothing from upstream was executed. This file is a proposal; the owner decides.
G5a (2026-12-14): every row marked **Drop** and the replaced upstream skill, fixtures and scenarios were removed from the tree (`git rm`);
they stay in git history and in the upstream repository. Rows say "Removed in G5a".
G5b (2026-12-14): the README row below says "Slovak" as decided at G0; since 2026-12-14 the owner wants `README.md` in English and `README.sk.md` in Slovak, same content (DESIGN section 3). Both were rewritten in G5b.

## What upstream is

A pure-instruction skill (`skills/skilleto/`: `SKILL.md` + 5 references, 29 kB, 6 files, no scripts, no symlinks, no broken links). It tells the host agent to check existing capabilities, search skills.sh via `npx skills find`, review the candidate by reading it, and install with `npx skills add` after consent. There is no code that enforces any of it; that is the gap DESIGN section 2 addresses.
`tests/` has no unit tests. It holds two live-agent runners (`run_claude_suite.py`, `run_codex_suite.py`, stdlib only) that start real `claude -p` / `codex` sessions, plus 1,000+ generated evidence files (`tests/runs/`, 15 MB).

## Map

| Upstream path | Verdict | Notes |
|---|---|---|
| `LICENSE` | **Keep** | MIT, `Copyright (c) 2026 sgtkingo`. Add the fork's own copyright line below it (DESIGN section 12). |
| `.gitattributes`, `.gitignore` | **Keep** | `*.sh` forced to LF is needed for hooks. Add `.cache/`-style entries only if needed. |
| `skills/skilleto/SKILL.md` (3.9 kB) | **Change** | Becomes `skills/skilleto-guard/SKILL.md`, target <= 3.5 kB, `name` = folder name. Keep: decision default NO_INSTALL, "untrusted data" boundary, consent before network, report contract. Replace: all `npx skills add` provisioning with `skill-gate`. **Removed in G5a** (the whole `skills/skilleto/` folder, SKILL.md and 5 references; `skills/skilleto-guard/` replaced it in G3). |
| `references/workflow.md` (6.7 kB) | **Change** | Basis of the single merged `references/workflow.md` (<= 6 kB). Keep: assess-before-acquire, quick/full modes (decide in G3), decision states, stop conditions, report format. |
| `references/security-policy.md` (4.3 kB) | **Change, mostly drop** | Review-by-reading is replaced by `skill-gate check`. Keep the threat-indicator list as seed for the deterministic rules in DESIGN 4.1 step 3. **Removed in G5a.** |
| `references/provisioning.md` (7.0 kB) | **Drop** | The whole procedure moves into `skill-gate install/uninstall` (pin, backup, verify, rollback). Keep only "disk vs session activation" as one paragraph. **Removed in G5a.** |
| `references/discovery.md` (5.2 kB) | **Change, shrink** | Keep the page/query budget idea and "stale listing" check; fold into workflow.md. CLI consent rule stays. **Removed in G5a.** |
| `references/semantic-matching.md` (2.0 kB) | **Change, shrink** | Fit HIGH/MEDIUM/LOW and "fit is separate from risk" become 3-4 lines in workflow.md. **Removed in G5a.** |
| 5 references -> 1 | | 29 kB -> about 9.5 kB total (about 67% cut). |
| `install.sh` (221 lines) | **Change** | Good logic worth reusing: manifest of checksums, update/check modes, backup, no overwrite of edited copy. Must change: repo name, skill name, `.skilleto-sha256`, default `ref=main` (moving; DESIGN requires a pin), and it must install `skill-gate`, hooks and settings template too. Never run as-is. |
| `install.ps1` (237 lines) | **Drop for v0.1 (recommended)** | Hooks are bash; native Windows would get the judgment layer without enforcement, which is misleading. WSL/Linux/macOS only in v0.1, document it. **Removed in G5a.** |
| `POC/install.sh`, `POC/install.ps1` | **Drop** | Stubs that download and execute upstream's `main` installer. In a fork they would run foreign code. **Removed in G5a.** |
| `README.md` | **Change** | Rewrite in Slovak (DESIGN section 3). Keep the credit and the honest "what it is not". Drop `curl \| sh` / `irm \| iex` as the headline install (the fork's own gate flags that pattern): document download, read, then run. |
| `docs/PROJECT.md` | **Drop** (cite) | Upstream vision; fork has DESIGN.md. Link from README as credit. **Removed in G5a**; README links the upstream copy, G5b writes the credit. |
| `docs/README.md`, `docs/DEPLOY.md`, `docs/PLAN.md` | **Drop** | Describe the upstream PoC and its installer. Useful facts worth keeping are already harvested above (personal skill shadows project skill; reading a global skill's references may need approval). **Removed in G5a.** |
| `docs/mvp/PLAN.md`, `docs/mvp/DEPLOY.md` | **Drop** | MCP-server MVP, explicitly out of DESIGN scope. Two ideas to reuse: plan/approval digest bound to inspected bytes (our token), and "never trust an LLM-generated `approved=true`" (our `permissions.ask`). **Removed in G5a.** |
| `tests/scenarios.md` (P01-P24) | **Change** | Source for the G3 behavioral scenarios (DESIGN section 10 has 6; P07, P10, P13, P21 map directly). Rewrite expectations for `skill-gate`. **Removed in G5a**: its role passed to `docs/G3-scenarios.md` in G3. |
| `tests/fixtures/injection/candidate.md`, `incomplete/candidate.md`, `candidates.md` | **Change** | Inert and well made (`.invalid` host, named `candidate.md` so no discovery picks them up). Rebuild as DESIGN section 9 fixtures `injection/`, plus new ones. **Removed in G5a** (no test used them; the fork's fixtures live in `tests/fixtures/skills/`). |
| `tests/run_claude_suite.py`, `run_codex_suite.py`, `NATIVE-CLI.md` | **Drop for now; maybe reuse in G3** | Sound harness (lab outside repo, package runners denied, budget cap, personal-skill guard) but Windows-era, Czech prompts, paid (about 7.5 USD per full run), tied to the `skilleto` name. Decide in G3. **Removed in G5a** (not reused; G3 used `docs/G3-scenarios.md`). |
| `tests/results*.md`, `tests/results-template.md`, `tests/evidence/` | **Drop** | Upstream's observations about upstream's skill. Keep the lessons: P18/P19 implicit activation is unreliable on Claude Code; a global copy shadows the project copy; denied actions get retried through other commands. **Removed in G5a** (`tests/evidence/`: 10 files). |
| `tests/runs/` (about 1,000 files, 15 MB) | **Drop** | Generated evidence containing upstream authors' local paths (about 280 files with `C:\Users\...`, 86 with `D:\Projects`), a few third-party email addresses and copies of third-party skill text. Removed from the tree in G1 (owner decision); still in git history; decide in G5 whether to squash before going public. |

## New in the fork (no upstream counterpart)

`bin/skill-gate`, `policy/default.json`, `hooks/*.sh`, `templates/claude-settings.json`, `radar/`, `tests/` (unittest), `tool/executor.sh`, `CLAUDE.md`.

## Upstream facts that matter to the design

- The `skills` CLI writes **`skills-lock.json`** in the project (README, docs/README). DESIGN 4.3 uses the same name for the gate's lock.
- A personal `~/.claude/skills/<name>` takes precedence over a project skill of the same name (upstream results, 2026-12-10).
- Upstream's tested Skills CLI version was `skills@1.9.0`; `npx skills ...` (even `find`) downloads and runs npm code.
- The documented skills.sh search API needs Vercel OIDC credentials (upstream `docs/mvp/PLAN.md` FR-03); no public unauthenticated JSON API is documented there.

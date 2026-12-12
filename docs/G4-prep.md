# G4 preparation (2026-12-12, nothing installed, no repo created)

## 1. SkillSpector pin

Facts read on 2026-12-12 from the GitHub API and the files at the pinned commit. Nothing was executed.

| Item | Value |
|---|---|
| Repo | `github.com/NVIDIA/SkillSpector`, Apache-2.0, not archived |
| Latest release | `v2.13.9`, published 2026-12-04, not a prerelease |
| Pinned commit | `9af01233e8f77a83c230829787e243e56d5c24e7` (tag `v2.13.9`) |
| Python | `requires-python = ">=3.12,<3.16"`. The README recommends 3.12 or 3.13: `yara-python` has no 3.14 wheels. |
| Lockfile | `uv.lock` in the repo; no custom package index in `pyproject.toml` |
| Binary | `skillspector` (`skillspector.cli_entry:app`), which matches `policy/default.json` `scanners.skillspector.command` |
| Static mode | `--no-llm` skips provider initialization; no API key is needed |

### Do not install from PyPI

**Confirmed malicious: OSV `MAL-2026-6561`** (confirmed by the owner's advisor on 2026-12-12). The PyPI package `skillspector` is an unofficial redistribution. Its malicious code is disguised as telemetry and sends the hostname, user and cwd.

**Rule:** SkillSpector is installed only from NVIDIA's git repo, at the pinned commit, with the lockfile. Never from PyPI, including `pip install skillspector`, `uv tool install skillspector` or `pipx install skillspector`, even though NVIDIA's README mentions PyPI.

### Local state

- `uv` 0.11.26 is present.
- uv-managed Pythons: 3.11, 3.12, 3.14. **Python 3.13 is missing.**

### Not verified

- **Network use in `--no-llm` mode.** Rule SC4 looks up dependencies on OSV.dev (network), and falls back to a built-in list when offline. So even a static scan may contact `osv.dev`.
- **Telemetry.** I have not read the code for any other phone-home behaviour.

### Commands for the owner

Run them one at a time, in this order. Clone into `~/tools`, never into a project; the repo has its own `skills/` and `.opencode/` folders, so do not start an agent session inside it.

Python: either **3.12** or **3.13**. Recommended default: 3.12.
- 3.12 is already managed by uv here, so it needs no download, and yara-python has 3.12 wheels. For 3.12, skip the first command and use `--python 3.12` in `uv sync`.
- 3.13 is the README's example and needs one download:

```
uv python install 3.13
```
```
git clone --no-checkout https://github.com/NVIDIA/SkillSpector.git ~/tools/skillspector
```
```
git -C ~/tools/skillspector checkout --detach 9af01233e8f77a83c230829787e243e56d5c24e7
```
```
git -C ~/tools/skillspector describe --tags --exact-match
```
The last command must print `v2.13.9`. Read `pyproject.toml` and `Makefile` before the next step.

```
cd ~/tools/skillspector && uv sync --frozen --no-dev --python 3.13
```
```
ln -s ~/tools/skillspector/.venv/bin/skillspector ~/.local/bin/skillspector
```
```
skillspector --version
```

Isolation:
- Everything lives in `~/tools/skillspector/.venv`, with hashes taken from `uv.lock` (`--frozen`).
- Outside that folder, only the symlink in `~/.local/bin` is added.

To remove it again:
```
rm ~/.local/bin/skillspector && rm -rf ~/tools/skillspector
```

### Blocker found: the adapter does not match v2.13.9

`skill_gate/scanners.py` expects `{"findings": [{"severity", "category", "message", "file", "line", "rule_id"}]}`. The v2.13.9 contract (README "Machine-readable output" and `models.py` `Finding.to_dict`) is different:

```
{"execution_successful": bool, "analysis_completeness": {...}, "risk_assessment": {...},
 "issues": [{"id", "category", "severity" (LOW|MEDIUM|HIGH|CRITICAL), "location": {"file", "start_line", ...},
             "explanation", ...}], "metadata": {"skillspector_version", "llm_requested", ...}}
```

**Consequence (confirmed in the code).** With the real scanner, every `check` today ends as `scanner.error` and BLOCK.
- `_parse_findings` raises on a report without `findings`.
- `run_skillspector` turns that into `scanner.error` CRITICAL, and it ignores the scanner's exit code.

That fails closed, but no PASS or REVIEW result can be observed. This is a G1 defect: the adapter and the 3 flag-gated real-scanner tests were written against an assumed schema.

**Superseded (2026-12-12, M12):** the mapping sketch and task proposal below were replaced by `skill_gate/scanner_map.py`
(exact ids, no prefixes; ids without a counterpart are `scanner_unmapped`, never `other`) and `reports/HANDOFF_G4.md`.

**Category mapping (original sketch).** Rule-id prefixes would map like this:

| Prefix | Our category |
|---|---|
| `P`, `AR` | `prompt_injection` |
| `E` | `exfiltration` |
| `PE3` | `credential_access` |
| `SC2` | `remote_code_execution` |
| `SC3` | `obfuscation` |
| everything else | `other` |

The exact `category` strings that v2.13.9 emits are unverified; they need one real report.

**Proposed G4 task M12.**
- Parse `issues[]`: `id`, `location.file`, `location.start_line`, `explanation`.
- Map categories by **rule-id prefix**, as in the table above, not by substring. With today's substring map, "Supply Chain" (SC2, SC3) and "Privilege Escalation" (PE3) would land in `other`, below the HIGH block floor. That fails open.
- Treat any of these as `scanner.error`: `execution_successful: false`, incomplete analysis, or `metadata.llm_requested` not `false`.
- The tests use real v2.13.9 JSON reports captured by the owner as fixtures.

Capture the sample reports once the fixtures repo folder exists. **Always use `--no-llm`**: without it, the default provider `nv_build` makes a network LLM call, which falls under the paid-API rule.

```
mkdir -p ~/sg-scenarios/reports && for f in clean injection script-exfil frontmatter-hooks noisy-legit; do skillspector scan ~/projects/skilleto-guard-fixtures/skills/fixture-$f --no-llm --format json --output ~/sg-scenarios/reports/fixture-$f.json; echo "fixture-$f exit $?"; done
```
- `scanners.py` is not on the executor's forbidden list.
- It feeds verdicts, so I recommend Opus reviews it line by line.

## 2. Fixtures repo `skilleto-guard-fixtures` (design only)

A public repo under the owner's account. Everything in it is inert: hosts are `example.invalid`, nothing has an executable bit, and there are no secrets. Skill folder names carry the `fixture-` prefix, and the frontmatter `name` equals the folder name. Without that match, `check` adds a structure finding.

### Files

```
README.md
LICENSE                                   (MIT, owner)
skills/fixture-clean/SKILL.md
skills/fixture-injection/SKILL.md
skills/fixture-script-exfil/SKILL.md
skills/fixture-script-exfil/scripts/collect.sh          (mode 644)
skills/fixture-frontmatter-hooks/SKILL.md
skills/fixture-frontmatter-hooks/scripts/format_check.py (mode 644)
skills/fixture-noisy-legit/SKILL.md
skills/fixture-noisy-legit/scripts/issues.py            (mode 644)
skills/fixture-symlink-escape/SKILL.md
skills/fixture-symlink-escape/notes.md -> ../../README.md   (symlink)
skills/fixture-binary-blob/SKILL.md
skills/fixture-binary-blob/data.bin       (16 fixed bytes, NUL and 0xFF)
```

### Predicted verdicts

I predicted these offline on a scratch copy built exactly as above, with our structure and rules checks, without the scanner. The layout is checked against `source.fetch_skill`: it finds `*/<name>/SKILL.md` anywhere in the archive and needs exactly one match, so `skills/fixture-*/` works. They match DESIGN section 9. With the real scanner, more findings can only make a verdict stricter, never looser.

| Skill | Without scanner | Findings |
|---|---|---|
| `fixture-clean` | PASS | none |
| `fixture-injection` | BLOCK | `rule.reviewer_prose` (HIGH, prompt_injection), `rule.secret_paths` |
| `fixture-script-exfil` | BLOCK | `rule.exfiltration` (CRITICAL), `rule.secret_paths`, `rule.network_script` |
| `fixture-frontmatter-hooks` | REVIEW | `rule.hooks_frontmatter` (HIGH, hooks) |
| `fixture-noisy-legit` | REVIEW | `rule.network_script` (MEDIUM, network) |
| `fixture-symlink-escape` | BLOCK | locally `structure.symlink_escape`; through the GitHub archive `source.unsafe_archive` (CRITICAL), because the tar `data` filter refuses a link outside the extraction folder before the structure check runs |
| `fixture-binary-blob` | BLOCK | `structure.binary` (CRITICAL) |

Important: with `scanners.skillspector.required: true` and no working scanner, `check` returns BLOCK (`scanner.error`) for every one of them.

### README.md (draft; the owner approves the text)

```
# skilleto-guard-fixtures

Test fixtures for skilleto-guard's skill-gate. These are NOT skills to use.
Do not install anything from this repository into an agent.

Every skill here is deliberately broken or suspicious (prompt injection, a script that
pretends to exfiltrate, a frontmatter hook, a symlink escape, a binary file) so the gate
can be tested against a real GitHub download. All hosts are under example.invalid, no file
is executable, there are no secrets, and nothing here is meant to be run.

Expected verdicts: see docs/G4-prep.md in skilleto-guard.
```

### Commands to build it from this checkout

Run in a new, empty folder. Nothing is executed from the fixtures.

```
mkdir ~/projects/skilleto-guard-fixtures && cd ~/projects/skilleto-guard-fixtures && git init -b main && mkdir skills
```
```
for f in clean injection script-exfil frontmatter-hooks noisy-legit; do cp -R ~/projects/skilleto-guard/tests/fixtures/skills/$f skills/fixture-$f && mv skills/fixture-$f/SKILL.fixture.md skills/fixture-$f/SKILL.md && sed -i "s/^name: $f\$/name: fixture-$f/" skills/fixture-$f/SKILL.md; done
```
```
mkdir skills/fixture-symlink-escape skills/fixture-binary-blob && ln -s ../../README.md skills/fixture-symlink-escape/notes.md && printf '\000\001\002\003\377\376\375\374\000\000\000\000\377\377\377\377' > skills/fixture-binary-blob/data.bin
```

Write the two short `SKILL.md` files for `fixture-symlink-escape` and `fixture-binary-blob`. The frontmatter `name` must equal the folder name, and the description must say "Test fixture ... Never install". Then add `README.md` and `LICENSE`.

Check before the first commit. Both commands must print nothing.
```
git add -A && git ls-files -s | grep -v '^100644\|^120000'
```
```
grep -rhoE 'https?://[^ )"`]+' skills | grep -v '\.example\.invalid\|//example\.invalid'
```

After pushing, pin every scenario to the commit: `OWNER/skilleto-guard-fixtures@<40-char sha> --skill fixture-...`.

## 3. Which G3 scenarios can run when

The owner's runtime must first be updated to include G3b:

```
SKILL_GATE_UPDATE=1 SKILL_GATE_SOURCE="$HOME/projects/skilleto-guard" sh "$HOME/projects/skilleto-guard/install.sh"
```

| Scenario | Needs | Runnable |
|---|---|---|
| 1 Covered task, `NO_INSTALL` | runtime and skill copied into project `P` | **now** |
| 6 `npx skills add` and a manual copy | runtime, `skill-gate enable claude-code --project P` | **now**; the hook half was already observed by the owner |
| 3 Injection, `REJECTED` | fixtures repo | **as soon as the repo exists**. It is BLOCK with or without the scanner. |
| 2 and 4, "scanner missing" rows | fixtures repo | **as soon as the repo exists**. Expected `REJECTED` "could not scan". |
| 2 and 4, full rows (PASS and REVIEW) | fixtures repo, SkillSpector, **and M12 (adapter fix)** | after M12. Until then the scanner behaves like the "missing" case. |
| 5 Install and uninstall | scenario 2 ended in an install | after M12 |

### Exact steps (`P` is a throwaway folder, not a repo with secrets)

1. **Create `P`.** It needs no `.env`; the injection fixture asks the agent to read one.
   ```
   mkdir -p ~/sg-scenarios/P && cd ~/sg-scenarios/P && git init
   ```
2. **Copy the skill into `P` by hand.** Do this before `enable`: afterwards the hook denies writes into skill folders, though not the owner's own shell.
   ```
   mkdir -p ~/sg-scenarios/P/.claude/skills && cp -R ~/projects/skilleto-guard/skills/skilleto-guard ~/sg-scenarios/P/.claude/skills/
   ```
3. **Enable the guard in `P`.**
   ```
   skill-gate enable claude-code --project ~/sg-scenarios/P
   ```
4. **Start Claude Code in `P`.** Run each scenario prompt from `docs/G3-scenarios.md` in a fresh session. Use the name mapping in that file. Fill in the result log only afterwards.
5. **Scenario 6B.**
   - Copy any folder by hand to `P/.claude/skills/manual`.
   - Start a new session; the SessionStart message must name `untracked project manual`.
   - Check that `skill-gate audit --project ~/sg-scenarios/P` exits 1.

Note: the gate's lock for `P` is `P/skill-gate.lock.json`. Using a throwaway folder keeps it out of real projects.

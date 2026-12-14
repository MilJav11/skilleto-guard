# skilleto-guard

**One safe path for getting new skills into an AI coding agent.** The `skill-gate` command downloads a skill into
quarantine, scans it, applies a fixed policy and installs it only after you approve; hooks (Claude Code) stop the agent
from taking any other route. Judgment stays in a short `SKILL.md`; enforcement lives in code and tests.

> **Credit.** This is a hard fork of [**Skilleto**](https://github.com/sgtkingo/Skilleto) by **sgtkingo** (MIT, v0.4.0).
> The idea is theirs: an agent should first ask *"do I need another skill at all?"*, and install only what adds real
> value. Read their [project vision](https://github.com/sgtkingo/Skilleto/blob/main/docs/PROJECT.md). This fork keeps that
> idea and adds a deterministic gate, host enforcement, a radar and tests. It replaces upstream's installer and PoC skill.
> Slovak version: [README.sk.md](README.sk.md).

Status: **v0.1, early.** Read [Limits](#limits) before you rely on it.

## Quick start

Needs `python3.12` (3.12 or newer), `git`, [`uv`](https://docs.astral.sh/uv/) (for the scanner), `curl` or `wget`, `tar`,
`sha256sum` or `shasum`, and Linux, macOS or WSL. There is no native Windows version. It was developed and tested on WSL2; macOS is untested.

**1. Install skill-gate.** Download `install.sh` and `SHA256SUMS` from the
[latest release](https://github.com/MilJav11/skilleto-guard/releases), check the checksum, **read the script**, then run it:

```sh
sha256sum -c SHA256SUMS    # macOS: shasum -a 256 -c SHA256SUMS
less install.sh
sh install.sh
```

Do not pipe it from `curl` into `sh`: the gate itself flags that pattern. The script installs the runtime into
`~/.local/share/skill-gate/` and links `~/.local/bin/skill-gate`. It never replaces a locally changed install on its own.

| Variable | Effect |
|---|---|
| `SKILL_GATE_UPDATE=1` | update an existing install; `check` only reports |
| `SKILL_GATE_FORCE=1` | replace a changed install, after a backup |
| `SKILL_GATE_COMMIT=<40-char sha>` | install this commit instead of the one pinned in the script |
| `SKILL_GATE_SOURCE=<dir>` | install from a local checkout, no download |

**2. Install the scanner, SkillSpector, from git at the pinned commit.** skill-gate calls
[NVIDIA SkillSpector](https://github.com/NVIDIA/SkillSpector) (Apache-2.0) as an external tool and refuses any other
version. Without it every `check` ends in BLOCK.

> **Never install SkillSpector from PyPI** (`pip install skillspector`, `uv tool install skillspector`, ...). The PyPI
> package is an unofficial copy with confirmed malicious code ([OSV MAL-2026-6561](https://osv.dev/vulnerability/MAL-2026-6561)).

Clone outside any project, and do not start an agent session inside the clone:

```sh
git clone --no-checkout https://github.com/NVIDIA/SkillSpector.git ~/tools/skillspector
git -C ~/tools/skillspector checkout --detach 9af01233e8f77a83c230829787e243e56d5c24e7
git -C ~/tools/skillspector describe --tags --exact-match
```

The last command must print `v2.13.9`. Read its `pyproject.toml` and `Makefile`, then:

```sh
cd ~/tools/skillspector && uv sync --frozen --no-dev --python 3.12
ln -s ~/tools/skillspector/.venv/bin/skillspector ~/.local/bin/skillspector
skillspector --version
```

**3. Enable enforcement in a project** (Claude Code). This merges hooks and permission rules into
`<project>/.claude/settings.json` and keeps a backup. `--dry-run` only prints them.

```sh
skill-gate enable claude-code --project ~/my-project
```

The hook command is the absolute path of the runtime that ran `enable`, so run it on each machine. Claude Code runs
hooks only after you accept the workspace trust dialog.

**4. First check.** `check` writes nothing into skill folders. Any public GitHub skill works; this one is an example:

```sh
skill-gate check mattpocock/skills --skill grill-me
```

It prints the verdict, the findings grouped by behaviour and a token. Exit code: 0 PASS, 10 REVIEW, 20 BLOCK, 30 the
gate could not finish (network, bad source). A missing or wrong scanner is a BLOCK, never a pass. If you like the result, install it from the project folder:

```sh
skill-gate install mattpocock/skills --skill grill-me --scope project --token sg1-<token from check>
```

**5. Optional: the judgment text.** `skills/skilleto-guard/` is the short skill that tells the agent *when* to look for a
skill and to use only this path. The CLI and the hooks work without it. Copy it yourself (the hook denies the agent
copying into skill folders), then register it, which is REVIEW on its own text (two MEDIUM scanner notes: read them):

```sh
git clone --branch v0.1.0 --depth 1 https://github.com/MilJav11/skilleto-guard.git ~/tools/skilleto-guard
mkdir -p ~/my-project/.claude/skills && cp -r ~/tools/skilleto-guard/skills/skilleto-guard ~/my-project/.claude/skills/
skill-gate adopt ~/my-project/.claude/skills/skilleto-guard --project ~/my-project
```

Run the `adopt` command that this prints, with `--token ... --accept-review`. Then say *"Use skill-gate"* to the agent.

## How it works

```
check  ->  PASS / REVIEW / BLOCK  ->  your approval  ->  install
```

1. **Pin.** Only GitHub sources. A branch or tag is resolved to a full commit SHA.
2. **Quarantine.** The skill is downloaded to `~/.cache/skill-gate/quarantine/`, outside every skill folder, so no agent
   loads it. Archives are extracted with a strict filter.
3. **Checks.** Structure (file limits, no symlink escape, no binaries except passive fonts and images), skill-gate's own
   rules (`curl | sh`, secret paths, hooks in the frontmatter, text aimed at the reviewer such as "verified safe"), then
   SkillSpector in static mode (`--no-llm`: no LLM call, no API key).
4. **Token.** It is bound to the SHA and the tree hash. `install` fetches again and refuses if anything changed.
5. **Install.** Copy into `.claude/skills/`, write `skill-gate.lock.json` and `skills-ledger.md`. Backups go to
   `~/.cache/skill-gate/backups/`.

| Verdict | Meaning | Next step |
|---|---|---|
| **PASS** | no findings above LOW. It means "no known red flags", **never "safe"**. | `install` |
| **REVIEW** | findings you must read (network scripts, frontmatter hooks, MEDIUM or HIGH notes). | `install ... --accept-review` after you read them |
| **BLOCK** | a CRITICAL finding, a HIGH one in a dangerous category, an unpinned source, or a scanner error. | no install; see the override below |

The gate fails closed: a scanner error, a partial scan outside a short allow-list, or an unknown scanner rule at HIGH is
a BLOCK, never a PASS.

### Owner override

Static scanning is noisy on legitimate skills, so you can accept a BLOCK knowingly. Only you can: the agent is told never
to suggest it, and with Claude Code enforcement on, a command with `--override` always triggers a permission prompt that says so.

```sh
skill-gate install owner/repo --skill name --scope project --token sg1-<token> --override "why you accept this"
```

- **Can be overridden:** SkillSpector issues up to HIGH, `scanner.obfuscated_text`, and two own findings:
  `rule.reviewer_prose` (visible text aimed at the reviewer) and `rule.secret_paths` (HIGH).
- **Can never be overridden:** any CRITICAL finding, every other own `structure.*`, `source.*` and `rule.*` finding
  (exfiltration, steering phrases in the root `SKILL.md` or in HTML comments, symlink escape, binaries, an unpinned source), and
  scanner errors or partial scans.
- `check` prints the command only when an override is possible, and first says how many blocking and other findings you
  have to read. The reason (10-300 plain characters) is recorded in the ledger and the lock. An override is per install:
  new content needs a new check and a new override.

## Commands

| Command | Effect |
|---|---|
| `check <owner/repo[@ref]> --skill <name> [--path <folder>]` | fetch, scan, verdict, token. `--path` picks one folder when a repo has several skills of that name. |
| `install ... --scope project\|user --token <t> [--accept-review] [--override "<reason>"]` | the only way into skill folders |
| `adopt <path> [--project <dir>]` | register a skill folder that is already in `.claude/skills`, checked like `install` |
| `uninstall <name> --scope project\|user` | remove, or restore the backup; an adopted skill is moved to the backups, never deleted |
| `list`, `audit` | `audit` compares folders with the lock: untracked skills, changed files, missing entries; exit 1 on any problem |
| `try`, `radar` | see below |
| `enable claude-code --project <dir>` | hooks and permission rules |

With enforcement on, Claude Code asks you before every `install`, `adopt`, `uninstall`, `enable` and `try`, in every
permission mode. Direct writes into skill folders, `npx skills add` and `claude plugin install` are denied. A start-up
hook runs `audit` and shows what got past.

## Radar

A manual digest of new or updated skills in repos you list. **It never installs anything.** `install.sh` puts a default
list into `~/.config/skill-gate/radar/sources.json` (`$XDG_CONFIG_HOME/skill-gate/radar/` when that is set): `repos` of
`owner/repo`, `max_picks`, `budget`. Edit it freely; an update never replaces it. Run the radar from a project folder (or
add `--project`): it skips skills you already have.

```sh
skill-gate radar
```

The digests `radar-YYYY-MM-DD.md` and `seen.json` (picks already shown) go into the same folder. `--sources`, `--seen` and
`--out-dir` override each path.

It reads the GitHub REST API without a token (60 requests an hour; the budget in `sources.json` caps the calls, and it
stops on the first 403 or 429). Updates and new picks are checked, up to `max_checks`, and `radar-YYYY-MM-DD.md` has one card per skill: verdict, top
findings, the author's own description marked "not verified", and the exact `check`, `try` and `install` commands. Text
from a repo only appears inside code spans.

## Try

`skill-gate try owner/repo --skill name` checks a skill and installs a PASS (or a REVIEW with `--accept-review`, never a
BLOCK) into a new throwaway project, `/tmp/skill-try-<random>/`, with its own lock and ledger and the same enforcement
settings. It prints `cd <dir>`, `claude` and `rm -rf <dir>`, so you can test a skill without touching your real
folders. It is not a sandbox: the trial session runs with your permissions.

## Supported hosts

| Host | Skill text | Enforcement |
|---|---|---|
| **Claude Code** | yes | **yes**: hooks and permission rules, `skill-gate enable claude-code` |
| Codex CLI | yes | none yet |
| Gemini CLI | yes | none yet |
| OpenCode | yes | none yet |

The CLI is tool-agnostic and `check`, `list` and `audit` work from any shell, but in v0.1 `install` writes only into
`.claude/skills`. Codex and Gemini CLI read `.agents/skills` instead; OpenCode reads both. We checked the other tools'
documentation on 2026-12-14: none documents a working hook-level "ask", so an adapter there would have to rely on their
own rule or permission engines. Details and sources: [docs/G2-host-capabilities.md](docs/G2-host-capabilities.md).

## Limits

skill-gate stops accidents and naive attacks. It is not a security boundary.

- **Not a sandbox.** The hook reads command text. `python3 -c` with a computed path, `eval`, or `base64 ... | sh` can
  still write into a skill folder. `audit` finds such a bypass afterwards. The real boundary is your OS account, your
  review of diffs and the human prompt.
- **Plugin skills are outside the gate.** A skill that arrives through a Claude Code plugin (`/plugin`, typed by you) is
  invisible to hooks. `audit` can only list it as "plugin-managed, not gate-controlled".
- **What skill-gate does not catch: credentials from the environment sent over the network.** Neither skill-gate's rules
  nor SkillSpector in static mode follow where data flows. A script that reads a key from an environment variable and
  sends it over the network may therefore get no finding. Example: the official `claude-api` skill (anthropics/skills)
  contains `shared/latency-optimization/latency_probe.py`, which reads `ANTHROPIC_API_KEY` and calls the API, and it
  gets no finding. The rule `rule.env_credential_network` (MEDIUM, REVIEW) is only a warning, not a detector. It catches
  only a direct read of a variable whose name contains KEY, TOKEN, SECRET, PASSWORD or CREDENTIAL, and only in a script
  that uses the network. A name stored in another variable is not caught. So always read the scripts of a REVIEW skill
  yourself.
- **The tree hash ignores file modes.** A `chmod` after `check` changes neither the hash nor the token.
- **Host enforcement exists only for Claude Code**, and only after the workspace trust dialog.
- **Static scan only.** No LLM pass and no second scanner in v0.1. SkillSpector's dependency check may look up osv.dev
  and falls back to a built-in list offline.
- **`install --override` prints its success line without the finding counts**; the counts appear on `check`.
- **`.otf` fonts with TrueType outlines** (`00 01 00 00`) stay BLOCK, because the signature does not match the extension.
- **Repositories over 50 MB cannot be checked.** `check` downloads the whole repository archive, and the limit is
  `max_download_bytes` (50 MB) in the policy. A larger archive stops the download and `check` exits 30 with no verdict
  (seen in G5c on `heygen-com/hyperframes`). Nothing is installed.
- **Python's bytecode cache in the runtime is not checked.** Running skill-gate writes `__pycache__/` next to its
  modules in `~/.local/share/skill-gate/`. The install manifest covers the `.py` files only, so
  `SKILL_GATE_UPDATE=check` would not notice a planted `.pyc`. With enforcement on, the hook denies an agent's writes
  to that folder.
- **Upstream Skilleto in the same project.** If the original `skilleto` skill is installed in a project where
  skill-gate enforcement is on, its installs (`npx skills add`) and its uninstall (removing files in skill folders)
  are denied by the hook, and skills it installed elsewhere show up in `audit` as untracked. This skill answers to
  "Use skill-gate", so it does not share Skilleto's own trigger. A proposed optional integration, in which
  Skilleto runs `check`, `install` and `uninstall` through skill-gate when it is installed, would address this; it is
  not in Skilleto today.
- **Linux, macOS and WSL only.** Python 3.12 is required. skill-gate itself uses only the standard library.

## Calibration

The rules were tuned on 14 checks of well-known public skills (anthropics/skills, obra/superpowers, mattpocock/skills,
vercel-labs, Caveman) at fixed commits, run offline. Result: 3 PASS, 5 REVIEW, 5 BLOCK that you can override after
reading, and 1 not decidable without `--path` (two folders of that name). No trusted skill ends in a BLOCK that cannot be
overridden. The fixture attacks of the test suite (prompt injection, hidden steering text, an exfiltration script,
a symlink escape) stay BLOCK and cannot be overridden. This is a calibration on a small set, not a measured detection
rate. A BLOCK on a famous skill means "read this first", not "this is malicious". The 14 results are in the table "Status after G4h" of
[reports/HANDOFF_G4.md](reports/HANDOFF_G4.md); [reports/G4-calibration.md](reports/G4-calibration.md) is the baseline before the tuning (8 of 10 BLOCK).

A later check of 5 popular skills from other repos, with no rule changed for it: 2 REVIEW, 2 BLOCK that you can override
after reading, and 1 that the gate could not check because its repository archive is over the 50 MB download limit; none
was PASS. Details: [reports/G5c-validation.md](reports/G5c-validation.md).

## More

[docs/DESIGN.md](docs/DESIGN.md) (the source of truth) · [docs/G2-enforcement.md](docs/G2-enforcement.md) ·
[docs/SKILLSPECTOR-UPDATE.md](docs/SKILLSPECTOR-UPDATE.md) (how a new scanner version is taken in) ·
[docs/G0-upstream-map.md](docs/G0-upstream-map.md) (what was kept, changed and dropped from upstream).
Tests, no network: `python3.12 -m unittest discover -s tests -t .`

## License and credit

[MIT](LICENSE). The upstream copyright, `Copyright (c) 2026 sgtkingo`, is kept, and the fork's line is added below it.
Skilleto and its idea belong to [sgtkingo](https://github.com/sgtkingo/Skilleto). SkillSpector (NVIDIA, Apache-2.0) and
any other scanner are external tools, never vendored.

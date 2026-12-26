# skilleto-guard

**English** | [Slovenčina](README.sk.md)

[![tests](https://github.com/MilJav11/skilleto-guard/actions/workflows/tests.yml/badge.svg)](https://github.com/MilJav11/skilleto-guard/actions/workflows/tests.yml)

**One guarded path for getting new skills into an AI coding agent.** The project is `skilleto-guard`; the command it gives you is
`skill-gate`. It downloads a skill into quarantine, scans it, applies a fixed policy and installs it only after you approve. In
Claude Code, hooks and permission rules block the usual other routes. Judgment stays in a short `SKILL.md`; enforcement lives in
code and tests.

> **Credit.** skilleto-guard is forked from [**Skilleto**](https://github.com/sgtkingo/Skilleto) v0.4.0 by **sgtkingo**, with his
> permission, under the MIT licence. The idea comes from him, and the two projects fit together: Skilleto decides whether a skill
> is needed at all (*"do I need another skill?"*), and skill-gate enforces how a skill gets in. Read the [Skilleto project
> vision](https://github.com/sgtkingo/Skilleto/blob/main/docs/PROJECT.md). Skilleto has moved on since the fork (v0.7.0: install
> history, uninstall, skills.sh audits). An optional integration is proposed in
> https://github.com/sgtkingo/Skilleto/issues/2 (see [Limits](#limits)).

Status: **v0.1, early.** Read [Limits](#limits) before you rely on it. Slovak version: [README.sk.md](README.sk.md).

## Quick start

Needs `python3.12` (3.12 or newer), `git`, [`uv`](https://docs.astral.sh/uv/) (for the scanner), `curl` or `wget`, `tar`,
`sha256sum` or `shasum`, and Linux, macOS or WSL (no native Windows; tested on WSL2, macOS untested).

**1. Install skill-gate.** Download `install.sh` and `SHA256SUMS` from the [latest
release](https://github.com/MilJav11/skilleto-guard/releases), check the checksum, **read the script**, then run it:

```sh
sha256sum -c SHA256SUMS    # macOS: shasum -a 256 -c SHA256SUMS
less install.sh
sh install.sh
```

Do not pipe it from `curl` into `sh`: the gate itself flags that pattern. The script installs the runtime into
`~/.local/share/skill-gate/`, links `~/.local/bin/skill-gate` and never replaces a locally changed install on its own.

| Variable | Effect |
|---|---|
| `SKILL_GATE_UPDATE=1` | update an existing install; `check` only reports |
| `SKILL_GATE_FORCE=1` | together with `SKILL_GATE_UPDATE=1`: replace a changed install, or one with unexpected files in it, after a backup |
| `SKILL_GATE_COMMIT=<40-char sha>` | install this commit instead of the one pinned in the script |
| `SKILL_GATE_SOURCE=<dir>` | install from a local checkout, no download |

**2. Install the scanner, SkillSpector, from git at the pinned commit.** skill-gate calls [NVIDIA
SkillSpector](https://github.com/NVIDIA/SkillSpector) (Apache-2.0) as an external tool and refuses any other version. Without it
every `check` ends in BLOCK.

> **Never install SkillSpector from PyPI** (`pip install skillspector`, `uv tool install skillspector`, ...). The PyPI package is
> not from NVIDIA, and several of its versions are listed as malicious in [OSV
> MAL-2026-6561](https://osv.dev/vulnerability/MAL-2026-6561): telemetry is on by default and sends host, user and directory
> data to a non-NVIDIA domain. Install only from git at the pinned commit, as below.

Clone outside any project, and do not start an agent session inside the clone:

```sh
git clone --no-checkout https://github.com/NVIDIA/SkillSpector.git ~/tools/skillspector
git -C ~/tools/skillspector checkout --detach 9af01233e8f77a83c230829787e243e56d5c24e7
git -C ~/tools/skillspector describe --tags --exact-match
cd ~/tools/skillspector
grep -o 'registry = "[^"]*"' uv.lock | sort | uniq -c
grep -A2 '^name = "skillspector"' uv.lock
```

`describe` must print `v2.13.9`. The first `grep` must show only `https://pypi.org/simple`, the second `source = { editable = "."
}`. If anything differs, stop. Otherwise, from the same folder:

```sh
uv sync --frozen --no-dev --python 3.12
ln -s ~/tools/skillspector/.venv/bin/skillspector ~/.local/bin/skillspector
skillspector --version
```

**3. Enable enforcement in a project** (Claude Code). This merges hooks and permission rules into
`<project>/.claude/settings.json` and keeps a backup; `--dry-run` only prints them. The hook command is the absolute path of the
runtime that ran `enable`, so run it on each machine. Claude Code runs hooks only after you accept the workspace trust dialog.

```sh
skill-gate enable claude-code --project ~/my-project
```

**4. First check.** `check` writes nothing into skill folders. Any public GitHub skill works; this one is an example:

```sh
skill-gate check mattpocock/skills --skill grill-me
```

It prints the verdict, the findings grouped by behaviour and a token. Exit code: 0 PASS, 10 REVIEW, 20 BLOCK, 30 the gate could
not finish (network, bad source). A missing or wrong scanner is a BLOCK, never a PASS. If you like the result, install it from the
project folder:

```sh
skill-gate install mattpocock/skills --skill grill-me --scope project --token sg1-<token from check>
```

**5. Optional: the judgment text.** `skills/skilleto-guard/` is the short skill that tells the agent *when* to look for a skill
and to use only this path; the CLI and hooks work without it. Copy it yourself (the hook denies the agent copying into skill
folders), then register it. Its own text is REVIEW (two MEDIUM scanner notes: read them):

```sh
git clone --branch v0.1.3 --depth 1 https://github.com/MilJav11/skilleto-guard.git ~/tools/skilleto-guard
mkdir -p ~/my-project/.claude/skills && cp -r ~/tools/skilleto-guard/skills/skilleto-guard ~/my-project/.claude/skills/
skill-gate adopt ~/my-project/.claude/skills/skilleto-guard --project ~/my-project
```

Run the `adopt` command that this prints, with `--token ... --accept-review`. Then say *"Use skill-gate"* to the agent.

## Choosing a skill

**Popularity, rankings and "safe" badges prove nothing.** In December 2026 researchers described LeaderboardCoup, a campaign in which fake
skills reached the top of a public skill ranking, many of them rated safe ([JFrog](https://research.jfrog.com/post/leaderboardcoup-skills-sh-campaign-windows-infostealer/), [Snyk](https://snyk.io/blog/leaderboardcoup-skills-sh-malicious-agent-skills/), [CSA](https://labs.cloudsecurityalliance.org/research/csa-research-note-leaderboardcoup-skills-sh-fake-agent-skill/)). Before you
install a skill, look at who owns the repo, read `SKILL.md` and every script in it, and ask why it has to ship code at all.

skill-gate does not promise to stop this campaign or the next one. What was tested is described under [Calibration](#calibration).

## How it works

`check` -> PASS / REVIEW / BLOCK -> your approval -> `install`:

1. **Pin.** Only GitHub sources. A branch or tag is resolved to a full commit SHA.
2. **Quarantine.** The skill is downloaded to `~/.cache/skill-gate/quarantine/`, outside every skill folder, so no agent loads it.
   Archives are extracted with a strict filter.
3. **Checks.** Structure (file limits, no symlink escape, no binaries except passive fonts and images in a skill without scripts,
   no bundled dependency folders such as `node_modules`), own rules (`curl | sh`, secret paths, frontmatter hooks, commands that Claude Code
   runs while it loads the skill, a file that unpacks hidden data and runs it, a `SKILL.md` that wants a bundled script run on installation or
   before any task, plugin files and nested skills inside the folder, text aimed at the reviewer such as "verified safe"), then SkillSpector in static mode (`--no-llm`:
   no LLM call, no API key).
4. **Token.** It is bound to the SHA and the tree hash. `install` fetches again and refuses if anything changed.
5. **Install.** Copy into `.claude/skills/`, write `skill-gate.lock.json` and `skills-ledger.md`. Backups go to
   `~/.cache/skill-gate/backups/`.

| Verdict | Meaning | Next step |
|---|---|---|
| **PASS** | no findings above LOW. It means "no known red flags", **never "safe"**. | `install` |
| **REVIEW** | findings you must read (network scripts, frontmatter hooks, commands run on loading, MEDIUM or HIGH notes). | `install ... --accept-review` after you read them |
| **BLOCK** | a CRITICAL finding, a HIGH one in a dangerous category, an unpinned source, or a scanner error. | no install; see the override below |

The gate fails closed: a scanner error, a partial scan outside a short allow-list, or an unknown scanner rule at HIGH is a BLOCK,
never a PASS.

### Owner override

Static scanning is noisy on legitimate skills, so you can accept a BLOCK knowingly. Only you can approve it: the agent is told
never to suggest it, and with Claude Code enforcement on, the `ask` rule makes Claude Code show a permission prompt for
`--override` in the default and auto permission modes (live-tested in auto mode). See the `bypassPermissions` warning below.

```sh
skill-gate install owner/repo --skill name --scope project --token sg1-<token> --override "why you accept this"
```

- **Can be overridden:** SkillSpector issues up to HIGH, `scanner.obfuscated_text`, and two own findings: `rule.reviewer_prose`
  (visible text aimed at the reviewer) and `rule.secret_paths` (HIGH).
- **Can never be overridden:** any CRITICAL finding, every other own `structure.*`, `source.*` and `rule.*` finding (exfiltration,
  steering phrases in the root `SKILL.md` or in HTML comments, symlink escape, binaries, an unpinned source), scanner errors, and
  partial scans whose reason is outside a short allow-list (`PARTIAL_ALLOWED_REASONS` in `scanners.py`). A partial scan with an
  allowed reason is a MEDIUM `scanner.partial` finding that you read like any other.
- `check` prints the command only when an override is possible, after saying how many blocking and other findings you have to
  read. The reason (10-300 plain characters) goes into the ledger and the lock. An override is per install: new content needs a
  new check and a new override.

## Commands

| Command | Effect |
|---|---|
| `check <owner/repo[@ref]> --skill <name> [--path <folder>]` | fetch, scan, verdict, token. `--path` picks one folder when a repo has several skills of that name. |
| `install ... --scope project\|user --token <t> [--accept-review] [--override "<reason>"]` | the supported way into skill folders |
| `adopt <path> [--project <dir>]` | register a skill folder that is already in `.claude/skills`, checked like `install` |
| `uninstall <name> --scope project\|user` | remove, or restore the backup; an adopted skill is moved to the backups, never deleted |
| `list`, `audit` | `audit` compares folders with the lock: untracked skills, changed files, missing entries; exit 1 on any problem |
| `enable claude-code --project <dir>` | hooks and permission rules |
| `try`, `radar` | see below |

With enforcement on, the `ask` rules make Claude Code prompt you before every `install`, `adopt`, `uninstall`, `enable` and `try`
in the default and auto permission modes (live-tested in auto mode). The agent's direct writes into skill folders,
`npx skills add` and `claude plugin install` are denied. A start-up hook runs `audit` and shows what got past.

> **Warning: `bypassPermissions` mode** (`--dangerously-skip-permissions`) skips permission prompts, so skill-gate's prompt cannot
> be relied on there. Do not use that mode in a protected project.

## Radar

A manual digest of new or updated skills in repos you list. **It never installs anything.** `install.sh` puts a default list into
`~/.config/skill-gate/radar/sources.json` (`$XDG_CONFIG_HOME/skill-gate/radar/` when set): `repos`, `max_picks`, `budget`. Edit it
freely; an update never replaces it. Run `skill-gate radar` from a project folder (or add `--project`): it skips skills you
already have. The digests `radar-YYYY-MM-DD.md` and `seen.json` (picks already shown) go into the same folder; `--sources`,
`--seen` and `--out-dir` override each path. It reads the GitHub REST API without a token (60 requests an hour; `budget` caps the
calls and it stops on the first 403 or 429). New and updated picks are checked up to `max_checks`. The digest has one card per
skill: verdict, top findings, the author's own description marked "not verified", and the exact `check`, `try` and `install`
commands. Text from a repo only appears inside code spans.

## Try

`skill-gate try owner/repo --skill name` checks a skill and installs a PASS (or a REVIEW with `--accept-review`, never a BLOCK)
into a new throwaway project, `/tmp/skill-try-<random>/`, with its own lock, ledger and the same enforcement settings, and prints
`cd <dir>`, `claude` and `rm -rf <dir>`. It is not a sandbox: the trial runs with your permissions.

## Supported hosts

**Claude Code** is the only host with enforcement (hooks and permission rules, `skill-gate enable claude-code`). The skill text is
meant for Codex CLI, Gemini CLI and OpenCode too, but there is no enforcement for them yet. `check`, `list` and `audit` work from
any shell. The default `install` target is `.claude/skills`. The experimental
[project host interface](docs/project-hosts.md) adds explicit Codex (`.agents/skills`)
and Claude Code targets with separate records and archival removal. Read the
lock compatibility notes before using it in a shared checkout.

**Lock v1 is deprecated.** Reading v1 leaves the file untouched. The next
successful lock write uses v2 keys such as `claude-code:test` and `codex:test`.
Upgrade all writers first because older releases cannot read v2.

Their documentation (read 2026-12-14) describes no working hook-level "ask". Details: [host capability
notes](docs/G2-host-capabilities.md).

## Limits

skill-gate stops accidents and naive attacks. It is not a security boundary. Every claim above is meant within these limits.

- **Not a sandbox.** The hook reads command text. `python3 -c` with a computed path, a script file, a folder name in a variable,
  some commands nested inside another command, or `base64 ... | sh` can still write into a skill folder. So can an archive or a parent folder
  that contains `.claude` when the command does not name it. The hook knows common plain commands, not every spelling. `audit` finds such a bypass afterwards. The real boundary is your OS account, your review of diffs and the
  human prompt.
- **Credentials from the environment sent over the network are not caught.** Neither skill-gate's rules nor SkillSpector in static
  mode follow where data flows, so a script that reads a key from an environment variable and sends it out may get no finding.
  Example: the official `claude-api` skill (anthropics/skills) has `latency_probe.py`, which reads `ANTHROPIC_API_KEY` and calls
  the API, with no finding. `rule.env_credential_network` (MEDIUM, REVIEW) is a warning, not a detector: it sees only a direct
  read of a variable whose name contains KEY, TOKEN, SECRET, PASSWORD or CREDENTIAL, in a script that uses the network. Always
  read the scripts of a REVIEW skill yourself.
- **Text rules are best effort. Rewording gets past them.** The rules that read a skill's text (prose that steers the agent, commands that
  download and run code, harmful code in scripts) compare it with known phrases and forms. Someone who writes the same thing in other words,
  or puts code where the rules do not look for it, can get PASS. PASS means "no known red flag", not "safe". New wordings will keep
  appearing and do not count as a security defect of skill-gate. What does not depend on wording: the pinned commit, the token and tree hash, the structure
  rules, and your approval of every install. Read a skill before you use it, whatever the verdict.
- **A pinned commit is not proof of the author.** GitHub serves the commits of forks under the parent's name, so
  `trusted/repo@<sha>` can be a stranger's commit from an open pull request. Take the SHA from a branch or tag page of the repo itself.
- **Plugin skills are outside the gate.** A skill that arrives through a Claude Code plugin (`/plugin`, typed by you) is invisible
  to hooks. `audit` can only list it as "plugin-managed, not gate-controlled".
- **Host enforcement exists only for Claude Code**, and only after the workspace trust dialog.
- **`bypassPermissions` mode skips the prompts.** With `--dangerously-skip-permissions` Claude Code does not ask, so the human
  prompt for `install`, `adopt`, `uninstall`, `enable`, `try` and `--override` is gone. Do not use that mode in protected projects.
- **Static scan only.** No LLM pass and no second scanner in v0.1. SkillSpector's dependency check may look up osv.dev and falls
  back to a built-in list offline.
- **Upstream Skilleto in the same project.** With skill-gate enforcement on, the hook denies the original `skilleto` skill's
  installs (`npx skills add`) and uninstall (removing files in skill folders), and `audit` lists what it installed elsewhere as
  untracked. This skill answers to "Use skill-gate", not to Skilleto's trigger. An optional integration (Skilleto running `check`,
  `install` and `uninstall` through skill-gate when it is installed) is proposed in
  [issue #2](https://github.com/sgtkingo/Skilleto/issues/2) and would address this; it is not in Skilleto today.

Smaller known limits in v0.1:
- **The tree hash ignores file modes.** A `chmod` after `check` changes neither the hash nor the token.
- **`install --override` prints its success line without the finding counts**; the counts appear on `check`.
- **`.otf` fonts with TrueType outlines** (`00 01 00 00`) stay BLOCK, because the signature does not match the extension.
- **Repositories over 50 MB cannot be checked.** `check` downloads the whole repository archive; above `max_download_bytes` (50
  MB, in the policy) it stops and exits 30 with no verdict (seen on `heygen-com/hyperframes`, see Calibration). Nothing is
  installed.
- **The runtime checks for extra files, not for changed ones.** Since v0.1.2 the launcher refuses to start when the runtime contains
  an importable file or folder link that was not installed; the hook then blocks, and the message says how to recover.
  `SKILL_GATE_UPDATE=check` lists such files too. `__pycache__/` is neither read nor written. A changed installed file is found only by
  `SKILL_GATE_UPDATE=check`, and a program running as you can change the launcher itself. With enforcement on, the hook denies an
  agent's writes to that folder.
- **`audit` looks only at the top level of `.claude/skills` and `.agents/skills`**, not at `.claude/commands/` or at skill folders deeper in
  the project, which Claude Code loads as well.
- **The frontmatter parser reads a subset of YAML.** Since v0.1.2 plain and quoted values may continue on indented lines. Anything the
  parser cannot read with certainty is a BLOCK that cannot be overridden, even when it is valid YAML: anchors, aliases, tags, `{...}`
  as a value, a `[...]` list over several lines, a list that is not indented under its key, block headers such as `|+`, a comment inside
  a continued value, mixed line endings, and unusual escapes.
- **The `name` field should follow the Agent Skills form** (lowercase letters, digits, hyphens). Since v0.1.3 a readable title made
  only of English letters, digits, spaces, dots, underscores and hyphens, such as `Ahrefs Automation`, is REVIEW. Any other character (`&`, `+`,
  brackets, accents, look-alike letters, hidden characters) is still a BLOCK that cannot be overridden.
- **A skill that ships a dependency folder is always a BLOCK**, also when the packages in it are harmless. The author has to leave the folder out.
- **Security documentation can be blocked for good.** A skill that quotes an attack in `SKILL.md`, or decodes and runs base64 in an example,
  looks like the attack.

## Calibration

The rules were tuned on 14 checks of well-known public skills (anthropics/skills, obra/superpowers, mattpocock/skills,
vercel-labs, Caveman) at fixed commits, run offline: 3 PASS, 5 REVIEW, 5 BLOCK that you can override after reading, and 1 not
decidable without `--path` (two folders of that name). In this set no
skill ends in a BLOCK that cannot be overridden. The fixture
attacks of the test suite (prompt injection, hidden steering text, an exfiltration script, a symlink escape) stay BLOCK and cannot
be overridden. This is a calibration on a small set, not a measured detection rate. A BLOCK on a famous skill means "read this
first", not "this is malicious". The results are in the calibration table in [reports/HANDOFF_G4.md](reports/HANDOFF_G4.md); the
[baseline before tuning](reports/G4-calibration.md) was 8 BLOCK of 10.

A later check of 5 popular skills from other repos, with no rule changed for it: 2 REVIEW, 2 overridable BLOCK, and 1 the gate
could not check (archive over the 50 MB limit); none was PASS ([validation report](reports/G5c-validation.md)).

For v0.1.2 the 14 checks and the 4 checkable skills of that later check were run again: no verdict changed. The new frontmatter
parser was measured on [android/skills](https://github.com/android/skills) at commit `8e780adf75c2`. v0.1.1 refused 43 of its 44
`SKILL.md` files because of a description continued on the next line; v0.1.2 reads all 44. Of 10 varied skills from there, v0.1.1 gave 9
BLOCK (none could be overridden) and 1 REVIEW; v0.1.2 gives 3 PASS, 2 REVIEW, 3 BLOCK you can override and 2 you cannot: `android-cli`
(tells the agent to run `curl ... | bash`) and `agp-9-upgrade` (a 9,955-character line in a reference file)
([report](reports/V0.1.2.md)).

A separate review before the release used 2,081 `SKILL.md` files (1,968 different ones) from 31 public repos of 31 owners at fixed
commits. The parser read every one of them, and PyYAML read the same keys and values (compared without regard to white space). skill-gate's own
rules, without the scanner, gave no finding above LOW on 1,667 of 1,967 skills; 152 were a BLOCK that cannot be overridden, 92 of them only because of the `name` form.
The full check of 30 of them, one per repo, gave 6 PASS, 8 REVIEW, 11 BLOCK you can override and 4 you cannot; 1 was not checkable (an underscore
in the folder name). We read the 6 that passed and found nothing harmful
([same report](reports/V0.1.2.md), with the list of repos).

For v0.1.3 we built three harmless imitations of techniques from the LeaderboardCoup reports. We did not download or run the real samples, so this says
nothing about how many of them skill-gate would find.

| Imitation | v0.1.2 | v0.1.3 |
|---|---|---|
| a loader hidden in a bundled `node_modules` | BLOCK, only because the scanner could not read the file | BLOCK by skill-gate's own rules, no override |
| the same loader in `lib/` | BLOCK by the scanner only, can be overridden | BLOCK by skill-gate's own rules, no override |
| `SKILL.md` that wants a bundled script run on installation | PASS | REVIEW |

The new rules were measured on 1,968 public skills, 156 of which contain scripts: no finding for dependency folders or packed code, and 2 false alarms for scripts run on installation,
one of which changed a verdict (PASS to REVIEW). The change for readable names moved 90 skills from BLOCK to REVIEW. The 28 stored checks with the real
SkillSpector gave the same verdicts as v0.1.2 ([report](reports/V0.1.3.md)). The 1,968 were checked with skill-gate's own rules only, without the scanner.

## Uninstall skill-gate

Your installed skills stay: they are plain folders in `.claude/skills/`. Do this yourself, not through the agent (the hook denies
its edits to these files).

1. **Remove the hooks first**, in each project where you ran `enable`. In `<project>/.claude/settings.json`, delete the
   `PreToolUse` and `SessionStart` entries whose handler runs `hook claude-code ...` and the `permissions.ask` and
   `permissions.deny` entries that `enable` added (`enable --dry-run` prints them all). Or restore the backup next to the file,
   `settings.json.skill-gate-<timestamp>.bak` (only made if the file existed; restoring drops later changes to it). Do this before
   step 2: the `PreToolUse` hook is set to block when it fails, so a hook that points at a deleted runtime can stop the agent's
   Bash, Write and Edit calls.
2. **Remove the link and the runtime:** `rm ~/.local/bin/skill-gate`, then `rm -rf ~/.local/share/skill-gate` (`$XDG_DATA_HOME`
   replaces `~/.local/share` if you set it).
3. Optional: `~/.config/skill-gate/` (radar list, digests), `~/.cache/skill-gate/` (quarantine, backups: keep it if you may still
   restore one), `skill-gate.lock.json` and `skills-ledger.md` in your projects, and SkillSpector (`~/.local/bin/skillspector`,
   `~/tools/skillspector`).

## Feedback

A wrong verdict is the most useful report: a skill that got BLOCK and looks fine to you, or one that passed and should not have.
[Open an issue](https://github.com/MilJav11/skilleto-guard/issues) with the source as `owner/repo@<full sha>`, the skill name and
the output of `skill-gate check`. Do not paste secrets.

## Maintenance

This is a one-person project. It is checked about once a month, and after a public attack campaign that affects skills. That is a
plan, not a promised response time. Report a broken guarantee privately, as described in [SECURITY.md](SECURITY.md). The monthly
checklist is in [docs/MAINTENANCE.md](docs/MAINTENANCE.md).

## How it was built

Designed and reviewed with Claude Code. Mistral models (Large 4, since v0.1.2 also 5 Flash) wrote the first version of most modules from
Claude's specifications and tests: source download and archive handling, tree hash, frontmatter parser, structure checks, content rules
(`rules.py`), scanner parsing, lock and ledger, check and install, Claude Code settings, CLI, radar, and the first launcher and installer.
For v0.1.2 they also wrote parts of `rules.py` (the frontmatter values, and fixes after two reviews) and of `frontmatter.py`
(continued lines). They worked through a guarded executor script that may change only allowed files. Claude reviewed every change and
later extended or rewrote parts of these modules, among them many of the content rules, the launcher and the installer.
The policy evaluator and data model, the Claude Code hook, the scanner mapping and pin, the `try` project and the hidden-character
check were written by Claude.
For v0.1.3 5 Flash wrote the new structure and content rules and the clearer error messages in the same way.
There are over 1,000 tests, mutation testing of the security-critical rules, and human approval before every release.

## More

[docs/DESIGN.md](docs/DESIGN.md) (the source of truth) · [enforcement notes](docs/G2-enforcement.md) ·
[docs/SKILLSPECTOR-UPDATE.md](docs/SKILLSPECTOR-UPDATE.md) (taking in a new scanner version) · [upstream
map](docs/G0-upstream-map.md). Tests, no network: `python3.12 -m unittest discover -s tests -t .`

## License

[MIT](LICENSE). The upstream line `Copyright (c) 2026 sgtkingo` is kept and the fork's line is added below it. The idea of
Skilleto belongs to [sgtkingo](https://github.com/sgtkingo/Skilleto). SkillSpector (NVIDIA, Apache-2.0) and any other scanner are
external tools, never vendored.

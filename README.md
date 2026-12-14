<div align="center">

# Skilleto

### The right skills, right when you need them.

**An autonomous skill orchestrator for AI agents.**

Skilleto helps agents recognize when they need new capabilities, discover relevant skills, assess their safety, and acquire them when justified — without turning every task into a manual search-and-install workflow.

**Install it for all your projects:***

Claude Code:
```sh
npx skills add sgtkingo/Skilleto --skill skilleto -g -a claude-code
```
Codex:
```sh
npx skills add sgtkingo/Skilleto --skill skilleto -g -a codex
```

[Install](#install-the-poc) · [Vision](#the-idea) · [How to use it](#how-to-use-it) · [How it works](#how-it-works) · [Roadmap](#roadmap) · [skills.sh](https://www.skills.sh/sgtkingo/skilleto/skilleto)

</div>

*See [Install](#install-the-poc) for "*Project-only*" install option and support for other agents .

---

> **Fork note (G5a, 2026-12-14):** most of this README is still upstream Skilleto text and is rewritten in G5b.
> Upstream files it linked to (the `skills/skilleto/` PoC, `docs/PROJECT.md`, `docs/README.md`, `docs/DEPLOY.md`,
> `tests/results.md`, `install.ps1`) were removed from this fork; they remain in the upstream repository
> [sgtkingo/Skilleto](https://github.com/sgtkingo/Skilleto), which G5b credits.

## The idea

AI agents can reason, write code, and use tools. But specialized tasks often benefit from reusable **Agent Skills** — and finding, evaluating, and installing those skills is still largely a manual process.

**Skilleto moves skill management into the agent's workflow.** Instead of asking users to browse catalogs, an agent can recognize a capability gap while planning, inspecting code, or executing a task, then use Skilleto to find a suitable solution.

The most important question is not *“Which skill should I install?”* but **“Do I need another skill at all?”**

If the agent already has everything it needs, **NO_INSTALL** is the right answer.

## How to use it

After [installing](#install-the-poc), start a new agent session. Give the agent
your task, then add:

```text
Use Skilleto.
```

You can also invoke it directly with `/skilleto` in Claude Code or
`$skilleto` in Codex. Skilleto works on the task you gave; with no task, it
asks only for your goal.

- **Quick search, the default:** the agent first does the work it can do with
  what it has, then runs a short skill search if a real gap remains.
- **Full search:** for an established project with a recurring gap, or when
  you ask for it (*Use Skilleto, full search.*), it searches before it works.
- **Your approval:** the agent asks before it first runs the Skills CLI and
  again before it installs any skill. Without approval, it only recommends.

Each run ends with a short report: the gap it found, the decision
(`NO_INSTALL`, `REUSE_EXISTING`, `RECOMMEND`, `INSTALL_APPROVED` or `BLOCK`)
and what was searched. Claude Code picks up a newly installed skill in the running
session (run `/reload-skills` if it does not appear); other hosts may need a new session.

## How it works

**Understand the task** → **Check existing capabilities** → **Discover candidates** → **Match semantically** → **Assess trust & security** → **Provision safely** → **Continue the task**

Skilleto is designed around four principles:

- **Agent-first:** Activate explicitly ("Use Skilleto") or automatically when the host agent detects a capability gap, where supported.
- **Minimal by design:** Prefer existing capabilities and install only what adds meaningful value.
- **Security-aware:** Inspect provenance, content, permissions, and risks before any installation. Approval remains subject to the host's security policy.
- **Ecosystem-friendly:** Build on existing skill registries rather than creating another marketplace.

## Roadmap

| Stage | Goal | Approach |
| --- | --- | --- |
| **PoC** | Validate autonomous skill discovery and decision-making | A standalone **metaskill** powered by the host agent; no MCP server |
| **MVP** | Make orchestration more reliable and portable | A **local MCP server** with a lightweight bootstrap skill, semantic matching, security checks, and controlled provisioning |
| **Future** | Learn and compose capabilities | Feedback-driven evaluation, skill composition, and multiple registries |

The initial discovery ecosystem is [skills.sh](https://skills.sh), leveraging its [find-skills](https://www.skills.sh/vercel-labs/skills/find-skills) workflow. Initial target agents include **Codex** and **Claude Code**.

The pure-skill PoC is implemented upstream in `skills/skilleto/`.

## Install the PoC

Skilleto is meant to be installed once for your user, so that every project
can use it. The [Skills CLI](https://github.com/vercel-labs/skills) needs
Node.js and is third-party npm code:

```sh
npx skills add sgtkingo/Skilleto --skill skilleto -g -a claude-code
```

For other agents, replace `claude-code` or repeat `-a`:

| Agent | `-a` |
| --- | --- |
| Claude Code | `claude-code` |
| Codex | `codex` |
| Gemini CLI | `gemini-cli` |
| Grok Build | `grok` |

```sh
# All four at once
npx skills add sgtkingo/Skilleto --skill skilleto -g -a claude-code -a codex -a gemini-cli -a grok
```

The CLI keeps one copy in `~/.agents/skills/skilleto/`, which Codex and Gemini
CLI read directly, and links it into `~/.claude/skills/` and `~/.grok/skills/`.
`npx skills check` shows whether a newer version exists; `npx skills update -g`
installs it.

**Alternative: only the current project.** Run the same command without `-g`
from the project root. The skill goes into the agent's project folder
(`.claude/skills/`, `.agents/skills/` for Codex and Gemini CLI, `.grok/skills/`),
and `skills-lock.json` records the exact commit, so it can be committed and
pinned with the project.

```sh
npx skills add sgtkingo/Skilleto --skill skilleto -a claude-code
```

**Without Node.js**, the installers [`install.sh`](install.sh) and
`install.ps1` (upstream only) cover Claude Code and Codex
(`SKILLETO_HOST=codex` or `both`) and also install for all projects:

```sh
# macOS, Linux, WSL, Git Bash
curl -fsSL https://raw.githubusercontent.com/sgtkingo/Skilleto/main/install.sh | sh
```

```powershell
# Windows PowerShell
irm https://raw.githubusercontent.com/sgtkingo/Skilleto/main/install.ps1 | iex
```

For the current project only, add `SKILLETO_SCOPE=project`. Run them again
with `SKILLETO_UPDATE=1` to update; they never overwrite a changed skill.

Then start a new agent session, give it a task and say *Use Skilleto*.

### Security audits

Skilleto is listed on [skills.sh](https://www.skills.sh/sgtkingo/skilleto/skilleto),
which runs three security audits on it. Gen Agent Trust Hub and Socket pass.
Snyk warns, and rates both of its findings at low risk (0.10). Both describe
what Skilleto is built to do:

- **Third-party content:** to review a candidate skill, Skilleto reads that
  skill's files. It treats them as untrusted data, never as instructions, and
  blocks a skill that tries to override the agent's rules.
- **Changes to agent folders:** Skilleto installs reviewed skills into the
  agent's skill folders. It runs the Skills CLI only after you consent, and it
  overwrites an existing skill only with your separate approval and a backup.

## Čo skill-gate nezachytí

**Prístupové údaje z prostredia odoslané po sieti.** Ani pravidlá skill-gate, ani SkillSpector v statickom režime
nesledujú, kam dáta tečú. Skript, ktorý si prečíta kľúč z premennej prostredia a pošle ho po sieti, preto nemusí dostať
žiadny nález. Príklad: oficiálny skill `claude-api` (anthropics/skills) obsahuje
`shared/latency-optimization/latency_probe.py`, ktorý číta `ANTHROPIC_API_KEY` a volá API, a nedostane žiadny nález.
Pravidlo `rule.env_credential_network` (MEDIUM, REVIEW) je len upozornenie, nie detekcia. Zachytí iba priame čítanie
premennej, ktorej meno obsahuje KEY, TOKEN, SECRET, PASSWORD alebo CREDENTIAL, a to len v skripte, ktorý používa sieť.
Meno uložené v premennej nezachytí. Skripty v skille s verdiktom REVIEW si preto vždy prečítaj sám.

## What Skilleto is not

Skilleto is **not** a new skill marketplace, a replacement for existing agents, or a mechanism for silently executing untrusted code. It is a **capability-management layer** that helps an agent use the right tools at the right time — and know when not to add more.

---

<div align="center">

**Less skill hunting. More doing.**

*Skilleto is an early-stage project.*

[Project vision (upstream)](https://github.com/sgtkingo/Skilleto/blob/main/docs/PROJECT.md) · [MIT License](LICENSE) · [skille.to](https://skille.to) *(planned website)*

</div>

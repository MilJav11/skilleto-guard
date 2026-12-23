# Security policy

## Supported version

The [latest release](https://github.com/MilJav11/skilleto-guard/releases/latest) is the only supported version. Fixes go into a new
release; older versions are not patched.

## How to report

Report a vulnerability privately, through GitHub's private vulnerability reporting:
[Report a vulnerability](https://github.com/MilJav11/skilleto-guard/security/advisories/new) (or, on the repository page: the
**Security and quality** tab, then **Report a vulnerability**). Do not open a public issue for it.

Say which release you used, what you did, what you expected and what happened. Send harmless samples only: hosts under
`example.invalid`, no real secrets, no live malware.

This is a one-person project. **There is no promised response time.**

## What counts as a vulnerability

A **broken deterministic guarantee**: something skill-gate says it enforces in code, whatever the input says, and it does not
hold. For example:

- `install` accepts a skill whose commit, file paths, file contents or link targets differ from what `check` gave the token for;
- a BLOCK that cannot be overridden gets installed through skill-gate;
- a skill with a symlink that leaves its folder, a dependency folder such as `node_modules`, or a binary other than the allowed
  passive files gets PASS or REVIEW;
- a scanner error, a missing or wrong scanner, or a partial scan outside the short allow-list
  ([details](README.md#owner-override)) ends in PASS or REVIEW;
- `check` runs code from a candidate skill, writes into a skill folder, or a candidate's content makes it write outside
  skill-gate's cache;
- with enforcement on, in the default or auto permission mode, Claude Code runs a plain `skill-gate install`, `adopt`,
  `uninstall`, `enable` or `try` command without asking you, or the agent writes into a skill folder with its Write or Edit tool;
- the launcher starts although the runtime holds an added importable file or folder link;
- `install.sh`, run with its default settings, installs something other than the commit pinned in it;
- text from a repository gets out of its code span in a radar digest;
- a plain, common form of something that a rule or the hook explicitly claims to catch gets past it.

If you are not sure, report it privately.

## What does not count

These are welcome as ordinary [issues](https://github.com/MilJav11/skilleto-guard/issues):

- **A new wording of prose** that the text rules do not recognise. These rules are best effort, and PASS means "no known red
  flags", not "safe".
- **An unusual or obfuscated way to write a command or code** that a rule or the hook does not recognise. A plain, common form
  of something they explicitly claim to catch is in scope (see above).
- Anything the [Limits](README.md#limits) already describe, for example: the hook reads command text and is not a sandbox,
  `bypassPermissions` mode, plugin skills, file modes, hosts other than Claude Code, and a program that runs as you.
- A false alarm, or a verdict you disagree with.

A vulnerability in SkillSpector itself belongs to [its authors](https://github.com/NVIDIA/SkillSpector).

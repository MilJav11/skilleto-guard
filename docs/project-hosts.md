# Project installs for Codex and Claude Code

A host can ask Guard to install the same reviewed skill for two agents in one
project. Each install needs its own approval. Guard owns both directories,
its lock and its ledger. Skilleto can supply the approval flow, optional
revision pin and project and user histories. The CLI works without the SDK.

| `--host` | Directory | Key in `skill-gate.lock.json` |
| --- | --- | --- |
| `codex` | `.agents/skills/test` | `codex:test` |
| `claude-code` | `.claude/skills/test` | `claude-code:test` |

This example uses a skill named `test`. Every key follows `<host>:<name>`.

Omitting `--host` keeps the existing Claude workflow. Use full flag names,
including `--scope` and `--project`. Uninstall rejects abbreviated options.
The explicit route requires project scope, a fresh destination and the pinned
SkillSpector scan. There are no overrides, updates in place, new agent hooks
or changes to the platform installer.

## Check and approve

Use a trusted checkout, a full GitHub commit and an absolute project path.
Run `check` and inspect the JSON, the actual files in quarantine and the
source. Keep tokens out of logs. For example, with the variables set by the
caller, a PASS installation for Codex uses these two separate commands.

```sh
skill-gate check "$repo@$sha" --skill "$name" --path "$path"
```

After approval, supply `token` and `findings_digest` from that check.

```sh
skill-gate install "$repo@$sha" --skill "$name" --path "$path" \
  --scope project --project "$project" --host codex \
  --token "$token" --expected-verdict PASS --expected-findings "$digest"
```

Guard repeats the check and compares the token, verdict and a digest over all
finding fields, independent of order. An approved REVIEW also needs
`--expected-verdict REVIEW` and `--accept-review`. HIGH, CRITICAL, partial
or failed scans stop the explicit route. A second host must match the first
managed copy's source, revision, path and actual tree. A legacy or modified
peer blocks the operation.

## Records and compatibility

- `--install-id` can bind a host's 32-character lowercase hexadecimal
  operation ID to the lock entry. The CLI generates an ID when omitted.
- **Lock v1 is deprecated.** Guard reads v1 and early v2 records with
  unprefixed Claude keys. Reading leaves the file untouched. The next
  successful lock write saves all keys in v2, including user installs,
  adoption and the default Claude workflow. Empty locks stay at v2.
  Upgrade all writers first. Older releases refuse the entire v2 lock.
- Migration preserves entry data and the original installation method.
  An unprefixed `test` becomes `claude-code:test`. Its presence alongside
  `claude-code:test` is ambiguous and stops the operation. A matching
  historical receipt is still required for SDK removal.
- `.skill-gate.write.lock` coordinates project writers across caches. Leave
  this local file in place, even when idle. Ignore it in version control.
  A competing writer must wait for the active operation to finish and review
  the new state. This advisory lock only coordinates cooperating processes.
- A successful managed operation with `warnings: ["ledger_write_failed"]`
  has committed its directory and lock changes. Inspect `skills-ledger.md`
  and the operation ID. Repeating the operation could affect a different
  state. A failed install may preserve a promoted tree in a reported
  `.gate-recovery-*/<name>` directory outside the skills directory.

## Archive or close a missing entry

For `uninstall <name> --scope project --project <root> --host <host>`,
the host supplies `--expected-lock` from `skill_gate.gate.lock_digest(entry)`,
`--expected-tree` from `skill_gate.treehash.tree_hash(current_directory)`,
a fresh 32-character lowercase hexadecimal `--archive-id` and `--recovery`.
Show the user the current edits and backup destination before asking for
consent. `backup` verifies a temporary copy first. Both `backup` and `atomic`
move the current directory to `.skilleto/backups/<id>-<name>` on the same
filesystem. Only the rename is atomic. Never retry by deleting files.

If the directory is already absent, separately approve `--forget-missing`
with `--expected-lock` and a fresh `--operation-id`. Omit the archive, tree
and recovery options. This closes only the verified entry. A moved project,
conflicting lock or changed archive requires manual inspection.

## Optional Skilleto provider

Import `skill_gate.skilleto_plugin.SkillGuard` only inside a trusted host
with the matching Skilleto SDK v1 and project protocol 2. Bind its `invoke`
callback to the approved CLI and its absolute cache root. The host verifies
the installation ID, original scanner evidence and both histories. It can
reconcile interrupted operations without replaying the CLI. Keep approval
prompts enabled. Windows engine support does not install hooks or bootstrap
the POSIX launcher on Windows.

Run `python3.12 -m unittest tests.test_project_hosts -v` from the repository
root with local fixtures. These tests require no network access or SDK.

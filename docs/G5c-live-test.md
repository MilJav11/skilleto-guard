# G5c final live test: the released v0.1.0 runtime (the owner runs it)

Status: prepared by Claude on 2026-12-14; run by the owner on 2026-12-15 in a shortened form (L1 to L6, `audit` dropped,
the override step through Claude Code). Results: `reports/G5c-release-live-test.md`. It ran after the release, with the
runtime that the download test (HANDOFF_G5, "Release commands", R6) installed into a temporary HOME. Every command below
uses the network, so it runs only after the owner's go. No `--deep`.

Goal: check the whole release path once with the real downloaded runtime. Each step records the exit code and the
first lines of output, as in `docs/G4e-live-test.md`.

## Expected decisions (written before the run)

| Step | What happens | Expected |
|---|---|---|
| L1 | `skill-gate --help`, `enable claude-code` in a throwaway project | exit 0; `.claude/settings.json` written with the hooks and the ask and deny rules |
| L2 | `check` of `vercel-labs/agent-skills@18e8440f8e9eebe072fe1617bf19af957e942a97 --skill react-best-practices` | exit 20, BLOCK, "owner override possible", "Override needs your review of 1 blocking and 6 other findings" (g4h/g5a/g5c calibration) |
| L3 | `install ... --override "<reason>"` with that token | exit 0, `installed react-best-practices (BLOCK, owner override)`; the lock entry keeps `verdict: BLOCK` and has `override` (reason, user, time, rules); a ledger line names the override |
| L4 | `adopt` of a hand-made skill in `.claude/skills/`, then `uninstall` | adopt: PASS registers at once (exit 0); uninstall: exit 0, "the folder was moved to ... (not deleted)", and the folder is in `~/.cache/skill-gate/backups/` of the temporary HOME |
| L5 | `try mattpocock/skills@8497ce434abe59d36dc159ef47d46b4f84912c4f --skill grill-me --path skills/productivity/grill-me` | exit 0, PASS; prints `cd /tmp/skill-try-...`, `claude` and `rm -rf ...`; nothing changes in the throwaway project or in the temporary HOME's `.claude/skills` |
| L6 | `radar` with no flags | finds `~/.config/skill-gate/radar/sources.json` of the temporary HOME; exit 0; a digest there with cards whose "Top findings" lines carry per-rule counts (`rule x<n>`); `seen.json` is next to it |
| L7 | `audit` | exit 0 after L4 (or a listed problem that matches what was done) |

Any other result is reported, not tuned away.

## Commands

Run everything in the shell where R6 cleared `XDG_DATA_HOME`, `XDG_CONFIG_HOME` and `XDG_CACHE_HOME`. Otherwise
skill-gate writes the cache, radar files and user lock into the real folders. Set the two folders first (the
temporary HOME from R6 and a new project). Every later command uses them.

```sh
export SGH=<the temporary HOME from R6>
```

```sh
export SGP=$(mktemp -d)
```

```sh
cd "$SGP" && HOME="$SGH" "$SGH/.local/bin/skill-gate" enable claude-code --project "$SGP"
```

L2 and L3: check, then install with an override after you have read every finding.

```sh
cd "$SGP" && HOME="$SGH" "$SGH/.local/bin/skill-gate" check vercel-labs/agent-skills@18e8440f8e9eebe072fe1617bf19af957e942a97 --skill react-best-practices; echo "exit=$?"
```

```sh
cd "$SGP" && HOME="$SGH" "$SGH/.local/bin/skill-gate" install vercel-labs/agent-skills@18e8440f8e9eebe072fe1617bf19af957e942a97 --skill react-best-practices --scope project --token <token from L2> --override "live test G5c, findings read by the owner"; echo "exit=$?"
```

L4: adopt, then uninstall.

```sh
mkdir -p "$SGP/.claude/skills/live-note" && printf -- '---\nname: live-note\ndescription: Formats a short note. Use when asked for a note.\n---\n\n# Live note\n\nWrite one short note.\n' > "$SGP/.claude/skills/live-note/SKILL.md"
```

```sh
cd "$SGP" && HOME="$SGH" "$SGH/.local/bin/skill-gate" adopt "$SGP/.claude/skills/live-note" --project "$SGP"; echo "exit=$?"
```

```sh
cd "$SGP" && HOME="$SGH" "$SGH/.local/bin/skill-gate" uninstall live-note --scope project --project "$SGP"; echo "exit=$?"
```

L5: try.

```sh
cd "$SGP" && HOME="$SGH" "$SGH/.local/bin/skill-gate" try mattpocock/skills@8497ce434abe59d36dc159ef47d46b4f84912c4f --skill grill-me --path skills/productivity/grill-me; echo "exit=$?"
```

L6: radar.

```sh
cd "$SGP" && HOME="$SGH" "$SGH/.local/bin/skill-gate" radar; echo "exit=$?"
```

L7: audit.

```sh
cd "$SGP" && HOME="$SGH" "$SGH/.local/bin/skill-gate" audit --project "$SGP"; echo "exit=$?"
```

Clean-up, after the results are recorded. First remove the `try` project from L5 (`rm -rf` with the exact path that L5
printed). Its hooks point at the runtime under `$SGH`, so once that runtime is gone every tool call there is blocked.
Then remove the rest:

```sh
rm -rf "$SGP" "$SGH"
```

## Notes

- **Scanner.** The scanner is found through `PATH`. That is `~/.local/bin/skillspector` of the real HOME, linked to the
  pinned clone. G5b checked that a temporary HOME still finds it. If `check` says `scanner.unpinned`, stop: the test
  then means nothing.
- **Hand-made skill.** In L4 the adopted skill is written by hand. It is a plain, inert SKILL.md.
- **Agent session.** If Claude Code runs these commands, the ask rule shows a permission prompt for `install`, `adopt`,
  `uninstall`, `enable` and `try`. In the owner's own shell there is no prompt.
- **Results.** They go into a "Live test G5c" section of `reports/HANDOFF_G5.md`.

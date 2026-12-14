# G5c 1d: independent validation on 5 skills (2026-12-14)

Owner request (2026-12-14): check 5 popular skills that were **not** in the calibration set, and record the result
**without changing any rule, policy or scanner map**. A surprising verdict is reported, not tuned away.

## Method

- **Pick.** The owner chose option B: skills from repositories outside the calibration set. The 14 calibration checks
  came from anthropics/skills, obra/superpowers, JuliusBrussee/caveman, vercel-labs/* and mattpocock/skills.
  - Source: the all-time leaderboard on https://skills.sh/, read once on 2026-12-14 as data, without `npx`.
  - Rule: the highest-ranked entries from other GitHub repositories, at most one per repository.
  - Left out: `vercel-labs/agent-browser` (rank 2, a vercel-labs repo), `uizze.sh` and `open.feishu.cn` (not GitHub
    repositories).
- **Fetch** (network, approved by the owner). Each repository got one `git ls-remote` and one archive download, through
  skill-gate's own `realio`, at the limit in `policy/default.json` (`max_download_bytes` 52428800).
  - Log: `~/tools/skill-gate-calibration/2026-12-14-g5c-validation/dl/fetch-log.jsonl`.
  - 9 network calls in total.
- **Scan.** Offline, under `unshare -rn`, using the calibration harness (`scripts/check.py`: the real `cli.main` path,
  with `ls-remote` refused and the archive read from `dl/`).
  - Setup: fresh `XDG_CACHE_HOME`, SkillSpector v2.13.9 at the pinned commit.
  - Code: the G5c working tree, with the `EVAL_FETCHED` fix and the 1c `cli.py` radar defaults in. The `check` path
    does not use the radar defaults, so 1c does not affect these results.
  - Integrity: `skill_gate/*.py` and `policy/default.json` were hashed before the run, and the hashes matched after it.
  - Clean-up: executable bits were removed from the cache afterwards.

## Skills

| # | Source (`owner/repo@sha --skill name --path folder`) | Leaderboard |
|---|---|---|
| 1 | `designed-by-ai/skills@f47b51b1bccec1eb6394709edd0230db0c32863f --skill design-mobile-apps --path skills/design-mobile-apps` | rank 3 |
| 2 | `heygen-com/hyperframes@e7dd4e6c11a1b2fbc02d2946840625f55c036794 --skill hyperframes-cli` | rank 4 |
| 3 | `flowkit-labs/skills@90c852bee7aaf90a914b0ac066264a12690ed8ac --skill reddit-automation --path reddit-automation` | rank 7 |
| 4 | `remotion-dev/skills@5aa7ec5dea3e3f8dcb97345393b05a4f43648e1a --skill remotion-best-practices --path skills/remotion-best-practices` | rank 25 |
| 5 | `101-skills/superpowers@ca81c95c6d8ec8cf99ba5114a38b89090bcf75f9 --skill ai-video-generation --path tools/video/ai-video-generation` | rank 20 |

`101-skills/superpowers` is a different repository from `obra/superpowers`, which was in the calibration set, even
though the two share a name.

## Results

| # | Skill | Verdict | Exit | Findings (rule, severity: count) |
|---|---|---|---|---|
| 1 | design-mobile-apps | REVIEW | 10 | `skillspector.E1` MEDIUM 1 (implementing.md:78), `skillspector.TM3` MEDIUM 1 (endpoints.md:108) |
| 2 | hyperframes-cli | not checked | (30) | the repository archive is larger than 52428800 bytes: `realio.download` stopped with "archive exceeds the 52428800-byte limit" |
| 3 | reddit-automation | BLOCK, overridable | 20 | `scanner.obfuscated_text` HIGH 1 (SKILL.md), `scanner.partial` MEDIUM 1 |
| 4 | remotion-best-practices | BLOCK, overridable | 20 | `skillspector.PE3` HIGH 2, `skillspector.AE1` HIGH 1, `skillspector.RP1` MEDIUM 28, `skillspector.E1` MEDIUM 4, `skillspector.EA2` MEDIUM 1, `skillspector.EA4` MEDIUM 1, `rule.secret_paths` MEDIUM 2, `scanner.partial` MEDIUM 1 |
| 5 | ai-video-generation | REVIEW | 10 | `skillspector.RP1` MEDIUM 1 (SKILL.md:7) |

The tally is 0 PASS, 2 REVIEW and 2 overridable BLOCK. One skill could not be checked. No skill was a BLOCK that cannot be
overridden.

**Notes per skill.** These are read from the flagged lines as data. They are Claude's reading, not a new verdict.

- **2 hyperframes-cli.** The harness stopped at the download, so no `check` ran.
  - `skill-gate check` uses the same `realio.download` with the same limit. `fetch_skill` does not wrap the
    `SourceError`, and the CLI turns it into exit 30. Verified offline: `cli.main(['check', ...])` with a download that
    raises that error gives exit 30, an empty stdout and the one-line error. The command fails closed. That is a gate
    failure, not a verdict.
  - This is a real limit: skill-gate cannot check any skill from a repository whose archive is over 50 MB.
  - The limit was not raised. That would be a policy change.
- **3 reddit-automation.** SkillSpector marks SKILL.md as `obfuscated_instruction_text` (partial).
  - skill-gate's hidden-character check found nothing in it. Per G4e E2 that is `scanner.obfuscated_text` HIGH: an
    overridable BLOCK, so the owner reads the file.
  - Nothing else was found.
- **4 remotion-best-practices.**
  - The two `PE3` "accesses credential files" findings are prose lines: "...when the user wants Mapbox styles ... and has
    a Mapbox access token". They look like false positives.
  - `AE1` HIGH is "referenced artifact was not completely inspected" at a line that links `./remotion-markup/REFERENCE.md`.
  - The two `rule.secret_paths` MEDIUM findings are prose about `.env` files in Markdown.
  - The 28 `RP1` findings are `npx` commands without a version.
  - On reading, the 3 blocking findings look like noise. The verdict still stands, as the method requires.
- **1 and 5.** Both are REVIEW with MEDIUM scanner findings only.

## What this says

- The rules do not over-fit the calibration set in the dangerous direction: no popular skill from a new repository gets
  stuck in a BLOCK that cannot be overridden.
- They do not under-block either. Nothing here passes silently: every checked skill needs the owner to read something.
- For an owner, this still means friction. On a famous skill, a BLOCK means "read this first", which matches the
  README's wording.
- Five skills are a small sample. This is not a measured false-positive or detection rate. The picks are popular skills,
  not known-malicious ones, so detection was not tested here.

## Files

`~/tools/skill-gate-calibration/2026-12-14-g5c-validation/` (outside the repository, untrusted third-party data):
- `dl/`: the archives and `fetch-log.jsonl`;
- `out/`: the JSON from `check`, the human summary, and the exit code with timing for each skill;
- `cache/`: the quarantined copies and the raw SkillSpector reports;
- `scripts/`: `fetch.py`, `check.py` and `run.sh`, with `run.log`.

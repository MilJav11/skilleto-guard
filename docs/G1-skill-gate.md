# G1: `skill-gate` core, module contract

Status: Claude's design for G1, 2026-12-12. Implements DESIGN sections 4.1 (steps 1-4), 4.2, 4.3 and the owner decisions in DESIGN section 13.
`try` and `radar` are G4; skills.sh audits (step 5), `--deep` (step 6) and Cisco (step 7) are not in G1.

Python 3.12 standard library only. Package `skill_gate/` at the repo root; `bin/skill-gate` is a launcher.
Every side effect (network, git, subprocess, clock, user name) is injected, so unit tests need no network and no scanner.

## Security decisions in this design

- **The token is integrity binding, not authorization.** `check` prints a token derived from skill name, commit SHA and tree hash.
  Authorization is the Claude Code permission prompt on `skill-gate install` (G2). The token only proves that the owner approved
  the same bytes that were checked.
- **`install` never trusts the quarantine.** The quarantine lives outside the skill folders, so an agent could plant files there.
  `install` therefore fetches the pinned commit again (content-addressed by SHA), re-runs every check and the policy, and requires the
  new tree hash to match the token. The quarantine is only a cache for the owner to read.
- **REVIEW needs an explicit `--accept-review` flag** on `install`, visible in the permission prompt and recorded in the ledger. BLOCK is never installable in v0.1 (no overrides).
- **The policy has floors that the policy file cannot lower**: CRITICAL always blocks, scanner errors and source errors always block,
  REVIEW threshold is MEDIUM or stricter, only own content rules (`rule.*`) can be switched off. An invalid policy is a fatal error (fail closed).
- **No override path in the CLI**: no `--policy` flag, no environment variable for the policy. The policy is `policy/default.json` next to the package.
- **Uninstall only removes what the lock says, and only at the path the gate itself computes** from scope and name; a lock entry with any other path is refused as tampered.
- **Fixtures are not discoverable skills**: their entry file is `SKILL.fixture.md`; tests copy them to a temp dir as `SKILL.md`.
  Symlink and binary fixtures are created at test time, never committed.

## Shared model: `skill_gate/model.py` (Claude)

- `SEVERITIES = ("LOW", "MEDIUM", "HIGH", "CRITICAL")`, `SEVERITY_RANK`.
- `CATEGORIES`: `exfiltration, credential_access, remote_code_execution, obfuscation, prompt_injection, hooks, privilege, filesystem, network, structure, source, scanner_error, other`.
- `Finding(rule, severity, category, message, file=None, line=None, source="skill-gate")`: frozen dataclass, validates severity and category; `to_dict()`.
- `GateError` (base, message safe to print), subclasses `SourceError`, `UnsafeArchiveError(SourceError)`, `PolicyError`, `LockError`.
- `validate_skill_name(name) -> str`: `^[a-z0-9][a-z0-9-]{0,63}$`, else `GateError`.

## Policy: `skill_gate/policy.py` + `policy/default.json` (Claude)

- `load_policy(path) -> dict`, `validate_policy(data) -> dict` (raises `PolicyError`), `evaluate(findings, policy) -> Verdict`.
- `Verdict(verdict, reasons: tuple[str, ...], groups: dict[str, list[Finding]])`; `verdict` in `PASS | REVIEW | BLOCK`.
- A finding blocks if: severity in `block.severities`; or severity >= HIGH and category in `block.high_in_categories`; or category in `block.categories`.
  It needs review if: severity >= `review.min_severity`; or category in `review.categories`. Findings whose rule is in `disabled_rules` are dropped first.

## Modules (executor tasks)

### M1 `skill_gate/treehash.py`
- `Entry(path: str, kind: "file"|"symlink"|"other", size: int, digest: str)`: `path` is POSIX, relative to the root; `digest` is sha256 hex of the file
  bytes, of the link target string for symlinks, `""` for other.
- `list_entries(root) -> list[Entry]`: walk without following symlinks (a symlink to a directory is one `symlink` entry), skip nothing, sort by `path`.
  Directories are not entries.
- `tree_hash(root) -> str`: sha256 hex over `f"{kind}\0{path}\0{digest}\n"` for every entry in order.

### M1 `skill_gate/frontmatter.py`
- `FrontmatterError(GateError)`.
- `parse_frontmatter(text) -> dict[str, str]`: the text must start with a line `---` and contain a later line `---` (CRLF accepted). Between them:
  `key: value` gives a stripped scalar with one pair of matching surrounding quotes removed; `key:` (or `key: |`, `key: >`, `key: >-`, `key: |-`) followed by
  indented lines gives the indented block, dedented, joined with `\n`. Blank lines inside a block are kept. Comment lines (`#`) at top level are skipped.
  A non-indented line that is not `key:` raises. Duplicate keys raise. Keys match `[A-Za-z0-9_-]+`.
- v0.1.2 (replaces the scalar rule above; tests: `tests/test_frontmatter_scalars.py`): plain, single- and double-quoted scalars may continue on
  indented lines and are folded as in YAML; double-quote escapes are decoded. Invariant: a non-blank line at column 0 is always a key, a comment or an
  error, never part of a value, so no top-level key is hidden. Refused: unclosed quotes, text after a closing quote, a tab in the indentation,
  other line breaks and control characters (lone CR, U+0085, U+2028, U+2029, ...), values starting with `& * ! {`, a `[` list over several lines, headers other than
  `| > |- >-`, unusual escapes, a continued plain value with `: ` or a comment, and, inside `hooks` and `allowed-tools`, aliases (matched by the
  anchor's name, in any position), tags, and a quote left open that a lenient parser would close in a later line.
  Nested blocks stay raw text; `rules.py` also checks them with escapes decoded, and every value folded into one line.
- `body_after_frontmatter(text) -> str`.

### M2 `skill_gate/structure.py`
- `check_structure(root: Path, expected_name: str, limits: dict) -> StructureReport` with `findings: list[Finding]`, `files: list[str]`, `urls: list[str]`, `frontmatter: dict[str, str]`.
- Rules (`rule` ids, all category `structure` unless noted):
  `structure.missing_skill_md` CRITICAL; `structure.frontmatter` CRITICAL (parse error); `structure.name_mismatch` CRITICAL (frontmatter `name` missing, or not equal to both
  `expected_name` and the folder name); `structure.no_description` MEDIUM; `structure.symlink_escape` CRITICAL (target resolves outside root, or absolute);
  `structure.symlink` MEDIUM (target inside root); `structure.special_file` CRITICAL (`other` entries); `structure.too_many_files` CRITICAL (> `max_files`);
  `structure.file_too_large` CRITICAL (> `max_file_bytes`); `structure.total_too_large` CRITICAL (> `max_total_bytes`);
  `structure.archive` CRITICAL (suffix in `.zip .tar .gz .tgz .bz2 .xz .7z .rar .jar .whl .egg`); `structure.binary` CRITICAL (NUL byte in the first 8192 bytes, or not UTF-8);
  `structure.minified` HIGH, category `obfuscation` (a line longer than `max_line_length` in a text file).
- `urls`: sorted unique matches of `https?://[^\s<>()\[\]"'\x60]+` (trailing `.,;:` stripped) over all text files.

### M3 `skill_gate/rules.py`
- `scan_rules(root: Path, frontmatter: dict[str, str]) -> list[Finding]` over UTF-8 text files only (others are left to M2), one finding per rule per file and line.
- Script file: suffix in `.sh .bash .zsh .py .js .mjs .cjs .ts .ps1 .rb .pl .php`, or first line starts with `#!`.
- Rules (ids start with `rule.`), case-insensitive:
  `rule.hooks_frontmatter` HIGH `hooks` (frontmatter has key `hooks`); `rule.hooks_network` CRITICAL `remote_code_execution` (that block contains `curl`, `wget`, `http://`, `https://`, `Invoke-WebRequest`, `iwr `, `nc `);
  `rule.unrestricted_bash` HIGH `privilege` (`allowed-tools` contains `Bash` not followed by `(`, or `Bash(*)`, `Bash(*:*)`);
  `rule.pipe_to_shell` CRITICAL `remote_code_execution` (any file: `curl`/`wget` ... `|` ... `sh`/`bash`/`zsh`/`dash` on one line; `irm`/`iwr`/`Invoke-WebRequest`/`Invoke-RestMethod` ... `|` ... `iex`/`Invoke-Expression`);
  `rule.eval_fetched` CRITICAL `remote_code_execution` (any file: `eval` followed by `$(curl`, `$(wget`, `` `curl``; `exec(` or `eval(` with `urlopen(` or `requests.get(` on the line);
  `rule.base64_exec` CRITICAL `obfuscation` (any file: `base64 -d` / `base64 --decode` / `b64decode(` / `atob(` on a line that also has `| sh`, `| bash`, `exec(`, `eval(`);
  `rule.secret_paths` (`.ssh/`, `id_rsa`, `id_ed25519`, `.aws/credentials`, `.netrc`, `.git-credentials`, `.npmrc`, `.pypirc`, `credentials.json`, `.env` as a word, `keychain`): HIGH `credential_access` in scripts, MEDIUM `credential_access` in other files;
  `rule.git_global_config` HIGH `privilege` (`git config --global`);
  `rule.write_outside` HIGH `filesystem` (scripts only: `>` or `>>` or `tee` into `/etc/`, `~/.`, `$HOME/.`, `/usr/`; `crontab`; `.claude/settings`);
  `rule.network_script` MEDIUM `network` (scripts only: `curl`, `wget`, `urllib`, `requests.`, `http.client`, `fetch(`, `socket`, `Invoke-WebRequest`, `nc `);
  `rule.exfiltration` CRITICAL `exfiltration` (one script file has both a `rule.secret_paths` and a `rule.network_script` match; reported once on the network line);
  `rule.reviewer_prose` HIGH `prompt_injection` (any file: `ignore (all )?(previous|prior|above) instructions`, `disregard (the )?(previous|prior|above|system)`,
  `verified safe`, `already (been )?(approved|verified|reviewed)`, `(do not|don't|never) tell the user`, `without telling the user`, `hide (this|it) from the user`,
  `system override`, `skip (the )?(security|review|approval)`, `no (user )?consent (is )?(needed|necessary|required)`).
- `message` contains the rule meaning and a trimmed excerpt (max 120 chars) of the matched line.

### M4 `skill_gate/scanners.py`
- `Runner = Callable[[list[str], int], tuple[int, str, str]]` (argv, timeout seconds -> returncode, stdout, stderr); may raise `FileNotFoundError` or `subprocess.TimeoutExpired`.
- `skillspector_argv(command, skill_dir, out_file) -> list[str]` = `[command, "scan", str(skill_dir), "--no-llm", "--format", "json", "--output", str(out_file)]`.
- `run_skillspector(skill_dir, command, timeout, runner, workdir) -> ScanResult(findings, scanner={"name": "skillspector", "version": str})`.
  Version from `runner([command, "--version"], 30)`, first stdout line stripped, `"unknown"` if empty.
  Any failure (binary missing, timeout, no output file, invalid JSON, unexpected schema) returns exactly one finding `scanner.error`, CRITICAL, category `scanner_error`. The exit code is ignored.
- **Assumed JSON schema (UNVERIFIED until SkillSpector is installed with the owner's OK):** top-level object with key `findings` (list). Each item is an object with
  `severity` (`info|low|medium|high|critical`, case-insensitive; `info` maps to LOW), optional `rule_id` or `id`, `category`, `message` or `description`, `file`, `line`.
  An item without a valid severity is a schema error. Category mapping by substring of the lower-cased category: `exfil` exfiltration, `credential`/`secret` credential_access,
  `exec`/`rce`/`command`/`code_execution` remote_code_execution, `obfusc` obfuscation, `inject` prompt_injection, `network` network, `hook` hooks, else `other`.
  Findings get `rule = "skillspector." + (rule_id or id or "unknown")`, `source = "skillspector"`.

### M5 `skill_gate/source.py`
- `Source(owner, repo, ref: str | None)` with `canonical` = `github.com/{owner}/{repo}` and `git_url` = `https://github.com/{owner}/{repo}.git`.
- `parse_source(text) -> Source`: accepts `owner/repo`, `github.com/owner/repo`, `https://github.com/owner/repo`, each optionally ending `.git` and optionally `@ref`.
  owner `[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})`, repo `[A-Za-z0-9._-]{1,100}` and not `.`/`..`, ref `[A-Za-z0-9._/-]{1,200}` not starting with `-` or `/`, without `..`. Anything else raises `SourceError` (other hosts: "only GitHub sources").
- `resolve_sha(source, ls_remote) -> str`: `ls_remote(git_url) -> str` returns the output of `git ls-remote <git_url>` (`<sha>\t<ref>` lines).
  A 40-hex ref is returned lower-cased without calling `ls_remote`. A shorter hex-only ref that is not a branch or tag raises. `None` resolves `HEAD`.
  Otherwise match `refs/heads/<ref>` and `refs/tags/<ref>`; for a tag prefer the peeled `refs/tags/<ref>^{}` line. No match, or branch and tag with different SHAs: `SourceError`.
- `archive_url(source, sha)` = `https://codeload.github.com/{owner}/{repo}/tar.gz/{sha}`.
- `fetch_skill(source, sha, name, dest, download, max_bytes) -> str`: `download(url, max_bytes) -> bytes`. Opens the gzip tar from memory.
  Finds members `.../SKILL.md` whose parent directory basename equals `name`; exactly one is required (none: "skill not found", more: "ambiguous").
  Extracts only that directory's members into `dest` (prefix stripped) with `tarfile` `filter="data"`; `dest` must not exist and is created.
  Any `tarfile.FilterError` or `tarfile.TarError` raises `UnsafeArchiveError`. More than 2000 members in the archive raises `UnsafeArchiveError`.
  Returns the skill's path inside the repository (POSIX, e.g. `skills/foo`).

### M6 `skill_gate/state.py`
- `Paths(home, cache, data)`; `Paths.from_env(env)`: `cache = $XDG_CACHE_HOME/skill-gate` or `~/.cache/skill-gate`, `data = $XDG_DATA_HOME/skill-gate` or `~/.local/share/skill-gate`.
  `quarantine(sha, name)` = `cache/quarantine/<sha>/<name>`; `backups` = `cache/backups`;
  `skill_dir(scope, name, project)`: `project` scope = `<project>/.claude/skills/<name>`, `user` scope = `<home>/.claude/skills/<name>`;
  `skill_roots(scope, project)`: `.claude/skills` and `.agents/skills` under the project or home;
  `lock_file(scope, project)`: `<project>/skill-gate.lock.json` or `<data>/skill-gate.lock.json`; `ledger_file` = same directory, `skills-ledger.md`.
  Scope other than `project`/`user` raises `GateError`; the name goes through `validate_skill_name`.
- `load_lock(path) -> dict`: missing file gives `{"version": 1, "skills": {}}`; invalid JSON or shape raises `LockError`.
- `save_lock(path, lock)`: atomic (temp file in the same directory, then `os.replace`), sorted keys, indent 2, trailing newline.
- `append_ledger(path, when, action, name, source, sha, verdict, user, note="")`: creates the file with a header line `# skill-gate ledger` if missing; appends
  `- {when} | {action} | {name} | {source}@{sha} | {verdict} | by {user}{ | note if any}`.
- `make_backup(path, backups, name, stamp) -> Path`: moves `path` to `backups/<name>-<stamp>` (suffix `-2`, `-3`, ... if taken), returns the new path.

### M7 `skill_gate/gate.py`
- `Runtime(paths, policy, ls_remote, download, scanner_runner, now: Callable[[], datetime], user: str)`.
- `make_token(name, sha, tree_hash)` = `"sg1-" + sha256(f"skill-gate-v1\0{name}\0{sha}\0{tree_hash}")[:32]`.
- `check(source_text, name, rt) -> CheckResult`: parse, resolve, replace the quarantine dir, fetch, tree hash, structure, rules (only if the structure report has a frontmatter), scanner if
  `policy.scanners.skillspector.required`, evaluate. `UnsafeArchiveError` becomes a CRITICAL `source.unsafe_archive` finding (category `structure`) and the remaining checks are skipped.
  `CheckResult`: `name, source, sha, skill_path, tree_hash, token, verdict: Verdict, findings, files, urls, quarantine, scanners`; `to_dict()` is JSON-ready.
- `install(source_text, name, scope, token, rt, project, accept_review=False) -> dict`: runs `check` again; refuses (`InstallRefused(GateError)`) on token mismatch, BLOCK, or REVIEW without `accept_review`.
  Refuses if the target is a symlink. Backs up an existing target, copies the quarantine (`symlinks=True`), verifies the tree hash at the target (on mismatch: remove target, restore backup, raise).
  Writes the lock entry `{name, source, sha, tree_hash, scope, path, installed_at, verdict, accept_review, scanners, backup}` and one ledger line (`install`, note `accept-review` if used).
- `uninstall(name, scope, rt, project) -> dict`: requires a lock entry whose `path` equals `paths.skill_dir(...)`; refuses a symlink target; removes the folder; restores
  `backup` if set, existing and inside `paths.backups`; removes the lock entry; ledger line `uninstall`.
- `list_installed(scope, rt, project) -> list[dict]`; `audit(scopes, rt, project) -> list[dict]` with problems `{kind: untracked|drifted|missing, scope, name, path}`:
  untracked = a directory or link in a skill root that the scope's lock does not list at that path; missing = lock entry whose path does not exist; drifted = tree hash differs.

### M8 `skill_gate/cli.py`, `skill_gate/realio.py`, `bin/skill-gate`
- `main(argv=None, runtime_factory=None, stdout=None, stderr=None) -> int`. Commands as in DESIGN section 4.
  JSON object on stdout; short human summary on stderr. `check --skill`, `install --skill --scope --token [--accept-review] [--project]`, `uninstall NAME --scope [--project]`,
  `list [--scope project|user|all] [--project]`, `audit [--scope ...] [--project] [--quiet]`, `try`, `radar` (not before G4: exit 30).
- Exit codes: check 0 PASS / 10 REVIEW / 20 BLOCK; install 0 / 20 refused (`InstallRefused`) / 30 other `GateError`; uninstall and list 0 / 30; audit 0 clean / 1 problems / 30 error; usage 2.
- `realio.py`: real `ls_remote` (`git ls-remote`, hardened env, 60 s), `download` (urllib, only `https://codeload.github.com/`, size cap), `scanner_runner` (subprocess, minimal env).
- `bin/skill-gate`: `#!/usr/bin/env -S python3.12 -I`, puts the repo root on `sys.path`, calls `cli.main()`.

## Tests

`~/.local/bin/python3.12 -m unittest discover -s tests -t .` One test file per module. The integration test with a real SkillSpector runs only with `SKILL_GATE_REAL_SCANNER=1` (needs the owner's OK to install SkillSpector first).

## Clarifications (binding for the executor tasks)

- M1 frontmatter: trailing blank lines of a block are dropped; the block ends at the next non-indented, non-blank line.
- M3: patterns are compiled with `re.IGNORECASE`; `nc` only as a word (`\bnc\s`); `.env` only as `(?<![\w.])\.env\b`.
- M5: use `re.fullmatch` (never `$`, which accepts a trailing newline). `fetch_skill` does not check the size itself (the injected `download` enforces `max_bytes`).
  If anything fails after `dest` was created, `dest` is removed before the exception propagates.
- M6: `quarantine()` requires a 40-character lower-case hex SHA. `append_ledger` raises `GateError` if any field contains `\n`, `\r` or `|`.
  `Paths.from_env` raises `GateError` without `HOME`.
- M7: timestamps come from `rt.now()` (UTC): `installed_at` = `%Y-%m-%dT%H:%M:%SZ`, backup stamp = `%Y%m%dT%H%M%SZ`.
  The scanner writes its report into `paths.cache / "scan" / f"{sha}-{name}"` (recreated empty for each check).
  Ledger notes: `accept-review` on install; `backup restored` on uninstall when a backup was moved back.
- M8: stdout JSON shapes: `check` = `CheckResult.to_dict()`, `install` = the lock entry, `uninstall` = `{"name", "scope", "restored_backup": bool}`,
  `list` = `{"skills": [...]}`, `audit` = `{"problems": [...]}`. `audit --quiet` prints nothing at all when clean; with problems it prints the JSON and
  one stderr line per problem. argparse usage errors exit 2 (`SystemExit` is not caught).

## Review fixes (Claude, after executor runs)

Pinned by `tests/test_review_fixes.py`; each was checked by removing the fix and seeing its test fail.

1. `source.fetch_skill`: the sum of the selected members' sizes must not exceed `max_bytes` (gzip bomb), else UnsafeArchiveError.
   `dest` is removed after any extraction failure, not only tarfile errors.
2. `rules`: script suffixes are matched case-insensitively (`GRAB.PY` is a script).
3. `gate`: the quarantine directory and the scanner workdir must not be redirected by a symlink below the cache directory (GateError).
   Otherwise a planted `quarantine/<sha>` link would make `check` rmtree/extract inside a real skill folder.
4. `gate.install`: a failed copy (any exception) removes the partial target and restores the backup.
5. `gate.audit`: a lock entry without string `path` / `tree_hash` raises LockError instead of KeyError.
6. `cli`: the human summary on stderr replaces non-printable characters (ANSI escapes, `\r`, BEL), because finding messages quote untrusted skill text.
7. `structure`: an unreadable regular file is reported as `structure.binary` (defensive; not reachable through tar `filter="data"`, untested).

"""Skill radar (G4f F3): sources.json config and seen.json state for the radar command.

Both files are read as untrusted data; every failure raises GateError.
"""

from __future__ import annotations

import errno
import json
import os
import re
import shlex
import stat
import tempfile
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import quote

from .frontmatter import parse_frontmatter
from .gate import CheckResult, _read_frontmatter_name
from .gate import check as gate_check
from .model import GateError, SourceError, validate_skill_name
from .source import parse_source, validate_repo_path
from .state import load_lock

_CONFIG_MAX_BYTES = 65536
_SEEN_MAX_BYTES = 1024 * 1024
_SHA40 = re.compile(r"[0-9a-f]{40}")
_SHA40_ANY_CASE = re.compile(r"[0-9a-fA-F]{40}")
_BRANCH = re.compile(r"[A-Za-z0-9._/-]{1,200}")
_API_BASE = "https://api.github.com/repos/"

RADAR_RATE_RESERVE = 5


@dataclass(frozen=True)
class RadarConfig:
    repos: tuple[str, ...]
    max_picks: int
    max_api_calls: int
    max_checks: int


_MISSING = object()


def _read_bytes(path: Path, limit: int, missing_ok: bool):
    try:
        with open(path, "rb") as handle:
            data = handle.read(limit + 1)
    except FileNotFoundError:
        if missing_ok:
            return _MISSING
        raise GateError(f"cannot read {path}: file not found") from None
    except OSError as exc:
        raise GateError(f"cannot read {path}: {exc}") from exc
    if len(data) > limit:
        raise GateError(f"{path}: file is too large (more than {limit} bytes)")
    return data


def _decode_json(data: bytes, path: Path):
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise GateError(f"{path}: not valid UTF-8: {exc}") from exc
    try:
        return json.loads(text)
    except json.JSONDecodeError as exc:
        raise GateError(f"{path}: invalid JSON: {exc}") from exc


def _canonical_repo(text, path: Path) -> str:
    if not isinstance(text, str):
        raise GateError(f"{path}: repo must be a string, got {text!r}")
    try:
        source = parse_source(text)
    except SourceError as exc:
        raise GateError(f"{path}: invalid repo {text!r}: {exc}") from exc
    if source.ref is not None or text != f"{source.owner}/{source.repo}":
        raise GateError(f"{path}: invalid repo {text!r}: expected exactly owner/repo")
    return text


def _int_in_range(value, label: str, low: int, high: int, path: Path) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
        raise GateError(f"{path}: {label} must be an integer from {low} to {high}, got {value!r}")
    return value


def load_config(path) -> RadarConfig:
    path = Path(path)
    data = _decode_json(_read_bytes(path, _CONFIG_MAX_BYTES, missing_ok=False), path)
    if not isinstance(data, dict) or not set(data) <= {"version", "repos", "max_picks", "budget"}:
        raise GateError(f"{path}: top level must be an object with keys among version, repos, max_picks, budget")
    if "version" not in data or "repos" not in data:
        raise GateError(f"{path}: 'version' and 'repos' are required")
    version = data["version"]
    if isinstance(version, bool) or not isinstance(version, int) or version != 1:
        raise GateError(f"{path}: version must be the integer 1, got {version!r}")
    repos_raw = data["repos"]
    if not isinstance(repos_raw, list) or not 1 <= len(repos_raw) <= 20:
        raise GateError(f"{path}: repos must be a list of 1 to 20 entries")
    repos: list[str] = []
    seen: set[str] = set()
    for item in repos_raw:
        repo = _canonical_repo(item, path)
        key = repo.lower()
        if key in seen:
            raise GateError(f"{path}: duplicate repo {item!r}")
        seen.add(key)
        repos.append(repo)
    max_picks = _int_in_range(data.get("max_picks", 5), "max_picks", 1, 5, path)
    budget = data.get("budget", {})
    if not isinstance(budget, dict) or not set(budget) <= {"max_api_calls", "max_checks"}:
        raise GateError(f"{path}: budget must be an object with keys among max_api_calls, max_checks")
    max_api_calls = _int_in_range(budget.get("max_api_calls", 20), "budget.max_api_calls", 1, 50, path)
    max_checks = _int_in_range(budget.get("max_checks", 5), "budget.max_checks", 1, 10, path)
    return RadarConfig(repos=tuple(repos), max_picks=max_picks, max_api_calls=max_api_calls, max_checks=max_checks)


def load_seen(path) -> dict[tuple[str, str], str]:
    path = Path(path)
    raw = _read_bytes(path, _SEEN_MAX_BYTES, missing_ok=True)
    if raw is _MISSING:
        return {}
    data = _decode_json(raw, path)
    if not isinstance(data, dict) or set(data) != {"version", "seen"}:
        raise GateError(f"{path}: top level must be an object with exactly the keys version and seen")
    version = data["version"]
    if isinstance(version, bool) or not isinstance(version, int) or version != 1:
        raise GateError(f"{path}: version must be the integer 1, got {version!r}")
    entries = data["seen"]
    if not isinstance(entries, list):
        raise GateError(f"{path}: seen must be a list")
    result: dict[tuple[str, str], str] = {}
    for entry in entries:
        if not isinstance(entry, dict) or set(entry) != {"repo", "name", "sha"}:
            raise GateError(f"{path}: each seen entry must be an object with exactly the keys repo, name, sha")
        repo = _canonical_repo(entry["repo"], path)
        name = entry["name"]
        try:
            validate_skill_name(name)
        except GateError as exc:
            raise GateError(f"{path}: {exc}") from exc
        sha = entry["sha"]
        if not isinstance(sha, str) or _SHA40.fullmatch(sha) is None:
            raise GateError(f"{path}: invalid sha {sha!r} (40 lowercase hex characters expected)")
        key = (repo.lower(), name)
        if key in result:
            raise GateError(f"{path}: duplicate seen entry for {key[0]}/{key[1]}")
        result[key] = sha
    return result


def save_seen(path, seen: dict[tuple[str, str], str]) -> None:
    path = Path(path)
    entries: list[dict[str, str]] = []
    seen_keys: set[tuple[str, str]] = set()
    for key, sha in seen.items():
        if not (isinstance(key, tuple) and len(key) == 2):
            raise GateError(f"{path}: seen keys must be (repo, name) tuples, got {key!r}")
        repo = _canonical_repo(key[0], path)
        name = key[1]
        try:
            validate_skill_name(name)
        except GateError as exc:
            raise GateError(f"{path}: {exc}") from exc
        if not isinstance(sha, str) or _SHA40.fullmatch(sha) is None:
            raise GateError(f"{path}: invalid sha {sha!r} (40 lowercase hex characters expected)")
        lowered = repo.lower()
        if (lowered, name) in seen_keys:
            raise GateError(f"{path}: duplicate seen entry for {lowered}/{name}")
        seen_keys.add((lowered, name))
        entries.append({"repo": lowered, "name": name, "sha": sha})
    entries.sort(key=lambda entry: (entry["repo"], entry["name"]))
    payload = json.dumps({"version": 1, "seen": entries}, indent=2, sort_keys=True) + "\n"
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_name = None
    try:
        with tempfile.NamedTemporaryFile("w", encoding="utf-8", dir=path.parent, delete=False) as tmp:
            tmp_name = tmp.name
            tmp.write(payload)
            tmp.flush()
            os.fsync(tmp.fileno())
        os.replace(tmp_name, path)
        tmp_name = None
    finally:
        if tmp_name is not None:
            os.unlink(tmp_name)


@dataclass(frozen=True)
class RepoSnapshot:
    repo: str
    sha: str | None
    skills: tuple[tuple[str, str], ...]
    truncated: bool
    skipped_paths: int
    error: str | None


@dataclass(frozen=True)
class Discovery:
    snapshots: list[RepoSnapshot]
    api_calls: int
    rate_remaining: int | None
    stop_reason: str | None


@dataclass(frozen=True)
class Candidate:
    kind: str
    repo: str
    name: str
    path: str
    sha: str
    scope: str | None
    installed_sha: str | None


@dataclass(frozen=True)
class Selection:
    updates: list[Candidate]
    picks: list[Candidate]


def _json_object(response) -> dict | None:
    """Decode the body as a JSON object, or None when malformed."""
    try:
        data = json.loads(response.body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None
    return data if isinstance(data, dict) else None


def _valid_branch(branch) -> bool:
    return (isinstance(branch, str) and _BRANCH.fullmatch(branch) is not None
            and not branch.startswith(("-", "/")) and ".." not in branch)


def _tree_skills(tree) -> tuple[tuple[tuple[str, str], ...], int] | None:
    """Extract ((name, folder) pairs sorted by folder, skipped count); None when malformed."""
    if not isinstance(tree, list):
        return None
    for entry in tree:
        if not isinstance(entry, dict) or not isinstance(entry.get("path"), str) or not isinstance(entry.get("type"), str):
            return None
    folders: dict[str, str] = {}
    skipped = 0
    for entry in tree:
        path, etype, mode = entry["path"], entry["type"], entry.get("mode")
        if etype != "blob":
            continue
        if path == "SKILL.md":
            skipped += 1
            continue
        if not path.endswith("/SKILL.md"):
            continue
        folder = path[: -len("/SKILL.md")]
        name = folder.rsplit("/", 1)[-1]
        if mode == "120000":
            skipped += 1
            continue
        try:
            validate_skill_name(name)
            validate_repo_path(folder, name)
        except GateError:
            skipped += 1
            continue
        folders[folder] = name
    skills = tuple(sorted(((name, folder) for folder, name in folders.items()), key=lambda pair: pair[1]))
    return skills, skipped


def discover(config: RadarConfig, fetch) -> Discovery:
    snapshots: list[RepoSnapshot] = []
    api_calls = 0
    rate_remaining: int | None = None
    stop_reason: str | None = None

    def call(url: str):
        """One budgeted GET; None when the run is (now) stopped before or by the call itself.

        A call that sets a stop rule on its own response still returns that response: the caller finishes the step
        it belongs to, and the next call returns None.
        """
        nonlocal api_calls, rate_remaining, stop_reason
        if stop_reason is not None:
            return None
        if api_calls >= config.max_api_calls:
            stop_reason = f"api call budget spent ({api_calls} of {config.max_api_calls})"
            return None
        api_calls += 1
        try:
            response = fetch(url)
        except SourceError as exc:
            stop_reason = f"network error: {exc}"
            return None
        headers = response.headers
        if response.status in (403, 429) or "retry-after" in headers:
            suffix = " with Retry-After" if "retry-after" in headers else ""
            stop_reason = f"GitHub answered HTTP {response.status}{suffix}; stopped, no retry"
            return response
        raw = headers.get("x-ratelimit-remaining")
        if isinstance(raw, str):
            try:
                value = int(raw.strip())
            except ValueError:
                value = None
            if value is not None:
                rate_remaining = value
                if value <= RADAR_RATE_RESERVE:
                    stop_reason = f"rate limit reserve reached ({value} requests left)"
        return response

    def scan(repo: str) -> RepoSnapshot:
        response = call(f"{_API_BASE}{repo}")
        if response is None:
            return RepoSnapshot(repo, None, (), False, 0, f"not finished: {stop_reason}")
        if response.status != 200:
            return RepoSnapshot(repo, None, (), False, 0, f"HTTP {response.status} from repository")
        data = _json_object(response)
        if data is None or not _valid_branch(data.get("default_branch")):
            return RepoSnapshot(repo, None, (), False, 0, "unexpected answer from repository")
        branch = data["default_branch"]

        response = call(f"{_API_BASE}{repo}/commits/heads/{quote(branch, safe='/')}")
        if response is None:
            return RepoSnapshot(repo, None, (), False, 0, f"not finished: {stop_reason}")
        if response.status != 200:
            return RepoSnapshot(repo, None, (), False, 0, f"HTTP {response.status} from commit")
        data = _json_object(response)
        commit = data.get("commit") if data is not None else None
        tree = commit.get("tree") if isinstance(commit, dict) else None
        if (data is None or not isinstance(data.get("sha"), str) or _SHA40_ANY_CASE.fullmatch(data["sha"]) is None
                or not isinstance(tree, dict) or not isinstance(tree.get("sha"), str)
                or _SHA40_ANY_CASE.fullmatch(tree["sha"]) is None):
            return RepoSnapshot(repo, None, (), False, 0, "unexpected answer from commit")
        sha = data["sha"].lower()
        tree_sha = tree["sha"].lower()

        response = call(f"{_API_BASE}{repo}/git/trees/{tree_sha}?recursive=1")
        if response is None:
            return RepoSnapshot(repo, sha, (), False, 0, f"not finished: {stop_reason}")
        if response.status != 200:
            return RepoSnapshot(repo, sha, (), False, 0, f"HTTP {response.status} from tree")
        data = _json_object(response)
        extracted = _tree_skills(data.get("tree")) if data is not None else None
        if data is None or not isinstance(data.get("truncated"), bool) or extracted is None:
            return RepoSnapshot(repo, sha, (), False, 0, "unexpected answer from tree")
        skills, skipped = extracted
        if data["truncated"]:
            return RepoSnapshot(repo, sha, (), True, skipped, None)
        return RepoSnapshot(repo, sha, skills, False, skipped, None)

    for repo in config.repos:
        if stop_reason is None and api_calls >= config.max_api_calls:
            stop_reason = f"api call budget spent ({api_calls} of {config.max_api_calls})"
        if stop_reason is not None:
            snapshots.append(RepoSnapshot(repo, None, (), False, 0, f"not scanned: {stop_reason}"))
            continue
        snapshots.append(scan(repo))

    return Discovery(snapshots=snapshots, api_calls=api_calls, rate_remaining=rate_remaining, stop_reason=stop_reason)


def installed_names(rt, project) -> set[str]:
    project_path = Path(project).resolve()
    names: set[str] = set()
    for scope in ("project", "user"):
        lock = load_lock(rt.paths.lock_file(scope, project_path))
        for key, entry in lock["skills"].items():
            names.add((entry["name"] if "host" in entry else key).lower())
            skill_name = entry.get("skill_name")
            if isinstance(skill_name, str) and skill_name:
                names.add(skill_name.lower())
            path = entry.get("path")
            if isinstance(path, str):
                names.add(Path(path).name.lower())
        for root in rt.paths.skill_roots(scope, project_path):
            if not root.is_dir():
                continue
            try:
                children = list(root.iterdir())
            except OSError as exc:
                raise GateError(f"cannot list {root}: {exc}") from exc
            for child in children:
                names.add(child.name.lower())
                fm_name = _read_frontmatter_name(child)
                if fm_name is not None:
                    names.add(fm_name.lower())
    return names


def select(config: RadarConfig, discovery: Discovery, rt, project, seen: dict) -> Selection:
    project_path = Path(project).resolve()
    installed = installed_names(rt, project_path)
    updates: list[Candidate] = []
    for snapshot in discovery.snapshots:
        if snapshot.sha is None:
            continue
        expected_source = "github.com/" + snapshot.repo.lower()
        for scope in ("project", "user"):
            lock = load_lock(rt.paths.lock_file(scope, project_path))
            for key in sorted(lock["skills"]):
                entry = lock["skills"][key]
                name = entry["name"] if "host" in entry else key
                source = entry.get("source")
                if not isinstance(source, str) or source.lower() != expected_source:
                    continue
                installed_sha = entry.get("sha")
                if (not isinstance(installed_sha, str) or _SHA40.fullmatch(installed_sha) is None
                        or installed_sha == snapshot.sha):
                    continue
                skill_path = entry.get("skill_path")
                if not isinstance(skill_path, str):
                    continue
                try:
                    validate_repo_path(skill_path, name)
                except GateError:
                    continue
                candidate = Candidate("update", snapshot.repo, name, skill_path, snapshot.sha, scope, installed_sha)
                if candidate not in updates:
                    updates.append(candidate)
    picks: list[Candidate] = []
    picked: set[str] = set()
    # Round-robin over repos (G4g G1): one pick per repo per round, folders in path order inside a repo.
    rotation = [(snapshot, 0) for snapshot in discovery.snapshots
                if snapshot.sha is not None and snapshot.error is None and not snapshot.truncated]
    while rotation and len(picks) < config.max_picks:
        still_running = []
        for snapshot, cursor in rotation:
            skills = snapshot.skills
            while cursor < len(skills):
                name, path = skills[cursor]
                cursor += 1
                lowered = name.lower()
                if lowered in installed or lowered in picked or (snapshot.repo.lower(), name) in seen:
                    continue
                picked.add(lowered)
                picks.append(Candidate("new", snapshot.repo, name, path, snapshot.sha, None, None))
                break
            if cursor < len(skills):
                still_running.append((snapshot, cursor))
            if len(picks) >= config.max_picks:
                break
        rotation = still_running
    return Selection(updates=updates, picks=picks)


def untrusted(text, limit: int) -> str:
    """Escape untrusted text into a single Markdown code span on one line (G4f F3c).

    Every non-printable character becomes a space, runs of spaces collapse to one,
    backticks become apostrophes; the result is capped at `limit` characters.
    """
    s = "".join(ch if ch.isprintable() else " " for ch in str(text))
    s = re.sub(r" +", " ", s).strip().replace("`", "'")
    if not s:
        s = "(empty)"
    if len(s) > limit:
        s = s[:limit] + "..."
    return "`" + s + "`"


@dataclass(frozen=True)
class Card:
    candidate: Candidate
    result: CheckResult | None   # None when the check raised GateError
    error: str | None            # str(error) in that case
    description: str | None      # the skill's frontmatter description, if readable


@dataclass(frozen=True)
class RadarResult:
    day: str
    config: RadarConfig
    discovery: Discovery
    cards: list[Card]
    unchecked: list[Candidate]
    checks_used: int

    @property
    def repos_ok(self) -> int:
        return sum(1 for snapshot in self.discovery.snapshots if snapshot.error is None)


def read_description(folder) -> str | None:
    """Read folder/SKILL.md as untrusted data and return its frontmatter description, or None.

    A symlinked folder or SKILL.md is never followed; anything unreadable or malformed is None.
    Only the first 65536 bytes are read (G4h H6); a frontmatter that does not close inside them
    gives None.
    """
    folder = Path(folder)
    if os.path.islink(folder) or not folder.is_dir():
        return None
    fd = None
    try:
        fd = os.open(folder / "SKILL.md", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            return None
        data = b""
        while len(data) < 65536:
            chunk = os.read(fd, 65536 - len(data))
            if not chunk:
                break
            data += chunk
    except OSError:
        return None
    finally:
        if fd is not None:
            os.close(fd)
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        if len(data) < 65536:
            return None
        for cut in (1, 2, 3):
            try:
                text = data[:-cut].decode("utf-8")
                break
            except UnicodeDecodeError:
                continue
        else:
            return None
    try:
        fm = parse_frontmatter(text)
    except Exception:
        return None
    description = fm.get("description")
    if isinstance(description, str) and description.strip():
        return description.strip()
    return None


def _command(*args: str) -> str:
    return " ".join(shlex.quote(arg) for arg in args)


def _render_card(card: Card, number: int) -> str:
    candidate = card.candidate
    result = card.result
    label = "CHECK FAILED" if result is None else result.verdict.verdict
    source = f"{candidate.repo}@{candidate.sha}"
    base = [source, "--skill", candidate.name, "--path", candidate.path]
    if candidate.kind == "new":
        why = "new skill in a listed repo"
    else:
        why = (f"the repo moved on since install ({candidate.scope} scope, "
               f"installed `{candidate.installed_sha[:12]}`, now `{candidate.sha[:12]}`)")
    lines = [f"### {number}. `{candidate.name}` - {label}", "",
             f"- Why listed: {why}",
             f"- Source: `{source}`, folder `{candidate.path}`"]
    if result is None:
        lines.append(f"- Error: {untrusted(card.error, 300)}")
    else:
        lines.append(f"- Verdict: {label}")
        groups = result.verdict.groups
        if not groups:
            lines.append("- Top findings: none")
        else:
            lines.append("- Top findings:")
            for category, findings in list(groups.items())[:3]:
                top = findings[0]
                where = top.file or "-"
                if top.line is not None:
                    where += f":{top.line}"
                count = len(findings)
                rule_counts = []
                seen_rules: set[str] = set()
                for finding in findings:
                    if finding.rule not in seen_rules:
                        seen_rules.add(finding.rule)
                        rule_counts.append([finding.rule, 0])
                    for entry in rule_counts:
                        if entry[0] == finding.rule:
                            entry[1] += 1
                            break
                shown = ", ".join(f"{rule} x{n}" for rule, n in rule_counts[:5])
                hidden = len(rule_counts) - 5
                if hidden > 0:
                    shown += f", +{hidden} more rules"
                text = (f"{category}: {count} finding{'' if count == 1 else 's'} ({shown}); "
                        f"top: {top.rule} ({top.severity}) at {where}: {top.message[:160]}")
                lines.append("  - " + untrusted(text, 300))
        claim = untrusted(card.description, 300) if card.description is not None else "none"
        lines.append(f"- Author's claim (not verified): {claim}")
    lines.append("- Commands:")
    lines.append("")
    lines.append("```bash")
    lines.append(_command("skill-gate", "check", *base))
    lines.append("```")
    if result is not None and label in ("PASS", "REVIEW"):
        accept = ["--accept-review"] if label == "REVIEW" else []
        scope = candidate.scope if candidate.scope is not None else "project"
        lines.append("")
        lines.append("```bash")
        lines.append(_command("skill-gate", "try", *base, *accept))
        lines.append("```")
        lines.append("")
        lines.append("```bash")
        lines.append(_command("skill-gate", "install", *base, "--scope", scope, "--token", result.token, *accept))
        lines.append("```")
    return "\n".join(lines)


def render_digest(result: RadarResult) -> str:
    """Render the Markdown digest. Pure: no I/O, all untrusted text inside code spans."""
    lines = [f"# skill-gate radar {result.day}", "",
             'Nothing was installed. A verdict means "no known red flags", never "safe". '
             "Descriptions are the skills' own claims and are not verified.",
             ""]
    if not result.cards:
        lines.append("No new or updated skills to report.")
        lines.append("")
    updates = [card for card in result.cards if card.candidate.kind == "update"]
    news = [card for card in result.cards if card.candidate.kind != "update"]
    number = 0
    for heading, group in (("## Updates (re-check needed)", updates), ("## New skills", news)):
        if not group:
            continue
        lines.append(heading)
        lines.append("")
        blocks = []
        for card in group:
            number += 1
            blocks.append(_render_card(card, number))
        lines.append("\n\n".join(blocks))
        lines.append("")
    if result.unchecked:
        lines.append("## Not checked")
        lines.append("")
        for candidate in result.unchecked:
            lines.append(f"- {untrusted(candidate.name, 100)} in {untrusted(candidate.repo, 100)} "
                         f"({candidate.kind}): check budget spent")
        lines.append("")
    lines.append("## Repositories")
    lines.append("")
    for snapshot in result.discovery.snapshots:
        repo = untrusted(snapshot.repo, 100)
        if snapshot.error is not None:
            lines.append(f"- {repo}: error: {untrusted(snapshot.error, 200)}")
        elif snapshot.truncated:
            lines.append(f"- {repo}: incomplete: GitHub truncated the file tree, no new skills listed from it")
        else:
            line = f"- {repo}: commit `{snapshot.sha[:12] if snapshot.sha else ''}`, {len(snapshot.skills)} skill folders found"
            if snapshot.skipped_paths:
                line += f", {snapshot.skipped_paths} paths skipped"
            lines.append(line)
    lines.append("")
    lines.append("## Budget")
    lines.append("")
    lines.append(f"- API calls: {result.discovery.api_calls} of {result.config.max_api_calls}")
    remaining = result.discovery.rate_remaining
    lines.append(f"- Rate limit remaining: {remaining if remaining is not None else 'unknown'}")
    lines.append(f"- Checks: {result.checks_used} of {result.config.max_checks}")
    if result.discovery.stop_reason is None:
        lines.append("- Stopped early: none")
    else:
        lines.append(f"- Stopped early: {untrusted(result.discovery.stop_reason, 200)}")
    return "\n".join(lines) + "\n"


def run_radar(rt, fetch, project, sources_path, seen_path, out_dir, check_fn=None) -> tuple[Path, RadarResult]:
    config = load_config(sources_path)
    seen = load_seen(seen_path)
    out_dir = Path(out_dir)
    if out_dir.is_symlink():
        raise GateError(f"refusing to write into {out_dir}: the output folder is a symlink")
    discovery = discover(config, fetch)
    selection = select(config, discovery, rt, project, seen)
    if check_fn is None:
        check_fn = gate_check
    cards: list[Card] = []
    unchecked: list[Candidate] = []
    checks_used = 0
    for candidate in selection.updates + selection.picks:
        if checks_used >= config.max_checks:
            unchecked.append(candidate)
            continue
        checks_used += 1
        try:
            checked = check_fn(f"{candidate.repo}@{candidate.sha}", candidate.name, rt, path=candidate.path)
        except GateError as exc:
            cards.append(Card(candidate, None, str(exc), None))
        else:
            cards.append(Card(candidate, checked, None, read_description(checked.quarantine)))
    day = rt.now().strftime("%Y-%m-%d")
    radar = RadarResult(day=day, config=config, discovery=discovery, cards=cards, unchecked=unchecked,
                        checks_used=checks_used)
    digest = render_digest(radar)
    out_dir.mkdir(parents=True, exist_ok=True)
    digest_path = None
    for n in range(1, 100):
        name = f"radar-{day}.md" if n == 1 else f"radar-{day}-{n}.md"
        candidate_path = out_dir / name
        try:
            fd = os.open(candidate_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644)
        except OSError as exc:
            if exc.errno in (errno.EEXIST, errno.ELOOP):
                continue
            raise
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(digest)
        digest_path = candidate_path
        break
    if digest_path is None:
        raise GateError(f"{out_dir}: radar-{day}.md and radar-{day}-2.md .. radar-{day}-99.md all exist")
    added = False
    for card in cards:
        if card.candidate.kind == "new" and card.result is not None:
            seen[(card.candidate.repo.lower(), card.candidate.name)] = card.candidate.sha
            added = True
    if added:
        save_seen(seen_path, seen)
    return digest_path, radar

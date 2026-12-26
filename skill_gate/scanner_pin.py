"""SkillSpector pin check (G4 M12).

Security-critical (DESIGN section 8): written by Claude, not by the executor.

`skillspector --version` prints only `SkillSpector v<version>`; the scanner never reports its commit. The source is read
from the installation metadata (PEP 610 `direct_url.json`) of the venv that holds the `skillspector` executable.
This module only reads files; it executes nothing. Supported layouts:

- `uv tool install git+https://github.com/NVIDIA/SkillSpector.git@<sha>`: `direct_url.json` has `vcs_info.commit_id`.
- a clone at a detached commit plus `uv sync` (docs/G4-prep.md): `direct_url.json` points at the clone (`dir_info`);
  the commit is the clone's `.git/HEAD`, the repository its `origin` URL in `.git/config`.

Anything else leaves the identity unknown, and `check_pin` refuses. Limit: edits in a clone's working tree are not seen.
"""

from __future__ import annotations

import json
import re
import shutil
from pathlib import Path
from urllib.parse import urlparse
from urllib.request import url2pathname

VERSION_LINE = re.compile(r"SkillSpector v(\d+\.\d+\.\d+)")
SHA = re.compile(r"[0-9a-f]{40}")
REPOSITORY = re.compile(r"github\.com/[a-z0-9_.-]+/[a-z0-9_.-]+")
MAX_FILE = 65536
_ORIGIN = re.compile(r'^\[remote "origin"\]\s*$((?:\n[ \t]+[^\n]*|\n[ \t]*)*)', re.MULTILINE)
_URL = re.compile(r"^[ \t]+url[ \t]*=[ \t]*(\S+)[ \t]*$", re.MULTILINE)


def version_from_output(stdout: object) -> str | None:
    """`SkillSpector v2.13.9` (first non-empty line, exactly) -> `2.13.9`."""
    if not isinstance(stdout, str):
        return None
    lines = [line.strip() for line in stdout.splitlines() if line.strip()]
    match = VERSION_LINE.fullmatch(lines[0]) if lines else None
    return match.group(1) if match else None


def normalize_repository(url: object) -> str | None:
    """`https://github.com/NVIDIA/SkillSpector.git` or `git@github.com:NVIDIA/SkillSpector` -> `github.com/nvidia/skillspector`."""
    if not isinstance(url, str):
        return None
    text = url.strip().lower()
    if text.startswith("git+"):
        text = text[4:]
    if text.startswith("https://"):
        text = text[len("https://"):]
    elif text.startswith("git@github.com:"):
        text = "github.com/" + text[len("git@github.com:"):]
    else:
        return None
    text = text.rstrip("/")
    if text.endswith(".git"):
        text = text[:-4]
    return text if REPOSITORY.fullmatch(text) else None


def _read(path: Path) -> str:
    with path.open("rb") as handle:
        data = handle.read(MAX_FILE + 1)
    if len(data) > MAX_FILE:
        raise ValueError(f"{path.name} is too large")
    return data.decode("utf-8")


def _from_clone(url: str) -> tuple[str | None, str | None]:
    parsed = urlparse(url)
    if parsed.scheme != "file" or parsed.netloc not in ("", "localhost"):
        return None, None
    git_dir = Path(url2pathname(parsed.path)) / ".git"
    head = _read(git_dir / "HEAD").strip()
    commit = head if SHA.fullmatch(head) else None  # a branch ref (not detached) is not a pin
    origin = _ORIGIN.search(_read(git_dir / "config").replace("\r\n", "\n"))
    urls = _URL.findall(origin.group(1)) if origin else []
    repository = normalize_repository(urls[0]) if len(urls) == 1 else None
    return commit, repository


def identify(command: str, which=shutil.which) -> dict:
    """{"executable", "commit", "repository", "problem"} of the installed scanner. Never raises."""
    identity = {"executable": None, "commit": None, "repository": None, "problem": None}
    try:
        found = which(command)
        if not found:
            identity["problem"] = f"{command} is not on PATH"
            return identity
        executable = Path(found).resolve(strict=True)
        identity["executable"] = str(executable)
        venv = executable.parent.parent
        if not (venv / "pyvenv.cfg").is_file():
            identity["problem"] = "the executable is not inside a Python virtual environment"
            return identity
        metas = sorted(venv.glob("lib/python3*/site-packages/skillspector-*.dist-info/direct_url.json"))
        if executable.parent.name.lower() == "scripts":
            metas += sorted(venv.glob("Lib/site-packages/skillspector-*.dist-info/direct_url.json"))
        if len(metas) != 1:
            identity["problem"] = f"expected one skillspector direct_url.json in the venv, found {len(metas)}"
            return identity
        data = json.loads(_read(metas[0]))
        if not isinstance(data, dict) or not isinstance(data.get("url"), str):
            identity["problem"] = "direct_url.json has no url"
            return identity
        vcs = data.get("vcs_info")
        if isinstance(vcs, dict):
            commit = vcs.get("commit_id")
            if vcs.get("vcs") == "git" and isinstance(commit, str) and SHA.fullmatch(commit):
                identity["commit"] = commit
            identity["repository"] = normalize_repository(data["url"])
        elif isinstance(data.get("dir_info"), dict):
            identity["commit"], identity["repository"] = _from_clone(data["url"])
        else:
            identity["problem"] = "direct_url.json records neither a git commit nor a local clone"
    except Exception as exc:  # noqa: BLE001 - unknown identity, never a crash; check_pin then refuses
        identity["problem"] = f"cannot read the scanner installation: {type(exc).__name__}: {exc}"
    return identity


def check_pin(version: object, identity: object, pin: dict) -> str | None:
    """None if version, commit and repository all match the pin; else the reason (for a scanner.unpinned finding)."""
    identity = identity if isinstance(identity, dict) else {}
    problems = []
    if version != pin["version"]:
        problems.append(f"version {version or 'unknown'} is not the pinned {pin['version']}")
    if identity.get("commit") != pin["commit"]:
        problems.append(f"commit {identity.get('commit') or 'unknown'} is not the pinned {pin['commit']}")
    if identity.get("repository") is None or identity.get("repository") != normalize_repository("https://" + pin["repository"]):
        problems.append(f"source {identity.get('repository') or 'unknown'} is not the pinned {pin['repository']}")
    if not problems:
        return None
    if identity.get("problem"):
        problems.append(str(identity["problem"]))
    return "scanner is not the pinned SkillSpector: " + "; ".join(problems)

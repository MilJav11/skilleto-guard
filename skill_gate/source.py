"""GitHub source parsing, commit resolution and safe archive extraction (M5)."""

from __future__ import annotations

import io
import re
import shutil
import tarfile
import zlib
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

from skill_gate.model import SourceError, UnsafeArchiveError

_OWNER = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})"
_REPO = r"[A-Za-z0-9._-]{1,100}"
_REF = r"[A-Za-z0-9._/-]{1,200}"
_BASE = re.compile(rf"({_OWNER})/({_REPO})")
_REF_RE = re.compile(_REF)
_HEX40 = re.compile(r"[0-9a-fA-F]{40}")
_LS_LINE = re.compile(r"([0-9a-fA-F]{40})\t(.*)")

_PREFIXES = ("https://github.com/", "github.com/")

_REPO_PATH_PART = re.compile(r"[A-Za-z0-9._-]{1,100}")

_MAX_MEMBERS = 2000
_MAX_ARCHIVE_MEMBERS = 50000


def validate_repo_path(path, name: str) -> str:
    """Validate a repo-relative skill folder (--path); return it unchanged or raise SourceError."""
    if not isinstance(path, str) or not 1 <= len(path) <= 300:
        raise SourceError(f"invalid --path {path!r}: must be a string of 1 to 300 characters")
    parts = path.split("/")
    for part in parts:
        if part in (".", "..") or _REPO_PATH_PART.fullmatch(part) is None:
            raise SourceError(f"invalid --path {path!r}: invalid folder name {part!r}")
    if parts[-1] != name:
        raise SourceError(f"invalid --path {path!r}: the last folder must be the skill name {name!r}")
    return path


@dataclass(frozen=True)
class Source:
    owner: str
    repo: str
    ref: str | None

    @property
    def canonical(self) -> str:
        return f"github.com/{self.owner}/{self.repo}"

    @property
    def git_url(self) -> str:
        return f"https://github.com/{self.owner}/{self.repo}.git"


def parse_source(text: str) -> Source:
    """Parse the accepted GitHub source forms; anything else raises SourceError."""
    if not isinstance(text, str) or not text:
        raise SourceError("only GitHub sources are supported: owner/repo[@ref]")
    body = text
    for prefix in _PREFIXES:
        if body.startswith(prefix):
            body = body[len(prefix):]
            break
    if "@" in body:
        base, ref = body.split("@", 1)
    else:
        base, ref = body, None
    match = _BASE.fullmatch(base)
    if match is None:
        raise SourceError(f"only GitHub sources of the form owner/repo are supported: {text!r}")
    owner, repo = match.group(1), match.group(2)
    if repo.endswith(".git"):
        repo = repo[: -len(".git")]
    if not re.fullmatch(_REPO, repo) or repo in (".", ".."):
        raise SourceError(f"invalid repository name: {match.group(2)!r}")
    if ref is not None:
        if not _REF_RE.fullmatch(ref):
            raise SourceError(f"invalid ref: {ref!r}")
        if ref.startswith(("-", "/")) or ".." in ref:
            raise SourceError(f"invalid ref: {ref!r}")
    return Source(owner, repo, ref)


def resolve_sha(source: Source, ls_remote) -> str:
    """Resolve source.ref to a 40-hex commit SHA using ls_remote(git_url)."""
    ref = source.ref
    if ref is not None and _HEX40.fullmatch(ref):
        return ref.lower()
    heads: dict[str, str] = {}
    tags: dict[str, str] = {}
    head: str | None = None
    for line in ls_remote(source.git_url).splitlines():
        match = _LS_LINE.fullmatch(line)
        if match is None:
            continue
        sha, name = match.group(1).lower(), match.group(2)
        if name == "HEAD":
            head = sha
        elif name.startswith("refs/heads/"):
            heads[name[len("refs/heads/"):]] = sha
        elif name.startswith("refs/tags/"):
            tag = name[len("refs/tags/"):]
            if tag.endswith("^{}"):
                tags[tag[: -len("^{}")]] = sha
            else:
                tags.setdefault(tag, sha)
    if ref is None:
        if head is None:
            raise SourceError(f"could not resolve HEAD of {source.canonical}")
        return head
    branch = heads.get(ref)
    tag = tags.get(ref)
    if branch is not None and tag is not None and branch != tag:
        raise SourceError(f"ref {ref!r} is both a branch and a tag with different commits")
    if branch is not None:
        return branch
    if tag is not None:
        return tag
    raise SourceError(f"could not resolve {ref!r} of {source.canonical} to a commit")


def archive_url(source: Source, sha: str) -> str:
    return f"https://codeload.github.com/{source.owner}/{source.repo}/tar.gz/{sha}"


def fetch_skill(source: Source, sha: str, name: str, dest, download, max_bytes: int, path: str | None = None) -> str:
    """Download the archive at sha, extract the skill directory into dest, return its repo path.

    With path, only the skill folder at exactly that repo-relative path is selected.
    """
    if path is not None:
        validate_repo_path(path, name)
    data = download(archive_url(source, sha), max_bytes)
    try:
        tar = tarfile.open(fileobj=io.BytesIO(data), mode="r:gz")
        members = tar.getmembers()  # reads the whole archive: a cut download fails here
    except (tarfile.TarError, EOFError, OSError, zlib.error) as exc:
        raise UnsafeArchiveError(f"download is not a complete gzip tar archive: {exc}") from exc
    if len(members) > _MAX_ARCHIVE_MEMBERS:
        raise SourceError(
            f"repository archive has {len(members)} entries, more than skill-gate reads ({_MAX_ARCHIVE_MEMBERS}); pick a smaller source"
        )
    skill_files = [
        m for m in members
        if m.isfile()
        and PurePosixPath(m.name).name == "SKILL.md"
        and PurePosixPath(m.name).parent.name == name
    ]
    if path is not None:
        skill_files = [
            m for m in skill_files
            if "/".join(PurePosixPath(m.name).parent.parts[1:]) == path
        ]
        if not skill_files:
            raise SourceError(f"skill not found in archive: no {path}/SKILL.md")
        if len(skill_files) > 1:
            raise SourceError(f"ambiguous skill in archive: {len(skill_files)} entries at {path}/SKILL.md")
    elif not skill_files:
        raise SourceError(f"skill not found in archive: no */{name}/SKILL.md")
    elif len(skill_files) > 1:
        repo_paths = sorted("/".join(PurePosixPath(m.name).parent.parts[1:]) for m in skill_files)
        listed = ", ".join(repo_paths[:10])
        if len(repo_paths) > 10:
            listed += f", +{len(repo_paths) - 10} more"
        raise SourceError(f"ambiguous skill in archive: {len(skill_files)} folders named {name!r}: "
                          f"{listed}; pick one with --path <folder>")
    parent = PurePosixPath(skill_files[0].name).parent
    prefix = str(parent) + "/"
    repo_path = "/".join(parent.parts[1:])
    selected = [m for m in members if m.name.startswith(prefix)]
    if len(selected) > _MAX_MEMBERS:
        raise UnsafeArchiveError(f"skill folder has {len(selected)} entries (> {_MAX_MEMBERS})")
    # Review fix (Claude): cap the uncompressed size, so a small gzip cannot fill the disk.
    unpacked = sum(m.size for m in selected if m.isfile())
    if unpacked > max_bytes:
        raise UnsafeArchiveError(f"skill folder unpacks to {unpacked} bytes (> {max_bytes})")
    for member in selected:
        member.name = member.name[len(prefix):]
    dest = Path(dest)
    try:
        dest.mkdir(parents=True, exist_ok=False)
    except FileExistsError:
        raise SourceError(f"destination already exists: {dest}") from None
    try:
        with tar:
            tar.extractall(dest, members=selected, filter="data")
    except BaseException as exc:
        # Review fix (Claude): clean up after ANY failure (spec), not only tarfile errors.
        shutil.rmtree(dest, ignore_errors=True)
        if isinstance(exc, (tarfile.FilterError, tarfile.TarError, EOFError, OSError, KeyError, zlib.error)):
            raise UnsafeArchiveError(f"unsafe archive: {exc}") from exc
        raise
    return repo_path

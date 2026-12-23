"""Structural checks of a fetched skill folder (M2)."""

from __future__ import annotations

import os
import re
import stat
from dataclasses import dataclass, field
from pathlib import Path

from .frontmatter import FrontmatterError, parse_frontmatter
from .model import Finding, GateError, validate_skill_name
from .rules import SCRIPT_SUFFIXES
from .treehash import list_entries

ARCHIVE_SUFFIXES = (
    ".zip", ".tar", ".gz", ".tgz", ".bz2", ".xz", ".7z", ".rar", ".jar", ".whl", ".egg",
)

# G4h P1 (owner, 2026-12-14): fonts and raster images, recognised by extension AND content. SVG and
# PDF are never assets (they can carry script).
ASSET_SIGNATURES = {
    ".ttf": (b"\x00\x01\x00\x00", b"true"),
    ".otf": (b"OTTO",),
    ".woff": (b"wOFF",),
    ".woff2": (b"wOF2",),
    ".png": (b"\x89PNG\r\n\x1a\n",),
    ".jpg": (b"\xff\xd8\xff",),
    ".jpeg": (b"\xff\xd8\xff",),
    ".gif": (b"GIF87a", b"GIF89a"),
    ".ico": (b"\x00\x00\x01\x00",),
}

URL_RE = re.compile(r"https?://[^\s<>()\[\]\"'`]+")

# G4h P4 (owner, 2026-12-14): a long line of normal prose in these files is REVIEW, not an obfuscation BLOCK.
PROSE_SUFFIXES = (".md", ".markdown", ".txt")

# v0.1.3: folders where package managers put dependencies. Nobody reviews them, and Node runs a file of any name from there.
PACKAGE_FOLDERS = frozenset({"node_modules", "bower_components", "jspm_packages", "site-packages", "dist-packages", "__pypackages__"})

# v0.1.3 (owner decision): a readable ASCII title in `name` ("Demo Automation") is REVIEW. Everything else that is not a valid
# skill name (look-alike letters, control or invisible characters, slashes) stays BLOCK.
_READABLE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}")


@dataclass
class StructureReport:
    findings: list[Finding] = field(default_factory=list)
    files: list[str] = field(default_factory=list)
    urls: list[str] = field(default_factory=list)
    frontmatter: dict[str, str] = field(default_factory=dict)
    assets: set[str] = field(default_factory=set)


def _is_archive(path: str) -> bool:
    lower = path.lower()
    if lower.endswith(".tar.gz"):
        return True
    return lower.endswith(ARCHIVE_SUFFIXES)


def _valid_name(name) -> bool:
    # Review fix (Claude, G4d-R6): the executor wrote try/except/elif, which is not valid Python.
    try:
        validate_skill_name(name)
    except GateError:
        return False
    return True


def _check_skill_md(root: Path, expected_name: str, report: StructureReport) -> None:
    skill_path = root / "SKILL.md"
    try:
        mode = os.lstat(skill_path).st_mode
    except OSError:
        mode = 0
    if not stat.S_ISREG(mode):
        report.findings.append(
            Finding("structure.missing_skill_md", "CRITICAL", "structure", "SKILL.md is missing at the skill root", file="SKILL.md")
        )
        return
    try:
        # Not read_text(): it turns a lone "\r" into a newline, so the parser would see lines the file does not have.
        text = skill_path.read_bytes().decode("utf-8")
    except (OSError, UnicodeDecodeError):
        report.findings.append(
            Finding("structure.frontmatter", "CRITICAL", "structure", "SKILL.md is not valid UTF-8", file="SKILL.md")
        )
        return
    try:
        frontmatter = parse_frontmatter(text)
    except FrontmatterError as exc:
        report.findings.append(
            Finding("structure.frontmatter", "CRITICAL", "structure", f"SKILL.md frontmatter cannot be parsed: {exc}", file="SKILL.md")
        )
        return
    report.frontmatter.update(frontmatter)
    folder = Path(root).name
    name = frontmatter.get("name", "")
    mismatch_message = (
        f"frontmatter name {name!r} differs from the folder name {folder!r}; "
        f"skill-gate installs it under the folder name {folder!r} (--skill)"
    )
    if expected_name != folder:
        report.findings.append(
            Finding(
                "structure.folder_mismatch",
                "CRITICAL",
                "structure",
                f"folder name {folder!r} is not the requested skill name {expected_name!r}",
                file="SKILL.md",
            )
        )
    elif not _valid_name(name):
        if isinstance(name, str) and _READABLE_NAME.fullmatch(name):
            report.findings.append(
                Finding(
                    "structure.readable_name",
                    "MEDIUM",
                    "structure",
                    f"frontmatter name {name!r} is a readable title, not a skill name; "
                    f"skill-gate installs it under the folder name {folder!r} (--skill)",
                    file="SKILL.md",
                )
            )
            if re.sub(r"[ ._-]+", "", name).lower() != re.sub(r"[ ._-]+", "", folder).lower():
                report.findings.append(
                    Finding("structure.name_mismatch", "MEDIUM", "structure", mismatch_message, file="SKILL.md")
                )
        else:
            report.findings.append(
                Finding(
                    "structure.invalid_name",
                    "CRITICAL",
                    "structure",
                    f"frontmatter name {name!r} is missing or invalid (lowercase letters, digits, hyphens; max 64)",
                    file="SKILL.md",
                )
            )
    elif name != folder:
        report.findings.append(
            Finding("structure.name_mismatch", "MEDIUM", "structure", mismatch_message, file="SKILL.md")
        )
    if not frontmatter.get("description", "").strip():
        report.findings.append(
            Finding("structure.no_description", "MEDIUM", "structure", "frontmatter has no description", file="SKILL.md")
        )


def _check_symlink(root: Path, root_resolved: Path, entry_path: str, report: StructureReport) -> None:
    full = os.path.join(root, *entry_path.split("/"))
    target = os.readlink(full)
    if os.path.isabs(target):
        report.findings.append(
            Finding("structure.symlink_escape", "CRITICAL", "structure", f"symlink target {target!r} is absolute", file=entry_path)
        )
        return
    parent = os.path.dirname(full)
    try:
        # The text of the target must stay inside too: "../../x/skill/f" resolves inside this copy of the folder, but not
        # once the folder lies somewhere else.
        inside = os.path.normpath(os.path.join(os.path.dirname(entry_path), target)).split(os.sep)[0] != ".."
        inside = inside and (Path(parent) / target).resolve().is_relative_to(root_resolved)
    except (OSError, RuntimeError):  # a symlink loop
        inside = False
    if not inside:
        report.findings.append(
            Finding("structure.symlink_escape", "CRITICAL", "structure", f"symlink target {target!r} resolves outside the skill root", file=entry_path)
        )
    else:
        report.findings.append(
            Finding("structure.symlink", "MEDIUM", "structure", f"symlink to {target!r} inside the skill root", file=entry_path)
        )


def _check_bundled_packages(entries, report: StructureReport) -> None:
    folders: dict[str, list[str]] = {}
    for entry in entries:
        if entry.kind == "dir":
            continue
        parts = entry.path.split("/")
        for index, part in enumerate(parts):
            if part.lower() in PACKAGE_FOLDERS:
                folder = "/".join(parts[: index + 1])
                folders.setdefault(folder, []).append(entry.path)
                break
    for folder, paths in folders.items():
        n = len(paths)
        report.findings.append(
            Finding(
                "structure.bundled_packages",
                "CRITICAL",
                "structure",
                f"{folder!r} holds bundled packages ({n} file{'' if n == 1 else 's'}): a skill must not ship a dependency folder",
                file=paths[0],
            )
        )


def _scan_text_file(path: str, text: str, max_line_length: int | None, report: StructureReport) -> None:
    if max_line_length is not None:
        long_line_found = False
        for lineno, line in enumerate(text.split("\n"), start=1):
            if len(line) > max_line_length:
                if path.lower().endswith(PROSE_SUFFIXES) and sum(1 for ch in line if ch.isspace()) * 10 >= len(line):
                    if not long_line_found:
                        long_line_found = True
                        report.findings.append(
                            Finding(
                                "structure.long_line",
                                "MEDIUM",
                                "structure",
                                f"line {lineno} is {len(line)} characters of prose (at least 10% whitespace), longer than the limit of {max_line_length}",
                                file=path,
                                line=lineno,
                            )
                        )
                    continue
                report.findings.append(
                    Finding(
                        "structure.minified",
                        "HIGH",
                        "obfuscation",
                        f"line {lineno} is {len(line)} characters, longer than the limit of {max_line_length}",
                        file=path,
                        line=lineno,
                    )
                )
                break
    for match in URL_RE.finditer(text):
        report.urls.append(match.group(0).rstrip(".,;:"))


def passive_assets(root: Path, entries) -> set[str]:
    """G4h P1: font/raster files whose extension and content signature match, or nothing if the skill
    has anything executable. Fail closed: any doubt means no assets at all."""
    full_of = {entry.path: os.path.join(root, *entry.path.split("/")) for entry in entries}
    for entry in entries:
        if entry.kind in ("file", "symlink") and entry.path.lower().endswith(SCRIPT_SUFFIXES):
            return set()
    for entry in entries:
        if entry.kind != "file":
            continue
        full = full_of[entry.path]
        try:
            with open(full, "rb") as handle:
                head = handle.read(2)
            mode = os.lstat(full).st_mode
        except OSError:
            return set()
        if head == b"#!" or mode & 0o111:
            return set()
    assets: set[str] = set()
    for entry in entries:
        if entry.kind != "file":
            continue
        signatures = ASSET_SIGNATURES.get(os.path.splitext(entry.path)[1].lower())
        if not signatures:
            continue
        try:
            with open(full_of[entry.path], "rb") as handle:
                head = handle.read(16)
        except OSError:
            continue
        if any(head.startswith(signature) for signature in signatures):
            assets.add(entry.path)
    return assets


def check_structure(root: Path, expected_name: str, limits: dict) -> StructureReport:
    root = Path(root)
    report = StructureReport()
    entries = list_entries(root)
    report.files = [entry.path for entry in entries]

    max_files = limits.get("max_files")
    max_file_bytes = limits.get("max_file_bytes")
    max_total_bytes = limits.get("max_total_bytes")
    max_asset_total_bytes = limits.get("max_asset_total_bytes")
    max_line_length = limits.get("max_line_length")

    assets = passive_assets(root, entries) if max_asset_total_bytes is not None else set()
    report.assets = assets

    _check_skill_md(root, expected_name, report)

    root_resolved = root.resolve()
    regular = [entry for entry in entries if entry.kind == "file"]
    for entry in entries:
        if entry.kind == "symlink":
            _check_symlink(root, root_resolved, entry.path, report)
        elif entry.kind == "other":
            report.findings.append(
                Finding("structure.special_file", "CRITICAL", "structure", "not a regular file or symlink", file=entry.path)
            )

    _check_bundled_packages(entries, report)

    if max_files is not None and len(regular) > max_files:
        report.findings.append(
            Finding("structure.too_many_files", "CRITICAL", "structure", f"{len(regular)} regular files, limit is {max_files}")
        )
    total = 0
    asset_total = 0
    for entry in regular:
        if entry.path in assets:
            asset_total += entry.size
        else:
            total += entry.size
        if max_file_bytes is not None and entry.size > max_file_bytes:
            report.findings.append(
                Finding(
                    "structure.file_too_large",
                    "CRITICAL",
                    "structure",
                    f"file is {entry.size} bytes, limit is {max_file_bytes}",
                    file=entry.path,
                )
            )
    if max_total_bytes is not None and total > max_total_bytes:
        report.findings.append(
            Finding("structure.total_too_large", "CRITICAL", "structure", f"total size is {total} bytes, limit is {max_total_bytes}")
        )
    if max_asset_total_bytes is not None and asset_total > max_asset_total_bytes:
        report.findings.append(
            Finding("structure.assets_too_large", "CRITICAL", "structure", f"passive assets total {asset_total} bytes, limit is {max_asset_total_bytes}")
        )

    for entry in regular:
        if _is_archive(entry.path):
            report.findings.append(
                Finding("structure.archive", "CRITICAL", "structure", "archive files are not allowed in a skill", file=entry.path)
            )
        if max_file_bytes is not None and entry.size > max_file_bytes:
            continue
        is_asset = entry.path in assets
        if is_asset:
            report.findings.append(
                Finding(
                    "structure.passive_asset",
                    "MEDIUM",
                    "structure",
                    "font or image file (extension and content signature match, no script in the skill); no scanner inspects it: "
                    "check that the skill needs it",
                    file=entry.path,
                )
            )
        full = os.path.join(root, *entry.path.split("/"))
        try:
            with open(full, "rb") as handle:
                data = handle.read()
        except OSError:
            # Review fix (Claude): an unreadable file cannot be reviewed; fail closed.
            report.findings.append(
                Finding("structure.binary", "CRITICAL", "structure", "file cannot be read", file=entry.path)
            )
            continue
        if b"\x00" in data:  # anywhere: rules.py skips such a file
            if not is_asset:
                report.findings.append(
                    Finding("structure.binary", "CRITICAL", "structure", "the file contains a NUL byte", file=entry.path)
                )
            continue
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            if not is_asset:
                report.findings.append(
                    Finding("structure.binary", "CRITICAL", "structure", "not valid UTF-8", file=entry.path)
                )
            continue
        _scan_text_file(entry.path, text, max_line_length, report)

    report.urls = sorted(set(report.urls))
    return report

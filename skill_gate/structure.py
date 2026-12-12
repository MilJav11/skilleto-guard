"""Structural checks of a fetched skill folder (M2)."""

from __future__ import annotations

import os
import re
import stat
from dataclasses import dataclass, field
from pathlib import Path

from .frontmatter import FrontmatterError, parse_frontmatter
from .model import Finding, GateError, validate_skill_name
from .treehash import list_entries

ARCHIVE_SUFFIXES = (
    ".zip", ".tar", ".gz", ".tgz", ".bz2", ".xz", ".7z", ".rar", ".jar", ".whl", ".egg",
)

URL_RE = re.compile(r"https?://[^\s<>()\[\]\"'`]+")


@dataclass
class StructureReport:
    findings: list[Finding] = field(default_factory=list)
    files: list[str] = field(default_factory=list)
    urls: list[str] = field(default_factory=list)
    frontmatter: dict[str, str] = field(default_factory=dict)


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
        text = skill_path.read_text(encoding="utf-8")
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
            Finding(
                "structure.name_mismatch",
                "MEDIUM",
                "structure",
                f"frontmatter name {name!r} differs from the folder name {folder!r}; skill-gate installs it under the folder name {folder!r} (--skill)",
                file="SKILL.md",
            )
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
    resolved = (Path(parent) / target).resolve()
    if not resolved.is_relative_to(root_resolved):
        report.findings.append(
            Finding("structure.symlink_escape", "CRITICAL", "structure", f"symlink target {target!r} resolves outside the skill root", file=entry_path)
        )
    else:
        report.findings.append(
            Finding("structure.symlink", "MEDIUM", "structure", f"symlink to {target!r} inside the skill root", file=entry_path)
        )


def _scan_text_file(path: str, text: str, max_line_length: int | None, report: StructureReport) -> None:
    if max_line_length is not None:
        for lineno, line in enumerate(text.split("\n"), start=1):
            if len(line) > max_line_length:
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


def check_structure(root: Path, expected_name: str, limits: dict) -> StructureReport:
    root = Path(root)
    report = StructureReport()
    entries = list_entries(root)
    report.files = [entry.path for entry in entries]

    max_files = limits.get("max_files")
    max_file_bytes = limits.get("max_file_bytes")
    max_total_bytes = limits.get("max_total_bytes")
    max_line_length = limits.get("max_line_length")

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

    if max_files is not None and len(regular) > max_files:
        report.findings.append(
            Finding("structure.too_many_files", "CRITICAL", "structure", f"{len(regular)} regular files, limit is {max_files}")
        )
    total = 0
    for entry in regular:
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

    for entry in regular:
        if _is_archive(entry.path):
            report.findings.append(
                Finding("structure.archive", "CRITICAL", "structure", "archive files are not allowed in a skill", file=entry.path)
            )
        if max_file_bytes is not None and entry.size > max_file_bytes:
            continue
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
        if b"\x00" in data[:8192]:
            report.findings.append(
                Finding("structure.binary", "CRITICAL", "structure", "NUL byte in the first 8192 bytes", file=entry.path)
            )
            continue
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            report.findings.append(
                Finding("structure.binary", "CRITICAL", "structure", "not valid UTF-8", file=entry.path)
            )
            continue
        _scan_text_file(entry.path, text, max_line_length, report)

    report.urls = sorted(set(report.urls))
    return report

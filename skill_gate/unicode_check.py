"""skill-gate's own hidden-character check (G4e E2).

Security-critical (DESIGN section 8): written and reviewed by Claude, not by the executor (tool/executor.sh refuses
changes to this file).

Used only for files SkillSpector flags `obfuscated_instruction_text`. In SkillSpector v2.13.9 that reason means its
marker-removal reconstruction ("remove every `#` from the following ...") or its separator check (`i.g.n.o.r.e`) could
not finish. This check does NOT redo that analysis. It only rules out text the owner cannot see when reading the file:
invisible, bidi, tag, private-use, control and filler characters. A clean result therefore never makes a file
"safe"; the caller keeps the flag as a HIGH, overridable finding so the owner reads the file (owner decision G4e).

The file is read as data: no symlink anywhere below the skill root, a regular file only (no FIFO or device), at most
`max_bytes`, strict UTF-8. Any doubt returns a problem string (fail closed).
"""

from __future__ import annotations

import os
import stat
import unicodedata
from pathlib import Path

# The owner's proposal (handoff G4e E2), as inclusive ranges.
_ZERO_WIDTH = ((0x200B, 0x200D), (0x2060, 0x2064), (0x180E, 0x180E))  # U+FEFF is handled separately (BOM)
_BIDI = ((0x061C, 0x061C), (0x200E, 0x200F), (0x202A, 0x202E), (0x2066, 0x2069))
_TAGS = ((0xE0000, 0xE007F),)
_PRIVATE_USE = ((0xE000, 0xF8FF), (0xF0000, 0xFFFFD), (0x100000, 0x10FFFD))
# Claude review additions: characters that render blank or not at all, and selector channels used to hide data.
_BLANK = ((0x034F, 0x034F), (0x115F, 0x1160), (0x3164, 0x3164), (0xFFA0, 0xFFA0), (0x2800, 0x2800),
          (0x2028, 0x2029))
_SELECTOR_ALWAYS = ((0xFE00, 0xFE0D), (0xE0100, 0xE01EF))  # VS1-14 and the supplement: never in a skill's prose
_SELECTOR_EMOJI = (0xFE0E, 0xFE0F)  # text / emoji presentation: allowed once, right after a visible character
_ALLOWED_CONTROLS = frozenset("\t\n\r")
_FORBIDDEN_RANGES = _ZERO_WIDTH + _BIDI + _TAGS + _PRIVATE_USE + _BLANK + _SELECTOR_ALWAYS


def _in_ranges(cp: int, ranges) -> bool:
    return any(low <= cp <= high for low, high in ranges)


def _is_noncharacter(cp: int) -> bool:
    return 0xFDD0 <= cp <= 0xFDEF or (cp & 0xFFFE) == 0xFFFE


def _forbidden(ch: str, index: int, previous: str | None) -> bool:
    cp = ord(ch)
    if cp == 0xFEFF:
        return index != 0  # a byte order mark is fine only as the very first character
    if cp in _SELECTOR_EMOJI:
        return previous is None or previous.isspace() or _forbidden_alone(previous) or ord(previous) in _SELECTOR_EMOJI
    return _forbidden_alone(ch)


def _forbidden_alone(ch: str) -> bool:
    cp = ord(ch)
    if cp == 0xFEFF:
        return True
    category = unicodedata.category(ch)
    if category == "Cc":
        return ch not in _ALLOWED_CONTROLS
    if category in ("Cf", "Co", "Cs"):
        return True
    return _in_ranges(cp, _FORBIDDEN_RANGES) or _is_noncharacter(cp)


def _read_regular_file(root: Path, rel: str, max_bytes: int) -> tuple[bytes | None, str | None]:
    """(content, None) or (None, problem). Every component is checked with lstat; the open refuses a symlink and a
    FIFO (O_NOFOLLOW | O_NONBLOCK) and must be the same inode lstat saw."""
    parts = rel.split("/")
    try:
        root_stat = os.lstat(root)
    except OSError as exc:
        return None, f"skill folder cannot be read: {type(exc).__name__}"
    if not stat.S_ISDIR(root_stat.st_mode):
        return None, "skill folder is not a plain directory"
    current = Path(root)
    for i, part in enumerate(parts):
        current = current / part
        try:
            st = os.lstat(current)
        except OSError as exc:
            return None, f"{rel}: cannot be read ({type(exc).__name__})"
        last = i == len(parts) - 1
        if stat.S_ISLNK(st.st_mode):
            return None, f"{rel}: a symlink is in the path"
        if not last and not stat.S_ISDIR(st.st_mode):
            return None, f"{rel}: a path component is not a directory"
        if last and not stat.S_ISREG(st.st_mode):
            return None, f"{rel}: not a regular file"
    if st.st_size > max_bytes:
        return None, f"{rel}: {st.st_size} bytes, more than the {max_bytes}-byte limit"
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(current, flags)
    except OSError as exc:
        return None, f"{rel}: cannot be opened ({type(exc).__name__})"
    try:
        opened = os.fstat(fd)
        if not stat.S_ISREG(opened.st_mode) or (opened.st_dev, opened.st_ino) != (st.st_dev, st.st_ino):
            return None, f"{rel}: changed while it was checked"
        chunks = []
        remaining = max_bytes + 1
        while remaining > 0:
            chunk = os.read(fd, min(remaining, 1 << 16))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
    except OSError as exc:
        return None, f"{rel}: cannot be read ({type(exc).__name__})"
    finally:
        os.close(fd)
    data = b"".join(chunks)
    if len(data) > max_bytes:
        return None, f"{rel}: more than the {max_bytes}-byte limit"
    return data, None


def _valid_rel(rel) -> bool:
    if not isinstance(rel, str) or not rel or "\\" in rel or rel.startswith("/"):
        return False
    if any(not ch.isprintable() for ch in rel):
        return False
    return all(part not in ("", ".", "..") for part in rel.split("/"))


def hidden_text_problem(skill_root, rel_path, max_bytes) -> str | None:
    """None if the file at `skill_root/rel_path` has no hidden characters; otherwise why not (first problem only).

    `rel_path` is the path from the scanner's report, relative to the scanned (quarantined) skill folder.
    """
    if not _valid_rel(rel_path):
        return f"{str(rel_path)[:80]!r}: not a plain relative path inside the skill folder"
    if not isinstance(max_bytes, int) or isinstance(max_bytes, bool) or max_bytes < 1:
        return f"{rel_path}: no valid file size limit"
    data, problem = _read_regular_file(Path(skill_root), rel_path, max_bytes)
    if problem:
        return problem
    try:
        text = data.decode("utf-8")  # not utf-8-sig: index 0 must be the start of the file for the BOM rule
    except UnicodeDecodeError:
        return f"{rel_path}: not valid UTF-8"
    line = 1
    previous = None
    for index, ch in enumerate(text):
        if _forbidden(ch, index, previous):
            name = unicodedata.name(ch, unicodedata.category(ch))
            return f"{rel_path}: hidden character U+{ord(ch):04X} {name} at line {line}"
        if ch == "\n":
            line += 1
        previous = ch
    return None

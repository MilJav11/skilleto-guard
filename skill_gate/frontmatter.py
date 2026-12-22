"""Parser for the YAML-like frontmatter block of SKILL.md files."""

from __future__ import annotations

import re

from .model import GateError

_KEY = re.compile(r"[A-Za-z0-9_-]+")
_BLOCK_MARKERS = ("", "|", ">", "|-", ">-")
_RAW_KEYS = ("hooks", "allowed-tools")
# Step 0: characters that never appear in a frontmatter line (CRLF is already LF after _split).
_FORBIDDEN = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f\u2028\u2029\ufeff]")
# Step 3: an alias or tag in a list item, a mapping value or a flow item. Every space/tab run of the
# line is collapsed to one space first, so the search pattern carries no quantifier over the same
# characters and stays linear on long runs of spaces.
_WS_RUN = re.compile(r"[ \t]+")
_RAW_ALIAS = re.compile(r"(?:(?:^| )- |: |[\[{,] ?)[*!][^ ]")
# An alias can also stand alone on a line below its "-" or "key:". So it is matched by name as well: any `&name` in the
# frontmatter, then `*name` at the start of a token (or right after a quoted key and its colon). `*.py)` has no anchor.
_ANCHOR = re.compile(r"&([^\s,\[\]{}]+)")
_ALIAS = re.compile(r"(?:^|[\s,\[\]{}]|[\"']:)\*([^\s,\[\]{}]+)")
_NAME = re.compile(r"[A-Za-z0-9_-]*")
_TAG = re.compile(r"(?:^|[\s,\[\]{}]|[\"']:)!(?:![^\s]|<)")
# Every place where a quoted scalar can start in raw text (more than YAML allows), and the text up to its closing quote.
_OPEN_QUOTE = re.compile(r"(?<=[\s\[{,:])[\"']")
_QUOTE_REST = {'"': re.compile(r'[^"\\]*+(?:\\.[^"\\]*+)*+"', re.DOTALL), "'": re.compile(r"(?:[^']|'')*+'")}
_FLOW = re.compile(r"\[.*\](?:[ \t]+#.*)?")
# Step 4: possessive quantifiers (Python 3.11+), so an unclosed quote is refused in linear time.
_SINGLE = re.compile(r"'((?:[^']|'')*+)'(?:[ \t]+#[^\n]*)?")
_DOUBLE = re.compile(r'"([^"\\]*+(?:\\.[^"\\]*+)*+)"(?:[ \t]+#[^\n]*)?', re.DOTALL)
_DECODE = re.compile(r"\\(?:x([0-9A-Fa-f]{2})|u([0-9A-Fa-f]{4})|U([0-9A-Fa-f]{8})|([\"\\/ tn])|([\s\S])|($))")
_SIMPLE_ESCAPES = {'"': '"', "\\": "\\", "/": "/", " ": " ", "t": "\t", "n": "\n"}


class FrontmatterError(GateError):
    """The frontmatter block is missing or malformed."""


def _split(text: str) -> tuple[list[str], list[str]]:
    """Split normalized text into (frontmatter lines, body lines)."""
    raw, text = text, text.replace("\r\n", "\n")
    lines = text.split("\n")
    if not lines or lines[0] != "---":
        raise FrontmatterError("frontmatter must start with a '---' line at the very beginning")
    for index in range(1, len(lines)):
        if lines[index] == "---":
            block = raw.split("\n")[: index + 1]
            if index + 1 == len(lines):
                block.pop()  # the last line of the file has no ending
            if len({line.endswith("\r") for line in block}) > 1:
                raise FrontmatterError("mixed line endings: another reader could end the frontmatter elsewhere")
            return lines[1:index], lines[index + 1 :]
    raise FrontmatterError("frontmatter block is not closed by a '---' line")


def _block_value(block_lines: list[str]) -> str:
    """Dedent by the smallest indentation of the non-blank lines."""
    indents = [len(line) - len(line.lstrip(" \t")) for line in block_lines if line.strip(" \t")]
    margin = min(indents) if indents else 0
    out = [line[margin:] if line.strip(" \t") else "" for line in block_lines]
    while out and out[-1] == "":
        out.pop()
    return "\n".join(out)


def _odd_backslashes(line: str) -> bool:
    """True when the line ends in an odd run of backslashes."""
    return (len(line) - len(line.rstrip("\\"))) % 2 == 1


def _fold(lines: list[str], escapes: bool) -> str:
    """Fold pre-stripped lines: one line break becomes one space, n blank lines between two lines
    become n newlines. With escapes, a line ending in an odd backslash run eats the following break."""
    n = len(lines)
    if n < 2:
        return lines[0] if lines else ""
    parts = [lines[0]]
    i = 0
    while i < n - 1:
        j = i
        while j < n - 2 and lines[j + 1] == "":
            j += 1
        escaped = escapes and _odd_backslashes(lines[i])
        if escaped:
            parts[-1] = parts[-1][:-1]
        if j > i:
            parts.append("\n" * (j - i))
        elif not escaped:
            parts.append(" ")
        parts.extend(lines[i + 1 : j + 2])
        i = j + 1
    return "".join(parts)


def _decode_escape(key: str, match: re.Match[str]) -> str:
    """One escape of a double-quoted scalar, decoded; anything unknown or out of range raises."""
    digits = match.group(1) or match.group(2) or match.group(3)
    if digits is not None:
        point = int(digits, 16)
        if point > 0x10FFFF or 0xD800 <= point <= 0xDFFF or _FORBIDDEN.match(chr(point)):
            raise FrontmatterError(f"escape out of range in {key!r}")
        return chr(point)
    char = match.group(4)
    if char is not None:
        return _SIMPLE_ESCAPES[char]
    raise FrontmatterError(f"unknown escape in {key!r}")


def _quoted(key: str, rest: str, region: list[str]) -> str:
    """A 'single' or "double" quoted scalar over the key line and its region (step 4)."""
    joined = "\n".join([rest, *region]).rstrip(" \t")
    double = rest[0] == '"'
    match = (_DOUBLE if double else _SINGLE).fullmatch(joined)
    if not match:
        raise FrontmatterError(f"unclosed quote or text after the closing quote in {key!r}")
    lines = match.group(1).split("\n")
    n = len(lines)
    stripped: list[str] = []
    for i, line in enumerate(lines):
        if n == 1:
            stripped.append(line)
            continue
        if i == 0:
            text = line.rstrip(" \t")
        elif i == n - 1:
            text = line.lstrip(" \t")
        else:
            text = line.strip(" \t")
        if double and i < n - 1:
            end = line.rstrip(" \t")
            if end != line and _odd_backslashes(end):
                raise FrontmatterError(f"escaped blank at the end of a line in {key!r}")
        stripped.append(text)
    folded = _fold(stripped, double)
    if not double:
        return folded.replace("''", "'")
    return _DECODE.sub(lambda m: _decode_escape(key, m), folded)


def _plain(key: str, rest: str, region: list[str]) -> str:
    """A plain scalar continued on the indented region lines (step 5)."""
    lines = [line.strip(" \t") for line in [rest, *region]]
    first = lines[0]
    if first[0] in ",]}#%@`" or first in ("-", "?", ":") or first[:2] in ("- ", "? ", ": "):
        raise FrontmatterError(f"plain value of {key!r} starts with an indicator")
    for line in lines:
        if "\t" in line or ": " in line or line.endswith(":") or " #" in line or line.startswith("#"):
            raise FrontmatterError(f"plain value of {key!r} would read differently in YAML")
    return _fold(lines, False)


def _names(pattern: re.Pattern[str], text: str) -> set[str]:
    """Anchor or alias names in raw text: the whole token, and its leading word characters (PyYAML stops there)."""
    tokens = pattern.findall(text)
    return ({token.rstrip(":") for token in tokens} | {_NAME.match(token).group() for token in tokens}) - {""}


def _check_raw(key: str, lines: list[str], anchors: set[str], later: str) -> None:
    """Step 3: the raw text of `hooks` and `allowed-tools` must not hide an alias, a tag, or a quote that a lenient YAML
    parser closes only in a `later` line of the frontmatter."""
    raw = "\n".join(lines)
    for start in _OPEN_QUOTE.finditer(raw):
        if start.group() in later and not _QUOTE_REST[start.group()].match(raw, start.end()):
            raise FrontmatterError(f"quote left open in {key!r}")
    if _TAG.search(raw) or anchors & _names(_ALIAS, raw):
        raise FrontmatterError(f"alias or tag in {key!r}")
    for line in lines:
        body = line.lstrip(" \t")
        if not body or body.startswith("#"):
            continue
        if body.startswith(("*", "!")):
            raise FrontmatterError(f"alias or tag in {key!r}")
        break
    for line in lines:
        if _RAW_ALIAS.search(_WS_RUN.sub(" ", line)):
            raise FrontmatterError(f"alias or tag in {key!r}")


def _value(key: str, rest: str, region: list[str], anchors: set[str], later: str) -> str:
    """The value of one key, dispatched on the first character of `rest` (step 2)."""
    if rest.startswith(("'", '"')):
        return _quoted(key, rest, region)  # before the strip: a blank at the end of the line can be escaped
    rest = rest.rstrip(" \t")
    if rest in _BLOCK_MARKERS:
        if rest == "" and key in _RAW_KEYS:
            _check_raw(key, region, anchors, later)
        return _block_value(region)
    head = rest[0]
    if head in "&*!{|>":
        raise FrontmatterError(f"anchor, alias, tag or flow mapping in {key!r}")
    if head == "[":
        if region:
            raise FrontmatterError(f"flow list continued on an indented line in {key!r}")
        if not _FLOW.fullmatch(rest):
            raise FrontmatterError(f"invalid flow list in {key!r}")
        if key in _RAW_KEYS:
            _check_raw(key, [rest], anchors, later)
        return rest
    if not region:
        return rest
    return _plain(key, rest, region)


def parse_frontmatter(text: str) -> dict[str, str]:
    """Parse the frontmatter block into {key: value}.

    Invariant: a non-blank line at column 0 is always a key, a comment or an error, never part of a
    value, so the parser cannot hide a top-level key that a real YAML parser would see.
    """
    fm_lines, _ = _split(text)
    for line in fm_lines:
        if _FORBIDDEN.search(line):
            raise FrontmatterError("forbidden character in the frontmatter")
    anchors = _names(_ANCHOR, "\n".join(fm_lines))
    result: dict[str, str] = {}
    index = 0
    while index < len(fm_lines):
        line = fm_lines[index]
        if line.strip(" \t") == "" or line.startswith("#"):
            index += 1
            continue
        if line[0] in " \t":
            raise FrontmatterError(f"unexpected indented line: {line!r}")
        if ":" not in line:
            raise FrontmatterError(f"not a 'key: value' line: {line!r}")
        key, rest = line.split(":", 1)
        if not _KEY.fullmatch(key):
            raise FrontmatterError(f"invalid key: {key!r}")
        if key in result:
            raise FrontmatterError(f"duplicate key: {key!r}")
        rest = rest.lstrip(" \t")
        index += 1
        region: list[str] = []
        while index < len(fm_lines):
            nxt = fm_lines[index]
            if nxt.strip(" \t") == "" or nxt[0] in " \t":
                region.append(nxt)
                index += 1
            else:
                break
        while region and region[-1].strip(" \t") == "":
            region.pop()
        for extra in region:
            if "\t" in extra[: len(extra) - len(extra.lstrip(" \t"))]:
                raise FrontmatterError(f"tab in the indentation under {key!r}")
        later = "\n".join(fm_lines[index:]) if key in _RAW_KEYS else ""
        result[key] = _value(key, rest, region, anchors, later)
    return result


def body_after_frontmatter(text: str) -> str:
    _, body_lines = _split(text)
    return "\n".join(body_lines)

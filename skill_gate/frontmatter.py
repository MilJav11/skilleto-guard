"""Parser for the YAML-like frontmatter block of SKILL.md files."""

from __future__ import annotations

import re

from .model import GateError

_KEY = re.compile(r"[A-Za-z0-9_-]+")
_BLOCK_MARKERS = ("", "|", ">", "|-", ">-")


class FrontmatterError(GateError):
    """The frontmatter block is missing or malformed."""


def _split(text: str) -> tuple[list[str], list[str]]:
    """Split normalized text into (frontmatter lines, body lines)."""
    text = text.replace("\r\n", "\n")
    lines = text.split("\n")
    if not lines or lines[0] != "---":
        raise FrontmatterError("frontmatter must start with a '---' line at the very beginning")
    for index in range(1, len(lines)):
        if lines[index] == "---":
            return lines[1:index], lines[index + 1 :]
    raise FrontmatterError("frontmatter block is not closed by a '---' line")


def _unquote(value: str) -> str:
    if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
        return value[1:-1]
    return value


def _block_value(block_lines: list[str]) -> str:
    """Dedent by the smallest indentation of the non-blank lines."""
    indents = [len(line) - len(line.lstrip(" \t")) for line in block_lines if line.strip()]
    margin = min(indents) if indents else 0
    out = [line[margin:] if line.strip() else "" for line in block_lines]
    while out and out[-1] == "":
        out.pop()
    return "\n".join(out)


def parse_frontmatter(text: str) -> dict[str, str]:
    fm_lines, _ = _split(text)
    result: dict[str, str] = {}
    index = 0
    while index < len(fm_lines):
        line = fm_lines[index]
        if not line.strip() or line.startswith("#"):
            index += 1
            continue
        if line[0] in (" ", "\t"):
            raise FrontmatterError(f"unexpected indented line: {line!r}")
        if ":" not in line:
            raise FrontmatterError(f"not a 'key: value' line: {line!r}")
        key, rest = line.split(":", 1)
        if not _KEY.fullmatch(key):
            raise FrontmatterError(f"invalid key: {key!r}")
        if key in result:
            raise FrontmatterError(f"duplicate key: {key!r}")
        rest = rest.strip()
        if rest in _BLOCK_MARKERS:
            index += 1
            block: list[str] = []
            while index < len(fm_lines):
                nxt = fm_lines[index]
                if not nxt.strip() or nxt[0] in (" ", "\t"):
                    block.append(nxt)
                    index += 1
                else:
                    break
            result[key] = _block_value(block)
        else:
            result[key] = _unquote(rest)
            index += 1
    return result


def body_after_frontmatter(text: str) -> str:
    _, body_lines = _split(text)
    return "\n".join(body_lines)

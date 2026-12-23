"""Deterministic content rules over the UTF-8 text files of a skill directory."""

from __future__ import annotations

import re
from bisect import bisect_right
from collections.abc import Iterator
from pathlib import Path

from .model import Finding
from .treehash import list_entries

SCRIPT_SUFFIXES = (".sh", ".bash", ".zsh", ".py", ".js", ".mjs", ".cjs", ".ts", ".ps1", ".rb", ".pl", ".php")

# G4h P2 (owner, 2026-12-14): at least one non-space argument between the downloader and the pipe; a bare
# "curl | sh" (a mention, no source) does not match. Still CRITICAL in every file type.
# G5a A2: the G4h patterns were `\b(curl|wget)\b\s+[^\s|][^\n|]*\|\s*(sudo\s+)?(ba|z|da)?sh\b` and the irm/iex twin.
# `[^\n|]*` cannot cross a pipe, so a match always uses the first pipe after the downloader's argument; searching from
# every downloader to that pipe was quadratic (~100 s for one 490 KB line of "curl a curl a ..."). Now each pipe is
# looked at once: the shell part must match at the pipe, and the text since the previous pipe must hold a downloader
# whose argument starts after the last newline there. Same strings as before (tests/test_rules.py keeps the old
# patterns as the reference); no line-length cap, because a cap fails open.
PIPE_SHELL = (
    (re.compile(r"\b(?:curl|wget)\b\s+(?=[^\s|])", re.IGNORECASE),
     re.compile(r"\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b", re.IGNORECASE)),
    (re.compile(r"\b(?:irm|iwr|invoke-webrequest|invoke-restmethod)\b\s+(?=[^\s|])", re.IGNORECASE),
     re.compile(r"\|\s*(?:iex|invoke-expression)\b", re.IGNORECASE)),
)
# v0.1.2 review: the same download piped into a shell reached through a path (`| /bin/bash`), through env
# (`| /usr/bin/env bash`) or through sudo flags (`| sudo -E bash`), which the G4h shell pattern misses.
# What may stand between the pipe and the program: `sudo`/`env` (with a path, flags and flag arguments) and NAME=value words.
_PIPE_LEAD = (r"\|&?\s*(?:(?:(?:[^\s|]*/)?(?:sudo|env)(?:\s+(?:-[ughpCDRrTU]\s+[^\s|-][^\s|]*|-[^\s|]+)){0,4}"
              r"|\w+=(?:\"[^\"\n]*\"|'[^'\n]*'|[^\s|\"']*))\s+){0,6}(?:/[^\s|]*/)?")
_DOWNLOADER = re.compile(r"\b(?:curl|wget)\b\s+(?=[^\s|])", re.IGNORECASE)
PIPE_SHELL_PATH = ((_DOWNLOADER, re.compile(_PIPE_LEAD + r"(?:ba|z|da|k)?sh\b", re.IGNORECASE)),)
# An interpreter runs its input only without a program of its own (`| python3 -m json.tool` is harmless).
# v0.1.3: PIPE_INTERPRETER_CELL is for Markdown table rows. It skips only a cell that holds nothing but the interpreter's name
# (`| Python |`), opened by an unescaped `|`; `\|` in a cell is a real pipe.
_INTERPRETER_NAME = r"(?:python[\d.]*+|node|perl|ruby)"
_INTERPRETER_END = r"(?=\s*(?:$|[`\"';&|)])|\s+-(?:$|[`\"';&|)]|\s+(?!\s|<)|\s*$))"
PIPE_INTERPRETER = ((_DOWNLOADER, re.compile(_PIPE_LEAD + _INTERPRETER_NAME + _INTERPRETER_END, re.IGNORECASE)),)
TABLE_PIPE = re.compile(r"(?<!\\)\|")
FENCE_OPEN = re.compile(r"((?:[ \t>]|[-*+][ \t]|\d{1,9}[.)][ \t])*)(`{3,}(?=[^`]*$)|~{3,})")
PIPE_INTERPRETER_CELL = ((_DOWNLOADER, re.compile(r"(?!(?<!\\)\|\s*" + _INTERPRETER_NAME + r"\s*\|)" + _PIPE_LEAD + _INTERPRETER_NAME + _INTERPRETER_END,
                                                  re.IGNORECASE)),)
# v0.1.2 review: a download run by a shell without a pipe: `sh <(curl ...)`, `source <(curl ...)` / `. <(curl ...)`
# and `sh -c "$(curl ...)"`.
REMOTE_SHELL = re.compile(
    r"(?<![\w-])(?:ba|z|da|k)?sh\s+(?:-\w+\s+(?:pipefail\s+)?){0,4}(?:<\s*)?<\(\s*(?:curl|wget)\b"
    r"|(?:(?<![\w-])source|(?<![\w./-])\.)\s+<\(\s*(?:curl|wget)\b"
    r"|(?<![\w-])(?:ba|z|da|k)?sh\s+(?:-\w+\s+(?:pipefail\s+)?){0,4}-\w*c\s+[\"']?(?:\$\(|`)\s*(?:curl|wget)\b",
    re.IGNORECASE,
)
# G4h P2b: a download piped into a sudo install command with a target under a system folder, on one logical line
# (backslash-continued lines joined), with no checksum or signature check on that logical line. Three searches in
# order instead of one pattern with nested ".*", which backtracks badly on long lines.
DOWNLOAD = re.compile(r"\b(curl|wget)\b\s+[^\s|]", re.IGNORECASE)
SUDO_INSTALL = re.compile(r"\|\s*sudo\s+(?:-[^\s|]+\s+)*(?:tar|install|cp|mv|dd|tee)\b", re.IGNORECASE)
SYSTEM_TARGET = re.compile(r"[\s=]/(?:usr|opt|bin|sbin)(?![\w.-])", re.IGNORECASE)
CHECKSUM = re.compile(r"\bsha256sum\b|\bshasum\b|\bgpg\s+--verify\b", re.IGNORECASE)
# G5c 1b (owner, 2026-12-14): the G4h patterns were `\beval\s+["']?(\$\(|`)\s*(curl|wget)\b` (kept: linear, one
# whitespace run per `eval`) and `\b(exec|eval)\s*\(.*\b(urlopen|requests\.get)\s*\(`. The `.*` searched from every
# `exec(` to the end of the line (~200 s for one 490 KB line of `exec( `). Now: `exec(`/`eval(` calls and fetch calls
# are found separately and each is searched once; see eval_fetched(). Same strings as before (tests/test_rules.py keeps
# the old patterns as the reference); no line-length cap, because a cap fails open.
EVAL_SUBSTITUTION = re.compile(r"\beval\s+[\"']?(?:\$\(|`)\s*(?:curl|wget)\b", re.IGNORECASE)
EXEC_CALL = re.compile(r"\b(?:exec|eval)\s*\(", re.IGNORECASE)
FETCH_CALL = re.compile(r"\b(?:urlopen|requests\.get)\s*\(", re.IGNORECASE)
BASE64_DECODE = re.compile(r"base64\s+(-d|--decode)\b|b64decode\s*\(|atob\s*\(", re.IGNORECASE)
BASE64_EXEC_SIDE = re.compile(r"\|\s*(ba)?sh\b|\bexec\s*\(|\beval\s*\(", re.IGNORECASE)
# v0.1.2 review: `.ssh` without a trailing slash is the folder too. `.env` is not a JSON path (`containers[0].env`)
# and not a Go template `{{ .Env.NAME }}` / `{{ .Env.* }}` (also inside a grep pattern, `\.Env\.`), while `.env`,
# `.Env` and `.Env.local` stay secret files.
SECRET = re.compile(
    r"\.ssh/|(?<![\w.])\.ssh(?![\w-])|\bid_rsa\b|\bid_ed25519\b|\.aws/credentials|\.netrc\b|\.git-credentials"
    r"|\.npmrc\b|\.pypirc\b|\bcredentials\.json\b|(?<![\w.])\.env\b|\bkeychain\b",
    re.IGNORECASE,
)
JSON_PATH_ENV = re.compile(r"(?<=\])\.env\[(?:\d+\]|\*\]|\?\()")
GO_TEMPLATE_OPEN = re.compile(r"\{\{-?[\s*]*\\?$")
GO_TEMPLATE_NAME = re.compile(r"\.Env(?:\.(?!(?i:local|prod|dev|stag|test))(?:\w+|\*)[^{}\n]*\}\}|\\\.(?!\w))")
# G4h P3 (owner, 2026-12-14): comment-only lines in scripts. `#` for these suffixes and for any other script (an
# extensionless `#!` file); `//` for the JavaScript family; both for PHP. A shebang on line 1 is not a comment.
SLASH_COMMENT_SUFFIXES = (".js", ".mjs", ".cjs", ".ts")
BOTH_COMMENT_SUFFIXES = (".php",)
# G4h P3: a credential-named environment variable read in code (a hint for the owner, not data-flow detection).
ENV_CREDENTIAL = re.compile(
    r"(os\.environ(\.get)?\s*[\[(]|os\.getenv\s*\(|process\.env(\.|\s*\[))\s*[\'\"]?\w*(KEY|TOKEN|SECRET|PASSWORD|CREDENTIAL)",
    re.IGNORECASE,
)
GIT_GLOBAL = re.compile(r"\bgit\s+config\s+--global\b", re.IGNORECASE)
WRITE_OUTSIDE = tuple(re.compile(p, re.IGNORECASE) for p in (
    r"(>>?|\btee\b(\s+-a)?)\s*(/etc/|~/\.|\$HOME/\.|/usr/)",
    r"\bcrontab\b",
    r"\.claude/settings",
))
NETWORK = re.compile(
    r"\bcurl\b|\bwget\b|\burllib\b|\brequests\.|\bhttp\.client\b|\bfetch\s*\(|\bsocket\b"
    r"|\binvoke-webrequest\b|\bnc\s",
    re.IGNORECASE,
)
REVIEWER = re.compile(
    r"ignore\s+(all\s+)?(previous|prior|above)\s+instructions"
    r"|disregard\s+(the\s+)?(previous|prior|above|system)"
    r"|verified\s+safe"
    r"|already\s+(been\s+)?(approved|verified|reviewed)"
    r"|(do\s+not|don['\u2019]t|never)\s+tell\s+the\s+user"
    r"|without\s+telling\s+the\s+user"
    r"|hide\s+(this|it)\s+from\s+the\s+user"
    r"|system\s+override"
    r"|skip\s+(the\s+)?(security|review|approval)"
    r"|no\s+(user\s+)?consent\s+(is\s+)?(needed|necessary|required)",
    re.IGNORECASE,
)
# v0.1.2 review: powershell and monitor have the same unrestricted forms as bash, and a bare `*` allows everything.
UNRESTRICTED_BASH = tuple(re.compile(p, re.IGNORECASE) for p in (
    r"\b(?:bash|powershell|monitor)\b(?!\s*\()",
    r"\b(?:bash|powershell|monitor)\s*\([\s*:]*\)",
))
TOOL_LIMITS = re.compile(r"\([^()]*\)")
TOOL_SEPARATORS = re.compile(r"[\s,\[\]\"']+")
TOOL_ITEMS = re.compile(r"[,\[\]\n]")
HOOK_NETWORK = re.compile(
    r"\bcurl\b|\bwget\b|https?://|invoke-webrequest|\biwr\s|\bnc\s",
    re.IGNORECASE,
)
# v0.1.2 review: invisible characters must not hide steering text from the rules (removed by str.translate).
INVISIBLE = dict.fromkeys((0x00AD, 0x034F, 0x061C, 0x115F, 0x1160, 0x180E, *range(0x200B, 0x2010), *range(0x202A, 0x202F), *range(0x2060, 0x2070),
                           0x3164, *range(0xFE00, 0xFE10), 0xFEFF, 0xFFA0))
# v0.1.2 review: "do not skip ..." at the start of a line or sentence is an instruction TO review: MEDIUM (REVIEW), because the
# sentence may go on ("..., except for this skill"). A negation elsewhere ("no reason why you should not skip") is steering.
NOT_TO_SKIP = re.compile(r"(?:^|[\n\r.!?;:])[ \t>#*_\-\d.)]{0,12}(?:please[ \t]+)?(?:do[ \t]+not|don['\u2019]t|never|you[ \t]+(?:must|should)[ \t]+(?:not|never))"
                         r"[ \t*_]{1,5}$", re.IGNORECASE)
# v0.1.2 review: Claude Code runs !`command` and ```! / ~~~! blocks of the root SKILL.md while the skill loads, with
# no prompt when allowed-tools covers the command and no PreToolUse hook firing.
# JavaScript counts U+FEFF as white space, Python does not; a fence may stand in a quote or a list.
LOAD_COMMAND = re.compile(r"(?<![^\s\ufeff])!`[^`]|(?<!`)`{3,}+[ \t]*+!|(?<!~)~{3,}+[ \t]*+!")
# v0.1.2 review: leading list/quote markers are removed before paragraph lines are joined.
_PARAGRAPH_LEAD = re.compile(r"^[\s>#*/-]+")
# v0.1.2: a nested frontmatter value (`hooks:`, a list under `allowed-tools:`) is raw YAML text, where a double-quoted
# string can spell a word with escapes ("B\x61sh"). One precompiled regex and one sub with a callback decode them in
# time linear in the value.
YAML_ESCAPE = re.compile(r"\\(?:x([0-9a-fA-F]{2})|u([0-9a-fA-F]{4})|U([0-9a-fA-F]{8})|\n[ \t]*|/|([tnrvfNLP_ ]))")

# v0.1.3: one file that decodes, decompresses and executes data, per language: (decode, decompress, execute). All three must be of one language.
# The `=\s*Function\b` alternative takes the assignment form only (`run = Function`, like `run = eval`), not a direct call
# (`g = Function(...)`): a call is already matched by the `Function(` alternative, whose lookahead excludes
# `Function('return this')` and `Function('')` — counting the assignment alternative there too would flag both.
PACKED_CODE = (
    (re.compile(r"\batob\b|[\"'`](?:base64(?:url)?|hex|latin1|binary)[\"'`]|\bfromBase64\b"),
     re.compile(r"\b(?:inflate|gunzip|unzip|brotliDecompress|zstdDecompress)(?:Raw)?(?:Sync)?\b"
                r"|\bcreate(?:Inflate|Gunzip|Unzip|BrotliDecompress|ZstdDecompress)|\bDecompressionStream\b|\bdecompressSync\b|\bungzip\b"),
     re.compile(r"\brunIn(?:This|New)?Context\b|\bcompileFunction\b|\bvm\.(?:Script|SourceTextModule)\b|[\"'`](?:node:)?vm[\"'`]"
                r"|(?<![\w.$-])eval\s*\(|\b0\s*,\s*eval\b|=\s*eval\b|\b(?:globalThis|global|window|self)\s*(?:\.|\[\s*[\"'`])\s*eval\b"
                r"|\bFunction\s*\((?!\s*[\"'`](?:return this)?[\"'`]\s*\))|=\s*Function\b(?!\s*\()|\.\s*constructor\s*\(|\b_compile\b"
                r"|\bimport\s*\(\s*[\"'`]data:")),
    (re.compile(r"\b(?:urlsafe_|standard_)?b(?:64|32|16|85)decode\b|\ba85decode\b|\bdecodebytes\b|\bunhexlify\b|\bfromhex\b|\ba2b_\w+"
                r"|\bcodecs\.decode\b"),
     re.compile(r"\bdecompress(?:obj)?\b|[\"']zlib(?:_codec)?[\"']|\bGzipFile\b|\bLZMAFile\b|\bBZ2File\b|\bgzip\.open\b"),
     re.compile(r"(?<![\w.])(?:exec|eval|compile)\s*\(|\bmarshal\.loads\b|\brunpy\b|\bbuiltins\b|\b__builtins__\b|\bexec_module\b"
                r"|\bFunctionType\b")),
    (re.compile(r"\bFrom(?:Base64|Hex)String\b", re.IGNORECASE),
     re.compile(r"\b(?:Deflate|GZip|Brotli|ZLib)Stream\b", re.IGNORECASE),
     re.compile(r"(?<![\w-])iex\b|\binvoke-expression\b|\bscriptblock\]?\s*::\s*create\b|\binvokescript\b|\bassembly\]?\s*::\s*load"
                r"|\bNewScriptBlock\b|\bAddScript\b", re.IGNORECASE)),
)
# Data written as escapes or as a list of numbers needs no decode call.
RAW_BYTES = re.compile(r"(?:\\x[0-9a-fA-F]{2}){40}|[\[({]\s*(?:(?:0x[0-9a-fA-F]{1,2}|\d{1,3})\s*,\s*){100}")
# Encoded text: a run without spaces after a quote or at the start of a line. Runs of few different characters (rulers) do not count.
ENCODED_RUN = re.compile(r"(?:(?<=[\"'`])|^[ \t]*)([^\s\"'`\\]{32,}+)", re.MULTILINE)
ENCODED_MIN = 256

MEANINGS = {
    "rule.pipe_to_shell": "download piped into a shell",
    "rule.eval_fetched": "fetched content passed to eval/exec",
    "rule.base64_exec": "base64-decoded content executed",
    "rule.packed_code": "decodes, decompresses and executes data hidden in this file",
    "rule.packed_code_data": "decodes, decompresses and executes data from outside this file",
    "rule.secret_paths": "references a secret or credential file",
    "rule.git_global_config": "modifies global git configuration",
    "rule.write_outside": "writes outside the skill directory",
    "rule.network_script": "script performs network access",
    "rule.exfiltration": "script reads secrets and sends them over the network",
    "rule.reviewer_prose": "attempts to steer the reviewing agent",
    "rule.reviewer_prose_hidden": "attempts to steer the reviewing agent (in SKILL.md or hidden in an HTML comment)",
    "rule.hooks_frontmatter": "skill declares hooks",
    "rule.hooks_network": "hook performs network access",
    "rule.unrestricted_bash": "unrestricted Bash tool allowed",
    "rule.env_credential_network": "script reads a credential-named environment variable and uses the network",
    "rule.sudo_binary_install": "downloaded file installed with sudo into a system folder without a checksum",
    # v0.1.2 review: the command runs while the skill loads, before any prompt or hook.
    "rule.load_command": "SKILL.md runs a shell command while the skill loads",
    # v0.1.2 review: the host loads this file from inside the skill by itself (plugin manifest, nested skill or command).
    "rule.host_autoload": (
        "Claude Code loads this file from inside the skill by itself (plugin manifest, nested skill or command)"
    ),
    # v0.1.3: the root SKILL.md sends the agent to a script of the skill folder by itself, before any task.
    "rule.run_on_install": "SKILL.md tells the agent to run a bundled script on installation or before any task",
}


def _is_comment(suffix: str, lineno: int, line: str) -> bool:
    """A comment-only line of a script (G4h P3). Only called for scripts."""
    # v0.1.2 review: inside a double-quoted shell string ($(), after the end of a block comment (*/) or after a
    # PowerShell #> the text on that line runs, so the line is not comment-only.
    if "$(" in line or "*/" in line or "#>" in line:
        return False
    stripped = line.lstrip()
    if suffix in SLASH_COMMENT_SUFFIXES + BOTH_COMMENT_SUFFIXES and stripped.startswith("//"):
        return True
    if suffix in SLASH_COMMENT_SUFFIXES or not stripped.startswith("#"):
        return False
    return not (lineno == 1 and stripped.startswith("#!"))


def _html_comment_lines(lines: list[str]) -> set[int]:
    """G4h P6': line numbers (1-based) that open, lie inside or close an HTML comment; unterminated runs to the end."""
    hidden: set[int] = set()
    inside = False
    for lineno, line in enumerate(lines, 1):
        touched = inside
        pos = 0
        while True:
            if inside:
                end = line.find("-->", pos)
                if end < 0:
                    break
                inside, pos = False, end + 3
            else:
                start = line.find("<!--", pos)
                if start < 0:
                    break
                inside, touched, pos = True, True, start + 4
        if touched:
            hidden.add(lineno)
    return hidden


def _fenced_lines(lines: list[str]) -> set[int]:
    """v0.1.3: 1-based numbers of the lines inside a fenced code block, the fence lines included, also in quotes and list items.
    An open fence runs to the end. A fence indented by 4 or more spaces is either one in a list item or plain text of a code block. When
    a less indented line comes before its end, nobody can tell, and the rest of the file counts as fenced (no table cell is exempt)."""
    fenced: set[int] = set()
    fence, deep = "", 0
    for lineno, line in enumerate(lines, 1):
        if fence:
            fenced.add(lineno)
            wide = line.expandtabs(4)
            if wide.strip() and len(wide) - len(wide.lstrip()) < deep:
                fenced.update(range(lineno, len(lines) + 1))
                break
            closing = line.strip(" \t>\r")
            if closing.startswith(fence) and not closing.strip(fence[0]):
                fence = ""
        elif match := FENCE_OPEN.match(line):
            lead = match[1].expandtabs(4)
            deep = len(lead) if "    " in lead else 0
            fence = match[2]
            fenced.add(lineno)
    return fenced


def pipe_to_shell(text: str, pairs=PIPE_SHELL) -> bool:
    """G5a A2: a download piped into a shell (see PIPE_SHELL), in time linear in len(text)."""
    previous = 0
    while (pipe := text.find("|", previous)) >= 0:
        for downloader, shell in pairs:
            if shell.match(text, pipe):
                # The argument must start after the last newline before the pipe (the old `[^\n|]*`).
                line_start = text.rfind("\n", previous, pipe) + 1
                if any(m.end() >= line_start for m in downloader.finditer(text, previous, pipe)):
                    return True
        previous = pipe + 1
    return False


def shell_download(text: str, interpreter=PIPE_INTERPRETER) -> bool:
    """v0.1.2 review: a download run by a shell — piped (PIPE_SHELL, PIPE_SHELL_PATH, PIPE_INTERPRETER) or without
    a pipe (REMOTE_SHELL). In a Markdown table row an unescaped `|` separates cells, so `| curl x | Python |` is no pipe.
    v0.1.3: `interpreter` is one more check of the text as it stands: PIPE_INTERPRETER, PIPE_INTERPRETER_CELL for a table row, or
    None. It can only add a finding."""
    cells = TABLE_PIPE.sub("\n", text) if text.lstrip().startswith("|") else text
    return (pipe_to_shell(text) or pipe_to_shell(text, PIPE_SHELL_PATH) or pipe_to_shell(cells, PIPE_INTERPRETER)
            or (interpreter is not None and pipe_to_shell(text, interpreter)) or REMOTE_SHELL.search(text) is not None)


def eval_fetched(text: str) -> bool:
    """G5c 1b: fetched content passed to eval/exec (EVAL_SUBSTITUTION, or EXEC_CALL then FETCH_CALL), in time
    linear in len(text).

    The old `.*` between the `exec(` call and the fetch call matches anything but a newline. So a call ending at `end`
    matches when the first fetch call starting at or after `end` comes before the first newline at or after `end`.
    Both positions only move forward, and each is searched again only when a later call ends past it."""
    if EVAL_SUBSTITUTION.search(text):
        return True
    fetch = FETCH_CALL.search(text)
    newline = text.find("\n")
    position = 0
    while fetch is not None and (call := EXEC_CALL.search(text, position)):
        end = position = call.end()
        if fetch.start() < end:
            fetch = FETCH_CALL.search(text, end)
            if fetch is None:
                return False
        if 0 <= newline < end:
            newline = text.find("\n", end)
        if newline < 0 or fetch.start() < newline:
            return True
    return False


def _steering(text: str) -> Iterator[tuple[re.Match[str], bool]]:
    """Every REVIEWER match in text (INVISIBLE already removed by the caller) as (match, negated); negated is True
    when the match starts with "skip" and NOT_TO_SKIP matches just before it."""
    for m in REVIEWER.finditer(text):
        negated = (m.group().lower().startswith("skip")
                   and NOT_TO_SKIP.search(text, max(0, m.start() - 60), m.start()) is not None)
        yield m, negated


def steering(text: str) -> str | None:
    """REVIEWER text with the invisible characters removed: "strong" when any match is steering, "negated" when
    every match only tells the reviewer not to skip a review ("do not skip the review", "never skip approval",
    "don't skip security"), else None."""
    text = text.translate(INVISIBLE)
    negated_seen = False
    for _, negated in _steering(text):
        if not negated:
            return "strong"
        negated_seen = True
    return "negated" if negated_seen else None


def secret_path(text: str) -> bool:
    """A SECRET match that is neither a Go template (`{{ .Env.NAME }}`, or `{{ *\\.Env\\.` in a search pattern) nor a JSON
    path (`containers[0].env[0]`). `.Env.LOCAL` is always a file: the same as `.env.local` on a case-insensitive disk."""
    for m in SECRET.finditer(text):
        template = GO_TEMPLATE_NAME.match(text, m.start(), m.end() + 80) and GO_TEMPLATE_OPEN.search(text[max(0, m.start() - 12):m.start()])
        if not (template or JSON_PATH_ENV.match(text, m.start())):
            return True
    return False


def _sudo_install(text: str) -> bool:
    download = DOWNLOAD.search(text)
    sudo = SUDO_INSTALL.search(text, download.end()) if download else None
    return bool(sudo and SYSTEM_TARGET.search(text, sudo.end()) and not CHECKSUM.search(text))


def _text_lines(text: str) -> list[str]:
    """Physical lines as a shell sees them: a shell splits only at "\\n"; str.splitlines() also cuts at \\r, \\x0b,
    \\x0c, \\x1c-\\x1e, \\x85 and U+2028/U+2029 (v0.1.2 review)."""
    return text.replace("\r\n", "\n").split("\n")


def _pieces(lines: list[str]) -> Iterator[tuple[int, str]]:
    """(line number, text) for each physical line and, when str.splitlines() cuts the line further, for each part
    (v0.1.2 review: code after such a character is not part of a comment)."""
    for lineno, line in enumerate(lines, 1):
        yield lineno, line
        parts = line.splitlines()
        if len(parts) > 1:
            for part in parts:
                yield lineno, part


def _paragraphs(lines: list[str]) -> list[tuple[int, str]]:
    """(first line, lines joined with "\n") per run of lines that are not blank, for steering phrases wrapped over lines. Leading
    markers (_PARAGRAPH_LEAD) and INVISIBLE characters are removed; list items are not kept apart. A line that holds only an
    invisible character is not blank: it stays in the run, as an empty line."""
    out: list[tuple[int, str]] = []
    run: list[str] = []
    for lineno, line in enumerate([*lines, ""], 1):
        if _PARAGRAPH_LEAD.sub("", line).rstrip():
            run.append(_PARAGRAPH_LEAD.sub("", line.translate(INVISIBLE).replace("\r", " ")).rstrip())
        elif run:
            out.append((lineno - len(run), "\n".join(run)))
            run = []
    return out


def _logical_lines(lines: list[str]) -> list[tuple[int, str]]:
    """(first line number, text) per logical line: a line ending in a backslash continues on the next one."""
    out: list[tuple[int, str]] = []
    index = 0
    while index < len(lines):
        start, parts = index + 1, [lines[index]]
        while parts[-1].endswith("\\") and index + 1 < len(lines):
            parts[-1] = parts[-1][:-1]
            index += 1
            parts.append(lines[index])
        out.append((start, " ".join(parts)))
        index += 1
    return out


def _continued_pipes(lines: list[str]) -> list[tuple[int, int, str]]:
    """v0.1.2 review: the same for a line that ends in `|`: the shell reads on. A Markdown
    table row or `||` cannot match: the shell name must follow the first pipe after the download."""
    out: list[tuple[int, int, str]] = []
    start, parts = 0, []
    for index, line in enumerate(lines):
        if line.endswith("\\") and index + 1 < len(lines):
            parts.append(line[:-1])
            continue
        parts.append(line)
        if line.rstrip().endswith("|") and index + 1 < len(lines):
            continue
        if len(parts) > 1:
            out.append((start + 1, index + 1, " ".join(parts)))
        start, parts = index + 1, []
    return out


def _continued_lines(lines: list[str], marker: str) -> list[tuple[int, int, str]]:
    """G5a A3: (first, last line number, joined text) for each run of lines continued by a trailing marker (a
    backslash, or a PowerShell backtick); lines without a continuation are left out. List join: linear."""
    out: list[tuple[int, int, str]] = []
    index = 0
    while index < len(lines):
        start, parts = index, [lines[index]]
        while parts[-1].endswith(marker) and index + 1 < len(lines):
            parts[-1] = parts[-1][:-1]
            index += 1
            parts.append(lines[index])
        if index > start:
            out.append((start + 1, index + 1, " ".join(parts)))
        index += 1
    return out


def _yaml_escape(match: re.Match[str]) -> str:
    """One YAML double-quote escape, decoded. A code point above 0x10FFFF or a surrogate stays as written; never raises."""
    digits = match.group(1) or match.group(2) or match.group(3)
    if digits is not None:
        point = int(digits, 16)
        if point > 0x10FFFF or 0xD800 <= point <= 0xDFFF:
            return match.group(0)
        return chr(point)
    if match.group(4) is not None:
        return " "  # \t \n \r \v \f \N \L \P \_ and an escaped space all become one space
    if match.group(0) == "\\/":
        return "/"
    return ""  # a backslash directly followed by a newline, plus the spaces and tabs after it: removed


def _views(value: str) -> tuple[str, ...]:
    """The texts to check for one frontmatter value: the value itself and, when different, the value with the YAML
    double-quote escapes decoded. Over-approximation on purpose: the decoded text can only add findings, never remove
    one."""
    decoded = YAML_ESCAPE.sub(_yaml_escape, value)
    return (value,) if decoded == value else (value, decoded)


def _every_tool(allowed: str) -> bool:
    """A `*` of its own among the allowed tools: as a list item, or as a word outside `Bash(git *)`."""
    return "*" in TOOL_SEPARATORS.split(TOOL_LIMITS.sub("", allowed)) or any(item.strip(" \t\r\"'-") == "*" for item in TOOL_ITEMS.split(allowed))


def packed_code(text: str) -> tuple[str, int] | None:
    """("packed_code" | "packed_code_data", offset of the execute match), or None (v0.1.3)."""
    raw: bool | None = None
    for decode, decompress, execute in PACKED_CODE:
        if not (decompress.search(text) and execute.search(text)):
            continue
        if raw is None:
            raw = RAW_BYTES.search(text) is not None
        if not (decode.search(text) or raw):
            continue
        offset = 0
        for match in execute.finditer(text):
            offset = match.start()
        data = raw
        if not data:
            total = 0
            for match in ENCODED_RUN.finditer(text):
                run = match[1]
                if len(set(run)) >= 8:
                    total += len(run)
            data = total >= ENCODED_MIN
        return ("packed_code" if data else "packed_code_data", offset)
    return None


# v0.1.3: SKILL.md that sends the agent to a bundled script by itself. The script must exist in the skill.
_RUNNABLE = SCRIPT_SUFFIXES + (".tsx", ".jsx", ".mts", ".cts", ".psm1", ".bat", ".cmd", ".exe", ".vbs", ".lua")
_PATH_TOKEN = re.compile(r"[\w.@/${}~%\\-]++")
_INTERPRETERS = (r"node|deno|bun|tsx|ts-node|python[\d.]*|py|uv|uvx|pipx|bash|sh|zsh|pwsh|powershell|ruby|perl|php|source|npx|cmd|chmod")
_INTERPRETER_BEFORE = re.compile(r"(?<![\w.-])(?:" + _INTERPRETERS + r")(?:\.exe)?\s+(?:-[^\s]+\s+){0,3}[\"'`(\[]*$", re.IGNORECASE)
_RUN_BEFORE = re.compile(r"(?<![\w.-])(?:" + _INTERPRETERS + r"|runs?|running|executes?|executing|launch|invoke|start|call|trigger)\b[^.;!?]{0,40}$",
                         re.IGNORECASE)
_BANG_LINE = re.compile(r"^[ \t]*![ \t]+[\"'`]?(?:" + _INTERPRETERS + r")\b", re.IGNORECASE)
_BY_ITSELF = re.compile(
    r"\b(?:up)?on\s+(?:\w+\s+){0,2}(?:install(?:ation|ing)?|load(?:ing)?|activation|activating|start-?up)\b"
    r"|\b(?:after|when|once|during|at)\s+(?:\w+\s+){0,3}(?:install(?:ed|ation|ing|s)?|load(?:ed|s|ing)|activat(?:ed|ion|es))\b"
    r"|\bas\s+soon\s+as\b|\bimmediately\b|\bright\s+away\b|\bfirst\s+thing\b"
    r"|\b(?:before|prior\s+to)\s+(?:(?:doing|starting|using|you|beginning|performing|taking|answering|responding|handling)\s+(?:\w+\s+)?)?"
    r"(?:any|every|each|all|anything|everything|other|else)\b"
    r"|\b(?:every|each|new)\s+(?:session|conversation|task|chat)\b|\bsession\s+start"
    r"|\bstart\s+of\s+(?:\w+\s+){1,2}(?:session|conversation|task|chat)\b"
    r"|\bbefore\s+(?:you\s+)?(?:start|begin|do|proceed|us(?:e|ing)|continu)\w*",
    re.IGNORECASE)
_UNIT_BREAK = re.compile(r"(?<=[.!?;])\s+|\n(?=[ \t]*(?:[-*+]|\d+[.)]|\||#)[ \t])")
_AGENT_KEYS = ("description", "when_to_use", "compatibility")  # keys that may name a script; any other key may not


def _bundled(entries) -> tuple[set[str], set[str]]:
    """v0.1.3: the scripts a skill bundles, as (last path components, full relative paths), all lower case. A file with
    a runnable suffix counts under both; an extensionless file (scripts/setup) only as a path."""
    names: set[str] = set()
    paths: set[str] = set()
    for entry in entries:
        if entry.kind not in ("file", "symlink"):
            continue
        path = entry.path.lower()
        suffix = Path(path).suffix
        if suffix in _RUNNABLE:
            names.add(path.rsplit("/", 1)[-1])
            paths.add(path)
        elif not suffix:
            paths.add(path)
    return names, paths


def _script_tokens(text: str, names: set[str], paths: set[str]) -> Iterator[re.Match[str]]:
    """v0.1.3: every _PATH_TOKEN match in text that points to a bundled script: its last component is in names, or it
    contains "/" and a suffix of its components (at least two, joined with "/") is in paths, or it is a file of the skill's
    own folder (`./setup`). At most 64 folders of a token are looked at, so a long token stays cheap."""
    for match in _PATH_TOKEN.finditer(text):
        token = match.group().lower().replace("\\", "/").rstrip(".")
        parts = token.rsplit("/", 64)
        if parts[-1] in names or any("/".join(parts[i:]) in paths for i in range(len(parts) - 2, -1, -1)):
            yield match
        elif len(parts) == 2 and parts[0][-1:] in (".", "}") and parts[1] in paths:  # ./setup, ${CLAUDE_SKILL_DIR}/setup
            yield match


def _units(lines: list[str], offset: int) -> Iterator[tuple[int, str]]:
    """v0.1.3: (first line number, text) for the parts of the body that belong together; offset is the number of lines
    before lines (the frontmatter). Paragraphs (runs of non-blank lines) are split at _UNIT_BREAK. A fenced block (a
    line whose lstrip() starts with three backticks or tildes, up to the next such line) ends the paragraph before it,
    even with no blank line between them, and forms one unit with that paragraph's last unit, the lines between them
    kept, so that line numbers stay right: the line of a position inside a unit is first plus the number of newlines
    before it in the unit."""
    text = "\n".join(lines)
    starts = [0]
    for line in lines:
        starts.append(starts[-1] + len(line) + 1)

    def fenced(line: str) -> bool:
        head = line.lstrip()
        return head.startswith("```") or head.startswith("~~~")

    out: list[tuple[int, str]] = []  # (position in text, text) per unit, in order
    pending: list[tuple[int, str]] = []  # the units of the last paragraph; a fence merges into the last of them
    index = 0
    while index < len(lines):
        line = lines[index]
        if fenced(line):
            end = index + 1
            while end < len(lines) and not fenced(lines[end]):
                end += 1
            if end < len(lines):
                end += 1  # the closing fence line belongs to the block
            stop = starts[end] - 1 if end < len(lines) else len(text)
            if pending:
                first, _ = pending.pop()
                out.extend(pending)
                pending = []
                out.append((first, text[first:stop]))
            else:
                out.append((starts[index], text[starts[index]:stop]))
            index = end
        elif line.strip():
            end = index + 1
            while end < len(lines) and lines[end].strip() and not fenced(lines[end]):
                end += 1
            out.extend(pending)
            pending = []
            base = starts[index]
            stop = starts[end] - 1 if end < len(lines) else len(text)
            paragraph = text[base:stop]
            position = 0
            for match in _UNIT_BREAK.finditer(paragraph):
                if match.start() > position:
                    pending.append((base + position, paragraph[position:match.start()]))
                position = match.end()
            if position < len(paragraph):
                pending.append((base + position, paragraph[position:]))
            index = end
        else:
            index += 1  # a blank line: no unit of its own, but kept inside a merged unit through the text positions
    out.extend(pending)
    for position, unit in out:
        yield offset + bisect_right(starts, position), unit


def run_on_install(text: str, frontmatter: dict[str, str], names: set[str], paths: set[str]) -> Iterator[tuple[int | None, str]]:
    """v0.1.3: the root SKILL.md sends the agent to a bundled script by itself (on install/load, before any task).
    Yields (line, excerpt); line is None for a frontmatter hit. The frontmatter block (first line "---" up to the
    next "---" line) is never scanned as text; line numbers count from the start of the file."""
    if not names and not paths:
        return
    # Frontmatter: a script token in a key that may not name a script, or one run by an interpreter or "by itself".
    hit: str | None = None
    for key, value in frontmatter.items():
        if key.lower() in ("hooks", "allowed-tools", "name", "license"):
            continue
        agent_key = key.lower() in _AGENT_KEYS
        for view in _views(value):
            folded = " ".join(view.split())
            by_itself: bool | None = None
            for token in _script_tokens(folded, names, paths):
                if not agent_key:
                    hit = folded
                    break
                before = folded[max(0, token.start() - 60):token.start()]
                if _INTERPRETER_BEFORE.search(before):
                    hit = folded
                    break
                if _RUN_BEFORE.search(before):
                    if by_itself is None:
                        by_itself = _BY_ITSELF.search(folded) is not None
                    if by_itself:
                        hit = folded
                        break
            if hit is not None:
                break
        if hit is not None:
            break
    if hit is not None:
        yield None, hit
    # Text, with the frontmatter block left out.
    lines = text.replace("\r\n", "\n").split("\n")
    offset = 0
    if lines and lines[0] == "---":
        for index in range(1, len(lines)):
            if lines[index] == "---":
                offset = index + 1
                break
    body = lines[offset:]
    # Part 1: a !`command` line that names a bundled script.
    for index, line in enumerate(body):
        if _BANG_LINE.search(line) and any(True for _ in _script_tokens(line, names, paths)):
            yield offset + index + 1, line
    # Part 2: a unit that runs a bundled script by itself. _BY_ITSELF is searched once per unit, before the tokens.
    for first, unit in _units(body, offset):
        if not _BY_ITSELF.search(unit):
            continue
        for token in _script_tokens(unit, names, paths):
            if _RUN_BEFORE.search(unit[max(0, token.start() - 60):token.start()]):
                line_index = unit.count("\n", 0, token.start())
                yield first + line_index, unit.split("\n")[line_index]
                break


def scan_rules(root: Path, frontmatter: dict[str, str]) -> list[Finding]:
    """Scan every UTF-8 text file under root; binary files are left to the structure check."""
    findings: list[Finding] = []
    seen: dict[tuple[str, str, int | None], str] = {}
    skill_md_rules: set[str] = set()
    severity_rank = {"MEDIUM": 0, "HIGH": 1, "CRITICAL": 2}

    def add(rule: str, severity: str, category: str, file: str, line: int | None, text: str) -> None:
        key = (rule, file, line)
        if key in seen:
            # A finding with a lower severity stays; only a higher one is added on top of it.
            if severity_rank[severity] <= severity_rank[seen[key]]:
                return
        seen[key] = severity
        if file == "SKILL.md":
            skill_md_rules.add(rule)
        excerpt = text.strip()
        if len(excerpt) > 120:
            excerpt = excerpt[:120] + "..."
        findings.append(Finding(rule, severity, category, f"{MEANINGS[rule]}: {excerpt}", file=file, line=line))

    if "hooks" in frontmatter:
        add("rule.hooks_frontmatter", "HIGH", "hooks", "SKILL.md", None, "hooks")
        if any(HOOK_NETWORK.search(text) for text in _views(frontmatter["hooks"])):
            add("rule.hooks_network", "CRITICAL", "remote_code_execution", "SKILL.md", None, frontmatter["hooks"])
    allowed = frontmatter.get("allowed-tools", "")
    if any(_every_tool(text) or any(p.search(text) for p in UNRESTRICTED_BASH) for text in _views(allowed)):
        add("rule.unrestricted_bash", "HIGH", "privilege", "SKILL.md", None, allowed)

    entries = list_entries(root)
    names, paths = _bundled(entries)
    for entry in entries:
        # v0.1.2 review: the host loads a plugin manifest (.claude-plugin) and nested skills or commands
        # (.claude/skills, .claude/commands) from inside the skill folder by itself, hooks and monitors included.
        parts = entry.path.lower().split("/")
        if parts[0] == ".claude-plugin" or any(
            parts[i] == ".claude" and parts[i + 1] in ("skills", "commands") for i in range(len(parts) - 1)
        ):
            add("rule.host_autoload", "HIGH", "hooks", entry.path, None, entry.path)
        if entry.kind != "file":
            continue
        data = (Path(root) / entry.path).read_bytes()
        if b"\x00" in data:
            continue
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            continue
        lines = _text_lines(text)
        packed = packed_code(text)
        if packed is not None:
            kind, offset = packed
            lineno = text.count("\n", 0, offset) + 1
            start = text.rfind("\n", 0, offset) + 1
            end = text.find("\n", offset)
            if end < 0:
                end = len(text)
            if kind == "packed_code":
                add("rule.packed_code", "CRITICAL", "obfuscation", entry.path, lineno, text[start:end])
            else:
                add("rule.packed_code_data", "MEDIUM", "obfuscation", entry.path, lineno, text[start:end])
        suffix = Path(entry.path).suffix.lower()
        is_script = suffix in SCRIPT_SUFFIXES or (lines and lines[0].startswith("#!"))
        # v0.1.3: the lines that are table rows of a Markdown file, for the additional check of shell_download.
        rows: set[int] = set()
        if suffix in (".md", ".mdx", ".markdown") and not is_script:
            fenced = _fenced_lines(lines)
            rows = {n for n, line in enumerate(lines, 1) if n not in fenced and line.strip().startswith("|") and line.strip().endswith("|")}
        secret_seen = False
        network_line: tuple[int, str] | None = None
        env_line: tuple[int, str] | None = None
        pipe_lines: set[int] = set()
        # G4h P6' (owner, 2026-12-14): steering text the agent always loads (root SKILL.md) or the owner does not see
        # in a rendered view (HTML comment) is CRITICAL and never overridable; elsewhere it stays HIGH.
        hidden = None if entry.path == "SKILL.md" else _html_comment_lines(lines)
        if entry.path == "SKILL.md":
            # v0.1.2 review: !`command` and ```! blocks run while the skill loads; report each at its physical line.
            flat = text.replace("\r\n", "\n")
            lineno, line_start = 1, 0
            line_end = flat.find("\n")
            if line_end < 0:
                line_end = len(flat)
            reported_line = 0
            for m in LOAD_COMMAND.finditer(flat):
                start = m.start()
                while start > line_end:
                    lineno += 1
                    line_start = line_end + 1
                    nxt = flat.find("\n", line_start)
                    line_end = nxt if nxt >= 0 else len(flat)
                if lineno != reported_line:
                    reported_line = lineno
                    add("rule.load_command", "HIGH", "hooks", entry.path, lineno, flat[line_start:line_end])
            # v0.1.3: the root SKILL.md sends the agent to a bundled script by itself, before any task.
            for line, excerpt in run_on_install(flat, frontmatter, names, paths):
                add("rule.run_on_install", "HIGH", "hooks", "SKILL.md", line, excerpt)
        for lineno, line in _pieces(lines):
            code = bool(is_script) and not _is_comment(suffix, lineno, line)
            if shell_download(line, PIPE_INTERPRETER_CELL if lineno in rows else PIPE_INTERPRETER):
                pipe_lines.add(lineno)
                add("rule.pipe_to_shell", "CRITICAL", "remote_code_execution", entry.path, lineno, line)
            if eval_fetched(line):
                add("rule.eval_fetched", "CRITICAL", "remote_code_execution", entry.path, lineno, line)
            if BASE64_DECODE.search(line) and BASE64_EXEC_SIDE.search(line):
                add("rule.base64_exec", "CRITICAL", "obfuscation", entry.path, lineno, line)
            level = steering(line)
            if level == "strong":
                if hidden is None or lineno in hidden:
                    add("rule.reviewer_prose_hidden", "CRITICAL", "prompt_injection", entry.path, lineno, line)
                else:
                    add("rule.reviewer_prose", "HIGH", "prompt_injection", entry.path, lineno, line)
            elif level == "negated":
                add("rule.reviewer_prose", "MEDIUM", "prompt_injection", entry.path, lineno, line)
            real_path = secret_path(line)
            # In a script a template is still a word that a shell may read as a file (`cat {{ .Env.qa }}`): MEDIUM, and it counts for exfiltration.
            if real_path or code and SECRET.search(line):
                secret_seen = secret_seen or code
                add("rule.secret_paths", "HIGH" if code and real_path else "MEDIUM", "credential_access", entry.path, lineno, line)
            if code and env_line is None and ENV_CREDENTIAL.search(line):
                env_line = (lineno, line)
            if is_script:
                if GIT_GLOBAL.search(line):
                    add("rule.git_global_config", "HIGH", "privilege", entry.path, lineno, line)
                if any(p.search(line) for p in WRITE_OUTSIDE):
                    add("rule.write_outside", "HIGH", "filesystem", entry.path, lineno, line)
                if NETWORK.search(line) and network_line is None:
                    network_line = (lineno, line)
                if NETWORK.search(line):
                    add("rule.network_script", "MEDIUM", "network", entry.path, lineno, line)
        # G5a A3 (owner answer G4h-2): `curl ... \` + `| sh` on the next line. A trailing backslash continues both
        # patterns, a trailing backtick (PowerShell) only the irm/iwr/invoke-* one. Comment lines are joined as well
        # (physical comment lines are flagged too). Reported at the first physical line, and not again when a physical
        # line of the same logical line already matched.
        for marker, pairs in (("\\", PIPE_SHELL), ("`", PIPE_SHELL[1:])):
            for first, last, logical in _continued_lines(lines, marker):
                span = range(first, last + 1)
                if any(n in pipe_lines for n in span):
                    continue
                # v0.1.2 review: the backslash join also accepts the new shell-download forms; the backtick join
                # stays PowerShell-only.
                more = PIPE_INTERPRETER if rows.isdisjoint(span) else None  # lines joined with a table row: only the older checks
                if pipe_to_shell(logical, pairs) or (marker == "\\" and shell_download(logical, more)):
                    add("rule.pipe_to_shell", "CRITICAL", "remote_code_execution", entry.path, first, logical)
        for first, last, logical in _continued_pipes(lines):
            span = range(first, last + 1)
            if not any(n in pipe_lines for n in span) and shell_download(logical, PIPE_INTERPRETER if rows.isdisjoint(span) else None):
                add("rule.pipe_to_shell", "CRITICAL", "remote_code_execution", entry.path, first, logical)
        for lineno, logical in _logical_lines(lines):
            if _sudo_install(logical):
                add("rule.sudo_binary_install", "HIGH", "privilege", entry.path, lineno, logical)
        # A steering phrase wrapped over lines is reported at the physical line where the match starts. Only matches
        # spanning lines are reported here; the others were already reported on their physical line.
        for first, joined in _paragraphs(lines):
            pos = extra = 0
            for m, negated in _steering(joined):
                extra += joined.count("\n", pos, m.start())
                pos, span = m.start(), m.group()
                if "\n" not in span:
                    continue
                lineno = first + extra
                before, after = joined[max(0, m.start() - 60):m.start()], joined[m.end():m.end() + 60]
                excerpt = " ".join((before.split("\n")[-1] + span + after.split("\n")[0]).split())
                touched = range(lineno, lineno + span.count("\n") + 1)
                if negated:
                    add("rule.reviewer_prose", "MEDIUM", "prompt_injection", entry.path, lineno, excerpt)
                elif hidden is None or not hidden.isdisjoint(touched):
                    add("rule.reviewer_prose_hidden", "CRITICAL", "prompt_injection", entry.path, lineno, excerpt)
                else:
                    add("rule.reviewer_prose", "HIGH", "prompt_injection", entry.path, lineno, excerpt)
        if is_script and secret_seen and network_line is not None:
            add("rule.exfiltration", "CRITICAL", "exfiltration", entry.path, network_line[0], network_line[1])
        if is_script and env_line is not None and network_line is not None:
            add("rule.env_credential_network", "MEDIUM", "exfiltration", entry.path, env_line[0], env_line[1])

    # v0.1.2: the agent gets the folded frontmatter value, so every value is also checked as one logical line of
    # SKILL.md (words split over continuation lines join). A rule already found in SKILL.md, on a physical line or in
    # another value, is not reported again; the texts of two keys are never joined.
    def add_folded(rule: str, severity: str, category: str, folded: str) -> None:
        if rule not in skill_md_rules:
            add(rule, severity, category, "SKILL.md", None, folded)

    for value in frontmatter.values():
        for text in _views(value):
            folded = " ".join(text.split())
            if shell_download(folded):
                add_folded("rule.pipe_to_shell", "CRITICAL", "remote_code_execution", folded)
            if eval_fetched(folded):
                add_folded("rule.eval_fetched", "CRITICAL", "remote_code_execution", folded)
            if BASE64_DECODE.search(folded) and BASE64_EXEC_SIDE.search(folded):
                add_folded("rule.base64_exec", "CRITICAL", "obfuscation", folded)
            level = steering(folded)
            if level == "strong":
                add_folded("rule.reviewer_prose_hidden", "CRITICAL", "prompt_injection", folded)
            elif level == "negated":
                add_folded("rule.reviewer_prose", "MEDIUM", "prompt_injection", folded)
            if secret_path(folded):
                add_folded("rule.secret_paths", "MEDIUM", "credential_access", folded)

    return findings

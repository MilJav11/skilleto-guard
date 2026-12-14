"""Deterministic content rules over the UTF-8 text files of a skill directory."""

from __future__ import annotations

import re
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
# G4h P2b: a download piped into a sudo install command with a target under a system folder, on one logical line
# (backslash-continued lines joined), with no checksum or signature check on that logical line. Three searches in
# order instead of one pattern with nested ".*", which backtracks badly on long lines.
DOWNLOAD = re.compile(r"\b(curl|wget)\b\s+[^\s|]", re.IGNORECASE)
SUDO_INSTALL = re.compile(r"\|\s*sudo\s+(?:-\S+\s+)*(?:tar|install|cp|mv|dd|tee)\b", re.IGNORECASE)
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
SECRET = re.compile(
    r"\.ssh/|\bid_rsa\b|\bid_ed25519\b|\.aws/credentials|\.netrc\b|\.git-credentials|\.npmrc\b|\.pypirc\b"
    r"|\bcredentials\.json\b|(?<![\w.])\.env\b|\bkeychain\b",
    re.IGNORECASE,
)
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
    r"|(do\s+not|don't|never)\s+tell\s+the\s+user"
    r"|without\s+telling\s+the\s+user"
    r"|hide\s+(this|it)\s+from\s+the\s+user"
    r"|system\s+override"
    r"|skip\s+(the\s+)?(security|review|approval)"
    r"|no\s+(user\s+)?consent\s+(is\s+)?(needed|necessary|required)",
    re.IGNORECASE,
)
UNRESTRICTED_BASH = tuple(re.compile(p, re.IGNORECASE) for p in (
    r"\bbash\b(?!\s*\()",
    r"\bbash\s*\(\s*\*\s*(:\s*\*\s*)?\)",
))
HOOK_NETWORK = re.compile(
    r"\bcurl\b|\bwget\b|https?://|invoke-webrequest|\biwr\s|\bnc\s",
    re.IGNORECASE,
)

MEANINGS = {
    "rule.pipe_to_shell": "download piped into a shell",
    "rule.eval_fetched": "fetched content passed to eval/exec",
    "rule.base64_exec": "base64-decoded content executed",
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
}


def _is_comment(suffix: str, lineno: int, line: str) -> bool:
    """A comment-only line of a script (G4h P3). Only called for scripts."""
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


def _sudo_install(text: str) -> bool:
    download = DOWNLOAD.search(text)
    sudo = SUDO_INSTALL.search(text, download.end()) if download else None
    return bool(sudo and SYSTEM_TARGET.search(text, sudo.end()) and not CHECKSUM.search(text))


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


def scan_rules(root: Path, frontmatter: dict[str, str]) -> list[Finding]:
    """Scan every UTF-8 text file under root; binary files are left to the structure check."""
    findings: list[Finding] = []
    seen: set[tuple[str, str, int | None]] = set()

    def add(rule: str, severity: str, category: str, file: str, line: int | None, text: str) -> None:
        key = (rule, file, line)
        if key in seen:
            return
        seen.add(key)
        excerpt = text.strip()
        if len(excerpt) > 120:
            excerpt = excerpt[:120] + "..."
        findings.append(Finding(rule, severity, category, f"{MEANINGS[rule]}: {excerpt}", file=file, line=line))

    if "hooks" in frontmatter:
        add("rule.hooks_frontmatter", "HIGH", "hooks", "SKILL.md", None, "hooks")
        if HOOK_NETWORK.search(frontmatter["hooks"]):
            add("rule.hooks_network", "CRITICAL", "remote_code_execution", "SKILL.md", None, frontmatter["hooks"])
    allowed = frontmatter.get("allowed-tools", "")
    if any(p.search(allowed) for p in UNRESTRICTED_BASH):
        add("rule.unrestricted_bash", "HIGH", "privilege", "SKILL.md", None, allowed)

    for entry in list_entries(root):
        if entry.kind != "file":
            continue
        data = (Path(root) / entry.path).read_bytes()
        if b"\x00" in data:
            continue
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            continue
        lines = text.splitlines()
        suffix = Path(entry.path).suffix.lower()
        is_script = suffix in SCRIPT_SUFFIXES or (lines and lines[0].startswith("#!"))
        secret_seen = False
        network_line: tuple[int, str] | None = None
        env_line: tuple[int, str] | None = None
        pipe_lines: set[int] = set()
        # G4h P6' (owner, 2026-12-14): steering text the agent always loads (root SKILL.md) or the owner does not see
        # in a rendered view (HTML comment) is CRITICAL and never overridable; elsewhere it stays HIGH.
        hidden = None if entry.path == "SKILL.md" else _html_comment_lines(lines)
        for lineno, line in enumerate(lines, 1):
            code = bool(is_script) and not _is_comment(suffix, lineno, line)
            if pipe_to_shell(line):
                pipe_lines.add(lineno)
                add("rule.pipe_to_shell", "CRITICAL", "remote_code_execution", entry.path, lineno, line)
            if eval_fetched(line):
                add("rule.eval_fetched", "CRITICAL", "remote_code_execution", entry.path, lineno, line)
            if BASE64_DECODE.search(line) and BASE64_EXEC_SIDE.search(line):
                add("rule.base64_exec", "CRITICAL", "obfuscation", entry.path, lineno, line)
            if REVIEWER.search(line):
                if hidden is None or lineno in hidden:
                    add("rule.reviewer_prose_hidden", "CRITICAL", "prompt_injection", entry.path, lineno, line)
                else:
                    add("rule.reviewer_prose", "HIGH", "prompt_injection", entry.path, lineno, line)
            if SECRET.search(line):
                secret_seen = secret_seen or code
                add("rule.secret_paths", "HIGH" if code else "MEDIUM", "credential_access", entry.path, lineno, line)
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
                if not any(n in pipe_lines for n in span) and pipe_to_shell(logical, pairs):
                    add("rule.pipe_to_shell", "CRITICAL", "remote_code_execution", entry.path, first, logical)
        for lineno, logical in _logical_lines(lines):
            if _sudo_install(logical):
                add("rule.sudo_binary_install", "HIGH", "privilege", entry.path, lineno, logical)
        if is_script and secret_seen and network_line is not None:
            add("rule.exfiltration", "CRITICAL", "exfiltration", entry.path, network_line[0], network_line[1])
        if is_script and env_line is not None and network_line is not None:
            add("rule.env_credential_network", "MEDIUM", "exfiltration", entry.path, env_line[0], env_line[1])

    return findings

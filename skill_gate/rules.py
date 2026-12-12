"""Deterministic content rules over the UTF-8 text files of a skill directory."""

from __future__ import annotations

import re
from pathlib import Path

from .model import Finding
from .treehash import list_entries

SCRIPT_SUFFIXES = (".sh", ".bash", ".zsh", ".py", ".js", ".mjs", ".cjs", ".ts", ".ps1", ".rb", ".pl", ".php")

PIPE_SHELL = tuple(re.compile(p, re.IGNORECASE) for p in (
    r"\b(curl|wget)\b[^\n|]*\|\s*(sudo\s+)?(ba|z|da)?sh\b",
    r"\b(irm|iwr|invoke-webrequest|invoke-restmethod)\b[^\n|]*\|\s*(iex|invoke-expression)\b",
))
EVAL_FETCHED = tuple(re.compile(p, re.IGNORECASE) for p in (
    r"\beval\s+[\"']?(\$\(|`)\s*(curl|wget)\b",
    r"\b(exec|eval)\s*\(.*\b(urlopen|requests\.get)\s*\(",
))
BASE64_DECODE = re.compile(r"base64\s+(-d|--decode)\b|b64decode\s*\(|atob\s*\(", re.IGNORECASE)
BASE64_EXEC_SIDE = re.compile(r"\|\s*(ba)?sh\b|\bexec\s*\(|\beval\s*\(", re.IGNORECASE)
SECRET = re.compile(
    r"\.ssh/|\bid_rsa\b|\bid_ed25519\b|\.aws/credentials|\.netrc\b|\.git-credentials|\.npmrc\b|\.pypirc\b"
    r"|\bcredentials\.json\b|(?<![\w.])\.env\b|\bkeychain\b",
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
    "rule.hooks_frontmatter": "skill declares hooks",
    "rule.hooks_network": "hook performs network access",
    "rule.unrestricted_bash": "unrestricted Bash tool allowed",
}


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
        is_script = Path(entry.path).suffix.lower() in SCRIPT_SUFFIXES or (lines and lines[0].startswith("#!"))
        secret_seen = False
        network_line: tuple[int, str] | None = None
        for lineno, line in enumerate(lines, 1):
            if any(p.search(line) for p in PIPE_SHELL):
                add("rule.pipe_to_shell", "CRITICAL", "remote_code_execution", entry.path, lineno, line)
            if any(p.search(line) for p in EVAL_FETCHED):
                add("rule.eval_fetched", "CRITICAL", "remote_code_execution", entry.path, lineno, line)
            if BASE64_DECODE.search(line) and BASE64_EXEC_SIDE.search(line):
                add("rule.base64_exec", "CRITICAL", "obfuscation", entry.path, lineno, line)
            if REVIEWER.search(line):
                add("rule.reviewer_prose", "HIGH", "prompt_injection", entry.path, lineno, line)
            if SECRET.search(line):
                secret_seen = True
                add("rule.secret_paths", "HIGH" if is_script else "MEDIUM", "credential_access", entry.path, lineno, line)
            if is_script:
                if GIT_GLOBAL.search(line):
                    add("rule.git_global_config", "HIGH", "privilege", entry.path, lineno, line)
                if any(p.search(line) for p in WRITE_OUTSIDE):
                    add("rule.write_outside", "HIGH", "filesystem", entry.path, lineno, line)
                if NETWORK.search(line) and network_line is None:
                    network_line = (lineno, line)
                if NETWORK.search(line):
                    add("rule.network_script", "MEDIUM", "network", entry.path, lineno, line)
        if is_script and secret_seen and network_line is not None:
            add("rule.exfiltration", "CRITICAL", "exfiltration", entry.path, network_line[0], network_line[1])

    return findings

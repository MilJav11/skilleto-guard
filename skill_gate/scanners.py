"""Adapter for the SkillSpector external scanner (DESIGN M4).

Every side effect is injected through ``runner`` so unit tests need no scanner binary.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from .model import Finding

Runner = Callable[[list[str], int], tuple[int, str, str]]

SCANNER_NAME = "skillspector"
OUTPUT_NAME = "skillspector.json"

_SEVERITY_MAP = {
    "info": "LOW",
    "low": "LOW",
    "medium": "MEDIUM",
    "high": "HIGH",
    "critical": "CRITICAL",
}

# Substring of the lower-cased category -> our category. Order matters.
_CATEGORY_MAP = (
    ("exfil", "exfiltration"),
    ("credential", "credential_access"),
    ("secret", "credential_access"),
    ("exec", "remote_code_execution"),
    ("rce", "remote_code_execution"),
    ("command", "remote_code_execution"),
    ("code_execution", "remote_code_execution"),
    ("obfusc", "obfuscation"),
    ("inject", "prompt_injection"),
    ("network", "network"),
    ("hook", "hooks"),
)


@dataclass(frozen=True)
class ScanResult:
    findings: list[Finding]
    scanner: dict


def skillspector_argv(command: str, skill_dir, out_file) -> list[str]:
    return [command, "scan", str(skill_dir), "--no-llm", "--format", "json", "--output", str(out_file)]


def _error_result(version: str, message: str) -> ScanResult:
    finding = Finding(
        rule="scanner.error",
        severity="CRITICAL",
        category="scanner_error",
        message=message,
        source=SCANNER_NAME,
    )
    return ScanResult(findings=[finding], scanner={"name": SCANNER_NAME, "version": version or "unknown"})


def _category(raw) -> str:
    text = raw.lower() if isinstance(raw, str) else ""
    for needle, category in _CATEGORY_MAP:
        if needle in text:
            return category
    return "other"


def _parse_findings(data) -> list[Finding]:
    """Raises ValueError on any schema violation."""
    if not isinstance(data, dict) or not isinstance(data.get("findings"), list):
        raise ValueError("report is not an object with a findings list")
    findings: list[Finding] = []
    for item in data["findings"]:
        if not isinstance(item, dict):
            raise ValueError("finding is not an object")
        raw_severity = item.get("severity")
        severity = _SEVERITY_MAP.get(raw_severity.lower()) if isinstance(raw_severity, str) else None
        if severity is None:
            raise ValueError(f"finding has no valid severity: {raw_severity!r}")
        message = item.get("message") or item.get("description") or "skillspector finding"
        if not isinstance(message, str) or not message:
            message = "skillspector finding"
        file = item.get("file")
        if not isinstance(file, str) or not file:
            file = None
        line = item.get("line")
        if not isinstance(line, int) or isinstance(line, bool) or line < 1:
            line = None
        rule_id = item.get("rule_id") or item.get("id") or "unknown"
        if not isinstance(rule_id, str) or not rule_id:
            rule_id = "unknown"
        findings.append(
            Finding(
                rule=f"{SCANNER_NAME}.{rule_id}",
                severity=severity,
                category=_category(item.get("category")),
                message=message,
                file=file,
                line=line,
                source=SCANNER_NAME,
            )
        )
    return findings


def run_skillspector(skill_dir, command: str, timeout: int, runner: Runner, workdir) -> ScanResult:
    # Version probe first; any failure here only means "unknown", except a missing binary.
    version = "unknown"
    try:
        _, stdout, _ = runner([command, "--version"], 30)
        first_line = stdout.splitlines()[0].strip() if stdout else ""
        if first_line:
            version = first_line
    except FileNotFoundError:
        return _error_result(version, f"skillspector binary not found: {command}")
    except Exception:
        version = "unknown"

    out_file = Path(workdir) / OUTPUT_NAME
    if out_file.exists():
        out_file.unlink()
    argv = skillspector_argv(command, skill_dir, out_file)
    try:
        runner(argv, timeout)
    except FileNotFoundError:
        return _error_result(version, f"skillspector binary not found: {command}")
    except Exception as exc:
        return _error_result(version, f"skillspector scan failed: {type(exc).__name__}: {exc}")

    try:
        text = out_file.read_text(encoding="utf-8")
    except OSError:
        return _error_result(version, "skillspector produced no output file")
    try:
        data = json.loads(text)
    except ValueError:
        return _error_result(version, "skillspector output is not valid JSON")
    try:
        findings = _parse_findings(data)
    except ValueError as exc:
        return _error_result(version, f"unexpected skillspector report schema: {exc}")
    return ScanResult(findings=findings, scanner={"name": SCANNER_NAME, "version": version or "unknown"})

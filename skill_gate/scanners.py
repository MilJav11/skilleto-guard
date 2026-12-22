"""Adapter for the SkillSpector external scanner (G4 M12a, report schema v2.13.9).

Every side effect is injected through ``runner`` and ``identify`` so unit tests
need no scanner binary and no installation metadata.

G4d R1: a scan that is partial only for allowlisted ledger reasons (see
PARTIAL_ALLOWED_REASONS) becomes a scanner.partial REVIEW finding, not a scanner error.

G4h P1c: `referenced_uninspected` is allowed like the R1 reasons only when
every scope exclusion is `binary_content` on a verified passive asset (callback from structure.py's asset set).
"""

from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import dataclass, replace
from pathlib import Path

from .model import Finding
from .policy import OBFUSCATED_TEXT_RULE
from .scanner_map import map_rule
from .scanner_pin import check_pin, version_from_output

Runner = Callable[[list[str], int], tuple[int, str, str]]
Identify = Callable[[str], dict]

SCANNER_NAME = "skillspector"
OUTPUT_NAME = "skillspector.json"

_SEVERITY_MAP = {
    "info": "LOW",
    "low": "LOW",
    "medium": "MEDIUM",
    "high": "HIGH",
    "critical": "CRITICAL",
}

# G4d R1 (owner decision): ledger reasons that make a partial scan harmless enough for REVIEW instead of scanner.error.
# G4h P5 (owner, 2026-12-14): reference_unresolved (a reference matched several bundled files, which are all scanned).
PARTIAL_ALLOWED_REASONS = frozenset({"static_parse_limit", "reference_missing", "reference_unresolved"})

# G4h P1c (owner, 2026-12-14): allowed only when every scope exclusion is binary_content on a verified passive asset.
REFERENCED_UNINSPECTED = "referenced_uninspected"

# G4e E2 (owner decision): the reason code for a file SkillSpector could not finish obfuscated-text analysis on.
OBFUSCATED_REASON = "obfuscated_instruction_text"

OBFUSCATED_TEXT_MESSAGE = ("SkillSpector could not fully evaluate possible obfuscated instruction text in this file "
                           "(marker-removal or separator patterns); skill-gate's hidden-character check found nothing, "
                           "but it does not re-check that analysis: read the file before any override")


@dataclass(frozen=True)
class ScanResult:
    findings: list[Finding]
    scanner: dict


def skillspector_argv(command: str, skill_dir, out_file) -> list[str]:
    return [command, "scan", str(skill_dir), "--no-llm", "--format", "json", "--output", str(out_file)]


def _scanner_dict(version, identity: dict | None) -> dict:
    identity = identity if isinstance(identity, dict) else {}
    return {
        "name": SCANNER_NAME,
        "version": version or "unknown",
        "commit": identity.get("commit") or "unknown",
    }


def _finding(rule: str, severity: str, category: str, message: str, file=None, line=None) -> Finding:
    return Finding(rule=rule, severity=severity, category=category, message=message, file=file, line=line, source=SCANNER_NAME)


def _error_result(scanner: dict, message: str) -> ScanResult:
    return ScanResult(findings=[_finding("scanner.error", "CRITICAL", "scanner_error", message)], scanner=scanner)


def _unpinned_result(scanner: dict, message: str) -> ScanResult:
    return ScanResult(findings=[_finding("scanner.unpinned", "CRITICAL", "scanner_error", message)], scanner=scanner)


def _issue_finding(item: dict) -> Finding:
    rule_id = item["id"]
    severity = _SEVERITY_MAP[item["severity"].lower()]
    message = None
    for key in ("explanation", "finding"):
        value = item.get(key)
        if isinstance(value, str) and value:
            message = value
            break
    if message is None:
        message = "skillspector finding"
    file = None
    line = None
    location = item.get("location")
    if isinstance(location, dict):
        raw_file = location.get("file")
        if isinstance(raw_file, str) and raw_file:
            file = raw_file
        raw_line = location.get("start_line")
        if isinstance(raw_line, int) and not isinstance(raw_line, bool) and raw_line >= 1:
            line = raw_line
    return Finding(
        rule=f"{SCANNER_NAME}.{rule_id}",
        severity=severity,
        category=map_rule(rule_id),
        message=message,
        file=file,
        line=line,
        source=SCANNER_NAME,
    )


def _partial_reasons(completeness: dict) -> list[str]:
    """Distinct "<path>: <reason_code>" strings from ledger_exceptions, in report order."""
    reasons: list[str] = []
    ledger = completeness.get("ledger_exceptions")
    if isinstance(ledger, list):
        for entry in ledger:
            if not isinstance(entry, dict):
                continue
            path = entry.get("path")
            code = entry.get("reason_code")
            if isinstance(path, str) and path and isinstance(code, str) and code:
                reason = f"{path[:80]}: {code}"
                if reason not in reasons:
                    reasons.append(reason)
    return reasons


def _partial_suffix(reasons: list[str]) -> str:
    """The shared "<path>: <code>, ..." list: at most 5 reasons, then ", +N more"."""
    shown = reasons[:5]
    suffix = ", ".join(shown)
    omitted = len(reasons) - len(shown)
    if omitted > 0:
        suffix += f", +{omitted} more"
    return suffix


def _partial_message(reasons: list[str]) -> str:
    message = "unexpected skillspector report: analysis is not complete"
    if reasons:
        message += f"; partial: {_partial_suffix(reasons)}"
    # Review fix (Claude): reason codes are not cut, so cap the whole message (untrusted text from the scanned skill).
    return message[:400]


def _exclusions_are_assets(completeness, is_passive_asset) -> bool:
    """G4h P1c: True only if every scope exclusion is binary_content on a verified passive asset.

    Fails closed: no callback, no/malformed scope_exclusions, a non-binary_content reason, a missing
    path, a callback that does not return exactly True, or a callback that raises all mean False.
    """
    if is_passive_asset is None:
        return False
    if not isinstance(completeness, dict):
        return False
    exclusions = completeness.get("scope_exclusions")
    if not isinstance(exclusions, list) or not exclusions:
        return False
    for item in exclusions:
        if not isinstance(item, dict):
            return False
        if item.get("reason_code") != "binary_content":
            return False
        path = item.get("path")
        if not isinstance(path, str) or not path:
            return False
        try:
            if is_passive_asset(path) is not True:
                return False
        except Exception:
            return False
    return True


def _allowed_reasons(completeness, is_passive_asset) -> frozenset:
    """G4h P1c: the R1 allowlist plus referenced_uninspected when every scope exclusion is a verified passive asset."""
    if _exclusions_are_assets(completeness, is_passive_asset):
        return PARTIAL_ALLOWED_REASONS | {REFERENCED_UNINSPECTED}
    return PARTIAL_ALLOWED_REASONS


def _partial_is_allowed(completeness: dict, allowed: frozenset = PARTIAL_ALLOWED_REASONS) -> bool:
    """G4d R1: True only if every RAW ledger_exceptions entry is an allowlisted, non-fatal partial.

    Reads completeness.get("ledger_exceptions") directly (never the deduplicated _partial_reasons
    output) so a malformed entry fails closed instead of being dropped.
    """
    ledger = completeness.get("ledger_exceptions")
    if not isinstance(ledger, list) or not ledger:
        return False
    for entry in ledger:
        if not isinstance(entry, dict):
            return False
        code = entry.get("reason_code")
        if not isinstance(code, str) or code not in allowed:
            return False
        if entry.get("outcome") != "partial":
            return False
        if entry.get("fatal") is not False:
            return False
        path = entry.get("path")
        if not isinstance(path, str) or not path:
            return False
    return True


def _obfuscated_paths(completeness: dict, allowed: frozenset = PARTIAL_ALLOWED_REASONS) -> list[tuple[str, object]] | None:
    """G4e E2: (path, start_line) per distinct obfuscated_instruction_text entry, in report order.

    None unless the RAW ledger_exceptions is a non-empty list of dicts whose reason codes are all in
    allowed | {OBFUSCATED_REASON}, all outcome "partial", all fatal False, all with a non-empty
    path, and at least one entry has reason_code == OBFUSCATED_REASON. Like _partial_is_allowed, this fails
    closed on any malformed entry.
    """
    ledger = completeness.get("ledger_exceptions")
    if not isinstance(ledger, list) or not ledger:
        return None
    allowed = allowed | {OBFUSCATED_REASON}
    flagged: list[tuple[str, object]] = []
    seen: set[str] = set()
    for entry in ledger:
        if not isinstance(entry, dict):
            return None
        code = entry.get("reason_code")
        if not isinstance(code, str) or code not in allowed:
            return None
        if entry.get("outcome") != "partial":
            return None
        if entry.get("fatal") is not False:
            return None
        path = entry.get("path")
        if not isinstance(path, str) or not path:
            return None
        if code == OBFUSCATED_REASON and path not in seen:
            seen.add(path)
            flagged.append((path, entry.get("start_line")))
    if not flagged:
        return None
    return flagged


def _cap(finding: Finding) -> Finding:
    """A partial-scan issue shown to the owner but never able to decide the verdict."""
    return replace(
        finding,
        severity="LOW",
        message=f"partial scan, not counted, scanner severity {finding.severity}: {finding.message}",
    )


def _parse_report(data, pin: dict, allowed: frozenset = PARTIAL_ALLOWED_REASONS) -> tuple[list[Finding], str | None, list[str] | None, bool]:
    """Validates the v2.13.9 report. Returns (findings, version_mismatch_message, partial_reasons, partial_allowed).

    partial_reasons is a list of reason strings for a partial (is_complete false) report and None for a
    complete one; partial_allowed is True only for a partial report whose raw ledger is fully allowlisted
    (G4d R1, plus referenced_uninspected when allowed per G4h P1c), False otherwise. Raises ValueError on any schema violation.
    """
    if not isinstance(data, dict):
        raise ValueError("top level is not an object")
    if data.get("execution_successful") is not True:
        raise ValueError("execution_successful is not true")
    metadata = data.get("metadata")
    if not isinstance(metadata, dict) or metadata.get("llm_requested") is not False:
        raise ValueError("metadata is missing or an LLM was requested")
    version_mismatch = None
    report_version = metadata.get("skillspector_version")
    if report_version != pin["version"]:
        version_mismatch = f"report version {report_version} is not the pinned {pin['version']}"
    suppressed_count = data.get("suppressed_count")
    if not isinstance(suppressed_count, int) or isinstance(suppressed_count, bool) or suppressed_count != 0:
        raise ValueError("suppressed_count is not 0")
    if data.get("suppressed") != []:
        raise ValueError("suppressed is not empty")
    issues = data.get("issues")
    if not isinstance(issues, list):
        raise ValueError("issues is not a list")
    findings: list[Finding] = []
    for item in issues:
        if not isinstance(item, dict):
            raise ValueError("issue is not an object")
        rule_id = item.get("id")
        if not isinstance(rule_id, str) or not rule_id:
            raise ValueError("issue has no id")
        severity = item.get("severity")
        if not isinstance(severity, str) or severity.lower() not in _SEVERITY_MAP:
            raise ValueError(f"issue {rule_id} has no valid severity: {severity!r}")
        findings.append(_issue_finding(item))
    completeness = data.get("analysis_completeness")
    partial_reasons = None
    partial_allowed = False
    if not isinstance(completeness, dict) or completeness.get("is_complete") is not True:
        if isinstance(completeness, dict) and completeness.get("is_complete") is False:
            partial_reasons = _partial_reasons(completeness)
            partial_allowed = _partial_is_allowed(completeness, allowed)
        else:
            raise ValueError("analysis is not complete")
    return findings, version_mismatch, partial_reasons, partial_allowed


def run_skillspector(skill_dir, command: str, timeout: int, runner: Runner, workdir, pin: dict, identify: Identify,
                    hidden_text: Callable[[str], str | None] | None = None,
                    is_passive_asset: Callable[[str], bool] | None = None) -> ScanResult:
    # Review fix (Claude): identify first and run exactly the executable whose installation was checked, so the pin
    # cannot describe one binary while another one runs.
    identity = identify(command)
    executable = identity.get("executable") if isinstance(identity, dict) else None
    if not isinstance(executable, str) or not executable:
        return _unpinned_result(_scanner_dict(None, identity), check_pin(None, identity, pin))

    # Step 1: version probe. A missing binary is a scanner error; any other failure leaves the version unknown.
    version = None
    try:
        _, stdout, _ = runner([executable, "--version"], 30)
        version = version_from_output(stdout)
    except FileNotFoundError:
        return _error_result(_scanner_dict(version, identity), f"skillspector binary not found: {executable}")
    except Exception:
        version = None

    # Step 2: pin check; a mismatch blocks before any scan runs.
    scanner = _scanner_dict(version, identity)
    reason = check_pin(version, identity, pin)
    if reason:
        return _unpinned_result(scanner, reason)

    # Step 3: the scan itself.
    out_file = Path(workdir) / OUTPUT_NAME
    if out_file.exists():
        out_file.unlink()
    argv = skillspector_argv(executable, skill_dir, out_file)
    try:
        code, _, _ = runner(argv, timeout)
    except FileNotFoundError:
        return _error_result(scanner, f"skillspector binary not found: {command}")
    except Exception as exc:
        return _error_result(scanner, f"skillspector scan failed: {type(exc).__name__}: {exc}")
    if code not in (0, 1):
        return _error_result(scanner, f"skillspector exited with code {code}")

    # Step 4: parse and validate the report.
    try:
        text = out_file.read_text(encoding="utf-8")
    except OSError:
        return _error_result(scanner, "unexpected skillspector report: no output file")
    except UnicodeDecodeError:
        return _error_result(scanner, "unexpected skillspector report: output is not valid UTF-8")
    try:
        data = json.loads(text)
    except (ValueError, RecursionError):
        return _error_result(scanner, "unexpected skillspector report: output is not valid JSON")
    completeness = data.get("analysis_completeness") if isinstance(data, dict) else None
    allowed = _allowed_reasons(completeness, is_passive_asset)
    try:
        findings, version_mismatch, partial_reasons, partial_allowed = _parse_report(data, pin, allowed)
    except ValueError as exc:
        return _error_result(scanner, f"unexpected skillspector report: {exc}")
    if version_mismatch:
        return _unpinned_result(scanner, version_mismatch)
    if partial_reasons is not None:
        obfuscated = _obfuscated_paths(data["analysis_completeness"], allowed)
        if obfuscated is not None and hidden_text is not None:
            # G4e E2: skill-gate's own hidden-character check clears every file SkillSpector flagged.
            problem = None
            for path, _line in obfuscated:
                try:
                    found = hidden_text(path)
                except Exception as exc:
                    found = type(exc).__name__
                # Review fix (Claude): only None clears a file; "", True or any other value is a problem (fail closed).
                if found is not None:
                    problem = found if isinstance(found, str) and found else f"{path[:80]}: unexpected check result"
                    break
            if problem is not None:
                message = (_partial_message(partial_reasons) + "; hidden-character check: " + problem)[:400]
                error = _finding("scanner.error", "CRITICAL", "scanner_error", message)
                return ScanResult(findings=[error, *[_cap(f) for f in findings]], scanner=scanner)
            n = len(obfuscated)
            message = ("partial scan: some files were not fully inspected; partial: " + _partial_suffix(partial_reasons)
                       + f"; skill-gate's hidden-character check found nothing in {n} flagged file{'' if n == 1 else 's'}")[:400]
            partial = _finding("scanner.partial", "MEDIUM", "scanner_partial", message)
            obfuscated_findings = [
                Finding(rule=OBFUSCATED_TEXT_RULE, severity="HIGH", category="obfuscation",
                        message=OBFUSCATED_TEXT_MESSAGE, file=path[:200],
                        line=line if isinstance(line, int) and not isinstance(line, bool) and line >= 1 else None,
                        source=SCANNER_NAME)
                for path, line in obfuscated
            ]
            return ScanResult(findings=[partial, *obfuscated_findings, *findings], scanner=scanner)
        if partial_allowed:
            # G4d R1: partial only for allowlisted reasons -> REVIEW finding, issues keep full severity.
            message = ("partial scan: some files were not fully inspected; partial: " + _partial_suffix(partial_reasons))[:400]
            partial = _finding("scanner.partial", "MEDIUM", "scanner_partial", message)
            return ScanResult(findings=[partial, *findings], scanner=scanner)
        error = _finding("scanner.error", "CRITICAL", "scanner_error", _partial_message(partial_reasons))
        return ScanResult(findings=[error, *[_cap(f) for f in findings]], scanner=scanner)
    if completeness.get("scope_exclusions") and not _exclusions_are_assets(completeness, is_passive_asset):
        # "Complete" covers only the files in scope: a skipped file nobody verified must not end in PASS.
        message = f"the scanner left files out of its scope: {str(completeness['scope_exclusions'])[:300]}"
        findings = [_finding("scanner.partial", "MEDIUM", "scanner_partial", message), *findings]
    return ScanResult(findings=findings, scanner=scanner)

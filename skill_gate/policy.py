"""Policy loading and the verdict evaluator.

Security-critical (DESIGN section 8): written and reviewed by Claude, not by the executor.

Fail closed: an invalid policy raises PolicyError and the caller must not produce a verdict.
The policy file is owner-editable, but it cannot go below these floors:
- CRITICAL always blocks;
- findings in the categories `scanner_error` and `source` always block;
- HIGH findings in exfiltration, credential access, remote code execution, obfuscation and unmapped scanner rules
  (`scanner_unmapped`, a SkillSpector rule id skill-gate does not know) always block;
- the scanner must be pinned (`scanners.skillspector.pin`: version, commit, repository);
- the REVIEW threshold is MEDIUM or stricter;
- only the skill-gate content rules (`rule.*`) can be switched off; structure, source and scanner findings cannot.

Owner override (G4d R5, `skill-gate install ... --override "<reason>"`): `override_blockers` decides whether a BLOCK may be
installed anyway. Only when EVERY blocking finding is a SkillSpector issue (source `skillspector`, rule
`skillspector.<id>`, a content category) of severity HIGH or lower. Never for CRITICAL (owner, 2026-12-12), our own
structure/source/rule findings, or scanner errors, pins and partial scans. The floors above are unchanged: an override is a
recorded, per-install exception, not a policy change.
G4h P6' (owner, 2026-12-14; reverses R5 for exactly two own rule ids): skill-gate's `rule.reviewer_prose` HIGH
(prompt_injection; visible steering prose outside SKILL.md and outside HTML comments) and `rule.secret_paths` HIGH
(credential_access; a secret path on a script code line) are overridable, because the official anthropics/skills
claude-api could otherwise never be installed. Every own CRITICAL rule and every other rule.*, structure.*, source.* and
scanner-error finding stays never overridable.
G4e E2 (owner decision): one more overridable shape, `scanner.obfuscated_text` HIGH (obfuscation, source skillspector).
The adapter emits it when SkillSpector could not finish its obfuscated-instruction analysis of a file and skill-gate's
own hidden-character check found nothing; that check does not redo the scanner's analysis, so the owner must read the
file and decide.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path

from .model import CATEGORIES, SEVERITIES, SEVERITY_RANK, Finding, GateError, PolicyError
from .scanner_pin import SHA, VERSION_LINE, normalize_repository

FLOOR_BLOCK_SEVERITIES = frozenset({"CRITICAL"})
FLOOR_BLOCK_CATEGORIES = frozenset({"scanner_error", "source"})
FLOOR_BLOCK_HIGH_CATEGORIES = frozenset(
    {"exfiltration", "credential_access", "remote_code_execution", "obfuscation", "scanner_unmapped"}
)
MAX_REVIEW_THRESHOLD = "MEDIUM"
# G4h P1b (owner, 2026-12-14): max_asset_total_bytes is the separate budget for verified passive assets (structure.py).
LIMIT_KEYS = ("max_files", "max_file_bytes", "max_total_bytes", "max_line_length", "max_download_bytes",
              "max_asset_total_bytes")

_TOP_KEYS = {"version", "block", "review", "limits", "scanners", "disabled_rules", "audit"}
MAX_HOST_MANAGED = 20
_BLOCK_KEYS = {"severities", "high_in_categories", "categories"}
_REVIEW_KEYS = {"min_severity", "categories"}
_SCANNER_KEYS = {"required", "command", "timeout_seconds", "pin"}
_PIN_KEYS = {"version", "commit", "repository"}

# G4d R5: owner override.
OVERRIDE_MAX_SEVERITY = "HIGH"  # owner decision 2026-12-12: CRITICAL scanner findings are never overridable
OVERRIDE_REASON_MIN = 10
OVERRIDE_REASON_MAX = 300
# Shell metacharacters (the Claude Code hook denies an --override reason with them) and the ledger separator `|`.
OVERRIDE_REASON_FORBIDDEN = frozenset("$`\\;&|<>()")
_SCANNER_SOURCE = "skillspector"
_SCANNER_RULE = re.compile(r"skillspector\.[A-Z][A-Z0-9]*(?:-[0-9]+)?")
# Categories that describe the scan itself or our own checks, never a scanner content issue.
_NOT_OVERRIDABLE_CATEGORIES = FLOOR_BLOCK_CATEGORIES | {"scanner_partial", "structure"}
# G4e E2: the adapter's finding for an `obfuscated_instruction_text` partial that passed the hidden-character check.
OBFUSCATED_TEXT_RULE = "scanner.obfuscated_text"
# G4h P6': the only own findings an override may cover: (rule id, category), severity exactly HIGH, source skill-gate.
_OWN_SOURCE = "skill-gate"
OWN_OVERRIDABLE = frozenset({("rule.reviewer_prose", "prompt_injection"), ("rule.secret_paths", "credential_access")})


@dataclass(frozen=True)
class Verdict:
    verdict: str
    reasons: tuple[str, ...] = ()
    groups: dict[str, list[Finding]] = field(default_factory=dict)
    blocking: tuple[Finding, ...] = ()  # G4d R5: the findings that made it BLOCK (not part of to_dict)

    def to_dict(self) -> dict:
        return {
            "verdict": self.verdict,
            "reasons": list(self.reasons),
            "groups": {cat: [f.to_dict() for f in items] for cat, items in self.groups.items()},
        }


def _fail(message: str) -> None:
    raise PolicyError(f"invalid policy: {message}")


def _exact_keys(obj: object, keys: set[str], where: str) -> dict:
    if not isinstance(obj, dict):
        _fail(f"{where} must be an object")
    if set(obj) != keys:
        missing = sorted(keys - set(obj))
        extra = sorted(set(obj) - keys)
        _fail(f"{where}: missing keys {missing}, unknown keys {extra}")
    return obj


def _str_list(value: object, allowed: tuple[str, ...], where: str) -> list[str]:
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        _fail(f"{where} must be a list of strings")
    unknown = sorted(set(value) - set(allowed))
    if unknown:
        _fail(f"{where}: unknown values {unknown}")
    return value


def _positive_int(value: object, where: str) -> int:
    # bool is a subclass of int; reject it explicitly.
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        _fail(f"{where} must be a positive integer")
    return value


def validate_policy(data: object) -> dict:
    """Return the policy unchanged if it is valid and not below the floors, else raise PolicyError."""
    top = _exact_keys(data, _TOP_KEYS, "policy")
    if top["version"] != 1 or isinstance(top["version"], bool):
        _fail("version must be 1")

    block = _exact_keys(top["block"], _BLOCK_KEYS, "block")
    severities = set(_str_list(block["severities"], SEVERITIES, "block.severities"))
    high_cats = set(_str_list(block["high_in_categories"], CATEGORIES, "block.high_in_categories"))
    block_cats = set(_str_list(block["categories"], CATEGORIES, "block.categories"))
    if not FLOOR_BLOCK_SEVERITIES <= severities:
        _fail("block.severities must contain CRITICAL")
    if not FLOOR_BLOCK_HIGH_CATEGORIES <= high_cats:
        _fail(f"block.high_in_categories must contain {sorted(FLOOR_BLOCK_HIGH_CATEGORIES)}")
    if not FLOOR_BLOCK_CATEGORIES <= block_cats:
        _fail(f"block.categories must contain {sorted(FLOOR_BLOCK_CATEGORIES)}")

    review = _exact_keys(top["review"], _REVIEW_KEYS, "review")
    threshold = review["min_severity"]
    if threshold not in SEVERITY_RANK:
        _fail("review.min_severity must be a severity name")
    if SEVERITY_RANK[threshold] > SEVERITY_RANK[MAX_REVIEW_THRESHOLD]:
        _fail(f"review.min_severity must be {MAX_REVIEW_THRESHOLD} or stricter")
    _str_list(review["categories"], CATEGORIES, "review.categories")

    limits = _exact_keys(top["limits"], set(LIMIT_KEYS), "limits")
    for key in LIMIT_KEYS:
        _positive_int(limits[key], f"limits.{key}")

    scanners = top["scanners"]
    if not isinstance(scanners, dict) or set(scanners) != {"skillspector"}:
        _fail("scanners must contain exactly 'skillspector'")
    spector = _exact_keys(scanners["skillspector"], _SCANNER_KEYS, "scanners.skillspector")
    if not isinstance(spector["required"], bool):
        _fail("scanners.skillspector.required must be true or false")
    command = spector["command"]
    if not isinstance(command, str) or not command or command.startswith("-") or any(c.isspace() for c in command):
        _fail("scanners.skillspector.command must be one executable name or path")
    _positive_int(spector["timeout_seconds"], "scanners.skillspector.timeout_seconds")
    pin = _exact_keys(spector["pin"], _PIN_KEYS, "scanners.skillspector.pin")
    if not isinstance(pin["version"], str) or not VERSION_LINE.fullmatch(f"SkillSpector v{pin['version']}"):
        _fail("scanners.skillspector.pin.version must be a version like 2.13.9")
    if not isinstance(pin["commit"], str) or not SHA.fullmatch(pin["commit"]):
        _fail("scanners.skillspector.pin.commit must be a full 40-character lowercase commit SHA")
    if not isinstance(pin["repository"], str) or normalize_repository("https://" + pin["repository"]) is None:
        _fail("scanners.skillspector.pin.repository must look like github.com/<owner>/<repo>")

    disabled = top["disabled_rules"]
    if not isinstance(disabled, list) or not all(isinstance(r, str) for r in disabled):
        _fail("disabled_rules must be a list of strings")
    not_switchable = sorted(r for r in disabled if not r.startswith("rule."))
    if not_switchable:
        _fail(f"only rule.* findings can be disabled, not {not_switchable}")

    # audit.host_managed: user-scope skill folders the host app manages ("~/.claude/skills/synced"). audit lists them as
    # information instead of problems; it never checks or trusts them. Exact home-relative paths only, no patterns.
    host = _exact_keys(top["audit"], {"host_managed"}, "audit")["host_managed"]
    if not isinstance(host, list) or len(host) > MAX_HOST_MANAGED:
        _fail(f"audit.host_managed must be a list of at most {MAX_HOST_MANAGED} paths")
    for entry in host:
        parts = entry[2:].split("/") if isinstance(entry, str) and entry.startswith("~/") else []
        if not parts or any(part in ("", ".", "..") or any(c in part for c in "*?[]\\\0") for part in parts):
            _fail(f"audit.host_managed entries must be exact paths like '~/.claude/skills/synced', not {entry!r}")
    return top


def load_policy(path: Path) -> dict:
    try:
        text = Path(path).read_text(encoding="utf-8")
    except OSError as error:
        raise PolicyError(f"cannot read policy {path}: {error.strerror or error}") from None
    try:
        data = json.loads(text)
    except json.JSONDecodeError as error:
        raise PolicyError(f"policy {path} is not valid JSON: line {error.lineno}") from None
    return validate_policy(data)


def _blocks(finding: Finding, policy: dict) -> bool:
    block = policy["block"]
    if finding.severity in block["severities"] or finding.severity in FLOOR_BLOCK_SEVERITIES:
        return True
    if finding.category in block["categories"] or finding.category in FLOOR_BLOCK_CATEGORIES:
        return True
    high_cats = set(block["high_in_categories"]) | FLOOR_BLOCK_HIGH_CATEGORIES
    return finding.rank >= SEVERITY_RANK["HIGH"] and finding.category in high_cats


def _needs_review(finding: Finding, policy: dict) -> bool:
    review = policy["review"]
    threshold = min(SEVERITY_RANK[review["min_severity"]], SEVERITY_RANK[MAX_REVIEW_THRESHOLD])
    return finding.rank >= threshold or finding.category in review["categories"]


def _describe(level: str, finding: Finding) -> str:
    where = finding.file or "-"
    if finding.line is not None:
        where = f"{where}:{finding.line}"
    return f"{level}: {finding.rule} ({finding.severity}, {finding.category}) at {where}: {finding.message}"


def evaluate(findings: list[Finding], policy: dict) -> Verdict:
    """Verdict for a list of findings. The policy must come from validate_policy or load_policy."""
    validate_policy(policy)
    disabled = set(policy["disabled_rules"])
    kept = []
    for finding in findings:
        if not isinstance(finding, Finding):
            raise PolicyError(f"not a Finding: {finding!r}")
        if finding.rule in disabled and finding.rule.startswith("rule."):
            continue
        kept.append(finding)

    blocking = [f for f in kept if _blocks(f, policy)]
    reviewing = [f for f in kept if f not in blocking and _needs_review(f, policy)]
    verdict = "BLOCK" if blocking else "REVIEW" if reviewing else "PASS"

    reasons = tuple(_describe("BLOCK", f) for f in blocking) + tuple(_describe("REVIEW", f) for f in reviewing)
    groups: dict[str, list[Finding]] = {}
    for finding in sorted(kept, key=lambda f: (-f.rank, f.category, f.file or "", f.line or 0, f.rule)):
        groups.setdefault(finding.category, []).append(finding)
    return Verdict(verdict=verdict, reasons=reasons, groups=groups, blocking=tuple(blocking))


def _overridable(finding: Finding) -> bool:
    if finding.rule == OBFUSCATED_TEXT_RULE:
        return (finding.source == _SCANNER_SOURCE and finding.category == "obfuscation"
                and finding.severity == OVERRIDE_MAX_SEVERITY)
    if finding.source == _OWN_SOURCE:
        return (finding.rule, finding.category) in OWN_OVERRIDABLE and finding.severity == "HIGH"
    return (finding.source == _SCANNER_SOURCE
            and _SCANNER_RULE.fullmatch(finding.rule) is not None
            and finding.category not in _NOT_OVERRIDABLE_CATEGORIES
            and finding.rank <= SEVERITY_RANK[OVERRIDE_MAX_SEVERITY])


def override_blockers(findings: list[Finding], policy: dict) -> tuple[str, ...]:
    """Why an owner override is impossible for these findings; an empty tuple means it is allowed.

    Allowed only for a BLOCK whose every blocking finding is a SkillSpector content issue of severity HIGH or lower,
    `scanner.obfuscated_text` HIGH, or one of the two own HIGH shapes in OWN_OVERRIDABLE (G4h P6').
    Fail closed: anything else (including a PASS or REVIEW verdict) returns at least one reason.
    """
    verdict = evaluate(findings, policy)
    if verdict.verdict != "BLOCK":
        return (f"verdict is {verdict.verdict}, not BLOCK; there is nothing to override",)
    return tuple(_describe("not overridable", f) for f in verdict.blocking if not _overridable(f))


def validate_override_reason(reason: object) -> str:
    """The owner's override reason, stripped: 10-300 printable characters, no shell metacharacters, no `|`."""
    if not isinstance(reason, str):
        raise GateError("override reason must be text")
    text = reason.strip()
    if not OVERRIDE_REASON_MIN <= len(text) <= OVERRIDE_REASON_MAX:
        raise GateError(f"override reason must be {OVERRIDE_REASON_MIN} to {OVERRIDE_REASON_MAX} characters, "
                        f"not {len(text)}")
    if not all(ch.isprintable() for ch in text):
        raise GateError("override reason must be one line of printable characters")
    bad = sorted(set(text) & OVERRIDE_REASON_FORBIDDEN)
    if bad:
        raise GateError(f"override reason must not contain {' '.join(bad)} (shell characters or the ledger separator)")
    return text

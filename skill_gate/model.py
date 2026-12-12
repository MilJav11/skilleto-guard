"""Shared data model of skill-gate.

Security-critical (DESIGN section 8): written and reviewed by Claude, not by the executor.
"""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass

SEVERITIES = ("LOW", "MEDIUM", "HIGH", "CRITICAL")
SEVERITY_RANK = {name: rank for rank, name in enumerate(SEVERITIES)}

CATEGORIES = (
    "exfiltration",
    "credential_access",
    "remote_code_execution",
    "obfuscation",
    "prompt_injection",
    "anti_refusal",
    "output_handling",
    "hooks",
    "privilege",
    "filesystem",
    "network",
    "structure",
    "source",
    "scanner_error",
    "scanner_unmapped",
    "scanner_partial",
    "other",
)

VERDICTS = ("PASS", "REVIEW", "BLOCK")

_SKILL_NAME = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")


class GateError(Exception):
    """An operation was refused or failed. The message is safe to show to the owner."""


class SourceError(GateError):
    """The source cannot be parsed, resolved to a commit, or fetched."""


class UnsafeArchiveError(SourceError):
    """The downloaded archive tries to escape its directory or is otherwise unsafe."""


class PolicyError(GateError):
    """The policy file is missing, invalid or tries to go below the floors."""


class LockError(GateError):
    """The lock file is unreadable or has an unexpected shape."""


@dataclass(frozen=True)
class Finding:
    rule: str
    severity: str
    category: str
    message: str
    file: str | None = None
    line: int | None = None
    source: str = "skill-gate"

    def __post_init__(self) -> None:
        if self.severity not in SEVERITY_RANK:
            raise ValueError(f"unknown severity: {self.severity!r}")
        if self.category not in CATEGORIES:
            raise ValueError(f"unknown category: {self.category!r}")
        if not self.rule or not self.message:
            raise ValueError("a finding needs a rule id and a message")
        if self.line is not None and (not isinstance(self.line, int) or self.line < 1):
            raise ValueError(f"line must be a positive int: {self.line!r}")

    @property
    def rank(self) -> int:
        return SEVERITY_RANK[self.severity]

    def to_dict(self) -> dict:
        return asdict(self)


def validate_skill_name(name: str) -> str:
    """Agent Skills names: lowercase letters, digits and hyphens, at most 64 characters."""
    if not isinstance(name, str) or not _SKILL_NAME.fullmatch(name):
        raise GateError(f"invalid skill name: {name!r} (lowercase letters, digits, hyphens; max 64)")
    return name

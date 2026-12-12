"""SkillSpector rule id -> skill-gate category (G4 M12).

Security-critical (DESIGN section 8): written by Claude, not by the executor. The category decides the verdict floor.

Built from SkillSpector v2.13.9 (commit 9af01233e8f77a83c230829787e243e56d5c24e7): `RULE_ID_TO_CATEGORY` in
`nodes/analyzers/pattern_defaults.py` plus the `rule_id=` literals in `nodes/analyzers/*.py`. The report's own `category`
string is ignored on purpose: SkillSpector falls back to "Security" for ids it does not map (PE4, PE5, RP*, AE*, BH*).

Rules:
- Exact ids only, never a prefix match (P vs PE, E vs EA, S vs SC/SSRF/SSD).
- When a rule fits two of our categories, the stricter one wins (a HIGH finding in exfiltration, credential_access,
  remote_code_execution, obfuscation or prompt_injection blocks; in privilege, hooks, network or other it is REVIEW).
- Known rules without a counterpart in our categories are listed explicitly as `scanner_unmapped` (owner rule, M12: an
  unmapped category never lands below the block threshold), so the table shows every choice.
- Anything not in the table is `scanner_unmapped` too: HIGH and CRITICAL block (policy floor), MEDIUM is REVIEW.
- Nothing maps to `other`.
"""

from __future__ import annotations

UNMAPPED = "scanner_unmapped"


def _ids(family: str, numbers, category: str, sep: str = "") -> dict[str, str]:
    return {f"{family}{sep}{n}": category for n in numbers}


RULE_CATEGORIES: dict[str, str] = {
    # Prompt injection (P1-P5, P9), anti-refusal, MCP tool poisoning, memory poisoning: instructions aimed at the agent.
    **_ids("P", (1, 2, 3, 4, 5, 9), "prompt_injection"),
    **_ids("AR", (1, 2, 3), "prompt_injection"),
    **_ids("TP", (1, 2, 3, 4), "prompt_injection"),
    **_ids("MP", (1, 2, 3), "prompt_injection"),
    "TR2": "prompt_injection",  # shadows built-in commands or other skills: hijacks the agent
    # System prompt leakage: content leaves the session.
    **_ids("P", (6, 7, 8), "exfiltration"),
    # Data exfiltration and taint flows to network or file sinks.
    **_ids("E", (1, 3, 4, 5), "exfiltration"),
    "E2": "credential_access",  # environment variable harvesting
    **_ids("TT", (1, 2, 3, 4), "exfiltration"),
    "BH2": "exfiltration",  # bundled hook sends event or file content to a remote host
    # Credentials and agent configuration (MCP configs hold tokens).
    "PE3": "credential_access",
    **_ids("AS", (1, 2, 3), "credential_access"),
    "SSRF1": "credential_access",  # cloud metadata endpoint: instance credentials
    # Code execution.
    "SC2": "remote_code_execution",  # curl | bash
    "SC6": "remote_code_execution",  # typosquatted dependency
    "SC10": "remote_code_execution",  # dependency source redirection
    "TT5": "remote_code_execution",
    "TT6": "remote_code_execution",
    **_ids("DS", (1, 2, 3, 4), "remote_code_execution"),
    **_ids("YR", (1, 2, 3, 4), "remote_code_execution"),  # malware, webshell, miner, hack tool signatures
    **_ids("RA", (1, 2), "remote_code_execution"),  # self-modification, persistence via cron or startup
    # Hidden or concealed content.
    "SC3": "obfuscation",
    "SC8": "obfuscation",  # shipped Python bytecode
    "SC9": "obfuscation",  # concealed executable artifact
    **_ids("AE", (1, 2, 3, 4, 5, 6), "obfuscation"),  # artifact integrity / analysis evasion
    # Hooks and settings that run commands on their own.
    "BH1": "hooks",
    "BH4": "hooks",
    # Privileges and permissions.
    **_ids("PE", (1, 2, 4, 5), "privilege"),
    **_ids("LP", (1, 2, 3, 4), "privilege"),
    "BH3": "privilege",
    # Network targets.
    "SSRF2": "network",
    "SSRF3": "network",
    # Semantic (LLM) analyzers; not produced with --no-llm, mapped so a deep scan is covered.
    "SSD-1": "prompt_injection",
    "SSD-2": "prompt_injection",
    "SSD-3": "exfiltration",
    "SSD-4": "prompt_injection",
    # Known rules without a counterpart: explicit `scanner_unmapped` (HIGH -> BLOCK, MEDIUM -> REVIEW).
    **_ids("SC", (1, 4, 5, 7), UNMAPPED),  # unpinned, vulnerable, abandoned dependencies; untrusted container image
    **_ids("EA", (1, 2, 3, 4, 5), UNMAPPED),  # excessive agency
    **_ids("OH", (1, 2, 3), UNMAPPED),  # output handling
    **_ids("TM", (1, 2, 3, 4), UNMAPPED),  # tool misuse
    "TR1": UNMAPPED,
    "TR3": UNMAPPED,
    **_ids("RP", (1, 2, 3), UNMAPPED),  # unpinned MCP server references
    **_ids("SDI", (1, 2, 3, 4), UNMAPPED, sep="-"),
    **_ids("SQP", (1, 2, 3), UNMAPPED, sep="-"),
}


def map_rule(rule_id: object) -> str:
    """Our category for a SkillSpector rule id; UNMAPPED for anything not in the table (exact match only)."""
    if not isinstance(rule_id, str):
        return UNMAPPED
    return RULE_CATEGORIES.get(rule_id, UNMAPPED)

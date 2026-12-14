# Fake SkillSpector source (data only; never imported or run).
RULE_ID_TO_CATEGORY = {"P1": "Prompt Injection", "E1": "Data Exfiltration", "AR1": "Anti-Refusal"}
_RULE_SEVERITIES: dict = {"AST1": Severity.HIGH, "AST4": Severity.MEDIUM}
_RULES = [("AR1", AR1_PATTERNS), ("P3", "Exfiltration Commands", Severity.HIGH, P3_PATTERNS)]
PATTERN_NAMES = {"TR1": "Name only here"}


def ssrf(content):
    def add(rule_id, message, severity, patterns):
        return AnalyzerFinding(rule_id=rule_id, message=message, severity=severity)

    add("PE4", "m", Severity.HIGH, PE4_PATTERNS)


def scan(content, findings, seen):
    findings.append(AnalyzerFinding(rule_id="P1", message="m", severity=Severity.HIGH))
    findings.append(AnalyzerFinding(rule_id="E1", message="m", severity=Severity.MEDIUM))
    findings.append(AnalyzerFinding(rule_id=rule_id, message="m", severity=severity))
    seen.add("ZZ7")
    seen.get("ZZ6")


def _finding(rule_id, message, path, *, severity):
    return Finding(rule_id=rule_id, message=message, severity=severity)


def artifacts(path):
    return [_finding("AE2", "mismatch", path, severity="MEDIUM"), _finding("AE5", "too big", path, severity="high")]


RECOVERY = dict(recovery_rule_ids=("SSD-1", "SSD-2"))


class Emitter:
    def _emit(self, rule_id, message, severity):
        return Finding(rule_id=rule_id, message=message, severity=severity)

    def run(self):
        return self._emit("PE2", "m", Severity.MEDIUM)

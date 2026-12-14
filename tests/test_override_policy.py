"""G4d R5: the owner override decision in policy.py (written by Claude, security-critical).

Owner decisions (2026-12-12): an override can install a BLOCK only if EVERY blocking finding is a SkillSpector issue
(`source == "skillspector"`, rule `skillspector.<id>`) of severity HIGH or lower. CRITICAL scanner findings, structure.*,
source.*, rule.*, scanner.error, scanner.unpinned and scanner.partial are never overridable.
G4h P6' (owner, 2026-12-14, reverses G4d R5 for two ids): skill-gate's `rule.reviewer_prose` HIGH (prompt_injection) and
`rule.secret_paths` HIGH (credential_access) are overridable; every other own finding stays never overridable."""

import unittest

from skill_gate.model import Finding, GateError, PolicyError
from skill_gate.policy import (
    OVERRIDE_REASON_FORBIDDEN, evaluate, override_blockers, validate_override_reason,
)
from skill_gate.scanner_map import map_rule
from tests.helpers import default_policy


def scanner(rule_id, severity="HIGH", category=None):
    return Finding(f"skillspector.{rule_id}", severity, category or map_rule(rule_id), "m", file="SKILL.md", line=3,
                   source="skillspector")


def ours(rule, severity, category):
    return Finding(rule, severity, category, "m", file="SKILL.md")


class VerdictBlockingTest(unittest.TestCase):
    def test_verdict_lists_blocking_findings(self):
        block = scanner("E2")
        review = scanner("LP3", "MEDIUM")
        verdict = evaluate([review, block], default_policy())
        self.assertEqual(verdict.verdict, "BLOCK")
        self.assertEqual(verdict.blocking, (block,))
        self.assertEqual(evaluate([review], default_policy()).blocking, ())
        # to_dict keeps its shape (the CLI JSON does not change because of this field).
        self.assertEqual(set(verdict.to_dict()), {"verdict", "reasons", "groups"})


class OverrideBlockersTest(unittest.TestCase):
    def blockers(self, *findings):
        return override_blockers(list(findings), default_policy())

    def test_high_scanner_issues_are_overridable(self):
        # The calibration cases: E2, AS1 (skill-creator), PE3/E4 (systematic-debugging), RA1/AS1 (writing-skills), AE1.
        for rule_id in ("E2", "AS1", "PE3", "E4", "RA1", "AE1", "P1", "YR4", "ZZ9"):
            with self.subTest(rule_id=rule_id):
                self.assertEqual(evaluate([scanner(rule_id)], default_policy()).verdict, "BLOCK")
                self.assertEqual(self.blockers(scanner(rule_id)), ())
        self.assertEqual(self.blockers(scanner("E2"), scanner("AS1"), scanner("LP3", "MEDIUM"),
                                       ours("rule.network_script", "MEDIUM", "network")), ())

    def test_critical_scanner_issues_are_not_overridable(self):
        # Owner answer 2026-12-12: no override for CRITICAL (e.g. YR1-4 signatures, AST8).
        for rule_id in ("YR1", "AST8", "TM1", "AR2"):
            with self.subTest(rule_id=rule_id):
                reasons = self.blockers(scanner(rule_id, "CRITICAL"))
                self.assertEqual(len(reasons), 1)
                self.assertIn(f"skillspector.{rule_id}", reasons[0])
                self.assertIn("CRITICAL", reasons[0])

    def test_our_own_findings_are_never_overridable(self):
        cases = [
            ours("structure.symlink_escape", "CRITICAL", "structure"),
            ours("structure.binary", "CRITICAL", "structure"),
            ours("structure.invalid_name", "CRITICAL", "structure"),
            ours("structure.minified", "HIGH", "obfuscation"),
            ours("source.unsafe_archive", "CRITICAL", "structure"),
            ours("rule.hooks_network", "HIGH", "remote_code_execution"),
            ours("rule.curl_pipe_shell", "HIGH", "remote_code_execution"),
            ours("rule.reviewer_prose_hidden", "CRITICAL", "prompt_injection"),
            Finding("scanner.error", "CRITICAL", "scanner_error", "m", source="skillspector"),
            Finding("scanner.unpinned", "CRITICAL", "scanner_error", "m", source="skillspector"),
        ]
        for finding in cases:
            with self.subTest(rule=finding.rule):
                self.assertEqual(evaluate([finding], default_policy()).verdict, "BLOCK")
                reasons = self.blockers(scanner("E2"), finding)
                self.assertEqual(len(reasons), 1, reasons)
                self.assertIn(finding.rule, reasons[0])

    def test_forged_scanner_shapes_are_not_overridable(self):
        forged = [
            # skillspector-looking rule from our own code (wrong source)
            Finding("skillspector.E2", "HIGH", "credential_access", "m", source="skill-gate"),
            # right source, wrong rule prefix or shape
            Finding("rule.E2", "HIGH", "credential_access", "m", source="skillspector"),
            Finding("skillspector.", "HIGH", "credential_access", "m", source="skillspector"),
            Finding("skillspector.e2", "HIGH", "credential_access", "m", source="skillspector"),
            Finding("skillspector.E2 x", "HIGH", "credential_access", "m", source="skillspector"),
            Finding("skillspector.E2.x", "HIGH", "credential_access", "m", source="skillspector"),
            Finding("skillspector.scanner.error", "HIGH", "scanner_error", "m", source="skillspector"),
            # scanner categories that are about the scan itself
            Finding("skillspector.X1", "HIGH", "scanner_error", "m", source="skillspector"),
            Finding("skillspector.X1", "HIGH", "source", "m", source="skillspector"),
        ]
        for finding in forged:
            with self.subTest(rule=finding.rule, source=finding.source, category=finding.category):
                self.assertEqual(evaluate([finding], default_policy()).verdict, "BLOCK")
                self.assertEqual(len(self.blockers(finding)), 1)
        # Categories that only block when the owner's policy lists them: blocked through the policy, still not overridable.
        policy = default_policy()
        policy["block"]["categories"] += ["structure", "scanner_partial"]
        for category in ("structure", "scanner_partial"):
            with self.subTest(category=category):
                finding = Finding("skillspector.X1", "HIGH", category, "m", source="skillspector")
                self.assertEqual(evaluate([finding], policy).verdict, "BLOCK")
                self.assertEqual(len(override_blockers([finding], policy)), 1)
        # The same HIGH content issue blocked only through the owner's policy (privilege added) IS overridable.
        policy["block"]["high_in_categories"] += ["privilege"]
        self.assertEqual(override_blockers([scanner("TM1")], policy), ())

    def test_rule_ids_with_digits_and_dash_are_scanner_rules(self):
        for rule_id in ("SSD-1", "SDI-4", "AST10", "SSRF1", "SC10"):
            with self.subTest(rule_id=rule_id):
                self.assertEqual(self.blockers(scanner(rule_id, "HIGH", "exfiltration")), ())

    def test_nothing_to_override_when_not_blocked(self):
        for findings, verdict in (([], "PASS"), ([scanner("LP3", "MEDIUM")], "REVIEW")):
            with self.subTest(verdict=verdict):
                reasons = self.blockers(*findings)
                self.assertEqual(reasons, (f"verdict is {verdict}, not BLOCK; there is nothing to override",))

    def test_disabled_rules_do_not_count(self):
        policy = default_policy()
        policy["disabled_rules"] = ["rule.secret_paths"]
        findings = [scanner("E2"), ours("rule.secret_paths", "HIGH", "credential_access")]
        self.assertEqual(override_blockers(findings, policy), ())

    def test_every_non_overridable_finding_is_listed(self):
        reasons = self.blockers(scanner("E2"), ours("structure.binary", "CRITICAL", "structure"),
                                scanner("YR1", "CRITICAL"), Finding("scanner.error", "CRITICAL", "scanner_error", "m",
                                                                     source="skillspector"))
        self.assertEqual(len(reasons), 3)
        self.assertTrue(all(r.startswith("not overridable: ") for r in reasons), reasons)

    def test_policy_is_validated(self):
        from skill_gate.model import PolicyError
        policy = default_policy()
        policy["block"]["severities"] = []
        with self.assertRaises(PolicyError):
            override_blockers([scanner("E2")], policy)

    def test_non_findings_are_refused(self):
        from skill_gate.model import PolicyError
        with self.assertRaises(PolicyError):
            override_blockers([{"rule": "skillspector.E2"}], default_policy())


class OverrideReasonTest(unittest.TestCase):
    def test_valid_reasons_are_stripped(self):
        self.assertEqual(validate_override_reason("  docs example, not run  "), "docs example, not run")
        self.assertEqual(validate_override_reason("x" * 10), "x" * 10)
        self.assertEqual(validate_override_reason("y" * 300), "y" * 300)
        self.assertEqual(validate_override_reason("E2 copies env for claude -p: reviewed, ok"),
                         "E2 copies env for claude -p: reviewed, ok")
        self.assertEqual(validate_override_reason("príklad v dokumentácii: OK"), "príklad v dokumentácii: OK")

    def test_invalid_reasons(self):
        bad = ["", "   ", "short", "x" * 9, "  " + "x" * 9 + "  ", "y" * 301, None, 7, ["reason is long enough"],
               "line one is ok\nline two", "tab\tinside reason", "carriage\rreturn here", "bell\x07 in reason",
               "escape \x1b[31m red", "zero width​ reason"]
        bad += [f"reason with {c} inside" for c in sorted(OVERRIDE_REASON_FORBIDDEN)]
        for value in bad:
            with self.subTest(value=value):
                with self.assertRaises(GateError) as caught:
                    validate_override_reason(value)
                self.assertTrue(str(caught.exception).startswith("override reason"), str(caught.exception))

    def test_forbidden_characters(self):
        # Shell metacharacters (the hook denies them, so the CLI refuses them too) and the ledger separator.
        self.assertEqual(OVERRIDE_REASON_FORBIDDEN, frozenset("$`\\;&|<>()"))



class ObfuscatedTextOverrideTest(unittest.TestCase):
    """G4e E2 (owner decision): a SkillSpector `obfuscated_instruction_text` partial whose files pass skill-gate's
    hidden-character check becomes `scanner.obfuscated_text` HIGH (obfuscation, source skillspector): BLOCK by the
    floor, overridable. Exactly that shape; anything else stays not overridable. Written by Claude."""

    def finding(self, rule="scanner.obfuscated_text", severity="HIGH", category="obfuscation", source="skillspector"):
        return Finding(rule, severity, category, "m", file="references/x.md", source=source)

    def test_the_exact_shape_blocks_and_is_overridable(self):
        policy = default_policy()
        verdict = evaluate([self.finding()], policy)
        self.assertEqual(verdict.verdict, "BLOCK")
        self.assertEqual(override_blockers([self.finding()], policy), ())
        self.assertEqual(override_blockers([self.finding(), scanner("RA1"), scanner("AS1")], policy), ())

    def test_the_floor_blocks_it_even_if_the_policy_drops_obfuscation(self):
        policy = default_policy()
        policy["block"]["high_in_categories"] = [c for c in policy["block"]["high_in_categories"] if c != "obfuscation"]
        with self.assertRaises(PolicyError):  # the floor cannot be dropped at all
            evaluate([self.finding()], policy)

    def test_other_shapes_are_not_overridable(self):
        cases = {
            "critical": self.finding(severity="CRITICAL"),
            "our source": self.finding(source="skill-gate"),
            "other category": self.finding(category="scanner_error"),
            "partial category": self.finding(category="scanner_partial", severity="CRITICAL"),
            "other scanner.* rule": self.finding(rule="scanner.error", category="scanner_error"),
            "prefix trick": self.finding(rule="scanner.obfuscated_text2"),
            "suffix trick": self.finding(rule="xscanner.obfuscated_text"),
        }
        for label, finding in cases.items():
            with self.subTest(label=label):
                verdict = evaluate([finding], default_policy())
                self.assertEqual(verdict.verdict, "BLOCK")
                self.assertEqual(len(override_blockers([finding], default_policy())), 1)


class OwnHighOverridableTest(unittest.TestCase):
    """G4h P6': exactly two own (source skill-gate) rule ids, exactly at HIGH and in their own category, are overridable."""

    def blockers(self, *findings):
        return override_blockers(list(findings), default_policy())

    def test_the_two_ids_at_high_are_overridable(self):
        prose = ours("rule.reviewer_prose", "HIGH", "prompt_injection")
        secret = ours("rule.secret_paths", "HIGH", "credential_access")
        for findings in ([prose], [secret], [prose, secret], [prose, secret, scanner("E2"), scanner("LP3", "MEDIUM")]):
            with self.subTest(findings=[f.rule for f in findings]):
                self.assertEqual(evaluate(findings, default_policy()).verdict, "BLOCK")
                self.assertEqual(self.blockers(*findings), ())

    def test_the_two_ids_in_any_other_shape_are_not(self):
        cases = [
            ours("rule.reviewer_prose", "CRITICAL", "prompt_injection"),
            ours("rule.secret_paths", "CRITICAL", "credential_access"),
            ours("rule.reviewer_prose", "HIGH", "exfiltration"),
            ours("rule.secret_paths", "HIGH", "prompt_injection"),
            ours("rule.secret_paths", "HIGH", "scanner_error"),
            Finding("rule.reviewer_prose", "HIGH", "prompt_injection", "m", source="skillspector"),
            Finding("rule.secret_paths", "HIGH", "credential_access", "m", source="other"),
            ours("rule.reviewer_prose_hidden", "CRITICAL", "prompt_injection"),
            ours("rule.reviewer_prose_hidden", "HIGH", "prompt_injection"),
            ours("rule.Reviewer_prose", "HIGH", "prompt_injection"),
            ours("rule.reviewer_prose ", "HIGH", "prompt_injection"),
        ]
        for finding in cases:
            with self.subTest(rule=finding.rule, severity=finding.severity, category=finding.category, source=finding.source):
                self.assertEqual(evaluate([finding], default_policy()).verdict, "BLOCK")
                reasons = self.blockers(finding)
                self.assertEqual(len(reasons), 1, reasons)

    def test_high_in_structure_is_not_even_when_a_stricter_policy_blocks_it(self):
        policy = default_policy()
        policy["block"]["high_in_categories"].append("structure")
        for finding in (ours("rule.reviewer_prose", "HIGH", "structure"), ours("rule.secret_paths", "HIGH", "structure")):
            with self.subTest(rule=finding.rule):
                self.assertEqual(evaluate([finding], policy).verdict, "BLOCK")
                self.assertEqual(len(override_blockers([finding], policy)), 1)

    def test_medium_is_not_even_when_a_stricter_policy_blocks_it(self):
        policy = default_policy()
        policy["block"]["severities"] = ["MEDIUM", "HIGH", "CRITICAL"]
        for finding in (ours("rule.reviewer_prose", "MEDIUM", "prompt_injection"),
                        ours("rule.secret_paths", "MEDIUM", "credential_access")):
            with self.subTest(rule=finding.rule):
                self.assertEqual(evaluate([finding], policy).verdict, "BLOCK")
                self.assertEqual(len(override_blockers([finding], policy)), 1)

    def test_other_own_high_rules_are_not(self):
        for finding in (ours("rule.exfiltration", "HIGH", "exfiltration"), ours("rule.pipe_to_shell", "HIGH", "remote_code_execution"),
                        ours("rule.base64_exec", "HIGH", "obfuscation"), ours("rule.env_credential_network", "HIGH", "exfiltration"),
                        ours("structure.minified", "HIGH", "obfuscation"), ours("source.x", "HIGH", "source")):
            with self.subTest(rule=finding.rule):
                self.assertEqual(len(self.blockers(finding)), 1)

    def test_own_critical_rules_are_never_overridable(self):
        for rule, category in (("rule.exfiltration", "exfiltration"), ("rule.pipe_to_shell", "remote_code_execution"),
                               ("rule.eval_fetched", "remote_code_execution"), ("rule.base64_exec", "obfuscation"),
                               ("rule.hooks_network", "remote_code_execution")):
            with self.subTest(rule=rule):
                self.assertEqual(len(self.blockers(ours(rule, "CRITICAL", category))), 1)

    def test_a_mixed_set_lists_only_the_non_overridable_one(self):
        reasons = self.blockers(ours("rule.reviewer_prose", "HIGH", "prompt_injection"),
                                ours("rule.secret_paths", "HIGH", "credential_access"), scanner("E2"),
                                ours("structure.binary", "CRITICAL", "structure"))
        self.assertEqual(len(reasons), 1)
        self.assertIn("structure.binary", reasons[0])


if __name__ == "__main__":
    unittest.main()

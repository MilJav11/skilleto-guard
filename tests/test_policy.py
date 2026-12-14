import json
import unittest

from skill_gate.model import Finding, GateError, PolicyError, validate_skill_name
from skill_gate.policy import evaluate, load_policy, validate_policy
from tests.helpers import POLICY_FILE, TempDirTest, deep, default_policy


def f(severity="LOW", category="other", rule="rule.test", file="x.md", line=1):
    return Finding(rule=rule, severity=severity, category=category, message="m", file=file, line=line)


class ModelTest(unittest.TestCase):
    def test_finding_rejects_unknown_severity_and_category(self):
        with self.assertRaises(ValueError):
            Finding("r", "SEVERE", "other", "m")
        with self.assertRaises(ValueError):
            Finding("r", "LOW", "nope", "m")
        with self.assertRaises(ValueError):
            Finding("", "LOW", "other", "m")
        with self.assertRaises(ValueError):
            Finding("r", "LOW", "other", "m", line=0)

    def test_skill_name(self):
        self.assertEqual(validate_skill_name("good-name-2"), "good-name-2")
        for bad in ["", "Upper", "-lead", "a" * 65, "a/b", "../x", "a b", "a_b"]:
            with self.assertRaises(GateError, msg=bad):
                validate_skill_name(bad)


class PolicyValidationTest(TempDirTest):
    def test_default_policy_is_valid(self):
        self.assertEqual(load_policy(POLICY_FILE)["version"], 1)

    def _invalid(self, mutate):
        policy = default_policy()
        mutate(policy)
        with self.assertRaises(PolicyError):
            validate_policy(policy)

    def test_floors_cannot_be_lowered(self):
        self._invalid(lambda p: p["block"].update(severities=[]))
        self._invalid(lambda p: p["block"].update(categories=["source"]))
        self._invalid(lambda p: p["block"].update(categories=["scanner_error"]))
        self._invalid(lambda p: p["block"].update(high_in_categories=["exfiltration"]))
        self._invalid(lambda p: p["review"].update(min_severity="HIGH"))
        self._invalid(lambda p: p.update(disabled_rules=["structure.binary"]))
        self._invalid(lambda p: p.update(disabled_rules=["scanner.error"]))

    def test_shape_errors(self):
        self._invalid(lambda p: p.update(extra=1))
        self._invalid(lambda p: p.pop("limits"))
        self._invalid(lambda p: p.update(version=2))
        self._invalid(lambda p: p.update(version=True))
        self._invalid(lambda p: p["limits"].update(max_files=0))
        self._invalid(lambda p: p["limits"].update(max_files=True))
        self._invalid(lambda p: p["limits"].update(max_files="5"))
        # G4h P1b: the passive-asset budget is a required positive integer limit.
        self._invalid(lambda p: p["limits"].pop("max_asset_total_bytes"))
        self._invalid(lambda p: p["limits"].update(max_asset_total_bytes=0))
        self._invalid(lambda p: p["limits"].update(max_asset_total_bytes=-1))
        self._invalid(lambda p: p["limits"].update(max_asset_total_bytes=True))
        self._invalid(lambda p: p["limits"].update(max_asset_total_bytes="20971520"))
        self._invalid(lambda p: p["limits"].update(max_asset_total_bytes=1.5))
        self._invalid(lambda p: p["block"].update(severities=["FATAL", "CRITICAL"]))
        self._invalid(lambda p: p["scanners"]["skillspector"].update(required="yes"))
        self._invalid(lambda p: p["scanners"]["skillspector"].update(command="skillspector --evil"))
        self._invalid(lambda p: p["scanners"]["skillspector"].update(command="-x"))
        self._invalid(lambda p: p["scanners"].update(other={}))
        self._invalid(lambda p: p["review"].update(categories=["nope"]))

    def test_default_asset_budget_is_20_mb(self):
        self.assertEqual(default_policy()["limits"]["max_asset_total_bytes"], 20971520)
        self.assertEqual(default_policy()["limits"]["max_total_bytes"], 5242880)

    def test_stricter_policy_is_allowed(self):
        policy = default_policy()
        policy["review"]["min_severity"] = "LOW"
        policy["block"]["severities"] = ["HIGH", "CRITICAL"]
        policy["disabled_rules"] = ["rule.network_script"]
        validate_policy(policy)

    def test_load_errors(self):
        with self.assertRaises(PolicyError):
            load_policy(self.tmp / "missing.json")
        bad = self.tmp / "bad.json"
        bad.write_text("{not json", encoding="utf-8")
        with self.assertRaises(PolicyError):
            load_policy(bad)


class EvaluateTest(unittest.TestCase):
    def setUp(self):
        self.policy = default_policy()

    def verdict(self, *findings, policy=None):
        return evaluate(list(findings), policy or self.policy).verdict

    def test_pass(self):
        self.assertEqual(self.verdict(), "PASS")
        self.assertEqual(self.verdict(f("LOW", "network")), "PASS")

    def test_review(self):
        self.assertEqual(self.verdict(f("MEDIUM", "network")), "REVIEW")
        self.assertEqual(self.verdict(f("HIGH", "privilege")), "REVIEW")
        self.assertEqual(self.verdict(f("HIGH", "hooks")), "REVIEW")
        self.assertEqual(self.verdict(f("LOW", "hooks")), "REVIEW")

    def test_block(self):
        self.assertEqual(self.verdict(f("CRITICAL", "other")), "BLOCK")
        for category in ["exfiltration", "credential_access", "remote_code_execution", "obfuscation", "prompt_injection"]:
            self.assertEqual(self.verdict(f("HIGH", category)), "BLOCK", category)
        self.assertEqual(self.verdict(f("MEDIUM", "credential_access")), "REVIEW")
        self.assertEqual(self.verdict(f("LOW", "scanner_error")), "BLOCK")
        self.assertEqual(self.verdict(f("LOW", "source")), "BLOCK")
        self.assertEqual(self.verdict(f("LOW"), f("MEDIUM", "network"), f("CRITICAL", "structure")), "BLOCK")

    def test_disabled_rules_only_drop_rule_findings(self):
        policy = deep(self.policy)
        policy["disabled_rules"] = ["rule.network_script"]
        self.assertEqual(self.verdict(f("MEDIUM", "network", rule="rule.network_script"), policy=policy), "PASS")
        self.assertEqual(self.verdict(f("MEDIUM", "network", rule="rule.other"), policy=policy), "REVIEW")

    def test_evaluate_rejects_tampered_policy(self):
        policy = deep(self.policy)
        policy["block"]["severities"] = []
        with self.assertRaises(PolicyError):
            evaluate([f("CRITICAL")], policy)

    def test_groups_and_reasons(self):
        result = evaluate([f("LOW", "network", file="b.py"), f("MEDIUM", "network", file="a.py"), f("CRITICAL", "structure")], self.policy)
        self.assertEqual(list(result.groups), ["structure", "network"])
        self.assertEqual([x.severity for x in result.groups["network"]], ["MEDIUM", "LOW"])
        self.assertEqual(len(result.reasons), 2)
        self.assertTrue(result.reasons[0].startswith("BLOCK: "))
        self.assertTrue(result.reasons[1].startswith("REVIEW: "))
        json.dumps(result.to_dict())


if __name__ == "__main__":
    unittest.main()

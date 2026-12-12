"""G4 M12: SkillSpector rule id -> category, and the policy floor for unmapped ids (written by Claude)."""

import copy
import unittest

from skill_gate.model import CATEGORIES, Finding, PolicyError
from skill_gate.policy import evaluate, validate_policy
from skill_gate.scanner_map import RULE_CATEGORIES, UNMAPPED, map_rule
from tests.helpers import default_policy

# Every rule id SkillSpector v2.13.9 (commit 9af01233e8f77a83c230829787e243e56d5c24e7) can emit, from
# RULE_ID_TO_CATEGORY in nodes/analyzers/pattern_defaults.py and the rule_id literals in nodes/analyzers/*.py.
UPSTREAM_IDS = (
    "P1 P2 P3 P4 P5 P6 P7 P8 P9 AR1 AR2 AR3 E1 E2 E3 E4 E5 PE1 PE2 PE3 PE4 PE5 "
    "SC1 SC2 SC3 SC4 SC5 SC6 SC7 SC8 SC9 SC10 EA1 EA2 EA3 EA4 EA5 OH1 OH2 OH3 MP1 MP2 MP3 "
    "TM1 TM2 TM3 TM4 RA1 RA2 TR1 TR2 TR3 TT1 TT2 TT3 TT4 TT5 TT6 YR1 YR2 YR3 YR4 LP1 LP2 LP3 LP4 "
    "TP1 TP2 TP3 TP4 AS1 AS2 AS3 SSRF1 SSRF2 SSRF3 DS1 DS2 DS3 DS4 RP1 RP2 RP3 BH1 BH2 BH3 BH4 "
    "AE1 AE2 AE3 AE4 AE5 AE6 SSD-1 SSD-2 SSD-3 SSD-4 SDI-1 SDI-2 SDI-3 SDI-4 SQP-1 SQP-2 SQP-3"
).split()

BLOCK_ON_HIGH = {"exfiltration", "credential_access", "remote_code_execution", "obfuscation", "prompt_injection"}


def finding(rule_id, severity):
    return Finding(f"skillspector.{rule_id}", severity, map_rule(rule_id), "x", source="skillspector")


class MappingTest(unittest.TestCase):
    def test_every_upstream_id_is_mapped_to_a_real_category(self):
        self.assertEqual(sorted(set(UPSTREAM_IDS) - set(RULE_CATEGORIES)), [])
        self.assertEqual(sorted(set(RULE_CATEGORIES) - set(UPSTREAM_IDS)), [])
        for rule_id, category in RULE_CATEGORIES.items():
            with self.subTest(rule_id=rule_id):
                self.assertIn(category, CATEGORIES)
                self.assertNotIn(category, ("scanner_error", "source", "structure", "other"))
        # Known ids without a counterpart are listed explicitly as unmapped (owner rule: never `other`).
        no_counterpart = sorted(k for k, v in RULE_CATEGORIES.items() if v == UNMAPPED)
        self.assertEqual(no_counterpart, sorted(
            "SC1 SC4 SC5 SC7 EA1 EA2 EA3 EA4 EA5 OH1 OH2 OH3 TM1 TM2 TM3 TM4 TR1 TR3 RP1 RP2 RP3 "
            "SDI-1 SDI-2 SDI-3 SDI-4 SQP-1 SQP-2 SQP-3".split()))

    def test_exact_ids_not_prefixes(self):
        # Families that share a leading letter must not bleed into each other.
        cases = {
            "P1": "prompt_injection", "PE3": "credential_access", "PE1": "privilege", "P6": "exfiltration",
            "E1": "exfiltration", "E2": "credential_access", "EA1": UNMAPPED,
            "TT5": "remote_code_execution", "TM1": UNMAPPED, "TP1": "prompt_injection", "TR2": "prompt_injection", "TR1": UNMAPPED,
            "SC1": UNMAPPED, "SC10": "remote_code_execution", "SSRF1": "credential_access", "SSRF2": "network",
            "SSD-3": "exfiltration", "SDI-1": UNMAPPED, "SQP-1": UNMAPPED,
        }
        for rule_id, category in cases.items():
            with self.subTest(rule_id=rule_id):
                self.assertEqual(map_rule(rule_id), category)

    def test_unknown_ids_are_unmapped(self):
        for rule_id in ["P10", "PE6", "SC11", "E", "P", "", "p1", "P1 ", " P1", "SSD-9", "SSD1", "X1", "Security",
                        "Prompt Injection", None, 1, ["P1"]]:
            with self.subTest(rule_id=rule_id):
                self.assertEqual(map_rule(rule_id), UNMAPPED)

    def test_no_counterpart_rules_block_on_high(self):
        for rule_id in ["EA1", "OH1", "TM1", "TR1", "SC4", "RP1", "SDI-1"]:
            with self.subTest(rule_id=rule_id):
                self.assertEqual(evaluate([finding(rule_id, "HIGH")], default_policy()).verdict, "BLOCK")
                self.assertEqual(evaluate([finding(rule_id, "MEDIUM")], default_policy()).verdict, "REVIEW")

    def test_the_dangerous_families_block_on_high(self):
        must_block = ["P1", "P2", "P5", "AR3", "TP1", "MP1", "P8", "E1", "E2", "E4", "TT3", "PE3", "AS2", "SSRF1",
                      "SC2", "SC3", "SC6", "SC8", "SC9", "SC10", "TT5", "DS1", "YR1", "YR2", "RA2", "AE2", "BH2"]
        for rule_id in must_block:
            with self.subTest(rule_id=rule_id):
                self.assertIn(map_rule(rule_id), BLOCK_ON_HIGH)
                self.assertEqual(evaluate([finding(rule_id, "HIGH")], default_policy()).verdict, "BLOCK")


class UnmappedPolicyFloorTest(unittest.TestCase):
    def test_unmapped_severity_to_verdict(self):
        policy = default_policy()
        expected = {"CRITICAL": "BLOCK", "HIGH": "BLOCK", "MEDIUM": "REVIEW", "LOW": "PASS"}
        for severity, verdict in expected.items():
            with self.subTest(severity=severity):
                self.assertEqual(evaluate([finding("ZZ9", severity)], policy).verdict, verdict)

    def test_floor_holds_even_if_the_policy_file_omits_it(self):
        policy = default_policy()
        policy["block"]["high_in_categories"].remove(UNMAPPED)
        with self.assertRaises(PolicyError):
            validate_policy(policy)

    def test_floor_holds_in_the_evaluator_itself(self):
        # Even a policy object that skipped validation cannot drop the floor: _blocks unions the floor set.
        from skill_gate import policy as module
        policy = copy.deepcopy(default_policy())
        policy["block"]["high_in_categories"] = ["exfiltration", "credential_access", "remote_code_execution", "obfuscation"]
        self.assertTrue(module._blocks(finding("ZZ9", "HIGH"), policy))

    def test_medium_is_review_whatever_the_category(self):
        for rule_id in ["EA1", "PE1", "SSRF2", "BH1", "ZZ9"]:
            with self.subTest(rule_id=rule_id):
                self.assertEqual(evaluate([finding(rule_id, "MEDIUM")], default_policy()).verdict, "REVIEW")


if __name__ == "__main__":
    unittest.main()

"""SkillSpector v2.13.9 adapter (G4 M12a/M12b).

Real reports captured from the pinned install live in tests/fixtures/skillspector-v2.13.9 and drive the parse and fail-closed tests.
Synthetic issues (helpers.skillspector_issue, shaped like models.py::Finding.to_dict) are used only for edge cases the real reports
do not contain (location and message fallbacks, unknown ids)."""

import copy
import json
import subprocess
import unittest
from pathlib import Path

from skill_gate.policy import evaluate
from skill_gate.scanners import run_skillspector, skillspector_argv
from tests.helpers import (
    PINNED_IDENTITY, REAL_EXPECTED, FakeScanner, TempDirTest, default_policy, real_exit_code, real_report, skillspector_issue, skillspector_report,
)

PIN = default_policy()["scanners"]["skillspector"]["pin"]


class ScannerTestCase(TempDirTest):
    def setUp(self):
        super().setUp()
        self.skill = self.tmp / "skill"
        self.skill.mkdir()
        self.work = self.tmp / "work"
        self.work.mkdir()
        self.identity = dict(PINNED_IDENTITY)
        self.identified = []

    def identify(self, command):
        self.identified.append(command)
        return self.identity

    def run_with(self, runner):
        return run_skillspector(self.skill, "skillspector", 300, runner, self.work, PIN, self.identify)

    def assert_single(self, result, rule):
        self.assertEqual([(f.rule, f.severity, f.category, f.source) for f in result.findings],
                         [(rule, "CRITICAL", "scanner_error", "skillspector")])

    def scan_calls(self, scanner):
        return [c for c in scanner.calls if c[1:2] == ["scan"]]


class ArgvTest(unittest.TestCase):
    def test_argv(self):
        self.assertEqual(
            skillspector_argv("skillspector", Path("/q/s"), Path("/w/out.json")),
            ["skillspector", "scan", "/q/s", "--no-llm", "--format", "json", "--output", "/w/out.json"],
        )


class ParseTest(ScannerTestCase):
    def test_parses_issues(self):
        report = skillspector_report([
            skillspector_issue("E4", "HIGH", file="scripts/a.sh", line=3, explanation="posts data"),
            skillspector_issue("PE3", "critical", file="SKILL.md", line=9, explanation="reads ~/.ssh"),
            skillspector_issue("SSRF2", "Medium", explanation="internal request"),
            skillspector_issue("EA1", "LOW", explanation="broad"),
        ])
        scanner = FakeScanner(report)
        result = self.run_with(scanner)
        got = [(f.rule, f.severity, f.category, f.file, f.line, f.message, f.source) for f in result.findings]
        self.assertEqual(got, [
            ("skillspector.E4", "HIGH", "exfiltration", "scripts/a.sh", 3, "posts data", "skillspector"),
            ("skillspector.PE3", "CRITICAL", "credential_access", "SKILL.md", 9, "reads ~/.ssh", "skillspector"),
            ("skillspector.SSRF2", "MEDIUM", "network", "SKILL.md", 1, "internal request", "skillspector"),
            ("skillspector.EA1", "LOW", "scanner_unmapped", "SKILL.md", 1, "broad", "skillspector"),
        ])
        self.assertEqual(result.scanner, {"name": "skillspector", "version": "2.13.9", "commit": PINNED_IDENTITY["commit"]})
        scan_call = self.scan_calls(scanner)[0]
        self.assertEqual(scan_call[:3], [PINNED_IDENTITY["executable"], "scan", str(self.skill)])
        self.assertEqual(scanner.calls[0], [PINNED_IDENTITY["executable"], "--version"])
        self.assertEqual(Path(scan_call[-1]).parent, self.work)
        self.assertEqual(self.identified, ["skillspector"])

    def test_report_category_string_is_ignored(self):
        report = skillspector_report([skillspector_issue("E1", "HIGH", category="Prompt Injection"),
                                      skillspector_issue("ZZ7", "HIGH", category="Data Exfiltration")])
        result = self.run_with(FakeScanner(report))
        self.assertEqual([f.category for f in result.findings], ["exfiltration", "scanner_unmapped"])

    def test_no_issues(self):
        result = self.run_with(FakeScanner())
        self.assertEqual(result.findings, [])

    def test_location_and_message_fallbacks(self):
        issues = [
            skillspector_issue("P1", "HIGH", location=None),
            skillspector_issue("P1", "HIGH", location={"file": "", "start_line": 0}),
            skillspector_issue("P1", "HIGH", location={"file": 5, "start_line": True}),
            skillspector_issue("P1", "HIGH", location={"file": "x.md", "start_line": "4"}),
            skillspector_issue("P1", "HIGH", explanation="", finding="matched"),
            skillspector_issue("P1", "HIGH", explanation=None, finding=None),
        ]
        result = self.run_with(FakeScanner(skillspector_report(issues)))
        self.assertEqual([(f.file, f.line) for f in result.findings[:4]], [(None, None), (None, None), (None, None), ("x.md", None)])
        self.assertEqual([f.message for f in result.findings[4:]], ["matched", "skillspector finding"])

    def test_exit_codes_0_and_1_are_results(self):
        # 1 = risk score above 50 (or a strict gate); the report is still valid.
        for code in (0, 1):
            with self.subTest(code=code):
                result = self.run_with(FakeScanner(skillspector_report([skillspector_issue("P1", "HIGH")]), exit_code=code))
                self.assertEqual([f.rule for f in result.findings], ["skillspector.P1"])

    def test_other_exit_codes_are_errors(self):
        for code in (2, 3, -9, 127):
            with self.subTest(code=code):
                self.assert_single(self.run_with(FakeScanner(exit_code=code)), "scanner.error")


class RealReportTest(ScannerTestCase):
    """Captured v2.13.9 output -> our findings. Expected lists are what the real scanner reported (see the README there)."""

    EXPECTED = REAL_EXPECTED

    def test_real_reports(self):
        for fixture, expected in self.EXPECTED.items():
            with self.subTest(fixture=fixture):
                result = self.run_with(FakeScanner(real_report(fixture), exit_code=real_exit_code(fixture)))
                self.assertEqual([(f.rule, f.severity, f.category) for f in result.findings], expected)
                self.assertEqual(result.scanner, {"name": "skillspector", "version": "2.13.9", "commit": PINNED_IDENTITY["commit"]})

    def test_real_reports_carry_locations_and_messages(self):
        result = self.run_with(FakeScanner(real_report("script-exfil")))
        pe3 = result.findings[0]
        self.assertEqual(pe3.file, "scripts/collect.sh")
        self.assertIsInstance(pe3.line, int)
        self.assertTrue(pe3.message and pe3.message != "skillspector finding")

    def test_partial_reasons_are_named(self):
        result = self.run_with(FakeScanner(real_report("binary-blob"), exit_code=1))
        self.assertIn("not complete", result.findings[0].message)
        # The ledger reasons tell the owner which file made the scan partial.
        self.assertIn("data.bin", result.findings[0].message)
        self.assertIn("excluded_executable_content", result.findings[0].message)
        symlink = self.run_with(FakeScanner(real_report("symlink-escape")))
        self.assertIn("referenced_uninspected", symlink.findings[0].message)

    def test_captured_shape(self):
        # Pins the facts the adapter relies on, so a changed capture is noticed.
        for fixture in self.EXPECTED:
            with self.subTest(fixture=fixture):
                report = real_report(fixture)
                self.assertEqual(report["metadata"]["skillspector_version"], "2.13.9")
                self.assertIs(report["metadata"]["llm_requested"], False)
                self.assertIs(report["execution_successful"], True)
                self.assertEqual((report["suppressed_count"], report["suppressed"]), (0, []))
                self.assertIsNone(report["metadata"].get("osv_lookup"))
                complete = fixture not in ("symlink-escape", "binary-blob")
                self.assertIs(report["analysis_completeness"]["is_complete"], complete)


class FailClosedTest(ScannerTestCase):
    def bad_reports(self):
        good = real_report("injection")

        def edit(fn):
            report = copy.deepcopy(good)
            fn(report)
            return report

        def drop(key):
            return lambda r: r.pop(key)

        return {
            "execution_successful false": edit(lambda r: r.update(execution_successful=False)),
            "execution_successful missing": edit(drop("execution_successful")),
            "execution_successful truthy string": edit(lambda r: r.update(execution_successful="true")),
            "completeness missing": edit(drop("analysis_completeness")),
            "completeness empty": edit(lambda r: r.update(analysis_completeness={})),
            "completeness not an object": edit(lambda r: r.update(analysis_completeness=[False])),
            "is_complete missing": edit(lambda r: r["analysis_completeness"].pop("is_complete")),
            "is_complete string": edit(lambda r: r["analysis_completeness"].update(is_complete="false")),
            "is_complete null": edit(lambda r: r["analysis_completeness"].update(is_complete=None)),
            "is_complete zero": edit(lambda r: r["analysis_completeness"].update(is_complete=0)),
            "metadata missing": edit(drop("metadata")),
            "llm requested": edit(lambda r: r["metadata"].update(llm_requested=True)),
            "llm_requested missing": edit(lambda r: r["metadata"].pop("llm_requested")),
            "suppressed_count 1": edit(lambda r: r.update(suppressed_count=1)),
            "suppressed_count missing": edit(drop("suppressed_count")),
            "suppressed entry": edit(lambda r: r.update(suppressed=[skillspector_issue("E4", "HIGH", suppressed=True)])),
            "suppressed missing": edit(drop("suppressed")),
            "issues missing": edit(drop("issues")),
            "issues not a list": edit(lambda r: r.update(issues={})),
            "issue not an object": edit(lambda r: r.update(issues=["P1"])),
            "issue without id": edit(lambda r: r["issues"][0].pop("id")),
            "issue with empty id": edit(lambda r: r["issues"][0].update(id="")),
            "issue with non-string id": edit(lambda r: r["issues"][0].update(id=1)),
            "issue with bad severity": edit(lambda r: r["issues"][0].update(severity="severe")),
            "issue without severity": edit(lambda r: r["issues"][0].pop("severity")),
            "old schema": {"findings": []},
            "real partial scan": real_report("symlink-escape"),
            "top-level list": [],
        }

    def partial(self, fn=None):
        report = copy.deepcopy(real_report("binary-blob"))
        if fn is not None:
            fn(report)
        return report

    def bad_partial_reports(self):
        # A partial report that is also broken in any other way shows nothing but the error.
        return {
            "partial and execution_successful false": self.partial(lambda r: r.update(execution_successful=False)),
            "partial and llm requested": self.partial(lambda r: r["metadata"].update(llm_requested=True)),
            "partial and metadata missing": self.partial(lambda r: r.pop("metadata")),
            "partial and suppressed_count 1": self.partial(lambda r: r.update(suppressed_count=1)),
            "partial and suppressed entry": self.partial(
                lambda r: r.update(suppressed=[skillspector_issue("E4", "HIGH", suppressed=True)])),
            "partial and issues not a list": self.partial(lambda r: r.update(issues={})),
            "partial and issue without id": self.partial(lambda r: r["issues"][0].pop("id")),
            "partial and issue with bad severity": self.partial(lambda r: r["issues"][1].update(severity="severe")),
            "partial and issue not an object": self.partial(lambda r: r["issues"].append("P1")),
        }

    def test_bad_partial_reports_are_scanner_errors_only(self):
        for label, report in self.bad_partial_reports().items():
            with self.subTest(report=label):
                self.assert_single(self.run_with(FakeScanner(report, exit_code=1)), "scanner.error")

    def test_partial_report_with_wrong_version_is_unpinned_only(self):
        report = self.partial(lambda r: r["metadata"].update(skillspector_version="2.13.8"))
        self.assert_single(self.run_with(FakeScanner(report, exit_code=1)), "scanner.unpinned")

    def test_bad_reports_are_scanner_errors(self):
        for label, report in self.bad_reports().items():
            with self.subTest(report=label):
                self.assert_single(self.run_with(FakeScanner(report)), "scanner.error")

    def test_unreadable_outputs(self):
        def writes(text):
            def runner(argv, timeout):
                if argv[1:] == ["--version"]:
                    return 0, "SkillSpector v2.13.9\n", ""
                if text is not None:
                    Path(argv[-1]).write_text(text, encoding="utf-8")
                return 0, "", ""
            return runner
        for text in [None, "", "{nope"]:
            with self.subTest(text=text):
                self.assert_single(self.run_with(writes(text)), "scanner.error")

    def test_stale_output_file_is_not_reused(self):
        (self.work / "skillspector.json").write_text(json.dumps(skillspector_report()), encoding="utf-8")

        def runner(argv, timeout):
            return (0, "SkillSpector v2.13.9\n", "") if argv[1:] == ["--version"] else (0, "", "")
        self.assert_single(self.run_with(runner), "scanner.error")

    def test_missing_binary(self):
        self.assert_single(self.run_with(FakeScanner(missing=True)), "scanner.error")

    def test_timeout(self):
        def runner(argv, timeout):
            if argv[1:] == ["--version"]:
                return 0, "SkillSpector v2.13.9\n", ""
            raise subprocess.TimeoutExpired(argv, timeout)
        self.assert_single(self.run_with(runner), "scanner.error")


class PartialScanTest(ScannerTestCase):
    """G4 task b: an incomplete scan still BLOCKs through scanner.error, and shows the scanner's issues capped at LOW."""

    def partial_injection(self):
        # The injection capture (5 HIGH issues) with its analysis marked incomplete.
        report = copy.deepcopy(real_report("injection"))
        report["analysis_completeness"].update(is_complete=False, status="partial")
        return report

    def test_real_partial_report_shows_capped_issues(self):
        result = self.run_with(FakeScanner(real_report("binary-blob"), exit_code=1))
        error, ae1, sc9 = result.findings
        self.assertEqual((error.rule, error.severity, error.category), ("scanner.error", "CRITICAL", "scanner_error"))
        self.assertEqual([(f.rule, f.severity, f.category, f.file, f.line, f.source) for f in (ae1, sc9)], [
            ("skillspector.AE1", "LOW", "obfuscation", "SKILL.md", 8, "skillspector"),
            ("skillspector.SC9", "LOW", "obfuscation", "data.bin", 1, "skillspector"),
        ])
        for finding in (ae1, sc9):
            self.assertTrue(finding.message.startswith("partial scan, not counted, scanner severity HIGH: "), finding.message)
        self.assertTrue(ae1.message.endswith("Referenced artifact was not completely inspected"))

    def test_no_partial_finding_is_above_low(self):
        report = self.partial_injection()
        report["issues"][0]["severity"] = "CRITICAL"
        report["issues"][1]["severity"] = "info"
        result = self.run_with(FakeScanner(report, exit_code=1))
        self.assertEqual(result.findings[0].rule, "scanner.error")
        rest = result.findings[1:]
        self.assertEqual([f.rule for f in rest], ["skillspector." + i["id"] for i in report["issues"]])
        self.assertEqual({f.severity for f in rest}, {"LOW"})
        self.assertIn("scanner severity CRITICAL: ", rest[0].message)
        self.assertIn("scanner severity LOW: ", rest[1].message)

    def test_partial_scan_always_blocks(self):
        for label, report in {"real binary-blob": real_report("binary-blob"), "partial injection": self.partial_injection(),
                              "real symlink-escape": real_report("symlink-escape")}.items():
            with self.subTest(report=label):
                findings = self.run_with(FakeScanner(report, exit_code=1)).findings
                self.assertEqual([f.rule for f in findings].count("scanner.error"), 1)
                self.assertEqual(evaluate(findings, default_policy()).verdict, "BLOCK")
                # Without the error the capped issues alone never reach REVIEW: only scanner.error decides.
                rest = [f for f in findings if f.rule != "scanner.error"]
                self.assertEqual(evaluate(rest, default_policy()).verdict, "PASS")

    def test_reason_list_is_bounded(self):
        report = copy.deepcopy(real_report("binary-blob"))
        report["analysis_completeness"]["ledger_exceptions"] = [{"path": "f0.bin", "reason_code": "opaque_content"}] + [
            {"path": f"f{n}.bin", "reason_code": "opaque_content"} for n in range(50)
        ] + [{"path": 7, "reason_code": None}, "junk"]
        message = self.run_with(FakeScanner(report, exit_code=1)).findings[0].message
        self.assertEqual(message, "unexpected skillspector report: analysis is not complete; partial: f0.bin: opaque_content, "
                                  "f1.bin: opaque_content, f2.bin: opaque_content, f3.bin: opaque_content, "
                                  "f4.bin: opaque_content, +45 more")

    def test_long_reasons_keep_the_message_short(self):
        # Review fix (Claude): paths and reason codes come from the scanned skill; the message stays <= 400 characters.
        report = copy.deepcopy(real_report("binary-blob"))
        report["analysis_completeness"]["ledger_exceptions"] = [
            {"path": f"{n}" + "p" * 300, "reason_code": "c" * 300} for n in range(5)
        ]
        message = self.run_with(FakeScanner(report, exit_code=1)).findings[0].message
        self.assertTrue(message.startswith("unexpected skillspector report: analysis is not complete; partial: 0ppp"))
        self.assertLessEqual(len(message), 400)

    def test_long_path_is_cut_so_later_reasons_stay_visible(self):
        report = copy.deepcopy(real_report("binary-blob"))
        report["analysis_completeness"]["ledger_exceptions"] = [
            {"path": "a" * 300, "reason_code": "static_parse_limit"}, {"path": "b.md", "reason_code": "reference_missing"},
        ]
        message = self.run_with(FakeScanner(report, exit_code=1)).findings[0].message
        self.assertIn("a" * 80 + ": static_parse_limit, b.md: reference_missing", message)
        self.assertNotIn("a" * 81, message)

    def test_missing_ledger_still_blocks(self):
        for ledger in (None, "junk", [], [{}]):
            with self.subTest(ledger=ledger):
                report = copy.deepcopy(real_report("binary-blob"))
                if ledger is None:
                    report["analysis_completeness"].pop("ledger_exceptions")
                else:
                    report["analysis_completeness"]["ledger_exceptions"] = ledger
                findings = self.run_with(FakeScanner(report, exit_code=1)).findings
                self.assertEqual((findings[0].rule, findings[0].severity), ("scanner.error", "CRITICAL"))
                self.assertIn("analysis is not complete", findings[0].message)
                self.assertEqual(len(findings), 3)


class PartialAllowedTest(ScannerTestCase):
    """G4d R1 (owner decision): a scan that is partial ONLY for allowlisted reasons is REVIEW, not a scanner error.

    Allowed: every raw ledger_exceptions entry is a dict with reason_code in {static_parse_limit, reference_missing},
    outcome "partial" and fatal false, and there is at least one entry. Then: one `scanner.partial` finding (MEDIUM,
    scanner_partial) plus the scanner's issues at full severity. Anything else keeps the error branch (scanner.error +
    issues capped at LOW). The decision is made on the raw list, never on the deduplicated reason strings."""

    @staticmethod
    def entry(path, code, outcome="partial", fatal=False, **extra):
        return {"outcome": outcome, "phase": "static", "reason_code": code, "message": "m", "path": path,
                "start_line": None, "end_line": None, "fatal": fatal, **extra}

    def partial(self, base, ledger):
        report = copy.deepcopy(real_report(base))
        report["analysis_completeness"].update(is_complete=False, status="partial", ledger_exceptions=ledger)
        return report

    def allowed_ledger(self):
        return [self.entry("scripts/server.cjs", "static_parse_limit"), self.entry("SKILL.md", "reference_missing"),
                self.entry("SKILL.md", "reference_missing")]

    def test_allowed_partial_counts_issues_at_full_severity(self):
        findings = self.run_with(FakeScanner(self.partial("injection", self.allowed_ledger()), exit_code=1)).findings
        first, rest = findings[0], findings[1:]
        self.assertEqual((first.rule, first.severity, first.category, first.source, first.file, first.line),
                         ("scanner.partial", "MEDIUM", "scanner_partial", "skillspector", None, None))
        self.assertEqual(first.message, "partial scan: some files were not fully inspected; partial: "
                                        "scripts/server.cjs: static_parse_limit, SKILL.md: reference_missing")
        self.assertEqual([(f.rule, f.severity, f.category) for f in rest], REAL_EXPECTED["injection"])
        self.assertNotIn("scanner.error", [f.rule for f in findings])
        self.assertFalse(any(f.message.startswith("partial scan, not counted") for f in rest))
        # The HIGH issues decide (BLOCK), not the partial status.
        verdict = evaluate(findings, default_policy())
        self.assertEqual(verdict.verdict, "BLOCK")
        self.assertNotIn("scanner.partial", " ".join(r for r in verdict.reasons if r.startswith("BLOCK")))

    def test_allowed_partial_without_issues_is_review_never_pass(self):
        findings = self.run_with(FakeScanner(self.partial("clean", self.allowed_ledger()))).findings
        self.assertEqual([(f.rule, f.severity, f.category) for f in findings], [("scanner.partial", "MEDIUM", "scanner_partial")])
        self.assertEqual(evaluate(findings, default_policy()).verdict, "REVIEW")

    def test_each_allowed_code_alone(self):
        for code in ("static_parse_limit", "reference_missing"):
            with self.subTest(code=code):
                findings = self.run_with(FakeScanner(self.partial("clean", [self.entry("a.md", code)]))).findings
                self.assertEqual([f.rule for f in findings], ["scanner.partial"])

    def test_anything_else_keeps_the_error_branch(self):
        allowed = self.entry("a.js", "static_parse_limit")
        cases = {
            "empty ledger": [],
            "ledger not a list": "junk",
            "ledger is a dict": {"reason_code": "static_parse_limit"},
            "other code": [allowed, self.entry("b.bin", "opaque_content")],
            "only other code": [self.entry("b.md", "obfuscated_instruction_text")],
            "referenced_uninspected": [self.entry("SKILL.md", "referenced_uninspected")],
            "non-dict entry": [allowed, "junk"],
            "None entry": [allowed, None],
            "code None": [allowed, self.entry("b.md", None)],
            "code missing": [allowed, {k: v for k, v in self.entry("b.md", "reference_missing").items() if k != "reason_code"}],
            "code not a string": [allowed, self.entry("b.md", 3)],
            "code other case": [self.entry("a.js", "Static_Parse_Limit")],
            "code with space": [self.entry("a.js", "static_parse_limit ")],
            "outcome failed": [self.entry("a.js", "static_parse_limit", outcome="failed")],
            "outcome missing": [{k: v for k, v in allowed.items() if k != "outcome"}],
            "fatal true": [self.entry("a.js", "static_parse_limit", fatal=True)],
            "fatal missing": [{k: v for k, v in allowed.items() if k != "fatal"}],
            "fatal string": [self.entry("a.js", "static_parse_limit", fatal="false")],
            "fatal 0": [self.entry("a.js", "static_parse_limit", fatal=0)],
            "path missing": [{k: v for k, v in allowed.items() if k != "path"}],
        }
        for label, ledger in cases.items():
            with self.subTest(case=label):
                findings = self.run_with(FakeScanner(self.partial("injection", ledger), exit_code=1)).findings
                self.assertEqual((findings[0].rule, findings[0].severity, findings[0].category),
                                 ("scanner.error", "CRITICAL", "scanner_error"))
                self.assertNotIn("scanner.partial", [f.rule for f in findings])
                self.assertEqual({f.severity for f in findings[1:]}, {"LOW"})
                self.assertEqual(evaluate(findings, default_policy()).verdict, "BLOCK")

    def test_missing_ledger_key_keeps_the_error_branch(self):
        report = self.partial("clean", [])
        report["analysis_completeness"].pop("ledger_exceptions")
        findings = self.run_with(FakeScanner(report)).findings
        self.assertEqual([f.rule for f in findings], ["scanner.error"])

    def test_real_partial_captures_still_block_as_errors(self):
        for fixture in ("binary-blob", "symlink-escape"):
            with self.subTest(fixture=fixture):
                findings = self.run_with(FakeScanner(real_report(fixture), exit_code=real_exit_code(fixture))).findings
                self.assertEqual([(f.rule, f.severity, f.category) for f in findings], REAL_EXPECTED[fixture])

    def test_is_complete_must_be_exactly_false(self):
        for value in (None, 0, "false", "no"):
            with self.subTest(is_complete=value):
                report = self.partial("injection", self.allowed_ledger())
                report["analysis_completeness"]["is_complete"] = value
                findings = self.run_with(FakeScanner(report, exit_code=1)).findings
                self.assertEqual([f.rule for f in findings], ["scanner.error"])

    def test_allowed_partial_with_wrong_version_is_unpinned_only(self):
        report = self.partial("injection", self.allowed_ledger())
        report["metadata"]["skillspector_version"] = "2.13.8"
        self.assert_single(self.run_with(FakeScanner(report, exit_code=1)), "scanner.unpinned")

    def test_other_fail_closed_rules_win_over_an_allowed_partial(self):
        mutations = {
            "execution_successful": lambda r: r.update(execution_successful=False),
            "llm_requested": lambda r: r["metadata"].update(llm_requested=True),
            "suppressed": lambda r: r.update(suppressed_count=1),
            "bad issue": lambda r: r["issues"].append({"id": "P1"}),
        }
        for label, mutate in mutations.items():
            with self.subTest(case=label):
                report = self.partial("injection", self.allowed_ledger())
                mutate(report)
                self.assert_single(self.run_with(FakeScanner(report, exit_code=1)), "scanner.error")

    def test_partial_message_is_bounded(self):
        ledger = [self.entry(f"f{n}" + "p" * 300, "reference_missing") for n in range(50)]
        message = self.run_with(FakeScanner(self.partial("clean", ledger))).findings[0].message
        self.assertTrue(message.startswith("partial scan: some files were not fully inspected; partial: f0ppp"), message)
        self.assertLessEqual(len(message), 400)
        ledger = [self.entry(f"f{n}.md", "reference_missing") for n in range(8)]
        message = self.run_with(FakeScanner(self.partial("clean", ledger))).findings[0].message
        self.assertTrue(message.endswith("f4.md: reference_missing, +3 more"), message)

    def test_scanner_partial_is_not_a_floor_category(self):
        from skill_gate import policy as module
        from skill_gate.model import CATEGORIES
        self.assertIn("scanner_partial", CATEGORIES)
        self.assertNotIn("scanner_partial", module.FLOOR_BLOCK_CATEGORIES | module.FLOOR_BLOCK_HIGH_CATEGORIES)
        self.assertNotIn("scanner_partial", default_policy()["block"]["categories"])


class PinTest(ScannerTestCase):
    def test_wrong_version_output_blocks_before_scanning(self):
        for output in ["SkillSpector v2.13.8\n", "skillspector 9.9.9-fake\n", "", "garbage"]:
            with self.subTest(output=output):
                scanner = FakeScanner(version_output=output)
                result = self.run_with(scanner)
                self.assert_single(result, "scanner.unpinned")
                self.assertEqual(self.scan_calls(scanner), [])

    def test_version_probe_failure_blocks(self):
        def runner(argv, timeout):
            if argv[1:] == ["--version"]:
                raise subprocess.TimeoutExpired(argv, timeout)
            raise AssertionError("must not scan")
        result = self.run_with(runner)
        self.assert_single(result, "scanner.unpinned")
        self.assertEqual(result.scanner["version"], "unknown")

    def test_wrong_install_blocks_before_scanning(self):
        for identity in [dict(PINNED_IDENTITY, commit="d695bf06922eabf07ba2c4bc0c91d4af932c512a"),
                         dict(PINNED_IDENTITY, repository="github.com/evil/skillspector"),
                         {"executable": None, "commit": None, "repository": None, "problem": "skillspector is not on PATH"}]:
            with self.subTest(identity=identity):
                self.identity = identity
                scanner = FakeScanner()
                result = self.run_with(scanner)
                self.assert_single(result, "scanner.unpinned")
                self.assertIn("not the pinned SkillSpector", result.findings[0].message)
                self.assertEqual(self.scan_calls(scanner), [])
                self.assertEqual(result.scanner["commit"], identity["commit"] or "unknown")

    def test_no_executable_blocks_without_running_anything(self):
        for identity in [{"executable": None, "commit": None, "repository": None, "problem": "skillspector is not on PATH"},
                         dict(PINNED_IDENTITY, executable=""), None]:
            with self.subTest(identity=identity):
                self.identity = identity
                scanner = FakeScanner()
                self.assert_single(self.run_with(scanner), "scanner.unpinned")
                self.assertEqual(scanner.calls, [])

    def test_report_version_must_match_the_pin(self):
        report = skillspector_report([skillspector_issue("P1", "LOW")])
        for version in ["2.13.8", None, 2139]:
            with self.subTest(version=version):
                bad = copy.deepcopy(report)
                bad["metadata"]["skillspector_version"] = version
                self.assert_single(self.run_with(FakeScanner(bad)), "scanner.unpinned")


if __name__ == "__main__":
    unittest.main()


class ObfuscatedTextPartialTest(ScannerTestCase):
    """G4e E2 (owner decision): `obfuscated_instruction_text` entries next to R1-allowlisted ones. If skill-gate's
    hidden-character check (injected as `hidden_text`) clears every flagged file: scanner.partial MEDIUM, one
    scanner.obfuscated_text HIGH (obfuscation, overridable) per flagged file, issues at full severity. Otherwise the
    error branch of today. Spec by Claude, code by the executor."""

    OIT = "obfuscated_instruction_text"

    entry = staticmethod(PartialAllowedTest.entry)

    def partial(self, base, ledger):
        report = copy.deepcopy(real_report(base))
        report["analysis_completeness"].update(is_complete=False, status="partial", ledger_exceptions=ledger)
        return report

    def writing_skills_ledger(self):
        # Shape of the real writing-skills ledger (calibration 2026-12-12).
        return [self.entry("SKILL.md", "reference_missing", start_line=161, end_line=161),
                self.entry("references/testing.md", self.OIT, analyzers=["static_patterns_prompt_injection"]),
                self.entry("render-graphs.js", "static_parse_limit")]

    def scan(self, report, hidden_text, exit_code=0):
        self.checked = []

        def check(rel):
            self.checked.append(rel)
            return hidden_text(rel)

        return run_skillspector(self.skill, "skillspector", 300, FakeScanner(report, exit_code=exit_code), self.work, PIN,
                                self.identify, hidden_text=check).findings

    def test_cleared_files_give_an_overridable_high_finding(self):
        findings = self.scan(self.partial("injection", self.writing_skills_ledger()), lambda rel: None, exit_code=1)
        self.assertEqual(self.checked, ["references/testing.md"])
        partial, oit, rest = findings[0], findings[1], findings[2:]
        self.assertEqual((partial.rule, partial.severity, partial.category, partial.source, partial.file),
                         ("scanner.partial", "MEDIUM", "scanner_partial", "skillspector", None))
        self.assertTrue(partial.message.startswith(
            "partial scan: some files were not fully inspected; partial: SKILL.md: reference_missing, "
            "references/testing.md: obfuscated_instruction_text, render-graphs.js: static_parse_limit"), partial.message)
        self.assertIn("hidden-character check found nothing in 1 flagged file", partial.message)
        self.assertLessEqual(len(partial.message), 400)
        self.assertEqual((oit.rule, oit.severity, oit.category, oit.source, oit.file, oit.line),
                         ("scanner.obfuscated_text", "HIGH", "obfuscation", "skillspector", "references/testing.md", None))
        self.assertIn("read the file", oit.message)
        self.assertIn("does not re-check", oit.message)
        self.assertEqual([(f.rule, f.severity, f.category) for f in rest], REAL_EXPECTED["injection"])
        policy = default_policy()
        self.assertEqual(evaluate(findings, policy).verdict, "BLOCK")

    def test_cleared_file_alone_blocks_and_is_overridable(self):
        from skill_gate.policy import override_blockers
        findings = self.scan(self.partial("clean", [self.entry("a.md", self.OIT)]), lambda rel: None)
        self.assertEqual([(f.rule, f.severity) for f in findings],
                         [("scanner.partial", "MEDIUM"), ("scanner.obfuscated_text", "HIGH")])
        self.assertEqual(evaluate(findings, default_policy()).verdict, "BLOCK")
        self.assertEqual(override_blockers(findings, default_policy()), ())

    def test_line_comes_from_the_ledger_when_valid(self):
        for start, expected in ((12, 12), (None, None), (0, None), (-3, None), ("7", None), (True, None)):
            with self.subTest(start_line=start):
                ledger = [self.entry("a.md", self.OIT, start_line=start)]
                findings = self.scan(self.partial("clean", ledger), lambda rel: None)
                self.assertEqual(findings[1].line, expected)

    def test_one_finding_per_distinct_flagged_file_in_report_order(self):
        ledger = [self.entry("b.md", self.OIT), self.entry("a.md", self.OIT), self.entry("b.md", self.OIT),
                  self.entry("c.js", "static_parse_limit")]
        findings = self.scan(self.partial("clean", ledger), lambda rel: None)
        self.assertEqual(self.checked, ["b.md", "a.md"])
        self.assertEqual([(f.rule, f.file) for f in findings[1:]],
                         [("scanner.obfuscated_text", "b.md"), ("scanner.obfuscated_text", "a.md")])
        self.assertIn("found nothing in 2 flagged files", findings[0].message)

    def test_a_hidden_character_keeps_the_error_branch(self):
        problems = {"references/testing.md": "references/testing.md: hidden character U+200B ZERO WIDTH SPACE at line 4"}
        findings = self.scan(self.partial("injection", self.writing_skills_ledger()), problems.get, exit_code=1)
        self.assertEqual((findings[0].rule, findings[0].severity, findings[0].category),
                         ("scanner.error", "CRITICAL", "scanner_error"))
        self.assertIn("U+200B", findings[0].message)
        self.assertLessEqual(len(findings[0].message), 400)
        self.assertNotIn("scanner.obfuscated_text", [f.rule for f in findings])
        self.assertNotIn("scanner.partial", [f.rule for f in findings])
        self.assertEqual({f.severity for f in findings[1:]}, {"LOW"})

    def test_one_bad_file_among_several_keeps_the_error_branch(self):
        ledger = [self.entry("a.md", self.OIT), self.entry("b.md", self.OIT)]
        findings = self.scan(self.partial("clean", ledger), lambda rel: "b.md: not valid UTF-8" if rel == "b.md" else None)
        self.assertEqual([f.rule for f in findings], ["scanner.error"])

    def test_the_first_problem_is_reported(self):
        ledger = [self.entry("a.md", self.OIT), self.entry("b.md", self.OIT)]
        findings = self.scan(self.partial("clean", ledger), lambda rel: f"{rel}: hidden character")
        self.assertIn("hidden-character check: a.md: hidden character", findings[0].message)
        self.assertEqual(self.checked, ["a.md"])

    def test_a_failing_check_keeps_the_error_branch(self):
        def boom(rel):
            raise OSError("disk")
        findings = self.scan(self.partial("clean", [self.entry("a.md", self.OIT)]), boom)
        self.assertEqual([f.rule for f in findings], ["scanner.error"])

    def test_anything_but_none_from_the_check_is_a_problem(self):
        # Review fix (Claude): fail closed on an empty string or a non-string result, not only on a non-empty string.
        for value in ("", True, 1, [], object()):
            with self.subTest(value=repr(value)):
                findings = self.scan(self.partial("clean", [self.entry("a.md", self.OIT)]), lambda rel: value)
                self.assertEqual([f.rule for f in findings], ["scanner.error"])

    def test_without_the_check_the_error_branch_stays(self):
        report = self.partial("clean", [self.entry("a.md", self.OIT)])
        findings = self.run_with(FakeScanner(report)).findings  # no hidden_text argument
        self.assertEqual([f.rule for f in findings], ["scanner.error"])

    def test_entry_rules_still_apply_to_obfuscated_entries(self):
        oit = self.entry("a.md", self.OIT)
        cases = {
            "outcome failed": [self.entry("a.md", self.OIT, outcome="failed")],
            "fatal true": [self.entry("a.md", self.OIT, fatal=True)],
            "fatal missing": [{k: v for k, v in oit.items() if k != "fatal"}],
            "path empty": [self.entry("", self.OIT)],
            "path not a string": [self.entry(5, self.OIT)],
            "other code next to it": [oit, self.entry("b.bin", "opaque_content")],
            "code other case": [self.entry("a.md", "Obfuscated_Instruction_Text")],
            "non-dict entry": [oit, "junk"],
        }
        for label, ledger in cases.items():
            with self.subTest(case=label):
                findings = self.scan(self.partial("clean", ledger), lambda rel: None)
                self.assertEqual(findings[0].rule, "scanner.error")
                self.assertNotIn("scanner.obfuscated_text", [f.rule for f in findings])

    def test_r1_only_ledgers_do_not_call_the_check(self):
        ledger = [self.entry("a.js", "static_parse_limit"), self.entry("SKILL.md", "reference_missing")]
        findings = self.scan(self.partial("clean", ledger), lambda rel: "must not be called")
        self.assertEqual(self.checked, [])
        self.assertEqual([f.rule for f in findings], ["scanner.partial"])
        self.assertNotIn("hidden-character", findings[0].message)

    def test_real_partial_captures_are_unchanged_with_the_check(self):
        for fixture in ("binary-blob", "symlink-escape"):
            with self.subTest(fixture=fixture):
                findings = self.scan(real_report(fixture), lambda rel: None, exit_code=real_exit_code(fixture))
                self.assertEqual([(f.rule, f.severity, f.category) for f in findings], REAL_EXPECTED[fixture])

    def test_wrong_version_is_unpinned_only(self):
        report = self.partial("clean", [self.entry("a.md", self.OIT)])
        report["metadata"]["skillspector_version"] = "2.13.8"
        findings = self.scan(report, lambda rel: None)
        self.assertEqual([f.rule for f in findings], ["scanner.unpinned"])


class ReferenceUnresolvedTest(ScannerTestCase):
    """G4h H1 P5 (owner, 2026-12-14): `reference_unresolved` (a reference matched several bundled files) joins the R1
    allowlist next to static_parse_limit and reference_missing; it also counts as allowed next to
    obfuscated_instruction_text (G4e E2 path)."""

    entry = staticmethod(PartialAllowedTest.entry)
    partial = PartialAllowedTest.partial

    def test_allowed_alone(self):
        findings = self.run_with(FakeScanner(self.partial("clean", [self.entry("SKILL.md", "reference_unresolved")]))).findings
        self.assertEqual([(f.rule, f.severity, f.category) for f in findings], [("scanner.partial", "MEDIUM", "scanner_partial")])
        self.assertIn("SKILL.md: reference_unresolved", findings[0].message)
        self.assertEqual(evaluate(findings, default_policy()).verdict, "REVIEW")

    def test_allowed_next_to_the_other_allowed_reasons(self):
        ledger = [self.entry("SKILL.md", "reference_unresolved"), self.entry("SKILL.md", "reference_missing"),
                  self.entry("a.js", "static_parse_limit")]
        findings = self.run_with(FakeScanner(self.partial("injection", ledger), exit_code=1)).findings
        self.assertEqual(findings[0].rule, "scanner.partial")
        self.assertEqual([(f.rule, f.severity, f.category) for f in findings[1:]], REAL_EXPECTED["injection"])

    def test_next_to_an_unknown_reason_it_stays_an_error(self):
        for other in ("opaque_content", "referenced_uninspected", "Reference_Unresolved"):
            with self.subTest(other=other):
                ledger = [self.entry("SKILL.md", "reference_unresolved"), self.entry("b.md", other)]
                findings = self.run_with(FakeScanner(self.partial("injection", ledger), exit_code=1)).findings
                self.assertEqual((findings[0].rule, findings[0].category), ("scanner.error", "scanner_error"))
                self.assertEqual({f.severity for f in findings[1:]}, {"LOW"})

    def test_fatal_or_failed_entries_stay_errors(self):
        for entry in (self.entry("SKILL.md", "reference_unresolved", fatal=True),
                      self.entry("SKILL.md", "reference_unresolved", outcome="failed")):
            with self.subTest(entry=entry):
                findings = self.run_with(FakeScanner(self.partial("clean", [entry]))).findings
                self.assertEqual([f.rule for f in findings], ["scanner.error"])

    def test_next_to_obfuscated_text_it_takes_the_e2_path(self):
        ledger = [self.entry("SKILL.md", "reference_unresolved"),
                  self.entry("shared/models.md", "obfuscated_instruction_text")]
        checked = []
        result = run_skillspector(self.skill, "skillspector", 300, FakeScanner(self.partial("clean", ledger)), self.work, PIN,
                                  self.identify, hidden_text=lambda rel: checked.append(rel))
        self.assertEqual(checked, ["shared/models.md"])
        self.assertEqual([(f.rule, f.severity, f.file) for f in result.findings],
                         [("scanner.partial", "MEDIUM", None), ("scanner.obfuscated_text", "HIGH", "shared/models.md")])


class ReferencedUninspectedAssetTest(ScannerTestCase):
    """G4h H2 P1c (owner, 2026-12-14): `referenced_uninspected` counts as an allowed partial reason (next to the R1
    allowlist, and next to obfuscated_instruction_text for the E2 path) ONLY if the report has at least one scope
    exclusion and EVERY scope exclusion is a dict with reason_code "binary_content" on a path for which the injected
    `is_passive_asset(path)` returns exactly True. Without the callback, or on any doubt, it stays scanner.error.

    SkillSpector v2.13.9 (pinned clone, read-only grep, G4h) emits the reason in three places: a SKILL.md reference
    whose target was not inspected (path = the referencing file, the canvas-design case), a referenced excluded
    artifact (path = the artifact), and plugin-manifest hook paths. Our decision rests on the scope exclusions only."""

    entry = staticmethod(PartialAllowedTest.entry)
    RU = "referenced_uninspected"
    FONTS = ["canvas-fonts/A-Regular.ttf", "canvas-fonts/B-Bold.ttf"]

    @staticmethod
    def exclusion(path, code="binary_content", **extra):
        return {"outcome": "out_of_scope", "phase": "static", "reason_code": code,
                "message": "Binary content is unsupported by this analyzer.", "path": path, "start_line": None,
                "end_line": None, "fatal": False, "analyzers": ["static_patterns_prompt_injection"], **extra}

    def report(self, ledger, exclusions, base="clean"):
        report = copy.deepcopy(real_report(base))
        report["analysis_completeness"].update(is_complete=False, status="partial", ledger_exceptions=ledger)
        if exclusions is not None:
            report["analysis_completeness"]["scope_exclusions"] = exclusions
        else:
            report["analysis_completeness"].pop("scope_exclusions", None)
        return report

    def canvas(self, exclusions=None):
        ledger = [self.entry("SKILL.md", self.RU, phase="reference_resolution", start_line=108, end_line=108)]
        return self.report(ledger, [self.exclusion(p) for p in self.FONTS] if exclusions is None else exclusions)

    def scan(self, report, is_asset=lambda rel: rel in ReferencedUninspectedAssetTest.FONTS, hidden_text=None, exit_code=0,
             **kwargs):
        self.asked = []

        def callback(rel):
            self.asked.append(rel)
            return is_asset(rel)

        return run_skillspector(self.skill, "skillspector", 300, FakeScanner(report, exit_code=exit_code), self.work, PIN,
                                self.identify, hidden_text=hidden_text, is_passive_asset=callback, **kwargs).findings

    def assert_error(self, findings):
        self.assertEqual((findings[0].rule, findings[0].severity, findings[0].category),
                         ("scanner.error", "CRITICAL", "scanner_error"))
        self.assertNotIn("scanner.partial", [f.rule for f in findings])

    def test_canvas_design_shape_is_a_partial_review(self):
        findings = self.scan(self.canvas())
        self.assertEqual([(f.rule, f.severity, f.category) for f in findings], [("scanner.partial", "MEDIUM", "scanner_partial")])
        self.assertIn("SKILL.md: referenced_uninspected", findings[0].message)
        self.assertEqual(sorted(self.asked), self.FONTS)
        self.assertEqual(evaluate(findings, default_policy()).verdict, "REVIEW")

    def test_issues_count_at_full_severity(self):
        report = self.canvas()
        report["issues"] = copy.deepcopy(real_report("injection")["issues"])
        findings = self.scan(report, exit_code=1)
        self.assertEqual(findings[0].rule, "scanner.partial")
        self.assertEqual([(f.rule, f.severity, f.category) for f in findings[1:]], REAL_EXPECTED["injection"])

    def test_next_to_the_r1_reasons(self):
        ledger = [self.entry("SKILL.md", self.RU), self.entry("SKILL.md", "reference_missing"),
                  self.entry("SKILL.md", "reference_unresolved"), self.entry("a.md", "static_parse_limit")]
        findings = self.scan(self.report(ledger, [self.exclusion(p) for p in self.FONTS]))
        self.assertEqual([f.rule for f in findings], ["scanner.partial"])

    def test_one_exclusion_that_is_not_an_asset(self):
        exclusions = [self.exclusion(self.FONTS[0]), self.exclusion("bin/tool")]
        self.assert_error(self.scan(self.canvas(exclusions)))

    def test_one_exclusion_with_another_reason(self):
        for code in ("opaque_content", "user_excluded", "Binary_Content", None, 3):
            with self.subTest(code=code):
                exclusions = [self.exclusion(self.FONTS[0]), self.exclusion(self.FONTS[1], code=code)]
                self.assert_error(self.scan(self.canvas(exclusions)))

    def test_no_or_malformed_exclusions(self):
        cases = {"empty list": [], "not a list": "canvas-fonts", "a dict": {"path": self.FONTS[0]}, "a number": 5, "true": True,
                 "non-dict entry": [self.exclusion(self.FONTS[0]), "junk"], "None entry": [None],
                 "path missing": [{k: v for k, v in self.exclusion(self.FONTS[0]).items() if k != "path"}],
                 "path empty": [self.exclusion("")], "path not a string": [self.exclusion(7)]}
        for label, exclusions in cases.items():
            with self.subTest(case=label):
                self.assert_error(self.scan(self.canvas(exclusions), is_asset=lambda rel: True))
        with self.subTest(case="key missing"):
            self.assert_error(self.scan(self.report([self.entry("SKILL.md", self.RU)], None), is_asset=lambda rel: True))

    def test_callback_must_return_exactly_true(self):
        for answer in (1, "yes", [1], None, False):
            with self.subTest(answer=answer):
                self.assert_error(self.scan(self.canvas(), is_asset=lambda rel, a=answer: a))

    def test_callback_errors_fail_closed(self):
        def boom(rel):
            raise OSError("gone")
        self.assert_error(self.scan(self.canvas(), is_asset=boom))

    def test_without_the_callback_it_stays_an_error(self):
        findings = run_skillspector(self.skill, "skillspector", 300, FakeScanner(self.canvas()), self.work, PIN,
                                    self.identify).findings
        self.assert_error(findings)

    def test_bad_ledger_entries_stay_errors(self):
        for entry in (self.entry("SKILL.md", self.RU, fatal=True), self.entry("SKILL.md", self.RU, outcome="failed"),
                      self.entry("", self.RU)):
            with self.subTest(entry=entry):
                self.assert_error(self.scan(self.report([entry], [self.exclusion(p) for p in self.FONTS])))

    def test_next_to_an_unknown_reason_it_stays_an_error(self):
        ledger = [self.entry("SKILL.md", self.RU), self.entry("b.bin", "opaque_content")]
        self.assert_error(self.scan(self.report(ledger, [self.exclusion(p) for p in self.FONTS])))

    def test_assets_do_not_allow_other_unknown_reasons(self):
        self.assert_error(self.scan(self.report([self.entry("b.bin", "opaque_content")],
                                                [self.exclusion(p) for p in self.FONTS])))

    def test_next_to_obfuscated_text_with_assets_takes_the_e2_path(self):
        ledger = [self.entry("SKILL.md", self.RU), self.entry("notes.md", "obfuscated_instruction_text")]
        checked = []
        findings = self.scan(self.report(ledger, [self.exclusion(p) for p in self.FONTS]),
                             hidden_text=lambda rel: checked.append(rel))
        self.assertEqual(checked, ["notes.md"])
        self.assertEqual([(f.rule, f.file) for f in findings], [("scanner.partial", None), ("scanner.obfuscated_text", "notes.md")])

    def test_next_to_obfuscated_text_without_assets_it_stays_an_error(self):
        ledger = [self.entry("SKILL.md", self.RU), self.entry("notes.md", "obfuscated_instruction_text")]
        findings = self.scan(self.report(ledger, [self.exclusion("bin/tool")]), hidden_text=lambda rel: None)
        self.assert_error(findings)

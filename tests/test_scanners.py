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

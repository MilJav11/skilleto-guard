"""SkillSpector v2.13.9 adapter (G4 M12a). Report shape from the pinned source (nodes/report.py::_format_json,
models.py::Finding.to_dict); the reports here are SYNTHETIC until real captures replace them."""

import copy
import json
import subprocess
import unittest
from pathlib import Path

from skill_gate.scanners import run_skillspector, skillspector_argv
from tests.helpers import PINNED_IDENTITY, FakeScanner, TempDirTest, default_policy, skillspector_issue, skillspector_report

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


class FailClosedTest(ScannerTestCase):
    def bad_reports(self):
        good = skillspector_report([skillspector_issue("P1", "HIGH")])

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
            "completeness partial": edit(lambda r: r["analysis_completeness"].update(is_complete=False, status="partial")),
            "completeness empty": edit(lambda r: r.update(analysis_completeness={})),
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
            "top-level list": [],
        }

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

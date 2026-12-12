import json
import subprocess
import unittest
from pathlib import Path

from skill_gate.scanners import run_skillspector, skillspector_argv
from tests.helpers import FakeScanner, TempDirTest


class ScannerTest(TempDirTest):
    def setUp(self):
        super().setUp()
        self.skill = self.tmp / "skill"
        self.skill.mkdir()
        self.work = self.tmp / "work"
        self.work.mkdir()

    def run_with(self, runner):
        return run_skillspector(self.skill, "skillspector", 300, runner, self.work)

    def assert_error(self, result):
        self.assertEqual(len(result.findings), 1)
        finding = result.findings[0]
        self.assertEqual((finding.rule, finding.severity, finding.category), ("scanner.error", "CRITICAL", "scanner_error"))

    def test_argv(self):
        self.assertEqual(
            skillspector_argv("skillspector", Path("/q/s"), Path("/w/out.json")),
            ["skillspector", "scan", "/q/s", "--no-llm", "--format", "json", "--output", "/w/out.json"],
        )

    def test_parses_findings(self):
        report = {"findings": [
            {"rule_id": "EXF-1", "severity": "High", "category": "Data Exfiltration", "message": "posts data", "file": "a.sh", "line": 3},
            {"id": "X2", "severity": "info", "category": "secrets", "description": "mentions a token"},
            {"severity": "MEDIUM", "category": "command execution"},
            {"severity": "critical", "category": "Prompt Injection", "message": "override"},
            {"severity": "low", "category": "weird", "message": "misc"},
            {"severity": "low", "category": "network access", "message": "net"},
            {"severity": "low", "category": "Hook registration", "message": "hook"},
            {"severity": "low", "category": "Obfuscated code", "message": "obf"},
        ]}
        scanner = FakeScanner(report)
        result = self.run_with(scanner)
        got = [(f.rule, f.severity, f.category, f.file, f.line, f.source) for f in result.findings]
        self.assertEqual(got[0], ("skillspector.EXF-1", "HIGH", "exfiltration", "a.sh", 3, "skillspector"))
        self.assertEqual(got[1][:3], ("skillspector.X2", "LOW", "credential_access"))
        self.assertEqual(got[2][:3], ("skillspector.unknown", "MEDIUM", "remote_code_execution"))
        self.assertEqual([g[2] for g in got[3:]], ["prompt_injection", "other", "network", "hooks", "obfuscation"])
        self.assertTrue(all(f.message for f in result.findings))
        self.assertEqual(result.scanner, {"name": "skillspector", "version": "skillspector 9.9.9-fake"})
        scan_call = [c for c in scanner.calls if c[1] == "scan"][0]
        self.assertEqual(scan_call[:3], ["skillspector", "scan", str(self.skill)])
        self.assertEqual(Path(scan_call[-1]).parent, self.work)

    def test_exit_code_is_ignored(self):
        def runner(argv, timeout):
            if argv[1:] == ["--version"]:
                return 0, "", ""
            Path(argv[-1]).write_text(json.dumps({"findings": []}), encoding="utf-8")
            return 3, "", "score 40"
        result = self.run_with(runner)
        self.assertEqual(result.findings, [])
        self.assertEqual(result.scanner["version"], "unknown")

    def test_missing_binary(self):
        self.assert_error(self.run_with(FakeScanner(missing=True)))

    def test_timeout(self):
        def runner(argv, timeout):
            raise subprocess.TimeoutExpired(argv, timeout)
        self.assert_error(self.run_with(runner))

    def test_bad_outputs(self):
        def writes(text):
            def runner(argv, timeout):
                if argv[1:] == ["--version"]:
                    return 0, "v\n", ""
                if text is not None:
                    Path(argv[-1]).write_text(text, encoding="utf-8")
                return 0, "", ""
            return runner
        for text in [None, "{nope", "[]", json.dumps({"results": []}), json.dumps({"findings": {}}),
                     json.dumps({"findings": [{"category": "x"}]}), json.dumps({"findings": [{"severity": "severe"}]}),
                     json.dumps({"findings": ["str"]})]:
            self.assert_error(self.run_with(writes(text)))


if __name__ == "__main__":
    unittest.main()

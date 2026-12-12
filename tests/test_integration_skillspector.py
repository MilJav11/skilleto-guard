"""Integration test with the real SkillSpector binary.

Skipped unless SKILL_GATE_REAL_SCANNER=1. Runs the scanner offline (--no-llm) on local fixtures only;
no network access by skill-gate. When the flag is set, a missing binary is a failure, not a skip.

Purpose: verify the ASSUMED report schema in skill_gate/scanners.py against the real tool.
"""

import os
import shutil
import unittest

from skill_gate import realio
from skill_gate.scanners import run_skillspector
from tests.helpers import TempDirTest, default_policy, materialize

ENABLED = os.environ.get("SKILL_GATE_REAL_SCANNER") == "1"


@unittest.skipUnless(ENABLED, "set SKILL_GATE_REAL_SCANNER=1 to run against the real SkillSpector")
class RealSkillSpectorTest(TempDirTest):
    def scan(self, fixture):
        spec = default_policy()["scanners"]["skillspector"]
        skill = materialize(fixture, self.tmp / "skills")
        workdir = self.tmp / "work" / fixture
        workdir.mkdir(parents=True)
        return run_skillspector(skill, spec["command"], spec["timeout_seconds"], realio.scanner_runner, workdir)

    def test_binary_present(self):
        self.assertIsNotNone(shutil.which(default_policy()["scanners"]["skillspector"]["command"]))

    def test_clean_fixture_parses_without_scanner_error(self):
        result = self.scan("clean")
        self.assertNotEqual(result.scanner["version"], "unknown")
        self.assertEqual([f for f in result.findings if f.category == "scanner_error"], [])

    def test_exfil_fixture_is_reported(self):
        result = self.scan("script-exfil")
        self.assertEqual([f for f in result.findings if f.category == "scanner_error"], [])
        self.assertTrue(result.findings, "the real scanner reported nothing for an obvious exfiltration script")

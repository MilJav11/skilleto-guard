"""Integration test with the real, pinned SkillSpector v2.13.9 (G4 M12b).

Skipped unless SKILL_GATE_REAL_SCANNER=1. When the flag is set, a missing or unpinned scanner is a failure, not a skip.
Runs only the identified executable, only with --no-llm, only on local fixtures copied into a temp directory (the same layout as
the captures in tests/fixtures/skillspector-v2.13.9). Purpose: notice drift between the real scanner and the captured reports.
"""

import json
import os
import unittest

from skill_gate import realio
from skill_gate.scanner_pin import check_pin, identify, version_from_output
from skill_gate.scanners import run_skillspector, skillspector_argv
from tests.helpers import (
    BINARY_BLOB_DATA, BINARY_BLOB_SKILL_MD, REAL_EXPECTED, SYMLINK_ESCAPE_SKILL_MD, TempDirTest, default_policy, materialize,
    real_report,
)

ENABLED = os.environ.get("SKILL_GATE_REAL_SCANNER") == "1"
SPEC = default_policy()["scanners"]["skillspector"]
FILE_FIXTURES = ("clean", "injection", "script-exfil", "frontmatter-hooks", "noisy-legit")


@unittest.skipUnless(ENABLED, "set SKILL_GATE_REAL_SCANNER=1 to run against the real SkillSpector")
class RealSkillSpectorTest(TempDirTest):
    def skill(self, fixture):
        name = f"fixture-{fixture}"
        parent = self.tmp / "skills"
        if fixture == "symlink-escape":
            target = parent / name
            target.mkdir(parents=True)
            (target / "SKILL.md").write_text(SYMLINK_ESCAPE_SKILL_MD)
            (target / "notes.md").symlink_to("../../README.md")
            return target
        if fixture == "binary-blob":
            target = parent / name
            target.mkdir(parents=True)
            (target / "SKILL.md").write_text(BINARY_BLOB_SKILL_MD)
            (target / "data.bin").write_bytes(BINARY_BLOB_DATA)
            return target
        target = materialize(fixture, parent, name)
        entry = target / "SKILL.md"
        entry.write_text(entry.read_text().replace(f"name: {fixture}\n", f"name: {name}\n", 1))
        return target

    def scan(self, fixture):
        workdir = self.tmp / "work" / fixture
        workdir.mkdir(parents=True)
        return run_skillspector(self.skill(fixture), SPEC["command"], SPEC["timeout_seconds"], realio.scanner_runner, workdir,
                                SPEC["pin"], identify)

    def test_installed_scanner_matches_the_pin(self):
        identity = identify(SPEC["command"])
        self.assertIsNotNone(identity["executable"], identity["problem"])
        _, stdout, _ = realio.scanner_runner([identity["executable"], "--version"], 30)
        self.assertIsNone(check_pin(version_from_output(stdout), identity, SPEC["pin"]))

    def test_live_findings_match_the_captures(self):
        for fixture, expected in REAL_EXPECTED.items():
            with self.subTest(fixture=fixture):
                result = self.scan(fixture)
                self.assertEqual([(f.rule, f.severity, f.category) for f in result.findings], expected)
                self.assertEqual(result.scanner["commit"], SPEC["pin"]["commit"])

    def test_live_report_shape_matches_the_captures(self):
        identity = identify(SPEC["command"])
        for fixture in FILE_FIXTURES:
            with self.subTest(fixture=fixture):
                out = self.tmp / "raw" / f"{fixture}.json"
                out.parent.mkdir(parents=True, exist_ok=True)
                argv = skillspector_argv(identity["executable"], self.skill(fixture), out)
                code, _, _ = realio.scanner_runner(argv, SPEC["timeout_seconds"])
                self.assertIn(code, (0, 1))
                live = json.loads(out.read_text(encoding="utf-8"))
                captured = real_report(fixture)
                self.assertEqual(sorted(live), sorted(captured))
                self.assertEqual(sorted(live["metadata"]), sorted(captured["metadata"]))
                self.assertEqual([i["id"] for i in live["issues"]], [i["id"] for i in captured["issues"]])


if __name__ == "__main__":
    unittest.main()

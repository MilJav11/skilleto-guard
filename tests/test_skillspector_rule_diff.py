"""G5a A4: tool/skillspector_rule_diff.py reads two SkillSpector source trees as data and reports rule id changes.

Fixtures: tests/fixtures/skillspector-diff/{old,new} (inert fake trees, parsed only, never imported or run).
"""

import importlib.util
import os
import shutil
import stat
import subprocess
import sys
import unittest
from pathlib import Path

from tests.helpers import TempDirTest

REPO = Path(__file__).resolve().parent.parent
SCRIPT = REPO / "tool" / "skillspector_rule_diff.py"
FIXTURES = REPO / "tests" / "fixtures" / "skillspector-diff"
OLD, NEW = FIXTURES / "old", FIXTURES / "new"


def load_tool():
    spec = importlib.util.spec_from_file_location("skillspector_rule_diff", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def run(*args):
    result = subprocess.run([sys.executable, "-I", str(SCRIPT), *map(str, args)], capture_output=True, text=True,
                            timeout=60, cwd="/")
    return result.returncode, result.stdout, result.stderr


class ExtractTest(unittest.TestCase):
    def test_ids_and_severities_of_the_old_tree(self):
        rules = load_tool().extract(OLD)
        self.assertEqual(rules.severities, {
            "P1": {"HIGH"}, "E1": {"MEDIUM"}, "AR1": set(), "P3": {"HIGH"}, "AST1": {"HIGH"}, "AST4": {"MEDIUM"},
            "AE2": {"MEDIUM"}, "AE5": {"HIGH"}, "SSD-1": set(), "SSD-2": set(), "TR1": set(), "PE4": {"HIGH"},
            "PE2": {"MEDIUM"},
        })
        # `rule_id=rule_id` in scan(), _finding(), the nested add() and the method _emit(); the helper calls (bare
        # name, nested function, self.method) bind to literals.
        self.assertEqual(dict(rules.dynamic_sites), {("nodes/patterns.py", "rule_id"): 4})

    def test_dynamic_severity_is_kept_as_source_text(self):
        rules = load_tool().extract(NEW)
        self.assertEqual(rules.severities["P1"], {"CRITICAL"})
        self.assertEqual(dict(rules.dynamic_sites),
                         {("nodes/patterns.py", "rule_id"): 4, ("nodes/patterns.py", "pick(content)"): 1})


class DiffCliTest(TempDirTest):
    def copy(self, tree, name):
        target = self.tmp / name
        shutil.copytree(tree, target)
        return target

    def edit(self, tree, old, new):
        path = tree / "src" / "skillspector" / "nodes" / "patterns.py"
        text = path.read_text(encoding="utf-8")
        self.assertEqual(text.count(old), 1, old)
        path.write_text(text.replace(old, new), encoding="utf-8")

    def test_the_same_tree_is_no_difference(self):
        code, out, err = run(OLD, OLD)
        self.assertEqual((code, err), (0, ""), out)
        self.assertIn("result: no difference", out)
        self.assertIn("not mapped in skill_gate/scanner_map.py (0;", out)

    def test_old_against_new_lists_every_change(self):
        code, out, err = run(OLD, NEW)
        self.assertEqual((code, err), (1, ""))
        lines = out.splitlines()
        for expected in ["added (2):", "  SC2: HIGH", "  ZZ9: HIGH", "removed (1):", "  E1: MEDIUM",
                         "severity changed (1):", "  P1: HIGH -> CRITICAL", "dynamic rule_id sites changed (1):",
                         "  + nodes/patterns.py: rule_id=pick(content)"]:
            self.assertIn(expected, lines)
        unmapped = lines[lines.index(next(l for l in lines if l.startswith("not mapped"))) + 1:]
        self.assertEqual([l for l in unmapped if l.startswith("  ")], ["  ZZ9: HIGH"])
        self.assertTrue(lines[-1].startswith("result: DIFFERENT"))
        for name in ("ZZ5", "ZZ6", "ZZ7"):  # helper calls bind only in their own file; seen.add/get are not helpers
            self.assertNotIn(name, out)

    def test_each_kind_of_difference_alone_is_exit_1(self):
        cases = {
            "severity": ('rule_id="E1", message="m", severity=Severity.MEDIUM', 'rule_id="E1", message="m", severity=Severity.LOW'),
            "helper severity": ('severity="MEDIUM")', 'severity="HIGH")'),
            "nested helper severity": ('add("PE4", "m", Severity.HIGH', 'add("PE4", "m", Severity.CRITICAL'),
            "added via pattern names": ('{"TR1": "Name only here"}', '{"TR1": "Name only here", "TR3": "x"}'),
            "dict severity": ('"AST4": Severity.MEDIUM', '"AST4": Severity.HIGH'),
            "table severity": ('Severity.HIGH, P3_PATTERNS', 'Severity.MEDIUM, P3_PATTERNS'),
            "added via table": ('("AR1", AR1_PATTERNS)', '("AR1", AR1_PATTERNS), ("AR2", AR2_PATTERNS)'),
            "added via recovery ids": ('("SSD-1", "SSD-2")', '("SSD-1", "SSD-2", "SSD-3")'),
            "removed via dict": ('"AST1": Severity.HIGH, ', ''),
            "dynamic site": ('rule_id=rule_id, message="m"', 'rule_id=rule_name, message="m"'),
            "dynamic severity": ('rule_id="P1", message="m", severity=Severity.HIGH', 'rule_id="P1", message="m", severity=sev'),
        }
        for name, (old, new) in cases.items():
            with self.subTest(case=name):
                tree = self.copy(OLD, name.replace(" ", "-"))
                self.edit(tree, old, new)
                code, out, _ = run(OLD, tree)
                self.assertEqual(code, 1, out)

    def test_an_unmapped_id_in_both_trees_is_exit_1(self):
        old = self.copy(OLD, "a")
        self.edit(old, '"E1": "Data Exfiltration"', '"E1": "Data Exfiltration", "QQ1": "New"')
        code, out, _ = run(old, old)
        self.assertEqual(code, 1)
        self.assertIn("  QQ1: (no severity found)", out.splitlines())

    def test_parse_errors_are_exit_2(self):
        broken = self.copy(OLD, "broken")
        (broken / "src" / "skillspector" / "nodes" / "bad.py").write_text("def f(:\n", encoding="utf-8")
        undecodable = self.copy(OLD, "undecodable")
        (undecodable / "src" / "skillspector" / "nodes" / "bad.py").write_bytes(b"x = '\xff'\n")
        empty = self.tmp / "empty" / "src" / "skillspector"
        empty.mkdir(parents=True)
        for args in [(OLD, broken), (broken, OLD), (OLD, undecodable), (OLD, self.tmp / "missing"), (OLD, empty.parent.parent),
                     (OLD,), (OLD, NEW, OLD)]:
            with self.subTest(args=[str(a) for a in args]):
                code, out, err = run(*args)
                self.assertEqual((code, out), (2, ""))
                self.assertTrue(err)

    def test_fixtures_are_inert(self):
        for folder, _, files in os.walk(FIXTURES):
            for name in files:
                path = Path(folder) / name
                with self.subTest(path=path.relative_to(FIXTURES)):
                    self.assertFalse(path.stat().st_mode & (stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH))
                    self.assertFalse(name.startswith("test") or name == "__init__.py")


if __name__ == "__main__":
    unittest.main()

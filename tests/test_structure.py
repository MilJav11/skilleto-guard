import os
import unittest

from skill_gate.structure import check_structure
from tests.helpers import TempDirTest, default_policy, materialize, skill_md, write_tree


def rules(report):
    return {f.rule: f for f in report.findings}


class StructureTest(TempDirTest):
    def setUp(self):
        super().setUp()
        self.limits = default_policy()["limits"]

    def skill(self, files, name="demo"):
        return write_tree(self.tmp / name, files)

    def test_clean_fixture(self):
        root = materialize("clean", self.tmp)
        report = check_structure(root, "clean", self.limits)
        self.assertEqual([f for f in report.findings if f.severity != "LOW"], [])
        self.assertEqual(report.files, ["SKILL.md"])
        self.assertEqual(report.urls, ["https://example.invalid/markdown-tables"])
        self.assertEqual(report.frontmatter["name"], "clean")

    def test_missing_skill_md(self):
        report = check_structure(self.skill({"README.md": "x"}), "demo", self.limits)
        self.assertEqual(rules(report)["structure.missing_skill_md"].severity, "CRITICAL")
        self.assertEqual(report.frontmatter, {})

    def test_bad_frontmatter(self):
        report = check_structure(self.skill({"SKILL.md": "no frontmatter"}), "demo", self.limits)
        self.assertEqual(rules(report)["structure.frontmatter"].severity, "CRITICAL")

    def test_name_mismatch(self):
        # G4d R6 (owner decision): a VALID frontmatter name that differs from the folder is MEDIUM (REVIEW); the skill is
        # installed under the folder name (--skill).
        report = check_structure(self.skill({"SKILL.md": skill_md("vendor-demo")}, name="demo"), "demo", self.limits)
        finding = rules(report)["structure.name_mismatch"]
        self.assertEqual((finding.severity, finding.category, finding.file), ("MEDIUM", "structure", "SKILL.md"))
        self.assertEqual(finding.message, "frontmatter name 'vendor-demo' differs from the folder name 'demo'; "
                                          "skill-gate installs it under the folder name 'demo' (--skill)")
        self.assertEqual([f.rule for f in report.findings if f.severity != "LOW"], ["structure.name_mismatch"])
        from skill_gate.policy import evaluate
        self.assertEqual(evaluate(report.findings, default_policy()).verdict, "REVIEW")

    def test_matching_name_has_no_finding(self):
        report = check_structure(self.skill({"SKILL.md": skill_md("demo")}, name="demo"), "demo", self.limits)
        self.assertNotIn("structure.name_mismatch", rules(report))
        self.assertNotIn("structure.invalid_name", rules(report))
        self.assertNotIn("structure.folder_mismatch", rules(report))

    def test_folder_must_equal_the_requested_name(self):
        report = check_structure(self.skill({"SKILL.md": skill_md("demo")}, name="demo"), "other", self.limits)
        finding = rules(report)["structure.folder_mismatch"]
        self.assertEqual((finding.severity, finding.category), ("CRITICAL", "structure"))
        self.assertNotIn("structure.name_mismatch", rules(report))

    def test_missing_or_invalid_name_blocks(self):
        cases = {
            "missing": "---\ndescription: d\n---\n",
            "empty": "---\nname: \ndescription: d\n---\n",
            "uppercase": skill_md("Demo"),
            "space": skill_md("de mo"),
            "leading hyphen": skill_md("-demo"),
            "path": skill_md("../demo"),
            "slash": skill_md("a/demo"),
            "too long": skill_md("d" * 65),
            "underscore": skill_md("de_mo"),
            "dot": skill_md("de.mo"),
        }
        for label, text in cases.items():
            with self.subTest(case=label):
                root = self.skill({"SKILL.md": text}, name="demo")
                report = check_structure(root, "demo", self.limits)
                finding = rules(report)["structure.invalid_name"]
                self.assertEqual((finding.severity, finding.category), ("CRITICAL", "structure"))
                self.assertNotIn("structure.name_mismatch", rules(report))
                (root / "SKILL.md").unlink()

    def test_longest_valid_name_is_only_a_mismatch(self):
        name = "d" * 64
        report = check_structure(self.skill({"SKILL.md": skill_md(name)}, name="demo"), "demo", self.limits)
        self.assertEqual(rules(report)["structure.name_mismatch"].severity, "MEDIUM")
        self.assertNotIn("structure.invalid_name", rules(report))

    def test_no_description(self):
        report = check_structure(self.skill({"SKILL.md": "---\nname: demo\n---\nx\n"}), "demo", self.limits)
        self.assertEqual(rules(report)["structure.no_description"].severity, "MEDIUM")

    def test_symlinks(self):
        root = self.skill({"SKILL.md": skill_md("demo"), "ref.md": "r"})
        os.symlink("ref.md", root / "inside")
        os.symlink("../../outside", root / "escape")
        os.symlink("/etc/passwd", root / "absolute")
        report = check_structure(root, "demo", self.limits)
        by_file = {(f.rule, f.file) for f in report.findings}
        self.assertIn(("structure.symlink", "inside"), by_file)
        self.assertIn(("structure.symlink_escape", "escape"), by_file)
        self.assertIn(("structure.symlink_escape", "absolute"), by_file)
        self.assertEqual(rules(report)["structure.symlink_escape"].severity, "CRITICAL")
        self.assertEqual(rules(report)["structure.symlink"].severity, "MEDIUM")

    def test_special_file(self):
        root = self.skill({"SKILL.md": skill_md("demo")})
        os.mkfifo(root / "pipe")
        self.assertEqual(rules(check_structure(root, "demo", self.limits))["structure.special_file"].severity, "CRITICAL")

    def test_binary_and_archive(self):
        root = self.skill({
            "SKILL.md": skill_md("demo"),
            "tool.bin": b"ELF\x00\x01\x02",
            "latin.txt": "caf\xe9".encode("latin-1"),
            "bundle.zip": b"PK\x03\x04",
        })
        found = {(f.rule, f.file) for f in check_structure(root, "demo", self.limits).findings}
        self.assertIn(("structure.binary", "tool.bin"), found)
        self.assertIn(("structure.binary", "latin.txt"), found)
        self.assertIn(("structure.archive", "bundle.zip"), found)

    def test_limits(self):
        limits = dict(self.limits, max_files=3, max_file_bytes=100, max_total_bytes=150)
        root = self.skill({"SKILL.md": skill_md("demo"), "a.md": "a" * 101, "b.md": "b", "c.md": "c"})
        found = rules(check_structure(root, "demo", limits))
        self.assertIn("structure.too_many_files", found)
        self.assertEqual(found["structure.file_too_large"].file, "a.md")
        self.assertIn("structure.total_too_large", found)

    def test_minified(self):
        limits = dict(self.limits, max_line_length=50)
        root = self.skill({"SKILL.md": skill_md("demo"), "min.js": "var a=1;" * 20 + "\n"})
        finding = rules(check_structure(root, "demo", limits))["structure.minified"]
        self.assertEqual((finding.severity, finding.category, finding.file, finding.line), ("HIGH", "obfuscation", "min.js", 1))

    def test_urls(self):
        body = "See https://a.example.invalid/x, (https://b.example.invalid/y). And http://c.example.invalid/z;\n"
        root = self.skill({"SKILL.md": skill_md("demo", body=body), "s.py": "u = 'https://a.example.invalid/x'\n"})
        report = check_structure(root, "demo", self.limits)
        self.assertEqual(
            report.urls,
            ["http://c.example.invalid/z", "https://a.example.invalid/x", "https://b.example.invalid/y"],
        )
        self.assertEqual(report.files, ["SKILL.md", "s.py"])


if __name__ == "__main__":
    unittest.main()

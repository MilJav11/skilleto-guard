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
        # v0.1.3 (owner decision): a readable ASCII name (upper case, space, `_`, `.`) is REVIEW now, see tests/test_v013_fixes.py.
        cases = {
            "missing": "---\ndescription: d\n---\n",
            "empty": "---\nname: \ndescription: d\n---\n",
            "non-ASCII letter": skill_md("d\u0435mo"),
            "accent": skill_md("dem\u00f3"),
            "leading hyphen": skill_md("-demo"),
            "path": skill_md("../demo"),
            "slash": skill_md("a/demo"),
            "too long": skill_md("d" * 65),
            "leading underscore": skill_md("_demo"),
            "leading dot": skill_md(".demo"),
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


SIGNATURES = [
    (".ttf", b"\x00\x01\x00\x00"), (".ttf", b"true"), (".otf", b"OTTO"), (".woff", b"wOFF"), (".woff2", b"wOF2"),
    (".png", b"\x89PNG\r\n\x1a\n"), (".jpg", b"\xff\xd8\xff"), (".jpeg", b"\xff\xd8\xff"), (".gif", b"GIF87a"),
    (".gif", b"GIF89a"), (".ico", b"\x00\x00\x01\x00"),
]
BODY = b"\x00\x10\x00\x80" + bytes(range(256)) * 4  # binary: NUL bytes, not UTF-8


class PassiveAssetTest(TempDirTest):
    """G4h H2 P1a/P1b (owner, 2026-12-14). A regular file is a passive asset only if its extension is a font or raster
    image extension AND its first bytes match one of THAT extension's signatures, and the skill has no executable script
    at all (no file with a script suffix, no file starting with #!, no file with an executable bit). An asset gives
    `structure.passive_asset` MEDIUM (REVIEW) instead of `structure.binary` CRITICAL; asset bytes count against
    limits.max_asset_total_bytes (`structure.assets_too_large` CRITICAL), not against max_total_bytes.
    SVG and PDF are never assets. StructureReport.assets is the set of asset paths (used later by the scanner adapter)."""

    def setUp(self):
        super().setUp()
        self.limits = default_policy()["limits"]

    def skill(self, files, name="demo"):
        files = dict(files)
        files.setdefault("SKILL.md", skill_md(name))
        return write_tree(self.tmp / f"{name}{len(list(self.tmp.iterdir()))}" / name, files)

    def check(self, files, limits=None):
        root = self.skill(files)
        return root, check_structure(root, "demo", limits or self.limits)

    def found(self, report):
        return {(f.rule, f.severity, f.file) for f in report.findings}

    def test_every_signature_with_its_extension_is_an_asset(self):
        for suffix, signature in SIGNATURES:
            for name in (f"fonts/a{suffix}", f"fonts/A{suffix.upper()}"):
                with self.subTest(file=name, signature=signature):
                    _, report = self.check({name: signature + BODY})
                    self.assertEqual(self.found(report), {("structure.passive_asset", "MEDIUM", name)})
                    finding = rules(report)["structure.passive_asset"]
                    self.assertEqual(finding.category, "structure")
                    self.assertEqual(report.assets, {name})

    def test_content_that_does_not_match_is_a_binary(self):
        for suffix, _ in SIGNATURES:
            with self.subTest(suffix=suffix):
                name = f"a{suffix}"
                _, report = self.check({name: b"\x00\x00\x00\x00" + BODY if suffix != ".ico" else b"\x00\x00\x02\x00" + BODY})
                self.assertIn(("structure.binary", "CRITICAL", name), self.found(report))
                self.assertNotIn("structure.passive_asset", rules(report))
                self.assertEqual(report.assets, set())

    def test_signature_under_the_wrong_extension_is_a_binary(self):
        cases = {"a.png": b"\x00\x01\x00\x00", "a.ttf": b"\x89PNG\r\n\x1a\n", "a.woff": b"wOF2", "a.woff2": b"wOFF",
                 "a.otf": b"true", "a.jpg": b"GIF89a", "a.gif": b"\xff\xd8\xff", "a.ico": b"OTTO", "a.bin": b"\x89PNG\r\n\x1a\n",
                 "a.svg": b"\x89PNG\r\n\x1a\n", "a.pdf": b"\x89PNG\r\n\x1a\n", "png": b"\x89PNG\r\n\x1a\n",
                 ".png": b"\x89PNG\r\n\x1a\n", "a.png.exe": b"\x89PNG\r\n\x1a\n"}
        for name, signature in cases.items():
            with self.subTest(file=name):
                _, report = self.check({name: signature + BODY})
                self.assertIn(("structure.binary", "CRITICAL", name), self.found(report))
                self.assertNotIn("structure.passive_asset", rules(report))

    def test_signature_must_be_at_the_start(self):
        _, report = self.check({"a.png": b"\x00" + b"\x89PNG\r\n\x1a\n" + BODY})
        self.assertIn(("structure.binary", "CRITICAL", "a.png"), self.found(report))

    def test_an_executable_bit_anywhere_disables_assets(self):
        for exec_file in ("a.png", "README.md"):
            with self.subTest(exec_file=exec_file):
                root = self.skill({"a.png": b"\x89PNG\r\n\x1a\n" + BODY, "README.md": "# readme\n"})
                os.chmod(root / exec_file, 0o744)
                report = check_structure(root, "demo", self.limits)
                self.assertIn(("structure.binary", "CRITICAL", "a.png"), self.found(report))
                self.assertEqual(report.assets, set())
        root = self.skill({"a.png": b"\x89PNG\r\n\x1a\n" + BODY})
        os.chmod(root / "SKILL.md", 0o654)  # group execute only
        self.assertIn(("structure.binary", "CRITICAL", "a.png"), self.found(check_structure(root, "demo", self.limits)))

    def test_a_script_anywhere_disables_assets(self):
        for name, content in {"scripts/run.py": "print(1)\n", "RUN.SH": "echo 1\n", "lib/x.MJS": "1\n",
                              "tool": "#!/bin/sh\necho 1\n", "docs/notes.txt": "#!/usr/bin/env python3\nprint(1)\n"}.items():
            with self.subTest(script=name):
                _, report = self.check({"fonts/a.ttf": b"\x00\x01\x00\x00" + BODY, name: content})
                self.assertIn(("structure.binary", "CRITICAL", "fonts/a.ttf"), self.found(report))
                self.assertNotIn("structure.passive_asset", rules(report))

    def test_a_script_named_symlink_disables_assets(self):
        root = self.skill({"fonts/a.ttf": b"\x00\x01\x00\x00" + BODY, "notes.md": "x\n"})
        os.symlink("notes.md", root / "run.py")
        report = check_structure(root, "demo", self.limits)
        self.assertIn(("structure.binary", "CRITICAL", "fonts/a.ttf"), self.found(report))

    def test_text_files_that_merely_mention_a_shebang_keep_assets(self):
        _, report = self.check({"fonts/a.ttf": b"\x00\x01\x00\x00" + BODY, "notes.md": "Start scripts with #!/bin/sh\n"})
        self.assertEqual(self.found(report), {("structure.passive_asset", "MEDIUM", "fonts/a.ttf")})

    def test_every_asset_gets_its_own_finding(self):
        files = {f"fonts/f{n}.ttf": b"\x00\x01\x00\x00" + BODY for n in range(3)}
        files["img/logo.png"] = b"\x89PNG\r\n\x1a\n" + BODY
        files["fonts/OFL.txt"] = "licence text\n"
        _, report = self.check(files)
        self.assertEqual(sorted(f.file for f in report.findings if f.rule == "structure.passive_asset"),
                         ["fonts/f0.ttf", "fonts/f1.ttf", "fonts/f2.ttf", "img/logo.png"])
        self.assertEqual(report.assets, {"fonts/f0.ttf", "fonts/f1.ttf", "fonts/f2.ttf", "img/logo.png"})
        self.assertNotIn("structure.binary", rules(report))

    def test_asset_budget_at_the_limit_and_one_byte_over(self):
        data = b"wOF2" + BODY
        size = 2 * len(data)
        files = {"a.woff2": data, "b.woff2": data}
        for limit, over in ((size, False), (size - 1, True)):
            with self.subTest(limit=limit):
                _, report = self.check(files, dict(self.limits, max_asset_total_bytes=limit))
                self.assertEqual("structure.assets_too_large" in rules(report), over)
                if over:
                    finding = rules(report)["structure.assets_too_large"]
                    self.assertEqual((finding.severity, finding.category), ("CRITICAL", "structure"))
                    self.assertIn(str(size), finding.message)
                    self.assertIn(str(limit), finding.message)

    def test_asset_bytes_do_not_count_toward_the_total_limit(self):
        data = b"\x00\x01\x00\x00" + BODY
        files = {"a.ttf": data, "b.ttf": data, "notes.md": "n" * 50}
        text_total = len(skill_md("demo")) + 50
        limits = dict(self.limits, max_total_bytes=text_total, max_asset_total_bytes=10 * len(data))
        _, report = self.check(files, limits)
        self.assertNotIn("structure.total_too_large", rules(report))
        _, report = self.check(files, dict(limits, max_total_bytes=text_total - 1))
        self.assertIn("structure.total_too_large", rules(report))

    def test_without_assets_every_byte_counts_toward_the_total(self):
        data = b"\x00\x01\x00\x00" + BODY
        limits = dict(self.limits, max_total_bytes=len(skill_md("demo")) + len(data) - 1)
        _, report = self.check({"a.ttf": data, "run.py": ""}, limits)
        self.assertIn("structure.total_too_large", rules(report))

    def test_the_per_file_limit_still_applies_to_assets(self):
        data = b"\x89PNG\r\n\x1a\n" + BODY
        _, report = self.check({"a.png": data}, dict(self.limits, max_file_bytes=len(data) - 1))
        self.assertEqual(rules(report)["structure.file_too_large"].file, "a.png")

    def test_no_asset_budget_in_the_limits_means_no_assets(self):
        limits = {k: v for k, v in self.limits.items() if k != "max_asset_total_bytes"}
        _, report = self.check({"a.png": b"\x89PNG\r\n\x1a\n" + BODY}, limits)
        self.assertIn(("structure.binary", "CRITICAL", "a.png"), self.found(report))
        self.assertEqual(report.assets, set())

    def test_an_asset_that_is_valid_text_is_still_scanned_as_text(self):
        _, report = self.check({"a.gif": "GIF89a see https://x.example.invalid/p\n"})
        self.assertIn(("structure.passive_asset", "MEDIUM", "a.gif"), self.found(report))
        self.assertIn("https://x.example.invalid/p", report.urls)

    def test_a_font_only_skill_is_review(self):
        from skill_gate.policy import evaluate
        _, report = self.check({f"canvas-fonts/F{n}-Regular.ttf": b"\x00\x01\x00\x00" + BODY for n in range(5)})
        self.assertEqual(evaluate(report.findings, default_policy()).verdict, "REVIEW")


class PassiveAssetUnreadableTest(TempDirTest):
    """Fail closed: a regular file that cannot be read during the asset check disables assets for the whole skill."""

    def setUp(self):
        super().setUp()
        self.limits = default_policy()["limits"]

    skill = PassiveAssetTest.skill
    found = PassiveAssetTest.found

    @unittest.skipIf(os.geteuid() == 0, "root can read a 000 file")
    def test_an_unreadable_file_disables_assets(self):
        # list_entries already reads every file, so the file turns unreadable after the listing (a race in real use).
        from skill_gate.structure import passive_assets
        from skill_gate.treehash import list_entries
        root = self.skill({"a.png": b"\x89PNG\r\n\x1a\n" + BODY, "notes.md": "x\n"})
        entries = list_entries(root)
        self.assertEqual(passive_assets(root, entries), {"a.png"})
        os.chmod(root / "notes.md", 0)
        try:
            self.assertEqual(passive_assets(root, entries), set())
        finally:
            os.chmod(root / "notes.md", 0o644)


class LongProseLineTest(TempDirTest):
    """G4h H4 P4 (owner, 2026-12-14): in .md, .markdown and .txt files (suffix compared in lowercase), a line longer than
    max_line_length whose whitespace share is at least 10% (whitespace * 10 >= length, str.isspace) is
    `structure.long_line` MEDIUM (category structure, REVIEW) instead of `structure.minified` HIGH. At most one long_line
    per file, and the scan goes on after it, so a later blob in the same file is still `structure.minified` HIGH (the
    first minified line ends the scan of that file, as today). Every other file type is unchanged."""

    LIMIT = 50

    def check(self, files):
        files = dict(files)
        files.setdefault("SKILL.md", skill_md("demo"))
        root = write_tree(self.tmp / f"r{len(list(self.tmp.iterdir()))}" / "demo", files)
        return check_structure(root, "demo", dict(default_policy()["limits"], max_line_length=self.LIMIT))

    @staticmethod
    def line(spaces, length=100):
        return ("a" * 9 + " ") * spaces + "a" * (length - 10 * spaces) if spaces else "a" * length

    def found(self, report):
        return [(f.rule, f.severity, f.category, f.file, f.line) for f in report.findings]

    def test_ten_percent_whitespace_in_prose_is_medium(self):
        for name in ("doc.md", "doc.markdown", "notes.txt", "DOC.MD", "ref/Guide.Markdown"):
            with self.subTest(file=name):
                report = self.check({name: "short\n" + self.line(10) + "\n"})
                self.assertEqual(self.found(report), [("structure.long_line", "MEDIUM", "structure", name, 2)])
                message = report.findings[0].message
                self.assertIn("100", message)
                self.assertIn(str(self.LIMIT), message)

    def test_nine_percent_is_minified(self):
        report = self.check({"doc.md": self.line(9) + "\n"})
        self.assertEqual(self.found(report), [("structure.minified", "HIGH", "obfuscation", "doc.md", 1)])

    def test_whitespace_counts_tabs_and_exact_integer_threshold(self):
        line = "a" * 90 + "\t" * 10
        self.assertEqual(self.found(self.check({"doc.md": line + "\n"}))[0][0], "structure.long_line")
        line = "a" * 92 + " " * 9  # 101 characters, 9 spaces: 90 < 101
        self.assertEqual(self.found(self.check({"doc.md": line + "\n"}))[0][0], "structure.minified")
        line = "a" * 86 + " " * 9  # 95 characters, 9 spaces: 90 < 95 (a 1/11 threshold would let it pass)
        self.assertEqual(self.found(self.check({"doc.md": line + "\n"}))[0][0], "structure.minified")

    def test_the_first_minified_line_ends_the_file(self):
        for name in ("doc.md", "app.js"):
            with self.subTest(file=name):
                report = self.check({name: self.line(0) + "\n" + self.line(0) + "\n"})
                self.assertEqual(self.found(report), [("structure.minified", "HIGH", "obfuscation", name, 1)])

    def test_same_line_in_code_is_minified(self):
        for name in ("app.js", "run.py", "data.json", "page.html", "doc.mdx", "notes.txt.js"):
            with self.subTest(file=name):
                report = self.check({name: self.line(30) + "\n"})
                self.assertEqual(self.found(report), [("structure.minified", "HIGH", "obfuscation", name, 1)])

    def test_a_blob_after_a_long_prose_line_is_still_found(self):
        report = self.check({"doc.md": self.line(20) + "\nok\n" + self.line(0) + "\n"})
        self.assertEqual(self.found(report), [("structure.long_line", "MEDIUM", "structure", "doc.md", 1),
                                              ("structure.minified", "HIGH", "obfuscation", "doc.md", 3)])

    def test_one_long_line_finding_per_file(self):
        report = self.check({"doc.md": self.line(20) + "\n" + self.line(30) + "\n", "b.txt": self.line(15) + "\n"})
        self.assertEqual(sorted(self.found(report)), [("structure.long_line", "MEDIUM", "structure", "b.txt", 1),
                                                      ("structure.long_line", "MEDIUM", "structure", "doc.md", 1)])

    def test_lines_at_the_limit_are_fine(self):
        self.assertEqual(self.found(self.check({"doc.md": "a" * self.LIMIT + "\n", "x.js": "b" * self.LIMIT + "\n"})), [])

    def test_prose_only_is_review(self):
        from skill_gate.policy import evaluate
        report = self.check({"doc.md": self.line(17) + "\n"})
        self.assertEqual(evaluate(report.findings, default_policy()).verdict, "REVIEW")

    def test_urls_after_a_long_line_are_still_listed(self):
        report = self.check({"doc.md": self.line(20) + "\nsee https://x.example.invalid/p\n"})
        self.assertIn("https://x.example.invalid/p", report.urls)

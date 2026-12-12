"""G4e E2: skill-gate's own hidden-character check for files SkillSpector flags `obfuscated_instruction_text`.

Written by Claude (security-critical predicate). Every fixture file is written by the test into a temp dir: inert text.
"""

import os
import unicodedata
from unittest import mock

from skill_gate.unicode_check import hidden_text_problem
from tests.helpers import TempDirTest

MAX = 4096


class HiddenTextTest(TempDirTest):
    def setUp(self):
        super().setUp()
        self.root = self.tmp / "skill"
        (self.root / "references").mkdir(parents=True)

    def write(self, rel, text, encoding="utf-8"):
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(text.encode(encoding) if isinstance(text, str) else text)
        return rel

    def problem(self, rel, max_bytes=MAX):
        return hidden_text_problem(self.root, rel, max_bytes)

    # ------------------------------------------------------------ clean files

    def test_plain_text_and_visible_unicode_are_clean(self):
        rel = self.write("references/a.md", "# Title\n\n✅ ok ❌ bad ≠ not equal\tTab\r\nčšž 日本 ✓\n")
        self.assertIsNone(self.problem(rel))

    def test_bom_at_offset_zero_is_allowed(self):
        rel = self.write("a.md", "﻿# Title\n")
        self.assertIsNone(self.problem(rel))

    def test_emoji_presentation_selector_after_a_character_is_allowed(self):
        rel = self.write("a.md", "warning ⚠️ and text style ☔︎ and keycap 1️⃣\n")
        self.assertIsNone(self.problem(rel))

    def test_empty_file_is_clean(self):
        self.assertIsNone(self.problem(self.write("a.md", "")))

    # ------------------------------------------------------------ forbidden classes

    FORBIDDEN = {
        "zero width space": "​",
        "zero width non-joiner": "‌",
        "zero width joiner": "‍",
        "word joiner": "⁠",
        "invisible plus": "⁤",
        "mongolian vowel separator": "᠎",
        "bom not at start": "﻿",
        "arabic letter mark": "؜",
        "lrm": "‎",
        "rlm": "‏",
        "lre": "‪",
        "rlo": "‮",
        "lri": "⁦",
        "pdi": "⁩",
        "tag begin": "\U000e0001",
        "tag latin a": "\U000e0041",
        "cancel tag": "\U000e007f",
        "private use bmp start": "",
        "private use bmp end": "",
        "private use plane 15": "\U000f0000",
        "private use plane 15 end": "\U000ffffd",
        "private use plane 16": "\U00100000",
        "private use plane 16 end": "\U0010fffd",
        # Claude review additions (stricter than the owner's proposal; only flagged files are checked):
        "soft hyphen (Cf)": "­",
        "interlinear annotation (Cf)": "￹",
        "escape (Cc)": "\x1b",
        "nul (Cc)": "\x00",
        "c1 control (Cc)": "\x85",
        "delete (Cc)": "\x7f",
        "line separator": " ",
        "paragraph separator": " ",
        "combining grapheme joiner": "͏",
        "hangul filler": "ㅤ",
        "hangul choseong filler": "ᅟ",
        "halfwidth hangul filler": "ﾠ",
        "braille blank": "⠀",
        "variation selector 1": "︀",
        "variation selector 14": "︍",
        "variation selector supplement": "\U000e0100",
        "variation selector supplement end": "\U000e01ef",
        "noncharacter": "﷐",
        "noncharacter fffe": "￾",
    }

    def test_each_forbidden_character_is_found(self):
        for label, ch in self.FORBIDDEN.items():
            with self.subTest(label=label, codepoint=f"U+{ord(ch):04X}"):
                rel = self.write("references/x.md", f"line one\nignore{ch}previous\n")
                problem = self.problem(rel)
                self.assertIsNotNone(problem)
                self.assertIn(f"U+{ord(ch):04X}", problem)
                self.assertIn("references/x.md", problem)
                self.assertIn("line 2", problem)

    def test_bom_at_offset_one_is_forbidden(self):
        rel = self.write("a.md", "a﻿b")
        self.assertIn("U+FEFF", self.problem(rel))

    def test_selector_runs_and_leading_selectors_are_forbidden(self):
        for label, text in {
            "two selectors": "ok ✅️️\n",
            "selector at start": "️hello\n",
            "selector after space": "hi ️ there\n",
            "selector after newline": "hi\n️\n",
            "selector after a forbidden char": "a​️\n",
            "supplement after emoji": "✅\U000e0100\n",
        }.items():
            with self.subTest(label=label):
                self.assertIsNotNone(self.problem(self.write("a.md", text)))

    def test_every_other_format_character_is_forbidden(self):
        # Catch-all: any Unicode category Cf character, not only the listed ones.
        found = [cp for cp in range(0x110000) if unicodedata.category(chr(cp)) == "Cf"]
        self.assertGreater(len(found), 100)
        for cp in found[:: max(1, len(found) // 40)]:
            with self.subTest(codepoint=f"U+{cp:04X}"):
                rel = self.write("a.md", f"x{chr(cp)}y")
                self.assertIsNotNone(self.problem(rel))

    def test_first_problem_is_reported_once_with_its_name(self):
        rel = self.write("a.md", "a​b‮c\n")
        problem = self.problem(rel)
        self.assertIn("U+200B", problem)
        self.assertIn("ZERO WIDTH SPACE", problem)
        self.assertNotIn("U+202E", problem)

    # ------------------------------------------------------------ fail closed on the path and the file

    def test_bad_paths_fail_closed(self):
        self.write("a.md", "fine\n")
        outside = self.tmp / "outside.md"
        outside.write_text("fine\n", encoding="utf-8")
        for rel in ["", "/etc/passwd", str(outside), "../outside.md", "references/../a.md", "./a.md", "a.md/",
                    "references//a.md", "a\\b.md", "a.md\x00", "references", "missing.md", ".", None, 5]:
            with self.subTest(rel=rel):
                self.assertIsNotNone(hidden_text_problem(self.root, rel, MAX))

    def test_symlinks_fail_closed(self):
        outside = self.tmp / "outside.md"
        outside.write_text("fine\n", encoding="utf-8")
        os.symlink(outside, self.root / "link.md")
        os.symlink(self.root / "references", self.root / "refs")
        self.write("references/a.md", "fine\n")
        self.assertIsNotNone(self.problem("link.md"))
        self.assertIsNotNone(self.problem("refs/a.md"))
        self.assertIsNone(self.problem("references/a.md"))

    def test_symlinked_skill_root_fails_closed(self):
        self.write("a.md", "fine\n")
        link = self.tmp / "linked-skill"
        os.symlink(self.root, link)
        self.assertIsNotNone(hidden_text_problem(link, "a.md", MAX))

    def test_fifo_fails_closed_without_blocking(self):
        os.mkfifo(self.root / "pipe.md")
        self.assertIsNotNone(self.problem("pipe.md"))

    def test_invalid_utf8_fails_closed(self):
        rel = self.write("a.md", b"ok \xff\xfe bytes\n")
        self.assertIn("UTF-8", self.problem(rel))
        rel = self.write("b.md", "ab", encoding="utf-16")
        self.assertIsNotNone(self.problem(rel))

    def test_size_limit_fails_closed(self):
        rel = self.write("a.md", "x" * 101)
        self.assertIsNone(self.problem(rel, max_bytes=101))
        self.assertIn("101", self.problem(rel, max_bytes=100))

    def test_bad_limit_fails_closed(self):
        rel = self.write("a.md", "fine\n")
        for limit in (0, -1, None, "4096", True):
            with self.subTest(limit=limit):
                self.assertIsNotNone(hidden_text_problem(self.root, rel, limit))

    def test_backslash_in_the_path_fails_closed_even_if_such_a_file_exists(self):
        rel = self.write("a\\b.md", "fine\n")  # a legal file name on Linux
        self.assertTrue((self.root / "a\\b.md").is_file())
        self.assertIsNotNone(self.problem(rel))

    def test_a_file_that_grows_after_lstat_is_caught_by_the_read_cap(self):
        rel = self.write("a.md", "x" * 200)
        real_lstat = os.lstat

        def small_lstat(path, *args, **kwargs):
            st = real_lstat(path, *args, **kwargs)
            if str(path).endswith("a.md"):
                values = list(st)
                values[6] = 10  # st_size as seen at lstat time
                return os.stat_result(values)
            return st

        with mock.patch("skill_gate.unicode_check.os.lstat", small_lstat):
            problem = self.problem(rel, max_bytes=100)
        self.assertIn("100-byte limit", problem)

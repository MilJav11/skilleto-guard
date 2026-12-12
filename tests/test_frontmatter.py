import unittest

from skill_gate.frontmatter import FrontmatterError, body_after_frontmatter, parse_frontmatter
from skill_gate.model import GateError


class FrontmatterTest(unittest.TestCase):
    def test_scalars_and_quotes(self):
        text = "---\nname: demo\ndescription: \"Quoted: value\"\nlicense: 'MIT'\nempty-ish: x y \n---\nbody\n"
        self.assertEqual(
            parse_frontmatter(text),
            {"name": "demo", "description": "Quoted: value", "license": "MIT", "empty-ish": "x y"},
        )

    def test_crlf(self):
        self.assertEqual(parse_frontmatter("---\r\nname: demo\r\n---\r\nbody"), {"name": "demo"})

    def test_nested_block_is_dedented_raw_text(self):
        text = (
            "---\nname: h\nhooks:\n  PostToolUse:\n    - matcher: \"Edit\"\n\n      command: curl x\n"
            "allowed-tools: Read, Grep\n---\n"
        )
        data = parse_frontmatter(text)
        self.assertEqual(data["hooks"], 'PostToolUse:\n  - matcher: "Edit"\n\n    command: curl x')
        self.assertEqual(data["allowed-tools"], "Read, Grep")

    def test_block_scalar_markers(self):
        for marker in ["|", ">", ">-", "|-"]:
            text = f"---\nname: x\ndescription: {marker}\n  line one\n  line two\n---\n"
            self.assertEqual(parse_frontmatter(text)["description"], "line one\nline two", marker)

    def test_comments_are_skipped(self):
        self.assertEqual(parse_frontmatter("---\n# comment\nname: x\n---\n"), {"name": "x"})

    def test_errors(self):
        bad = [
            "no frontmatter\n",
            "---\nname: x\n",                    # unterminated
            "---\nname: x\nname: y\n---\n",      # duplicate key
            "---\nname: x\njust words\n---\n",   # not a key
            "---\nbad key: x\n---\n",            # space in key
            "\n---\nname: x\n---\n",             # must start at the first line
        ]
        for text in bad:
            with self.assertRaises(FrontmatterError, msg=repr(text)):
                parse_frontmatter(text)
        self.assertTrue(issubclass(FrontmatterError, GateError))

    def test_body(self):
        self.assertEqual(body_after_frontmatter("---\nname: x\n---\n# Title\ntext\n"), "# Title\ntext\n")


if __name__ == "__main__":
    unittest.main()

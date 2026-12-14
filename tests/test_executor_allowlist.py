"""G5c (owner answer 4, 2026-12-14): the executor's write allowlist. install.sh is security-critical and Claude only.

Reads tool/executor.sh as text and runs its two grep patterns with grep -E on sample paths. The executor itself never runs.
"""

import re
import subprocess
import unittest

from tests.helpers import REPO

EXECUTOR = REPO / "tool" / "executor.sh"


def _patterns():
    text = EXECUTOR.read_text(encoding="utf-8")
    allowed = re.findall(r"""grep -vE '(\^\(skill_gate[^']*)'""", text)
    forbidden = re.findall(r"""grep -E '(\^skill_gate/\([^']*)'""", text)
    if len(allowed) != 1 or len(forbidden) != 1:
        raise AssertionError(f"expected one allow and one forbid pattern, got {allowed} and {forbidden}")
    return allowed[0], forbidden[0]


def violates(path):
    allowed, forbidden = _patterns()
    outside = subprocess.run(["grep", "-vE", allowed], input=path + "\n", capture_output=True, text=True).stdout.strip()
    critical = subprocess.run(["grep", "-E", forbidden], input=path + "\n", capture_output=True, text=True).stdout.strip()
    return bool(outside or critical)


class ExecutorAllowlistTest(unittest.TestCase):
    def test_install_sh_and_critical_modules_are_refused(self):
        for path in ["install.sh", "skill_gate/claude_hook.py", "skill_gate/policy.py", "skill_gate/model.py",
                     "skill_gate/scanner_map.py", "skill_gate/scanner_pin.py", "skill_gate/unicode_check.py",
                     "skill_gate/try_project.py", "skill_gate/__init__.py", "tests/test_cli.py", "tool/executor.sh",
                     "policy/default.json", "CLAUDE.md", "README.md", "radar/sources.json", "skill_gate/sub/x.py"]:
            with self.subTest(path=path):
                self.assertTrue(violates(path))

    def test_ordinary_modules_and_bin_are_allowed(self):
        for path in ["skill_gate/cli.py", "skill_gate/radar.py", "skill_gate/rules.py", "bin/skill-gate"]:
            with self.subTest(path=path):
                self.assertFalse(violates(path))

    def test_the_prompt_text_says_the_same(self):
        text = EXECUTOR.read_text(encoding="utf-8")
        self.assertIn("only under skill_gate/ or bin/.", text)
        self.assertIn("Never edit: install.sh,", text)
        self.assertNotIn("or the file install.sh", text)


if __name__ == "__main__":
    unittest.main()

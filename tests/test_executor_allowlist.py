"""The executor's write allowlist (tool/executor.env). install.sh, the launcher and the security-critical modules are
Claude only (owner, G5c 2026-12-14; v0.1.2).

Reads tool/executor.env and the shim as text; the executor never runs. The guard itself (globs, .git, HEAD, exit codes) is
tested in ~/projects/_shared. Here: which paths this repo opens. WRITE_ALLOW is a list of plain file paths, so a new module is
closed until the owner adds it.
"""

import re
import unittest

from tests.helpers import REPO

ENV = REPO / "tool" / "executor.env"
SHIM = REPO / "tool" / "executor.sh"
CRITICAL = ["skill_gate/__init__.py", "skill_gate/claude_hook.py", "skill_gate/model.py", "skill_gate/policy.py",
            "skill_gate/scanner_map.py", "skill_gate/scanner_pin.py", "skill_gate/try_project.py",
            "skill_gate/unicode_check.py", "bin/skill-gate"]


def settings():
    values = {}
    for line in ENV.read_text(encoding="utf-8").splitlines():
        if line.strip() and not line.startswith("#"):
            key, _, value = line.partition("=")
            if key in values:
                raise AssertionError(f"duplicate key {key}")
            values[key] = value
    return values


class ExecutorAllowlistTest(unittest.TestCase):
    def test_install_sh_and_critical_paths_are_closed(self):
        allowed = settings()["WRITE_ALLOW"].split()
        for path in [*CRITICAL, "install.sh", "tests/test_cli.py", "tool/executor.sh", "tool/executor.env",
                     "policy/default.json", "CLAUDE.md", "README.md", "radar/sources.json", "skill_gate/sub/x.py",
                     "skill_gate/new_module.py", ".gitignore", "docs/DESIGN.md"]:
            with self.subTest(path=path):
                self.assertNotIn(path, allowed)

    def test_write_allow_is_a_list_of_existing_plain_paths(self):
        allowed = settings()["WRITE_ALLOW"].split()
        self.assertTrue(allowed)
        for path in allowed:
            with self.subTest(path=path):
                self.assertRegex(path, r"\Askill_gate/[a-z_]+\.py\Z")
                self.assertTrue((REPO / path).is_file())

    def test_ordinary_modules_are_open(self):
        allowed = settings()["WRITE_ALLOW"].split()
        for path in ["skill_gate/cli.py", "skill_gate/radar.py", "skill_gate/rules.py", "skill_gate/frontmatter.py"]:
            with self.subTest(path=path):
                self.assertIn(path, allowed)

    def test_critical_paths_are_also_protected(self):
        # A second layer: PROTECTED wins over WRITE_ALLOW if somebody widens the list by mistake.
        protected = settings()["PROTECTED"].split()
        for path in [*CRITICAL[:-1], "bin/**", "tests/**", "policy/**", "docs/**", "tool/**", "radar/**", "skills/**"]:
            with self.subTest(path=path):
                self.assertIn(path, protected)

    def test_every_module_is_either_open_or_protected(self):
        values = settings()
        known = set(values["WRITE_ALLOW"].split()) | set(values["PROTECTED"].split())
        modules = {f"skill_gate/{p.name}" for p in (REPO / "skill_gate").glob("*.py")}
        self.assertEqual(modules - known, set())

    def test_pin_and_models(self):
        values = settings()
        self.assertRegex(values["EXECUTOR_SHA256"], r"\A[0-9a-f]{64}\Z")
        self.assertNotEqual(values["EXECUTOR_SHA256"], "0" * 64)
        self.assertEqual(values["MODELS_ALLOWED"].split(), ["mistral-5-0-flash", "mistral-large-4"])
        self.assertIn(values["DEFAULT_MODEL"], values["MODELS_ALLOWED"].split())

    def test_the_shim_checks_the_pin_and_never_calls_vibe(self):
        text = SHIM.read_text(encoding="utf-8")
        code = "\n".join(line for line in text.splitlines() if not line.startswith("#"))
        self.assertIn("refs/heads/main:bin/executor.sh", code)
        self.assertIn('[ "$actual" != "$pins" ]', code)
        self.assertIsNone(re.search(r"\bvibe\b|ai-safe", code))

    def test_run_logs_are_ignored_by_git(self):
        self.assertIn("reports/executor-runs/", (REPO / ".gitignore").read_text(encoding="utf-8").splitlines())


if __name__ == "__main__":
    unittest.main()

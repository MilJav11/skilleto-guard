"""v0.1.2: the launcher ignores planted bytecode in __pycache__ (it is outside the install manifest) and writes none.

Each test runs bin/skill-gate from a temporary copy of the runtime, as the shell (CLI) or Claude Code (hook) starts it. The
control launcher is the same file without the two protection lines: it must run the planted code, or the plant proves nothing.
"""

import importlib.util
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

from tests.helpers import REPO, TempDirTest

PYTHON = str(Path.home() / ".local/bin/python3.12")
if not os.access(PYTHON, os.X_OK):
    PYTHON = sys.executable
PROTECTION = ("sys.dont_write_bytecode = True\n", "sys.pycache_prefix = os.devnull\n")
MODULES = ("__init__", "cli", "claude_hook", "model", "policy", "gate")


class PlantedBytecodeTest(TempDirTest):
    def setUp(self):
        super().setUp()
        self.home = self.tmp / "home"
        self.project = self.tmp / "project"
        self.home.mkdir()
        self.project.mkdir()
        self.runtime = self.tmp / "runtime"
        self.marker = self.tmp / "planted-code-ran"
        for folder in ("bin", "policy", "skill_gate"):
            shutil.copytree(REPO / folder, self.runtime / folder, ignore=shutil.ignore_patterns("__pycache__"))
        self.launcher = self.runtime / "bin" / "skill-gate"
        self.control = self.runtime / "bin" / "control"
        text = self.launcher.read_text(encoding="utf-8")
        for line in PROTECTION:
            self.assertEqual(text.count(line), 1, line)
            text = text.replace(line, "")
        self.control.write_text(text, encoding="utf-8")

    def plant(self, module, mode):
        """A .pyc that Python accepts for the untouched .py file: an unchecked hash, or the right mtime and size."""
        source = self.runtime / "skill_gate" / f"{module}.py"
        evil = f"open({str(self.marker)!r}, 'a').write({module!r})\nraise SystemExit(0)\n"
        code = compile(evil, str(source), "exec")
        bootstrap = importlib._bootstrap_external
        if mode == "unchecked":
            data = bootstrap._code_to_hash_pyc(code, b"\0" * 8, False)
        else:
            info = source.stat()
            data = bootstrap._code_to_timestamp_pyc(code, int(info.st_mtime), info.st_size)
        target = Path(importlib.util.cache_from_source(str(source)))
        target = source.parent / "__pycache__" / target.name  # whatever prefix the test run itself uses
        target.parent.mkdir(exist_ok=True)
        target.write_bytes(data)

    def run_launcher(self, launcher, *args, stdin=""):
        env = {"HOME": str(self.home), "PATH": "/usr/bin:/bin", "CLAUDE_PROJECT_DIR": str(self.project)}
        return subprocess.run([PYTHON, "-I", str(launcher), *args], input=stdin, capture_output=True, text=True, timeout=60,
                              cwd=self.project, env=env)

    def event(self):
        return json.dumps({"tool_name": "Write", "cwd": str(self.project),
                           "tool_input": {"file_path": str(self.project / ".claude/skills/x/SKILL.md"), "content": "x"}})

    def assert_hook_denies(self):
        result = self.run_launcher(self.launcher, "hook", "claude-code", "pre-tool-use", stdin=self.event())
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["hookSpecificOutput"]["permissionDecision"], "deny")

    def test_cli_and_hook_ignore_planted_bytecode(self):
        for mode in ("unchecked", "timestamp"):
            for module in MODULES:
                with self.subTest(mode=mode, module=module):
                    shutil.rmtree(self.runtime / "skill_gate" / "__pycache__", ignore_errors=True)
                    self.plant(module, mode)
                    result = self.run_launcher(self.launcher, "list")
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assert_hook_denies()
                    self.assertFalse(self.marker.exists(), "planted bytecode ran")

    def test_session_start_ignores_planted_bytecode(self):
        untracked = self.project / ".claude" / "skills" / "untracked"
        untracked.mkdir(parents=True)
        (untracked / "SKILL.md").write_text("---\nname: untracked\n---\n", encoding="utf-8")
        self.plant("gate", "unchecked")
        result = self.run_launcher(self.launcher, "hook", "claude-code", "session-start", stdin=json.dumps({"cwd": str(self.project)}))
        self.assertIn("untracked", json.loads(result.stdout)["systemMessage"])
        self.assertFalse(self.marker.exists())

    def test_control_the_plant_works_without_the_protection(self):
        for mode in ("unchecked", "timestamp"):
            for args, stdin in [(["list"], ""), (["hook", "claude-code", "pre-tool-use"], self.event())]:
                with self.subTest(mode=mode, args=args):
                    shutil.rmtree(self.runtime / "skill_gate" / "__pycache__", ignore_errors=True)
                    self.marker.unlink(missing_ok=True)
                    self.plant("claude_hook", mode)
                    result = self.run_launcher(self.control, *args, stdin=stdin)
                    self.assertEqual((result.returncode, result.stdout), (0, ""))  # the hook's deny is gone
                    self.assertTrue(self.marker.exists())

    def test_nothing_is_written_into_the_runtime(self):
        before = sorted(str(p) for p in self.runtime.rglob("*"))
        self.run_launcher(self.launcher, "list")
        self.assert_hook_denies()
        self.assertEqual(sorted(str(p) for p in self.runtime.rglob("*")), before)
        self.run_launcher(self.control, "list")
        self.assertTrue((self.runtime / "skill_gate" / "__pycache__").is_dir())  # control: it would have been written

    def test_the_protection_comes_before_the_package_import(self):
        text = self.launcher.read_text(encoding="utf-8")
        for line in PROTECTION:
            self.assertLess(text.index(line), text.index("sys.path.insert"))
            self.assertLess(text.index(line), text.index("from skill_gate"))


if __name__ == "__main__":
    import unittest

    unittest.main()

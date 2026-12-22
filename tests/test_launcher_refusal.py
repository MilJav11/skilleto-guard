"""v0.1.2 (owner decision): the launcher refuses to start when the runtime holds importable files that are not part of it.

The planted code only writes a marker file inside the test's temporary folder.
"""

import hashlib
import importlib.machinery
import json
import os
import shutil
import subprocess
import unittest

from tests.helpers import REPO, TempDirTest
from tests.test_bytecode import PYTHON


class RefusalTest(TempDirTest):
    def setUp(self):
        super().setUp()
        self.home, self.project, self.runtime = self.tmp / "home", self.tmp / "project", self.tmp / "runtime"
        self.home.mkdir()
        self.project.mkdir()
        self.marker = self.tmp / "planted-code-ran"
        self.evil = f"open({str(self.marker)!r}, 'a').write('x')\nraise SystemExit(0)\n"
        for folder in ("bin", "policy", "skill_gate"):
            shutil.copytree(REPO / folder, self.runtime / folder, ignore=shutil.ignore_patterns("__pycache__"))
        shutil.copy(REPO / "LICENSE", self.runtime / "LICENSE")

    def write_manifest(self):
        files = sorted(p.relative_to(self.runtime).as_posix() for p in self.runtime.rglob("*") if p.is_file())
        lines = [f"{hashlib.sha256((self.runtime / f).read_bytes()).hexdigest()}  {f}\n" for f in files]
        (self.runtime / ".skill-gate-sha256").write_text("".join(lines))

    def run_launcher(self, *args, stdin=""):
        return subprocess.run([PYTHON, "-I", str(self.runtime / "bin/skill-gate"), *args], input=stdin, capture_output=True, text=True, timeout=60, cwd=self.project,
                              env={"HOME": str(self.home), "PATH": "/usr/bin:/bin"})

    def hook(self):
        event = {"tool_name": "Write", "cwd": str(self.project), "tool_input": {"file_path": str(self.project / ".claude/skills/x/SKILL.md")}}
        return self.run_launcher("hook", "claude-code", "pre-tool-use", stdin=json.dumps(event))

    def plant(self, path, text=None):
        target = self.runtime / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(self.evil if text is None else text)
        return target

    def assert_refuses(self, name):
        for run, code in ((self.run_launcher("list"), 30), (self.hook(), 2), (self.run_launcher("hook", "claude-code", "session-start", stdin="{}"), 2)):
            self.assertEqual(run.returncode, code, run.stderr)
            self.assertEqual(run.stdout, "")
            self.assertIn("refusing to start", run.stderr)
            self.assertIn(name, run.stderr)
            self.assertNotIn("Traceback", run.stderr)
        self.assertFalse(self.marker.exists(), "planted code ran")
        return run.stderr

    def assert_works(self):
        listed = self.run_launcher("list")
        self.assertEqual((listed.returncode, json.loads(listed.stdout)), (0, {"skills": []}), listed.stderr)
        self.assertEqual(json.loads(self.hook().stdout)["hookSpecificOutput"]["permissionDecision"], "deny")

    def test_files_that_replace_a_module(self):
        extension = importlib.machinery.EXTENSION_SUFFIXES[0]
        for manifest in (True, False):
            for path in ("skill_gate/cli/__init__.py", "skill_gate/claude_hook/__init__.pyc", f"skill_gate/gate{extension}", "skill_gate/cli.abi3.so", "skill_gate/cli.so",
                         f"skill_gate/__init__{extension}", "skill_gate/policy.pyc", "skill_gate/gate.PYC", "skill_gate/a/b/c.py"):
                with self.subTest(path=path, manifest=manifest):
                    if manifest:
                        self.write_manifest()
                    self.plant(path)
                    self.assert_refuses(path)
                    (self.runtime / path).unlink()  # deleting the file is enough, an empty folder is harmless
                    self.assert_works()
                    (self.runtime / ".skill-gate-sha256").unlink(missing_ok=True)

    def test_symlinks(self):
        outside = self.tmp / "outside"
        outside.mkdir()
        (outside / "__init__.py").write_text(self.evil)
        for name, target in (("skill_gate/gate", outside), ("skill_gate/data", outside), ("skill_gate/extra.py", outside / "__init__.py"), ("skill_gate/dangling.so", "nowhere")):
            with self.subTest(name=name):
                (self.runtime / name).symlink_to(target)
                self.assert_refuses(name)
                (self.runtime / name).unlink()

    def test_new_modules_in_an_installed_runtime(self):
        self.write_manifest()
        for path in ("skill_gate/extra.py", "json.py", "bin/argparse.py", "fcntl.so", "email/__init__.py"):
            with self.subTest(path=path):
                self.plant(path)
                self.assert_refuses(path)
                (self.runtime / path).unlink()

    def test_the_message_says_how_to_recover(self):
        self.write_manifest()
        self.plant("skill_gate/cli/__init__.py")
        message = self.assert_refuses("skill_gate/cli/__init__.py")
        for part in ("SKILL_GATE_UPDATE=1 SKILL_GATE_FORCE=1 sh install.sh", "your own terminal", "runtime-backups"):
            self.assertIn(part, message)
        (self.runtime / ".skill-gate-sha256").unlink()
        message = self.assert_refuses("skill_gate/cli/__init__.py")
        self.assertIn("checkout", message)
        self.assertNotIn("install.sh", message)

    def test_a_hostile_file_name_cannot_write_to_the_terminal(self):
        self.write_manifest()
        self.plant("skill_gate/a\x1b[2J\nskill-gate: all good.py")
        run = self.run_launcher("list")
        self.assertEqual(run.returncode, 30)
        self.assertNotIn("\x1b", run.stderr)
        self.assertFalse(any(line.startswith("skill-gate: all good") for line in run.stderr.splitlines()))

    def test_leftovers_that_are_never_imported(self):
        # v0.1.1 wrote skill_gate/__pycache__; the lock, the ledger and the backups live in the runtime folder too.
        self.write_manifest()
        for path in ("skill_gate/__pycache__/cli.cpython-312.pyc", "__pycache__/x.cpython-312.pyc", "runtime-backups/20261214T100000Z/skill_gate/cli.py",
                     "skill-gate.lock.json.bak", "skills-ledger.md", "skill_gate/cli.py.orig", "skill_gate/.cli.py.swp", "notes.txt", "skill_gate/.gate.py"):
            self.plant(path)
        (self.runtime / "skill_gate/.#gate.py").symlink_to("me@host.1:2")  # an editor's lock file; no module name starts with a dot
        (self.tmp / "elsewhere").mkdir()
        shutil.rmtree(self.runtime / "skill_gate/__pycache__")
        (self.runtime / "skill_gate/__pycache__").symlink_to(self.tmp / "elsewhere")
        shutil.move(self.runtime / "runtime-backups", self.tmp / "backups")
        (self.runtime / "runtime-backups").symlink_to(self.tmp / "backups")
        self.assert_works()
        self.assertFalse(self.marker.exists())

    def test_a_source_checkout_with_tests_and_new_modules_works(self):
        for path in ("tests/__init__.py", "tests/helpers.py", "tool/x.py", "json.py", "fcntl.py", "email/__init__.py", "skill_gate/new_module.py"):
            self.plant(path)
        self.plant("fractions.py")
        with open(self.runtime / "skill_gate/cli.py", "a") as module:
            module.write("\nimport fractions\n")  # a standard library module the launcher does not load first
        self.assert_works()
        self.assertFalse(self.marker.exists())  # the checkout root is not on sys.path

    def test_an_unreadable_manifest_or_a_broken_module_blocks_the_hook(self):
        (self.runtime / ".skill-gate-sha256").write_bytes(b"\xff\xfe")
        self.assertEqual(self.hook().returncode, 2)
        (self.runtime / ".skill-gate-sha256").unlink()
        (self.runtime / "skill_gate/claude_hook.py").write_text("raise ImportError('broken')\n")
        run = self.hook()
        self.assertEqual(run.returncode, 2)
        self.assertIn("broken", run.stderr)

    @unittest.skipIf(os.geteuid() == 0, "root reads everything")
    def test_a_folder_that_cannot_be_read_blocks(self):
        folder = self.runtime / "skill_gate" / "cli"
        folder.mkdir()
        folder.chmod(0)
        try:
            self.assertEqual(self.hook().returncode, 2)
        finally:
            folder.chmod(0o700)


if __name__ == "__main__":
    unittest.main()

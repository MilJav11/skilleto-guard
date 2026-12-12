import io
import json
import subprocess
import sys
import unittest
from pathlib import Path

from skill_gate import cli, realio
from skill_gate.model import PolicyError, SourceError
from tests.helpers import REPO, SHA
from tests.test_gate import GateTestCase


class CliTest(GateTestCase):
    def run_cli(self, *argv, factory=None):
        out, err = io.StringIO(), io.StringIO()
        code = cli.main(list(argv), runtime_factory=factory or (lambda: self.runtime()), stdout=out, stderr=err)
        text = out.getvalue()
        return code, (json.loads(text) if text.strip() else None), err.getvalue()

    def test_check_exit_codes_and_output(self):
        for fixture, code in [("clean", 0), ("frontmatter-hooks", 10), ("injection", 20)]:
            with self.subTest(fixture=fixture):
                self.publish(fixture)
                got, data, err = self.run_cli("check", "owner/repo", "--skill", fixture)
                self.assertEqual(got, code)
                self.assertEqual(data["sha"], SHA)
                self.assertIn(data["verdict"], err)
                self.assertIn(data["token"], err)

    def test_install_flow(self):
        self.publish("clean")
        _, data, _ = self.run_cli("check", "owner/repo", "--skill", "clean")
        code, _, _ = self.run_cli("install", "owner/repo", "--skill", "clean", "--scope", "project",
                                  "--token", "sg1-" + "0" * 32, "--project", str(self.project))
        self.assertEqual(code, 20)
        code, record, err = self.run_cli("install", "owner/repo", "--skill", "clean", "--scope", "project",
                                         "--token", data["token"], "--project", str(self.project))
        self.assertEqual((code, record["name"]), (0, "clean"))
        self.assertTrue((self.project / ".claude/skills/clean/SKILL.md").exists())
        code, listing, _ = self.run_cli("list", "--scope", "project", "--project", str(self.project))
        self.assertEqual((code, [e["name"] for e in listing["skills"]]), (0, ["clean"]))
        code, report, _ = self.run_cli("audit", "--scope", "project", "--project", str(self.project))
        self.assertEqual((code, report["problems"]), (0, []))
        code, _, _ = self.run_cli("uninstall", "clean", "--scope", "project", "--project", str(self.project))
        self.assertEqual(code, 0)
        self.assertFalse((self.project / ".claude/skills/clean").exists())

    def test_review_needs_flag(self):
        self.publish("frontmatter-hooks")
        _, data, _ = self.run_cli("check", "owner/repo", "--skill", "frontmatter-hooks")
        args = ["install", "owner/repo", "--skill", "frontmatter-hooks", "--scope", "project", "--token", data["token"],
                "--project", str(self.project)]
        self.assertEqual(self.run_cli(*args)[0], 20)
        self.assertEqual(self.run_cli(*args, "--accept-review")[0], 0)

    def test_audit_problems_and_quiet(self):
        code, report, err = self.run_cli("audit", "--scope", "project", "--project", str(self.project), "--quiet")
        self.assertEqual((code, err), (0, ""))
        (self.project / ".claude/skills/manual").mkdir(parents=True)
        code, report, err = self.run_cli("audit", "--scope", "project", "--project", str(self.project), "--quiet")
        self.assertEqual(code, 1)
        self.assertEqual(report["problems"][0]["kind"], "untracked")
        self.assertIn("manual", err)

    def test_errors(self):
        self.assertEqual(self.run_cli("uninstall", "nope", "--scope", "project", "--project", str(self.project))[0], 30)
        self.assertEqual(self.run_cli("try", "owner/repo", "--skill", "x")[0], 30)
        self.assertEqual(self.run_cli("radar")[0], 30)

        def broken():
            raise PolicyError("invalid policy: test")
        code, _, err = self.run_cli("check", "owner/repo", "--skill", "clean", factory=broken)
        self.assertEqual(code, 30)
        self.assertIn("invalid policy", err)
        code, _, err = self.run_cli("check", "gitlab.com/o/r", "--skill", "clean")
        self.assertEqual(code, 30)

    def test_usage_errors(self):
        for argv in [[], ["check", "owner/repo"], ["install", "owner/repo", "--skill", "x", "--scope", "global", "--token", "t"],
                     ["install", "owner/repo", "--skill", "x", "--scope", "project"], ["check", "o/r", "--skill", "x", "--policy", "p"]]:
            with self.subTest(argv=argv):
                with self.assertRaises(SystemExit) as raised:
                    self.run_cli(*argv)
                self.assertEqual(raised.exception.code, 2)


class RealIoTest(unittest.TestCase):
    def test_download_only_codeload(self):
        for url in ["https://example.invalid/x.tar.gz", "http://codeload.github.com/o/r/tar.gz/x",
                    "https://codeload.github.com.example.invalid/o/r"]:
            with self.assertRaises(SourceError, msg=url):
                realio.download(url, 10)

    def test_ls_remote_hardened(self):
        seen = {}

        def fake_run(argv, **kwargs):
            seen.update(argv=argv, **kwargs)
            return subprocess.CompletedProcess(argv, 0, f"{SHA}\tHEAD\n", "")
        original = realio.subprocess.run
        realio.subprocess.run = fake_run
        try:
            self.assertEqual(realio.ls_remote("https://github.com/o/r.git"), f"{SHA}\tHEAD\n")
        finally:
            realio.subprocess.run = original
        self.assertEqual(seen["argv"], ["git", "ls-remote", "https://github.com/o/r.git"])
        env = seen["env"]
        self.assertEqual(env["GIT_TERMINAL_PROMPT"], "0")
        self.assertEqual(env["GIT_CONFIG_NOSYSTEM"], "1")
        self.assertEqual(env["GIT_CONFIG_GLOBAL"], "/dev/null")
        self.assertNotIn("GITHUB_TOKEN", env)
        self.assertLessEqual(seen["timeout"], 60)
        with self.assertRaises(SourceError):
            realio.ls_remote("https://gitlab.com/o/r.git")

    def test_scanner_runner_minimal_env(self):
        seen = {}

        def fake_run(argv, **kwargs):
            seen.update(kwargs)
            return subprocess.CompletedProcess(argv, 5, "out", "err")
        original = realio.subprocess.run
        realio.subprocess.run = fake_run
        try:
            self.assertEqual(realio.scanner_runner(["skillspector", "--version"], 30), (5, "out", "err"))
        finally:
            realio.subprocess.run = original
        self.assertLessEqual(set(seen["env"]), {"PATH", "HOME", "LANG", "LC_ALL"})
        self.assertEqual(seen["timeout"], 30)


class LauncherTest(unittest.TestCase):
    def test_launcher(self):
        launcher = REPO / "bin" / "skill-gate"
        self.assertEqual(launcher.read_text(encoding="utf-8").splitlines()[0], "#!/usr/bin/env -S python3.12 -I")
        python = Path.home() / ".local/bin/python3.12"
        result = subprocess.run([str(python) if python.exists() else sys.executable, "-I", str(launcher), "--help"],
                                capture_output=True, text=True, timeout=60, cwd="/")
        self.assertEqual(result.returncode, 0, result.stderr)
        for command in ["check", "install", "uninstall", "list", "audit"]:
            self.assertIn(command, result.stdout)


if __name__ == "__main__":
    unittest.main()

"""G2 M10: the fork's own install.sh (not upstream's).

Runs only with a temporary HOME and SKILL_GATE_SOURCE=<this checkout>; never downloads anything.
"""

import json
import os
import re
import shutil
import subprocess
import unittest

from tests.helpers import REPO, TempDirTest

INSTALL = REPO / "install.sh"
# CLAUDE.md forbids running `install.sh`; whether that covers the fork's rewrite is the owner's call (G2 report).
ENABLED = os.environ.get("SKILL_GATE_TEST_INSTALL_SH") == "1"


def managed_files():
    files = {"bin/skill-gate", "policy/default.json", "LICENSE"}
    files |= {f"skill_gate/{p.name}" for p in (REPO / "skill_gate").glob("*.py")}
    return files


@unittest.skipUnless(ENABLED, "set SKILL_GATE_TEST_INSTALL_SH=1 (owner's OK needed) to run the fork's install.sh")
class InstallShTestCase(TempDirTest):
    def setUp(self):
        super().setUp()
        self.home = self.tmp / "home"
        self.home.mkdir()
        self.runtime = self.home / ".local" / "share" / "skill-gate"
        self.link = self.home / ".local" / "bin" / "skill-gate"

    def run_install(self, extra=None, source=True, path=None):
        env = {"HOME": str(self.home), "PATH": path or os.environ.get("PATH", "/usr/bin:/bin"), "LANG": "C"}
        if source:
            env["SKILL_GATE_SOURCE"] = str(REPO)
        env.update(extra or {})
        result = subprocess.run(["sh", str(INSTALL)], env=env, cwd=self.tmp, capture_output=True, text=True, timeout=120)
        result.output = result.stdout + result.stderr
        return result

    def installed_files(self, root=None):
        root = root or self.runtime
        return {p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file() or p.is_symlink()} - {".skill-gate-sha256"}


class FreshInstallTest(InstallShTestCase):
    def test_installs_runtime_and_link(self):
        result = self.run_install()
        self.assertEqual(result.returncode, 0, result.output)
        self.assertEqual(self.installed_files(), managed_files())
        self.assertTrue(os.access(self.runtime / "bin" / "skill-gate", os.X_OK))
        self.assertEqual(os.readlink(self.link), str(self.runtime / "bin" / "skill-gate"))
        manifest = (self.runtime / ".skill-gate-sha256").read_text().splitlines()
        self.assertEqual(sorted(line.split("  ", 1)[1] for line in manifest), sorted(managed_files()))
        self.assertTrue(all(re.fullmatch(r"[0-9a-f]{64}  \S+", line) for line in manifest))
        self.assertFalse((self.home / ".claude").exists())
        self.assertIn("skill-gate enable claude-code", result.output)

        env = {"HOME": str(self.home), "PATH": os.environ.get("PATH", "/usr/bin:/bin")}
        helped = subprocess.run([str(self.link), "--help"], env=env, capture_output=True, text=True, cwd="/", timeout=30)
        self.assertEqual(helped.returncode, 0, helped.stderr)
        event = json.dumps({"tool_name": "Bash", "tool_input": {"command": "npx skills add a/b"}, "cwd": "/"})
        hooked = subprocess.run([str(self.link), "hook", "claude-code", "pre-tool-use"], input=event, env=env,
                                capture_output=True, text=True, cwd="/", timeout=30)
        self.assertEqual(json.loads(hooked.stdout)["hookSpecificOutput"]["permissionDecision"], "deny")

    def test_respects_xdg_data_home(self):
        data = self.tmp / "xdg"
        result = self.run_install({"XDG_DATA_HOME": str(data)})
        self.assertEqual(result.returncode, 0, result.output)
        self.assertEqual(self.installed_files(data / "skill-gate"), managed_files())
        self.assertEqual(os.readlink(self.link), str(data / "skill-gate" / "bin" / "skill-gate"))

    def test_existing_foreign_launcher_is_refused(self):
        self.link.parent.mkdir(parents=True)
        self.link.write_text("#!/bin/sh\necho mine\n")
        result = self.run_install()
        self.assertEqual(result.returncode, 1, result.output)
        self.assertIn(str(self.link), result.output)
        self.assertEqual(self.link.read_text(), "#!/bin/sh\necho mine\n")

    def test_bad_source_is_refused(self):
        empty = self.tmp / "empty"
        empty.mkdir()
        result = self.run_install({"SKILL_GATE_SOURCE": str(empty)})
        self.assertEqual(result.returncode, 1)
        self.assertFalse(self.runtime.exists())


class PinTest(InstallShTestCase):
    def test_no_release_pinned_yet(self):
        result = self.run_install(source=False)
        self.assertEqual(result.returncode, 1)
        self.assertIn("no release is pinned", result.output)
        self.assertFalse(self.runtime.exists())

    def test_commit_override_must_be_a_full_sha(self):
        for value in ["main", "v0.1.0", "abc123", "0" * 39]:
            with self.subTest(value=value):
                result = self.run_install({"SKILL_GATE_COMMIT": value}, source=False)
                self.assertEqual(result.returncode, 1)
                self.assertIn("40", result.output)

    def test_script_text(self):
        text = INSTALL.read_text()
        self.assertTrue(text.startswith("#!/bin/sh\n"))
        self.assertIsNone(re.search(r"\|\s*(ba|da|z)?sh\b", text), "install.sh must not show or use `| sh`")
        self.assertIn("codeload.github.com", text)
        self.assertEqual(subprocess.run(["sh", "-n", str(INSTALL)]).returncode, 0)

    @unittest.skipIf(shutil.which("python3.12", path="/usr/bin:/bin"), "python3.12 is in /usr/bin")
    def test_needs_python312(self):
        result = self.run_install(path="/usr/bin:/bin")
        self.assertEqual(result.returncode, 1)
        self.assertIn("python3.12", result.output)


class UpdateTest(InstallShTestCase):
    def setUp(self):
        super().setUp()
        first = self.run_install()
        self.assertEqual(first.returncode, 0, first.output)
        self.policy = self.runtime / "policy" / "default.json"

    def backups(self):
        root = self.runtime / "runtime-backups"
        return sorted(root.iterdir()) if root.exists() else []

    def test_second_install_needs_update_flag(self):
        result = self.run_install()
        self.assertEqual(result.returncode, 1)
        self.assertIn("SKILL_GATE_UPDATE=1", result.output)

    def test_update_when_unchanged(self):
        result = self.run_install({"SKILL_GATE_UPDATE": "1"})
        self.assertEqual(result.returncode, 0, result.output)
        self.assertIn("up to date", result.output)
        self.assertEqual(self.backups(), [])

    def test_local_change_blocks_update_until_forced(self):
        self.policy.write_text(self.policy.read_text().replace('"MEDIUM"', '"HIGH"', 1))
        changed = self.policy.read_text()
        (self.runtime / "skill-gate.lock.json").write_text('{"version": 1, "skills": {}}\n')
        (self.runtime / "skills-ledger.md").write_text("# skill-gate ledger\n")

        refused = self.run_install({"SKILL_GATE_UPDATE": "1"})
        self.assertEqual(refused.returncode, 1)
        self.assertIn("policy/default.json", refused.output)
        self.assertIn("SKILL_GATE_FORCE=1", refused.output)
        self.assertEqual(self.policy.read_text(), changed)

        checked = self.run_install({"SKILL_GATE_UPDATE": "check"})
        self.assertEqual(checked.returncode, 0, checked.output)
        self.assertIn("policy/default.json", checked.output)
        self.assertEqual(self.policy.read_text(), changed)

        forced = self.run_install({"SKILL_GATE_UPDATE": "1", "SKILL_GATE_FORCE": "1"})
        self.assertEqual(forced.returncode, 0, forced.output)
        self.assertEqual(self.policy.read_text(), (REPO / "policy" / "default.json").read_text())
        [backup] = self.backups()
        self.assertEqual((backup / "policy" / "default.json").read_text(), changed)
        self.assertEqual((self.runtime / "skill-gate.lock.json").read_text(), '{"version": 1, "skills": {}}\n')
        self.assertEqual((self.runtime / "skills-ledger.md").read_text(), "# skill-gate ledger\n")

    def test_planted_module_is_detected_and_removed_by_force(self):
        (self.runtime / "skill_gate" / "evil.py").write_text("print('x')\n")
        refused = self.run_install({"SKILL_GATE_UPDATE": "1"})
        self.assertEqual(refused.returncode, 1)
        self.assertIn("skill_gate/evil.py", refused.output)
        forced = self.run_install({"SKILL_GATE_UPDATE": "1", "SKILL_GATE_FORCE": "1"})
        self.assertEqual(forced.returncode, 0, forced.output)
        self.assertFalse((self.runtime / "skill_gate" / "evil.py").exists())
        self.assertEqual(self.installed_files() - {p for p in self.installed_files() if p.startswith("runtime-backups/")},
                         managed_files())

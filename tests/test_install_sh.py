"""G2 M10: the fork's own install.sh (not upstream's).

Owner exception in CLAUDE.md: only with HOME set to a fresh temporary directory, only from the local checkout as source, with no network
access and no downloads. `curl` and `wget` are replaced by stubs that record any call and fail; every run asserts they were never called.
"""

import json
import os
import re
import shutil
import subprocess
import unittest
from pathlib import Path

from tests.helpers import REPO, TempDirTest

INSTALL = REPO / "install.sh"
FORK_MARKER = "# skill-gate-fork-installer v1"
UPSTREAM_REPO = "sgtkingo/Skilleto"


def require_fork_installer(path, expected=None):
    """Refuse to run anything that is not this fork's install.sh (owner rule, G2b).

    The CLAUDE.md exception covers only this repo's own install.sh. Upstream's script downloads from the network, so a
    wrong file under test must stop the test before any subprocess starts.
    """
    path = Path(path)
    expected = Path(expected) if expected is not None else REPO / "install.sh"
    if path.resolve() != expected.resolve():
        raise AssertionError(f"refusing to run {path}: only {expected} may be run by these tests")
    lines = path.read_text(encoding="utf-8").splitlines()
    if FORK_MARKER not in lines[:5]:
        raise AssertionError(f"refusing to run {path}: fork marker {FORK_MARKER!r} missing from the first lines")
    if UPSTREAM_REPO in "\n".join(lines):
        raise AssertionError(f"refusing to run {path}: it refers to the upstream repository {UPSTREAM_REPO}")


def managed_files():
    files = {"bin/skill-gate", "policy/default.json", "LICENSE"}
    files |= {f"skill_gate/{p.name}" for p in (REPO / "skill_gate").glob("*.py")}
    return files


class InstallShTestCase(TempDirTest):
    def setUp(self):
        super().setUp()
        self.home = self.tmp / "home"
        self.home.mkdir()
        self.runtime = self.home / ".local" / "share" / "skill-gate"
        self.link = self.home / ".local" / "bin" / "skill-gate"
        self.stubs = self.tmp / "stubs"
        self.stubs.mkdir()
        self.network_log = self.tmp / "network-calls.log"
        for name in ("curl", "wget"):
            stub = self.stubs / name
            stub.write_text(f'#!/bin/sh\necho "{name} $*" >> "{self.network_log}"\nexit 1\n')
            stub.chmod(0o755)

    def run_install(self, extra=None, source=True, path=None, stub_download=False):
        env = {"HOME": str(self.home), "LANG": "C",
               "PATH": str(self.stubs) + ":" + (path or os.environ.get("PATH", "/usr/bin:/bin"))}
        if source:
            env["SKILL_GATE_SOURCE"] = str(REPO)
        env.update(extra or {})
        require_fork_installer(INSTALL)  # before any subprocess
        result = subprocess.run(["sh", str(INSTALL)], env=env, cwd=self.tmp, capture_output=True, text=True, timeout=120)
        result.output = result.stdout + result.stderr
        if stub_download:
            # G5c: the download path. The curl/wget stubs only record the call and fail; nothing reaches the network.
            result.download_calls = self.network_log.read_text() if self.network_log.exists() else ""
            return result
        self.assertFalse(self.network_log.exists(), "install.sh tried to download: " +
                         (self.network_log.read_text() if self.network_log.exists() else ""))
        return result

    def installed_files(self, root=None):
        root = root or self.runtime
        return {p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file() or p.is_symlink()} - {".skill-gate-sha256"}


class ForkGuardTest(TempDirTest):
    """The guard that keeps these tests from running upstream's install.sh."""

    def test_real_installer_is_accepted(self):
        require_fork_installer(INSTALL)

    def test_script_without_marker_is_refused(self):
        upstream_like = self.tmp / "install.sh"
        upstream_like.write_text('#!/bin/sh\n# Skilleto installer\nrepo="sgtkingo/Skilleto"\ncurl -fsSL "$url" -o x\n')
        with self.assertRaises(AssertionError):
            require_fork_installer(upstream_like)

    def test_other_path_with_marker_is_refused(self):
        copy = self.tmp / "install.sh"
        copy.write_text(INSTALL.read_text())
        with self.assertRaises(AssertionError):
            require_fork_installer(copy)

    def test_marker_must_be_near_the_top(self):
        late = self.tmp / "install.sh"
        late.write_text("#!/bin/sh\n" + "# x\n" * 10 + FORK_MARKER + "\n")
        with self.assertRaises(AssertionError) as caught:
            require_fork_installer(late, expected=late)
        self.assertIn("marker", str(caught.exception))

    def test_marker_must_be_the_exact_line(self):
        for line in ["# skill-gate-fork-installer v1 (extra)", "# skill-gate-fork-installer v2", "skill-gate-fork-installer v1"]:
            with self.subTest(line=line):
                script = self.tmp / "install.sh"
                script.write_text(f"#!/bin/sh\n{line}\n")
                with self.assertRaises(AssertionError) as caught:
                    require_fork_installer(script, expected=script)
                self.assertIn("marker", str(caught.exception))

    def test_upstream_repo_reference_is_refused_even_with_marker(self):
        script = self.tmp / "install.sh"
        script.write_text(f'#!/bin/sh\n{FORK_MARKER}\nrepo="{UPSTREAM_REPO}"\n')
        with self.assertRaises(AssertionError) as caught:
            require_fork_installer(script, expected=script)
        self.assertIn("upstream", str(caught.exception))

    def test_a_marked_script_at_the_expected_path_is_accepted(self):
        script = self.tmp / "install.sh"
        script.write_text(f"#!/bin/sh\n{FORK_MARKER}\n")
        require_fork_installer(script, expected=script)

    def test_no_test_runs_the_script_without_the_guard(self):
        source = Path(__file__).read_text()
        self.assertEqual(source.count("subprocess.run([\"sh\", str(INSTALL)]"), 1)
        run_at = source.index("subprocess.run([\"sh\", str(INSTALL)]")
        self.assertIn("require_fork_installer(INSTALL)", source[run_at - 200:run_at])

    def test_run_install_refuses_when_marker_is_missing(self):
        # Simulated: point the module's INSTALL at an upstream-like file; the run must fail before any subprocess.
        import tests.test_install_sh as me
        fake = self.tmp / "install.sh"
        fake.write_text('#!/bin/sh\ncurl -fsSL https://example.invalid/x\n')
        case = InstallShTestCase("run_install")
        original = me.INSTALL
        me.INSTALL = fake
        try:
            case.setUp()
            with self.assertRaises(AssertionError):
                case.run_install()
        finally:
            me.INSTALL = original
            case.doCleanups()
            case.tearDown()
        self.assertFalse(case.network_log.exists())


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

    def test_force_replaces_a_foreign_launcher_and_keeps_it(self):
        self.link.parent.mkdir(parents=True)
        self.link.write_text("#!/bin/sh\necho mine\n")
        result = self.run_install({"SKILL_GATE_FORCE": "1"})
        self.assertEqual(result.returncode, 0, result.output)
        self.assertEqual(os.readlink(self.link), str(self.runtime / "bin" / "skill-gate"))
        kept = [p for p in (self.runtime / "runtime-backups").rglob("link")]
        self.assertEqual([p.read_text() for p in kept], ["#!/bin/sh\necho mine\n"])

    def test_bad_source_is_refused(self):
        empty = self.tmp / "empty"
        empty.mkdir()
        result = self.run_install({"SKILL_GATE_SOURCE": str(empty)})
        self.assertEqual(result.returncode, 1)
        self.assertFalse(self.runtime.exists())


def pinned_release():
    """(tag, commit) as written in install.sh; each assignment must appear exactly once."""
    text = INSTALL.read_text()
    tags = re.findall(r'^tag="([^"]*)"$', text, re.MULTILINE)
    commits = re.findall(r'^commit="([^"]*)"$', text, re.MULTILINE)
    if len(tags) != 1 or len(commits) != 1:
        raise AssertionError(f"install.sh must set tag= and commit= exactly once, got {tags} and {commits}")
    return tags[0], commits[0]


class PinTest(InstallShTestCase):
    def test_pin_shape(self):
        # G5c step 4: before the release, `unreleased` and no commit; the release commit pins a version tag and the
        # full 40-character SHA of the release's code commit. Nothing in between.
        tag, commit = pinned_release()
        if tag == "unreleased":
            self.assertEqual(commit, "")
        else:
            self.assertRegex(tag, r"\Av\d+\.\d+\.\d+\Z")
            self.assertRegex(commit, r"\A[0-9a-f]{40}\Z")

    def test_download_uses_the_commit_and_codeload_only(self):
        tag, pinned = pinned_release()
        override = "0123456789abcdef0123456789abcdef01234567"
        cases = [({"SKILL_GATE_COMMIT": override}, override)]
        if pinned:
            cases.append(({}, pinned))
        for extra, commit in cases:
            with self.subTest(commit=commit):
                if self.network_log.exists():
                    self.network_log.unlink()
                result = self.run_install(extra, source=False, stub_download=True)
                self.assertEqual(result.returncode, 1, result.output)
                self.assertIn(f"cannot download '{commit}'", result.output)
                self.assertEqual(result.download_calls.splitlines(), [
                    f"curl -fsSL --proto =https https://codeload.github.com/MilJav11/skilleto-guard/tar.gz/{commit} "
                    f"-o {result.download_calls.split(' -o ', 1)[1].strip()}"])
                self.assertFalse(self.runtime.exists())

    @unittest.skipUnless(pinned_release()[1] == "", "a release is pinned")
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

    def test_check_reports_an_available_update(self):
        # Simulate an older, unmodified install: change a file and record it in the manifest.
        self.policy.write_text(self.policy.read_text() + " ")
        manifest = self.runtime / ".skill-gate-sha256"
        lines = [line for line in manifest.read_text().splitlines() if not line.endswith("  policy/default.json")]
        import hashlib
        lines.append(hashlib.sha256(self.policy.read_bytes()).hexdigest() + "  policy/default.json")
        manifest.write_text("\n".join(sorted(lines)) + "\n")
        before = self.policy.read_text()
        result = self.run_install({"SKILL_GATE_UPDATE": "check"})
        self.assertEqual(result.returncode, 0, result.output)
        self.assertIn("update is available", result.output)
        self.assertNotIn("not installed", result.output)
        self.assertEqual(self.policy.read_text(), before)
        updated = self.run_install({"SKILL_GATE_UPDATE": "1"})
        self.assertEqual(updated.returncode, 0, updated.output)
        self.assertEqual(self.policy.read_text(), (REPO / "policy" / "default.json").read_text())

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


def _can_unshare_network():
    """`unshare -rn` gives a process no network at all (a new user and network namespace)."""
    if not shutil.which("unshare"):
        return False
    try:
        return subprocess.run(["unshare", "-rn", "true"], capture_output=True, timeout=30).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


class RadarDefaultListTest(InstallShTestCase):
    """G5c 1c (owner, 2026-12-14): install.sh puts the repo's `radar/sources.json` into
    `$XDG_CONFIG_HOME/skill-gate/radar/sources.json` (or `~/.config/skill-gate/radar/sources.json`), outside the runtime
    and its manifest, and never replaces a file (or a symlink) that is already there, even with SKILL_GATE_FORCE=1.
    If that folder cannot be written, the runtime install still succeeds and says so."""

    def setUp(self):
        super().setUp()
        self.radar = self.home / ".config" / "skill-gate" / "radar"
        self.default = (REPO / "radar" / "sources.json").read_bytes()

    def test_fresh_install_puts_the_default_list_in_the_config_folder(self):
        result = self.run_install()
        self.assertEqual(result.returncode, 0, result.output)
        target = self.radar / "sources.json"
        self.assertEqual(target.read_bytes(), self.default)
        self.assertEqual(sorted(p.name for p in self.radar.iterdir()), ["sources.json"])
        self.assertIn(str(target), result.output)
        # The runtime stays as it was: no radar folder, nothing new in the manifest.
        self.assertEqual(self.installed_files(), managed_files())
        self.assertNotIn("sources.json", (self.runtime / ".skill-gate-sha256").read_text())
        self.assertFalse((self.runtime / "radar").exists())

    def test_respects_xdg_config_home(self):
        config = self.tmp / "xdg-config"
        result = self.run_install({"XDG_CONFIG_HOME": str(config)})
        self.assertEqual(result.returncode, 0, result.output)
        self.assertEqual((config / "skill-gate" / "radar" / "sources.json").read_bytes(), self.default)
        self.assertFalse((self.home / ".config").exists())

    def test_an_edited_list_survives_update_and_force(self):
        first = self.run_install()
        self.assertEqual(first.returncode, 0, first.output)
        target = self.radar / "sources.json"
        target.write_text('{"version": 1, "repos": ["me/mine"]}\n')
        # Make an update necessary: change a managed file (forced update) and also run a plain update.
        (self.runtime / "policy" / "default.json").write_text("{}\n")
        for extra in ({"SKILL_GATE_UPDATE": "1", "SKILL_GATE_FORCE": "1"}, {"SKILL_GATE_UPDATE": "1"}):
            with self.subTest(extra=extra):
                result = self.run_install(extra)
                self.assertEqual(result.returncode, 0, result.output)
                self.assertEqual(target.read_text(), '{"version": 1, "repos": ["me/mine"]}\n')
        self.assertEqual(sorted(p.name for p in self.radar.iterdir()), ["sources.json"])

    def test_a_symlink_in_place_is_left_alone(self):
        self.radar.mkdir(parents=True)
        elsewhere = self.tmp / "elsewhere.json"
        target = self.radar / "sources.json"
        target.symlink_to(elsewhere)  # dangling: `[ -e ]` is false for it, so the script must test `-L` too
        result = self.run_install()
        self.assertEqual(result.returncode, 0, result.output)
        self.assertTrue(target.is_symlink())
        self.assertEqual(os.readlink(target), str(elsewhere))
        self.assertFalse(elsewhere.exists())
        self.assertIn(f"kept your radar list {target}", result.output)

    def test_an_unwritable_config_folder_does_not_fail_the_install(self):
        (self.home / ".config").mkdir()
        (self.home / ".config" / "skill-gate").write_text("not a folder\n")
        result = self.run_install()
        self.assertEqual(result.returncode, 0, result.output)
        self.assertEqual(self.installed_files(), managed_files())
        self.assertIn("radar", result.output)
        self.assertEqual((self.home / ".config" / "skill-gate").read_text(), "not a folder\n")

    def test_no_list_in_the_source_is_skipped(self):
        source = self.tmp / "src"
        shutil.copytree(REPO, source, ignore=shutil.ignore_patterns(".git", "__pycache__", "radar", "reports", "tests"))
        result = self.run_install({"SKILL_GATE_SOURCE": str(source)})
        self.assertEqual(result.returncode, 0, result.output)
        self.assertFalse(self.radar.exists())

    def test_check_mode_writes_nothing(self):
        result = self.run_install({"SKILL_GATE_UPDATE": "check"})
        self.assertEqual(result.returncode, 0, result.output)
        self.assertFalse((self.home / ".config").exists())

    @unittest.skipUnless(_can_unshare_network(), "unshare -rn is not available")
    def test_installed_radar_finds_the_list_with_no_flags(self):
        result = self.run_install()
        self.assertEqual(result.returncode, 0, result.output)
        project = self.tmp / "project"
        project.mkdir()
        env = {"HOME": str(self.home), "PATH": os.environ.get("PATH", "/usr/bin:/bin"), "LANG": "C"}
        # No network inside the namespace: the config is valid, every GitHub call fails, so exit 30 comes from
        # "no repository could be read" (with JSON on stdout and a digest), not from a missing or invalid list.
        radar = subprocess.run(["unshare", "-rn", str(self.link), "radar"], env=env, cwd=project, capture_output=True,
                               text=True, timeout=120)
        self.assertEqual(radar.returncode, 30, radar.stderr)
        self.assertIn("no repository could be read", radar.stderr)
        data = json.loads(radar.stdout)
        self.assertEqual(data["repos_ok"], 0)
        digest = Path(data["digest"])
        self.assertEqual(digest.parent, self.radar)
        self.assertTrue(digest.is_file())
        self.assertEqual((self.radar / "sources.json").read_bytes(), self.default)
        # Running the runtime writes Python's own bytecode cache next to the modules (pre-existing); nothing else.
        self.assertEqual({p for p in self.installed_files() if "__pycache__/" not in p}, managed_files())

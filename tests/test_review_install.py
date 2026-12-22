"""v0.1.2 security review: install.sh and planted files. Same owner rule as test_install_sh.py: temporary HOME, local source, no network."""

import hashlib
import io
import os
import subprocess
import tarfile
import unittest

from tests.helpers import REPO
from tests.test_install_sh import InstallShTestCase, managed_files
from tests.test_bytecode import PYTHON

UPDATE = {"SKILL_GATE_UPDATE": "1"}
FORCE = {"SKILL_GATE_UPDATE": "1", "SKILL_GATE_FORCE": "1"}


class PlantedFilesTest(InstallShTestCase):
    def setUp(self):
        super().setUp()
        self.assertEqual(self.run_install().returncode, 0)
        self.outside = self.tmp / "outside"
        self.outside.mkdir()
        (self.outside / "__init__.py").write_text("raise SystemExit(7)\n")

    def start(self):
        return subprocess.run([PYTHON, "-I", str(self.runtime / "bin/skill-gate"), "list"], capture_output=True, text=True, timeout=60, cwd=self.tmp,
                              env={"HOME": str(self.home), "PATH": "/usr/bin:/bin"})

    def plant(self):
        (self.runtime / "skill_gate/cli").mkdir()
        (self.runtime / "skill_gate/cli/__init__.pyc").write_bytes(b"x")
        (self.runtime / "skill_gate/gate").symlink_to(self.outside)
        (self.runtime / "json.py").write_text("raise SystemExit(7)\n")

    def test_the_recovery_from_the_launcher_message_works_at_the_same_version(self):
        self.plant()
        self.assertEqual(self.start().returncode, 30)
        forced = self.run_install(FORCE)
        self.assertEqual(forced.returncode, 0, forced.output)
        self.assertEqual(self.start().returncode, 0, self.start().stderr)
        backup = next((self.runtime / "runtime-backups").iterdir())
        self.assertTrue((backup / "skill_gate/cli/__init__.pyc").is_file())
        self.assertTrue((backup / "skill_gate/gate").is_symlink())
        self.assertTrue((backup / "json.py").is_file())
        self.assertTrue((self.outside / "__init__.py").is_file())

    def test_check_and_update_report_them(self):
        self.plant()
        for extra in ({"SKILL_GATE_UPDATE": "check"}, UPDATE):
            result = self.run_install(extra)
            for name in ("json.py", "skill_gate/cli/__init__.pyc", "skill_gate/gate"):
                self.assertIn(name, result.output)
            self.assertNotIn("up to date", result.output)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("SKILL_GATE_FORCE=1", result.output)

    def test_bytecode_left_by_an_older_version_does_not_break_an_update(self):
        cache = self.runtime / "skill_gate/__pycache__"
        cache.mkdir()
        (cache / "cli.cpython-312.pyc").write_bytes(b"x")
        self.assertIn("up to date", self.run_install(UPDATE).output)
        policy = self.runtime / "policy/default.json"
        old = policy.read_text()
        policy.write_text(old + "\n")  # an older version: other content, recorded in its manifest
        manifest = self.runtime / ".skill-gate-sha256"
        lines = [f"{hashlib.sha256((self.runtime / f).read_bytes()).hexdigest()}  {f}\n" for f in managed_files()]
        manifest.write_text("".join(sorted(lines)))
        updated = self.run_install(UPDATE)
        self.assertEqual(updated.returncode, 0, updated.output)
        self.assertEqual(policy.read_text(), old)
        self.assertEqual(self.start().returncode, 0, self.start().stderr)

    def test_a_special_file_is_repaired_too(self):
        os.mkfifo(self.runtime / "skill_gate/x.py")
        self.assertEqual(self.start().returncode, 30)
        self.assertEqual(self.run_install(FORCE).returncode, 0)
        self.assertEqual(self.start().returncode, 0)

    def test_backups_behind_a_symlink_stay_there(self):
        (self.tmp / "backups").mkdir()
        (self.runtime / "runtime-backups").symlink_to(self.tmp / "backups")
        self.plant()
        self.assertEqual(self.run_install(FORCE).returncode, 0)
        self.assertTrue((self.runtime / "runtime-backups").is_symlink())
        self.assertEqual(len(list((self.tmp / "backups").iterdir())), 1)
        self.assertEqual(self.start().returncode, 0)

    @unittest.skipIf(os.geteuid() == 0, "root reads everything")
    def test_a_failed_move_restores_everything(self):
        before = {p: (self.runtime / p).read_bytes() for p in [*managed_files(), ".skill-gate-sha256"]}
        folder = self.runtime / "skill_gate/closed"
        folder.mkdir()
        folder.chmod(0)
        try:
            for extra in (UPDATE, FORCE):
                result = self.run_install(extra)
                self.assertNotEqual(result.returncode, 0, result.output)
                self.assertEqual({p: (self.runtime / p).read_bytes() for p in before}, before)
        finally:
            folder.chmod(0o700)
        self.assertIn("restored", result.output)
        folder.rmdir()
        self.assertEqual(self.start().returncode, 0)

    @unittest.skipIf(os.geteuid() == 0, "root writes everywhere")
    def test_a_failed_move_without_force_restores_everything(self):
        self.runtime.joinpath("LICENSE").write_text("old\n")  # an older version, unchanged since
        manifest = self.runtime / ".skill-gate-sha256"
        manifest.write_text("".join(sorted(f"{hashlib.sha256((self.runtime / f).read_bytes()).hexdigest()}  {f}\n" for f in managed_files())))
        before = {p: (self.runtime / p).read_bytes() for p in [*managed_files(), ".skill-gate-sha256"]}
        (self.runtime / "skill_gate").chmod(0o555)
        try:
            result = self.run_install(UPDATE)
        finally:
            (self.runtime / "skill_gate").chmod(0o755)
        self.assertNotEqual(result.returncode, 0, result.output)
        self.assertIn("restored", result.output)
        self.assertEqual({p: (self.runtime / p).read_bytes() for p in before}, before)
        self.assertEqual(self.run_install(UPDATE).returncode, 0)

    def test_a_folder_in_the_way_of_a_new_module(self):
        module = self.runtime / "skill_gate/radar.py"
        module.unlink()
        module.mkdir()
        (self.runtime / "LICENSE").write_text("old\n")
        manifest = self.runtime / ".skill-gate-sha256"
        old = [f for f in managed_files() if f != "skill_gate/radar.py"]
        manifest.write_text("".join(sorted(f"{hashlib.sha256((self.runtime / f).read_bytes()).hexdigest()}  {f}\n" for f in old)))
        result = self.run_install(UPDATE)
        self.assertNotEqual(result.returncode, 0, result.output)
        self.assertIn("restored", result.output)
        self.assertEqual((self.runtime / "LICENSE").read_text(), "old\n")
        self.assertTrue((self.runtime / "bin/skill-gate").is_file())
        forced = self.run_install(FORCE)
        self.assertEqual(forced.returncode, 0, forced.output)

    @unittest.skipIf(os.geteuid() == 0, "root reads everything")
    def test_an_unreadable_old_backup_is_no_obstacle(self):
        old = self.runtime / "runtime-backups/old"
        old.mkdir(parents=True)
        old.chmod(0)
        self.plant()
        try:
            self.assertEqual(self.run_install(FORCE).returncode, 0)
        finally:
            old.chmod(0o700)
        self.assertEqual(self.start().returncode, 0)

    def test_modules_without_manifest_and_launcher(self):
        (self.runtime / ".skill-gate-sha256").unlink()
        (self.runtime / "bin/skill-gate").unlink()
        (self.runtime / "skill_gate/extra.py").write_text("x = 1\n")
        self.assertIn("SKILL_GATE_FORCE=1", self.run_install(UPDATE).output)
        self.assertEqual(self.run_install(FORCE).returncode, 0)
        self.assertEqual(self.start().returncode, 0)

    def test_a_runtime_without_a_manifest_is_not_overwritten_silently(self):
        (self.runtime / ".skill-gate-sha256").unlink()
        (self.runtime / "skill_gate/extra.py").write_text("x = 1\n")
        for extra in ({}, UPDATE):
            self.assertNotEqual(self.run_install(extra).returncode, 0)
        self.assertTrue((self.runtime / "skill_gate/extra.py").is_file())
        forced = self.run_install(FORCE)
        self.assertEqual(forced.returncode, 0, forced.output)
        self.assertFalse((self.runtime / "skill_gate/extra.py").exists())
        self.assertEqual(self.start().returncode, 0)

    def test_force_without_anything_to_repair_stays_up_to_date(self):
        self.assertIn("up to date", self.run_install(FORCE).output)
        self.assertFalse((self.runtime / "runtime-backups").exists())


class InterruptedInstallTest(InstallShTestCase):
    def test_a_missing_install_record_is_named(self):
        self.assertEqual(self.run_install().returncode, 0)
        (self.runtime / ".skill-gate-sha256").unlink()
        for extra in ({"SKILL_GATE_UPDATE": "check"}, UPDATE):
            output = self.run_install(extra).output
            self.assertIn("install record", output)
            self.assertNotIn("removed", output)
        self.assertEqual(self.run_install(FORCE).returncode, 0)

    def test_a_missing_link_and_a_launcher_without_its_mode_are_repaired(self):
        self.assertEqual(self.run_install().returncode, 0)
        link, launcher = self.home / ".local/bin/skill-gate", self.runtime / "bin/skill-gate"
        for damage in (link.unlink, lambda: launcher.chmod(0o644)):
            damage()
            result = self.run_install(UPDATE)
            self.assertEqual(result.returncode, 0, result.output)
            self.assertEqual((os.readlink(link), os.access(launcher, os.X_OK)), (str(launcher), True))
        self.assertIn("up to date", self.run_install(UPDATE).output)

    def test_a_planted_name_with_a_newline_is_repaired(self):
        self.assertEqual(self.run_install().returncode, 0)
        planted = self.runtime / "skill_gate/a\nb.py"
        planted.write_text("")
        self.assertNotEqual(self.run_install(UPDATE).returncode, 0)
        self.assertEqual(self.run_install(FORCE).returncode, 0)
        self.assertFalse(planted.exists())

    def test_ctrl_c_during_the_copy_does_not_stop_it(self):
        fake = self.tmp / "fakebin"
        fake.mkdir()
        (fake / "cp").write_text("#!/bin/sh\ncase \"$1\" in skill_gate/*) kill -INT $PPID; kill -TERM $PPID;; esac\nexec /bin/cp \"$@\"\n")
        (fake / "cp").chmod(0o755)
        for mode in ({}, FORCE):
            result = self.run_install(mode, path=f"{fake}:{os.environ['PATH']}")
            self.assertEqual(result.returncode, 0, result.output)
            (self.runtime / "skill_gate/cli.py").write_text("changed\n")

    def test_an_exported_cdpath_does_not_break_the_listing(self):
        extra = {"CDPATH": f"{self.tmp}:.", "SKILL_GATE_SOURCE": "src"}
        (self.tmp / "src").symlink_to(REPO)
        for mode in ({}, FORCE):
            result = self.run_install({**extra, **mode})
            self.assertEqual(result.returncode, 0, result.output)
            self.assertEqual((self.runtime / ".skill-gate-sha256").read_text().count("/tmp"), 0)
            (self.runtime / "skill_gate/cli.py").write_text("changed\n")


class UpdateFromReleaseTest(InstallShTestCase):
    def test_update_from_the_real_v0_1_1(self):
        archive = subprocess.run(["git", "-C", str(REPO), "archive", "v0.1.1", "bin", "skill_gate", "policy", "LICENSE"], capture_output=True)
        if archive.returncode:
            self.skipTest("the tag v0.1.1 is not in this clone")
        self.runtime.mkdir(parents=True)
        with tarfile.open(fileobj=io.BytesIO(archive.stdout)) as tar:
            tar.extractall(self.runtime, filter="data")
        old = sorted(p.relative_to(self.runtime).as_posix() for p in self.runtime.rglob("*") if p.is_file())
        lines = sorted(f"{hashlib.sha256((self.runtime / f).read_bytes()).hexdigest()}  {f}\n" for f in old)
        (self.runtime / ".skill-gate-sha256").write_text("".join(lines))
        lock = self.runtime / "skill-gate.lock.json"
        lock.write_text('{"version": 1, "skills": {}}\n')
        run = lambda: subprocess.run([PYTHON, "-I", str(self.runtime / "bin/skill-gate"), "list"], capture_output=True, text=True,  # noqa: E731
                                     timeout=60, cwd=self.tmp, env={"HOME": str(self.home), "PATH": "/usr/bin:/bin"})
        self.assertEqual(run().returncode, 0)
        self.assertTrue(list((self.runtime / "skill_gate/__pycache__").iterdir()))  # what v0.1.1 leaves behind
        updated = self.run_install(UPDATE)
        self.assertEqual(updated.returncode, 0, updated.output)
        started = run()
        self.assertEqual(started.returncode, 0, started.stderr)
        self.assertTrue(lock.is_file())
        self.assertIn("up to date", self.run_install(UPDATE).output)


class FailedCopyTest(InstallShTestCase):
    """The copy loop's exit code was the last file's, so one failed `cp` was recorded in the manifest as a good install."""

    def break_cp(self):
        stub = self.stubs / "cp"
        stub.write_text('#!/bin/sh\ncase "$2" in */skill_gate/rules.py) : > "$2"; exit 1 ;; esac\nexec /bin/cp "$@"\n')
        stub.chmod(0o755)

    def test_a_fresh_install_fails_and_can_be_repeated(self):
        self.break_cp()
        result = self.run_install()
        self.assertNotEqual(result.returncode, 0, result.output)
        self.assertFalse(self.link.exists())
        (self.stubs / "cp").unlink()
        self.assertEqual(self.run_install().returncode, 0)

    def test_an_update_restores_the_previous_version(self):
        self.assertEqual(self.run_install().returncode, 0)
        policy = self.runtime / "policy/default.json"
        policy.write_text(policy.read_text() + "\n")
        before = {p: (self.runtime / p).read_bytes() for p in managed_files()}
        manifest = (self.runtime / ".skill-gate-sha256").read_bytes()
        self.break_cp()
        result = self.run_install(FORCE)
        self.assertNotEqual(result.returncode, 0, result.output)
        self.assertIn("restored", result.output)
        self.assertEqual({p: (self.runtime / p).read_bytes() for p in managed_files()}, before)
        self.assertEqual((self.runtime / ".skill-gate-sha256").read_bytes(), manifest)

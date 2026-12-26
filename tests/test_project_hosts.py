"""Host-aware CLI engine tests, no Skilleto import or network needed."""
from dataclasses import replace
import json
import os
from pathlib import Path
import subprocess
import sys
from unittest.mock import patch

from skill_gate.gate import adopt, audit, check, install, lock_digest, uninstall
from skill_gate.model import GateError
from skill_gate.state import exclusive, host_key, load_lock
from skill_gate import realio
from skill_gate.treehash import tree_hash
from tests.test_gate import GateTestCase


class ProjectHosts(GateTestCase):
    def setUp(self):
        super().setUp()
        self.publish("test")
        self.rt = self.runtime()
        result = check("owner/repo", "test", self.rt)
        self.token = result.token
        self.findings = result.to_dict()["findings_digest"]
        self.lock = self.paths.lock_file("project", self.project)
        self.target = self.project / ".agents/skills/test"

    def put(self, host="codex", verdict="PASS", **kwargs):
        return install("owner/repo", "test", "project", self.token, self.rt, self.project,
                       host=host, expected_verdict=verdict, expected_findings=self.findings, **kwargs)

    def plan(self, entry):
        return dict(host=entry["host"], expected_tree=tree_hash(self.target),
                    expected_lock=lock_digest(entry), archive_id="a" * 32, recovery="atomic")

    def remove(self, **args):
        return uninstall("test", "project", self.rt, self.project, **args)

    def test_codex_only_and_independent_peer(self):
        codex = self.put()
        self.assertEqual(load_lock(self.lock)["version"], 2)
        self.assertTrue(self.target.is_dir())
        self.assertFalse((self.project / ".claude").exists())
        claude = self.put("claude-code")
        self.assertEqual(load_lock(self.lock)["skills"], {"codex:test": codex, "claude-code:test": claude})
        self.assertEqual(audit(["project"], self.rt, self.project), [])
        with self.assertRaises(GateError):
            self.remove()  # legacy uninstall cannot remove an SDK entry
        self.remove(**self.plan(codex))
        self.assertFalse(self.target.exists())
        self.assertEqual(load_lock(self.lock)["skills"], {"claude-code:test": claude})
        self.assertTrue((self.project / ".claude/skills/test").is_dir())
        self.assertEqual(load_lock(self.lock)["version"], 2)

    def test_existing_legacy_records_survive_upgrade_without_downgrade(self):
        original = {"version": 1, "skills": {"other": {"name": "other", "path": str(self.project / "other")}}}
        self.lock.write_text(json.dumps(original), encoding="utf-8")
        self.assertIn("claude-code:other", load_lock(self.lock)["skills"])
        self.assertEqual(json.loads(self.lock.read_bytes()), original)
        entry = self.put("claude-code")
        # A v1 client rejects this version before doing anything with the Claude key.
        self.assertEqual(load_lock(self.lock)["version"], 2)
        self.remove(host="claude-code", expected_tree=entry["tree_hash"], expected_lock=lock_digest(entry),
                    archive_id="a" * 32, recovery="backup")
        self.assertEqual(json.loads(self.lock.read_bytes()),
                         {"version": 2, "skills": {"claude-code:other": original["skills"]["other"]}})

    def test_preview_aliases_cannot_claim_one_claude_copy_twice(self):
        entry = self.put("claude-code")
        for version in (1, 2):
            legacy = dict(entry)
            if version == 1:
                del legacy["install_id"]
            both = {"test": legacy, "claude-code:test": legacy}
            self.lock.write_text(json.dumps({"version": version, "skills": both}), encoding="utf-8")
            with self.assertRaisesRegex(GateError, "ambiguous"):
                self.remove(host="claude-code", expected_tree=entry["tree_hash"], expected_lock=lock_digest(legacy),
                            archive_id="a" * 32, recovery="backup")
            self.assertTrue(Path(entry["path"]).is_dir())

    def test_adopt_refuses_both_managed_hosts(self):
        codex, claude = self.put(), self.put("claude-code")
        for entry in (codex, claude):
            with self.assertRaises(GateError):
                adopt(entry["path"], self.rt, self.project)
        self.assertEqual(load_lock(self.lock)["skills"], {"codex:test": codex, "claude-code:test": claude})

    def test_scanner_findings_changed_without_verdict_change(self):
        from tests.test_gate import skillspector_issue, skillspector_report
        self.scanner.report = skillspector_report([skillspector_issue("LP3", "MEDIUM")])
        first = check("owner/repo", "test", self.rt)
        self.assertEqual(first.verdict.verdict, "REVIEW")
        self.findings = first.to_dict()["findings_digest"]
        self.scanner.report = skillspector_report([skillspector_issue("E1", "MEDIUM")])
        with self.assertRaisesRegex(GateError, "findings changed"):
            self.put(verdict="REVIEW", accept_review=True)
        self.assertFalse(self.target.exists())

    def test_peer_changed_during_copy(self):
        import shutil
        codex = self.put()
        copy = shutil.copytree
        def edit(*args, **kwargs):
            result = copy(*args, **kwargs)
            (self.target / "owner.txt").write_bytes(b"keep")
            return result
        with patch("skill_gate.gate.shutil.copytree", side_effect=edit), self.assertRaisesRegex(GateError, "other host"):
            self.put("claude-code")
        self.assertEqual(load_lock(self.lock)["skills"], {"codex:test": codex})
        self.assertFalse((self.project / ".claude/skills/test").exists())

    def test_rollback_retains_edits(self):
        def fail(*args):
            (self.target / "owner.txt").write_bytes(b"keep")
            raise OSError("disk")
        with patch("skill_gate.gate.save_lock", side_effect=fail), self.assertRaisesRegex(GateError, "preserved tree"):
            self.put()
        saved, = self.target.parent.parent.glob(".gate-recovery-*/test/owner.txt")
        self.assertEqual(saved.read_bytes(), b"keep")
        self.assertFalse(self.target.exists())
        self.assertFalse(self.lock.exists())

    def test_interrupt_after_lock_replace_keeps_committed_tree(self):
        from skill_gate.state import save_lock
        def interrupt(*args):
            save_lock(*args)
            raise KeyboardInterrupt
        with patch("skill_gate.gate.save_lock", side_effect=interrupt):
            with self.assertRaises(KeyboardInterrupt):
                self.put()
            entry = load_lock(self.lock)["skills"]["codex:test"]
            plan = self.plan(entry)
            with self.assertRaises(KeyboardInterrupt):
                self.remove(**plan)
        self.assertFalse(self.target.exists())
        archive = self.project / ".skilleto/backups" / (plan["archive_id"] + "-test")
        self.assertEqual(tree_hash(archive), entry["tree_hash"])
        self.assertEqual(load_lock(self.lock)["skills"], {})

    def test_second_cache_cannot_commit_during_project_save(self):
        from skill_gate.state import save_lock
        other = replace(self.rt, paths=replace(self.paths, cache=self.tmp / "second"))
        def save(*args):
            with self.assertRaisesRegex(GateError, "another project write"):
                install("owner/repo", "test", "project", self.token, other, self.project, host="claude-code",
                        expected_verdict="PASS", expected_findings=self.findings)
            save_lock(*args)
        with patch("skill_gate.gate.save_lock", side_effect=save):
            entry = self.put()
            self.assertEqual(load_lock(self.lock)["skills"], {"codex:test": entry})
            self.remove(**self.plan(entry))
        self.assertFalse((self.project / ".claude/skills/test").exists())

    def test_forget_never_deletes_the_target(self):
        entry = self.put()
        args = dict(host="codex", expected_lock=lock_digest(entry), archive_id="a" * 32, forget_missing=True)
        with self.assertRaises(GateError):
            self.remove(**args)
        dest = self.tmp / "owner-copy"
        self.target.rename(dest)
        with self.assertRaises(GateError):
            self.remove(**{**args, "expected_lock": "0" * 64})
        self.assertTrue(self.remove(**args)["forgotten"])
        self.assertTrue((dest / "SKILL.md").is_file())
        self.assertEqual(load_lock(self.lock), {"version": 2, "skills": {}})

    def test_backup_cleanup_error_precedes_rename(self):
        entry = self.put()
        plan = dict(self.plan(entry), recovery="backup")
        def fail_cleanup(directory, *args):
            directory.cleanup()
            raise OSError("cleanup")
        with patch("tempfile.TemporaryDirectory.__exit__", fail_cleanup), self.assertRaises(OSError):
            self.remove(**plan)
        self.assertTrue(self.target.is_dir())
        self.assertEqual(load_lock(self.lock)["skills"]["codex:test"], entry)

    def redirect(self, real, link):
        real.mkdir(parents=True)
        if os.name == "nt":
            import _winapi
            _winapi.CreateJunction(str(real), str(link))
        else:
            self.make_symlink(real, link)

    def test_redirected_user_roots_and_untrusted_descendant(self):
        home, data = self.tmp / "home-link", self.tmp / "data-link"
        self.redirect(self.tmp / "home-real", home)
        self.redirect(self.tmp / "data-real", data)
        rt = replace(self.rt, paths=replace(self.paths, home=home, data=data))
        install("owner/repo", "test", "user", self.token, rt, self.project)
        uninstall("test", "user", rt, self.project)
        self.assertTrue((data / "skills-ledger.md").is_file())
        self.redirect(self.tmp / "elsewhere", self.project / ".agents")
        with self.assertRaises(GateError):
            self.put()
        self.assertFalse((self.tmp / "elsewhere/skills").exists())

    def test_process_lock_excludes_a_second_writer(self):
        probe = """
import sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from skill_gate.state import exclusive, GateError
try:
    with exclusive(Path(sys.argv[2]), wait=0.15):
        print("acquired")
except GateError as exc:
    print(exc)
"""
        def attempt():
            return subprocess.check_output([sys.executable, "-I", "-c", probe, str(Path(__file__).resolve().parents[1]),
                                            str(self.paths.cache)], text=True, timeout=15)
        with exclusive(self.paths.cache):
            self.assertIn("another skill-gate run", attempt())
        self.assertEqual(attempt().strip(), "acquired")

    def test_windows_scanner_stdout_is_exclusive_and_timeout_propagates(self):
        if os.name != "nt":
            self.skipTest("Windows scanner capture")
        report = self.tmp / "report.json"
        args = ["skillspector", "scan", "folder", "--format", "json", "--output", str(report)]
        def run(argv, **kwargs):
            self.assertEqual(argv, args[:-2])
            kwargs["stdout"].write(b'{"ok":true}')
            return subprocess.CompletedProcess(argv, 0, None, b"diagnostic")
        with patch.object(realio.subprocess, "run", side_effect=run):
            self.assertEqual(realio.scanner_runner(args, 2), (0, "", "diagnostic"))
            with self.assertRaises(FileExistsError):
                realio.scanner_runner(args, 2)
        self.assertEqual(report.read_bytes(), b'{"ok":true}')
        with patch.object(realio.subprocess, "run", side_effect=subprocess.TimeoutExpired("scanner", 2)):
            with self.assertRaises(subprocess.TimeoutExpired):
                realio.scanner_runner(args[:-1] + [str(self.tmp / "timeout.json")], 2)

    def test_no_overwrites_or_different_peer(self):
        self.put()
        (self.target / "user-file").write_bytes(b"keep")
        for host in ("codex", "claude-code"):
            with self.assertRaises(GateError):
                self.put(host)
        self.assertTrue((self.target / "user-file").exists())

    def test_project_only_and_verdict_must_match(self):
        with self.assertRaises(GateError):
            self.put(verdict="REVIEW")
        with self.assertRaises(GateError):
            self.put(override="not supported for project hosts")
        with self.assertRaises(GateError):
            install("owner/repo", "test", "user", self.token, self.rt, self.project, host="codex")
        with self.assertRaises(GateError):
            host_key("unknown", "test")
        self.assertFalse(self.target.exists())

    def test_tree_lock_and_archive_id_checked_inside_guard(self):
        entry = self.put()
        plan = self.plan(entry)
        for override in ({"expected_lock": "f" * 64}, {"expected_tree": "0" * 64},
                         {"archive_id": "../bad"}, {"recovery": "delete"}):
            with self.subTest(override=override), self.assertRaises(GateError):
                self.remove(**{**plan, **override})
        (self.target / "after-approval").write_bytes(b"stop")
        with self.assertRaises(GateError):
            self.remove(**plan)
        self.assertTrue(self.target.is_dir())
        self.assertEqual(load_lock(self.lock)["skills"], {"codex:test": entry})

    def test_recover_after_lock_write_error(self):
        entry = self.put()
        with patch("skill_gate.gate.save_lock", side_effect=OSError("disk")), self.assertRaises(OSError):
            self.remove(**self.plan(entry))
        self.assertEqual(tree_hash(self.target), entry["tree_hash"])
        self.assertEqual(load_lock(self.lock)["skills"]["codex:test"], entry)

    def test_no_cross_filesystem_fallback_or_backup_overwrite(self):
        entry = self.put()
        plan = self.plan(entry)
        with patch("pathlib.Path.rename", side_effect=OSError("cross-device")), self.assertRaises(OSError):
            self.remove(**plan)
        self.assertTrue(self.target.is_dir())
        dest = self.project / ".skilleto/backups" / (plan["archive_id"] + "-test")
        dest.mkdir()
        with self.assertRaises(GateError):
            self.remove(**plan)
        self.assertTrue(self.target.is_dir())

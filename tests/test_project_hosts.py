"""Host-aware CLI engine tests, no Skilleto import or network needed."""
from unittest.mock import patch

from skill_gate.gate import audit, check, install, lock_digest, uninstall
from skill_gate.model import GateError
from skill_gate.state import host_key, load_lock
from skill_gate.treehash import tree_hash
from tests.test_gate import GateTestCase


class ProjectHosts(GateTestCase):
    def setUp(self):
        super().setUp()
        self.publish("clean")
        self.rt = self.runtime()
        self.token = check("owner/repo", "clean", self.rt).token
        self.lock = self.paths.lock_file("project", self.project)
        self.target = self.project / ".agents/skills/clean"

    def put(self, host="codex", verdict="PASS", **kwargs):
        return install("owner/repo", "clean", "project", self.token, self.rt, self.project,
                       host=host, expected_verdict=verdict, **kwargs)

    def plan(self, entry):
        return dict(host=entry["host"], expected_tree=tree_hash(self.target),
                    expected_lock=lock_digest(entry), archive_id="a" * 32, recovery="atomic")

    def remove(self, **args):
        return uninstall("clean", "project", self.rt, self.project, **args)

    def test_codex_only_and_independent_peer(self):
        codex = self.put()
        self.assertTrue(self.target.is_dir())
        self.assertFalse((self.project / ".claude").exists())
        claude = self.put("claude-code")
        self.assertEqual(load_lock(self.lock)["skills"], {"codex:clean": codex, "clean": claude})
        self.assertEqual(audit(["project"], self.rt, self.project), [])
        with self.assertRaises(GateError):
            self.remove()  # legacy uninstall cannot remove an SDK entry
        self.remove(**self.plan(codex))
        self.assertFalse(self.target.exists())
        self.assertEqual(load_lock(self.lock)["skills"], {"clean": claude})
        self.assertTrue((self.project / ".claude/skills/clean").is_dir())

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
            install("owner/repo", "clean", "user", self.token, self.rt, self.project, host="codex")
        with self.assertRaises(GateError):
            host_key("unknown", "clean")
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
        self.assertEqual(load_lock(self.lock)["skills"], {"codex:clean": entry})

    def test_recover_after_lock_write_error(self):
        entry = self.put()
        with patch("skill_gate.gate.save_lock", side_effect=OSError("disk")), self.assertRaises(OSError):
            self.remove(**self.plan(entry))
        self.assertEqual(tree_hash(self.target), entry["tree_hash"])
        self.assertEqual(load_lock(self.lock)["skills"]["codex:clean"], entry)

    def test_no_cross_filesystem_fallback_or_backup_overwrite(self):
        entry = self.put()
        plan = self.plan(entry)
        with patch("pathlib.Path.rename", side_effect=OSError("cross-device")), self.assertRaises(OSError):
            self.remove(**plan)
        self.assertTrue(self.target.is_dir())
        dest = self.project / ".skilleto/backups" / (plan["archive_id"] + "-clean")
        dest.mkdir()
        with self.assertRaises(GateError):
            self.remove(**plan)
        self.assertTrue(self.target.is_dir())

import json
import os
import unittest
from pathlib import Path

from skill_gate.model import GateError, LockError
from skill_gate.state import Paths, append_ledger, load_lock, make_backup, save_lock
from tests.helpers import SHA, TempDirTest, write_tree


class PathsTest(TempDirTest):
    def test_from_env_defaults_and_xdg(self):
        paths = Paths.from_env({"HOME": "/h"})
        self.assertEqual((paths.home, paths.cache, paths.data),
                         (Path("/h"), Path("/h/.cache/skill-gate"), Path("/h/.local/share/skill-gate")))
        paths = Paths.from_env({"HOME": "/h", "XDG_CACHE_HOME": "/c", "XDG_DATA_HOME": "/d"})
        self.assertEqual((paths.cache, paths.data), (Path("/c/skill-gate"), Path("/d/skill-gate")))
        with self.assertRaises(GateError):
            Paths.from_env({})

    def test_locations(self):
        paths = Paths.from_env({"HOME": "/h"})
        project = Path("/p")
        self.assertEqual(paths.quarantine(SHA, "foo"), Path(f"/h/.cache/skill-gate/quarantine/{SHA}/foo"))
        self.assertEqual(paths.backups, Path("/h/.cache/skill-gate/backups"))
        self.assertEqual(paths.skill_dir("project", "foo", project), Path("/p/.claude/skills/foo"))
        self.assertEqual(paths.skill_dir("user", "foo", project), Path("/h/.claude/skills/foo"))
        self.assertEqual(paths.skill_roots("project", project), [Path("/p/.claude/skills"), Path("/p/.agents/skills")])
        self.assertEqual(paths.skill_roots("user", project), [Path("/h/.claude/skills"), Path("/h/.agents/skills")])
        self.assertEqual(paths.lock_file("project", project), Path("/p/skill-gate.lock.json"))
        self.assertEqual(paths.lock_file("user", project), Path("/h/.local/share/skill-gate/skill-gate.lock.json"))
        self.assertEqual(paths.ledger_file("project", project), Path("/p/skills-ledger.md"))
        self.assertEqual(paths.ledger_file("user", project), Path("/h/.local/share/skill-gate/skills-ledger.md"))
        with self.assertRaises(GateError):
            paths.skill_dir("global", "foo", project)
        with self.assertRaises(GateError):
            paths.skill_dir("project", "../evil", project)
        with self.assertRaises(GateError):
            paths.quarantine(SHA, "Bad Name")
        with self.assertRaises(GateError):
            paths.quarantine("../" + SHA[3:], "foo")


class LockTest(TempDirTest):
    def test_missing_lock_is_empty(self):
        self.assertEqual(load_lock(self.tmp / "none.json"), {"version": 2, "skills": {}})

    def test_invalid_locks(self):
        for text in ["{x", "[]", json.dumps({"version": 3, "skills": {}}), json.dumps({"version": 1}),
                     '{"version":2,"skills":{"test":{},"test":{}}}',
                     '{"version":2,"skills":{"codex:test":{"name":"test"}}}',
                     '{"version":2,"skills":{"claude-code:test":{"name":"other"}}}',
                     json.dumps({"version": 1, "skills": []}), json.dumps({"version": 1, "skills": {"a": 3}})]:
            path = self.tmp / "lock.json"
            path.write_text(text, encoding="utf-8")
            with self.assertRaises(LockError, msg=text):
                load_lock(path)

    def test_roundtrip_atomic_and_formatted(self):
        path = self.tmp / "sub" / "lock.json"
        path.parent.mkdir()
        lock = {"version": 1, "skills": {"b": {"name": "b"}, "a": {"name": "a", "z": 1, "y": 2}}}
        save_lock(path, lock)
        text = path.read_text(encoding="utf-8")
        self.assertTrue(text.endswith("}\n"))
        self.assertLess(text.index('"a"'), text.index('"b"'))
        self.assertIn('\n  "skills"', text)
        expected = {"version": 2, "skills": {"claude-code:" + k: v for k, v in lock["skills"].items()}}
        self.assertEqual(json.loads(text), expected)
        self.assertEqual(load_lock(path), expected)
        self.assertEqual(os.listdir(path.parent), ["lock.json"], "no temp files left behind")


class LedgerTest(TempDirTest):
    def test_header_and_lines(self):
        path = self.tmp / "skills-ledger.md"
        append_ledger(path, "2026-12-12T10:00:00Z", "install", "foo", "github.com/o/r", SHA, "PASS", "milos")
        append_ledger(path, "2026-12-12T11:00:00Z", "uninstall", "foo", "github.com/o/r", SHA, "PASS", "milos", note="backup restored")
        self.assertEqual(path.read_text(encoding="utf-8").splitlines(), [
            "# skill-gate ledger",
            "",
            f"- 2026-12-12T10:00:00Z | install | foo | github.com/o/r@{SHA} | PASS | by milos",
            f"- 2026-12-12T11:00:00Z | uninstall | foo | github.com/o/r@{SHA} | PASS | by milos | backup restored",
        ])

    def test_ledger_rejects_newlines(self):
        with self.assertRaises(GateError):
            append_ledger(self.tmp / "l.md", "t", "install", "foo", "github.com/o/r", SHA, "PASS", "a\n- forged")


class BackupTest(TempDirTest):
    def test_backup_suffixes(self):
        backups = self.tmp / "backups"
        first = make_backup(write_tree(self.tmp / "s1", {"a": "1"}), backups, "foo", "20261212T100000Z")
        second = make_backup(write_tree(self.tmp / "s2", {"a": "2"}), backups, "foo", "20261212T100000Z")
        third = make_backup(write_tree(self.tmp / "s3", {"a": "3"}), backups, "foo", "20261212T100000Z")
        self.assertEqual([first.name, second.name, third.name],
                         ["foo-20261212T100000Z", "foo-20261212T100000Z-2", "foo-20261212T100000Z-3"])
        self.assertEqual((second / "a").read_text(), "2")
        self.assertFalse((self.tmp / "s1").exists())


if __name__ == "__main__":
    unittest.main()

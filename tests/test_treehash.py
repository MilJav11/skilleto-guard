import hashlib
import os
import unittest

from skill_gate.treehash import Entry, list_entries, tree_hash
from tests.helpers import TempDirTest, write_tree


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class TreeHashTest(TempDirTest):
    def test_list_entries_sorted_posix_with_digests(self):
        root = write_tree(self.tmp / "s", {"b.txt": "bee", "a/z.md": "zed", "a/b/c.py": b"\x00\x01"})
        entries = list_entries(root)
        self.assertEqual([e.path for e in entries], ["a/b/c.py", "a/z.md", "b.txt"])
        self.assertTrue(all(isinstance(e, Entry) for e in entries))
        first = entries[0]
        self.assertEqual((first.kind, first.size, first.digest), ("file", 2, sha(b"\x00\x01")))

    def test_symlinks_are_entries_and_not_followed(self):
        root = write_tree(self.tmp / "s", {"real/f.txt": "x"})
        os.symlink("real/f.txt", root / "link-file")
        os.symlink("real", root / "link-dir")
        os.symlink("/etc/passwd", root / "abs")
        by_path = {e.path: e for e in list_entries(root)}
        self.assertEqual(sorted(by_path), ["abs", "link-dir", "link-file", "real/f.txt"])
        self.assertEqual(by_path["link-dir"].kind, "symlink")
        self.assertEqual(by_path["link-dir"].digest, sha(b"real"))
        self.assertEqual(by_path["abs"].digest, sha(b"/etc/passwd"))
        self.assertEqual(by_path["link-file"].size, len("real/f.txt"))

    def test_other_file_types(self):
        root = write_tree(self.tmp / "s", {"a.txt": "a"})
        os.mkfifo(root / "pipe")
        by_path = {e.path: e for e in list_entries(root)}
        self.assertEqual((by_path["pipe"].kind, by_path["pipe"].digest, by_path["pipe"].size), ("other", "", 0))

    def test_exact_hash_value(self):
        root = write_tree(self.tmp / "s", {"a.txt": "x"})
        expected = sha(f"file\0a.txt\0{sha(b'x')}\n".encode())
        self.assertEqual(tree_hash(root), expected)

    def test_hash_is_location_independent_and_sensitive(self):
        files = {"SKILL.md": "hello", "refs/r.md": "ref"}
        one = write_tree(self.tmp / "one", files)
        two = write_tree(self.tmp / "two", files)
        base = tree_hash(one)
        self.assertEqual(base, tree_hash(two))
        (two / "empty-dir").mkdir()
        self.assertEqual(base, tree_hash(two), "empty directories do not count")
        (two / "refs/r.md").write_text("changed", encoding="utf-8")
        self.assertNotEqual(base, tree_hash(two))
        three = write_tree(self.tmp / "three", {"SKILL.md": "hello", "refs/renamed.md": "ref"})
        self.assertNotEqual(base, tree_hash(three))

    def test_symlink_target_changes_hash(self):
        root = write_tree(self.tmp / "s", {"a": "1", "b": "2"})
        os.symlink("a", root / "l")
        before = tree_hash(root)
        os.remove(root / "l")
        os.symlink("b", root / "l")
        self.assertNotEqual(before, tree_hash(root))


if __name__ == "__main__":
    unittest.main()

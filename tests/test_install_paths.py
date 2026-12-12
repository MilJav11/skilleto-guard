"""G2: install and uninstall must not follow a symlink anywhere below the scope base.

`is_symlink()` on the final folder is not enough: if `<project>/.claude` or `.claude/skills` is a link, copytree writes
and rmtree deletes outside the folder the gate computed. Same for the ledger file and the backups folder.
"""

from skill_gate.gate import check, install, uninstall
from skill_gate.model import GateError
from skill_gate.state import load_lock
from tests.helpers import write_tree
from tests.test_gate import GateTestCase


class InstallPathSymlinkTest(GateTestCase):
    def setUp(self):
        super().setUp()
        self.publish("clean")
        self.rt = self.runtime()
        self.token = check("owner/repo", "clean", self.rt).token
        self.outside = write_tree(self.tmp / "outside", {"keep.txt": "keep"})

    def assert_outside_untouched(self):
        self.assertEqual(sorted(p.name for p in self.outside.iterdir()), ["keep.txt"])

    def assert_no_lock_entry(self, scope="project"):
        base = self.project.resolve()
        self.assertEqual(load_lock(self.paths.lock_file(scope, base))["skills"], {})

    def test_symlinked_dot_claude_is_refused(self):
        (self.project / ".claude").symlink_to(self.outside, target_is_directory=True)
        with self.assertRaises(GateError):
            install("owner/repo", "clean", "project", self.token, self.rt, self.project)
        self.assert_outside_untouched()
        self.assert_no_lock_entry()

    def test_symlinked_skills_folder_is_refused(self):
        (self.project / ".claude").mkdir()
        (self.project / ".claude" / "skills").symlink_to(self.outside, target_is_directory=True)
        with self.assertRaises(GateError):
            install("owner/repo", "clean", "project", self.token, self.rt, self.project)
        self.assert_outside_untouched()
        self.assert_no_lock_entry()

    def test_user_scope_symlinked_dot_claude_is_refused(self):
        home = self.paths.home
        home.mkdir(parents=True, exist_ok=True)
        (home / ".claude").symlink_to(self.outside, target_is_directory=True)
        with self.assertRaises(GateError):
            install("owner/repo", "clean", "user", self.token, self.rt, self.project)
        self.assert_outside_untouched()

    def test_uninstall_refuses_when_skills_folder_was_swapped_for_a_link(self):
        install("owner/repo", "clean", "project", self.token, self.rt, self.project)
        skills = self.project / ".claude" / "skills"
        skills.rename(self.project / "moved-skills")
        decoy = write_tree(self.tmp / "decoy", {"clean/precious.txt": "precious"})
        skills.symlink_to(decoy, target_is_directory=True)
        with self.assertRaises(GateError):
            uninstall("clean", "project", self.rt, self.project)
        self.assertEqual((decoy / "clean" / "precious.txt").read_text(), "precious")

    def test_symlinked_ledger_is_refused_before_any_change(self):
        victim = self.outside / "keep.txt"
        (self.project / "skills-ledger.md").symlink_to(victim)
        with self.assertRaises(GateError):
            install("owner/repo", "clean", "project", self.token, self.rt, self.project)
        self.assertEqual(victim.read_text(), "keep")
        self.assertFalse((self.project / ".claude" / "skills" / "clean").exists())

    def test_symlinked_backups_folder_is_refused(self):
        target = self.paths.skill_dir("project", "clean", self.project.resolve())
        write_tree(target, {"old.txt": "old"})
        self.paths.cache.mkdir(parents=True, exist_ok=True)
        (self.paths.cache / "backups").symlink_to(self.outside, target_is_directory=True)
        with self.assertRaises(GateError):
            install("owner/repo", "clean", "project", self.token, self.rt, self.project)
        self.assertEqual(sorted(p.name for p in target.iterdir()), ["old.txt"])
        self.assert_outside_untouched()

    def test_plain_install_still_works(self):
        entry = install("owner/repo", "clean", "project", self.token, self.rt, self.project)
        self.assertTrue((self.project / ".claude" / "skills" / "clean" / "SKILL.md").is_file())
        self.assertEqual(entry["path"], str(self.project.resolve() / ".claude" / "skills" / "clean"))

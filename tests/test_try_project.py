"""G4f F2 isolation (Claude): the throwaway project of `skill-gate try` (skill_gate/try_project.py)."""

import os
import stat
from pathlib import Path
from unittest import mock

from skill_gate import try_project
from skill_gate.model import GateError
from skill_gate.state import Paths
from skill_gate.try_project import TRY_PREFIX, check_try_target, discard_try_project, make_try_project
from tests.helpers import TempDirTest


class MakeTryProjectTest(TempDirTest):
    def setUp(self):
        super().setUp()
        self.paths = Paths.from_env({"HOME": str(self.tmp / "home")})
        self.paths.home.mkdir()
        self.base = self.tmp / "tmpbase"
        self.base.mkdir()

    def test_creates_an_empty_skills_folder_under_a_fresh_project(self):
        project, target = make_try_project("clean", self.paths, self.base)
        self.assertEqual(project.parent, self.base.resolve())
        self.assertTrue(project.name.startswith(TRY_PREFIX))
        self.assertEqual(target, project / ".claude" / "skills" / "clean")
        self.assertFalse(target.exists())
        self.assertEqual(os.listdir(project / ".claude" / "skills"), [])
        self.assertEqual(stat.S_IMODE(os.stat(project).st_mode), 0o700)

    def test_two_projects_differ(self):
        first, _ = make_try_project("clean", self.paths, self.base)
        second, _ = make_try_project("clean", self.paths, self.base)
        self.assertNotEqual(first, second)

    def test_default_base_is_tmp(self):
        self.assertEqual(try_project.TRY_BASE, "/tmp")
        with mock.patch.object(try_project.tempfile, "mkdtemp", return_value=str(self.base / "skill-try-x")) as made:
            (self.base / "skill-try-x").mkdir()
            make_try_project("clean", self.paths)
        made.assert_called_once_with(prefix="skill-try-", dir=Path(os.path.realpath("/tmp")))

    def test_symlinked_base_is_resolved_not_refused(self):
        link = self.tmp / "link-to-base"
        link.symlink_to(self.base, target_is_directory=True)
        project, target = make_try_project("clean", self.paths, link)
        self.assertEqual(project.parent, self.base.resolve())
        self.assertFalse(project.is_symlink())

    def test_base_inside_home_or_state_is_refused(self):
        for base in (self.paths.home, self.paths.home / "sub", self.paths.cache, self.paths.data):
            with self.subTest(base=base):
                base.mkdir(parents=True, exist_ok=True)
                with self.assertRaises(GateError):
                    make_try_project("clean", self.paths, base)
                self.assertEqual([p for p in base.iterdir() if p.name.startswith(TRY_PREFIX)], [])

    def test_missing_base_is_refused(self):
        with self.assertRaises(GateError):
            make_try_project("clean", self.paths, self.tmp / "nope")

    def test_invalid_name_is_refused_before_anything_is_created(self):
        for name in ("../x", "a/b", "", "UPPER"):
            with self.subTest(name=name):
                with self.assertRaises(GateError):
                    make_try_project(name, self.paths, self.base)
        self.assertEqual(list(self.base.iterdir()), [])

    def test_non_empty_new_folder_is_refused(self):
        planted = self.base / "skill-try-planted"
        (planted / "x").mkdir(parents=True)
        with mock.patch.object(try_project.tempfile, "mkdtemp", return_value=str(planted)):
            with self.assertRaises(GateError):
                make_try_project("clean", self.paths, self.base)
        self.assertTrue((planted / "x").exists())

    def test_new_folder_that_is_a_link_is_refused(self):
        real = self.base / "real"
        real.mkdir()
        link = self.base / "skill-try-link"
        link.symlink_to(real, target_is_directory=True)
        with mock.patch.object(try_project.tempfile, "mkdtemp", return_value=str(link)):
            with self.assertRaises(GateError):
                make_try_project("clean", self.paths, self.base)
        self.assertEqual(list(real.iterdir()), [])

    def test_new_folder_inside_home_is_refused(self):
        inside = self.paths.home / "skill-try-x"
        inside.mkdir()
        with mock.patch.object(try_project.tempfile, "mkdtemp", return_value=str(inside)):
            with self.assertRaises(GateError):
                make_try_project("clean", self.paths, self.base)
        self.assertEqual(list(inside.iterdir()), [])


class CheckTryTargetTest(TempDirTest):
    def setUp(self):
        super().setUp()
        self.project = self.tmp / "skill-try-abc"
        (self.project / ".claude" / "skills").mkdir(parents=True)
        self.project = self.project.resolve()
        self.target = self.project / ".claude" / "skills" / "clean"

    def test_fresh_target_passes_and_existing_target_passes_after_copy(self):
        check_try_target(self.project, self.target, must_exist=False)
        self.target.mkdir()
        check_try_target(self.project, self.target, must_exist=True)

    def test_existence_must_match(self):
        with self.assertRaises(GateError):
            check_try_target(self.project, self.target, must_exist=True)
        self.target.mkdir()
        with self.assertRaises(GateError):
            check_try_target(self.project, self.target, must_exist=False)

    def test_target_elsewhere_is_refused(self):
        for target in (self.project / ".claude" / "clean", self.project / ".claude" / "skills" / "a" / "clean",
                       self.tmp / "other" / ".claude" / "skills" / "clean", self.project / ".claude" / "skills" / "BAD"):
            with self.subTest(target=target):
                with self.assertRaises(GateError):
                    check_try_target(self.project, target, must_exist=False)

    def test_project_name_must_have_the_prefix(self):
        other = self.tmp / "project"
        (other / ".claude" / "skills").mkdir(parents=True)
        other = other.resolve()
        with self.assertRaises(GateError):
            check_try_target(other, other / ".claude" / "skills" / "clean", must_exist=False)

    def test_relative_or_linked_project_is_refused(self):
        link = self.tmp / "skill-try-link"
        link.symlink_to(self.project, target_is_directory=True)
        with self.assertRaises(GateError):
            check_try_target(link, link / ".claude" / "skills" / "clean", must_exist=False)
        with self.assertRaises(GateError):
            check_try_target(Path("skill-try-rel"), Path("skill-try-rel/.claude/skills/clean"), must_exist=False)

    def test_symlink_below_the_project_is_refused(self):
        elsewhere = self.tmp / "elsewhere"
        (elsewhere / "skills").mkdir(parents=True)
        for link_at, link_to in ((self.project / ".claude" / "skills", elsewhere / "skills"),
                                 (self.project / ".claude", elsewhere)):
            with self.subTest(link_at=link_at):
                os.rename(self.project / ".claude", self.tmp / "saved")
                if link_at.name == "skills":
                    (self.project / ".claude").mkdir()
                link_at.symlink_to(link_to, target_is_directory=True)
                with self.assertRaises(GateError):
                    check_try_target(self.project, self.target, must_exist=False)
                link_at.unlink()
                if (self.project / ".claude").exists():
                    os.rmdir(self.project / ".claude")
                os.rename(self.tmp / "saved", self.project / ".claude")

    def test_symlinked_target_is_refused_after_the_copy(self):
        outside = self.tmp / "outside"
        outside.mkdir()
        self.target.symlink_to(outside, target_is_directory=True)
        with self.assertRaises(GateError):
            check_try_target(self.project, self.target, must_exist=True)


class DiscardTryProjectTest(TempDirTest):
    def test_removes_only_empty_folders(self):
        project = self.tmp / "skill-try-a"
        (project / ".claude" / "skills").mkdir(parents=True)
        discard_try_project(project)
        self.assertFalse(project.exists())

    def test_keeps_anything_with_content(self):
        project = self.tmp / "skill-try-b"
        (project / ".claude" / "skills" / "clean").mkdir(parents=True)
        discard_try_project(project)
        self.assertTrue((project / ".claude" / "skills" / "clean").exists())

    def test_ignores_folders_without_the_prefix_and_links(self):
        other = self.tmp / "keep"
        (other / ".claude" / "skills").mkdir(parents=True)
        discard_try_project(other)
        self.assertTrue((other / ".claude" / "skills").exists())
        link = self.tmp / "skill-try-link"
        link.symlink_to(other, target_is_directory=True)
        discard_try_project(link)
        self.assertTrue((other / ".claude" / "skills").exists())

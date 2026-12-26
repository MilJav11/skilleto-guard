"""G4 M12: the SkillSpector pin (policy schema, identity from installation metadata). Written by Claude."""

import copy
import json
import os
import unittest
from pathlib import Path

from skill_gate.model import PolicyError
from skill_gate.policy import validate_policy
from skill_gate.scanner_pin import check_pin, identify, normalize_repository, version_from_output
from tests.helpers import TempDirTest, default_policy

PIN = {"version": "2.13.9", "commit": "9af01233e8f77a83c230829787e243e56d5c24e7", "repository": "github.com/NVIDIA/SkillSpector"}
OTHER_SHA = "d695bf06922eabf07ba2c4bc0c91d4af932c512a"  # v2.13.8
GIT_CONFIG = """[core]
\trepositoryformatversion = 0
[remote "origin"]
\turl = https://github.com/NVIDIA/SkillSpector.git
\tfetch = +refs/heads/*:refs/remotes/origin/*
[branch "main"]
\tremote = origin
"""


def fake_venv(root: Path, direct_url: dict | str | None, *, venv_cfg=True, dist_infos=1) -> Path:
    """A fake scanner venv: bin/skillspector (never executed) and the dist-info metadata. Returns the executable."""
    venv = root / "venv"
    (venv / "bin").mkdir(parents=True)
    exe = venv / "bin" / "skillspector"
    exe.write_text("# fake, never executed\n")
    if venv_cfg:
        (venv / "pyvenv.cfg").write_text("home = /usr/bin\n")
    for i in range(dist_infos):
        meta = venv / "lib" / "python3.12" / "site-packages" / f"skillspector-2.13.{9 - i}.dist-info"
        meta.mkdir(parents=True)
        if direct_url is not None:
            text = direct_url if isinstance(direct_url, str) else json.dumps(direct_url)
            (meta / "direct_url.json").write_text(text)
    return exe


def fake_clone(root: Path, head: str = PIN["commit"] + "\n", config: str = GIT_CONFIG) -> Path:
    clone = root / "tools" / "skill spector"  # a space, to exercise URL quoting
    (clone / ".git").mkdir(parents=True)
    (clone / ".git" / "HEAD").write_text(head)
    (clone / ".git" / "config").write_text(config)
    return clone


class VersionAndRepositoryTest(unittest.TestCase):
    def test_version_output(self):
        self.assertEqual(version_from_output("SkillSpector v2.13.9\n"), "2.13.9")
        self.assertEqual(version_from_output("\n  SkillSpector v2.13.9  \n"), "2.13.9")
        for bad in ["", "skillspector 2.13.9", "SkillSpector v2.13", "SkillSpector v2.13.9-dev", "x SkillSpector v2.13.9",
                    "SkillSpector v2.13.9 extra", "warning\nSkillSpector v2.13.9", None, b"SkillSpector v2.13.9"]:
            with self.subTest(bad=bad):
                self.assertIsNone(version_from_output(bad))

    def test_repository_normalization(self):
        for url in ["https://github.com/NVIDIA/SkillSpector", "https://github.com/NVIDIA/SkillSpector.git",
                    "git+https://github.com/NVIDIA/SkillSpector.git", "git@github.com:NVIDIA/SkillSpector.git",
                    "https://github.com/nvidia/skillspector/"]:
            with self.subTest(url=url):
                self.assertEqual(normalize_repository(url), "github.com/nvidia/skillspector")
        for bad in ["http://github.com/NVIDIA/SkillSpector", "https://gitlab.com/NVIDIA/SkillSpector",
                    "https://github.com/NVIDIA/SkillSpector/tree/main", "https://github.com/NVIDIA", "file:///x", "", None,
                    "https://github.com.evil.example/NVIDIA/SkillSpector", "https://evil.example/github.com/NVIDIA/SkillSpector",
                    "git@gitlab.co:XNVIDIA/SkillSpector", "git@github.com.evil:NVIDIA/SkillSpector"]:
            with self.subTest(bad=bad):
                self.assertIsNone(normalize_repository(bad))


class IdentifyTest(TempDirTest):
    def which_for(self, exe, link=os.name != "nt"):
        if link:
            bin_dir = self.tmp / "home" / ".local" / "bin"
            bin_dir.mkdir(parents=True)
            (bin_dir / "skillspector").symlink_to(exe)
            target = bin_dir / "skillspector"
        else:
            target = exe
        return lambda command: str(target) if command == "skillspector" else None

    def test_uv_tool_install_from_git(self):
        exe = fake_venv(self.tmp, {"url": "https://github.com/NVIDIA/SkillSpector.git",
                                   "vcs_info": {"vcs": "git", "commit_id": PIN["commit"], "requested_revision": PIN["commit"]}})
        identity = identify("skillspector", which=self.which_for(exe))
        self.assertEqual((identity["commit"], identity["repository"]), (PIN["commit"], "github.com/nvidia/skillspector"))
        self.assertEqual(identity["executable"], str(exe.resolve()))
        self.assertIsNone(check_pin("2.13.9", identity, PIN))

    def test_clone_with_uv_sync(self):
        clone = fake_clone(self.tmp)
        exe = fake_venv(self.tmp, {"url": clone.as_uri(), "dir_info": {"editable": True}})
        identity = identify("skillspector", which=self.which_for(exe))
        self.assertEqual((identity["commit"], identity["repository"]), (PIN["commit"], "github.com/nvidia/skillspector"))
        self.assertIsNone(check_pin("2.13.9", identity, PIN))

    def test_clone_on_a_branch_is_not_pinned(self):
        clone = fake_clone(self.tmp, head="ref: refs/heads/main\n")
        exe = fake_venv(self.tmp, {"url": clone.as_uri(), "dir_info": {"editable": True}})
        identity = identify("skillspector", which=self.which_for(exe))
        self.assertIsNone(identity["commit"])
        self.assertIn("commit unknown", check_pin("2.13.9", identity, PIN))

    def test_clone_of_another_repository(self):
        config = GIT_CONFIG.replace("NVIDIA/SkillSpector", "someone/SkillSpector")
        clone = fake_clone(self.tmp, config=config)
        exe = fake_venv(self.tmp, {"url": clone.as_uri(), "dir_info": {"editable": True}})
        reason = check_pin("2.13.9", identify("skillspector", which=self.which_for(exe)), PIN)
        self.assertIn("source github.com/someone/skillspector", reason)

    def test_clone_with_two_origin_urls_or_none(self):
        for config in [GIT_CONFIG.replace("\tfetch", "\turl = https://github.com/someone/x.git\n\tfetch"),
                       GIT_CONFIG.replace('[remote "origin"]', '[remote "upstream"]')]:
            with self.subTest(config=config[:60]):
                root = self.tmp / str(abs(hash(config)))
                clone = fake_clone(root, config=config)
                exe = fake_venv(root, {"url": clone.as_uri(), "dir_info": {"editable": True}})
                which = lambda command, exe=exe: str(exe)
                self.assertIsNone(identify("skillspector", which=which)["repository"])

    def test_vcs_install_of_another_commit_or_repo(self):
        cases = [
            ({"url": "https://github.com/NVIDIA/SkillSpector.git", "vcs_info": {"vcs": "git", "commit_id": OTHER_SHA}}, "commit d695bf0"),
            ({"url": "https://github.com/evil/SkillSpector.git", "vcs_info": {"vcs": "git", "commit_id": PIN["commit"]}}, "source github.com/evil"),
            ({"url": "https://github.com/NVIDIA/SkillSpector.git", "vcs_info": {"vcs": "hg", "commit_id": PIN["commit"]}}, "commit unknown"),
            ({"url": "https://github.com/NVIDIA/SkillSpector.git", "vcs_info": {"vcs": "git", "commit_id": PIN["commit"].upper()}}, "commit unknown"),
        ]
        for i, (data, needle) in enumerate(cases):
            with self.subTest(case=i):
                exe = fake_venv(self.tmp / str(i), data)
                reason = check_pin("2.13.9", identify("skillspector", which=lambda c, exe=exe: str(exe)), PIN)
                self.assertIn(needle, reason)

    def test_pypi_install_is_refused(self):
        # A plain wheel from an index has no direct_url.json at all (PEP 610), like the malicious PyPI package.
        exe = fake_venv(self.tmp, None)
        identity = identify("skillspector", which=self.which_for(exe))
        self.assertIn("found 0", identity["problem"])
        self.assertIsNotNone(check_pin("2.13.9", identity, PIN))

    def test_unknown_layouts(self):
        # Each case is a valid pinned install except for the one property under test.
        good = {"url": "https://github.com/NVIDIA/SkillSpector.git", "vcs_info": {"vcs": "git", "commit_id": PIN["commit"]}}
        cases = {
            "not on PATH": lambda: (lambda c: None),
            "no pyvenv.cfg": lambda: self._which(fake_venv(self.tmp / "a", good, venv_cfg=False)),
            "two dist-infos": lambda: self._which(fake_venv(self.tmp / "b", good, dist_infos=2)),
            "bad json": lambda: self._which(fake_venv(self.tmp / "c", "{nope")),
            "json list": lambda: self._which(fake_venv(self.tmp / "d", "[]")),
            "archive_info": lambda: self._which(fake_venv(self.tmp / "e", {"url": "https://files.example.invalid/s.whl", "archive_info": {}})),
            "remote dir": lambda: self._remote_clone(),
            "missing clone": lambda: self._which(fake_venv(self.tmp / "g", {"url": (self.tmp / "nope").as_uri(), "dir_info": {}})),
            "huge file": lambda: self._which(fake_venv(self.tmp / "h", {**good, "pad": "x" * 70000})),
            "dangling link": lambda: self._dangling(),
        }
        for label, make in cases.items():
            with self.subTest(layout=label):
                identity = identify("skillspector", which=make())
                self.assertIsNone(identity["commit"])
                reason = check_pin("2.13.9", identity, PIN)
                self.assertIsNotNone(reason)
                self.assertTrue(reason.startswith("scanner is not the pinned SkillSpector"))

    def test_identify_never_raises(self):
        def which(command):
            raise RuntimeError("boom")
        identity = identify("skillspector", which=which)
        self.assertIn("RuntimeError", identity["problem"])

    def _remote_clone(self):
        clone = fake_clone(self.tmp / "remote")
        url = "file://otherhost" + clone.as_uri()[len("file://"):]  # same path, but on another host
        return self._which(fake_venv(self.tmp / "remote", {"url": url, "dir_info": {"editable": True}}))

    def test_good_baseline_for_the_layout_cases(self):
        good = {"url": "https://github.com/NVIDIA/SkillSpector.git", "vcs_info": {"vcs": "git", "commit_id": PIN["commit"]}}
        self.assertIsNone(check_pin("2.13.9", identify("skillspector", which=self._which(fake_venv(self.tmp, good))), PIN))

    def _which(self, exe):
        return lambda command: str(exe)

    def _dangling(self):
        link = self.tmp / "dangling"
        self.make_symlink(self.tmp / "missing-target", link)
        return lambda command: str(link)


class CheckPinTest(unittest.TestCase):
    GOOD = {"commit": PIN["commit"], "repository": "github.com/nvidia/skillspector", "problem": None}

    def test_all_three_must_match(self):
        self.assertIsNone(check_pin("2.13.9", self.GOOD, PIN))
        self.assertIn("version 2.13.8", check_pin("2.13.8", self.GOOD, PIN))
        self.assertIn("version unknown", check_pin(None, self.GOOD, PIN))
        self.assertIn("commit", check_pin("2.13.9", {**self.GOOD, "commit": OTHER_SHA}, PIN))
        self.assertIn("source", check_pin("2.13.9", {**self.GOOD, "repository": None}, PIN))
        self.assertIn("source", check_pin("2.13.9", {**self.GOOD, "repository": "github.com/evil/skillspector"}, PIN))
        for bad in [None, {}, "x"]:
            self.assertIsNotNone(check_pin("2.13.9", bad, PIN))

    def test_problem_text_is_included(self):
        reason = check_pin(None, {"commit": None, "repository": None, "problem": "skillspector is not on PATH"}, PIN)
        self.assertIn("not on PATH", reason)


class PinPolicyTest(unittest.TestCase):
    def test_default_policy_pins_v2_13_9(self):
        self.assertEqual(default_policy()["scanners"]["skillspector"]["pin"], PIN)

    def test_pin_is_required_and_exact(self):
        bads = [None, {}, "2.13.9", {**PIN, "extra": 1}, {k: v for k, v in PIN.items() if k != "commit"},
                {**PIN, "version": "v2.13.9"}, {**PIN, "version": "2.13"}, {**PIN, "version": 2},
                {**PIN, "commit": "9af0123"}, {**PIN, "commit": PIN["commit"].upper()}, {**PIN, "commit": "v2.13.9"},
                {**PIN, "repository": "NVIDIA/SkillSpector"}, {**PIN, "repository": "https://github.com/NVIDIA/SkillSpector"},
                {**PIN, "repository": "gitlab.com/NVIDIA/SkillSpector"}]
        for bad in bads:
            with self.subTest(bad=bad):
                policy = copy.deepcopy(default_policy())
                policy["scanners"]["skillspector"]["pin"] = bad
                with self.assertRaises(PolicyError):
                    validate_policy(policy)
        policy = copy.deepcopy(default_policy())
        del policy["scanners"]["skillspector"]["pin"]
        with self.assertRaises(PolicyError):
            validate_policy(policy)


if __name__ == "__main__":
    unittest.main()

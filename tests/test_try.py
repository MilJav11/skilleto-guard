"""G4f F2: `skill-gate try` (gate.try_skill and the CLI). Spec and tests by Claude; wiring by the executor.

`try` runs `check`, then installs only a PASS, or a REVIEW with --accept-review (never a BLOCK, no --override), into a
new throwaway project made by try_project.make_try_project, with its own project lock and ledger. The real project's
and HOME's skill folders, the user lock and the user ledger stay untouched.
"""

import io
import json
import os
import shlex
from pathlib import Path
from unittest import mock

from skill_gate import cli, gate
from skill_gate.gate import InstallRefused, check, install, try_skill
from skill_gate.model import GateError
from skill_gate.state import load_lock
from skill_gate.treehash import tree_hash
from tests.helpers import materialize, skillspector_issue, skillspector_report
from tests.test_gate import GateTestCase


class TryTestCase(GateTestCase):
    def setUp(self):
        super().setUp()
        self.base = self.tmp / "tmpbase"
        self.base.mkdir()
        self.paths.home.mkdir(parents=True, exist_ok=True)

    def tries(self):
        return sorted(p for p in self.base.iterdir() if p.name.startswith("skill-try-"))

    def user_state(self):
        files = [self.paths.data / "skill-gate.lock.json", self.paths.data / "skills-ledger.md"]
        return {str(f): f.read_bytes() if f.exists() else None for f in files}

    def real_skill_roots(self):
        roots = [self.project / ".claude" / "skills", self.paths.home / ".claude" / "skills",
                 self.project / ".agents" / "skills", self.paths.home / ".agents" / "skills"]
        return {str(r): sorted(os.listdir(r)) if r.exists() else None for r in roots}



class TryGateTest(TryTestCase):
    def test_pass_installs_into_a_new_try_project_only(self):
        self.publish("clean")
        (self.paths.home / ".claude" / "skills" / "other").mkdir(parents=True)
        before_roots, before_user = self.real_skill_roots(), self.user_state()
        result = try_skill("owner/repo", "clean", self.runtime(), base=self.base)
        [project] = self.tries()
        self.assertEqual(result["project"], str(project))
        self.assertTrue(project.name.startswith("skill-try-"))
        target = project / ".claude" / "skills" / "clean"
        self.assertEqual(result["path"], str(target))
        self.assertEqual(result["verdict"], "PASS")
        self.assertTrue((target / "SKILL.md").exists())
        lock = load_lock(project / "skill-gate.lock.json")
        self.assertEqual(list(lock["skills"]), ["clean"])
        self.assertEqual(lock["skills"]["clean"], result["entry"])
        self.assertEqual(result["entry"]["scope"], "project")
        self.assertEqual(result["entry"]["tree_hash"], tree_hash(target))
        self.assertIn("| install | clean | github.com/owner/repo@", (project / "skills-ledger.md").read_text())
        self.assertEqual(self.real_skill_roots(), before_roots)
        self.assertEqual(self.user_state(), before_user)
        self.assertFalse((self.project / "skill-gate.lock.json").exists())

    def test_printed_commands(self):
        self.publish("clean")
        result = try_skill("owner/repo", "clean", self.runtime(), base=self.base)
        project = result["project"]
        self.assertEqual(result["start"], [f"cd {shlex.quote(project)}", "claude"])
        self.assertEqual(result["cleanup"], f"rm -rf {shlex.quote(project)}")

    def test_printed_commands_are_quoted(self):
        self.publish("clean")
        spaced = self.tmp / "tmp base"
        spaced.mkdir()
        result = try_skill("owner/repo", "clean", self.runtime(), base=spaced)
        self.assertIn(" ", result["project"])
        self.assertEqual(shlex.split(result["start"][0]), ["cd", result["project"]])
        self.assertEqual(shlex.split(result["cleanup"]), ["rm", "-rf", result["project"]])

    def test_block_is_refused_and_nothing_is_created(self):
        self.publish("injection")
        with self.assertRaises(InstallRefused) as caught:
            try_skill("owner/repo", "injection", self.runtime(), base=self.base)
        self.assertIn("BLOCK", str(caught.exception))
        self.assertEqual(self.tries(), [])

    def test_overridable_block_is_refused_too(self):
        self.publish("clean")
        self.scanner.report = skillspector_report([skillspector_issue("E2", "HIGH")])
        self.assertTrue(check("owner/repo", "clean", self.runtime()).overridable)
        with self.assertRaises(InstallRefused):
            try_skill("owner/repo", "clean", self.runtime(), base=self.base)
        self.assertEqual(self.tries(), [])

    def test_try_has_no_override_parameter(self):
        import inspect
        self.assertNotIn("override", inspect.signature(try_skill).parameters)

    def test_review_needs_accept_review(self):
        self.publish("frontmatter-hooks")
        with self.assertRaises(InstallRefused) as caught:
            try_skill("owner/repo", "frontmatter-hooks", self.runtime(), base=self.base)
        self.assertIn("--accept-review", str(caught.exception))
        self.assertEqual(self.tries(), [])
        result = try_skill("owner/repo", "frontmatter-hooks", self.runtime(), accept_review=True, base=self.base)
        self.assertEqual((result["verdict"], result["entry"]["accept_review"]), ("REVIEW", True))

    def test_path_option_is_passed_to_check(self):
        source = materialize("clean", self.tmp / "published", "clean")
        from tests.helpers import SHA, repo_tarball
        self.archives[SHA] = repo_tarball({"a/clean": source, "b/clean": source})
        with self.assertRaises(GateError):
            try_skill("owner/repo", "clean", self.runtime(), base=self.base)
        result = try_skill("owner/repo", "clean", self.runtime(), path="b/clean", base=self.base)
        self.assertEqual(result["entry"]["skill_path"], "b/clean")

    def test_the_project_comes_from_try_project(self):
        self.publish("clean")
        with mock.patch.object(gate, "make_try_project", wraps=gate.make_try_project) as made:
            try_skill("owner/repo", "clean", self.runtime(), base=self.base)
        made.assert_called_once()
        self.assertEqual(made.call_args.args[0], "clean")

    def test_installed_target_is_checked_after_the_copy(self):
        self.publish("clean")
        with mock.patch.object(gate, "check_try_target", wraps=gate.check_try_target) as checked:
            result = try_skill("owner/repo", "clean", self.runtime(), base=self.base)
        checked.assert_any_call(Path(result["project"]), Path(result["path"]), must_exist=True)

    def test_failed_post_check_is_an_error(self):
        self.publish("clean")
        with mock.patch.object(gate, "check_try_target", side_effect=GateError("moved")):
            with self.assertRaises(GateError):
                try_skill("owner/repo", "clean", self.runtime(), base=self.base)

    def test_refusal_after_the_project_was_made_removes_the_empty_project(self):
        self.publish("clean")
        (self.paths.home / ".claude" / "skills" / "clean").mkdir(parents=True)  # user-scope name collision (E3)
        with self.assertRaises(InstallRefused) as caught:
            try_skill("owner/repo", "clean", self.runtime(), base=self.base)
        self.assertIn("name collision", str(caught.exception))
        self.assertEqual(self.tries(), [])
        self.assertTrue((self.paths.home / ".claude" / "skills" / "clean").exists())

    def test_try_project_gets_the_enforcement_settings(self):
        # G4f owner decision 5: the trial session runs with skill-gate's hooks, ask and deny rules.
        from skill_gate.claude_settings import settings_fragment
        self.publish("clean")
        result = try_skill("owner/repo", "clean", self.runtime(), base=self.base)
        settings = Path(result["project"]) / ".claude" / "settings.json"
        self.assertEqual(result["settings"], str(settings))
        self.assertEqual(json.loads(settings.read_text()), settings_fragment(str(cli.LAUNCHER_PATH)))
        self.assertEqual(gate.TRY_LAUNCHER, cli.LAUNCHER_PATH)
        self.assertFalse((self.project / ".claude" / "settings.json").exists())

    def test_settings_failure_is_an_error(self):
        self.publish("clean")
        with mock.patch.object(gate, "settings_enable", side_effect=GateError("cannot write settings")):
            with self.assertRaises(GateError):
                try_skill("owner/repo", "clean", self.runtime(), base=self.base)

    def test_settings_written_elsewhere_or_unchanged_is_an_error(self):
        self.publish("clean")
        for fake in ({"path": "/elsewhere/.claude/settings.json", "changed": True, "backup": None},
                     {"path": None, "changed": False, "backup": None}):
            with self.subTest(fake=fake):
                def enable(project, launcher, stamp, fake=fake):
                    out = dict(fake)
                    if out["path"] is None:
                        out["path"] = str(Path(project) / ".claude" / "settings.json")
                    return out
                with mock.patch.object(gate, "settings_enable", side_effect=enable):
                    with self.assertRaises(GateError):
                        try_skill("owner/repo", "clean", self.runtime(), base=self.base)

    def test_install_still_behaves_the_same(self):
        self.publish("clean")
        result = check("owner/repo", "clean", self.runtime())
        entry = install("owner/repo", "clean", "project", result.token, self.runtime(), self.project)
        self.assertEqual(entry["path"], str(self.project / ".claude" / "skills" / "clean"))
        self.assertEqual(self.tries(), [])


class TryCliTest(TryTestCase):
    def run_cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(gate, "TRY_BASE", str(self.base)):
            code = cli.main(list(argv), runtime_factory=lambda: self.runtime(), stdout=out, stderr=err)
        text = out.getvalue()
        return code, (json.loads(text) if text.strip() else None), err.getvalue()

    def test_pass_prints_json_and_the_commands_one_per_line(self):
        self.publish("clean")
        code, data, err = self.run_cli("try", "owner/repo", "--skill", "clean")
        self.assertEqual(code, 0)
        [project] = self.tries()
        self.assertEqual(data["project"], str(project))
        lines = err.splitlines()
        self.assertIn(f"cd {shlex.quote(str(project))}", lines)
        self.assertIn("claude", lines)
        self.assertIn(f"rm -rf {shlex.quote(str(project))}", lines)
        self.assertLess(lines.index(f"cd {shlex.quote(str(project))}"), lines.index("claude"))
        self.assertIn("not a sandbox", err)
        self.assertIn(f"skill-gate enforcement is on there: {project / '.claude' / 'settings.json'}", err)

    def test_block_exits_20_and_creates_nothing(self):
        self.publish("injection")
        code, data, err = self.run_cli("try", "owner/repo", "--skill", "injection")
        self.assertEqual((code, data), (20, None))
        self.assertIn("BLOCK", err)
        self.assertEqual(self.tries(), [])

    def test_review_flag_and_path(self):
        self.publish("frontmatter-hooks")
        code, _, _ = self.run_cli("try", "owner/repo", "--skill", "frontmatter-hooks")
        self.assertEqual(code, 20)
        code, data, _ = self.run_cli("try", "owner/repo", "--skill", "frontmatter-hooks", "--path",
                                     "skills/frontmatter-hooks", "--accept-review")
        self.assertEqual((code, data["verdict"]), (0, "REVIEW"))

    def test_no_override_flag_and_no_abbreviations(self):
        self.publish("clean")
        for argv in (["--override", "some reason text"], ["--accept"], ["--pa", "skills/clean"]):
            with self.subTest(argv=argv):
                with self.assertRaises(SystemExit) as caught:
                    self.run_cli("try", "owner/repo", "--skill", "clean", *argv)
                self.assertEqual(caught.exception.code, 2)

    def test_errors_exit_30(self):
        code, data, err = self.run_cli("try", "not a source", "--skill", "clean")
        self.assertEqual((code, data), (30, None))

    def test_radar_is_still_not_available(self):
        code, _, err = self.run_cli("radar")
        self.assertEqual(code, 30)

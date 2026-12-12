"""Part B of docs/G3-host-managed.md: the policy's audit section and the SessionStart hook (G3b, written by Claude)."""

import copy
import json

from skill_gate import claude_hook
from skill_gate.claude_hook import HookContext, session_start
from skill_gate.model import GateError
from skill_gate.policy import validate_policy
from tests.helpers import POLICY_FILE, TempDirTest, write_tree


def load_default():
    return json.loads(POLICY_FILE.read_text())


class PolicyKeyTest(TempDirTest):
    def test_default_policy_lists_the_host_folders(self):
        self.assertEqual(load_default()["audit"], {"host_managed": ["~/.claude/skills/.trash", "~/.claude/skills/synced"]})
        validate_policy(load_default())

    def test_key_is_required_and_exact(self):
        policy = load_default()
        del policy["audit"]
        with self.assertRaises(GateError):
            validate_policy(policy)
        for bad in [{}, {"host_managed": [], "extra": 1}, {"host_managed": "~/.claude/skills/synced"}, [], None]:
            with self.subTest(bad=bad):
                broken = copy.deepcopy(load_default())
                broken["audit"] = bad
                with self.assertRaises(GateError):
                    validate_policy(broken)

    def test_entries_are_exact_home_relative_paths(self):
        for bad in ["", "synced", ".trash", "/home/x/.claude/skills/synced", "~", "~/", "~user/.claude/skills/synced",
                    "~/.claude/skills/", "~/.claude//skills/synced", "~/.claude/skills/./synced", "~/.claude/../x",
                    "~/.claude/skills/*", "~/.claude/skills/syn?ed", "~/.claude/skills/[s]ynced", "~/.claude\\skills\\synced",
                    "~/.claude/skills/syn\0ced", 5, None]:
            with self.subTest(bad=bad):
                broken = copy.deepcopy(load_default())
                broken["audit"]["host_managed"] = [bad]
                with self.assertRaises(GateError):
                    validate_policy(broken)

    def test_at_most_20_names(self):
        broken = copy.deepcopy(load_default())
        broken["audit"]["host_managed"] = [f"~/.claude/skills/n{i}" for i in range(21)]
        with self.assertRaises(GateError):
            validate_policy(broken)
        broken["audit"]["host_managed"] = [f"~/.claude/skills/n{i}" for i in range(20)]
        validate_policy(broken)

    def test_an_empty_list_is_valid(self):
        policy = load_default()
        policy["audit"]["host_managed"] = []
        validate_policy(policy)


class SessionStartHostManagedTest(TempDirTest):
    def setUp(self):
        super().setUp()
        self.home = self.tmp / "home"
        self.project = self.tmp / "proj"
        self.project.mkdir()
        self.ctx = HookContext.from_env({"HOME": str(self.home)})
        self.event = {"hook_event_name": "SessionStart", "source": "startup", "cwd": str(self.project)}

    def test_only_host_managed_is_shown_to_the_owner_only(self):
        report = {"problems": [], "host_managed": [{"scope": "user", "name": "synced", "path": "/h/.claude/skills/synced", "entries": 3}]}
        out = session_start(self.event, self.ctx, lambda project: report)
        self.assertIn("skill-gate: host-managed skill folders (not gate-controlled):", out["systemMessage"])
        self.assertIn("synced", out["systemMessage"])
        self.assertIn("3", out["systemMessage"])
        self.assertNotIn("problem", out["systemMessage"])
        self.assertNotIn("hookSpecificOutput", out)

    def test_problems_and_host_managed_together(self):
        report = {"problems": [{"kind": "untracked", "scope": "user", "name": "manual", "path": "/p"}],
                  "host_managed": [{"scope": "user", "name": ".trash", "path": "/q", "entries": 1}]}
        out = session_start(self.event, self.ctx, lambda project: report)
        self.assertIn("untracked user manual", out["systemMessage"])
        self.assertIn(".trash", out["systemMessage"])
        self.assertIn("untracked user manual", out["hookSpecificOutput"]["additionalContext"])
        self.assertNotIn(".trash", out["hookSpecificOutput"]["additionalContext"])

    def test_nothing_to_show_prints_nothing(self):
        self.assertIsNone(session_start(self.event, self.ctx, lambda project: {"problems": [], "host_managed": []}))

    def test_list_result_still_works(self):
        self.assertIsNone(session_start(self.event, self.ctx, lambda project: []))

    def test_control_characters_are_stripped(self):
        report = {"problems": [], "host_managed": [{"scope": "user", "name": "syn\x1b[2Jced", "path": "/p\r", "entries": 1}]}
        out = session_start(self.event, self.ctx, lambda project: report)
        for ch in ("\x1b", "\r"):
            self.assertNotIn(ch, out["systemMessage"])

    def test_default_audit_uses_the_default_policy(self):
        # The hook's real audit: ~/.claude/skills/{.trash,synced} are information, a manual copy is a problem.
        write_tree(self.home / ".claude" / "skills", {".trash/x/SKILL.md": "x", "synced/a/SKILL.md": "x", "manual/SKILL.md": "x"})
        report = claude_hook._default_audit(self.ctx)(self.project)
        self.assertEqual([p["name"] for p in report["problems"]], ["manual"])
        self.assertEqual([e["name"] for e in report["host_managed"]], [".trash", "synced"])

    def test_hook_never_takes_exemptions_from_the_project(self):
        # A project cannot widen the exemptions: the hook reads only the runtime's own policy file.
        write_tree(self.project, {".claude/skills/synced/x/SKILL.md": "x", "policy/default.json": "{}"})
        ctx = HookContext.from_env({"HOME": str(self.home), "CLAUDE_PROJECT_DIR": str(self.project)})
        report = claude_hook._default_audit(ctx)(self.project)
        self.assertEqual([(p["scope"], p["name"]) for p in report["problems"]], [("project", "synced")])
        self.assertIsNone(report["policy_error"])
        self.assertEqual(claude_hook.POLICY_FILE, POLICY_FILE.resolve())


class PolicyFailSafeTest(TempDirTest):
    """A missing or invalid policy exempts nothing, never crashes, and tells the owner."""

    def setUp(self):
        super().setUp()
        self.home = self.tmp / "home"
        self.project = self.tmp / "proj"
        self.project.mkdir()
        write_tree(self.home / ".claude" / "skills", {".trash/x/SKILL.md": "x", "synced/a/SKILL.md": "x"})
        self.ctx = HookContext.from_env({"HOME": str(self.home)})
        self.event = {"hook_event_name": "SessionStart", "source": "startup", "cwd": str(self.project)}

    def bad_policies(self):
        broken = load_default()
        broken["audit"] = {"host_managed": ["synced"]}
        files = {"missing": None, "not json": "{nope", "bad schema": json.dumps(broken), "empty": ""}
        for label, text in files.items():
            path = self.tmp / f"policy-{label.replace(' ', '-')}.json"
            if text is not None:
                path.write_text(text)
            yield label, path

    def test_bad_policy_reports_the_folders_as_untracked(self):
        for label, path in self.bad_policies():
            with self.subTest(policy=label):
                report = claude_hook._default_audit(self.ctx, policy_file=path)(self.project)
                self.assertEqual(sorted((p["kind"], p["name"]) for p in report["problems"]),
                                 [("untracked", ".trash"), ("untracked", "synced")])
                self.assertEqual(report["host_managed"], [])
                self.assertTrue(report["policy_error"])

    def test_session_message_for_a_bad_policy(self):
        for label, path in self.bad_policies():
            with self.subTest(policy=label):
                out = session_start(self.event, self.ctx, claude_hook._default_audit(self.ctx, policy_file=path))
                self.assertNotIn("audit failed", out["systemMessage"])
                self.assertIn("policy could not be loaded", out["systemMessage"])
                self.assertIn("untracked user synced", out["systemMessage"])
                self.assertIn("untracked user synced", out["hookSpecificOutput"]["additionalContext"])
                self.assertNotIn("policy could not be loaded", out["hookSpecificOutput"]["additionalContext"])

    def test_good_policy_lists_them_as_information(self):
        out = session_start(self.event, self.ctx, claude_hook._default_audit(self.ctx))
        self.assertNotIn("hookSpecificOutput", out)
        self.assertIn("host-managed skill folders (not gate-controlled)", out["systemMessage"])
        self.assertNotIn("untracked", out["systemMessage"])

    def test_policy_error_alone_is_shown(self):
        out = session_start(self.event, self.ctx, lambda project: {"problems": [], "host_managed": [], "policy_error": "OSError: x"})
        self.assertEqual(set(out), {"systemMessage"})
        self.assertIn("policy could not be loaded", out["systemMessage"])

    def test_main_session_start_with_a_bad_policy_exits_0(self):
        import io
        original = claude_hook.POLICY_FILE
        claude_hook._default_audit.__defaults__ = (self.tmp / "missing.json",)
        try:
            stdout, stderr = io.StringIO(), io.StringIO()
            code = claude_hook.main(["session-start"], io.StringIO(json.dumps(self.event)), stdout, stderr,
                                    {"HOME": str(self.home)})
        finally:
            claude_hook._default_audit.__defaults__ = (original,)
        self.assertEqual(code, 0)
        message = json.loads(stdout.getvalue())["systemMessage"]
        self.assertIn("policy could not be loaded", message)
        self.assertIn("untracked user .trash", message)

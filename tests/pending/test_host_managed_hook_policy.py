"""Part B of docs/G3-host-managed.md: policy key and SessionStart hook. NEEDS OPUS (policy.py, claude_hook.py are security-critical).

Not collected by the default `discover` (no tests/pending/__init__.py). Run:
  ~/.local/bin/python3.12 -m unittest tests.pending.test_host_managed_hook_policy
Move to tests/ when Part B is implemented. Fails today by design.
"""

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
        self.assertEqual(load_default()["audit"], {"host_managed": [".trash", "synced"]})
        validate_policy(load_default())

    def test_key_is_required_and_exact(self):
        policy = load_default()
        del policy["audit"]
        with self.assertRaises(GateError):
            validate_policy(policy)
        for bad in [{}, {"host_managed": [], "extra": 1}, {"host_managed": "synced"}, [], None]:
            with self.subTest(bad=bad):
                broken = copy.deepcopy(load_default())
                broken["audit"] = bad
                with self.assertRaises(GateError):
                    validate_policy(broken)

    def test_names_are_single_path_components(self):
        for bad in ["", ".", "..", "a/b", "/abs", "synced/", 5, None]:
            with self.subTest(bad=bad):
                broken = copy.deepcopy(load_default())
                broken["audit"]["host_managed"] = [bad]
                with self.assertRaises(GateError):
                    validate_policy(broken)

    def test_at_most_20_names(self):
        broken = copy.deepcopy(load_default())
        broken["audit"]["host_managed"] = [f"n{i}" for i in range(21)]
        with self.assertRaises(GateError):
            validate_policy(broken)
        broken["audit"]["host_managed"] = [f"n{i}" for i in range(20)]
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

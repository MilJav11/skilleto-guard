"""Part A of docs/G3-host-managed.md: audit_report and the audit CLI (host-managed folders are information, not problems)."""

import io
import json

from skill_gate import cli
from skill_gate.gate import audit, audit_report
from tests.helpers import default_policy, write_tree
from tests.test_gate import GateTestCase

NAMES = ["~/.claude/skills/.trash", "~/.claude/skills/synced"]


class AuditReportTest(GateTestCase):
    def runtime_with(self, names=NAMES):
        rt = self.runtime()
        policy = default_policy()
        policy["audit"] = {"host_managed": list(names)}
        return type(rt)(**{**rt.__dict__, "policy": policy})

    def host_dirs(self):
        root = self.paths.home / ".claude" / "skills"
        write_tree(root, {".trash/old/SKILL.md": "x", ".trash/old2/SKILL.md": "x", "synced/a/SKILL.md": "x"})
        return root

    def test_user_scope_host_dirs_are_listed_not_flagged(self):
        root = self.host_dirs()
        report = audit_report(["user"], self.runtime_with(), self.project)
        self.assertEqual(report["problems"], [])
        self.assertEqual(report["host_managed"], [
            {"scope": "user", "name": ".trash", "path": str(root / ".trash"), "entries": 2},
            {"scope": "user", "name": "synced", "path": str(root / "synced"), "entries": 1},
        ])

    def test_audit_keeps_returning_only_problems(self):
        self.host_dirs()
        self.assertEqual(audit(["user"], self.runtime_with(), self.project), [])

    def test_other_folders_stay_problems(self):
        root = self.host_dirs()
        (root / "manual").mkdir()
        report = audit_report(["user"], self.runtime_with(), self.project)
        self.assertEqual([(p["kind"], p["name"]) for p in report["problems"]], [("untracked", "manual")])
        self.assertEqual([e["name"] for e in report["host_managed"]], [".trash", "synced"])

    def test_project_scope_is_never_exempt(self):
        (self.project / ".claude" / "skills" / "synced" / "evil").mkdir(parents=True)
        report = audit_report(["project"], self.runtime_with(), self.project)
        self.assertEqual([(p["kind"], p["name"], p["scope"]) for p in report["problems"]], [("untracked", "synced", "project")])
        self.assertEqual(report["host_managed"], [])

    def test_symlink_with_a_host_name_is_not_exempt(self):
        root = self.paths.home / ".claude" / "skills"
        root.mkdir(parents=True)
        target = write_tree(self.tmp / "elsewhere", {"x/SKILL.md": "x"})
        (root / "synced").symlink_to(target, target_is_directory=True)
        report = audit_report(["user"], self.runtime_with(), self.project)
        self.assertEqual([(p["kind"], p["name"]) for p in report["problems"]], [("untracked", "synced")])
        self.assertEqual(report["host_managed"], [])

    def test_a_file_with_a_host_name_is_not_listed(self):
        root = self.paths.home / ".claude" / "skills"
        root.mkdir(parents=True)
        (root / "synced").write_text("not a folder")
        self.assertEqual(audit_report(["user"], self.runtime_with(), self.project)["host_managed"], [])

    def test_empty_list_or_missing_policy_key_exempts_nothing(self):
        self.host_dirs()
        no_key = self.runtime()
        no_key.policy.pop("audit")
        for rt in (self.runtime_with(names=[]), no_key):
            with self.subTest(policy=rt.policy.get("audit")):
                report = audit_report(["user"], rt, self.project)
                self.assertEqual(sorted(p["name"] for p in report["problems"]), [".trash", "synced"])
                self.assertEqual(report["host_managed"], [])

    def test_malformed_policy_section_exempts_nothing_and_does_not_crash(self):
        self.host_dirs()
        for bad in ["synced", None, 5, {"host_managed": "synced"}, {"host_managed": [None, 5]}, {}]:
            with self.subTest(bad=bad):
                rt = self.runtime()
                policy = default_policy()
                policy["audit"] = bad
                rt = type(rt)(**{**rt.__dict__, "policy": policy})
                report = audit_report(["user"], rt, self.project)
                self.assertEqual(report["host_managed"], [])
                self.assertEqual(sorted(p["name"] for p in report["problems"]), [".trash", "synced"])

    def test_same_name_under_another_user_root_stays_a_problem(self):
        # Paths, not names: ~/.agents/skills/synced is not the host's folder.
        write_tree(self.paths.home / ".agents" / "skills", {"synced/a/SKILL.md": "x", ".trash/b/SKILL.md": "x"})
        report = audit_report(["user"], self.runtime_with(), self.project)
        self.assertEqual(sorted((p["kind"], p["name"]) for p in report["problems"]), [("untracked", ".trash"), ("untracked", "synced")])
        self.assertEqual(report["host_managed"], [])

    def test_a_listed_path_that_is_not_a_direct_child_exempts_nothing(self):
        root = self.paths.home / ".claude" / "skills"
        write_tree(root, {"synced/a/SKILL.md": "x"})
        report = audit_report(["user"], self.runtime_with(["~/.claude/skills/synced/a", "~/.claude"]), self.project)
        self.assertEqual([p["name"] for p in report["problems"]], ["synced"])
        self.assertEqual(report["host_managed"], [])

    def test_runtime_without_policy_attribute(self):
        class Bare:
            paths = self.paths
        self.host_dirs()
        report = audit_report(["user"], Bare(), self.project)
        self.assertEqual(sorted(p["name"] for p in report["problems"]), [".trash", "synced"])


class AuditCliTest(GateTestCase):
    def run_audit(self, *extra):
        rt = self.runtime()
        policy = default_policy()
        policy["audit"] = {"host_managed": NAMES}
        rt = type(rt)(**{**rt.__dict__, "policy": policy})
        out, err = io.StringIO(), io.StringIO()
        code = cli.main(["audit", "--scope", "user", "--project", str(self.project), *extra],
                        runtime_factory=lambda: rt, stdout=out, stderr=err)
        text = out.getvalue()
        return code, (json.loads(text) if text.strip() else None), err.getvalue()

    def test_host_managed_is_information_only(self):
        root = self.paths.home / ".claude" / "skills"
        write_tree(root, {"synced/a/SKILL.md": "x"})
        code, report, err = self.run_audit()
        self.assertEqual(code, 0)
        self.assertEqual(report["problems"], [])
        self.assertEqual(report["host_managed"], [{"scope": "user", "name": "synced", "path": str(root / "synced"), "entries": 1}])
        self.assertIn("host-managed (not gate-controlled) user synced", err)
        self.assertIn("(1 entries)", err)
        self.assertNotIn("untracked", err)

    def test_quiet_prints_nothing_without_problems(self):
        write_tree(self.paths.home / ".claude" / "skills", {"synced/a/SKILL.md": "x"})
        self.assertEqual(self.run_audit("--quiet"), (0, None, ""))

    def test_problems_still_exit_1_next_to_host_managed(self):
        root = self.paths.home / ".claude" / "skills"
        write_tree(root, {"synced/a/SKILL.md": "x", "manual/SKILL.md": "x"})
        code, report, err = self.run_audit()
        self.assertEqual(code, 1)
        self.assertEqual([p["name"] for p in report["problems"]], ["manual"])
        self.assertEqual([e["name"] for e in report["host_managed"]], ["synced"])
        self.assertIn("untracked user manual", err)

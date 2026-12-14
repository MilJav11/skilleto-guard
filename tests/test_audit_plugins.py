"""G4f F4a: skills that come with Claude Code plugins are listed by `audit` as information, never as problems.

Layout from the official docs (code.claude.com/docs/en/plugins/loading.md, "Find plugins on disk"): the plugins root
is `~/.claude/plugins` unless `CLAUDE_CODE_PLUGIN_CACHE_DIR` is set; each installed version of a marketplace plugin is
copied to `cache/<marketplace>/<plugin>/<version>/`; plugin skills are `<plugin root>/skills/<skill>/SKILL.md`.
Spec and tests by Claude; code by the executor.
"""

import io
import json

from skill_gate import cli
from skill_gate.gate import audit, audit_report
from skill_gate.state import Paths
from tests.helpers import write_tree
from tests.test_gate import GateTestCase


class PluginPathsTest(GateTestCase):
    def test_default_plugins_root_is_under_home(self):
        paths = Paths.from_env({"HOME": "/h"})
        self.assertEqual(str(paths.plugins), "/h/.claude/plugins")

    def test_env_variable_moves_the_root(self):
        paths = Paths.from_env({"HOME": "/h", "CLAUDE_CODE_PLUGIN_CACHE_DIR": "/elsewhere/plugins"})
        self.assertEqual(str(paths.plugins), "/elsewhere/plugins")

    def test_empty_env_variable_is_ignored(self):
        paths = Paths.from_env({"HOME": "/h", "CLAUDE_CODE_PLUGIN_CACHE_DIR": ""})
        self.assertEqual(str(paths.plugins), "/h/.claude/plugins")

    def test_paths_without_plugins_still_construct(self):
        paths = Paths(home=self.tmp, cache=self.tmp / "c", data=self.tmp / "d")
        self.assertIsNone(paths.plugins)


class PluginAuditTest(GateTestCase):
    def cache(self):
        return self.paths.home / ".claude" / "plugins" / "cache"

    def plant(self):
        write_tree(self.cache(), {
            "official/superpowers/5.1.0/skills/brainstorming/SKILL.md": "x",
            "official/superpowers/5.1.0/skills/systematic-debugging/SKILL.md": "x",
            "official/superpowers/5.1.0/skills/not-a-skill/README.md": "x",
            "official/superpowers/5.1.0/skills/stray.md": "x",
            "official/superpowers/5.0.0/skills/brainstorming/SKILL.md": "x",
            "official/hooks-only/1.0.0/hooks/hooks.json": "{}",
            "official/docs-only/1.0.0/skills/readme-only/README.md": "x",
            "other-market/tool/abc123/skills/do-thing/SKILL.md": "x",
        })

    def test_plugin_skills_are_listed_sorted(self):
        self.plant()
        report = audit_report(["project", "user"], self.runtime(), self.project)
        self.assertEqual(report["problems"], [])
        base = self.cache()
        self.assertEqual(report["plugin_managed"], [
            {"marketplace": "official", "plugin": "superpowers", "version": "5.0.0",
             "path": str(base / "official/superpowers/5.0.0"), "skills": ["brainstorming"]},
            {"marketplace": "official", "plugin": "superpowers", "version": "5.1.0",
             "path": str(base / "official/superpowers/5.1.0"), "skills": ["brainstorming", "systematic-debugging"]},
            {"marketplace": "other-market", "plugin": "tool", "version": "abc123",
             "path": str(base / "other-market/tool/abc123"), "skills": ["do-thing"]},
        ])

    def test_plugins_are_never_problems(self):
        self.plant()
        self.assertEqual(audit(["project", "user"], self.runtime(), self.project), [])

    def test_only_listed_when_the_user_scope_is_audited(self):
        self.plant()
        self.assertEqual(audit_report(["project"], self.runtime(), self.project)["plugin_managed"], [])
        self.assertEqual(len(audit_report(["user"], self.runtime(), self.project)["plugin_managed"]), 3)

    def test_no_plugins_folder(self):
        self.assertEqual(audit_report(["user"], self.runtime(), self.project)["plugin_managed"], [])

    def test_root_from_paths_plugins(self):
        root = self.tmp / "moved-plugins"
        write_tree(root / "cache", {"m/p/1/skills/s/SKILL.md": "x"})
        self.paths = Paths(home=self.paths.home, cache=self.paths.cache, data=self.paths.data, plugins=root)
        report = audit_report(["user"], self.runtime(), self.project)
        self.assertEqual([e["skills"] for e in report["plugin_managed"]], [["s"]])

    def test_files_at_any_level_are_ignored(self):
        write_tree(self.cache(), {"README": "x", "m/README": "x", "m/p/README": "x", "m/p/1/skills": "not a folder"})
        self.assertEqual(audit_report(["user"], self.runtime(), self.project)["plugin_managed"], [])

    def test_unreadable_folder_is_skipped(self):
        self.plant()
        locked = self.cache() / "other-market"
        locked.chmod(0)
        try:
            report = audit_report(["user"], self.runtime(), self.project)
        finally:
            locked.chmod(0o755)
        self.assertEqual([e["plugin"] for e in report["plugin_managed"]], ["superpowers", "superpowers"])

    def test_cli_lists_plugins_as_information(self):
        self.plant()
        out, err = io.StringIO(), io.StringIO()
        code = cli.main(["audit", "--project", str(self.project)], runtime_factory=lambda: self.runtime(),
                        stdout=out, stderr=err)
        self.assertEqual(code, 0)
        data = json.loads(out.getvalue())
        self.assertEqual(len(data["plugin_managed"]), 3)
        self.assertIn("skill-gate audit: plugin-managed (not gate-controlled) superpowers@official 5.1.0 "
                      f"{self.cache() / 'official/superpowers/5.1.0'} (2 skills)", err.getvalue())
        self.assertIn("(1 skill)", err.getvalue())

    def test_cli_shows_plugins_next_to_problems(self):
        self.plant()
        (self.project / ".claude" / "skills" / "manual").mkdir(parents=True)
        out, err = io.StringIO(), io.StringIO()
        code = cli.main(["audit", "--project", str(self.project)], runtime_factory=lambda: self.runtime(),
                        stdout=out, stderr=err)
        self.assertEqual(code, 1)
        self.assertEqual(len(json.loads(out.getvalue())["plugin_managed"]), 3)
        self.assertIn("plugin-managed (not gate-controlled)", err.getvalue())


class SyncedPluginAuditTest(GateTestCase):
    """G4f owner decision 4: plugins under `<plugins root>/synced/<id>/<plugin>/skills/<skill>/SKILL.md` (seen on the owner's
    machine for an organization plugin; this layout is NOT in the official docs) are listed too, marked
    "layout not documented", after the documented cache entries. Claude."""

    def root(self):
        return self.paths.home / ".claude" / "plugins"

    def test_synced_plugins_are_listed_with_a_note(self):
        write_tree(self.root(), {
            "cache/m/p/1/skills/s/SKILL.md": "x",
            "synced/org-1_user-2/claude-for-nonprofits/skills/grant-reporting/SKILL.md": "x",
            "synced/org-1_user-2/claude-for-nonprofits/skills/board-recruitment/SKILL.md": "x",
            "synced/org-1_user-2/claude-for-nonprofits/skills/notes/README.md": "x",
            "synced/org-1_user-2/no-skills/hooks/hooks.json": "{}",
            "synced/org-1_user-2/docs-only/skills/x/README.md": "x",
            "synced/README": "x",
        })
        report = audit_report(["user"], self.runtime(), self.project)
        self.assertEqual(report["problems"], [])
        self.assertEqual(report["plugin_managed"], [
            {"marketplace": "m", "plugin": "p", "version": "1", "path": str(self.root() / "cache/m/p/1"), "skills": ["s"]},
            {"marketplace": "synced", "plugin": "claude-for-nonprofits", "version": "org-1_user-2",
             "path": str(self.root() / "synced/org-1_user-2/claude-for-nonprofits"),
             "skills": ["board-recruitment", "grant-reporting"], "note": "layout not documented"},
        ])

    def test_synced_only_for_the_user_scope(self):
        write_tree(self.root(), {"synced/a/p/skills/s/SKILL.md": "x"})
        self.assertEqual(audit_report(["project"], self.runtime(), self.project)["plugin_managed"], [])

    def test_unreadable_synced_folder_is_skipped(self):
        write_tree(self.root(), {"synced/a/p/skills/s/SKILL.md": "x", "synced/b/q/skills/t/SKILL.md": "x"})
        locked = self.root() / "synced" / "a"
        locked.chmod(0)
        try:
            report = audit_report(["user"], self.runtime(), self.project)
        finally:
            locked.chmod(0o755)
        self.assertEqual([e["plugin"] for e in report["plugin_managed"]], ["q"])

    def test_cli_marks_the_layout(self):
        write_tree(self.root(), {"synced/a/p/skills/s/SKILL.md": "x"})
        out, err = io.StringIO(), io.StringIO()
        cli.main(["audit", "--scope", "user", "--project", str(self.project)], runtime_factory=lambda: self.runtime(),
                 stdout=out, stderr=err)
        self.assertIn(f"plugin-managed (not gate-controlled) p@synced a {self.root() / 'synced/a/p'} (1 skill) "
                      "[layout not documented]", err.getvalue())

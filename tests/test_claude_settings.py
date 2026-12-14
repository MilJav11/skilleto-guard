"""G2 M9: Claude Code settings fragment and `enable` (merge into <project>/.claude/settings.json)."""

import json

from skill_gate.claude_hook import SKILL_PARENTS
from skill_gate.claude_settings import enable, settings_fragment
from skill_gate.model import GateError
from tests.helpers import TempDirTest

LAUNCHER = "/opt/sg/bin/skill-gate"
STAMP = "20261212T100000Z"


def expected_fragment(launcher=LAUNCHER):
    deny = ([f"Edit(**/{p}/skills/**)" for p in SKILL_PARENTS] + [f"Edit(~/{p}/skills/**)" for p in SKILL_PARENTS] + [
        "Edit(~/.config/opencode/skills/**)",
        "Edit(**/.claude/settings.json)", "Edit(**/.claude/settings.local.json)", "Edit(~/.claude/settings.json)",
        "Edit(**/skill-gate.lock.json)", "Edit(**/skills-ledger.md)",
        "Edit(~/.local/share/skill-gate/**)", "Edit(~/.cache/skill-gate/**)",
        "Bash(npx skills add *)", "Bash(skills add *)",
        "Edit(~/.claude/plugins/**)",  # G4f owner decisions 2 and 3
        "Bash(claude plugin install *)", "Bash(claude plugin enable *)", "Bash(claude plugin update *)",
        "Bash(claude plugin marketplace add *)",
    ])
    return {
        "permissions": {
            "ask": ["Bash(skill-gate install *)", "Bash(skill-gate adopt *)", "Bash(skill-gate uninstall *)",
                    "Bash(skill-gate enable *)", "Bash(skill-gate try *)"],
            "deny": deny,
        },
        "hooks": {
            "PreToolUse": [{"matcher": "Bash|Write|Edit|MultiEdit|NotebookEdit", "hooks": [
                {"type": "command", "command": launcher, "args": ["hook", "claude-code", "pre-tool-use"],
                 "timeout": 30, "onFailure": "block"}]}],
            "SessionStart": [{"matcher": "startup|resume|clear|compact", "hooks": [
                {"type": "command", "command": launcher, "args": ["hook", "claude-code", "session-start"], "timeout": 60}]}],
        },
    }


class FragmentTest(TempDirTest):
    def test_fragment_is_exact(self):
        self.assertEqual(settings_fragment(LAUNCHER), expected_fragment())

    def test_launcher_must_be_absolute(self):
        for bad in ["skill-gate", "bin/skill-gate", ""]:
            with self.subTest(bad=bad), self.assertRaises(GateError):
                settings_fragment(bad)


class EnableTest(TempDirTest):
    def setUp(self):
        super().setUp()
        self.project = self.tmp / "proj"
        self.project.mkdir()
        self.settings = self.project / ".claude" / "settings.json"

    def write_settings(self, obj):
        self.settings.parent.mkdir(exist_ok=True)
        self.settings.write_text(json.dumps(obj, indent=2) + "\n")

    def read_settings(self):
        return json.loads(self.settings.read_text())

    def test_creates_settings(self):
        result = enable(self.project, LAUNCHER, STAMP)
        self.assertEqual(result, {"path": str(self.settings.resolve()), "changed": True, "backup": None})
        self.assertEqual(self.read_settings(), expected_fragment())
        self.assertTrue(self.settings.read_text().endswith("\n"))

    def test_merges_and_keeps_other_settings(self):
        own_hook = {"matcher": "Bash", "hooks": [{"type": "command", "command": "/usr/local/bin/lint-guard"}]}
        self.write_settings({
            "model": "opus",
            "env": {"A": "1"},
            "permissions": {"allow": ["Bash(npm test *)"], "deny": ["Bash(skills add *)", "Read(.env)"], "defaultMode": "default"},
            "hooks": {"PreToolUse": [own_hook], "Stop": [{"hooks": [{"type": "command", "command": "/bin/true"}]}]},
        })
        result = enable(self.project, LAUNCHER, STAMP)
        self.assertTrue(result["changed"])
        backup = self.project / ".claude" / f"settings.json.skill-gate-{STAMP}.bak"
        self.assertEqual(result["backup"], str(backup.resolve()))
        self.assertEqual(json.loads(backup.read_text())["model"], "opus")
        data = self.read_settings()
        frag = expected_fragment()
        self.assertEqual((data["model"], data["env"]), ("opus", {"A": "1"}))
        self.assertEqual(data["permissions"]["allow"], ["Bash(npm test *)"])
        self.assertEqual(data["permissions"]["defaultMode"], "default")
        # existing entries first, then the missing ones in fragment order, no duplicates
        self.assertEqual(data["permissions"]["deny"],
                         ["Bash(skills add *)", "Read(.env)"] + [r for r in frag["permissions"]["deny"] if r != "Bash(skills add *)"])
        self.assertEqual(data["permissions"]["ask"], frag["permissions"]["ask"])
        self.assertEqual(data["hooks"]["PreToolUse"], [own_hook] + frag["hooks"]["PreToolUse"])
        self.assertEqual(data["hooks"]["SessionStart"], frag["hooks"]["SessionStart"])
        self.assertEqual(data["hooks"]["Stop"], [{"hooks": [{"type": "command", "command": "/bin/true"}]}])

    def test_is_idempotent(self):
        enable(self.project, LAUNCHER, STAMP)
        before = self.settings.read_bytes()
        result = enable(self.project, LAUNCHER, "20261212T110000Z")
        self.assertEqual(result, {"path": str(self.settings.resolve()), "changed": False, "backup": None})
        self.assertEqual(self.settings.read_bytes(), before)
        self.assertEqual(sorted(p.name for p in self.settings.parent.iterdir()), ["settings.json"])

    def test_replaces_an_older_skill_gate_hook(self):
        enable(self.project, "/old/place/bin/skill-gate", STAMP)
        enable(self.project, LAUNCHER, "20261212T110000Z")
        data = self.read_settings()
        self.assertEqual(data["hooks"]["PreToolUse"], expected_fragment()["hooks"]["PreToolUse"])
        self.assertEqual(data["hooks"]["SessionStart"], expected_fragment()["hooks"]["SessionStart"])

    def test_bad_input_is_refused_and_file_untouched(self):
        bad_values = [
            "not json",
            "[]",
            json.dumps({"permissions": []}),
            json.dumps({"permissions": {"deny": "Bash(x)"}}),
            json.dumps({"hooks": []}),
            json.dumps({"hooks": {"PreToolUse": {}}}),
        ]
        for text in bad_values:
            with self.subTest(text=text):
                self.settings.parent.mkdir(exist_ok=True)
                self.settings.write_text(text)
                with self.assertRaises(GateError):
                    enable(self.project, LAUNCHER, STAMP)
                self.assertEqual(self.settings.read_text(), text)

    def test_symlinks_are_refused(self):
        outside = self.tmp / "outside"
        outside.mkdir()
        (self.project / ".claude").symlink_to(outside, target_is_directory=True)
        with self.assertRaises(GateError):
            enable(self.project, LAUNCHER, STAMP)
        self.assertEqual(list(outside.iterdir()), [])
        (self.project / ".claude").unlink()
        (self.project / ".claude").mkdir()
        target = outside / "real.json"
        target.write_text("{}")
        self.settings.symlink_to(target)
        with self.assertRaises(GateError):
            enable(self.project, LAUNCHER, STAMP)
        self.assertEqual(target.read_text(), "{}")

    def test_disabled_hooks_are_refused(self):
        # settings.local.json wins over settings.json, so either file would silently switch the guard off.
        for name in ("settings.json", "settings.local.json"):
            with self.subTest(name=name):
                for child in list((self.project / ".claude").glob("*")) if (self.project / ".claude").exists() else []:
                    child.unlink()
                (self.project / ".claude").mkdir(exist_ok=True)
                (self.project / ".claude" / name).write_text(json.dumps({"disableAllHooks": True}))
                with self.assertRaises(GateError) as caught:
                    enable(self.project, LAUNCHER, STAMP)
                self.assertIn("disableAllHooks", str(caught.exception))
                self.assertEqual(json.loads((self.project / ".claude" / name).read_text()), {"disableAllHooks": True})

    def test_project_must_be_a_directory(self):
        with self.assertRaises(GateError):
            enable(self.tmp / "missing", LAUNCHER, STAMP)


class AdoptPermissionTest(TempDirTest):
    """G4e: `skill-gate adopt` asks the owner like install; enabling again adds the rule to an older settings file."""

    def test_enable_adds_the_adopt_rule_to_an_older_settings_file(self):
        project = self.tmp / "proj"
        settings = project / ".claude" / "settings.json"
        settings.parent.mkdir(parents=True)
        older = expected_fragment()
        older["permissions"]["ask"] = ["Bash(skill-gate install *)", "Bash(skill-gate uninstall *)", "Bash(skill-gate enable *)"]
        settings.write_text(json.dumps(older, indent=2) + "\n")
        result = enable(project, LAUNCHER, STAMP)
        self.assertTrue(result["changed"])
        ask = json.loads(settings.read_text())["permissions"]["ask"]
        self.assertIn("Bash(skill-gate adopt *)", ask)
        self.assertEqual(ask.count("Bash(skill-gate install *)"), 1)


class TryPermissionTest(TempDirTest):
    """G4f F2 (owner: try goes behind the permission prompt): enabling again adds the try rule to an older settings file."""

    def test_enable_adds_the_try_rule(self):
        project = self.tmp / "proj"
        settings = project / ".claude" / "settings.json"
        settings.parent.mkdir(parents=True)
        older = expected_fragment()
        older["permissions"]["ask"] = ["Bash(skill-gate install *)", "Bash(skill-gate adopt *)",
                                       "Bash(skill-gate uninstall *)", "Bash(skill-gate enable *)"]
        settings.write_text(json.dumps(older, indent=2) + "\n")
        self.assertTrue(enable(project, LAUNCHER, STAMP)["changed"])
        ask = json.loads(settings.read_text())["permissions"]["ask"]
        self.assertEqual(ask.count("Bash(skill-gate try *)"), 1)

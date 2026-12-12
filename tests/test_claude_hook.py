"""G2: the Claude Code PreToolUse / SessionStart hook (docs/G2-enforcement.md)."""

import io
import json
from pathlib import Path
from unittest import mock

from skill_gate import claude_hook
from skill_gate.claude_hook import HookContext, pre_tool_use, session_start
from tests.helpers import TempDirTest


class HookTestCase(TempDirTest):
    def setUp(self):
        super().setUp()
        self.home = self.tmp / "home"
        self.project = self.tmp / "proj"
        (self.project / ".claude" / "skills").mkdir(parents=True)
        self.ctx = HookContext.from_env({"HOME": str(self.home)})

    def decide(self, tool, tool_input, cwd=None):
        event = {"hook_event_name": "PreToolUse", "tool_name": tool, "tool_input": tool_input,
                 "cwd": str(cwd or self.project), "permission_mode": "default"}
        out = pre_tool_use(event, self.ctx)
        if out is None:
            return None
        spec = out["hookSpecificOutput"]
        self.assertEqual(spec["hookEventName"], "PreToolUse")
        self.assertTrue(spec["permissionDecisionReason"])
        return spec["permissionDecision"]

    def bash(self, command):
        return self.decide("Bash", {"command": command})

    def check_all(self, commands, expected):
        for command in commands:
            with self.subTest(command=command):
                self.assertEqual(self.bash(command), expected)


class SkillGateInvocationTest(HookTestCase):
    def test_canonical_sensitive_commands_ask_the_owner(self):
        self.check_all([
            "skill-gate install owner/repo --skill foo --scope project --token sg1-0123",
            "skill-gate install owner/repo --skill foo --scope project --token sg1-0123 --accept-review",
            "skill-gate uninstall foo --scope project",
            "skill-gate enable claude-code --project .",
            "  skill-gate uninstall foo --scope user  ",
        ], "ask")

    def test_path_option_keeps_the_command_plain(self):
        # G4d R2: --path needs no hook change; install with it still asks, check with it is a read.
        self.check_all([
            "skill-gate install owner/repo --skill caveman --path skills/caveman --scope project --token sg1-0123",
            "skill-gate install JuliusBrussee/caveman@c5fea1e0b4f1a619f1c92f0ca5faa78d746bff97 --skill caveman "
            "--path plugins/caveman/skills/caveman --scope user --token sg1-0123 --accept-review",
        ], "ask")
        self.check_all([
            "skill-gate check owner/repo --skill caveman --path skills/caveman",
            "skill-gate check owner/repo --skill x --path .claude/skills/x",
        ], None)
        self.check_all([
            "skill-gate check owner/repo --skill x --path .claude/skills/x > .claude/skills/x/SKILL.md",
        ], "deny")

    def test_other_forms_are_denied(self):
        self.check_all([
            "/home/u/.local/share/skill-gate/bin/skill-gate install a/b --skill x --scope project --token t",
            "~/.local/bin/skill-gate install a/b --skill x --scope project --token t",
            "./bin/skill-gate uninstall x --scope project",
            "python3.12 -m skill_gate.cli install a/b --skill x --scope project --token t",
            "python3.12 -I skill_gate/cli.py uninstall x --scope project",
            "sh -c 'skill-gate install a/b --skill x --scope project --token t'",
            "env skill-gate install a/b --skill x --scope project --token t",
            "skill-gate install a/b --skill x --scope project --token t && echo ok",
            "skill-gate install a/b --skill x --scope project --token t; ls",
            "echo y | skill-gate uninstall x --scope project",
            "skill-gate install a/b --skill x --scope project --token t > /tmp/out",
            "skill-gate install a/b --skill x --scope project --token t\nls",
            "$(echo skill-gate) install a/b --skill x",
            "skill-gate install a/b --skill x --token `cat t`",
            "skill-gate install 'a/b",
        ], "deny")

    def test_read_only_subcommands_have_no_opinion(self):
        self.check_all([
            "skill-gate check owner/repo --skill foo",
            "skill-gate list --scope all",
            "skill-gate audit --quiet",
            "skill-gate --help",
        ], None)

    def test_quoted_mentions_fail_closed(self):
        # Wrappers hide the subcommand in one quoted token, so any text mention is treated as an invocation.
        self.check_all(['git commit -m "document skill-gate install"', "bash -lc 'skill-gate uninstall x --scope user'"], "deny")
        self.check_all(["skill-gate check owner/install-tools --skill x"], None)


class OverrideHookTest(HookTestCase):
    """G4d R5: `skill-gate install ... --override "<reason>"` stays a plain command (ask) only if the reason has no
    shell metacharacters; anything the shell could expand or split is denied (fail closed). Written by Claude."""

    BASE = "skill-gate install owner/repo --skill foo --scope project --token sg1-0123"

    def test_plain_reasons_ask_the_owner(self):
        commands = [
            f'{self.BASE} --override "docs example, reviewed by the owner"',
            f"{self.BASE} --override 'E2 copies env for claude -p: reviewed'",
            f'{self.BASE} --override="docs example, reviewed by the owner"',
            f"{self.BASE} --override docs-example-reviewed",
            f'skill-gate install owner/repo --skill caveman --path skills/caveman --scope user --token sg1-0 --override "ok: prose example"',
            f'{self.BASE} --override "príklad v dokumentácii, \'quoted\' ok"',
        ]
        for command in commands:
            with self.subTest(command=command):
                out = pre_tool_use({"tool_name": "Bash", "tool_input": {"command": command}}, self.ctx)
                spec = out["hookSpecificOutput"]
                self.assertEqual(spec["permissionDecision"], "ask")
                self.assertIn("--override", spec["permissionDecisionReason"])
                self.assertIn("BLOCK", spec["permissionDecisionReason"])

    def test_install_without_override_keeps_its_message(self):
        out = pre_tool_use({"tool_name": "Bash", "tool_input": {"command": self.BASE}}, self.ctx)
        self.assertNotIn("--override", out["hookSpecificOutput"]["permissionDecisionReason"])

    def test_shell_characters_in_the_reason_are_denied(self):
        reasons = ['"a; rm -rf x is fine"', '"a | tee x is fine"', '"a && b is fine here"', '"x > file is fine here"',
                   '"x < file is fine here"', '"(subshell) reason here"', '"$HOME is fine here"', "'$HOME literal here'",
                   '"${HOME} is fine here"', '"back\\slash reason here"', '"line one\nline two here"',
                   '"bell \x07 reason here"', '"a & background reason"']
        for reason in reasons:
            command = f"{self.BASE} --override {reason}".replace("\\x07", "\x07")
            with self.subTest(command=command):
                self.assertEqual(self.bash(command), "deny")
        self.assertEqual(self.bash(self.BASE + ' --override "a\nb is a reason here"'.replace("\\n", "\n")), "deny")
        self.assertEqual(self.bash(self.BASE + ' --override "a $(id) b reason"'), "deny")
        self.assertEqual(self.bash(self.BASE + ' --override "a `id` b reason"'), "deny")
        self.assertEqual(self.bash(self.BASE + ' --override="a;b is a reason"'), "deny")

    def test_odd_override_forms_are_denied(self):
        self.check_all([
            f"{self.BASE} --override",
            f'{self.BASE} --override "first reason ok" --override "second reason ok"',
            f'{self.BASE} --override="first reason ok" --override "second reason ok"',
            f'{self.BASE} --overr "abbreviated reason"',
            f'{self.BASE} --o "abbreviated reason"',
            f'{self.BASE} --overrid="abbreviated reason"',
            # argparse also takes the flag right after the subcommand
            'skill-gate install --override "a; b reason here" owner/repo --skill foo --scope project --token sg1-0',
            'skill-gate install --overr "plain reason here" owner/repo --skill foo --scope project --token sg1-0',
        ], "deny")
        self.check_all(['skill-gate install --override "plain reason here" owner/repo --skill foo --scope project --token sg1-0'],
                       "ask")

    def test_other_flags_are_not_mistaken_for_override(self):
        self.check_all([f"{self.BASE} --accept-review", f"{self.BASE} --project .", "skill-gate uninstall foo --scope user"],
                       "ask")


class SkillsCliTest(HookTestCase):
    def test_skills_cli_writes_are_denied(self):
        self.check_all([
            "npx skills add owner/repo",
            "npx -y skills add vercel-labs/agent-skills --skill x",
            "npx skills@latest add owner/repo",
            "bunx skills add owner/repo",
            "pnpm dlx skills install owner/repo",
            "yarn dlx skills update",
            "skills add owner/repo",
            "skills remove foo",
            "cd /tmp && npx skills add owner/repo",
        ], "deny")

    def test_other_commands_have_no_opinion(self):
        self.check_all([
            "npx skills find testing",
            "npm test",
            "ls skills",
            "grep -r 'skills add' docs",
        ], None)


class ProtectedPathBashTest(HookTestCase):
    def test_writes_into_protected_paths_are_denied(self):
        self.check_all([
            "cp -r /tmp/x .claude/skills/x",
            "git clone https://github.com/a/b ~/.claude/skills/b",
            "mv x .agents/skills/",
            "rm -rf .claude/skills/foo",
            "echo hi > .claude/skills/x/SKILL.md",
            "cd .claude && cp -r /tmp/x skills/",
            "tar -xzf a.tgz -C ~/.claude/skills",
            "unzip a.zip -d .gemini/skills",
            "ln -s /tmp/x .opencode/skills/x",
            "cp a ~/.config/opencode/skills/",
            "rsync -a x/ sub/.codex/skills/x/",
            "python3 -c 'open(\".claude/settings.json\", \"w\")'",
            "sed -i s/a/b/ .claude/settings.local.json",
            "echo {} > skill-gate.lock.json",
            "cat x >> docs/skills-ledger.md",
            "rm -rf ~/.local/share/skill-gate",
            "cp evil ~/.cache/skill-gate/quarantine/x",
            "find .claude/skills -delete",
            "find .claude/skills -name '*.md' -exec rm {} +",
            "cat .claude/skills/x/SKILL.md | tee .claude/skills/y",
            "ls $(echo .claude/skills)",
            "cat 'unbalanced .claude/skills",
            "cp /tmp/fake ~/.local/bin/skill-gate",
            "ln -sf /tmp/fake ~/bin/skill-gate",
            "cp -r /tmp/x .cl\"\"aude/skills/x",       # quote obfuscation
            "cp -r /tmp/x .CLAUDE/skills/x",             # same folder on case-insensitive file systems
            "mv /tmp/b \"$HOME\"/.claude/sk*",          # glob
            "npx -p skills skills add a/b",
        ], "deny")

    def test_runtime_dirs_from_context_are_protected(self):
        self.assertEqual(self.bash(f"touch {self.ctx.data}/policy/default.json"), "deny")
        self.assertEqual(self.bash(f"rm -rf {self.ctx.cache}"), "deny")

    def test_reads_are_allowed(self):
        self.check_all([
            "ls .claude/skills",
            "ls -la ~/.claude/skills ~/.agents/skills",
            "cat .claude/skills/x/SKILL.md",
            "grep -rn TODO .claude/skills | head -20",
            "find .claude/skills -name SKILL.md",
            "sha256sum .claude/skills/x/*",
            "cat .claude/settings.json",
            "ls .claude/skills 2>/dev/null",
            "cat skill-gate.lock.json 2>&1 | head",
            "wc -l < .claude/skills/x/SKILL.md",
            "skill-gate audit --project .",
        ], None)


class FileToolTest(HookTestCase):
    def test_protected_targets_are_denied(self):
        cases = [
            ("Write", {"file_path": str(self.project / ".claude/skills/x/SKILL.md"), "content": "x"}),
            ("Edit", {"file_path": str(self.home / ".claude/settings.json"), "old_string": "a", "new_string": "b"}),
            ("MultiEdit", {"file_path": str(self.project / ".agents/skills/x/a.md"), "edits": []}),
            ("NotebookEdit", {"notebook_path": str(self.project / ".gemini/skills/x/n.ipynb"), "new_source": ""}),
            ("Write", {"file_path": str(self.project / "skill-gate.lock.json"), "content": "{}"}),
            ("Write", {"file_path": str(self.project / "skills-ledger.md"), "content": ""}),
            ("Write", {"file_path": str(self.ctx.data / "policy" / "default.json"), "content": "{}"}),
            ("Write", {"file_path": str(self.ctx.cache / "quarantine" / "x"), "content": ""}),
            ("Edit", {"file_path": str(self.project / ".claude" / "settings.local.json")}),
            ("Write", {"file_path": "skills/x/SKILL.md", "content": ""}),  # relative to cwd .claude
            ("Write", {"content": "no path"}),
            ("Write", {"file_path": str(self.home / ".local/bin/skill-gate"), "content": "#!/bin/sh"}),
            ("Write", {"file_path": str(self.project / ".Claude/Skills/x/SKILL.md"), "content": ""}),
        ]
        for tool, tool_input in cases:
            with self.subTest(tool=tool, tool_input=tool_input):
                self.assertEqual(self.decide(tool, tool_input, cwd=self.project / ".claude"), "deny")

    def test_symlink_into_skill_folder_is_denied(self):
        (self.project / "innocent").symlink_to(self.project / ".claude" / "skills", target_is_directory=True)
        self.assertEqual(self.decide("Write", {"file_path": str(self.project / "innocent" / "x" / "SKILL.md")}), "deny")

    def test_ordinary_targets_have_no_opinion(self):
        for path in ["src/app.py", "docs/skills.md", "claude/skills.txt", ".claude/commands/x.md", "notes/settings.json"]:
            with self.subTest(path=path):
                self.assertIsNone(self.decide("Write", {"file_path": str(self.project / path), "content": ""}))

    def test_other_tools_have_no_opinion(self):
        self.assertIsNone(self.decide("Read", {"file_path": str(self.project / ".claude/skills/x/SKILL.md")}))
        self.assertIsNone(self.decide("Grep", {"pattern": "x", "path": str(self.project / ".claude/skills")}))


class MainTest(HookTestCase):
    def run_main(self, sub, stdin, env=None):
        out, err = io.StringIO(), io.StringIO()
        code = claude_hook.main([sub], io.StringIO(stdin), out, err, env or {"HOME": str(self.home)})
        return code, out.getvalue(), err.getvalue()

    def test_deny_is_printed_as_json(self):
        event = {"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": "npx skills add a/b"}, "cwd": "/"}
        code, out, _ = self.run_main("pre-tool-use", json.dumps(event))
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["hookSpecificOutput"]["permissionDecision"], "deny")

    def test_no_opinion_prints_nothing(self):
        event = {"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": "ls"}, "cwd": "/"}
        self.assertEqual(self.run_main("pre-tool-use", json.dumps(event))[:2], (0, ""))

    def test_failures_block_with_exit_2(self):
        for stdin in ["not json", "[]", json.dumps({"tool_name": "Bash", "tool_input": "x"}), ""]:
            with self.subTest(stdin=stdin):
                code, out, err = self.run_main("pre-tool-use", stdin)
                self.assertEqual(code, 2)
                self.assertIn("skill-gate hook", err)
        self.assertEqual(self.run_main("no-such-event", "{}")[0], 2)
        self.assertEqual(self.run_main("pre-tool-use", "{}", env={})[0], 2)  # no HOME

    def test_internal_error_blocks(self):
        event = {"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": "ls"}, "cwd": "/"}
        with mock.patch.object(claude_hook, "pre_tool_use", side_effect=RuntimeError("boom")):
            code, _, err = self.run_main("pre-tool-use", json.dumps(event))
        self.assertEqual(code, 2)
        self.assertIn("boom", err)


class SessionStartTest(HookTestCase):
    def event(self):
        return {"hook_event_name": "SessionStart", "source": "startup", "cwd": str(self.project)}

    def test_problems_are_shown_to_owner_and_claude(self):
        seen = []

        def audit_fn(project):
            seen.append(project)
            return [{"kind": "untracked", "scope": "project", "name": "evil\x1b[2J", "path": "/p/.claude/skills/evil"}]

        out = session_start(self.event(), self.ctx, audit_fn)
        self.assertEqual(seen, [self.project])
        self.assertIn("untracked", out["systemMessage"])
        self.assertNotIn("\x1b", out["systemMessage"])
        self.assertEqual(out["hookSpecificOutput"]["hookEventName"], "SessionStart")
        self.assertIn("skill-gate audit", out["hookSpecificOutput"]["additionalContext"])

    def test_project_dir_env_wins_over_cwd(self):
        ctx = HookContext.from_env({"HOME": str(self.home), "CLAUDE_PROJECT_DIR": str(self.tmp / "other")})
        seen = []
        session_start(self.event(), ctx, lambda project: seen.append(project) or [])
        self.assertEqual(seen, [self.tmp / "other"])

    def test_clean_prints_nothing(self):
        self.assertIsNone(session_start(self.event(), self.ctx, lambda project: []))

    def test_audit_error_is_a_warning(self):
        def broken(project):
            raise OSError("lock unreadable")
        out = session_start(self.event(), self.ctx, broken)
        self.assertIn("audit failed", out["systemMessage"])

    def test_main_session_start_never_exits_2(self):
        with mock.patch.object(claude_hook, "session_start", side_effect=RuntimeError("boom")):
            out, err = io.StringIO(), io.StringIO()
            code = claude_hook.main(["session-start"], io.StringIO(json.dumps(self.event())), out, err, {"HOME": str(self.home)})
        self.assertEqual(code, 0)
        self.assertIn("boom", json.loads(out.getvalue())["systemMessage"])


class DollarHookTest(HookTestCase):
    """G4e E1: any `$` in a sensitive skill-gate command is denied, in any argument and any quoting. Written by Claude."""

    def test_dollar_anywhere_in_a_sensitive_command_is_denied(self):
        self.check_all([
            "skill-gate install owner/repo --skill foo --scope project --token $T",
            'skill-gate install owner/repo --skill foo --scope project --token "$T"',
            "skill-gate install owner/repo --skill foo --scope project --token '$T'",
            "skill-gate install owner/repo --skill foo --scope project --token ${T}",
            "skill-gate install owner/repo --skill foo --scope project --token $1",
            "skill-gate install $SRC --skill foo --scope project --token sg1-0",
            "skill-gate install owner/repo --skill $NAME --scope project --token sg1-0",
            'skill-gate install owner/repo --skill foo --path "$P" --scope project --token sg1-0',
            "skill-gate install owner/repo --skill foo --scope $S --token sg1-0",
            "skill-gate install owner/repo --skill foo --scope project --token sg1-0 --project $HOME/p",
            "skill-gate install owner/repo --skill foo --scope project --token=sg1-$X",
            "skill-gate install owner/repo@$SHA --skill foo --scope project --token sg1-0",
            "skill-gate uninstall $N --scope project",
            "skill-gate uninstall foo --scope project --project '${PWD}'",
            "skill-gate enable claude-code --project $HOME",
            "skill-gate enable claude-code --project \"$PWD\"",
            "skill-gate adopt $P",
            "skill-gate adopt .claude/skills/foo --token '$T'",
            "skill-gate install owner/repo --skill foo --scope project --token sg1-0 --accept-review $",
            "skill-gate install owner/repo --skill foo --scope project --token sg1-0 --project a$b",
        ], "deny")

    def test_dollar_denial_names_the_reason(self):
        out = pre_tool_use({"tool_name": "Bash", "tool_input": {
            "command": "skill-gate install owner/repo --skill foo --scope project --token $T"}}, self.ctx)
        self.assertIn("$", out["hookSpecificOutput"]["permissionDecisionReason"])

    def test_read_only_check_with_dollar_keeps_todays_behaviour(self):
        self.check_all([
            "skill-gate check owner/repo --skill $NAME",
            'skill-gate check "$SRC" --skill foo --path "$P"',
            "skill-gate list --project $HOME/p",
        ], None)

    def test_plain_commands_without_dollar_still_ask(self):
        self.check_all([
            "skill-gate install owner/repo --skill foo --scope project --token sg1-0123",
            "skill-gate uninstall foo --scope project",
            "skill-gate enable claude-code --project .",
        ], "ask")


class AdoptHookTest(HookTestCase):
    """G4e adopt: `skill-gate adopt <path>` is sensitive like install (owner prompt), canonical form only. Claude."""

    def test_canonical_adopt_asks_the_owner(self):
        self.check_all([
            "skill-gate adopt .claude/skills/foo",
            "skill-gate adopt /tmp/p/.claude/skills/foo --project /tmp/p",
            "skill-gate adopt ~/.claude/skills/foo",
            "skill-gate adopt .claude/skills/foo --token sg1-0123 --accept-review",
            "  skill-gate adopt .agents/skills/foo  ",
        ], "ask")

    def test_adopt_with_override_asks_with_the_override_message(self):
        out = pre_tool_use({"tool_name": "Bash", "tool_input": {
            "command": 'skill-gate adopt .claude/skills/foo --token sg1-0 --override "prose example, read by owner"'}}, self.ctx)
        spec = out["hookSpecificOutput"]
        self.assertEqual(spec["permissionDecision"], "ask")
        self.assertIn("--override", spec["permissionDecisionReason"])
        self.assertIn("adopt", spec["permissionDecisionReason"])

    def test_adopt_override_rules_apply(self):
        self.check_all([
            'skill-gate adopt .claude/skills/foo --token sg1-0 --override "a; b reason here"',
            'skill-gate adopt .claude/skills/foo --token sg1-0 --overr "plain reason here"',
            'skill-gate adopt .claude/skills/foo --token sg1-0 --override "one reason ok" --override "two reason ok"',
        ], "deny")

    def test_other_adopt_forms_are_denied(self):
        self.check_all([
            "./bin/skill-gate adopt .claude/skills/foo",
            "python3.12 -m skill_gate.cli adopt .claude/skills/foo",
            "sh -c 'skill-gate adopt .claude/skills/foo'",
            "skill-gate adopt .claude/skills/foo && ls",
            "skill-gate adopt .claude/skills/foo; echo",
            "skill-gate adopt $(pwd)/.claude/skills/foo",
            "skill-gate adopt `pwd`/.claude/skills/foo",
            "echo y | skill-gate adopt .claude/skills/foo",
            "skill-gate adopt .claude/skills/foo > /tmp/x",
        ], "deny")

    def test_adopt_word_elsewhere_is_not_sensitive(self):
        self.check_all(["skill-gate check owner/adopt-tools --skill x", "skill-gate check owner/repo --skill adopted"], None)

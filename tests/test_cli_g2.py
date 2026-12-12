"""G2 M9: CLI wiring for `enable` and `hook`, and the hook end to end through the launcher."""

import io
import json
import os
import subprocess

from skill_gate import cli
from tests.helpers import REPO, TempDirTest

LAUNCHER = REPO / "bin" / "skill-gate"
PY = os.path.expanduser("~/.local/bin/python3.12")


def bash_event(command, cwd="/"):
    return json.dumps({"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": command}, "cwd": cwd})


class CliEnableTest(TempDirTest):
    def run_cli(self, *argv, stdin="", env=None):
        out, err = io.StringIO(), io.StringIO()
        code = cli.main(list(argv), runtime_factory=self.fail_factory, stdout=out, stderr=err,
                        stdin=io.StringIO(stdin), env=env if env is not None else {"HOME": str(self.tmp / "home")})
        return code, out.getvalue(), err.getvalue()

    def fail_factory(self):
        raise AssertionError("enable and hook must not build a runtime")

    def test_launcher_path_is_the_running_installation(self):
        self.assertEqual(cli.LAUNCHER_PATH, LAUNCHER)

    def test_enable_writes_settings(self):
        project = self.tmp / "proj"
        project.mkdir()
        code, out, err = self.run_cli("enable", "claude-code", "--project", str(project))
        self.assertEqual(code, 0, err)
        result = json.loads(out)
        self.assertTrue(result["changed"])
        data = json.loads((project / ".claude" / "settings.json").read_text())
        handler = data["hooks"]["PreToolUse"][0]["hooks"][0]
        self.assertEqual((handler["command"], handler["args"]), (str(LAUNCHER), ["hook", "claude-code", "pre-tool-use"]))
        self.assertIn("claude-code", err)

    def test_enable_dry_run_writes_nothing(self):
        project = self.tmp / "proj"
        project.mkdir()
        code, out, _ = self.run_cli("enable", "claude-code", "--project", str(project), "--dry-run")
        self.assertEqual(code, 0)
        result = json.loads(out)
        self.assertEqual(result["path"], str((project / ".claude" / "settings.json").resolve()))
        self.assertIn("hooks", result["settings"])
        self.assertFalse((project / ".claude").exists())

    def test_enable_errors(self):
        self.assertEqual(self.run_cli("enable", "claude-code", "--project", str(self.tmp / "missing"))[0], 30)
        with self.assertRaises(SystemExit) as caught:
            self.run_cli("enable", "codex")
        self.assertEqual(caught.exception.code, 2)

    def test_hook_pre_tool_use(self):
        code, out, _ = self.run_cli("hook", "claude-code", "pre-tool-use", stdin=bash_event("npx skills add a/b"))
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["hookSpecificOutput"]["permissionDecision"], "deny")
        self.assertEqual(self.run_cli("hook", "claude-code", "pre-tool-use", stdin="garbage")[0], 2)

    def test_hook_session_start_clean(self):
        project = self.tmp / "proj"
        project.mkdir()
        event = json.dumps({"hook_event_name": "SessionStart", "source": "startup", "cwd": str(project)})
        code, out, _ = self.run_cli("hook", "claude-code", "session-start", stdin=event)
        self.assertEqual((code, out), (0, ""))

    def test_hook_usage_error_blocks(self):
        with self.assertRaises(SystemExit) as caught:
            self.run_cli("hook", "claude-code", "post-tool-use")
        self.assertEqual(caught.exception.code, 2)


class LauncherHookTest(TempDirTest):
    """Through the real launcher, as Claude Code runs it (exec form: command + args)."""

    def run_hook(self, event_name, stdin, extra_env=None):
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(self.tmp / "home")}
        env.update(extra_env or {})
        return subprocess.run([str(LAUNCHER), "hook", "claude-code", event_name], input=stdin, capture_output=True,
                              text=True, env=env, cwd="/", timeout=30)

    def test_deny_ask_and_silence(self):
        deny = self.run_hook("pre-tool-use", bash_event("cp -r /tmp/x .claude/skills/x"))
        self.assertEqual(deny.returncode, 0, deny.stderr)
        self.assertEqual(json.loads(deny.stdout)["hookSpecificOutput"]["permissionDecision"], "deny")
        ask = self.run_hook("pre-tool-use", bash_event("skill-gate uninstall x --scope project"))
        self.assertEqual(json.loads(ask.stdout)["hookSpecificOutput"]["permissionDecision"], "ask")
        quiet = self.run_hook("pre-tool-use", bash_event("ls"))
        self.assertEqual((quiet.returncode, quiet.stdout), (0, ""))

    def test_broken_input_exits_2(self):
        result = self.run_hook("pre-tool-use", "{")
        self.assertEqual(result.returncode, 2)
        self.assertIn("skill-gate hook", result.stderr)

    def test_session_start_reports_untracked_skill(self):
        project = self.tmp / "proj"
        (project / ".claude" / "skills" / "sneaky").mkdir(parents=True)
        event = json.dumps({"hook_event_name": "SessionStart", "source": "startup", "cwd": "/"})
        result = self.run_hook("session-start", event, {"CLAUDE_PROJECT_DIR": str(project)})
        self.assertEqual(result.returncode, 0, result.stderr)
        out = json.loads(result.stdout)
        self.assertIn("sneaky", out["systemMessage"])
        self.assertIn("untracked", out["hookSpecificOutput"]["additionalContext"])

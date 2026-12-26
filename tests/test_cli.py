import io
import json
import subprocess
import sys
import unittest
from pathlib import Path

from skill_gate import cli, realio
from skill_gate.model import PolicyError, SourceError
from tests.helpers import REPO, SHA, materialize, repo_tarball, skillspector_issue, skillspector_report
from tests.test_gate import GateTestCase


# G4h H5: the override may now cover two own HIGH rules too, so the line no longer says "every blocking finding is a
# scanner issue".
OVERRIDE_LINE = ("owner override possible: every blocking finding is overridable (scanner issues HIGH or lower, "
                 "scanner.obfuscated_text, or skill-gate's rule.reviewer_prose / rule.secret_paths HIGH)")


class CliTest(GateTestCase):
    def run_cli(self, *argv, factory=None):
        out, err = io.StringIO(), io.StringIO()
        code = cli.main(list(argv), runtime_factory=factory or (lambda: self.runtime()), stdout=out, stderr=err)
        text = out.getvalue()
        return code, (json.loads(text) if text.strip() else None), err.getvalue()

    def test_check_exit_codes_and_output(self):
        for fixture, code in [("clean", 0), ("frontmatter-hooks", 10), ("injection", 20)]:
            with self.subTest(fixture=fixture):
                self.publish(fixture)
                got, data, err = self.run_cli("check", "owner/repo", "--skill", fixture)
                self.assertEqual(got, code)
                self.assertEqual(data["sha"], SHA)
                self.assertIn(data["verdict"], err)
                if fixture == "injection":  # G4d task 6: a BLOCK that cannot be overridden prints no token
                    self.assertEqual((data["token"], data["overridable"]), (None, False))
                    self.assertNotIn("token:", err)
                else:
                    self.assertIn(data["token"], err)

    def test_install_flow(self):
        self.publish("clean")
        _, data, _ = self.run_cli("check", "owner/repo", "--skill", "clean")
        code, _, _ = self.run_cli("install", "owner/repo", "--skill", "clean", "--scope", "project",
                                  "--token", "sg1-" + "0" * 32, "--project", str(self.project))
        self.assertEqual(code, 20)
        code, record, err = self.run_cli("install", "owner/repo", "--skill", "clean", "--scope", "project",
                                         "--token", data["token"], "--project", str(self.project))
        self.assertEqual((code, record["name"]), (0, "clean"))
        self.assertTrue((self.project / ".claude/skills/clean/SKILL.md").exists())
        code, listing, _ = self.run_cli("list", "--scope", "project", "--project", str(self.project))
        self.assertEqual((code, [e["name"] for e in listing["skills"]]), (0, ["clean"]))
        code, report, _ = self.run_cli("audit", "--scope", "project", "--project", str(self.project))
        self.assertEqual((code, report["problems"]), (0, []))
        code, _, _ = self.run_cli("uninstall", "clean", "--scope", "project", "--project", str(self.project))
        self.assertEqual(code, 0)
        self.assertFalse((self.project / ".claude/skills/clean").exists())

    def test_repository_too_large_exits_30(self):
        # G4d R2: the whole-archive cap is a source error (exit 30), not a BLOCK verdict.
        from unittest import mock
        from skill_gate import source
        self.publish("clean")
        with mock.patch.object(source, "_MAX_ARCHIVE_MEMBERS", 1):
            code, data, err = self.run_cli("check", "owner/repo", "--skill", "clean")
        self.assertEqual((code, data), (30, None))
        self.assertIn("more than skill-gate reads (1); pick a smaller source", err)

    def test_path_option_on_check_and_install(self):
        # G4d R2: --path selects the folder; the printed install hint carries it.
        first = materialize("clean", self.tmp / "first", "clean")
        second = materialize("clean", self.tmp / "second", "clean")
        self.archives[SHA] = repo_tarball({"skills/clean": first, "plugins/x/skills/clean": second})
        code, data, err = self.run_cli("check", "owner/repo", "--skill", "clean")
        self.assertEqual((code, data), (30, None))
        self.assertIn("skills/clean", err)
        self.assertIn("--path", err)
        code, data, err = self.run_cli("check", "owner/repo", "--skill", "clean", "--path", "plugins/x/skills/clean")
        self.assertEqual((code, data["skill_path"]), (0, "plugins/x/skills/clean"))
        self.assertIn(f"skill-gate install owner/repo --skill clean --path plugins/x/skills/clean --scope project "
                      f"--token {data['token']}", err)
        code, record, _ = self.run_cli("install", "owner/repo", "--skill", "clean", "--path", "plugins/x/skills/clean",
                                       "--scope", "project", "--token", data["token"], "--project", str(self.project))
        self.assertEqual((code, record["skill_path"]), (0, "plugins/x/skills/clean"))
        code, _, err = self.run_cli("check", "owner/repo", "--skill", "clean", "--path", "../clean")
        self.assertEqual(code, 30)
        self.assertIn("invalid --path", err)

    def test_hint_without_path_has_no_path_option(self):
        self.publish("clean")
        code, data, err = self.run_cli("check", "owner/repo", "--skill", "clean")
        self.assertEqual(code, 0)
        self.assertIn(f"skill-gate install owner/repo --skill clean --scope project --token {data['token']}", err)
        self.assertNotIn("--path", err)

    def test_override_flag(self):
        # G4d R5: --override on install; exit 0 when allowed, 20 when refused, 30 for a bad reason.
        from tests.helpers import skillspector_issue, skillspector_report
        self.publish("clean")
        self.scanner.report = skillspector_report([skillspector_issue("E2", "HIGH")])
        _, data, _ = self.run_cli("check", "owner/repo", "--skill", "clean")
        base = ["install", "owner/repo", "--skill", "clean", "--scope", "project", "--token", data["token"],
                "--project", str(self.project)]
        self.assertEqual(self.run_cli(*base)[0], 20)
        code, _, err = self.run_cli(*base, "--override", "short")
        self.assertEqual(code, 30)
        self.assertIn("override reason", err)
        code, record, err = self.run_cli(*base, "--override", "docs example, reviewed by the owner")
        self.assertEqual((code, record["verdict"], record["override"]["reason"]),
                         (0, "BLOCK", "docs example, reviewed by the owner"))
        self.assertIn("installed clean (BLOCK, owner override) into", err)

    def test_override_not_possible_exits_20(self):
        from tests.helpers import skillspector_issue, skillspector_report
        self.publish("clean")
        self.scanner.report = skillspector_report([skillspector_issue("YR1", "CRITICAL")])
        _, data, _ = self.run_cli("check", "owner/repo", "--skill", "clean")
        self.assertIsNone(data["token"])  # task 6: no token is printed for this BLOCK; use the gate's own token
        from skill_gate.gate import check
        token = check("owner/repo", "clean", self.runtime()).token
        code, _, err = self.run_cli("install", "owner/repo", "--skill", "clean", "--scope", "project", "--token",
                                    token, "--project", str(self.project), "--override", "reviewed, please install")
        self.assertEqual(code, 20)
        self.assertIn("not overridable", err)
        self.assertIn("skillspector.YR1", err)

    def test_install_flags_cannot_be_abbreviated(self):
        # The hook shows `--override` to the owner; argparse must not accept `--overr` as the same flag.
        for flag in ("--overr", "--o", "--accept", "--tok"):
            with self.subTest(flag=flag):
                with self.assertRaises(SystemExit):
                    self.run_cli("install", "owner/repo", "--skill", "clean", "--scope", "project", "--token", "t",
                                 flag, "value long enough")

    def test_summary_lists_every_category_most_severe_first(self):
        from tests.helpers import skillspector_issue, skillspector_report
        self.publish("clean")
        self.scanner.report = skillspector_report([
            skillspector_issue("RP1", "MEDIUM", file="a.md", line=2, explanation="unpinned npx"),
            skillspector_issue("RP1", "MEDIUM", file="a.md", line=4, explanation="unpinned npx"),
            skillspector_issue("LP3", "MEDIUM", file="b.sh", line=1, explanation="broad permission"),
            skillspector_issue("TM1", "HIGH", file="c.py", line=9, explanation="shell=True"),
            skillspector_issue("AR2", "HIGH", file="SKILL.md", line=69, explanation="x" * 300),
            skillspector_issue("OH1", "LOW", file="d.md", line=3, explanation="example"),
        ])
        code, data, err = self.run_cli("check", "owner/repo", "--skill", "clean")
        self.assertEqual(code, 10)
        lines = err.splitlines()
        summary = [l for l in lines if l.split(":")[0] in data["groups"]]
        self.assertEqual(summary, [
            "anti_refusal: 1 finding; top: skillspector.AR2 (HIGH) at SKILL.md:69: " + "x" * 160,
            "privilege: 2 findings; top: skillspector.TM1 (HIGH) at c.py:9: shell=True",
            "scanner_unmapped: 1 finding; top: skillspector.RP1 (MEDIUM) at a.md:2: unpinned npx (+1 more in this file)",
            "output_handling: 1 finding; top: skillspector.OH1 (LOW) at d.md:3: example",
        ])

    def test_block_overridable_prints_token_and_override_hint(self):
        from tests.helpers import skillspector_issue, skillspector_report
        self.publish("clean")
        self.scanner.report = skillspector_report([skillspector_issue("E2", "HIGH")])
        code, data, err = self.run_cli("check", "owner/repo", "--skill", "clean")
        self.assertEqual((code, data["overridable"], data["override_blockers"]), (20, True, []))
        lines = err.splitlines()
        self.assertIn(f"token: {data['token']}", lines)
        self.assertEqual(lines[-4:], [
            "installation is refused: BLOCK",
            OVERRIDE_LINE,
            "Override needs your review of 1 blocking and 0 other findings; read them all, then run:",
            f'skill-gate install owner/repo --skill clean --scope project --token {data["token"]} --override "<reason>"',
        ])

    def test_override_counts_blocking_and_other_findings(self):
        # G4h H5 (owner): the owner sees how much there is to read before the override command. Counts are the collapsed
        # findings: blocking ones (verdict.blocking) and the REVIEW ones (MEDIUM and up, or a review category).
        self.publish("clean")
        self.scanner.report = skillspector_report(
            [skillspector_issue("E2", "HIGH", file=f"f{n}.md") for n in range(3)] + [skillspector_issue("AS1", "HIGH")]
            + [skillspector_issue("LP3", "MEDIUM", file=f"g{n}.md") for n in range(2)] + [skillspector_issue("OH1", "LOW")])
        code, data, err = self.run_cli("check", "owner/repo", "--skill", "clean")
        self.assertEqual((code, data["overridable"]), (20, True))
        lines = err.splitlines()
        self.assertEqual(lines[-4:-1], ["installation is refused: BLOCK", OVERRIDE_LINE,
                                        "Override needs your review of 4 blocking and 2 other findings; read them all, then run:"])
        self.assertTrue(lines[-1].startswith("skill-gate install owner/repo --skill clean"))

    def test_block_not_overridable_lists_the_reasons_and_no_token(self):
        from tests.helpers import skillspector_issue, skillspector_report
        self.publish("clean")
        self.scanner.report = skillspector_report([skillspector_issue("YR1", "CRITICAL")] +
                                                  [skillspector_issue("AST8", "CRITICAL", line=n) for n in range(2, 8)] +
                                                  [skillspector_issue(f"YR{n}", "CRITICAL") for n in (2, 3, 4)])
        code, data, err = self.run_cli("check", "owner/repo", "--skill", "clean")
        self.assertEqual((code, data["token"], data["overridable"]), (20, None, False))
        self.assertEqual(len(data["override_blockers"]), 5)
        self.assertNotIn("token:", err)
        self.assertNotIn("skill-gate install", err)
        lines = err.splitlines()
        start = lines.index("installation is refused: BLOCK")
        self.assertEqual(lines[start + 1], "no override possible (5 findings cannot be overridden):")
        self.assertTrue(all(l.startswith("  not overridable: skillspector.") for l in lines[start + 2:start + 7]), lines)
        self.assertEqual(len(lines), start + 7)

    def test_block_not_overridable_shows_at_most_five_reasons(self):
        from tests.helpers import skillspector_issue, skillspector_report
        self.publish("clean")
        self.scanner.report = skillspector_report([skillspector_issue(f"YR{n}", "CRITICAL", file=f"f{n}.md") for n in (1, 2, 3, 4)] +
                                                  [skillspector_issue("AST8", "CRITICAL", file=f"g{n}.py") for n in range(3)])
        code, data, err = self.run_cli("check", "owner/repo", "--skill", "clean")
        lines = err.splitlines()
        start = lines.index("installation is refused: BLOCK")
        self.assertEqual(lines[start + 1], "no override possible (7 findings cannot be overridden):")
        self.assertEqual(lines[start + 7:], ["  +2 more"])

    def test_block_override_hint_carries_the_path(self):
        from tests.helpers import skillspector_issue, skillspector_report
        first = materialize("clean", self.tmp / "first", "clean")
        self.archives[SHA] = repo_tarball({"plugins/x/skills/clean": first})
        self.scanner.report = skillspector_report([skillspector_issue("E2", "HIGH")])
        code, data, err = self.run_cli("check", "owner/repo", "--skill", "clean", "--path", "plugins/x/skills/clean")
        self.assertEqual(err.splitlines()[-1], f"skill-gate install owner/repo --skill clean --path plugins/x/skills/clean "
                                               f'--scope project --token {data["token"]} --override "<reason>"')

    def test_review_needs_flag(self):
        self.publish("frontmatter-hooks")
        _, data, _ = self.run_cli("check", "owner/repo", "--skill", "frontmatter-hooks")
        args = ["install", "owner/repo", "--skill", "frontmatter-hooks", "--scope", "project", "--token", data["token"],
                "--project", str(self.project)]
        self.assertEqual(self.run_cli(*args)[0], 20)
        self.assertEqual(self.run_cli(*args, "--accept-review")[0], 0)

    def test_audit_problems_and_quiet(self):
        code, report, err = self.run_cli("audit", "--scope", "project", "--project", str(self.project), "--quiet")
        self.assertEqual((code, err), (0, ""))
        (self.project / ".claude/skills/manual").mkdir(parents=True)
        code, report, err = self.run_cli("audit", "--scope", "project", "--project", str(self.project), "--quiet")
        self.assertEqual(code, 1)
        self.assertEqual(report["problems"][0]["kind"], "untracked")
        self.assertIn("manual", err)

    def test_errors(self):
        self.assertEqual(self.run_cli("uninstall", "nope", "--scope", "project", "--project", str(self.project))[0], 30)
        # G4f: `try` (tests/test_try.py) and `radar` (tests/test_radar_run.py) exist now.

        def broken():
            raise PolicyError("invalid policy: test")
        code, _, err = self.run_cli("check", "owner/repo", "--skill", "clean", factory=broken)
        self.assertEqual(code, 30)
        self.assertIn("invalid policy", err)
        code, _, err = self.run_cli("check", "gitlab.com/o/r", "--skill", "clean")
        self.assertEqual(code, 30)

    def test_usage_errors(self):
        for argv in [[], ["check", "owner/repo"], ["install", "owner/repo", "--skill", "x", "--scope", "global", "--token", "t"],
                     ["install", "owner/repo", "--skill", "x", "--scope", "project"], ["check", "o/r", "--skill", "x", "--policy", "p"]]:
            with self.subTest(argv=argv):
                with self.assertRaises(SystemExit) as raised:
                    self.run_cli(*argv)
                self.assertEqual(raised.exception.code, 2)


class RealIoTest(unittest.TestCase):
    def test_download_only_codeload(self):
        for url in ["https://example.invalid/x.tar.gz", "http://codeload.github.com/o/r/tar.gz/x",
                    "https://codeload.github.com.example.invalid/o/r"]:
            with self.assertRaises(SourceError, msg=url):
                realio.download(url, 10)

    def test_ls_remote_hardened(self):
        seen = {}

        def fake_run(argv, **kwargs):
            seen.update(argv=argv, **kwargs)
            return subprocess.CompletedProcess(argv, 0, f"{SHA}\tHEAD\n", "")
        original = realio.subprocess.run
        realio.subprocess.run = fake_run
        try:
            self.assertEqual(realio.ls_remote("https://github.com/o/r.git"), f"{SHA}\tHEAD\n")
        finally:
            realio.subprocess.run = original
        self.assertEqual(seen["argv"], ["git", "ls-remote", "https://github.com/o/r.git"])
        env = seen["env"]
        self.assertEqual(env["GIT_TERMINAL_PROMPT"], "0")
        self.assertEqual(env["GIT_CONFIG_NOSYSTEM"], "1")
        self.assertEqual(env["GIT_CONFIG_GLOBAL"], "/dev/null")
        self.assertNotIn("GITHUB_TOKEN", env)
        self.assertLessEqual(seen["timeout"], 60)
        with self.assertRaises(SourceError):
            realio.ls_remote("https://gitlab.com/o/r.git")

    def test_scanner_runner_minimal_env(self):
        seen = {}

        def fake_run(argv, **kwargs):
            seen.update(kwargs)
            return subprocess.CompletedProcess(argv, 5, "out", "err")
        original = realio.subprocess.run
        realio.subprocess.run = fake_run
        try:
            self.assertEqual(realio.scanner_runner(["skillspector", "--version"], 30), (5, "out", "err"))
        finally:
            realio.subprocess.run = original
        allowed = {"PATH", "HOME", "LANG", "LC_ALL"}
        if sys.platform == "win32":
            allowed.update({"SYSTEMROOT", "TEMP", "TMP", "USERPROFILE", "PYTHONUTF8"})
        self.assertLessEqual(set(seen["env"]), allowed)
        self.assertEqual(seen["timeout"], 30)


class LauncherTest(unittest.TestCase):
    def test_launcher(self):
        launcher = REPO / "bin" / "skill-gate"
        self.assertEqual(launcher.read_text(encoding="utf-8").splitlines()[0], "#!/usr/bin/env -S python3.12 -I")
        python = Path.home() / ".local/bin/python3.12"
        result = subprocess.run([str(python) if python.exists() else sys.executable, "-I", str(launcher), "--help"],
                                capture_output=True, text=True, timeout=60, cwd="/")
        self.assertEqual(result.returncode, 0, result.stderr)
        for command in ["check", "install", "uninstall", "list", "audit"]:
            self.assertIn(command, result.stdout)


if __name__ == "__main__":
    unittest.main()


class AdoptCliTest(GateTestCase):
    """G4e adopt in the CLI: exit 0 on registration, 20 on refusal (JSON check result on stdout and the exact next
    command on stderr), 30 on errors; flags cannot be abbreviated."""

    def run_cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        code = cli.main(list(argv), runtime_factory=lambda: self.runtime(), stdout=out, stderr=err)
        text = out.getvalue()
        return code, (json.loads(text) if text.strip() else None), err.getvalue()

    def place(self, fixture):
        root = self.project / ".claude" / "skills"
        root.mkdir(parents=True, exist_ok=True)
        return materialize(fixture, root)

    def test_pass_registers(self):
        folder = self.place("clean")
        code, record, err = self.run_cli("adopt", str(folder), "--project", str(self.project))
        self.assertEqual((code, record["name"], record["source"]), (0, "clean", f"local:{folder}"))
        self.assertIn(f"adopted clean (PASS) at {folder}", err)

    def test_review_is_refused_with_the_next_command(self):
        folder = self.place("frontmatter-hooks")
        code, data, err = self.run_cli("adopt", str(folder), "--project", str(self.project))
        self.assertEqual((code, data["verdict"]), (20, "REVIEW"))
        self.assertTrue(data["token"].startswith("sg1-"))
        self.assertEqual(data["source"], f"local:{folder}")
        self.assertIn("verdict: REVIEW", err)
        hint = f"skill-gate adopt {folder} --project {self.project} --token {data['token']} --accept-review"
        self.assertIn(hint, err)
        self.assertFalse((self.project / "skill-gate.lock.json").exists())
        code, record, err = self.run_cli("adopt", str(folder), "--project", str(self.project), "--token", data["token"],
                                         "--accept-review")
        self.assertEqual((code, record["verdict"], record["accept_review"]), (0, "REVIEW", True))

    def test_overridable_block_prints_the_override_command(self):
        folder = self.place("clean")
        self.scanner.report = skillspector_report([skillspector_issue("E2", "HIGH")])
        code, data, err = self.run_cli("adopt", str(folder), "--project", str(self.project))
        self.assertEqual((code, data["verdict"], data["overridable"]), (20, "BLOCK", True))
        self.assertIn(f"skill-gate adopt {folder} --project {self.project} --token {data['token']} --override \"<reason>\"", err)
        self.assertIn(OVERRIDE_LINE + "\nOverride needs your review of 1 blocking and 0 other findings; read them all, then run:\n"
                      f"skill-gate adopt {folder}", err)
        code, record, err = self.run_cli("adopt", str(folder), "--project", str(self.project), "--token", data["token"],
                                         "--override", "docs example, reviewed by the owner")
        self.assertEqual((code, record["override"]["rules"]), (0, ["skillspector.E2"]))
        self.assertIn("owner override", err)

    def test_block_without_override_shows_reasons_and_no_token(self):
        folder = self.place("injection")
        code, data, err = self.run_cli("adopt", str(folder), "--project", str(self.project))
        self.assertEqual((code, data["verdict"], data["token"]), (20, "BLOCK", None))
        self.assertIn("no override possible", err)
        self.assertNotIn("--token", err)

    def test_errors_exit_30(self):
        outside = materialize("clean", self.tmp / "elsewhere")
        code, data, err = self.run_cli("adopt", str(outside), "--project", str(self.project))
        self.assertEqual((code, data), (30, None))
        self.assertIn(".claude/skills", err)

    def test_flags_cannot_be_abbreviated(self):
        folder = self.place("clean")
        for flag in ("--overr", "--tok", "--accept"):
            with self.subTest(flag=flag):
                with self.assertRaises(SystemExit) as caught:
                    self.run_cli("adopt", str(folder), flag, "x")
                self.assertEqual(caught.exception.code, 2)


class AdoptHintQuotingTest(AdoptCliTest):
    """G4f F0: the printed adopt commands are shell-quoted, so a path with a space parses back to the same argv."""

    def hint_argv(self, err):
        import shlex
        lines = [line for line in err.splitlines() if line.startswith("skill-gate adopt ")]
        self.assertEqual(len(lines), 1, err)
        return shlex.split(lines[0])

    def spaced_project(self):
        self.project = self.tmp / "my project's dir"
        self.project.mkdir()

    def test_review_hint_parses_back(self):
        self.spaced_project()
        folder = self.place("frontmatter-hooks")
        code, data, err = self.run_cli("adopt", str(folder), "--project", str(self.project))
        self.assertEqual(code, 20)
        self.assertEqual(self.hint_argv(err), ["skill-gate", "adopt", str(folder), "--project", str(self.project),
                                               "--token", data["token"], "--accept-review"])

    def test_override_hint_parses_back(self):
        self.spaced_project()
        folder = self.place("clean")
        self.scanner.report = skillspector_report([skillspector_issue("E2", "HIGH")])
        code, data, err = self.run_cli("adopt", str(folder), "--project", str(self.project))
        self.assertEqual(code, 20)
        self.assertEqual(self.hint_argv(err), ["skill-gate", "adopt", str(folder), "--project", str(self.project),
                                               "--token", data["token"], "--override", "<reason>"])


class UninstallAdoptedCliTest(AdoptCliTest):
    def test_uninstall_says_where_the_folder_went(self):
        folder = self.place("clean")
        self.run_cli("adopt", str(folder), "--project", str(self.project))
        code, data, err = self.run_cli("uninstall", "clean", "--scope", "project", "--project", str(self.project))
        self.assertEqual(code, 0)
        self.assertTrue(data["moved_to"].startswith(str(self.paths.backups)))
        self.assertIn(f"the folder was moved to {data['moved_to']} (not deleted)", err)

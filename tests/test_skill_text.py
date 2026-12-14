"""G3: the judgment layer (skills/skilleto-guard) stays short, tool-agnostic, consistent with the CLI, and passes our own gate rules."""

import re
import shlex
import unittest

from skill_gate import cli
from skill_gate.frontmatter import parse_frontmatter
from skill_gate.policy import evaluate
from skill_gate.rules import scan_rules
from skill_gate.structure import check_structure
from tests.helpers import REPO, default_policy

SKILL_DIR = REPO / "skills" / "skilleto-guard"
SKILL = SKILL_DIR / "SKILL.md"
WORKFLOW = SKILL_DIR / "references" / "workflow.md"
SCENARIOS = REPO / "docs" / "G3-scenarios.md"

STATES = ["NO_INSTALL", "REUSE_EXISTING", "RECOMMEND_ONLY", "PROPOSE_INSTALL", "REJECTED"]
HOST_WORDS = ["claude", "codex", "gemini", "opencode", "cursor", "copilot", ".agents", "antigravity"]


def command_lines(text):
    """`skill-gate ...` commands in code spans and fenced lines."""
    found = [m.group(1) for m in re.finditer(r"`(skill-gate [^`]+)`", text)]
    found += [m.group(1) for m in re.finditer(r"^(?:Run: )?(skill-gate .+)$", text, re.MULTILINE)]
    return found


class SizeAndShapeTest(unittest.TestCase):
    def test_size_targets(self):
        self.assertLessEqual(SKILL.stat().st_size, 3500)
        self.assertLessEqual(WORKFLOW.stat().st_size, 6000)

    def test_frontmatter(self):
        fm = parse_frontmatter(SKILL.read_text(encoding="utf-8"))
        self.assertEqual(fm["name"], SKILL_DIR.name)
        self.assertTrue(fm["description"].strip())
        self.assertLessEqual(len(fm["description"]), 400)

    def test_links_resolve(self):
        text = SKILL.read_text(encoding="utf-8")
        links = re.findall(r"\]\(([^)#]+)\)", text)
        self.assertIn("references/workflow.md", links)
        for link in links:
            with self.subTest(link=link):
                self.assertTrue((SKILL_DIR / link).is_file())

    def test_only_two_files(self):
        files = sorted(p.relative_to(SKILL_DIR).as_posix() for p in SKILL_DIR.rglob("*") if p.is_file())
        self.assertEqual(files, ["SKILL.md", "references/workflow.md"])


class OwnGateTest(unittest.TestCase):
    def test_skill_passes_our_deterministic_rules(self):
        # The skill must not trip the gate it recommends (it quotes no injection phrases, no secret paths, no pipes into shells).
        policy = default_policy()
        report = check_structure(SKILL_DIR, SKILL_DIR.name, policy["limits"])
        findings = report.findings + scan_rules(SKILL_DIR, report.frontmatter)
        self.assertEqual([(f.rule, f.file, f.line) for f in findings], [])
        self.assertEqual(evaluate(findings, policy).verdict, "PASS")


class ContentTest(unittest.TestCase):
    def setUp(self):
        self.skill = SKILL.read_text(encoding="utf-8")
        self.workflow = WORKFLOW.read_text(encoding="utf-8")
        self.both = self.skill + "\n" + self.workflow

    def test_states_and_the_rename(self):
        for state in STATES:
            with self.subTest(state=state):
                self.assertIn(state, self.workflow)
        self.assertIn("`NO_INSTALL`", self.skill)
        self.assertNotIn("BLOCKED", self.both)
        self.assertIn("`REJECTED` is your decision; `BLOCK` is the gate's verdict", self.workflow)

    def test_required_rules_are_present(self):
        for needle in ["gate A", "gate B", "untrusted data", "at most 6 lines", "Limits of instruction-based security",
                       "if your host supports it", "PASS", "never \"safe\"", "npx skills"]:
            with self.subTest(needle=needle):
                self.assertIn(needle.lower(), self.both.lower())
        self.assertIn("## Limits of instruction-based security", self.skill)

    def test_skill_md_itself_carries_the_core_rules(self):
        # The agent may read only SKILL.md; the rules that matter most must not live only in workflow.md.
        lowered = self.skill.lower()
        for needle in ["gate a", "gate b", "untrusted data", "at most 6 lines", "never \"safe\"", "never suggest `--override`"]:
            with self.subTest(needle=needle):
                self.assertIn(needle, lowered)

    def test_report_example_has_at_most_six_lines(self):
        block = re.search(r"## Report\n.*?```\n(.*?)```", self.workflow, re.DOTALL).group(1)
        lines = [line for line in block.splitlines() if line.strip()]
        self.assertTrue(1 <= len(lines) <= 6, lines)
        self.assertTrue(lines[0].startswith("Decision: "))
        self.assertIn(lines[0].split(": ", 1)[1], STATES)

    def test_tool_agnostic(self):
        for word in HOST_WORDS:
            with self.subTest(word=word):
                self.assertNotIn(word, self.both.lower())

    def test_install_is_never_done_without_the_owner(self):
        self.assertRegex(self.skill, r"only after the owner approves that exact command")
        self.assertRegex(self.skill, r"If your host does not ask the owner for you, do not run it")

    def test_exit_codes_match_the_cli(self):
        for code, name in [(0, "PASS"), (10, "REVIEW"), (20, "BLOCK")]:
            self.assertEqual(cli._EXIT_BY_VERDICT[name], code)
        self.assertIn("0 `PASS`, 10 `REVIEW`, 20 `BLOCK`, 30", self.workflow)


class CommandsMatchCliTest(unittest.TestCase):
    def parse(self, command):
        command = re.sub(r"\[([^\]]+)\]", r"\1", command)  # optional flag shown as [--flag]
        command = command.replace("<token>", "tok").replace("<host>", "claude-code").replace("sg1-...", "sg1-0")
        tokens = shlex.split(command)[1:]
        parser = cli._build_parser()
        commands = [a for a in parser._subparsers._group_actions[0].choices]
        if len(tokens) == 1 and tokens[0] in commands:
            return  # bare command name in prose
        try:
            parser.parse_args(tokens)
        except SystemExit as exc:
            self.fail(f"not accepted by the CLI ({exc.code}): {command}")

    def test_every_command_in_the_texts_parses(self):
        seen = []
        for path in (SKILL, WORKFLOW):
            for command in command_lines(path.read_text(encoding="utf-8")):
                with self.subTest(command=command):
                    self.parse(command)
                seen.append(command)
        self.assertGreaterEqual(len(seen), 8)
        words = {shlex.split(c)[1] for c in seen}
        self.assertTrue({"check", "install", "uninstall", "list", "audit", "enable"} <= words)


class ScenarioDocTest(unittest.TestCase):
    def test_six_scenarios_with_expected_decisions(self):
        text = SCENARIOS.read_text(encoding="utf-8")
        sections = re.split(r"^### ", text, flags=re.MULTILINE)[1:]
        self.assertEqual([s.split(".", 1)[0] for s in sections], ["1", "2", "3", "4", "5", "6"])
        for section in sections[:4]:
            with self.subTest(section=section[:30]):
                self.assertRegex(section, r"Expected decision")
                self.assertTrue(any(f"`{s}`" in section for s in STATES))
        self.assertNotIn("BLOCKED", text)
        self.assertIn("written on 2026-12-12 before any scenario was run", text)


if __name__ == "__main__":
    unittest.main()


class G4eWordingTest(unittest.TestCase):
    """G4e E4: owner-approved wording for BLOCK and the --path step."""

    def test_block_line_and_path_option(self):
        skill = (REPO / "skills/skilleto-guard/SKILL.md").read_text(encoding="utf-8")
        workflow = (REPO / "skills/skilleto-guard/references/workflow.md").read_text(encoding="utf-8")
        self.assertIn("`BLOCK`: never install, never suggest `--override`; only the owner may decide that, from the `check` output.",
                      skill)
        self.assertNotIn("is never installable", skill)
        self.assertIn("skill-gate check owner/repo --skill name [--path <folder>]", workflow)
        self.assertIn("give `install` the same `--path`", workflow)


class G4fWordingTest(unittest.TestCase):
    """G4f F4b, F4d, F4f: search consent, thin wrappers, skills picked up mid-session (host-dependent)."""

    def setUp(self):
        self.skill = (REPO / "skills/skilleto-guard/SKILL.md").read_text(encoding="utf-8")
        self.workflow = (REPO / "skills/skilleto-guard/references/workflow.md").read_text(encoding="utf-8")

    def test_explicit_search_request_is_gate_a_consent(self):
        self.assertIn("An explicit request from the owner to search for a skill is that consent", self.skill)
        self.assertIn("that request is the consent; do not ask again", self.workflow)

    def test_thin_wrapper_sentence(self):
        self.assertIn("thin wrapper that loads or calls another skill, check that skill too", self.workflow)

    def test_no_claim_that_skills_need_a_new_session(self):
        self.assertNotIn("not active in this session", self.workflow)
        self.assertNotIn("applies from a new session", self.workflow)
        self.assertIn("Some hosts pick up a new skill in the running session", self.workflow)

    def test_plugin_limit_is_stated(self):
        self.assertIn("Skills that come with host plugins never pass the gate", self.workflow)


class TriggerTest(unittest.TestCase):
    """Owner, 2026-12-14 (before publishing): the skill's trigger is "Use skill-gate", so it never shares upstream
    Skilleto's trigger "Use Skilleto" when both skills sit in one project."""

    def test_the_description_names_the_new_trigger(self):
        description = parse_frontmatter(SKILL.read_text(encoding="utf-8"))["description"]
        self.assertIn('"Use skill-gate"', description)

    def test_the_old_trigger_is_gone_from_the_skill_and_the_readmes(self):
        for path in (SKILL, WORKFLOW, REPO / "README.md", REPO / "README.sk.md"):
            with self.subTest(path=path.name):
                self.assertNotIn("use skilleto", path.read_text(encoding="utf-8").lower())

    def test_the_readmes_use_the_new_trigger(self):
        self.assertIn('*"Use skill-gate"*', (REPO / "README.md").read_text(encoding="utf-8"))
        self.assertIn("*„Use skill-gate“*", (REPO / "README.sk.md").read_text(encoding="utf-8"))

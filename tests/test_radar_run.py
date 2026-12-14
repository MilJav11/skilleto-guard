"""G4f F3c: radar digest rendering, escaping, the run (budgets, order, seen) and the CLI. Spec and tests by Claude.

Real `gate.check` with the fake download and FakeScanner of tests/test_gate.py; a fake GitHub API (tests/test_radar_discover.py).
No test touches the network.
"""

import io
import json
import re
import shlex
from unittest import mock

from skill_gate import cli, realio
from skill_gate.gate import make_token
from skill_gate.model import GateError, SourceError
from skill_gate.radar import load_seen, read_description, run_radar, save_seen, untrusted
from skill_gate.state import save_lock
from tests.helpers import SHA, SHA2, materialize, repo_tarball, skill_md, skillspector_issue, skillspector_report, write_tree
from tests.test_gate import GateTestCase
from tests.test_radar_discover import OLD, FakeGithub, reply

DAY = "2026-12-12"        # tests.helpers.fixed_now()
ALLOWED_HEADING = re.compile(r"^(# skill-gate radar \d{4}-\d{2}-\d{2}|## (Updates|New skills|Not checked|Repositories|Budget)"
                             r"|### \d+\. `[a-z0-9-]+` - (PASS|REVIEW|BLOCK|CHECK FAILED))( .*)?$")
CODE_SPAN = re.compile(r"`[^`\n]*`")


class UntrustedTest(GateTestCase):
    def test_result_is_one_code_span_on_one_line(self):
        hostile = [
            "[click](http://evil.example/x) <img src=x onerror=alert(1)> `tick` **bold**",
            "line one\nline two\r\n# Heading\n- list\n```\nfence\n```",
            "\x1b[31mred\x1b[0m \x07bell \x00nul ‮RTL‬ ​zero \U000e0041tag private  nbsp\ttab",
            "https://evil.example/path www.evil.example @someone",
            "",
            " \n\t ",
        ]
        for text in hostile:
            with self.subTest(text=text):
                out = untrusted(text, 200)
                self.assertRegex(out, r"^`[^`\n]*`$")
                inner = out[1:-1]
                self.assertTrue(all(ch.isprintable() for ch in inner), repr(inner))
                self.assertNotIn("  ", inner)

    def test_exact_cleaning(self):
        self.assertEqual(untrusted("a\n\n b\t c", 50), "`a b c`")
        self.assertEqual(untrusted("it`s", 50), "`it's`")
        self.assertEqual(untrusted("a\x1b[31mb", 50), "`a [31mb`")
        self.assertEqual(untrusted("", 50), "`(empty)`")
        self.assertEqual(untrusted("   ", 50), "`(empty)`")
        self.assertEqual(untrusted(None, 50), "`None`")

    def test_length_cap(self):
        self.assertEqual(untrusted("x" * 10, 10), "`" + "x" * 10 + "`")
        self.assertEqual(untrusted("x" * 11, 10), "`" + "x" * 10 + "...`")


class ReadDescriptionTest(GateTestCase):
    def folder(self, text, name="s"):
        return write_tree(self.tmp / "q" / name, {"SKILL.md": text})

    def test_reads_a_plain_description(self):
        self.assertEqual(read_description(self.folder(skill_md("s", description="Does a thing."))), "Does a thing.")

    def test_everything_unusable_is_none(self):
        self.assertIsNone(read_description(self.tmp / "absent"))
        self.assertIsNone(read_description(self.folder("no frontmatter here")))
        self.assertIsNone(read_description(self.folder("---\nname: s\n---\n", "nodesc")))
        self.assertIsNone(read_description(self.folder("---\nname: s\ndescription:   \n---\n", "blank")))
        write_tree(self.tmp / "q" / "bad", {"SKILL.md": b"---\nname: s\ndescription: \xff\xfe\n---\n"})
        self.assertIsNone(read_description(self.tmp / "q" / "bad"))
        self.assertIsNone(read_description(self.folder(skill_md("big", description="x" * 70000), "big")))

    def test_symlinks_are_never_followed(self):
        real = self.folder(skill_md("real", description="secret description"), "real")
        linked_file = self.tmp / "q" / "linked-file"
        linked_file.mkdir()
        (linked_file / "SKILL.md").symlink_to(real / "SKILL.md")
        self.assertIsNone(read_description(linked_file))
        linked_dir = self.tmp / "q" / "linked-dir"
        linked_dir.symlink_to(real, target_is_directory=True)
        self.assertIsNone(read_description(linked_dir))
        self.assertEqual(read_description(real), "secret description")


class RadarCase(GateTestCase):
    def setUp(self):
        super().setUp()
        self.paths.home.mkdir(parents=True, exist_ok=True)
        self.gh = FakeGithub()
        self.sources = self.tmp / "radar" / "sources.json"
        self.seen = self.tmp / "radar" / "seen.json"
        self.out = self.tmp / "reports"
        self.write_sources()

    def write_sources(self, repos=("owner/repo",), **extra):
        data = {"version": 1, "repos": list(repos)}
        data.update(extra)
        self.sources.parent.mkdir(parents=True, exist_ok=True)
        self.sources.write_text(json.dumps(data), encoding="utf-8")

    def publish_many(self, *fixtures, repo="owner/repo", sha=SHA):
        """Put fixtures into one fake archive at skills/<fixture> and announce them in the fake GitHub tree."""
        sources = {f"skills/{name}": materialize(name, self.tmp / "published", name) for name in fixtures}
        self.archives[sha] = repo_tarball(sources)
        self.gh.add(repo, paths=[f"skills/{name}/SKILL.md" for name in fixtures], sha=sha)

    def run_it(self, **kwargs):
        return run_radar(self.runtime(), self.gh, self.project, self.sources, self.seen, self.out, **kwargs)

    def digest(self, path):
        return path.read_text(encoding="utf-8")

    def card(self, text, name):
        """The text of one card: from its heading to the next heading of level 1 to 3."""
        lines = text.splitlines()
        start = next(i for i, line in enumerate(lines) if line.startswith("### ") and f"`{name}`" in line)
        end = next((i for i in range(start + 1, len(lines)) if lines[i].startswith("#")), len(lines))
        return "\n".join(lines[start:end])

    def commands(self, card_text):
        blocks = re.findall(r"```bash\n(.*?)\n```", card_text, re.S)
        for block in blocks:
            self.assertEqual(len(block.splitlines()), 1, "one command per code block")
        return [shlex.split(block) for block in blocks]


class RunTest(RadarCase):
    def test_cards_verdicts_commands_and_the_digest_file(self):
        self.publish_many("clean", "frontmatter-hooks", "injection")
        path, result = self.run_it()
        self.assertEqual(path, self.out / f"radar-{DAY}.md")
        text = self.digest(path)
        self.assertTrue(text.startswith(f"# skill-gate radar {DAY}\n"))
        self.assertEqual(len(result.cards), 3)
        for line in text.splitlines():
            if line.startswith("#"):
                self.assertRegex(line, ALLOWED_HEADING)

        clean = self.card(text, "clean")
        self.assertIn("PASS", clean.splitlines()[0])
        token = make_token("clean", SHA, result.cards[0].result.tree_hash)
        src = f"owner/repo@{SHA}"
        self.assertEqual(self.commands(clean), [
            ["skill-gate", "check", src, "--skill", "clean", "--path", "skills/clean"],
            ["skill-gate", "try", src, "--skill", "clean", "--path", "skills/clean"],
            ["skill-gate", "install", src, "--skill", "clean", "--path", "skills/clean", "--scope", "project", "--token", token],
        ])
        self.assertIn(f"`{src}`", clean)

        review = self.card(text, "frontmatter-hooks")
        self.assertIn("REVIEW", review.splitlines()[0])
        cmds = self.commands(review)
        self.assertEqual([c[1] for c in cmds], ["check", "try", "install"])
        self.assertIn("--accept-review", cmds[1])
        self.assertIn("--accept-review", cmds[2])
        self.assertNotIn("--accept-review", cmds[0])

    def test_block_card_has_only_the_check_command_and_no_way_to_install(self):
        self.publish_many("injection")
        path, result = self.run_it()
        card = self.card(self.digest(path), "injection")
        self.assertIn("BLOCK", card.splitlines()[0])
        self.assertEqual([c[1] for c in self.commands(card)], ["check"])
        for forbidden in ("skill-gate install", "skill-gate try", "--token", "--override", "--accept-review",
                          result.cards[0].result.token, "sg1-"):
            self.assertNotIn(forbidden, card)
        self.assertRegex(card, r"(?m)^- Top findings:")

    def test_top_findings_are_at_most_three_groups_most_severe_first(self):
        self.publish_many("injection")
        path, result = self.run_it()
        card = self.card(self.digest(path), "injection")
        lines = [line for line in card.splitlines() if re.match(r"^  - ", line)]
        groups = list(result.cards[0].result.verdict.groups)
        self.assertEqual(len(lines), min(3, len(groups)))
        for line, category in zip(lines, groups):
            self.assertIn(category, line)

    def test_more_than_three_finding_groups_show_only_the_three_most_severe(self):
        self.publish_many("clean")
        self.scanner.report = skillspector_report([
            skillspector_issue("LP3", "MEDIUM"), skillspector_issue("E1", "MEDIUM"), skillspector_issue("YR4", "HIGH"),
            skillspector_issue("P1", "HIGH"), skillspector_issue("PE3", "HIGH")])
        path, result = self.run_it()
        groups = list(result.cards[0].result.verdict.groups)
        self.assertEqual(len(groups), 5)
        card = self.card(self.digest(path), "clean")
        lines = [line for line in card.splitlines() if line.startswith("  - ")]
        self.assertEqual(len(lines), 3)
        for category in groups[:3]:
            self.assertEqual(sum(category in line for line in lines), 1)
        for category in groups[3:]:
            self.assertFalse(any(category in line for line in lines))
        self.assertEqual({"privilege", "exfiltration"}, set(groups[3:]))

    def test_seen_gets_every_shown_new_pick_and_keeps_old_entries(self):
        self.publish_many("clean", "injection")
        save_seen(self.seen, {("old/repo", "old-skill"): SHA2})
        self.run_it()
        self.assertEqual(load_seen(self.seen), {("old/repo", "old-skill"): SHA2, ("owner/repo", "clean"): SHA,
                                                ("owner/repo", "injection"): SHA})

    def test_seen_skills_are_not_shown_again_and_a_second_run_writes_a_second_digest(self):
        self.publish_many("clean")
        first, _ = self.run_it()
        first_text = self.digest(first)
        second, result = self.run_it()
        self.assertEqual(second, self.out / f"radar-{DAY}-2.md")
        self.assertEqual(self.digest(first), first_text)
        self.assertEqual(result.cards, [])
        self.assertIn("No new or updated skills", self.digest(second))
        third, _ = self.run_it()
        self.assertEqual(third, self.out / f"radar-{DAY}-3.md")

    def test_installed_skills_are_not_offered_as_new(self):
        self.publish_many("clean", "noisy-legit")
        write_tree(self.project / ".claude" / "skills" / "clean", {"SKILL.md": skill_md("clean")})
        _, result = self.run_it()
        self.assertEqual([c.candidate.name for c in result.cards], ["noisy-legit"])

    def test_max_picks_limits_new_cards(self):
        self.publish_many("clean", "noisy-legit", "injection")
        self.write_sources(max_picks=2)
        _, result = self.run_it()
        self.assertEqual([c.candidate.name for c in result.cards], ["clean", "injection"])

    def test_check_budget_stops_the_checks_and_the_digest_says_what_was_not_checked(self):
        self.publish_many("clean", "frontmatter-hooks", "injection")
        self.write_sources(budget={"max_checks": 2})
        path, result = self.run_it()
        text = self.digest(path)
        self.assertEqual(len(result.cards), 2)
        self.assertEqual(len(self.downloads), 2)
        self.assertEqual([c.name for c in result.unchecked], ["injection"])
        self.assertIn("## Not checked", text)
        not_checked = text.split("## Not checked", 1)[1].split("\n## ", 1)[0]
        self.assertIn("`injection`", not_checked)
        self.assertIn("2 of 2", text)
        self.assertEqual(sorted(load_seen(self.seen)), [("owner/repo", "clean"), ("owner/repo", "frontmatter-hooks")])

    # ---- G4g G1: rotation across repos over consecutive runs ----

    def two_repos(self, **sources):
        self.publish_many("clean", "noisy-legit", repo="a/one", sha=SHA)
        self.publish_many("frontmatter-hooks", "injection", repo="b/two", sha=SHA2)
        self.write_sources(repos=("a/one", "b/two"), **sources)

    def shown(self, result):
        return [(c.candidate.repo, c.candidate.name) for c in result.cards]

    def test_consecutive_runs_rotate_over_repos_and_never_repeat_a_pick(self):
        self.two_repos(max_picks=2)
        _, first = self.run_it()
        _, second = self.run_it()
        _, third = self.run_it()
        self.assertEqual(self.shown(first), [("a/one", "clean"), ("b/two", "frontmatter-hooks")])
        self.assertEqual(self.shown(second), [("a/one", "noisy-legit"), ("b/two", "injection")])
        self.assertEqual(self.shown(third), [])
        self.assertEqual(first.unchecked + second.unchecked + third.unchecked, [])
        self.assertEqual(sorted(load_seen(self.seen)), [("a/one", "clean"), ("a/one", "noisy-legit"),
                                                        ("b/two", "frontmatter-hooks"), ("b/two", "injection")])

    def test_a_pick_left_unchecked_by_max_checks_comes_back_first_next_run(self):
        self.two_repos(max_picks=3, budget={"max_checks": 2})
        _, first = self.run_it()
        self.assertEqual(self.shown(first), [("a/one", "clean"), ("b/two", "frontmatter-hooks")])
        self.assertEqual([(c.repo, c.name) for c in first.unchecked], [("a/one", "noisy-legit")])
        self.assertNotIn(("a/one", "noisy-legit"), load_seen(self.seen))
        _, second = self.run_it()
        self.assertEqual(self.shown(second), [("a/one", "noisy-legit"), ("b/two", "injection")])
        self.assertEqual(second.unchecked, [])
        self.assertEqual(len(load_seen(self.seen)), 4)

    def entry(self, name, sha=OLD, scope="project"):
        return {"name": name, "skill_name": name, "source": "github.com/owner/repo", "sha": sha, "skill_path": f"skills/{name}",
                "scope": scope, "path": str(self.project / ".claude" / "skills" / name), "tree_hash": "0" * 64,
                "verdict": "PASS", "installed_at": "2026-01-01T00:00:00Z"}

    def test_updates_are_checked_first_and_get_the_re_check_wording(self):
        self.publish_many("clean", "noisy-legit")
        save_lock(self.paths.lock_file("project", self.project), {"version": 1, "skills": {"noisy-legit": self.entry("noisy-legit")}})
        self.write_sources(budget={"max_checks": 1})
        path, result = self.run_it()
        text = self.digest(path)
        self.assertEqual([(c.candidate.kind, c.candidate.name) for c in result.cards], [("update", "noisy-legit")])
        self.assertEqual([c.name for c in result.unchecked], ["clean"])
        self.assertIn("## Updates", text)
        self.assertNotIn("## New skills", text)
        card = self.card(text, "noisy-legit")
        self.assertIn("moved on", card)
        self.assertIn(OLD[:12], card)
        self.assertIn(SHA[:12], card)
        for cmd in self.commands(card):
            self.assertIn(f"owner/repo@{SHA}", cmd)
        install = [c for c in self.commands(card) if c[1] == "install"]
        self.assertEqual(install[0][install[0].index("--scope") + 1], "project")
        self.assertEqual(load_seen(self.seen), {})

    def test_an_update_in_the_user_scope_installs_with_the_user_scope(self):
        self.publish_many("clean")
        save_lock(self.paths.lock_file("user", self.project), {"version": 1, "skills": {"clean": self.entry("clean", scope="user")}})
        path, _ = self.run_it()
        install = [c for c in self.commands(self.card(self.digest(path), "clean")) if c[1] == "install"]
        self.assertEqual(install[0][install[0].index("--scope") + 1], "user")

    def test_a_check_that_fails_becomes_a_failed_card_and_is_not_marked_seen(self):
        self.publish_many("clean", "noisy-legit")

        def check_fn(source, name, rt, path=None):
            if name == "clean":
                raise SourceError("download is broken")
            from skill_gate.gate import check
            return check(source, name, rt, path=path)

        path, result = self.run_it(check_fn=check_fn)
        text = self.digest(path)
        card = self.card(text, "clean")
        self.assertIn("CHECK FAILED", card.splitlines()[0])
        self.assertIn("download is broken", card)
        self.assertEqual([c[1] for c in self.commands(card)], ["check"])
        self.assertEqual(len(result.cards), 2)
        self.assertEqual(sorted(load_seen(self.seen)), [("owner/repo", "noisy-legit")])

    def test_api_budget_and_rate_limit_are_reported(self):
        self.publish_many("clean")
        self.write_sources(budget={"max_api_calls": 2})
        path, result = self.run_it()
        text = self.digest(path)
        budget = text.split("## Budget", 1)[1]
        self.assertIn("API calls: 2 of 2", budget)
        self.assertIn("Stopped early", budget)
        self.assertIn("budget", budget)
        self.assertEqual(result.cards, [])
        self.assertFalse(self.seen.exists())
        repos = text.split("## Repositories", 1)[1].split("\n## ", 1)[0]
        self.assertIn("`owner/repo`", repos)

    def test_budget_section_lists_calls_rate_limit_and_checks(self):
        self.publish_many("clean")
        path, _ = self.run_it()
        budget = self.digest(path).split("## Budget", 1)[1]
        self.assertIn("API calls: 3 of 20", budget)
        self.assertIn("Rate limit remaining: 47", budget)
        self.assertIn("Checks: 1 of 5", budget)
        self.assertIn("Stopped early: none", budget)

    def test_a_truncated_repo_is_reported_as_incomplete(self):
        self.publish_many("clean")
        self.gh.repos["owner/repo"]["truncated"] = True
        path, result = self.run_it()
        text = self.digest(path)
        repos = text.split("## Repositories", 1)[1].split("\n## ", 1)[0]
        self.assertIn("incomplete", repos)
        self.assertEqual(result.cards, [])

    def test_hostile_text_cannot_inject_markdown_html_or_terminal_codes(self):
        hostile = ("<img src=x onerror=alert(1)> [pwn](http://evil.example/x) \x1b[31m‮ `tick` https://evil.example @mention")
        block = "|\n  first line\n  # Injected Heading\n  - [a](http://evil.example)\n  ```\n  <script>x()</script>"
        write_tree(self.tmp / "published" / "evil-one", {"SKILL.md": skill_md("evil-one", description=hostile)})
        write_tree(self.tmp / "published" / "evil-two", {"SKILL.md": skill_md("evil-two", description=block)})
        self.archives[SHA] = repo_tarball({"skills/evil-one": self.tmp / "published" / "evil-one",
                                           "skills/evil-two": self.tmp / "published" / "evil-two"})
        self.gh.add("owner/repo", paths=["skills/evil-one/SKILL.md", "skills/evil-two/SKILL.md"])
        path, _ = self.run_it()
        text = self.digest(path)
        in_fence = False
        for line in text.splitlines():
            if line.startswith("```"):
                in_fence = not in_fence
                continue
            if in_fence:
                self.assertTrue(line.startswith("skill-gate "), line)
                continue
            if line.startswith("#"):
                self.assertRegex(line, ALLOWED_HEADING)
            outside = CODE_SPAN.sub("", line)
            for needle in ("<", ">", "](", "http", "@", "\x1b", "\u202e"):
                self.assertNotIn(needle, outside, line)
        self.assertFalse(in_fence)
        self.assertTrue(all(ch.isprintable() or ch == "\n" for ch in text))
        claim = [line for line in text.splitlines() if "claim" in line.lower() and "evil.example" in line]
        self.assertTrue(claim)
        for line in claim:
            self.assertRegex(line, r"`[^`\n]*`$")

    def test_description_is_labelled_as_the_authors_claim_and_capped(self):
        write_tree(self.tmp / "published" / "wordy", {"SKILL.md": skill_md("wordy", description="word " * 200)})
        self.archives[SHA] = repo_tarball({"skills/wordy": self.tmp / "published" / "wordy"})
        self.gh.add("owner/repo", paths=["skills/wordy/SKILL.md"])
        path, _ = self.run_it()
        line = next(l for l in self.card(self.digest(path), "wordy").splitlines() if "claim" in l.lower())
        self.assertIn("not verified", line)
        self.assertLessEqual(len(line), 400)
        self.assertTrue(line.endswith("...`"))

    def test_no_network_when_the_config_or_the_seen_file_is_invalid(self):
        self.publish_many("clean")
        self.sources.write_text("{nope", encoding="utf-8")
        with self.assertRaises(GateError):
            self.run_it()
        self.write_sources()
        self.seen.write_text("[]", encoding="utf-8")
        with self.assertRaises(GateError):
            self.run_it()
        self.assertEqual(self.gh.calls, [])
        self.assertFalse(self.out.exists())

    def test_an_existing_digest_is_never_overwritten_even_through_a_symlink(self):
        self.publish_many("clean")
        self.out.mkdir()
        victim = self.tmp / "victim.txt"
        victim.write_text("keep", encoding="utf-8")
        (self.out / f"radar-{DAY}.md").symlink_to(victim)
        path, _ = self.run_it()
        self.assertEqual(victim.read_text(encoding="utf-8"), "keep")
        self.assertEqual(path, self.out / f"radar-{DAY}-2.md")

    def test_a_symlinked_output_folder_is_refused(self):
        self.publish_many("clean")
        real = self.tmp / "elsewhere"
        real.mkdir()
        self.out.symlink_to(real)
        with self.assertRaises(GateError):
            self.run_it()
        self.assertEqual(list(real.iterdir()), [])
        self.assertFalse(self.seen.exists())

    def test_radar_never_installs_or_writes_skill_folders(self):
        self.publish_many("clean", "injection")
        self.run_it()
        self.assertFalse((self.project / ".claude").exists())
        self.assertFalse((self.paths.home / ".claude").exists())
        self.assertFalse((self.paths.data / "skill-gate.lock.json").exists())
        self.assertFalse((self.project / "skill-gate.lock.json").exists())

    def test_no_authorization_and_only_api_urls_reach_the_fetcher(self):
        self.publish_many("clean")
        self.run_it()
        self.assertTrue(self.gh.calls)
        self.assertTrue(all(url.startswith("https://api.github.com/") for url in self.gh.calls))


class RadarCliTest(RadarCase):
    def run_cli(self, *extra):
        out, err = io.StringIO(), io.StringIO()
        argv = ["radar", "--sources", str(self.sources), "--seen", str(self.seen), "--out-dir", str(self.out),
                "--project", str(self.project), *extra]
        with mock.patch.object(realio, "github_api_get", self.gh):
            code = cli.main(argv, runtime_factory=lambda: self.runtime(), stdout=out, stderr=err)
        text = out.getvalue()
        return code, (json.loads(text) if text.strip() else None), err.getvalue()

    def test_success_prints_json_and_the_digest_path(self):
        self.publish_many("clean", "injection")
        code, data, err = self.run_cli()
        digest = self.out / f"radar-{DAY}.md"
        self.assertEqual(code, 0)
        self.assertEqual(data["digest"], str(digest))
        self.assertTrue(digest.is_file())
        self.assertEqual((data["cards"], data["new"], data["updates"], data["unchecked"]), (2, 2, 0, 0))
        self.assertEqual((data["api_calls"], data["max_api_calls"], data["checks"], data["max_checks"]), (3, 20, 2, 5))
        self.assertEqual((data["rate_remaining"], data["stop_reason"], data["repos_ok"]), (47, None, 1))
        self.assertIn(str(digest), err)

    def test_stopping_early_still_exits_0_when_one_repo_was_read(self):
        self.write_sources(repos=("owner/repo", "other/repo"), budget={"max_api_calls": 3})
        self.publish_many("clean")
        self.gh.add("other/repo", paths=["skills/x/SKILL.md"])
        code, data, err = self.run_cli()
        self.assertEqual(code, 0)
        self.assertIn("budget", data["stop_reason"])
        self.assertIn("stopped early", err)

    def test_nothing_read_exits_30_but_the_digest_is_still_written(self):
        self.publish_many("clean")
        self.gh.override[("owner/repo", "repo")] = reply(403, b"{}", x_ratelimit_remaining="0")
        code, data, err = self.run_cli()
        self.assertEqual(code, 30)
        self.assertEqual(data["repos_ok"], 0)
        self.assertIn("403", data["stop_reason"])
        self.assertTrue((self.out / f"radar-{DAY}.md").is_file())

    def test_invalid_sources_exit_30_without_network(self):
        self.sources.write_text('{"version": 1, "repos": []}', encoding="utf-8")
        code, data, err = self.run_cli()
        self.assertEqual((code, data), (30, None))
        self.assertEqual(self.gh.calls, [])
        self.assertIn("skill-gate:", err)

    def test_missing_sources_exit_30(self):
        self.sources.unlink()
        code, data, _ = self.run_cli()
        self.assertEqual((code, data), (30, None))

    def test_no_abbreviations_and_no_install_flags(self):
        for extra in (["--sou", "x"], ["--se", "x"], ["--out", "x"], ["--token", "sg1-0"], ["--override", "some long reason"], ["--accept-review"]):
            with self.subTest(extra=extra):
                with self.assertRaises(SystemExit) as caught:
                    self.run_cli(*extra)
                self.assertEqual(caught.exception.code, 2)

    def test_parser_leaves_the_three_paths_unset(self):
        # G5c 1c: the defaults come from the environment at run time (RadarDefaultPathsTest), not from the checkout.
        parser_defaults = cli._build_parser().parse_args(["radar"])
        self.assertEqual((parser_defaults.sources, parser_defaults.seen, parser_defaults.out_dir), (None, None, None))
        self.assertEqual(parser_defaults.project, ".")

    def test_all_three_flags_need_no_home(self):
        self.publish_many("clean")
        out, err = io.StringIO(), io.StringIO()
        argv = ["radar", "--sources", str(self.sources), "--seen", str(self.seen), "--out-dir", str(self.out),
                "--project", str(self.project)]
        with mock.patch.object(realio, "github_api_get", self.gh):
            code = cli.main(argv, runtime_factory=lambda: self.runtime(), stdout=out, stderr=err, env={})
        self.assertEqual(code, 0, err.getvalue())
        self.assertTrue((self.out / f"radar-{DAY}.md").is_file())


class RadarDefaultPathsTest(RadarCase):
    """G5c 1c (owner, 2026-12-14): with no flags, `skill-gate radar` uses one user-editable folder,
    `$XDG_CONFIG_HOME/skill-gate/radar/` (when XDG_CONFIG_HOME is set and not empty) or else `$HOME/.config/skill-gate/radar/`:
    `sources.json`, `seen.json` and the digests `radar-YYYY-MM-DD.md` all live there. install.sh puts the default
    `sources.json` there. Each of `--sources`, `--seen` and `--out-dir` still overrides its own default. The folder is
    computed from the `env` given to `cli.main`, never from `os.environ` directly."""

    def setUp(self):
        super().setUp()
        self.home = self.tmp / "envhome"
        self.home.mkdir()

    def radar_dir(self, base=None):
        return (base or self.home / ".config") / "skill-gate" / "radar"

    def put_sources(self, folder):
        folder.mkdir(parents=True, exist_ok=True)
        (folder / "sources.json").write_text(self.sources.read_text(encoding="utf-8"), encoding="utf-8")

    def run_default(self, env, *extra):
        out, err = io.StringIO(), io.StringIO()
        argv = ["radar", "--project", str(self.project), *extra]
        with mock.patch.object(realio, "github_api_get", self.gh):
            code = cli.main(argv, runtime_factory=lambda: self.runtime(), stdout=out, stderr=err, env=env)
        text = out.getvalue()
        return code, (json.loads(text) if text.strip() else None), err.getvalue()

    def test_no_flags_use_the_config_folder_under_home(self):
        folder = self.radar_dir()
        self.put_sources(folder)
        self.publish_many("clean")
        code, data, err = self.run_default({"HOME": str(self.home)})
        self.assertEqual(code, 0, err)
        self.assertEqual(data["digest"], str(folder / f"radar-{DAY}.md"))
        self.assertTrue((folder / f"radar-{DAY}.md").is_file())
        self.assertEqual(load_seen(folder / "seen.json"), {("owner/repo", "clean"): SHA})
        self.assertFalse(self.out.exists())
        self.assertFalse((self.tmp / "radar" / "seen.json").exists())

    def test_xdg_config_home_wins_over_home(self):
        xdg = self.tmp / "xdg"
        folder = self.radar_dir(xdg)
        self.put_sources(folder)
        self.publish_many("clean")
        code, data, err = self.run_default({"HOME": str(self.home), "XDG_CONFIG_HOME": str(xdg)})
        self.assertEqual(code, 0, err)
        self.assertEqual(data["digest"], str(folder / f"radar-{DAY}.md"))
        self.assertTrue((folder / "seen.json").is_file())
        self.assertFalse((self.home / ".config").exists())

    def test_empty_xdg_config_home_falls_back_to_home(self):
        folder = self.radar_dir()
        self.put_sources(folder)
        self.publish_many("clean")
        code, data, err = self.run_default({"HOME": str(self.home), "XDG_CONFIG_HOME": ""})
        self.assertEqual(code, 0, err)
        self.assertEqual(data["digest"], str(folder / f"radar-{DAY}.md"))

    def test_xdg_config_home_alone_needs_no_home(self):
        xdg = self.tmp / "xdg"
        self.put_sources(self.radar_dir(xdg))
        self.publish_many("clean")
        code, data, err = self.run_default({"XDG_CONFIG_HOME": str(xdg)})
        self.assertEqual(code, 0, err)

    def test_each_flag_overrides_only_its_own_default(self):
        folder = self.radar_dir()
        self.put_sources(folder)
        self.publish_many("clean")
        code, data, err = self.run_default({"HOME": str(self.home)}, "--sources", str(self.sources))
        self.assertEqual(code, 0, err)
        self.assertTrue((folder / f"radar-{DAY}.md").is_file())
        self.assertTrue((folder / "seen.json").is_file())
        (folder / "sources.json").unlink()
        self.gh.calls.clear()
        code, data, err = self.run_default({"HOME": str(self.home)}, "--sources", str(self.sources), "--out-dir", str(self.out))
        self.assertEqual(code, 0, err)
        self.assertEqual(data["digest"], str(self.out / f"radar-{DAY}.md"))
        self.assertEqual(sorted(p.name for p in folder.iterdir()), [f"radar-{DAY}.md", "seen.json"])
        code, data, err = self.run_default({"HOME": str(self.home)}, "--sources", str(self.sources), "--seen", str(self.seen),
                                           "--out-dir", str(self.out))
        self.assertEqual(code, 0, err)
        self.assertEqual(data["digest"], str(self.out / f"radar-{DAY}-2.md"))
        self.assertTrue(self.seen.is_file())
        self.seen.unlink()
        code, data, err = self.run_default({"HOME": str(self.home)}, "--sources", str(self.sources), "--seen", str(self.seen))
        self.assertEqual(code, 0, err)
        self.assertEqual(data["digest"], str(folder / f"radar-{DAY}-2.md"))
        self.assertTrue(self.seen.is_file())

    def test_missing_default_list_exits_30_with_a_hint_and_no_network(self):
        code, data, err = self.run_default({"HOME": str(self.home)})
        self.assertEqual((code, data), (30, None))
        self.assertEqual(self.gh.calls, [])
        expected = self.radar_dir() / "sources.json"
        self.assertIn(str(expected), err)
        self.assertIn("install.sh", err)
        self.assertIn("--sources", err)
        self.assertFalse(self.radar_dir().exists())

    def test_no_home_and_no_xdg_config_home_exits_30_without_network(self):
        for env in ({}, {"HOME": ""}, {"XDG_CONFIG_HOME": ""}):
            with self.subTest(env=env):
                code, data, err = self.run_default(env)
                self.assertEqual((code, data), (30, None))
                self.assertEqual(self.gh.calls, [])
                self.assertIn("HOME", err)

    def test_the_env_argument_is_used_not_os_environ(self):
        folder = self.radar_dir()
        self.put_sources(folder)
        self.publish_many("clean")
        decoy = self.tmp / "decoy"
        with mock.patch.dict("os.environ", {"HOME": str(decoy), "XDG_CONFIG_HOME": str(decoy)}):
            code, data, err = self.run_default({"HOME": str(self.home)})
        self.assertEqual(code, 0, err)
        self.assertEqual(data["digest"], str(folder / f"radar-{DAY}.md"))
        self.assertFalse(decoy.exists())

    def test_help_names_the_default_folder(self):
        out = io.StringIO()
        with mock.patch("sys.stdout", out), self.assertRaises(SystemExit):
            cli.main(["radar", "--help"], env={"HOME": str(self.home)})
        self.assertIn("~/.config/skill-gate/radar", " ".join(out.getvalue().split()))


class ReadDescriptionHeadTest(GateTestCase):
    """G4h H6 (owner, 2026-12-14): read_description reads only the first 65536 bytes of SKILL.md, so a large SKILL.md
    (claude-api: 114,980 B) still shows its frontmatter description. A multi-byte character cut at the 65536-byte
    boundary is dropped, not an error. Invalid UTF-8 inside the first 65536 bytes is still None, and a frontmatter
    that does not close inside them is None (nothing beyond 65536 bytes is read)."""

    def folder(self, data, name="s"):
        return write_tree(self.tmp / "q" / name, {"SKILL.md": data})

    def test_a_large_skill_md_shows_its_description(self):
        text = skill_md("big", description="Build apps with the API.") + "body line\n" * 12000
        self.assertGreater(len(text.encode()), 114980)
        self.assertEqual(read_description(self.folder(text)), "Build apps with the API.")

    def test_exactly_65536_bytes_and_one_more(self):
        head = skill_md("s", description="Edge.").encode()
        for size in (65536, 65537):
            with self.subTest(size=size):
                self.assertEqual(read_description(self.folder(head + b"x" * (size - len(head)), f"s{size}")), "Edge.")

    def test_a_character_cut_at_the_boundary(self):
        head = skill_md("s", description="Cut.").encode()
        for char in ("é", "€", "\U0001f600"):
            encoded = char.encode()
            for offset in range(1, len(encoded)):
                with self.subTest(char=char, offset=offset):
                    # the character starts `offset` bytes before the boundary, so the cut falls inside it
                    data = head + b"y" * (65536 - offset - len(head)) + encoded + b"tail" * 10
                    self.assertEqual(len(data[:65536]), 65536)
                    self.assertEqual(read_description(self.folder(data, f"c{ord(char)}-{offset}")), "Cut.")

    def test_invalid_utf8_inside_the_head_is_none(self):
        head = skill_md("s", description="Bad.").encode()
        self.assertIsNone(read_description(self.folder(head + b"\xff\xfe" + b"z" * 70000, "inv")))
        self.assertIsNone(read_description(self.folder(head + b"z" * 65000 + b"\xff" + b"z" * 1000, "inv2")))

    def test_a_short_file_with_a_bad_last_byte_is_none(self):
        head = skill_md("s", description="Short.").encode()
        self.assertIsNone(read_description(self.folder(head + b"z" * 10 + b"\xc3", "short")))

    def test_byte_65537_is_never_read(self):
        # The closing "---" ends exactly at byte 65537: with 65536 bytes the frontmatter is still open.
        start = "---\nname: s\ndescription: Edge.\n"
        filler = 65537 - len(start) - len("\n---")
        text = start + "k: " + "v" * (filler - 3) + "\n---"
        self.assertEqual(len(text.encode()), 65537)
        self.assertIsNone(read_description(self.folder(text, "edge")))

    def test_frontmatter_closing_after_the_head_is_none(self):
        text = "---\nname: s\ndescription: Late.\n" + "k: v\n" * 14000 + "---\n"
        self.assertGreater(len(text.encode()), 65536)
        self.assertIsNone(read_description(self.folder(text, "late")))


class DigestRuleCountsTest(RadarCase):
    """G4h H6 (owner, 2026-12-14): each group line names the per-rule counts inside the group, so "exfiltration: 21
    findings" can no longer be read as 21 hits of one rule. Format:
    "<category>: <n> finding(s) (<rule> x<k>, <rule> x<k>, ...); top: <rule> (<severity>) at <where>: <message>",
    rules in the order they first appear in the group (most severe first), at most 5 rules, then ", +<m> more rules"."""

    def group_lines(self, report):
        self.publish_many("clean")
        self.scanner.report = report
        path, result = self.run_it()
        card = self.card(self.digest(path), "clean")
        return [line for line in card.splitlines() if line.startswith("  - ")], result

    def test_counts_per_rule(self):
        lines, result = self.group_lines(skillspector_report(
            [skillspector_issue("E3", "HIGH", file=f"a{n}.md") for n in range(3)]
            + [skillspector_issue("E1", "MEDIUM", file=f"b{n}.md") for n in range(2)]))
        self.assertEqual(len(lines), 1)
        self.assertIn("exfiltration: 5 findings (skillspector.E3 x3, skillspector.E1 x2); top: skillspector.E3 (HIGH) at a0.md",
                      lines[0])

    def test_single_rule_and_single_finding(self):
        lines, _ = self.group_lines(skillspector_report([skillspector_issue("P1", "HIGH")]))
        self.assertIn("prompt_injection: 1 finding (skillspector.P1 x1); top: skillspector.P1 (HIGH)", lines[0])

    def test_at_most_five_rules_are_named(self):
        ids = [f"ZZ{n}" for n in range(1, 8)]  # unknown ids: all scanner_unmapped
        lines, _ = self.group_lines(skillspector_report([skillspector_issue(i, "HIGH", file=f"{i}.md") for i in ids]))
        line = lines[0]
        self.assertIn("scanner_unmapped: 7 findings (skillspector.ZZ1 x1, ", line)
        self.assertEqual(line.count(" x1"), 5)
        self.assertIn(", +2 more rules); top: ", line)

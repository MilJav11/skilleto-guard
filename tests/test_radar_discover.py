"""G4f F3b: radar discovery (GitHub API calls, budget, rate limits), installed names and selection. Spec and tests by Claude.

A fake fetcher stands in for realio.github_api_get: no test touches the network.
"""

import json
from types import SimpleNamespace

from skill_gate.model import GateError, SourceError
from skill_gate.radar import (
    Candidate, Discovery, RADAR_RATE_RESERVE, RadarConfig, RepoSnapshot, discover, installed_names, select,
)
from skill_gate.realio import ApiResponse
from skill_gate.state import Paths, save_lock
from tests.helpers import SHA, SHA2, TempDirTest, skill_md, write_tree

TREE = "1111111111111111111111111111111111111111"
OLD = "2222222222222222222222222222222222222222"
BASE = "https://api.github.com/repos"


def config(*repos, max_picks=5, max_api_calls=20, max_checks=5):
    return RadarConfig(repos=tuple(repos), max_picks=max_picks, max_api_calls=max_api_calls, max_checks=max_checks)


def blob(path, mode="100644", type="blob"):
    return {"path": path, "mode": mode, "type": type, "sha": "3" * 40, "size": 10}


class FakeGithub:
    """Answers the three documented endpoints per repo; `remaining` is the rate-limit header, decremented per call."""

    def __init__(self, remaining=50):
        self.repos = {}
        self.calls = []
        self.remaining = remaining
        self.override = {}      # (repo, step) -> ApiResponse | Exception; step is "repo", "commit" or "tree"
        self.header_at = {}     # call number (1-based) -> value of x-ratelimit-remaining

    def add(self, repo, paths=(), branch="main", sha=SHA, tree=TREE, truncated=False, entries=None):
        self.repos[repo] = {"branch": branch, "sha": sha, "tree": tree, "truncated": truncated,
                            "entries": entries if entries is not None else [blob(p) for p in paths]}

    def __call__(self, url):
        self.calls.append(url)
        number = len(self.calls)
        self.remaining -= 1
        assert url.startswith(BASE + "/"), url
        rest = url[len(BASE) + 1:]
        owner, name, *tail = rest.split("/", 2)
        repo = f"{owner}/{name}"
        data = self.repos[repo]
        if not tail:
            step, payload = "repo", {"id": 1, "name": name, "default_branch": data["branch"], "private": False}
        elif tail[0].startswith("commits/heads/"):
            assert tail[0] == f"commits/heads/{data['branch']}", tail
            step, payload = "commit", {"sha": data["sha"], "commit": {"tree": {"sha": data["tree"]}, "message": "m"}}
        else:
            assert tail[0] == f"git/trees/{data['tree']}?recursive=1", tail
            step, payload = "tree", {"sha": data["tree"], "tree": data["entries"], "truncated": data["truncated"]}
        action = self.override.get((repo, step))
        if isinstance(action, Exception):
            raise action
        if action is not None:
            return action
        headers = {"x-ratelimit-remaining": str(self.header_at.get(number, self.remaining))}
        return ApiResponse(200, headers, json.dumps(payload).encode())


def reply(status=200, body=b"{}", **headers):
    return ApiResponse(status, {k.replace("_", "-"): v for k, v in headers.items()}, body)


class DiscoverTest(TempDirTest):
    def setUp(self):
        super().setUp()
        self.gh = FakeGithub()

    def run_discover(self, *repos, **limits):
        return discover(config(*repos, **limits), self.gh)

    def test_one_repo_makes_exactly_the_three_documented_calls(self):
        self.gh.add("owner/repo", paths=["skills/pdf/SKILL.md", "skills/pdf/helper.py"])
        result = self.run_discover("owner/repo")
        self.assertEqual(self.gh.calls, [
            f"{BASE}/owner/repo",
            f"{BASE}/owner/repo/commits/heads/main",
            f"{BASE}/owner/repo/git/trees/{TREE}?recursive=1",
        ])
        [snap] = result.snapshots
        self.assertEqual((snap.repo, snap.sha, snap.error, snap.truncated), ("owner/repo", SHA, None, False))
        self.assertEqual(snap.skills, (("pdf", "skills/pdf"),))
        self.assertEqual((result.api_calls, result.stop_reason), (3, None))
        self.assertEqual(result.rate_remaining, 47)

    def test_skill_paths_are_extracted_sorted_and_the_rest_is_skipped(self):
        entries = [
            blob("skills/pdf/SKILL.md"), blob("skills/docx/SKILL.md"), blob("plugins/x/skills/deep/SKILL.md"),
            blob("skills/pdf/helper.py"), blob("docs/SKILL.md.txt"), blob("skills/notes/skill.md"),
            blob("skills/folder/SKILL.md", type="tree"),
            blob("SKILL.md"),                                     # root: cannot be fetched by `check`, counted as skipped
            blob("skills/Bad_Name/SKILL.md"),                     # invalid skill name
            blob("skills/we ird/SKILL.md"),                       # invalid path part
            blob("skills/link/SKILL.md", mode="120000"),          # a symlink
            blob("we ird/inner/SKILL.md"),                        # valid name, invalid folder part
        ]
        self.gh.add("owner/repo", entries=entries)
        [snap] = self.run_discover("owner/repo").snapshots
        self.assertEqual(snap.skills, (("deep", "plugins/x/skills/deep"), ("docx", "skills/docx"), ("pdf", "skills/pdf")))
        self.assertEqual(snap.skipped_paths, 5)

    def test_a_truncated_tree_reports_no_skills_and_the_repo_as_incomplete(self):
        self.gh.add("owner/repo", paths=["skills/pdf/SKILL.md"], truncated=True)
        [snap] = self.run_discover("owner/repo").snapshots
        self.assertEqual((snap.truncated, snap.skills, snap.sha, snap.error), (True, (), SHA, None))

    def test_a_default_branch_with_a_slash_is_used_in_the_documented_form(self):
        self.gh.add("owner/repo", paths=["skills/a/SKILL.md"], branch="release/1.0")
        self.run_discover("owner/repo")
        self.assertEqual(self.gh.calls[1], f"{BASE}/owner/repo/commits/heads/release/1.0")

    def test_repos_are_scanned_in_config_order(self):
        self.gh.add("b/two", paths=["skills/b/SKILL.md"])
        self.gh.add("a/one", paths=["skills/a/SKILL.md"])
        result = self.run_discover("b/two", "a/one")
        self.assertEqual([s.repo for s in result.snapshots], ["b/two", "a/one"])
        self.assertEqual(result.api_calls, 6)

    def test_budget_stops_in_the_middle_of_a_repo(self):
        self.gh.add("a/one", paths=["skills/a/SKILL.md"])
        self.gh.add("b/two", paths=["skills/b/SKILL.md"])
        result = self.run_discover("a/one", "b/two", max_api_calls=4)
        self.assertEqual((len(self.gh.calls), result.api_calls), (4, 4))
        self.assertIn("budget", result.stop_reason)
        self.assertEqual(result.snapshots[0].skills, (("a", "skills/a"),))
        second = result.snapshots[1]
        self.assertIsNotNone(second.error)
        self.assertIn("budget", second.error)
        self.assertEqual((second.sha, second.skills), (None, ()))

    def test_budget_spent_exactly_at_a_repo_boundary_leaves_the_next_repo_unscanned(self):
        self.gh.add("a/one", paths=["skills/a/SKILL.md"])
        self.gh.add("b/two", paths=["skills/b/SKILL.md"])
        result = self.run_discover("a/one", "b/two", max_api_calls=3)
        self.assertEqual(len(self.gh.calls), 3)
        self.assertIn("budget", result.stop_reason)
        self.assertEqual(result.snapshots[0].error, None)
        self.assertTrue(result.snapshots[1].error.startswith("not scanned"))

    def test_a_failed_call_counts_against_the_budget_and_the_next_repo_is_still_scanned(self):
        self.gh.add("a/one")
        self.gh.add("b/two", paths=["skills/b/SKILL.md"])
        self.gh.override[("a/one", "repo")] = reply(404, b'{"message": "Not Found"}')
        result = self.run_discover("a/one", "b/two")
        self.assertEqual(result.api_calls, 4)
        self.assertIn("404", result.snapshots[0].error)
        self.assertEqual(result.snapshots[1].skills, (("b", "skills/b"),))
        self.assertIsNone(result.stop_reason)

    def test_rate_limit_reserve_stops_the_run(self):
        self.assertEqual(RADAR_RATE_RESERVE, 5)
        self.gh.add("a/one", paths=["skills/a/SKILL.md"])
        self.gh.add("b/two", paths=["skills/b/SKILL.md"])
        self.gh.header_at[1] = 5
        result = self.run_discover("a/one", "b/two")
        self.assertEqual(len(self.gh.calls), 1)
        self.assertIn("rate limit", result.stop_reason)
        self.assertEqual(result.rate_remaining, 5)
        self.assertIsNotNone(result.snapshots[0].error)
        self.assertTrue(result.snapshots[1].error.startswith("not scanned"))

    def test_remaining_just_above_the_reserve_does_not_stop(self):
        self.gh.add("a/one", paths=["skills/a/SKILL.md"])
        self.gh.add("b/two", paths=["skills/b/SKILL.md"])
        self.gh.header_at.update({1: 6, 2: 6, 3: 6, 4: 6, 5: 6, 6: 6})
        result = self.run_discover("a/one", "b/two")
        self.assertEqual((len(self.gh.calls), result.stop_reason, result.rate_remaining), (6, None, 6))

    def test_reserve_reached_on_the_last_call_of_a_repo_keeps_that_repo_complete(self):
        self.gh.add("a/one", paths=["skills/a/SKILL.md"])
        self.gh.add("b/two", paths=["skills/b/SKILL.md"])
        self.gh.header_at[3] = 4
        result = self.run_discover("a/one", "b/two")
        self.assertEqual(len(self.gh.calls), 3)
        self.assertEqual(result.snapshots[0].skills, (("a", "skills/a"),))
        self.assertIsNone(result.snapshots[0].error)
        self.assertIn("rate limit", result.stop_reason)
        self.assertTrue(result.snapshots[1].error.startswith("not scanned"))

    def test_a_non_numeric_rate_header_is_ignored(self):
        self.gh.add("a/one", paths=["skills/a/SKILL.md"])
        self.gh.header_at.update({1: "abc", 2: "abc", 3: "abc"})
        result = self.run_discover("a/one")
        self.assertEqual((result.rate_remaining, result.stop_reason), (None, None))

    def test_403_429_and_retry_after_stop_at_once_without_retry(self):
        cases = {"403": reply(403, b"{}", x_ratelimit_remaining="0"), "429": reply(429),
                 "503 with retry-after": reply(503, b"{}", retry_after="30")}
        for label, response in cases.items():
            with self.subTest(label):
                self.gh = FakeGithub()
                self.gh.add("a/one", paths=["skills/a/SKILL.md"])
                self.gh.add("b/two", paths=["skills/b/SKILL.md"])
                self.gh.override[("a/one", "commit")] = response
                result = self.run_discover("a/one", "b/two")
                self.assertEqual(len(self.gh.calls), 2)
                self.assertEqual(result.api_calls, 2)
                self.assertIsNotNone(result.stop_reason)
                self.assertIn(label.split()[0], result.stop_reason)
                self.assertIsNotNone(result.snapshots[0].error)
                self.assertTrue(result.snapshots[1].error.startswith("not scanned"))

    def test_retry_after_on_a_200_still_stops_before_the_next_call_of_that_repo(self):
        self.gh.add("a/one", paths=["skills/a/SKILL.md"])
        self.gh.add("b/two", paths=["skills/b/SKILL.md"])
        self.gh.override[("a/one", "repo")] = reply(200, b'{"default_branch": "main"}', retry_after="30")
        result = self.run_discover("a/one", "b/two")
        self.assertEqual(len(self.gh.calls), 1)
        self.assertIn("Retry-After", result.stop_reason)
        self.assertIsNotNone(result.snapshots[0].error)
        self.assertTrue(result.snapshots[1].error.startswith("not scanned"))

    def test_the_rate_reserve_also_counts_on_an_error_status(self):
        self.gh.add("a/one", paths=["skills/a/SKILL.md"])
        self.gh.add("b/two", paths=["skills/b/SKILL.md"])
        self.gh.override[("a/one", "repo")] = reply(404, b"{}", x_ratelimit_remaining="3")
        result = self.run_discover("a/one", "b/two")
        self.assertEqual(len(self.gh.calls), 1)
        self.assertIn("rate limit", result.stop_reason)
        self.assertEqual(result.rate_remaining, 3)
        self.assertTrue(result.snapshots[1].error.startswith("not scanned"))

    def test_a_network_error_stops_the_run(self):
        self.gh.add("a/one", paths=["skills/a/SKILL.md"])
        self.gh.add("b/two", paths=["skills/b/SKILL.md"])
        self.gh.override[("a/one", "repo")] = SourceError("cannot fetch: timed out")
        result = self.run_discover("a/one", "b/two")
        self.assertEqual((len(self.gh.calls), result.api_calls), (1, 1))
        self.assertIn("network", result.stop_reason)
        self.assertIn("timed out", result.stop_reason)
        self.assertTrue(result.snapshots[1].error.startswith("not scanned"))

    def test_malformed_answers_are_a_repo_error_and_the_run_continues(self):
        bad = {
            "repo not json": ("repo", reply(200, b"{nope")),
            "repo is a list": ("repo", reply(200, b"[]")),
            "no default_branch": ("repo", reply(200, b'{"name": "x"}')),
            "branch not a string": ("repo", reply(200, b'{"default_branch": 5}')),
            "branch with dotdot": ("repo", reply(200, b'{"default_branch": "../x"}')),
            "branch with space": ("repo", reply(200, b'{"default_branch": "a b"}')),
            "branch with query": ("repo", reply(200, b'{"default_branch": "a?b=1"}')),
            "branch starting with a dash": ("repo", reply(200, b'{"default_branch": "-x"}')),
            "branch starting with a slash": ("repo", reply(200, b'{"default_branch": "/x"}')),
            "commit not 40 hex": ("commit", reply(200, b'{"sha": "abc", "commit": {"tree": {"sha": "%s"}}}' % TREE.encode())),
            "commit without tree": ("commit", reply(200, b'{"sha": "%s", "commit": {}}' % SHA.encode())),
            "tree sha not hex": ("commit", reply(200, b'{"sha": "%s", "commit": {"tree": {"sha": "zz"}}}' % SHA.encode())),
            "tree not a list": ("tree", reply(200, b'{"tree": "x", "truncated": false}')),
            "truncated not bool": ("tree", reply(200, b'{"tree": [], "truncated": "no"}')),
            "tree entry not object": ("tree", reply(200, b'{"tree": ["x"], "truncated": false}')),
            "tree 500": ("tree", reply(500)),
        }
        for label, (step, response) in bad.items():
            with self.subTest(label):
                self.gh = FakeGithub()
                self.gh.add("a/one", paths=["skills/a/SKILL.md"])
                self.gh.add("b/two", paths=["skills/b/SKILL.md"])
                self.gh.override[("a/one", step)] = response
                result = self.run_discover("a/one", "b/two")
                first, second = result.snapshots
                self.assertIsInstance(first.error, str)
                self.assertEqual(first.skills, ())
                self.assertEqual(second.skills, (("b", "skills/b"),))
                self.assertIsNone(result.stop_reason)

    def test_a_failed_tree_keeps_the_commit_sha_for_updates(self):
        self.gh.add("a/one", paths=["skills/a/SKILL.md"])
        self.gh.override[("a/one", "tree")] = reply(500)
        [snap] = self.run_discover("a/one").snapshots
        self.assertEqual(snap.sha, SHA)
        self.assertIn("500", snap.error)

    def test_every_url_is_on_the_api_host_and_calls_never_exceed_the_budget(self):
        for i in range(4):
            self.gh.add(f"o/r{i}", paths=[f"skills/s{i}/SKILL.md"])
        result = self.run_discover(*[f"o/r{i}" for i in range(4)], max_api_calls=7)
        self.assertEqual(len(self.gh.calls), 7)
        self.assertTrue(all(u.startswith("https://api.github.com/repos/") for u in self.gh.calls))
        self.assertEqual(result.api_calls, 7)


class RuntimeStub:
    def __init__(self, paths):
        self.paths = paths


class InstalledAndSelectTest(TempDirTest):
    def setUp(self):
        super().setUp()
        self.paths = Paths.from_env({"HOME": str(self.tmp / "home")})
        self.project = self.tmp / "project"
        self.project.mkdir()
        self.rt = RuntimeStub(self.paths)

    def lock(self, scope, **entries):
        path = self.paths.lock_file(scope, self.project)
        save_lock(path, {"version": 1, "skills": entries})

    def skill_folder(self, root, name, frontmatter_name=None):
        write_tree(root / name, {"SKILL.md": skill_md(frontmatter_name or name)})

    def test_installed_names_cover_locks_and_folders_of_both_scopes_lowercased(self):
        self.lock("project", alpha={"name": "alpha", "skill_name": "Alpha Display", "source": "github.com/o/r", "sha": SHA,
                                    "skill_path": "skills/alpha", "scope": "project",
                                    "path": str(self.project / ".claude" / "skills" / "alpha")})
        self.lock("user", beta={"name": "beta", "skill_name": None, "source": "local:/x", "sha": "local", "scope": "user",
                                "path": str(self.paths.home / ".claude" / "skills" / "beta-dir")})
        self.skill_folder(self.project / ".claude" / "skills", "untracked", "Fm-Name")
        self.skill_folder(self.project / ".agents" / "skills", "agent-one")
        self.skill_folder(self.paths.home / ".claude" / "skills", "host-managed")
        (self.paths.home / ".agents" / "skills").mkdir(parents=True)
        (self.paths.home / ".agents" / "skills" / "stray-file").write_text("x", encoding="utf-8")
        names = installed_names(self.rt, self.project)
        self.assertEqual(names, {"alpha", "alpha display", "beta", "beta-dir", "untracked", "fm-name", "agent-one",
                                 "host-managed", "stray-file"})

    def test_installed_names_with_nothing_installed_is_empty(self):
        self.assertEqual(installed_names(self.rt, self.project), set())

    def test_a_corrupt_lock_is_a_gate_error(self):
        path = self.paths.lock_file("project", self.project)
        path.write_text("{nope", encoding="utf-8")
        with self.assertRaises(GateError):
            installed_names(self.rt, self.project)

    # ---- select ----

    def snap(self, repo, skills=(), sha=SHA, truncated=False, error=None):
        return RepoSnapshot(repo=repo, sha=sha, skills=tuple(skills), truncated=truncated, skipped_paths=0, error=error)

    def discovery(self, *snaps):
        return Discovery(snapshots=list(snaps), api_calls=3, rate_remaining=40, stop_reason=None)

    def pick(self, config_, *snaps, seen=None):
        return select(config_, self.discovery(*snaps), self.rt, self.project, seen or {})

    def test_new_picks_rotate_over_repos_in_config_order_and_carry_everything_the_check_needs(self):
        # G4g G1: one pick per repo per round, repos in config order, folders in path order inside a repo.
        cfg = config("b/two", "a/one")
        out = self.pick(cfg, self.snap("b/two", [("alpha", "skills/alpha"), ("zeta", "skills/zeta")]),
                        self.snap("a/one", [("pdf", "pdf")], sha=SHA2))
        self.assertEqual(out.updates, [])
        self.assertEqual(out.picks, [
            Candidate("new", "b/two", "alpha", "skills/alpha", SHA, None, None),
            Candidate("new", "a/one", "pdf", "pdf", SHA2, None, None),
            Candidate("new", "b/two", "zeta", "skills/zeta", SHA, None, None),
        ])

    @staticmethod
    def skills(prefix, count):
        return [(f"{prefix}-{i}", f"skills/{prefix}-{i}") for i in range(count)]

    def test_four_repos_with_three_skills_each_give_one_per_repo_then_the_second_round(self):
        cfg = config("r/one", "r/two", "r/three", "r/four", max_picks=5)
        out = self.pick(cfg, *(self.snap(repo, self.skills(repo[2:], 3)) for repo in cfg.repos))
        self.assertEqual([(c.repo, c.name, c.path) for c in out.picks], [
            ("r/one", "one-0", "skills/one-0"), ("r/two", "two-0", "skills/two-0"), ("r/three", "three-0", "skills/three-0"),
            ("r/four", "four-0", "skills/four-0"), ("r/one", "one-1", "skills/one-1"),
        ])

    def test_a_repo_with_fewer_candidates_drops_out_of_the_rotation(self):
        cfg = config("a/one", "b/two", "c/three", max_picks=5)
        out = self.pick(cfg, self.snap("a/one", self.skills("a", 3)), self.snap("b/two", self.skills("b", 1)),
                        self.snap("c/three", self.skills("c", 2)))
        self.assertEqual([c.name for c in out.picks], ["a-0", "b-0", "c-0", "a-1", "c-1"])

    def test_all_candidates_are_taken_when_there_are_fewer_than_max_picks(self):
        cfg = config("a/one", "b/two", max_picks=5)
        out = self.pick(cfg, self.snap("a/one", self.skills("a", 3)), self.snap("b/two"))
        self.assertEqual([c.name for c in out.picks], ["a-0", "a-1", "a-2"])

    def test_a_repo_with_an_error_a_truncated_tree_or_no_sha_drops_out_of_the_rotation(self):
        cfg = config("a/one", "b/two", "c/three", "d/four", "e/five", max_picks=5)
        out = self.pick(cfg, self.snap("a/one", self.skills("a", 2), error="HTTP 500"),
                        self.snap("b/two", self.skills("b", 2), truncated=True),
                        self.snap("c/three", self.skills("c", 2)),
                        self.snap("d/four", self.skills("d", 2), sha=None),
                        self.snap("e/five", self.skills("e", 1)))
        self.assertEqual([c.name for c in out.picks], ["c-0", "e-0", "c-1"])

    def test_a_duplicate_name_goes_to_the_repo_whose_turn_comes_first(self):
        # r/one's turn for "dup" is in round 2, r/two's is in round 1: r/two wins, r/one has nothing left.
        cfg = config("r/one", "r/two", max_picks=5)
        out = self.pick(cfg, self.snap("r/one", [("a-first", "skills/a-first"), ("dup", "skills/dup")]),
                        self.snap("r/two", [("dup", "x/dup"), ("b-second", "skills/b-second")]))
        self.assertEqual([(c.repo, c.name, c.path) for c in out.picks],
                         [("r/one", "a-first", "skills/a-first"), ("r/two", "dup", "x/dup"), ("r/two", "b-second", "skills/b-second")])

    def test_names_compare_case_insensitively_across_repos(self):
        cfg = config("r/one", "r/two", max_picks=5)
        out = self.pick(cfg, self.snap("r/one", [("Tool", "skills/Tool")]), self.snap("r/two", [("tool", "skills/tool"), ("b", "skills/b")]))
        self.assertEqual([(c.repo, c.name) for c in out.picks], [("r/one", "Tool"), ("r/two", "b")])

    def test_a_skipped_candidate_does_not_cost_its_repo_the_turn(self):
        # r/two's first folder is taken (duplicate), seen or installed: r/two still gives its next candidate in the same round.
        self.skill_folder(self.project / ".claude" / "skills", "inst")
        cfg = config("r/one", "r/two", max_picks=3)
        out = self.pick(cfg, self.snap("r/one", [("dup", "skills/dup"), ("a-1", "skills/a-1"), ("a-2", "skills/a-2")]),
                        self.snap("r/two", [("dup", "skills/dup"), ("inst", "skills/inst"), ("old", "skills/old"), ("b-1", "skills/b-1")]),
                        seen={("r/two", "old"): SHA})
        self.assertEqual([(c.repo, c.name) for c in out.picks], [("r/one", "dup"), ("r/two", "b-1"), ("r/one", "a-1")])

    def test_seen_and_installed_skills_are_skipped_inside_the_rotation(self):
        self.skill_folder(self.paths.home / ".claude" / "skills", "b-0")
        cfg = config("a/one", "b/two", max_picks=5)
        out = self.pick(cfg, self.snap("a/one", self.skills("a", 3)), self.snap("b/two", self.skills("b", 3)),
                        seen={("a/one", "a-0"): SHA, ("b/two", "b-2"): SHA})
        self.assertEqual([(c.repo, c.name) for c in out.picks], [("a/one", "a-1"), ("b/two", "b-1"), ("a/one", "a-2")])

    def test_seen_is_per_repo_inside_the_rotation(self):
        # Seen as ("a/one", "x") does not hide "x" in b/two.
        cfg = config("a/one", "b/two", max_picks=5)
        out = self.pick(cfg, self.snap("a/one", [("x", "skills/x")]), self.snap("b/two", [("x", "skills/x")]),
                        seen={("a/one", "x"): SHA})
        self.assertEqual([(c.repo, c.name) for c in out.picks], [("b/two", "x")])

    def test_max_picks_one_takes_only_the_first_repos_first_candidate(self):
        cfg = config("a/one", "b/two", max_picks=1)
        out = self.pick(cfg, self.snap("a/one", self.skills("a", 2)), self.snap("b/two", self.skills("b", 2)))
        self.assertEqual([(c.repo, c.name) for c in out.picks], [("a/one", "a-0")])

    def test_updates_are_unaffected_by_the_rotation_and_do_not_count_as_picks(self):
        self.lock("project", **{"moved-a": self.entry("moved-a", source="github.com/a/one"),
                                "moved-b": self.entry("moved-b", source="github.com/b/two")})
        cfg = config("a/one", "b/two", max_picks=3)
        out = self.pick(cfg, self.snap("a/one", self.skills("a", 2)), self.snap("b/two", self.skills("b", 2)))
        self.assertEqual([(c.repo, c.name) for c in out.updates], [("a/one", "moved-a"), ("b/two", "moved-b")])
        self.assertEqual([(c.repo, c.name) for c in out.picks], [("a/one", "a-0"), ("b/two", "b-0"), ("a/one", "a-1")])

    def test_picks_skip_installed_seen_and_duplicate_names_and_respect_max_picks(self):
        self.lock("project", old={"name": "old", "skill_name": "Fancy", "source": "github.com/x/y", "sha": SHA,
                                  "skill_path": "skills/old", "scope": "project",
                                  "path": str(self.project / ".claude" / "skills" / "old")})
        self.skill_folder(self.paths.home / ".claude" / "skills", "on-disk")
        cfg = config("a/one", "b/two", max_picks=3)
        out = self.pick(
            cfg,
            self.snap("a/one", [("old", "skills/old"), ("fancy", "skills/fancy"), ("on-disk", "skills/on-disk"),
                                ("seen-one", "skills/seen-one"), ("keep-1", "skills/keep-1"), ("keep-2", "skills/keep-2")]),
            self.snap("b/two", [("keep-1", "other/keep-1"), ("keep-3", "skills/keep-3"), ("keep-4", "skills/keep-4")]),
            seen={("a/one", "seen-one"): SHA},
        )
        # G4g G1 rotation: a/one keep-1; b/two's keep-1 is taken, so b/two gives keep-3 in the same round; then a/one keep-2.
        self.assertEqual([(c.repo, c.name) for c in out.picks], [("a/one", "keep-1"), ("b/two", "keep-3"), ("a/one", "keep-2")])

    def test_seen_matches_the_repo_case_insensitively(self):
        out = self.pick(config("Owner/Repo"), self.snap("Owner/Repo", [("x", "skills/x"), ("y", "skills/y")]),
                        seen={("owner/repo", "x"): SHA})
        self.assertEqual([c.name for c in out.picks], ["y"])
        self.assertEqual(out.picks[0].repo, "Owner/Repo")

    def test_repos_with_an_error_a_truncated_tree_or_no_sha_give_no_picks(self):
        out = self.pick(config("a/one", "b/two", "c/three", "d/four"),
                        self.snap("a/one", [("x", "skills/x")], error="HTTP 500"),
                        self.snap("b/two", [("y", "skills/y")], truncated=True),
                        self.snap("c/three", [("z", "skills/z")], sha=None),
                        self.snap("d/four", [("w", "skills/w")]))
        self.assertEqual([c.name for c in out.picks], ["w"])

    def entry(self, name, sha=OLD, source="github.com/owner/repo", skill_path="default", scope="project", **extra):
        data = {"name": name, "skill_name": name, "source": source, "sha": sha, "skill_path": f"skills/{name}" if skill_path == "default" else skill_path,
                "scope": scope, "path": str(self.project / ".claude" / "skills" / name)}
        data.update(extra)
        return data

    def test_updates_are_lock_entries_of_a_listed_repo_whose_sha_moved(self):
        self.lock("project", **{
            "moved": self.entry("moved"),
            "same": self.entry("same", sha=SHA),
            "other-repo": self.entry("other-repo", source="github.com/else/where"),
            "adopted": self.entry("adopted", source="local:/x/adopted", sha="local"),
        })
        self.lock("user", **{"user-moved": self.entry("user-moved", scope="user")})
        out = self.pick(config("owner/repo"), self.snap("owner/repo", [("fresh", "skills/fresh")]))
        self.assertEqual(out.updates, [
            Candidate("update", "owner/repo", "moved", "skills/moved", SHA, "project", OLD),
            Candidate("update", "owner/repo", "user-moved", "skills/user-moved", SHA, "user", OLD),
        ])
        self.assertEqual([c.name for c in out.picks], ["fresh"])

    def test_managed_lock_keys_are_not_skill_names(self):
        codex = self.entry("one", host="codex", install_id="a" * 32,
                           path=str(self.project / ".agents/skills/one"))
        for entries in ({"codex:one": codex},
                        {"codex:one": codex, "claude-code:one": self.entry("one", host="claude-code", install_id="b" * 32)}):
            save_lock(self.paths.lock_file("project", self.project), {"version": 2, "skills": entries})
            self.assertEqual(installed_names(self.rt, self.project), {"one"})
            out = self.pick(config("owner/repo"), self.snap("owner/repo", []))
            self.assertEqual([update.name for update in out.updates], ["one"])

    def test_update_order_is_repo_order_then_project_before_user_then_name(self):
        self.lock("project", **{"b-skill": self.entry("b-skill", source="github.com/two/repo"),
                                "a-skill": self.entry("a-skill", source="github.com/one/repo")})
        self.lock("user", **{"c-skill": self.entry("c-skill", source="github.com/one/repo", scope="user")})
        out = self.pick(config("two/repo", "one/repo"), self.snap("two/repo"), self.snap("one/repo"))
        self.assertEqual([(c.repo, c.scope, c.name) for c in out.updates],
                         [("two/repo", "project", "b-skill"), ("one/repo", "project", "a-skill"), ("one/repo", "user", "c-skill")])

    def test_update_source_match_ignores_case_and_a_missing_commit_gives_no_update(self):
        self.lock("project", moved=self.entry("moved", source="github.com/Owner/Repo"))
        out = self.pick(config("owner/repo"), self.snap("owner/repo"))
        self.assertEqual([c.name for c in out.updates], ["moved"])
        out = self.pick(config("owner/repo"), self.snap("owner/repo", sha=None, error="HTTP 500"))
        self.assertEqual(out.updates, [])

    def test_unusable_lock_entries_are_skipped_not_guessed(self):
        self.lock("project", **{
            "no-sha": self.entry("no-sha", sha=None),
            "bad-sha": self.entry("bad-sha", sha="abc"),
            "no-path": self.entry("no-path", skill_path=""),
            "dotdot": self.entry("dotdot", skill_path="../dotdot"),
            "wrong-folder": self.entry("wrong-folder", skill_path="skills/other"),
            "not-str-path": self.entry("not-str-path", skill_path=5),
            "ok": self.entry("ok"),
        })
        out = self.pick(config("owner/repo"), self.snap("owner/repo"))
        self.assertEqual([c.name for c in out.updates], ["ok"])

    def test_seen_never_hides_an_update_and_updates_do_not_count_against_max_picks(self):
        self.lock("project", moved=self.entry("moved"))
        out = self.pick(config("owner/repo", max_picks=1), self.snap("owner/repo", [("p1", "skills/p1"), ("p2", "skills/p2")]),
                        seen={("owner/repo", "moved"): OLD})
        self.assertEqual([c.name for c in out.updates], ["moved"])
        self.assertEqual([c.name for c in out.picks], ["p1"])

    def test_a_corrupt_lock_is_a_gate_error_in_select(self):
        self.paths.lock_file("user", self.project).parent.mkdir(parents=True, exist_ok=True)
        self.paths.lock_file("user", self.project).write_text("[]", encoding="utf-8")
        with self.assertRaises(GateError):
            self.pick(config("owner/repo"), self.snap("owner/repo"))

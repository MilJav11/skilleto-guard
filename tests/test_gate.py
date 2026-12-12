import json
import os
import unittest

from skill_gate.gate import CheckResult, InstallRefused, Runtime, audit, check, install, list_installed, make_token, uninstall
from skill_gate.model import GateError
from skill_gate.state import Paths, load_lock
from skill_gate.treehash import tree_hash
from tests.helpers import (
    PINNED_IDENTITY, SHA, FakeScanner, TempDirTest, default_policy, fixed_now, ls_remote_output, materialize, policy_without_scanner,
    real_exit_code, real_report, repo_tarball, skillspector_issue, skillspector_report,
)


class GateTestCase(TempDirTest):
    def setUp(self):
        super().setUp()
        self.paths = Paths.from_env({"HOME": str(self.tmp / "home")})
        self.project = self.tmp / "project"
        self.project.mkdir()
        self.scanner = FakeScanner()
        self.archives = {}
        self.downloads = []

    def publish(self, fixture, name=None):
        """Put a fixture into the fake GitHub archive at skills/<name>."""
        name = name or fixture
        source = materialize(fixture, self.tmp / "published", name)
        self.archives[SHA] = repo_tarball({f"skills/{name}": source})
        return source

    def runtime(self, policy=None):
        def download(url, max_bytes):
            self.downloads.append(url)
            return self.archives[url.rsplit("/", 1)[-1]]
        return Runtime(paths=self.paths, policy=policy or default_policy(), ls_remote=lambda url: ls_remote_output(),
                       download=download, scanner_runner=self.scanner, now=fixed_now, user="owner",
                       scanner_identity=lambda command: dict(PINNED_IDENTITY))


class CheckTest(GateTestCase):
    def test_clean_passes(self):
        self.publish("clean")
        result = check("owner/repo", "clean", self.runtime())
        self.assertIsInstance(result, CheckResult)
        self.assertEqual(result.verdict.verdict, "PASS")
        self.assertEqual((result.sha, result.source, result.skill_path), (SHA, "github.com/owner/repo", "skills/clean"))
        self.assertEqual(result.quarantine, self.paths.quarantine(SHA, "clean"))
        self.assertTrue((result.quarantine / "SKILL.md").is_file())
        self.assertEqual(result.tree_hash, tree_hash(result.quarantine))
        self.assertEqual(result.token, make_token("clean", SHA, result.tree_hash))
        self.assertEqual(result.files, ["SKILL.md"])
        self.assertEqual(result.scanners, [{"name": "skillspector", "version": "2.13.9", "commit": PINNED_IDENTITY["commit"]}])
        data = json.loads(json.dumps(result.to_dict()))
        self.assertEqual((data["verdict"], data["token"], data["sha"]), ("PASS", result.token, SHA))
        self.assertIn("findings", data)
        self.assertIn("groups", data)

    def test_token_format(self):
        token = make_token("clean", SHA, "ab" * 32)
        self.assertRegex(token, r"^sg1-[0-9a-f]{32}$")
        self.assertNotEqual(token, make_token("clean", SHA, "ac" * 32))
        self.assertNotEqual(token, make_token("other", SHA, "ab" * 32))

    def test_fixture_verdicts(self):
        expected = {"injection": "BLOCK", "script-exfil": "BLOCK", "frontmatter-hooks": "REVIEW", "noisy-legit": "REVIEW"}
        for fixture, verdict in expected.items():
            with self.subTest(fixture=fixture):
                self.publish(fixture)
                self.assertEqual(check("owner/repo", fixture, self.runtime()).verdict.verdict, verdict)

    def test_noisy_legit_findings_are_grouped(self):
        self.publish("noisy-legit")
        result = check("owner/repo", "noisy-legit", self.runtime())
        self.assertEqual(list(result.verdict.groups), ["network"])

    def test_missing_scanner_blocks(self):
        self.publish("clean")
        self.scanner.missing = True
        result = check("owner/repo", "clean", self.runtime())
        self.assertEqual(result.verdict.verdict, "BLOCK")
        self.assertIn("scanner_error", result.verdict.groups)

    def test_scanner_findings_count(self):
        self.publish("clean")
        self.scanner.report = skillspector_report([skillspector_issue("E4", "HIGH")])
        self.assertEqual(check("owner/repo", "clean", self.runtime()).verdict.verdict, "BLOCK")

    def test_design_section_9_verdicts_with_real_scanner_reports(self):
        # Full check (archive, structure, rules, scanner, policy) with the real v2.13.9 report captured for each fixture.
        expected = {"clean": "PASS", "injection": "BLOCK", "script-exfil": "BLOCK", "frontmatter-hooks": "REVIEW", "noisy-legit": "REVIEW"}
        for fixture, verdict in expected.items():
            with self.subTest(fixture=fixture):
                self.publish(fixture)
                self.scanner.report = real_report(fixture)
                self.scanner.exit_code = real_exit_code(fixture)
                result = check("owner/repo", fixture, self.runtime())
                self.assertEqual(result.verdict.verdict, verdict, result.verdict.reasons)

    def test_partial_scan_blocks_and_shows_capped_scanner_issues(self):
        # G4 task b: the real binary-blob report on an otherwise clean skill. scanner.error decides; AE1/SC9 are shown at LOW.
        self.publish("clean")
        self.scanner.report = real_report("binary-blob")
        self.scanner.exit_code = real_exit_code("binary-blob")
        result = check("owner/repo", "clean", self.runtime())
        self.assertEqual(result.verdict.verdict, "BLOCK")
        self.assertEqual([r.split(":")[1].strip().split(" ")[0] for r in result.verdict.reasons], ["scanner.error"])
        shown = [(f["rule"], f["severity"]) for f in result.to_dict()["findings"] if f["source"] == "skillspector"]
        self.assertEqual(shown, [("scanner.error", "CRITICAL"), ("skillspector.AE1", "LOW"), ("skillspector.SC9", "LOW")])
        self.assertEqual([f.rule for f in result.verdict.groups["obfuscation"]], ["skillspector.AE1", "skillspector.SC9"])

    def test_unpinned_scanner_blocks_before_scanning(self):
        self.publish("clean")
        rt = self.runtime()
        other = dict(PINNED_IDENTITY, commit="d695bf06922eabf07ba2c4bc0c91d4af932c512a")
        rt = type(rt)(**{**rt.__dict__, "scanner_identity": lambda command: other})
        result = check("owner/repo", "clean", rt)
        self.assertEqual(result.verdict.verdict, "BLOCK")
        self.assertEqual([f.rule for f in result.findings if f.source == "skillspector"], ["scanner.unpinned"])
        self.assertEqual([c for c in self.scanner.calls if c[1:2] == ["scan"]], [])
        self.assertEqual(result.scanners, [{"name": "skillspector", "version": "2.13.9", "commit": other["commit"]}])

    def test_unmapped_high_scanner_rule_blocks(self):
        self.publish("clean")
        self.scanner.report = skillspector_report([skillspector_issue("ZZ1", "HIGH")])
        result = check("owner/repo", "clean", self.runtime())
        self.assertEqual(result.verdict.verdict, "BLOCK")
        self.assertIn("scanner_unmapped", result.verdict.groups)

    def test_scanner_not_required_is_not_called(self):
        self.publish("clean")
        result = check("owner/repo", "clean", self.runtime(policy_without_scanner()))
        self.assertEqual((result.verdict.verdict, self.scanner.calls, result.scanners), ("PASS", [], []))

    def test_unsafe_archive_blocks(self):
        self.archives[SHA] = b"not a tarball"
        result = check("owner/repo", "clean", self.runtime())
        self.assertEqual(result.verdict.verdict, "BLOCK")
        self.assertEqual([f.rule for f in result.findings], ["source.unsafe_archive"])
        self.assertEqual(self.scanner.calls, [])

    def test_quarantine_is_replaced(self):
        self.publish("clean")
        stale = self.paths.quarantine(SHA, "clean")
        stale.mkdir(parents=True)
        (stale / "planted.md").write_text("x", encoding="utf-8")
        result = check("owner/repo", "clean", self.runtime())
        self.assertFalse((result.quarantine / "planted.md").exists())

    def test_symlink_escape_and_binary_block(self):
        for kind in ["symlink", "binary"]:
            with self.subTest(kind=kind):
                source = self.publish("clean")
                if kind == "symlink":
                    os.symlink("../../../../etc/passwd", source / "escape")
                else:
                    (source / "blob.bin").write_bytes(b"\x7fELF\x00\x00")
                self.archives[SHA] = repo_tarball({"skills/clean": source})
                result = check("owner/repo", "clean", self.runtime())
                self.assertEqual(result.verdict.verdict, "BLOCK")
                self.scanner.calls.clear()
                import shutil
                shutil.rmtree(self.tmp / "published")

    def test_bad_source_raises(self):
        with self.assertRaises(GateError):
            check("gitlab.com/o/r", "clean", self.runtime())
        with self.assertRaises(GateError):
            check("owner/repo", "Bad Name", self.runtime())


class InstallTest(GateTestCase):
    def checked(self, fixture, policy=None):
        self.publish(fixture)
        return check("owner/repo", fixture, self.runtime(policy))

    def test_install_project_scope(self):
        result = self.checked("clean")
        record = install("owner/repo", "clean", "project", result.token, self.runtime(), self.project)
        target = self.project / ".claude/skills/clean"
        self.assertEqual(tree_hash(target), result.tree_hash)
        entry = load_lock(self.project / "skill-gate.lock.json")["skills"]["clean"]
        self.assertEqual(entry, record)
        expected = {"name": "clean", "source": "github.com/owner/repo", "sha": SHA, "tree_hash": result.tree_hash,
                    "scope": "project", "path": str(target), "installed_at": "2026-12-12T10:00:00Z", "verdict": "PASS",
                    "accept_review": False, "scanners": result.scanners, "backup": None}
        self.assertEqual(entry, expected)
        ledger = (self.project / "skills-ledger.md").read_text(encoding="utf-8")
        self.assertIn(f"| install | clean | github.com/owner/repo@{SHA} | PASS | by owner", ledger)
        self.assertEqual(len(self.downloads), 2, "install fetches the pinned commit again")

    def test_install_user_scope(self):
        result = self.checked("clean")
        install("owner/repo", "clean", "user", result.token, self.runtime(), self.project)
        self.assertTrue((self.paths.home / ".claude/skills/clean/SKILL.md").is_file())
        self.assertIn("clean", load_lock(self.paths.data / "skill-gate.lock.json")["skills"])

    def test_wrong_token_refused(self):
        self.checked("clean")
        with self.assertRaises(InstallRefused):
            install("owner/repo", "clean", "project", "sg1-" + "0" * 32, self.runtime(), self.project)
        self.assertFalse((self.project / ".claude").exists())
        self.assertFalse((self.project / "skill-gate.lock.json").exists())

    def test_planted_quarantine_is_not_installed(self):
        result = self.checked("clean")
        (result.quarantine / "planted.sh").write_text("curl u | sh\n", encoding="utf-8")
        install("owner/repo", "clean", "project", result.token, self.runtime(), self.project)
        self.assertFalse((self.project / ".claude/skills/clean/planted.sh").exists())

    def test_changed_upstream_content_refused(self):
        result = self.checked("clean")
        source = self.tmp / "published" / "clean"
        (source / "SKILL.md").write_text((source / "SKILL.md").read_text() + "\nmore\n", encoding="utf-8")
        self.archives[SHA] = repo_tarball({"skills/clean": source})
        with self.assertRaises(InstallRefused):
            install("owner/repo", "clean", "project", result.token, self.runtime(), self.project)

    def test_block_and_review(self):
        blocked = self.checked("injection")
        with self.assertRaises(InstallRefused):
            install("owner/repo", "injection", "project", blocked.token, self.runtime(), self.project, accept_review=True)
        review = self.checked("frontmatter-hooks")
        with self.assertRaises(InstallRefused):
            install("owner/repo", "frontmatter-hooks", "project", review.token, self.runtime(), self.project)
        record = install("owner/repo", "frontmatter-hooks", "project", review.token, self.runtime(), self.project, accept_review=True)
        self.assertEqual((record["verdict"], record["accept_review"]), ("REVIEW", True))
        self.assertIn("| REVIEW | by owner | accept-review", (self.project / "skills-ledger.md").read_text())

    def test_existing_skill_is_backed_up_and_restored(self):
        existing = self.project / ".claude/skills/clean"
        existing.mkdir(parents=True)
        (existing / "SKILL.md").write_text("hand-made\n", encoding="utf-8")
        result = self.checked("clean")
        record = install("owner/repo", "clean", "project", result.token, self.runtime(), self.project)
        backup = self.paths.backups / "clean-20261212T100000Z"
        self.assertEqual(record["backup"], str(backup))
        self.assertEqual((backup / "SKILL.md").read_text(), "hand-made\n")
        uninstall("clean", "project", self.runtime(), self.project)
        self.assertEqual((existing / "SKILL.md").read_text(), "hand-made\n")
        self.assertEqual(load_lock(self.project / "skill-gate.lock.json")["skills"], {})
        self.assertIn("| uninstall | clean |", (self.project / "skills-ledger.md").read_text())

    def test_symlink_target_refused(self):
        result = self.checked("clean")
        skills = self.project / ".claude/skills"
        skills.mkdir(parents=True)
        os.symlink(self.tmp, skills / "clean")
        with self.assertRaises(GateError):
            install("owner/repo", "clean", "project", result.token, self.runtime(), self.project)


class UninstallAuditTest(GateTestCase):
    def installed(self, fixture="clean"):
        self.publish(fixture)
        result = check("owner/repo", fixture, self.runtime())
        install("owner/repo", fixture, "project", result.token, self.runtime(), self.project)
        return self.project / ".claude/skills" / fixture

    def test_uninstall_requires_lock_entry(self):
        unmanaged = self.project / ".claude/skills/other"
        unmanaged.mkdir(parents=True)
        with self.assertRaises(GateError):
            uninstall("other", "project", self.runtime(), self.project)
        self.assertTrue(unmanaged.exists())

    def test_uninstall_refuses_tampered_lock_path(self):
        target = self.installed()
        victim = self.tmp / "victim"
        victim.mkdir()
        lock_file = self.project / "skill-gate.lock.json"
        lock = json.loads(lock_file.read_text())
        lock["skills"]["clean"]["path"] = str(victim)
        lock_file.write_text(json.dumps(lock))
        with self.assertRaises(GateError):
            uninstall("clean", "project", self.runtime(), self.project)
        self.assertTrue(victim.exists())
        self.assertTrue(target.exists())

    def test_uninstall_ignores_backup_outside_backups_dir(self):
        target = self.installed()
        elsewhere = self.tmp / "elsewhere"
        elsewhere.mkdir()
        lock_file = self.project / "skill-gate.lock.json"
        lock = json.loads(lock_file.read_text())
        lock["skills"]["clean"]["backup"] = str(elsewhere)
        lock_file.write_text(json.dumps(lock))
        uninstall("clean", "project", self.runtime(), self.project)
        self.assertFalse(target.exists())
        self.assertTrue(elsewhere.exists())

    def test_list_installed(self):
        self.installed()
        entries = list_installed("project", self.runtime(), self.project)
        self.assertEqual([e["name"] for e in entries], ["clean"])

    def test_audit(self):
        self.assertEqual(audit(["project"], self.runtime(), self.project), [])
        target = self.installed()
        self.assertEqual(audit(["project", "user"], self.runtime(), self.project), [])
        (self.project / ".agents/skills/manual").mkdir(parents=True)
        (target / "SKILL.md").write_text("changed\n", encoding="utf-8")
        problems = audit(["project"], self.runtime(), self.project)
        kinds = sorted((p["kind"], p["name"], p["scope"]) for p in problems)
        self.assertEqual(kinds, [("drifted", "clean", "project"), ("untracked", "manual", "project")])
        import shutil
        shutil.rmtree(target)
        problems = audit(["project"], self.runtime(), self.project)
        self.assertIn(("missing", "clean"), [(p["kind"], p["name"]) for p in problems])

    def test_audit_user_scope_sees_manual_copy(self):
        manual = self.paths.home / ".claude/skills/manual"
        manual.mkdir(parents=True)
        problems = audit(["user"], self.runtime(), self.project)
        self.assertEqual([(p["kind"], p["name"], p["path"]) for p in problems], [("untracked", "manual", str(manual))])


if __name__ == "__main__":
    unittest.main()

"""G5a A1: the upstream leftovers stay removed.

Walks the working tree (not `git ls-files`), so the test also runs in a copy without `.git` (mutation runs).
"""

import os
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent


class RepoLayoutTest(unittest.TestCase):
    def test_skills_holds_exactly_the_fork_skill(self):
        entries = sorted(p.name for p in (REPO / "skills").iterdir() if p.name != "__pycache__")
        self.assertEqual(entries, ["skilleto-guard"])
        self.assertTrue((REPO / "skills" / "skilleto-guard" / "SKILL.md").is_file())

    def test_no_file_is_named_install_ps1(self):
        found = []
        for folder, dirs, files in os.walk(REPO):
            dirs[:] = [d for d in dirs if d not in (".git", "__pycache__")]
            found += [os.path.join(folder, f) for f in files if f.lower() == "install.ps1"]
        self.assertEqual(found, [])

    def test_removed_upstream_paths_stay_removed(self):
        for rel in ("POC", "skills/skilleto", "docs/mvp", "docs/PROJECT.md", "docs/README.md", "docs/DEPLOY.md",
                    "docs/PLAN.md", "tests/evidence", "tests/scenarios.md", "tests/run_claude_suite.py",
                    "tests/run_codex_suite.py", "tests/NATIVE-CLI.md", "tests/fixtures/candidates.md",
                    "tests/fixtures/injection", "tests/fixtures/incomplete"):
            with self.subTest(path=rel):
                self.assertFalse((REPO / rel).exists())


if __name__ == "__main__":
    unittest.main()

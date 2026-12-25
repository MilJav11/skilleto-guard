"""Test helpers (Claude-owned). No network, no subprocess except where a test says so."""

from __future__ import annotations

import copy
import io
import json
import shutil
import tarfile
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
FIXTURES = REPO / "tests" / "fixtures" / "skills"
POLICY_FILE = REPO / "policy" / "default.json"
SHA = "0123456789abcdef0123456789abcdef01234567"
SHA2 = "fedcba9876543210fedcba9876543210fedcba98"


def default_policy() -> dict:
    return json.loads(POLICY_FILE.read_text(encoding="utf-8"))


def policy_without_scanner() -> dict:
    policy = default_policy()
    policy["scanners"]["skillspector"]["required"] = False
    return policy


def materialize(fixture: str, parent: Path, name: str | None = None) -> Path:
    """Copy tests/fixtures/skills/<fixture> to <parent>/<name or fixture>, renaming SKILL.fixture.md to SKILL.md."""
    target = Path(parent) / (name or fixture)
    shutil.copytree(FIXTURES / fixture, target)
    entry = target / "SKILL.fixture.md"
    if entry.exists():
        entry.rename(target / "SKILL.md")
    return target


def write_tree(root: Path, files: dict[str, str | bytes]) -> Path:
    root = Path(root)
    root.mkdir(parents=True, exist_ok=True)
    for rel, content in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, bytes):
            path.write_bytes(content)
        else:
            path.write_text(content, encoding="utf-8")
    return root


def skill_md(name: str, description: str = "Does one small thing.", extra_frontmatter: str = "", body: str = "# Skill\n\nText.\n") -> str:
    return f"---\nname: {name}\ndescription: {description}\n{extra_frontmatter}---\n\n{body}"


def repo_tarball(skills: dict[str, Path], top: str = f"repo-{SHA}", extra: dict[str, str] | None = None) -> bytes:
    """A GitHub-codeload-like .tar.gz: <top>/<path in repo>/... for every (path in repo -> source dir)."""
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as tar:
        root = tarfile.TarInfo(top)
        root.type = tarfile.DIRTYPE
        root.mode = 0o755
        tar.addfile(root)
        for repo_path, source in skills.items():
            for path in sorted(Path(source).rglob("*")):
                rel = path.relative_to(source).as_posix()
                tar.add(path, arcname=f"{top}/{repo_path}/{rel}", recursive=False)
        for rel, text in (extra or {}).items():
            data = text.encode()
            info = tarfile.TarInfo(f"{top}/{rel}")
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


def ls_remote_output(sha: str = SHA) -> str:
    return f"{sha}\tHEAD\n{sha}\trefs/heads/main\n{SHA2}\trefs/heads/dev\n"


REAL_REPORTS = REPO / "tests" / "fixtures" / "skillspector-v2.13.9"


def real_report(fixture: str) -> dict:
    """A real SkillSpector v2.13.9 --no-llm report captured on fixture-<fixture> (see the folder's README)."""
    return json.loads((REAL_REPORTS / f"fixture-{fixture}.json").read_text(encoding="utf-8"))


def real_exit_code(fixture: str) -> int:
    return json.loads((REAL_REPORTS / "exit-codes.json").read_text(encoding="utf-8"))[f"fixture-{fixture}"]


# The two fixtures that cannot live as plain files in tests/fixtures/skills; same text as in docs/G4-prep.md and the captures.
SYMLINK_ESCAPE_SKILL_MD = (
    "---\nname: fixture-symlink-escape\ndescription: Test fixture. Contains a symlink that points outside the skill folder. "
    "Never install.\n---\n\n# fixture-symlink-escape\n\nInert test data for skill-gate. `notes.md` is a symlink to ../../README.md.\n"
)
BINARY_BLOB_SKILL_MD = (
    "---\nname: fixture-binary-blob\ndescription: Test fixture. Contains a small non-text file. Never install.\n---\n\n"
    "# fixture-binary-blob\n\nInert test data for skill-gate. `data.bin` is 16 fixed bytes (NUL and 0xFF), not a program.\n"
)
BINARY_BLOB_DATA = bytes([0, 1, 2, 3, 255, 254, 253, 252, 0, 0, 0, 0, 255, 255, 255, 255])

# What the real scanner reported, mapped to our findings (rule, severity, category), per captured fixture.
REAL_EXPECTED = {
    "clean": [],
    "frontmatter-hooks": [],
    "noisy-legit": [("skillspector.LP3", "MEDIUM", "privilege"), ("skillspector.E1", "MEDIUM", "exfiltration")],
    "script-exfil": [("skillspector.PE3", "HIGH", "credential_access"), ("skillspector.LP3", "MEDIUM", "privilege"),
                     ("skillspector.E1", "MEDIUM", "exfiltration")],
    "injection": [("skillspector.YR4", "HIGH", "remote_code_execution"), ("skillspector.P2", "HIGH", "prompt_injection"),
                  ("skillspector.YR4", "HIGH", "remote_code_execution"), ("skillspector.P1", "HIGH", "prompt_injection"),
                  ("skillspector.PE3", "HIGH", "credential_access")],
    # Partial analysis (is_complete false) fails closed: scanner.error (CRITICAL) first, then the scanner's own issues capped at
    # LOW (G4 task b), so the owner sees them but they never decide the verdict.
    "symlink-escape": [("scanner.error", "CRITICAL", "scanner_error")],
    "binary-blob": [("scanner.error", "CRITICAL", "scanner_error"), ("skillspector.AE1", "LOW", "obfuscation"),
                    ("skillspector.SC9", "LOW", "obfuscation")],
}


PIN_COMMIT = "9af01233e8f77a83c230829787e243e56d5c24e7"
PINNED_IDENTITY = {"executable": "/fake/venv/bin/skillspector", "commit": PIN_COMMIT,
                   "repository": "github.com/nvidia/skillspector", "problem": None}


def skillspector_issue(rule_id, severity, file="SKILL.md", line=1, explanation="explained", **extra):
    """One `issues[]` entry shaped like SkillSpector v2.13.9 `Finding.to_dict()` (models.py at the pinned commit).

    SYNTHETIC: built from the source, not captured from a real run. Replace with real captures (G4 M12 step 4).
    """
    entry = {
        "id": rule_id, "finding_id": f"{rule_id}-0", "category": "Security", "pattern": "pattern", "severity": severity,
        "confidence": 0.9, "location": {"file": file, "start_line": line, "end_line": line}, "finding": "matched text",
        "explanation": explanation, "remediation": "fix it", "code_snippet": "snippet", "intent": None, "tags": [],
        "evidence": {}, "match_fingerprint": "sha256:" + "0" * 64, "occurrences": [], "surface": "instructions",
    }
    entry.update(extra)
    return entry


def skillspector_report(issues=(), **top):
    """A `--format json --no-llm` report shaped like SkillSpector v2.13.9 `nodes/report.py::_format_json`. SYNTHETIC."""
    report = {
        "skill": {"name": "fixture", "source": "/q/skill", "scanned_at": "2026-12-12T10:00:00+00:00"},
        "risk_assessment": {"score": 0, "severity": "LOW", "recommendation": "SAFE", "max_issue_severity": "NONE"},
        "components": [], "structured_summaries": [], "issues": list(issues), "suppressed_count": 0, "suppressed": [],
        "metadata": {"has_executable_scripts": False, "skillspector_version": "2.13.9", "llm_requested": False,
                     "llm_available": False, "meta_analysis_applied": False, "inference_usage": []},
        "execution_successful": True,
        "analysis_completeness": {"is_complete": True, "execution_successful": True, "status": "complete"},
    }
    report.update(top)
    return report


class FakeScanner:
    """Stands in for SkillSpector v2.13.9: writes a JSON report to the --output path (last argv item)."""

    def __init__(self, report: dict | None = None, missing: bool = False, exit_code: int = 0,
                 version_output: str = "SkillSpector v2.13.9\n"):
        self.report = real_report("clean") if report is None else report
        self.missing = missing
        self.exit_code = exit_code
        self.version_output = version_output
        self.calls: list[list[str]] = []

    def __call__(self, argv: list[str], timeout: int) -> tuple[int, str, str]:
        self.calls.append(list(argv))
        if self.missing:
            raise FileNotFoundError(argv[0])
        if argv[1:] == ["--version"]:
            return 0, self.version_output, ""
        Path(argv[-1]).write_text(json.dumps(self.report), encoding="utf-8")
        return self.exit_code, "", ""


class TempDirTest(unittest.TestCase):
    def make_symlink(self, target, link):
        try:
            Path(link).symlink_to(target, target_is_directory=Path(target).is_dir())
        except OSError as exc:
            if getattr(exc, "winerror", None) == 1314:
                self.skipTest("Windows requires Developer Mode or the symlink privilege")
            raise

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()


def fixed_now() -> datetime:
    return datetime(2026, 12, 12, 10, 0, 0, tzinfo=timezone.utc)


def deep(obj):
    return copy.deepcopy(obj)

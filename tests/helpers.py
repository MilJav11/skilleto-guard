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


class FakeScanner:
    """Stands in for SkillSpector: writes a JSON report to the --output path (last argv item)."""

    def __init__(self, report: dict | None = None, missing: bool = False):
        self.report = {"findings": []} if report is None else report
        self.missing = missing
        self.calls: list[list[str]] = []

    def __call__(self, argv: list[str], timeout: int) -> tuple[int, str, str]:
        self.calls.append(list(argv))
        if self.missing:
            raise FileNotFoundError(argv[0])
        if argv[1:] == ["--version"]:
            return 0, "skillspector 9.9.9-fake\n", ""
        Path(argv[-1]).write_text(json.dumps(self.report), encoding="utf-8")
        return 0, "", ""


class TempDirTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()


def fixed_now() -> datetime:
    return datetime(2026, 12, 12, 10, 0, 0, tzinfo=timezone.utc)


def deep(obj):
    return copy.deepcopy(obj)

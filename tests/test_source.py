import io
import tarfile
import unittest

from skill_gate.model import SourceError, UnsafeArchiveError
from skill_gate.source import Source, archive_url, fetch_skill, parse_source, resolve_sha
from tests.helpers import SHA, SHA2, TempDirTest, repo_tarball, skill_md, write_tree


class ParseSourceTest(unittest.TestCase):
    def test_accepted_forms(self):
        cases = {
            "owner/repo": ("owner", "repo", None),
            "owner/repo@v1.2": ("owner", "repo", "v1.2"),
            "github.com/Own-er/re.po_x": ("Own-er", "re.po_x", None),
            "https://github.com/owner/repo": ("owner", "repo", None),
            "https://github.com/owner/repo.git@feature/x": ("owner", "repo", "feature/x"),
            f"owner/repo@{SHA}": ("owner", "repo", SHA),
        }
        for text, expected in cases.items():
            src = parse_source(text)
            self.assertEqual((src.owner, src.repo, src.ref), expected, text)
        src = parse_source("owner/repo.git")
        self.assertEqual((src.repo, src.canonical, src.git_url), ("repo", "github.com/owner/repo", "https://github.com/owner/repo.git"))

    def test_rejected_forms(self):
        for text in ["", "owner", "owner/repo/extra", "gitlab.com/o/r", "https://evil.example.invalid/github.com/o/r",
                     "http://github.com/o/r", "o/r@", "o/r@-x", "o/r@a..b", "o/r@/abs", "o/..", "o/.", "-o/r",
                     "o/r@a b", "o/r;rm", "o/r@x\n", "git@github.com:o/r.git", "o" * 40 + "/r"]:
            with self.assertRaises(SourceError, msg=repr(text)):
                parse_source(text)


class ResolveTest(unittest.TestCase):
    LS = (
        f"{SHA}\tHEAD\n{SHA}\trefs/heads/main\n{SHA2}\trefs/heads/dev\n"
        f"{'1' * 40}\trefs/tags/v1\n{'2' * 40}\trefs/tags/v1^{{}}\n{'3' * 40}\trefs/tags/v2\n{SHA2}\trefs/heads/v2\n"
        f"{'4' * 40}\trefs/heads/abc123\n"
    )

    def ls(self, url):
        self.urls.append(url)
        return self.LS

    def setUp(self):
        self.urls = []

    def resolve(self, text):
        return resolve_sha(parse_source(text), self.ls)

    def test_full_sha_needs_no_lookup(self):
        def boom(url):
            raise AssertionError("must not call ls_remote")
        self.assertEqual(resolve_sha(parse_source("o/r@" + SHA.upper()), boom), SHA)

    def test_branch_tag_head(self):
        self.assertEqual(self.resolve("o/r"), SHA)
        self.assertEqual(self.resolve("o/r@dev"), SHA2)
        self.assertEqual(self.resolve("o/r@v1"), "2" * 40, "peeled tag wins")
        self.assertEqual(self.resolve("o/r@abc123"), "4" * 40, "hex-looking branch name is a branch")
        self.assertEqual(self.urls[0], "https://github.com/o/r.git")

    def test_unresolvable(self):
        for text in ["o/r@nope", "o/r@0123abc", "o/r@v2"]:
            with self.assertRaises(SourceError, msg=text):
                self.resolve(text)


class FetchTest(TempDirTest):
    def setUp(self):
        super().setUp()
        self.src = parse_source("owner/repo")
        self.skill = write_tree(self.tmp / "src" / "foo", {"SKILL.md": skill_md("foo"), "references/r.md": "r"})
        self.calls = []

    def download_of(self, data):
        def download(url, max_bytes):
            self.calls.append((url, max_bytes))
            return data
        return download

    def fetch(self, data, name="foo", dest=None):
        dest = dest or self.tmp / "q" / "foo"
        return fetch_skill(self.src, SHA, name, dest, self.download_of(data), 50_000_000), dest

    def test_archive_url(self):
        self.assertEqual(archive_url(self.src, SHA), f"https://codeload.github.com/owner/repo/tar.gz/{SHA}")

    def test_extracts_only_the_skill(self):
        other = write_tree(self.tmp / "src" / "bar", {"SKILL.md": skill_md("bar")})
        data = repo_tarball({"skills/foo": self.skill, "skills/bar": other}, extra={"README.md": "x"})
        path, dest = self.fetch(data)
        self.assertEqual(path, "skills/foo")
        self.assertEqual(sorted(p.relative_to(dest).as_posix() for p in dest.rglob("*") if p.is_file()),
                         ["SKILL.md", "references/r.md"])
        self.assertEqual(self.calls, [(archive_url(self.src, SHA), 50_000_000)])

    def test_not_found_and_ambiguous(self):
        with self.assertRaises(SourceError):
            self.fetch(repo_tarball({"skills/foo": self.skill}), name="missing")
        data = repo_tarball({"a/foo": self.skill, "b/foo": self.skill})
        with self.assertRaises(SourceError):
            self.fetch(data)

    def test_dest_must_not_exist(self):
        dest = self.tmp / "exists"
        dest.mkdir()
        with self.assertRaises(SourceError):
            self.fetch(repo_tarball({"skills/foo": self.skill}), dest=dest)

    def _tar_with(self, *extra_members):
        buffer = io.BytesIO()
        top = f"repo-{SHA}/skills/foo"
        with tarfile.open(fileobj=buffer, mode="w:gz") as tar:
            data = skill_md("foo").encode()
            info = tarfile.TarInfo(f"{top}/SKILL.md")
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
            for member in extra_members:
                tar.addfile(member, io.BytesIO(b"evil") if member.isfile() else None)
        return buffer.getvalue()

    def test_traversal_and_absolute_links_are_unsafe(self):
        traversal = tarfile.TarInfo(f"repo-{SHA}/skills/foo/../../../../evil.txt")
        traversal.size = 4
        link = tarfile.TarInfo(f"repo-{SHA}/skills/foo/passwd")
        link.type = tarfile.SYMTYPE
        link.linkname = "/etc/passwd"
        for member in [traversal, link]:
            with self.subTest(member=member.name):
                with self.assertRaises(UnsafeArchiveError):
                    self.fetch(self._tar_with(member), dest=self.tmp / "q" / member.name.rsplit("/", 1)[-1])
        self.assertFalse((self.tmp / "evil.txt").exists())
        self.assertEqual([p.name for p in self.tmp.rglob("evil.txt")], [])

    def test_not_a_tarball(self):
        with self.assertRaises(UnsafeArchiveError):
            self.fetch(b"<html>not found</html>")

    def test_too_many_members(self):
        many = write_tree(self.tmp / "many" / "foo", {"SKILL.md": skill_md("foo"), **{f"f{i}.md": "x" for i in range(2001)}})
        with self.assertRaises(UnsafeArchiveError):
            self.fetch(repo_tarball({"skills/foo": many}))


if __name__ == "__main__":
    unittest.main()

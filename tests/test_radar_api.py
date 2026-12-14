"""G4f F3a: the GitHub API fetcher (realio), radar/sources.json validation and radar/seen.json. Spec and tests by Claude.

No test here touches the network: realio._api_open (the one seam that opens a connection) is replaced by a fake.
"""

import email.message
import io
import json
import os
import re
import urllib.error
import urllib.request
from unittest import mock

from skill_gate import realio
from skill_gate.model import GateError, SourceError
from skill_gate.radar import RadarConfig, load_config, load_seen, save_seen
from tests.helpers import SHA, SHA2, TempDirTest

API = "https://api.github.com/repos/owner/repo"


class FakeHttpResponse:
    """What urllib's opener returns on success: a context manager with status, headers and read(n)."""

    def __init__(self, status=200, headers=None, body=b""):
        self.status = status
        self.headers = email.message.Message()
        for key, value in (headers or {}).items():
            self.headers[key] = value
        self._body = io.BytesIO(body)

    def read(self, n=-1):
        return self._body.read(n)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def http_error(status, body=b"", headers=None, url=API):
    hdrs = email.message.Message()
    for key, value in (headers or {}).items():
        hdrs[key] = value
    return urllib.error.HTTPError(url, status, "reason", hdrs, io.BytesIO(body))


class GithubApiGetTest(TempDirTest):
    def call(self, response=None, error=None, url=API, **kwargs):
        seen = []

        def fake_open(request, timeout):
            seen.append((request, timeout))
            if error is not None:
                raise error
            return response

        with mock.patch.object(realio, "_api_open", fake_open):
            try:
                return realio.github_api_get(url, **kwargs), seen
            except Exception as caught:
                caught.requests = seen
                raise

    def test_returns_status_lowercase_headers_and_body(self):
        resp = FakeHttpResponse(200, {"X-RateLimit-Remaining": "42", "ETag": "abc"}, b'{"a": 1}')
        out, seen = self.call(resp)
        self.assertEqual(out.status, 200)
        self.assertEqual(out.body, b'{"a": 1}')
        self.assertEqual(out.headers["x-ratelimit-remaining"], "42")
        self.assertEqual(out.headers["etag"], "abc")
        self.assertTrue(all(key == key.lower() for key in out.headers))
        self.assertEqual(len(seen), 1)

    def test_sends_exactly_the_documented_headers_and_no_credentials(self):
        env = {"GITHUB_TOKEN": "ghp_secretvalue1", "GH_TOKEN": "ghp_secretvalue2", "GITHUB_PAT": "ghp_secretvalue3"}
        with mock.patch.dict(os.environ, env):
            _, seen = self.call(FakeHttpResponse(200, {}, b"{}"))
        request, timeout = seen[0]
        self.assertEqual(request.full_url, API)
        self.assertEqual(request.get_method(), "GET")
        self.assertEqual(request.get_header("Accept"), "application/vnd.github+json")
        self.assertEqual(request.get_header("User-agent"), "skill-gate")
        self.assertEqual(request.get_header("X-github-api-version"), realio.GITHUB_API_VERSION)
        self.assertRegex(realio.GITHUB_API_VERSION, r"^\d{4}-\d{2}-\d{2}$")
        self.assertFalse(request.has_header("Authorization"))
        self.assertFalse(request.data)
        for value in request.header_items():
            self.assertNotIn("ghp_secret", " ".join(value))
        self.assertGreater(timeout, 0)
        self.assertLessEqual(timeout, 60)

    def test_only_https_api_github_com_is_allowed(self):
        bad = [
            "http://api.github.com/repos/o/r",
            "https://github.com/o/r",
            "https://codeload.github.com/o/r/tar.gz/x",
            "https://api.github.com.evil.example/repos/o/r",
            "https://api.github.com@evil.example/repos/o/r",
            "https://evil.example/https://api.github.com/",
            "file:///etc/passwd",
            "api.github.com/repos/o/r",
            "",
        ]
        for url in bad:
            with self.subTest(url=url):
                with self.assertRaises(SourceError) as caught:
                    self.call(FakeHttpResponse(), url=url)
                self.assertEqual(caught.exception.requests, [])

    def test_http_error_statuses_are_returned_not_raised(self):
        out, _ = self.call(error=http_error(403, b'{"message": "rate limit"}', {"X-RateLimit-Remaining": "0", "Retry-After": "60"}))
        self.assertEqual(out.status, 403)
        self.assertEqual(out.headers["retry-after"], "60")
        self.assertEqual(out.headers["x-ratelimit-remaining"], "0")
        out, _ = self.call(error=http_error(404, b'{"message": "Not Found"}'))
        self.assertEqual((out.status, json.loads(out.body)), (404, {"message": "Not Found"}))

    def test_a_redirect_is_returned_as_a_status_and_never_followed(self):
        out, seen = self.call(error=http_error(302, b"", {"Location": "https://evil.example/x"}))
        self.assertEqual(out.status, 302)
        self.assertEqual(len(seen), 1)
        handler = realio._NoRedirect()
        for code in (301, 302, 303, 307, 308):
            request = urllib.request.Request(API)
            self.assertIsNone(handler.redirect_request(request, io.BytesIO(b""), code, "x", {}, "https://evil.example/"))
        handlers = realio._API_OPENER.handlers
        self.assertTrue(any(isinstance(h, realio._NoRedirect) for h in handlers))
        self.assertFalse(any(type(h) is urllib.request.HTTPRedirectHandler for h in handlers))

    def test_body_is_capped(self):
        out, _ = self.call(FakeHttpResponse(200, {}, b"x" * 100), max_bytes=100)
        self.assertEqual(len(out.body), 100)
        with self.assertRaises(SourceError) as caught:
            self.call(FakeHttpResponse(200, {}, b"x" * 101), max_bytes=100)
        self.assertIn("100", str(caught.exception))
        with self.assertRaises(SourceError):
            self.call(error=http_error(500, b"y" * 101), max_bytes=100)

    def test_default_cap_is_8_mb(self):
        self.assertEqual(realio.API_MAX_BYTES, 8 * 1024 * 1024)

    def test_network_failures_are_source_errors(self):
        for error in (urllib.error.URLError("dns"), TimeoutError("slow"), ConnectionResetError("reset"), OSError("boom")):
            with self.subTest(error=error):
                with self.assertRaises(SourceError):
                    self.call(error=error)


SOURCES = {
    "version": 1,
    "repos": ["anthropics/skills", "obra/superpowers", "mattpocock/skills", "vercel-labs/agent-skills"],
    "max_picks": 5,
    "budget": {"max_api_calls": 20, "max_checks": 5},
}


class LoadConfigTest(TempDirTest):
    def write(self, data, name="sources.json"):
        path = self.tmp / name
        path.write_text(data if isinstance(data, str) else json.dumps(data), encoding="utf-8")
        return path

    def with_(self, **changes):
        data = json.loads(json.dumps(SOURCES))
        for key, value in changes.items():
            if value is KeyError:
                data.pop(key, None)
            else:
                data[key] = value
        return data

    def test_the_owner_example_loads(self):
        config = load_config(self.write(SOURCES))
        self.assertEqual(config, RadarConfig(repos=("anthropics/skills", "obra/superpowers", "mattpocock/skills",
                                                    "vercel-labs/agent-skills"), max_picks=5, max_api_calls=20, max_checks=5))

    def test_defaults(self):
        config = load_config(self.write({"version": 1, "repos": ["a/b"]}))
        self.assertEqual((config.max_picks, config.max_api_calls, config.max_checks), (5, 20, 5))
        config = load_config(self.write({"version": 1, "repos": ["a/b"], "budget": {"max_checks": 2}}))
        self.assertEqual((config.max_api_calls, config.max_checks), (20, 2))

    def test_limits_are_inclusive(self):
        repos = [f"owner/repo{i}" for i in range(20)]
        config = load_config(self.write(self.with_(repos=repos, max_picks=1, budget={"max_api_calls": 50, "max_checks": 10})))
        self.assertEqual((len(config.repos), config.max_picks, config.max_api_calls, config.max_checks), (20, 1, 50, 10))

    def test_invalid_files_raise_gate_error(self):
        too_many = [f"owner/repo{i}" for i in range(21)]
        cases = {
            "not json": "{nope",
            "list": "[]",
            "null": "null",
            "unknown top key": self.with_(extra=1),
            "unknown budget key": self.with_(budget={"max_api_calls": 5, "max_fetches": 3}),
            "budget not object": self.with_(budget=[5]),
            "missing version": self.with_(version=KeyError),
            "version 2": self.with_(version=2),
            "version true": self.with_(version=True),
            "version string": self.with_(version="1"),
            "missing repos": self.with_(repos=KeyError),
            "repos not list": self.with_(repos="a/b"),
            "repos empty": self.with_(repos=[]),
            "repos 21": self.with_(repos=too_many),
            "repo not str": self.with_(repos=[1]),
            "repo duplicate": self.with_(repos=["a/b", "a/b"]),
            "repo duplicate case": self.with_(repos=["a/b", "A/B"]),
            "repo with ref": self.with_(repos=["a/b@main"]),
            "repo url": self.with_(repos=["https://github.com/a/b"]),
            "repo .git": self.with_(repos=["a/b.git"]),
            "repo three parts": self.with_(repos=["a/b/c"]),
            "repo dotdot": self.with_(repos=["../b"]),
            "repo space": self.with_(repos=[" a/b"]),
            "repo empty": self.with_(repos=[""]),
            "picks 0": self.with_(max_picks=0),
            "picks 6": self.with_(max_picks=6),
            "picks true": self.with_(max_picks=True),
            "picks string": self.with_(max_picks="5"),
            "picks float": self.with_(max_picks=5.0),
            "api calls 0": self.with_(budget={"max_api_calls": 0}),
            "api calls 51": self.with_(budget={"max_api_calls": 51}),
            "api calls negative": self.with_(budget={"max_api_calls": -1}),
            "api calls true": self.with_(budget={"max_api_calls": True}),
            "api calls string": self.with_(budget={"max_api_calls": "20"}),
            "api calls float": self.with_(budget={"max_api_calls": 20.5}),
            "checks 0": self.with_(budget={"max_checks": 0}),
            "checks 11": self.with_(budget={"max_checks": 11}),
            "checks true": self.with_(budget={"max_checks": True}),
            "oversize": " " * 70000 + json.dumps(SOURCES),
        }
        for label, data in cases.items():
            with self.subTest(label):
                with self.assertRaises(GateError):
                    load_config(self.write(data))

    def test_missing_file_or_directory_raise_gate_error(self):
        with self.assertRaises(GateError):
            load_config(self.tmp / "absent.json")
        (self.tmp / "dir.json").mkdir()
        with self.assertRaises(GateError):
            load_config(self.tmp / "dir.json")

    def test_invalid_utf8_raises_gate_error(self):
        path = self.tmp / "bad.json"
        path.write_bytes(b'{"version": 1, "repos": ["a/\xff"]}')
        with self.assertRaises(GateError):
            load_config(path)


class SeenTest(TempDirTest):
    def test_missing_file_is_empty(self):
        self.assertEqual(load_seen(self.tmp / "seen.json"), {})

    def test_round_trip_and_deterministic_file(self):
        path = self.tmp / "radar" / "seen.json"
        seen = {("obra/superpowers", "brainstorming"): SHA, ("anthropics/skills", "pdf"): SHA2}
        save_seen(path, seen)
        self.assertEqual(load_seen(path), seen)
        data = json.loads(path.read_text(encoding="utf-8"))
        self.assertEqual(data["version"], 1)
        self.assertEqual([(e["repo"], e["name"]) for e in data["seen"]],
                         [("anthropics/skills", "pdf"), ("obra/superpowers", "brainstorming")])
        self.assertEqual(sorted(data["seen"][0]), ["name", "repo", "sha"])
        first = path.read_text(encoding="utf-8")
        save_seen(path, dict(reversed(list(seen.items()))))
        self.assertEqual(path.read_text(encoding="utf-8"), first)
        self.assertEqual(sorted(os.listdir(path.parent)), ["seen.json"])

    def test_repo_keys_are_lowercased_on_load(self):
        path = self.tmp / "seen.json"
        path.write_text(json.dumps({"version": 1, "seen": [{"repo": "Obra/SuperPowers", "name": "x", "sha": SHA}]}), encoding="utf-8")
        self.assertEqual(load_seen(path), {("obra/superpowers", "x"): SHA})

    def test_invalid_files_raise_gate_error(self):
        good = {"repo": "a/b", "name": "x", "sha": SHA}
        cases = {
            "not json": "{nope",
            "list": "[]",
            "wrong version": {"version": 2, "seen": []},
            "missing seen": {"version": 1},
            "extra key": {"version": 1, "seen": [], "x": 1},
            "entry extra key": {"version": 1, "seen": [dict(good, x=1)]},
            "entry missing key": {"version": 1, "seen": [{"repo": "a/b", "name": "x"}]},
            "entry not object": {"version": 1, "seen": ["a/b"]},
            "bad repo": {"version": 1, "seen": [dict(good, repo="not a repo")]},
            "bad name": {"version": 1, "seen": [dict(good, name="Bad Name")]},
            "short sha": {"version": 1, "seen": [dict(good, sha="abc")]},
            "upper sha": {"version": 1, "seen": [dict(good, sha=SHA.upper())]},
            "duplicate": {"version": 1, "seen": [good, dict(good, repo="A/B")]},
        }
        for label, data in cases.items():
            with self.subTest(label):
                path = self.tmp / "seen.json"
                path.write_text(data if isinstance(data, str) else json.dumps(data), encoding="utf-8")
                with self.assertRaises(GateError):
                    load_seen(path)

    def test_oversize_file_is_refused(self):
        path = self.tmp / "seen.json"
        path.write_text(" " * (1024 * 1024 + 1) + json.dumps({"version": 1, "seen": []}), encoding="utf-8")
        with self.assertRaises(GateError):
            load_seen(path)

    def test_save_leaves_no_temp_file_when_it_fails(self):
        path = self.tmp / "seen.json"
        with self.assertRaises(GateError):
            save_seen(path, {("not a repo", "x"): SHA})
        self.assertEqual(list(self.tmp.iterdir()), [])

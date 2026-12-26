"""Real side effects for skill-gate: git ls-remote, archive download, scanner subprocess.

Every function is injectable into ``gate.Runtime`` so tests need no network.
All network and subprocess calls fail closed with ``SourceError``.
"""

from __future__ import annotations

import http.client
import os
import subprocess
import urllib.error
import urllib.request
from dataclasses import dataclass

from .model import SourceError

_GITHUB_PREFIX = "https://github.com/"
_CODELOAD_PREFIX = "https://codeload.github.com/"
_CHUNK = 64 * 1024

GITHUB_API_PREFIX = "https://api.github.com/"
GITHUB_API_VERSION = "2022-11-28"
API_MAX_BYTES = 8 * 1024 * 1024
API_TIMEOUT = 30


@dataclass(frozen=True)
class ApiResponse:
    status: int
    headers: dict[str, str]
    body: bytes


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Never follow a redirect: a 3xx must surface to the caller as an HTTPError."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_API_OPENER = urllib.request.build_opener(_NoRedirect)


def _api_open(request, timeout):
    """The only place a connection is opened; tests replace this seam."""
    return _API_OPENER.open(request, timeout=timeout)


def _lower_headers(headers) -> dict[str, str]:
    result: dict[str, str] = {}
    for name, value in headers.items():
        result[name.lower()] = value
    return result


def _read_capped(response, max_bytes: int, url: str) -> bytes:
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = response.read(_CHUNK)
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise SourceError(f"response exceeds the {max_bytes}-byte limit: {url}")
        chunks.append(chunk)
    return b"".join(chunks)


def github_api_get(url: str, max_bytes: int = API_MAX_BYTES) -> ApiResponse:
    """GET a GitHub API URL without credentials and without following redirects.

    HTTP error statuses (403, 404, 429, 3xx, ...) are returned, not raised.
    """
    if not isinstance(url, str) or not url.startswith(GITHUB_API_PREFIX):
        raise SourceError(f"only GitHub API URLs are allowed: {url!r}")
    request = urllib.request.Request(url, method="GET", headers={
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": GITHUB_API_VERSION,
        "User-Agent": "skill-gate",
    })
    try:
        response = _api_open(request, API_TIMEOUT)
    except urllib.error.HTTPError as error:
        body = _read_capped(error, max_bytes, url)
        return ApiResponse(error.code, _lower_headers(error.headers), body)
    except (urllib.error.URLError, TimeoutError, OSError) as error:
        raise SourceError(f"cannot fetch {url}: {error}") from None
    with response:
        body = _read_capped(response, max_bytes, url)
        return ApiResponse(response.status, _lower_headers(response.headers), body)


def _ls_remote_env() -> dict:
    return {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": os.environ.get("HOME", "/nonexistent"),
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_ASKPASS": "/bin/false",
        "SSH_ASKPASS": "/bin/false",
        "LANG": "C",
    }


def ls_remote(url: str) -> str:
    """Output of ``git ls-remote <url>`` for a https://github.com/ URL."""
    if not url.startswith(_GITHUB_PREFIX):
        raise SourceError(f"only GitHub sources are allowed: {url}")
    try:
        proc = subprocess.run(["git", "ls-remote", url], capture_output=True, text=True,
                              timeout=60, env=_ls_remote_env(), check=False)
    except subprocess.TimeoutExpired:
        raise SourceError(f"git ls-remote timed out after 60s: {url}") from None
    except OSError as error:
        raise SourceError(f"cannot run git ls-remote: {error}") from None
    if proc.returncode != 0:
        lines = (proc.stderr or "").strip().splitlines()
        detail = lines[-1][:200] if lines else f"exit code {proc.returncode}"
        raise SourceError(f"git ls-remote failed for {url}: {detail}")
    return proc.stdout


def download(url: str, max_bytes: int) -> bytes:
    """Download a codeload.github.com archive, capped at max_bytes."""
    if not url.startswith(_CODELOAD_PREFIX):
        raise SourceError(f"only codeload.github.com archives are allowed: {url}")
    request = urllib.request.Request(url, headers={"User-Agent": "skill-gate"})
    try:
        with urllib.request.urlopen(request, timeout=60) as response:
            chunks: list[bytes] = []
            total = 0
            while True:
                chunk = response.read(_CHUNK)
                if not chunk:
                    break
                total += len(chunk)
                if total > max_bytes:
                    raise SourceError(f"archive exceeds the {max_bytes}-byte limit: {url}")
                chunks.append(chunk)
    except SourceError:
        raise
    except (urllib.error.URLError, OSError, http.client.HTTPException) as error:
        raise SourceError(f"cannot download {url}: {error}") from None
    return b"".join(chunks)


def scanner_runner(argv: list[str], timeout: int) -> tuple[int, str, str]:
    """Run a scanner binary with a minimal environment; return (returncode, stdout, stderr)."""
    env = {k: os.environ[k] for k in ("PATH", "HOME", "LANG", "LC_ALL") if k in os.environ}
    report = None
    if os.name == "nt":
        env.update({k: os.environ[k] for k in ("SYSTEMROOT", "TEMP", "TMP", "USERPROFILE") if k in os.environ})
        env["PYTHONUTF8"] = "1"
        # SkillSpector 2.13.9 refuses --output on Windows. Capture JSON stdout
        # verbatim into the same private per-scan directory for the usual parser.
        if argv[1:2] == ["scan"] and argv[-2:-1] == ["--output"]:
            report, argv = argv[-1], argv[:-2]
    if report:
        with open(report, "xb") as out:
            proc = subprocess.run(argv, stdout=out, stderr=subprocess.PIPE, timeout=timeout, env=env)
        return proc.returncode, "", proc.stderr.decode("utf-8", "replace")
    proc = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, check=False, env=env)
    return proc.returncode, proc.stdout, proc.stderr

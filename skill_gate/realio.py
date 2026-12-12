"""Real side effects for skill-gate: git ls-remote, archive download, scanner subprocess.

Every function is injectable into ``gate.Runtime`` so tests need no network.
All network and subprocess calls fail closed with ``SourceError``.
"""

from __future__ import annotations

import os
import subprocess
import urllib.error
import urllib.request

from .model import SourceError

_GITHUB_PREFIX = "https://github.com/"
_CODELOAD_PREFIX = "https://codeload.github.com/"
_CHUNK = 64 * 1024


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
    except (urllib.error.URLError, OSError) as error:
        raise SourceError(f"cannot download {url}: {error}") from None
    return b"".join(chunks)


def scanner_runner(argv: list[str], timeout: int) -> tuple[int, str, str]:
    """Run a scanner binary with a minimal environment; return (returncode, stdout, stderr)."""
    env = {k: os.environ[k] for k in ("PATH", "HOME", "LANG", "LC_ALL") if k in os.environ}
    proc = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, check=False, env=env)
    return proc.returncode, proc.stdout, proc.stderr

"""Deterministic content hash of a skill directory tree."""

from __future__ import annotations

import hashlib
import os
import stat
from dataclasses import dataclass


@dataclass(frozen=True)
class Entry:
    path: str  # POSIX path, relative to the root
    kind: str  # "file" | "symlink" | "other"
    size: int
    digest: str  # sha256 hex of the file bytes, of the link target for symlinks, "" otherwise


def list_entries(root) -> list[Entry]:
    """Walk root without following symlinks; directories are not entries."""
    entries: list[Entry] = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        # With followlinks=False a symlink to a directory stays in dirnames and
        # is never descended into; it is still reported as one symlink entry.
        # Real directories are not entries: os.walk descends into them anyway.
        for name in filenames:
            full = os.path.join(dirpath, name)
            rel = os.path.relpath(full, root).replace(os.sep, "/")
            mode = os.lstat(full).st_mode
            if stat.S_ISLNK(mode):
                target = os.readlink(full)
                digest = hashlib.sha256(target.encode("utf-8", "surrogateescape")).hexdigest()
                entries.append(Entry(rel, "symlink", len(target), digest))
            elif stat.S_ISREG(mode):
                hasher = hashlib.sha256()
                size = 0
                with open(full, "rb") as handle:
                    while True:
                        chunk = handle.read(65536)
                        if not chunk:
                            break
                        hasher.update(chunk)
                        size += len(chunk)
                entries.append(Entry(rel, "file", size, hasher.hexdigest()))
            else:
                entries.append(Entry(rel, "other", 0, ""))
        for name in dirnames:
            full = os.path.join(dirpath, name)
            if stat.S_ISLNK(os.lstat(full).st_mode):
                rel = os.path.relpath(full, root).replace(os.sep, "/")
                target = os.readlink(full)
                digest = hashlib.sha256(target.encode("utf-8", "surrogateescape")).hexdigest()
                entries.append(Entry(rel, "symlink", len(target), digest))
    entries.sort(key=lambda entry: entry.path)
    return entries


def tree_hash(root) -> str:
    hasher = hashlib.sha256()
    for entry in list_entries(root):
        hasher.update(f"{entry.kind}\0{entry.path}\0{entry.digest}\n".encode("utf-8", "surrogateescape"))  # names are bytes
    return hasher.hexdigest()

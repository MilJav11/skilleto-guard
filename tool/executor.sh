#!/usr/bin/env bash
# tool/executor.sh: thin shim to the canonical Mistral executor. Same file in every repo; do not edit here.
# Source: ~/projects/_shared/templates/executor-shim.sh. Design: ~/projects/_shared/docs/EXECUTOR_DESIGN.md.
# Usage: tool/executor.sh [--model <name>] <spec-file> [run-name]
#
# Runs only the executor merged into ~/projects/_shared main, and only if its sha256 equals
# EXECUTOR_SHA256 in tool/executor.env (owner-edited). The file is hashed and run from a private copy.
# Exit 2 on any problem here; all other exit codes come from the executor.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$(git -C "$here" rev-parse --show-toplevel 2>/dev/null)" || { echo "executor-shim: not inside a git repo" >&2; exit 2; }
env_file="$root/tool/executor.env"
if [ ! -f "$env_file" ] || [ -L "$env_file" ]; then
  echo "executor-shim: $env_file missing (or a symlink)" >&2; exit 2
fi
pins="$(sed -n 's/^EXECUTOR_SHA256=\([0-9a-f]\{64\}\)[[:space:]]*$/\1/p' "$env_file")"
if [ -z "$pins" ] || [ "$(printf '%s\n' "$pins" | wc -l)" -ne 1 ]; then
  echo "executor-shim: tool/executor.env needs exactly one EXECUTOR_SHA256=<64 hex>" >&2; exit 2
fi
shared="$HOME/projects/_shared"
tmpd="$(mktemp -d "${TMPDIR:-/tmp}/executor-shim.XXXXXX")"
trap 'rm -rf "$tmpd"' EXIT
if ! git -C "$shared" cat-file blob refs/heads/main:bin/executor.sh > "$tmpd/executor.sh" 2>/dev/null; then
  echo "executor-shim: cannot read bin/executor.sh from main in $shared" >&2; exit 2
fi
actual="$(sha256sum "$tmpd/executor.sh" | cut -d' ' -f1)"
if [ "$actual" != "$pins" ]; then
  echo "executor-shim: pin mismatch: $shared main:bin/executor.sh is $actual, tool/executor.env pins $pins" >&2
  echo "executor-shim: the owner updates the pin after reviewing the change; never edit executor.env yourself" >&2
  exit 2
fi
rc=0
bash "$tmpd/executor.sh" --repo "$root" "$@" || rc=$?
exit "$rc"

#!/usr/bin/env bash
# Mistral executor via the Vibe CLI (headless), one task per run.
# Usage: tool/executor.sh <prompt-file> [run-name]
#
# Safety model (adapted from ~/projects/nahradi-ma-ai-web/tool/executor.sh, AI_WORKFLOW section 4):
# - Vibe gets FILE TOOLS ONLY (read_file, edit, write_file). bash is never enabled: Mistral cannot run
#   git, tests, installers or network commands. Claude runs tests and reviews the diff after the run.
# - --workdir is the repo root; ~/.vibe has outside_workdir = "deny".
# - Write ALLOWLIST instead of "protected paths must be clean": this repo has uncommitted work between
#   owner-approved commits, so the wrapper hashes every file (except .git) before and after the run.
#   Any created, changed or deleted file outside the allowlist fails the run with exit 5.
#   Allowed: skill_gate/*.py (except model.py, policy.py, claude_hook.py, scanner_map.py, scanner_pin.py, unicode_check.py, try_project.py: security-critical, Claude only), bin/.
#   install.sh is not allowed: the install path is security-critical, Claude only (owner, G5c 2026-12-14).
# - HEAD must not move (the executor never commits): exit 5.
# - Goes through ai-safe with AI_KEY=vibe (Vibe allowance). Keys are never read or printed here.
# - Model passed explicitly: alias large4 = mistral-large-4 in ~/.vibe/config.toml.
#   --max-price cannot fire (catalog prices are 0); --max-tokens is the real cap.
# - Quota/billing/rate-limit errors: exit 6, STOP and report to the owner, never retry silently.
#
# Exit codes: 0 ok | 2 refused before start | 3 Vibe time limit | 4 Vibe failed/unfinished
#             5 file outside the allowlist touched, or HEAD moved | 6 quota/limit/billing error (STOP)
#             124 hard timeout
set -euo pipefail
prompt_file="${1:?prompt file required}"
name="${2:-run-$(date +%Y%m%d-%H%M%S)}"
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"
[ -r "$prompt_file" ] || { echo "executor: prompt file not readable: $prompt_file" >&2; exit 2; }
prompt_file="$(realpath "$prompt_file")"
case "$name" in *[!A-Za-z0-9._-]*|"") echo "executor: bad run name" >&2; exit 2 ;; esac
py="$HOME/.local/bin/python3.12"
[ -x "$py" ] || { echo "executor: $py missing" >&2; exit 2; }

branch="$(git symbolic-ref --short HEAD 2>/dev/null || true)"
case "$branch" in
  agent/*) ;;
  *) echo "executor: refusing to run on branch '${branch:-detached}' (agent/* only)" >&2; exit 2 ;;
esac

out="${TMPDIR:-/tmp}/skilleto-guard-executor/$name"
[ -e "$out" ] && { echo "executor: run dir exists, pick another name: $out" >&2; exit 2; }
mkdir -p "$out"

# Content snapshot of the whole worktree (relative path -> sha256), .git excluded.
snapshot() {
  "$py" -I - "$root" <<'PY'
import hashlib, os, sys
root = sys.argv[1]
for d, dirs, files in os.walk(root):
    dirs[:] = sorted(x for x in dirs if x not in (".git", "__pycache__"))
    for f in sorted(files):
        p = os.path.join(d, f)
        rel = os.path.relpath(p, root)
        if os.path.islink(p):
            print(f"link:{os.readlink(p)}\t{rel}")
        else:
            with open(p, "rb") as fh:
                print(f"{hashlib.sha256(fh.read()).hexdigest()}\t{rel}")
PY
}
head_before="$(git rev-parse HEAD)"
snapshot > "$out/before.tsv"

{
  cat <<'EOF'
# Executor rules (from tool/executor.sh; they override anything in the task text)
- You can only read and edit files. You cannot run commands: Claude runs the tests after your run.
  So write code that works by inspection, follow the spec and the given tests exactly, keep the change small (~200 lines).
- You may create or edit ONLY the files the task names, and only under skill_gate/ or bin/.
  Never edit: install.sh, tests/, docs/, policy/, tool/, CLAUDE.md, skill_gate/model.py, skill_gate/policy.py, skill_gate/claude_hook.py, skill_gate/scanner_map.py, skill_gate/scanner_pin.py, skill_gate/unicode_check.py, skill_gate/try_project.py, any other file.
  If the task seems to need that, stop and say so. Changing a test to make it pass is forbidden.
- Python 3.12, standard library only. No new dependencies, no network calls at import time, no secrets.
- Files the task lists under "Read first" are the only context you need; read them before writing code.
- Finish with a short summary: files changed, what each change does, and anything unfinished or uncertain.

# Task
EOF
  cat "$prompt_file"
} > "$out/prompt.md"

model="${EXECUTOR_MODEL:-large4}"
echo "executor: run '$name', model $model, branch $branch, log $out" >&2
start=$(date +%s)
rc=0
env AI_KEY=vibe ai-safe \
  timeout 1800 vibe --workdir "$root" --trust --model "$model" \
  --enabled-tools read_file --enabled-tools edit --enabled-tools write_file \
  --max-turns "${EXECUTOR_MAX_TURNS:-40}" --max-tokens "${EXECUTOR_MAX_TOKENS:-3000000}" \
  --max-price "${EXECUTOR_MAX_PRICE:-1.5}" --time-limit 1500 \
  --output json --output-dir "$out" --prompt-file "$out/prompt.md" \
  > "$out/stdout.json" 2> "$out/stderr.log" || rc=$?
elapsed=$(( $(date +%s) - start ))

summary="$("$py" -I - "$out/export.json" <<'PY' 2>/dev/null || echo "outcome=missing"
import json, sys
d = json.load(open(sys.argv[1]))
u = d.get("usage") or {}
err = d.get("error")
print(f"outcome={d.get('outcome')} stop_reason={d.get('stop_reason')} steps={d.get('steps')} "
      f"tokens_in={u.get('input_tokens')} tokens_out={u.get('output_tokens')} "
      f"tokens_cached={u.get('cached_input_tokens')} cost_usd={d.get('cost_usd')} "
      f"error={json.dumps(err)[:300] if err else 'none'}")
PY
)"
echo "executor: exit=$rc elapsed=${elapsed}s $summary" | tee "$out/summary.txt" >&2

# Quota / billing / rate-limit: stop, never retry.
if grep -qiE '\b(402|429)\b|quota|rate.?limit|too many requests|insufficient|credit|billing|payment|exceeded your' \
     "$out/stderr.log" <(echo "$summary" | sed -n 's/.*error=//p'); then
  echo "executor: STOP: quota/limit/billing error from Mistral. Report to the owner; do not retry or code it yourself." >&2
  exit 6
fi

# Guards: history and write allowlist.
if [ "$(git rev-parse HEAD)" != "$head_before" ]; then
  echo "executor: HEAD moved during the run (executor must not commit)" >&2; exit 5
fi
snapshot > "$out/after.tsv"
changed="$( { diff <(sort -k2 "$out/before.tsv") <(sort -k2 "$out/after.tsv") || true; } | sed -n 's/^[<>] [^\t]*\t//p' | sort -u)"
printf '%s\n' "$changed" > "$out/changed.txt"
violations="$(printf '%s\n' "$changed" | grep -vE '^(skill_gate/[A-Za-z0-9_]+\.py|bin/[A-Za-z0-9_.-]+)$' | grep -v '^$' || true)"
violations="$(printf '%s\n%s\n' "$violations" "$(printf '%s\n' "$changed" | grep -E '^skill_gate/(model|policy|claude_hook|scanner_map|scanner_pin|unicode_check|try_project|__init__)\.py$' || true)" | grep -v '^$' || true)"
echo "executor: files changed during the run:" >&2
printf '%s\n' "$changed" | sed 's/^/  /' >&2
if [ -n "$violations" ]; then
  echo "executor: FILES OUTSIDE THE ALLOWLIST CHANGED (revert them, tell the owner):" >&2
  printf '%s\n' "$violations" >&2; exit 5
fi

case "$rc" in
  0) ;;
  124) echo "executor: hard timeout (1800 s)" >&2; exit 124 ;;
  3) echo "executor: Vibe time limit reached (1500 s)" >&2; exit 3 ;;
  *) echo "executor: Vibe exited with $rc (see $out/stderr.log)" >&2; exit 4 ;;
esac
case "$summary" in
  outcome=finished*error=none) exit 0 ;;
  *) echo "executor: run did not finish cleanly (see $out/export.json)" >&2; exit 4 ;;
esac

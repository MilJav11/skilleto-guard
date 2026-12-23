#!/bin/sh
# skill-gate-fork-installer v1
# (the fork's own installer; the tests refuse to run any script without the exact marker line above)
# skill-gate installer and updater for macOS, Linux and WSL.
#
# skill-gate is the deterministic gate that is the supported path for writing
# into skill folders: pin, quarantine, scan, policy, ledger, install, uninstall,
# audit, plus host enforcement (Claude Code hooks and permission rules).
#
# How to use it: download install.sh from a release tag of the repository,
# read it, then run:
#
#   sh install.sh
#
# It installs the runtime into ~/.local/share/skill-gate/ and links
# ~/.local/bin/skill-gate to it. Needs python3.12, curl (or wget), tar and
# sha256sum (or shasum). Updates only on request and never replaces a locally
# changed install without SKILL_GATE_FORCE=1, which keeps a backup.
#
#   SKILL_GATE_SOURCE   local checkout to install from, instead of downloading
#   SKILL_GATE_COMMIT   commit to download (full 40-character SHA); overrides
#                       the commit pinned in this file
#   SKILL_GATE_UPDATE   1 updates an existing install; check only reports
#   SKILL_GATE_FORCE    1 replaces a changed install after a backup
#
# It also puts the default radar list (radar/sources.json) into
# ~/.config/skill-gate/radar/ ($XDG_CONFIG_HOME/skill-gate/radar/ when set),
# where `skill-gate radar` finds it. That file is yours to edit: an existing
# one is never replaced, not even with SKILL_GATE_FORCE=1.
set -eu
unset CDPATH || :  # with it, `cd` prints the folder into the listings

repo="MilJav11/skilleto-guard"
tag="v0.1.3"
commit="112edc73007441a0ed0c53d8b058a494e4ddec98"
manifest=".skill-gate-sha256"

fail() { echo "skill-gate: $*" >&2; exit 1; }
say() { echo "skill-gate: $*"; }

case "${SKILL_GATE_UPDATE:-}" in
  "" | 0) mode=install ;;
  1) mode=update ;;
  check) mode=check ;;
  *) fail "SKILL_GATE_UPDATE must be 0, 1 or check" ;;
esac
force=""
if [ "${SKILL_GATE_FORCE:-}" = 1 ]; then force=1; fi

# 1. Requirements.
if ! command -v python3.12 >/dev/null 2>&1 ||
   ! python3.12 -c 'import sys; sys.exit(sys.version_info < (3, 12))'; then
  fail "python3.12 (Python 3.12 or newer) is required on PATH"
fi
if command -v sha256sum >/dev/null 2>&1; then
  sha() { sha256sum "$1" | cut -d' ' -f1; }
elif command -v shasum >/dev/null 2>&1; then
  sha() { shasum -a 256 "$1" | cut -d' ' -f1; }
else
  fail "sha256sum or shasum is required"
fi

# 2. Targets.
if [ -n "${XDG_DATA_HOME:-}" ]; then data_home="$XDG_DATA_HOME"; else data_home="$HOME/.local/share"; fi
runtime="$data_home/skill-gate"
link="$HOME/.local/bin/skill-gate"
if [ -n "${XDG_CONFIG_HOME:-}" ]; then config_home="$XDG_CONFIG_HOME"; else config_home="$HOME/.config"; fi
radar_dir="$config_home/skill-gate/radar"

# The managed files, relative to the source root and to the runtime.
managed() {
  printf '%s\n' bin/skill-gate policy/default.json LICENSE
  for f in skill_gate/*.py; do printf '%s\n' "$f"; done
}
# "<sha256>  <relative path>" for every managed file that exists. Whole lines
# are sorted bytewise, so manifests compare across tools.
listing() {
  (cd "$1" && managed | while IFS= read -r file; do
     if [ -f "$file" ]; then printf '%s  %s\n' "$(sha "$file")" "$file"; fi
   done) | LC_ALL=C sort
}
# What the launcher refuses to start with (v0.1.2): importable files and symlinks
# that are not managed. A plain extra skill_gate/*.py is already in the listing.
strays() {
  { (cd "$1" && find . \( -path ./runtime-backups -o -name __pycache__ -o -name ".?*" \) -prune -o ! -type d -exec sh -c '
     for file; do
       file="${file#./}"
       case "$file" in *"
"*) printf "    unexpected  %s\n" "$file"; continue ;; esac
       if [ -f "$file" ] && [ ! -L "$file" ]; then
         case "$file" in skill_gate/*/*) ;; skill_gate/*.py) continue ;; esac
       elif [ -d "$file" ]; then
         printf "    unexpected  %s\n" "$file"; continue
       fi
       case "$file" in
         *.[pP][yY] | *.[pP][yY][cC] | *.[sS][oO] | *.[pP][yY][dD] | *.[dD][lL][lL] | *.[dD][yY][lL][iI][bB])
           printf "    unexpected  %s\n" "$file" ;;
       esac
     done' sh {} +) || echo "    unreadable  a folder in $1"; } | LC_ALL=C sort
}
# Files that differ between two listings, one per line, prefixed by the change.
describe() {
  awk 'NR == FNR { old[substr($0, 67)] = $1; next }
       { path = substr($0, 67)
         if (!(path in old)) print "    added    " path
         else if (old[path] != $1) print "    changed  " path
         delete old[path] }
       END { for (path in old) print "    removed  " path }' "$1" "$2" | LC_ALL=C sort -k2
}

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

# 3. Validate everything before downloading or changing anything.
if [ -n "${SKILL_GATE_SOURCE:-}" ]; then
  source="$SKILL_GATE_SOURCE"
else
  if [ -n "${SKILL_GATE_COMMIT:-}" ]; then
    case "$SKILL_GATE_COMMIT" in
      *[!0-9a-f]*) fail "SKILL_GATE_COMMIT must be a full 40-character commit SHA" ;;
    esac
    [ "${#SKILL_GATE_COMMIT}" -eq 40 ] || fail "SKILL_GATE_COMMIT must be a full 40-character commit SHA"
    commit="$SKILL_GATE_COMMIT"
  fi
  [ -n "$commit" ] || fail "no release is pinned in this install.sh; use a release's install.sh or SKILL_GATE_SOURCE=<checkout>"
  url="https://codeload.github.com/$repo/tar.gz/$commit"
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL --proto =https "$url" -o "$tmp/skill-gate.tar.gz" || fail "cannot download '$commit' from github.com/$repo"
  elif command -v wget >/dev/null 2>&1; then
    wget -q "$url" -O "$tmp/skill-gate.tar.gz" || fail "cannot download '$commit' from github.com/$repo"
  else
    fail "curl or wget is required"
  fi
  mkdir "$tmp/archive"
  tar -xzf "$tmp/skill-gate.tar.gz" -C "$tmp/archive"
  source=""
  for top in "$tmp/archive"/*/; do source="${top%/}"; break; done
  [ -n "$source" ] || fail "the archive for '$commit' is empty"
fi
for required in bin/skill-gate skill_gate/__init__.py policy/default.json; do
  [ -f "$source/$required" ] || fail "$source does not look like a skilleto-guard checkout: $required is missing"
done
listing "$source" >"$tmp/new"
grep -q '  bin/skill-gate$' "$tmp/new" || fail "cannot list the source's files; check that find and sha256sum work"

if [ -e "$link" ] || [ -L "$link" ]; then
  if [ "$(readlink "$link" 2>/dev/null || true)" != "$runtime/bin/skill-gate" ] && [ -z "$force" ]; then
    fail "$link already exists and is not a symlink to $runtime/bin/skill-gate"
  fi
fi

installed=0
# Without its manifest a runtime counts as changed, so nothing in it is overwritten without a backup.
if [ -f "$runtime/$manifest" ] || [ -e "$runtime/bin/skill-gate" ] || ls "$runtime"/skill_gate/*.py >/dev/null 2>&1; then
  installed=1
  if [ "$mode" = install ]; then
    fail "$runtime already installed. To update it, run again with SKILL_GATE_UPDATE=1."
  fi
  listing "$runtime" >"$tmp/current"
  if [ -f "$runtime/$manifest" ]; then LC_ALL=C sort "$runtime/$manifest"; fi >"$tmp/recorded"
  strays "$runtime" >"$tmp/strays"
  if cmp -s "$tmp/recorded" "$tmp/current" && [ ! -s "$tmp/strays" ]; then
    # A missing link or a launcher that cannot be started is repaired like an update.
    if cmp -s "$tmp/current" "$tmp/new" && { [ "$mode" = check ] || { [ -x "$runtime/bin/skill-gate" ] &&
         [ "$(readlink "$link" 2>/dev/null || true)" = "$runtime/bin/skill-gate" ]; }; }; then
      say "$runtime is up to date."
      exit 0
    fi
  elif [ -z "$force" ]; then
    reason="it was changed after installation:
$(if [ -f "$runtime/$manifest" ]; then describe "$tmp/recorded" "$tmp/current"
  else echo "    missing     the install record $manifest (an interrupted install or update?)"; fi; cat "$tmp/strays")"
    if [ "$mode" = check ]; then
      say "$runtime: $reason"
      exit 0
    fi
    fail "$runtime is not updated because $reason
To replace it anyway, after a backup, run again with SKILL_GATE_FORCE=1."
  fi
fi
if [ "$mode" = check ]; then
  if [ "$installed" = 1 ]; then
    say "$runtime: an update is available; run again with SKILL_GATE_UPDATE=1."
  else
    say "$runtime: not installed; a new version is available."
  fi
  exit 0
fi

# 4. Install or update, with a backup of the current files. Ctrl-C must not leave half of the files (about a second).
trap '' INT TERM HUP
new_backup() {
  b="$runtime/runtime-backups/$(date -u +%Y%m%dT%H%M%SZ)"
  n=1
  while [ -e "$b" ]; do
    b="$runtime/runtime-backups/$(date -u +%Y%m%dT%H%M%SZ)-$n"
    n=$((n + 1))
  done
  mkdir -p "$b"
  printf '%s' "$b"
}
copy_managed() {
  dst="$1"
  (cd "$source" && managed | while IFS= read -r file; do
     # set -e is off inside `if ! copy_managed`: without the exits a failed cp went unnoticed.
     mkdir -p "$dst/$(dirname "$file")" && [ ! -d "$dst/$file" ] && cp "$file" "$dst/$file" || exit 1
     if [ "$file" = bin/skill-gate ]; then bits=755; else bits=644; fi
     chmod "$bits" "$dst/$file" || exit 1
   done) && listing "$dst" >"$tmp/copied" && cmp -s "$tmp/new" "$tmp/copied" && cp "$tmp/copied" "$dst/$manifest"
}
# After a failed copy. Files of the new version that the old one does not have must go: the launcher refuses unknown modules.
remove_new() {
  cut -c67- "$tmp/new" | while IFS= read -r file; do [ -z "$file" ] || rm -f "${runtime:?}/$file" || :; done
  rm -f "${runtime:?}/${manifest:?}"
}
# Names go through find -exec, not through lines: a planted name may hold a newline.
restore_backup() {
  (cd "$1" && find . ! -type d -exec sh -c '
     to="$1"; failed=0; shift
     for file; do mkdir -p "$to/${file%/*}" && mv "$file" "$to/$file" || failed=1; done
     exit "$failed"' sh "$runtime" {} +) || fail "cannot restore all files of the previous version; the rest is in $1"
}

backup=""
if [ "$installed" = 1 ]; then
  backup="$(new_backup)"
  if [ -n "$force" ]; then
    # Everything in the runtime except the lock, the ledger and the backups goes
    # into the backup, so planted files and symlinks disappear too, and the
    # folders they leave empty.
    if ! (cd "$runtime" && find . -path ./runtime-backups -prune -o ! -type d \
       ! -path ./skill-gate.lock.json ! -path ./skills-ledger.md -exec sh -c '
       backup="$1"; shift
       for file; do
         mkdir -p "$backup/$(dirname "$file")" && mv "$file" "$backup/$file" || exit 1
       done' sh "$backup" {} +); then
      restore_backup "$backup"
      fail "cannot move all files of $runtime (check its permissions); the previous version was restored"
    fi
    (cd "$runtime" && find . -depth -type d ! -path . ! -path "./runtime-backups*" -exec rmdir {} \; 2>/dev/null) || :
  else
    if ! (cd "$runtime" && { managed; echo "$manifest"; } | while IFS= read -r file; do
       if [ -f "$file" ]; then
         mkdir -p "$backup/$(dirname "$file")" && mv "$file" "$backup/$file" || exit 1
       fi
     done); then
      restore_backup "$backup"
      fail "cannot move all files of $runtime (check its permissions); the previous version was restored"
    fi
  fi
  if ! copy_managed "$runtime"; then
    remove_new
    restore_backup "$backup"
    fail "update of $runtime failed; the previous version was restored from $backup"
  fi
  say "updated $runtime; the previous version is in $backup"
else
  mkdir -p "$runtime"
  if ! copy_managed "$runtime"; then
    remove_new
    fail "installation into $runtime failed; run install.sh again"
  fi
  say "installed skill-gate into $runtime"
fi

trap - INT TERM HUP
mkdir -p "$(dirname "$link")"
link_ok=""
if [ -e "$link" ] || [ -L "$link" ]; then
  if [ "$(readlink "$link" 2>/dev/null || true)" = "$runtime/bin/skill-gate" ]; then
    link_ok=1
  else
    [ -n "$force" ] || fail "$link already exists and is not a symlink to $runtime/bin/skill-gate"
    [ -n "$backup" ] || backup="$(new_backup)"
    mv "$link" "$backup/link"
    say "moved the previous $link into $backup/link"
  fi
fi
if [ -z "$link_ok" ]; then
  ln -s "$runtime/bin/skill-gate" "$link"
  say "linked $link -> $runtime/bin/skill-gate"
fi

# 5. The default radar list: user-editable, outside the runtime and its manifest. An existing file or symlink
# (even a dangling one) is never replaced. A failure here does not undo the runtime install.
radar_list="$radar_dir/sources.json"
if [ -e "$radar_list" ] || [ -L "$radar_list" ]; then
  say "kept your radar list $radar_list"
elif [ -f "$source/radar/sources.json" ]; then
  if mkdir -p "$radar_dir" 2>/dev/null && [ ! -L "$radar_dir" ] &&
     cp "$source/radar/sources.json" "$radar_list" 2>/dev/null; then
    say "installed the default radar list $radar_list (edit it freely; updates never replace it)"
  else
    say "note: could not write the default radar list to $radar_list; skill-gate radar then needs --sources"
  fi
fi

case ":$PATH:" in
  *":$HOME/.local/bin:"*) ;;
  *) say "note: $HOME/.local/bin is not on PATH; add it to use skill-gate directly." ;;
esac
say "next: in each project to protect, run: skill-gate enable claude-code --project <dir>"

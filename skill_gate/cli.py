"""Command line interface of skill-gate (M8).

JSON goes to stdout, a short human summary to stderr. Exit codes:
check 0/10/20 (PASS/REVIEW/BLOCK), install 0/20/30, uninstall and list 0/30,
audit 0/1/30, radar 0/30, usage errors 2 (argparse SystemExit is not caught).
"""

from __future__ import annotations

import argparse
import errno
import getpass
import json
import os
import re
import shlex
import shutil
import sys
from datetime import datetime, timezone
from pathlib import Path

from . import claude_hook
from . import realio
from .claude_settings import enable as settings_enable
from .claude_settings import preview as settings_preview
from .gate import AdoptRefused, InstallRefused, Runtime
from .gate import adopt as gate_adopt
from .gate import audit_report as gate_audit_report
from .gate import check as gate_check
from .gate import install as gate_install
from .gate import list_installed, uninstall as gate_uninstall
from .gate import try_skill as gate_try
from .model import GateError
from .policy import load_policy
from .radar import run_radar
from .state import HOSTS, Paths

POLICY_FILE = Path(__file__).resolve().parent.parent / "policy" / "default.json"
LAUNCHER_PATH = Path(__file__).resolve().parent.parent / "bin" / "skill-gate"

_EXIT_BY_VERDICT = {"PASS": 0, "REVIEW": 10, "BLOCK": 20}


def _safe(value) -> str:
    """Review fix (Claude): finding messages quote untrusted skill content; strip control
    characters (ANSI escapes, carriage returns) so a skill cannot rewrite the owner's terminal."""
    return "".join(ch if ch.isprintable() else "?" for ch in str(value))


class _SafeStream:
    """Every line of the human summary passes through _safe (newlines kept), so no print can bypass it."""

    def __init__(self, stream):
        self._stream = stream

    def write(self, text: str) -> int:
        return self._stream.write("\n".join(_safe(part) for part in str(text).split("\n")))

    def flush(self) -> None:
        self._stream.flush()


def default_runtime() -> Runtime:
    return Runtime(
        paths=Paths.from_env(os.environ),
        policy=load_policy(POLICY_FILE),
        ls_remote=realio.ls_remote,
        download=realio.download,
        scanner_runner=realio.scanner_runner,
        now=lambda: datetime.now(timezone.utc),
        user=getpass.getuser(),
    )


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="skill-gate",
                                     description="Deterministic gate for installing agent skills.",
                                     epilog="Guard writes lock v2. Reading deprecated lock v1 is supported. "
                                            "The next successful lock write upgrades it to v2.")
    sub = parser.add_subparsers(dest="command", required=True, metavar="command")

    p = sub.add_parser("check", help="check a skill source without installing it")
    p.add_argument("source")
    p.add_argument("--skill", required=True)
    p.add_argument("--path", default=None)

    p = sub.add_parser("install", help="install a checked skill into a skill folder", allow_abbrev=False)
    p.add_argument("--host", choices=HOSTS, help="new project copy only, tracked per host")
    p.add_argument("--expected-verdict", choices=("PASS", "REVIEW"))
    p.add_argument("--expected-findings", help="findings_digest from the approved check")
    p.add_argument("--install-id", help="32 lowercase hex digits for a host-managed install")
    p.add_argument("source")
    p.add_argument("--skill", required=True)
    p.add_argument("--path", default=None)
    p.add_argument("--scope", required=True, choices=("project", "user"))
    p.add_argument("--token", required=True)
    p.add_argument("--accept-review", action="store_true")
    p.add_argument("--override", default=None)
    p.add_argument("--project", default=".")

    p = sub.add_parser("adopt", help="register a skill folder that is already in .claude/skills (checked like install)",
                       allow_abbrev=False)
    p.add_argument("path")
    p.add_argument("--project", default=".")
    p.add_argument("--token", default=None)
    p.add_argument("--accept-review", action="store_true")
    p.add_argument("--override", default=None)

    p = sub.add_parser("uninstall", help="remove an installed skill using the lock", allow_abbrev=False)
    p.add_argument("--host", choices=HOSTS)
    p.add_argument("--expected-tree")
    p.add_argument("--expected-lock")
    p.add_argument("--archive-id", "--operation-id")
    p.add_argument("--forget-missing", action="store_true", help="remove only a managed record whose folder is missing")
    p.add_argument("--recovery", choices=("backup", "atomic"))
    p.add_argument("name")
    p.add_argument("--scope", required=True, choices=("project", "user"))
    p.add_argument("--project", default=".")

    p = sub.add_parser("list", help="list installed skills from the lock")
    p.add_argument("--scope", default="all", choices=("project", "user", "all"))
    p.add_argument("--project", default=".")

    p = sub.add_parser("audit", help="compare skill folders against the lock")
    p.add_argument("--scope", default="all", choices=("project", "user", "all"))
    p.add_argument("--project", default=".")
    p.add_argument("--quiet", action="store_true")

    p = sub.add_parser("try", help="install a checked skill into a throwaway project under /tmp", allow_abbrev=False)
    p.add_argument("source")
    p.add_argument("--skill", required=True)
    p.add_argument("--path", default=None)
    p.add_argument("--accept-review", action="store_true")

    p = sub.add_parser("radar", allow_abbrev=False,
                       help="digest of new or updated skills in the repos listed in "
                            "~/.config/skill-gate/radar/sources.json (never installs)")
    p.add_argument("--sources", default=None,
                   help="default: ~/.config/skill-gate/radar/sources.json "
                        "(or $XDG_CONFIG_HOME/skill-gate/radar/sources.json)")
    p.add_argument("--seen", default=None,
                   help="default: ~/.config/skill-gate/radar/seen.json "
                        "(or $XDG_CONFIG_HOME/skill-gate/radar/seen.json)")
    p.add_argument("--out-dir", default=None,
                   help="default: the folder itself, ~/.config/skill-gate/radar/ "
                        "(or $XDG_CONFIG_HOME/skill-gate/radar/)")
    p.add_argument("--project", default=".")

    p = sub.add_parser("enable", help="enable host enforcement (hooks and permission rules) in a project")
    p.add_argument("tool", choices=("claude-code",))
    p.add_argument("--project", default=".")
    p.add_argument("--dry-run", action="store_true")

    p = sub.add_parser("hook", help="entry point for host hooks (used by the settings, not by people)")
    p.add_argument("tool", choices=("claude-code",))
    p.add_argument("event", choices=("pre-tool-use", "session-start"))

    return parser


def radar_dir(env) -> Path:
    """G5c 1c: the default radar folder, from the given environment mapping (never os.environ)."""
    xdg = env.get("XDG_CONFIG_HOME")
    if isinstance(xdg, str) and xdg:
        return Path(xdg) / "skill-gate" / "radar"
    home = env.get("HOME")
    if isinstance(home, str) and home:
        return Path(home) / ".config" / "skill-gate" / "radar"
    raise GateError("HOME is not set, so the default radar folder is unknown; pass --sources, --seen and --out-dir")


def _os_error_line(error: OSError) -> str:
    """v0.1.3: one line for an operating system error, without a traceback or an errno number."""
    if isinstance(error, shutil.Error) and error.args and isinstance(error.args[0], list) and error.args[0]:
        source, _, why = error.args[0][0]  # copytree collects (source, target, reason) for everything it could not copy
        reason = re.match(r"\[Errno \d+\] ([^:]+)", str(why))
        error = OSError(errno.EIO, reason[1] if reason else "cannot copy", source)
    reason = error.strerror if isinstance(error.strerror, str) and error.strerror else type(error).__name__
    name = error.filename
    if name is None:
        path = str(error)[:300]
    else:
        path = os.fsdecode(name) if isinstance(name, (str, bytes, os.PathLike)) else str(name)  # str(): a file descriptor
    return (f"skill-gate: {reason}: {path}; the command stopped before it finished; "
            f"check the permissions and the free space there, then run it again")


def _emit(obj: dict, stdout) -> None:
    json.dump(obj, stdout, indent=2, sort_keys=True)
    stdout.write("\n")


def _scopes(scope: str) -> list[str]:
    return ["project", "user"] if scope == "all" else [scope]


def _print_summary(result, stderr) -> str:
    """The human summary lines shared by check and adopt. Returns the hint kind:
    "review", "pass", "override" or "blocked" (no hint)."""
    verdict = result.verdict.verdict
    print(f"verdict: {verdict}", file=stderr)
    print(f"source: {result.source}@{result.sha}", file=stderr)
    print(_safe(f"skill: {result.skill_path}"), file=stderr)  # a folder name may hold a newline
    if not (verdict == "BLOCK" and not result.overridable):
        print(f"token: {result.token}", file=stderr)
    for category, findings in result.verdict.groups.items():
        top = findings[0]
        where = top.file or "-"
        if top.line is not None:
            where += f":{top.line}"
        n = len(findings)
        print(_safe(f"{category}: {n} finding{'' if n == 1 else 's'}; "
                    f"top: {top.rule} ({top.severity}) at {where}: {top.message[:160]}"), file=stderr)
    if verdict == "BLOCK":
        print("installation is refused: BLOCK", file=stderr)
        if result.overridable:
            blocking = len(result.verdict.blocking)
            other = sum(1 for reason in result.verdict.reasons if reason.startswith("REVIEW: "))
            print("owner override possible: every blocking finding is overridable (scanner issues HIGH or lower, "
                  "scanner.obfuscated_text, or skill-gate's rule.reviewer_prose / rule.secret_paths HIGH)",
                  file=stderr)
            print(f"Override needs your review of {blocking} blocking and {other} other findings; read them all, then run:",
                  file=stderr)
            return "override"
        blockers = result.override_blockers
        n = len(blockers)
        print(f"no override possible ({n} finding{'' if n == 1 else 's'} cannot be overridden):", file=stderr)
        for reason in blockers[:5]:
            print(_safe("  " + reason), file=stderr)
        if n > 5:
            print(f"  +{n - 5} more", file=stderr)
        return "blocked"
    return "review" if verdict == "REVIEW" else "pass"


def _cmd_check(args, rt, stdout, stderr) -> int:
    result = gate_check(args.source, args.skill, rt, path=args.path)
    _emit(result.to_dict(), stdout)
    hint_kind = _print_summary(result, stderr)
    if hint_kind == "override":
        hint = f"skill-gate install {args.source} --skill {args.skill}"
        if args.path is not None:
            hint += f" --path {args.path}"
        hint += f' --scope project --token {result.token} --override "<reason>"'
        print(hint, file=stderr)
    elif hint_kind != "blocked":
        hint = f"skill-gate install {args.source} --skill {args.skill}"
        if args.path is not None:
            hint += f" --path {args.path}"
        hint += f" --scope project --token {result.token}"
        if hint_kind == "review":
            hint += " --accept-review"
        print(hint, file=stderr)
    return _EXIT_BY_VERDICT[result.verdict.verdict]


def _cmd_install(args, rt, stdout, stderr) -> int:
    entry = gate_install(args.source, args.skill, args.scope, args.token, rt, args.project,
                         accept_review=args.accept_review, path=args.path, override=args.override,
                         host=args.host, expected_verdict=args.expected_verdict, install_id=args.install_id,
                         expected_findings=args.expected_findings)
    _emit(entry, stdout)
    for warning in entry.get("warnings", []):
        print(f"skill-gate: installation committed with warning: {warning}", file=stderr)
    if "override" in entry:
        print(f"installed {entry['name']} ({entry['verdict']}, owner override) into {entry['path']}", file=stderr)
    else:
        print(f"installed {entry['name']} ({entry['verdict']}) into {entry['path']}", file=stderr)
    return 0


def _cmd_adopt(args, rt, stdout, stderr) -> int:
    try:
        entry = gate_adopt(args.path, rt, args.project, token=args.token, accept_review=args.accept_review,
                           override=args.override)
    except AdoptRefused as error:
        result = error.result
        _emit(result.to_dict(), stdout)
        hint_kind = _print_summary(result, stderr)
        path = shlex.quote(result.to_dict()["source"][len("local:"):])  # F0: the hint must parse back to the same argv
        project = shlex.quote(str(Path(args.project).resolve()))
        if hint_kind == "review":
            print(f"skill-gate adopt {path} --project {project} --token {result.token} --accept-review",
                  file=stderr)
        elif hint_kind == "override":
            print(f'skill-gate adopt {path} --project {project} --token {result.token} --override "<reason>"',
                  file=stderr)
        print(_safe(f"skill-gate: {error}"), file=stderr)
        return 20
    _emit(entry, stdout)
    if "override" in entry:
        print(f"adopted {entry['name']} ({entry['verdict']}, owner override) at {entry['path']}", file=stderr)
    else:
        print(f"adopted {entry['name']} ({entry['verdict']}) at {entry['path']}", file=stderr)
    return 0


def _cmd_uninstall(args, rt, stdout, stderr) -> int:
    result = gate_uninstall(args.name, args.scope, rt, args.project, host=args.host,
                            expected_tree=args.expected_tree, expected_lock=args.expected_lock,
                            archive_id=args.archive_id, recovery=args.recovery, forget_missing=args.forget_missing)
    _emit(result, stdout)
    for warning in result.get("warnings", []):
        print(f"skill-gate: removal committed with warning: {warning}", file=stderr)
    if result.get("forgotten"):
        print(f"forgot missing {result['name']} in project scope", file=stderr)
        return 0
    print(f"uninstalled {result['name']} from {result['scope']} scope", file=stderr)
    if result.get("moved_to"):  # G4f F1: an adopted folder is kept in the backups folder
        print(f"the folder was moved to {result['moved_to']} (not deleted)", file=stderr)
    return 0


def _cmd_list(args, rt, stdout, stderr) -> int:
    skills = []
    for scope in _scopes(args.scope):
        skills.extend(list_installed(scope, rt, args.project))
    _emit({"skills": skills}, stdout)
    print(f"{len(skills)} installed skill(s)", file=stderr)
    return 0


def _cmd_audit(args, rt, stdout, stderr) -> int:
    report = gate_audit_report(_scopes(args.scope), rt, args.project)
    problems = report["problems"]
    host_managed = report["host_managed"]
    plugin_managed = report["plugin_managed"]

    def host_line(entry: dict) -> str:
        return _safe(f"skill-gate audit: host-managed (not gate-controlled) {entry['scope']} {entry['name']} "
                     f"{entry['path']} ({entry['entries']} entries)")

    def plugin_line(entry: dict) -> str:
        n = len(entry["skills"])
        return _safe(f"skill-gate audit: plugin-managed (not gate-controlled) {entry['plugin']}@{entry['marketplace']} "
                     f"{entry['version']} {entry['path']} ({n} skill{'s' if n != 1 else ''})"
                     + (f" [{entry['note']}]" if entry.get("note") else ""))

    if problems:
        _emit({"problems": problems, "host_managed": host_managed, "plugin_managed": plugin_managed}, stdout)
        for problem in problems:
            print(_safe(f"skill-gate audit: {problem['kind']} {problem['scope']} {problem['name']} {problem['path']}"),
                  file=stderr)
        for entry in host_managed:
            print(host_line(entry), file=stderr)
        for entry in plugin_managed:
            print(plugin_line(entry), file=stderr)
        return 1
    if not args.quiet:
        _emit({"problems": [], "host_managed": host_managed, "plugin_managed": plugin_managed}, stdout)
        print("no problems", file=stderr)
        for entry in host_managed:
            print(host_line(entry), file=stderr)
        for entry in plugin_managed:
            print(plugin_line(entry), file=stderr)
    return 0


def _cmd_try(args, rt, stdout, stderr) -> int:
    result = gate_try(args.source, args.skill, rt, path=args.path, accept_review=args.accept_review)
    _emit(result, stdout)
    print(f"tried {args.skill} ({result['verdict']}) in {result['project']}", file=stderr)
    print("note: try is not a sandbox: the skill runs with your normal permissions in that session", file=stderr)
    print(f"skill-gate enforcement is on there: {result['settings']}", file=stderr)
    print("start a session there:", file=stderr)
    for line in result["start"]:
        print(line, file=stderr)
    print("clean up afterwards:", file=stderr)
    print(result["cleanup"], file=stderr)
    return 0


def _cmd_radar(args, rt, stdout, stderr) -> int:
    digest_path, result = run_radar(rt, realio.github_api_get, args.project, args.sources, args.seen, args.out_dir)
    cards = result.cards
    new = sum(1 for card in cards if card.candidate.kind == "new")
    updates = sum(1 for card in cards if card.candidate.kind == "update")
    unchecked = len(result.unchecked)
    discovery = result.discovery
    config = result.config
    _emit({
        "digest": str(digest_path),
        "day": result.day,
        "cards": len(cards),
        "new": new,
        "updates": updates,
        "unchecked": unchecked,
        "api_calls": discovery.api_calls,
        "max_api_calls": config.max_api_calls,
        "checks": result.checks_used,
        "max_checks": config.max_checks,
        "rate_remaining": discovery.rate_remaining,
        "stop_reason": discovery.stop_reason,
        "repos_ok": result.repos_ok,
    }, stdout)
    print(f"radar digest: {digest_path}", file=stderr)
    print(f"cards: {len(cards)} ({new} new, {updates} updates); not checked: {unchecked}", file=stderr)
    print(f"API calls: {discovery.api_calls} of {config.max_api_calls}; "
          f"checks: {result.checks_used} of {config.max_checks}", file=stderr)
    if discovery.stop_reason:
        print(f"stopped early: {discovery.stop_reason}", file=stderr)
    for card in cards:
        label = "CHECK FAILED" if card.result is None else card.result.verdict.verdict
        print(f"{label} {card.candidate.name} ({card.candidate.kind})", file=stderr)
    if result.repos_ok == 0:
        print("no repository could be read", file=stderr)
    return 30 if result.repos_ok == 0 else 0


_COMMANDS = {
    "check": _cmd_check,
    "radar": _cmd_radar,
    "install": _cmd_install,
    "adopt": _cmd_adopt,
    "try": _cmd_try,
    "uninstall": _cmd_uninstall,
    "list": _cmd_list,
    "audit": _cmd_audit,
}


def main(argv=None, runtime_factory=None, stdout=None, stderr=None, stdin=None, env=None) -> int:
    if argv is None:
        argv = sys.argv[1:]
    if stdout is None:
        stdout = sys.stdout
    if stderr is None:
        stderr = sys.stderr
    if stdin is None:
        stdin = sys.stdin
    if env is None:
        env = os.environ
    stderr = _SafeStream(stderr)

    args = _build_parser().parse_args(argv)

    # enable and hook never build a runtime (they run inside the host's own process).
    if args.command == "hook":
        return claude_hook.main([args.event], stdin, stdout, stderr, env)
    if args.command == "enable":
        try:
            stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
            if args.dry_run:
                path, merged = settings_preview(args.project, str(LAUNCHER_PATH))
                _emit({"path": str(path), "settings": merged}, stdout)
            else:
                result = settings_enable(args.project, str(LAUNCHER_PATH), stamp)
                _emit(result, stdout)
                state = "enabled" if result["changed"] else "already enabled"
                print(f"skill-gate: claude-code enforcement {state} in {result['path']}", file=stderr)
        except GateError as error:
            print(f"skill-gate: {error}", file=stderr)
            return 30
        except OSError as error:
            print(_safe(_os_error_line(error)), file=stderr)
            return 30
        return 0

    factory = runtime_factory or default_runtime
    try:
        if args.command == "radar" and (args.sources is None or args.seen is None or args.out_dir is None):
            folder = radar_dir(env)
            if args.sources is None:
                args.sources = str(folder / "sources.json")
                if not os.path.lexists(args.sources):
                    raise GateError(f"{args.sources} does not exist; install.sh puts the default radar list there, "
                                    f"or pass --sources <file>")
            if args.seen is None:
                args.seen = str(folder / "seen.json")
            if args.out_dir is None:
                args.out_dir = str(folder)
        rt = factory()
        return _COMMANDS[args.command](args, rt, stdout, stderr)
    except InstallRefused as error:
        print(_safe(f"skill-gate: {error}"), file=stderr)
        return 20
    except GateError as error:
        print(_safe(f"skill-gate: {error}"), file=stderr)
        return 30
    except OSError as error:
        print(_safe(_os_error_line(error)), file=stderr)
        return 30

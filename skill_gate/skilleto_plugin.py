"""Optional Skilleto SDK v1 provider. The CLI itself has no SDK dependency."""
from pathlib import Path

from skilleto_sdk import Evidence, Refused, Verdict
from skilleto_sdk.config import parse, read_object
from skilleto_sdk.state import safe, snapshot

from .gate import SDK_SCANNER as SCANNER, lock_digest, make_token
from .model import CATEGORIES, SEVERITIES
from .state import HOSTS, host_key

CODES = {"PASS": 0, "REVIEW": 10, "BLOCK": 20}


class SkillGuard:
    """invoke(argv) must run the approved skill-gate CLI and return (exit code, JSON stdout)."""

    id = "skill_guard"
    installer = "skill-gate"
    version = "0.1.3+skilleto.1"
    api_version = 1
    recoveries = ("backup", "atomic")

    def __init__(self, invoke, cache: Path):
        self.invoke = invoke
        self.cache = safe(cache)

    def lock(self, request):
        if (HOSTS.get(request.host.id) != request.host.directory
                or self.cache.is_relative_to(request.project) or request.project.is_relative_to(self.cache)):
            raise Refused("unsupported host or overlapping Guard cache")
        return "skill-gate.lock.json", host_key(request.host.id, request.skill.name)

    def _entries(self, request):
        filename, _ = self.lock(request)
        path = safe(request.project / filename)
        safe(request.project / "skills-ledger.md")
        lock = read_object(path, {"version": 1, "skills": {}})
        if (set(lock) != {"version", "skills"} or type(lock["version"]) is not int or lock["version"] != 1
                or not isinstance(lock["skills"], dict)
                or not all(isinstance(item, dict) for item in lock["skills"].values())):
            raise Refused("invalid project lock")
        return lock["skills"]

    @staticmethod
    def _ledger(request):
        path = safe(request.project / "skills-ledger.md")
        return path.read_bytes() if path.exists() else b""

    def _verify_append(self, request, before, action, verdict):
        prior = before or b"# skill-gate ledger\n\n"
        after = self._ledger(request).replace(b"\r\n", b"\n")
        prior = prior.replace(b"\r\n", b"\n")
        lines = after[len(prior):].decode("utf-8").splitlines()
        fields = lines[0].split(" | ") if len(lines) == 1 else []
        skill = request.skill
        if (not after.startswith(prior) or len(fields) != 7
                or fields[1:5] != [action, skill.name, f"github.com/{skill.source}@{skill.revision}", verdict]
                or fields[6].split(" ", 1)[0] != request.host.id):
            raise Refused("unexpected Guard ledger change")

    def _run(self, argv):
        code, stdout = self.invoke(argv)
        if type(code) is not int or code not in ((0, 10, 20) if argv[0] == "check" else (0,)):
            raise Refused(f"skill-gate {argv[0]} refused or failed (exit {code})")
        data = parse(stdout)
        if not isinstance(data, dict):
            raise Refused("invalid Guard output")
        return code, data

    @staticmethod
    def _source(skill):
        return [f"{skill.source}@{skill.revision}", "--skill", skill.name, "--path", skill.path]

    @staticmethod
    def _project(request):
        return ["--host", request.host.id, "--scope", "project", "--project", str(request.project)]

    @staticmethod
    def _identity(skill, data):
        expected = {"name": skill.name, "source": f"github.com/{skill.source}", "sha": skill.revision,
                    "skill_path": skill.path, "scanners": [SCANNER]}
        if (any(data.get(k) != v for k, v in expected.items()) or data.get("skill_name") not in (None, skill.name)
                or "override" in data):
            raise Refused("unverified Guard source, name or scanner")

    def check(self, request):
        skill = request.skill
        _, key = self.lock(request)
        if key in self._entries(request):
            raise Refused("Guard lock key already occupied")
        code, data = self._run(["check", *self._source(skill)])
        verdict = data.get("verdict")
        if not isinstance(verdict, str) or CODES.get(verdict) != code:
            raise Refused("Guard verdict does not match exit code")
        if verdict == "BLOCK":
            return Evidence(Verdict.BLOCK)
        self._identity(skill, data)
        folder = safe(self.cache / "quarantine" / skill.revision / skill.name)
        if data.get("quarantine") != str(folder) or not isinstance(data.get("findings"), list):
            raise Refused("unexpected quarantine or missing findings")
        tree, _ = snapshot(folder)
        token = make_token(skill.name, skill.revision, tree)
        if data.get("tree_hash") != tree or data.get("token") != token:
            raise Refused("Guard content mismatch")
        findings = []
        for f in data["findings"]:
            if (not isinstance(f, dict) or f.get("severity") not in SEVERITIES or f.get("category") not in CATEGORIES
                    or not isinstance(f.get("rule"), str) or not isinstance(f.get("message"), str)):
                raise Refused("invalid Guard finding")
            if (f["severity"] in ("HIGH", "CRITICAL") or f["category"] in ("scanner_error", "scanner_partial")
                    or (f["severity"] == "MEDIUM" and verdict == "PASS")):
                raise Refused("unsafe or incomplete Guard scan")
            findings.append(f"{f['severity']} {f['rule']} {f['message']}")
        return Evidence(Verdict[verdict], tuple(findings), tree, token,
                        (f"skillspector@{SCANNER['version']}@{SCANNER['commit']}",))

    def install(self, proposal):
        request, evidence = proposal.request, proposal.evidence
        _, key = self.lock(request)
        before = self._entries(request)
        if (key in before or proposal.security != self.id or proposal.lifecycle != self.id
                or evidence.verdict not in (Verdict.PASS, Verdict.REVIEW)):
            raise Refused("invalid Guard installation plan")
        review = evidence.verdict == Verdict.REVIEW
        ledger = self._ledger(request)
        args = ["install", *self._source(request.skill), *self._project(request),
                "--token", evidence.token, "--expected-verdict", evidence.verdict.name]
        _, entry = self._run(args + (["--accept-review"] if review else []))
        self._verify_append(request, ledger, "install", evidence.verdict.name)
        if (entry.get("verdict") != evidence.verdict.name or entry.get("accept_review") is not review
                or self._entries(request) != {**before, key: entry}):
            raise Refused("unexpected Guard installation result")

    def verify(self, receipt):
        request = receipt.request
        _, key = self.lock(request)
        entry = self._entries(request).get(key, {})
        self._identity(request.skill, entry)
        if (entry.get("path") != str(request.target) or entry.get("scope") != "project"
                or entry.get("host") != request.host.id or entry.get("backup", True) is not None
                or entry.get("verdict") not in ("PASS", "REVIEW")
                or entry.get("accept_review") is not (entry["verdict"] == "REVIEW")
                or entry.get("tree_hash") != receipt.tree_hash):
            raise Refused("Guard installation record mismatch")
        return entry

    def uninstall(self, removal):
        receipt = removal.receipt
        request = receipt.request
        name = request.skill.name
        _, key = self.lock(request)
        before = self._entries(request)
        entry = self.verify(receipt)
        if before.pop(key, None) != entry:
            raise Refused("Guard lock changed")
        ledger = self._ledger(request)
        _, data = self._run(["uninstall", name, *self._project(request),
                             "--expected-tree", removal.current_hash, "--expected-lock", lock_digest(entry),
                             "--archive-id", removal.backup.name[:32], "--recovery", receipt.recovery])
        self._verify_append(request, ledger, "uninstall", entry["verdict"])
        expected = {"name": name, "scope": "project", "host": request.host.id,
                    "backup": str(removal.backup), "restored_backup": False}
        if data != expected or self._entries(request) != before:
            raise Refused("unexpected Guard removal result")

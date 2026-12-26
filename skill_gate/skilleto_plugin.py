"""Optional Skilleto SDK v1 provider. The CLI itself has no SDK dependency."""
from pathlib import Path
import re

from skilleto_sdk import Evidence, Refused, Verdict
from skilleto_sdk.config import parse, read_object
from skilleto_sdk.state import safe, snapshot

from .gate import SDK_SCANNER as SCANNER, findings_digest, lock_digest, make_token
from .model import CATEGORIES, SEVERITIES, GateError
from .state import HOSTS, LOCK_VERSION, host_key, validate_lock

CODES = {"PASS": 0, "REVIEW": 10, "BLOCK": 20}


class SkillGuard:
    """invoke(argv) must run the approved skill-gate CLI and return (exit code, JSON stdout)."""

    id = "skill_guard"
    installer = "skill-gate"
    version = "0.1.3+skilleto.3"
    api_version = 1
    project_protocol = 2
    recoveries = ("backup", "atomic")

    def __init__(self, invoke, cache: Path):
        self.invoke = invoke
        if not cache.is_absolute():
            raise Refused("Guard cache must be absolute")
        self.cache_root = cache
        self.cache = safe(cache.resolve())

    def lock(self, request):
        if (HOSTS.get(request.host.id) != request.host.directory
                or self.cache.is_relative_to(request.project) or request.project.is_relative_to(self.cache)):
            raise Refused("unsupported host or overlapping Guard cache")
        return "skill-gate.lock.json", host_key(request.host.id, request.skill.name)

    def _entries(self, request):
        filename, _ = self.lock(request)
        path = safe(request.project / filename)
        safe(request.project / "skills-ledger.md")
        lock = read_object(path, {"version": LOCK_VERSION, "skills": {}})
        try:
            return validate_lock(lock, path)["skills"]
        except GateError as exc:
            raise Refused("invalid project lock") from exc

    @staticmethod
    def _ledger(request):
        path = safe(request.project / "skills-ledger.md")
        return path.read_bytes() if path.exists() else b""

    def _ledger_status(self, request, before, action, verdict, operation, warnings):
        """A missing ledger line must not turn a verified, committed write into a failed operation."""
        if warnings == ["ledger_write_failed"]:
            return ("ledger_write_failed",)
        if warnings:
            raise Refused("unknown Guard warning")
        try:
            after = self._ledger(request)
            lines = after[len(before):].decode("utf-8").splitlines()
        except (OSError, UnicodeError, Refused):
            return ("ledger_unverified",)
        skill = request.skill
        expected = [action, skill.name, f"github.com/{skill.source}@{skill.revision}", verdict]
        matches = sum(len(fields) == 7 and fields[1:5] == expected
                      and fields[6].split(" ")[:2] == [request.host.id, operation]
                      for fields in (line.split(" | ") for line in lines))
        return () if after.startswith(before) and matches == 1 else ("ledger_unverified",)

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
    def _identity(skill, data, scanner):
        expected = {"name": skill.name, "source": f"github.com/{skill.source}", "sha": skill.revision,
                    "skill_path": skill.path, "scanners": [scanner]}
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
        self._identity(skill, data, SCANNER)
        relative = Path("quarantine") / skill.revision / skill.name
        folder = safe(self.cache / relative)
        logical = self.cache_root / relative
        if (data.get("quarantine") not in (str(folder), str(logical)) or logical.resolve() != folder
                or not isinstance(data.get("findings"), list)):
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
            findings.append(f"{f['severity']} {f['rule']} {f['category']} {f.get('source')} "
                            f"{f.get('file')}:{f.get('line')} {f['message']}")
        return Evidence(Verdict[verdict], tuple(findings), tree, token,
                        (f"skillspector@{SCANNER['version']}@{SCANNER['commit']}",),
                        findings_digest(data["findings"]))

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
                "--token", evidence.token, "--expected-verdict", evidence.verdict.name,
                "--install-id", proposal.install_id, "--expected-findings", evidence.findings_digest]
        _, entry = self._run(args + (["--accept-review"] if review else []))
        warnings = entry.pop("warnings", [])
        if (entry.get("verdict") != evidence.verdict.name or entry.get("accept_review") is not review
                or entry.get("install_id") != proposal.install_id or self._entries(request).get(key) != entry):
            raise Refused("unexpected Guard installation result")
        return self._ledger_status(request, ledger, "install", evidence.verdict.name, proposal.install_id, warnings)

    def verify(self, receipt):
        request = receipt.request
        _, key = self.lock(request)
        entry = self._entries(request).get(key, {})
        # Compare with the evidence recorded at installation, even after a provider or scanner upgrade.
        if len(receipt.scanners) != 1:
            raise Refused("missing historical scanner evidence")
        pin = re.fullmatch(r"skillspector@(\d+\.\d+\.\d+)@([0-9a-f]{40})", receipt.scanners[0])
        if pin is None:
            raise Refused("invalid historical scanner evidence")
        self._identity(request.skill, entry, {"name": "skillspector", "version": pin[1], "commit": pin[2]})
        # The first development snapshot had no install IDs in the Guard lock.
        legacy = receipt.installer_version == "0.1.3+skilleto.1" and "install_id" not in entry
        if (entry.get("path") != str(request.target) or entry.get("scope") != "project"
                or (not legacy and entry.get("install_id") != receipt.install_id)
                or entry.get("verdict") != receipt.gate_verdict
                or entry.get("host") != request.host.id or entry.get("backup", True) is not None
                or entry.get("verdict") not in ("PASS", "REVIEW")
                or entry.get("accept_review") is not (entry["verdict"] == "REVIEW")
                or entry.get("tree_hash") != receipt.tree_hash):
            raise Refused("Guard installation record mismatch")
        return entry

    def verify_absent(self, request):
        _, key = self.lock(request)
        if key in self._entries(request) or safe(request.target).exists():
            raise Refused("Guard entry or target still present")

    def uninstall(self, removal):
        return self._remove(removal, removal.backup.name[:32], "uninstall")

    def forget_missing(self, plan):
        return self._remove(plan, plan.operation_id, "forget")

    def _remove(self, removal, operation, action):
        receipt = removal.receipt
        request = receipt.request
        name = request.skill.name
        entry = self.verify(receipt)
        if entry != removal.approved_lock:
            raise Refused("Guard lock changed")
        ledger = self._ledger(request)
        args = ["uninstall", name, *self._project(request), "--expected-lock", lock_digest(entry)]
        expected = {"name": name, "scope": "project", "host": request.host.id, "restored_backup": False}
        if action == "forget":
            args.extend(["--operation-id", operation, "--forget-missing"])
            expected["forgotten"] = True
        else:
            args.extend(["--expected-tree", removal.current_hash, "--archive-id", operation,
                         "--recovery", receipt.recovery])
            expected["backup"] = str(removal.backup)
        _, data = self._run(args)
        warnings = data.pop("warnings", [])
        if data != expected:
            raise Refused("unexpected Guard removal result")
        self.verify_absent(request)
        return self._ledger_status(request, ledger, action, entry["verdict"], operation, warnings)

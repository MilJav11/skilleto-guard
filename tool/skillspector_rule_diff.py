#!/usr/bin/env python3.12
"""Compare the rule ids of two SkillSpector source trees (G5a A4). Run: python3.12 -I tool/skillspector_rule_diff.py OLD NEW

OLD and NEW are clone roots (the folder that holds `src/skillspector/`). Both trees are read as data: every `*.py` file
under `src/skillspector/` goes through `ast.parse`. Nothing is imported or run. The method is described in
docs/SKILLSPECTOR-UPDATE.md ("How rule ids are extracted").

Output: ids added and removed, ids whose default severity changed, changed dynamic emission sites (sites whose rule id
is not a literal, so a new id could hide there), and every id of NEW that skill_gate/scanner_map.py does not map.
Exit codes: 0 no difference and nothing unmapped; 1 a difference that needs the owner's decision; 2 a parse error.
"""

from __future__ import annotations

import ast
import re
import sys
from collections import Counter
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
ID_SHAPE = re.compile(r"[A-Z]{1,5}-?[0-9]{1,2}")
# Dicts keyed by rule id in SkillSpector v2.13.9 (pattern_defaults.py, behavioral_ast.py, behavioral_taint_tracking.py).
ID_DICTS = ("RULE_ID_TO_CATEGORY", "PATTERN_NAMES", "_RULE_SEVERITIES")
SEVERITY_DICT = "_RULE_SEVERITIES"


class ParseError(Exception):
    pass


def _is_id(node: ast.AST | None) -> bool:
    return isinstance(node, ast.Constant) and isinstance(node.value, str) and bool(ID_SHAPE.fullmatch(node.value))


def _severity(node: ast.AST | None) -> str | None:
    """`Severity.HIGH` and "HIGH" are literal; anything else is `dynamic: <source text>`."""
    if node is None:
        return None
    if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id == "Severity":
        return node.attr
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value.upper()
    return "dynamic: " + ast.unparse(node)


def _call_name(call: ast.Call) -> str | None:
    """`name(...)`, `self.name(...)` or `cls.name(...)`; other attribute calls (`seen.add(x)`) are not helper calls."""
    if isinstance(call.func, ast.Name):
        return call.func.id
    if isinstance(call.func, ast.Attribute) and isinstance(call.func.value, ast.Name) and call.func.value.id in ("self", "cls"):
        return call.func.attr
    return None


class Rules:
    def __init__(self) -> None:
        self.severities: dict[str, set[str]] = {}
        self.dynamic_sites: Counter[tuple[str, str]] = Counter()

    def add(self, rule_id: str, severity: str | None) -> None:
        found = self.severities.setdefault(rule_id, set())
        if severity is not None:
            found.add(severity)


def _helpers(tree: ast.Module) -> dict[str, list[str]]:
    """Functions of one file with a parameter named `rule_id` (such as `_finding(rule_id, message, path, *, severity)`):
    name -> positional parameter names, without a leading self/cls. Only calls in the same file are bound to them."""
    helpers: dict[str, list[str]] = {}
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            params = [a.arg for a in node.args.posonlyargs + node.args.args]
            if params and params[0] in ("self", "cls"):
                params = params[1:]
            kwonly = [a.arg for a in node.args.kwonlyargs]
            if "rule_id" in params or "rule_id" in kwonly:
                helpers[node.name] = params
    return helpers


def extract(root: Path) -> Rules:
    src = Path(root) / "src" / "skillspector"
    if not src.is_dir():
        raise ParseError(f"no src/skillspector folder in {root}")
    trees: dict[str, ast.Module] = {}
    for path in sorted(src.rglob("*.py")):
        rel = path.relative_to(src).as_posix()
        try:
            trees[rel] = ast.parse(path.read_text(encoding="utf-8"), filename=rel)
        except (OSError, UnicodeDecodeError, SyntaxError, ValueError) as error:
            raise ParseError(f"{rel}: {error}") from error
    if not trees:
        raise ParseError(f"no Python files under {src}")
    rules = Rules()
    for rel, tree in trees.items():
        helpers = _helpers(tree)
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                keywords = {k.arg: k.value for k in node.keywords if k.arg}
                bound = dict(keywords)
                params = helpers.get(_call_name(node) or "")
                if params is not None:
                    for name, value in zip(params, node.args):
                        bound.setdefault(name, value)
                if "rule_id" in bound:
                    if _is_id(bound["rule_id"]):
                        rules.add(bound["rule_id"].value, _severity(bound.get("severity")))
                    else:
                        rules.dynamic_sites[(rel, ast.unparse(bound["rule_id"]))] += 1
            elif isinstance(node, ast.Tuple) and node.elts and _is_id(node.elts[0]):
                # Rule tables: ("P3", "message", Severity.HIGH, patterns), ("AR1", AR1_PATTERNS),
                # ("YR1", Severity.CRITICAL); a tuple of ids only, such as recovery_rule_ids=("SSD-1", "SSD-2").
                if all(_is_id(e) for e in node.elts):
                    for element in node.elts:
                        rules.add(element.value, None)
                else:
                    literal = [e for e in node.elts if isinstance(e, ast.Attribute)
                               and isinstance(e.value, ast.Name) and e.value.id == "Severity"]
                    rules.add(node.elts[0].value, _severity(literal[0]) if literal else None)
            elif isinstance(node, (ast.Assign, ast.AnnAssign)) and isinstance(node.value, ast.Dict):
                target = node.targets[0] if isinstance(node, ast.Assign) else node.target
                name = target.id if isinstance(target, ast.Name) else None
                if name in ID_DICTS:
                    for key, value in zip(node.value.keys, node.value.values):
                        if _is_id(key):
                            rules.add(key.value, _severity(value) if name == SEVERITY_DICT else None)
    return rules


def mapped_ids() -> set[str]:
    sys.path.insert(0, str(REPO))
    from skill_gate.scanner_map import RULE_CATEGORIES
    return set(RULE_CATEGORIES)


def diff(old: Rules, new: Rules, mapped: set[str]) -> tuple[list[str], bool]:
    lines: list[str] = []
    added = sorted(set(new.severities) - set(old.severities))
    removed = sorted(set(old.severities) - set(new.severities))
    changed = sorted(i for i in set(old.severities) & set(new.severities) if old.severities[i] != new.severities[i])
    sites_added = sorted((new.dynamic_sites - old.dynamic_sites).elements())
    sites_removed = sorted((old.dynamic_sites - new.dynamic_sites).elements())
    unmapped = sorted(set(new.severities) - mapped)

    def show(severities: set[str]) -> str:
        return ", ".join(sorted(severities)) or "(no severity found)"

    lines.append(f"rule ids: old {len(old.severities)}, new {len(new.severities)}")
    lines.append(f"added ({len(added)}):")
    lines += [f"  {i}: {show(new.severities[i])}" for i in added]
    lines.append(f"removed ({len(removed)}):")
    lines += [f"  {i}: {show(old.severities[i])}" for i in removed]
    lines.append(f"severity changed ({len(changed)}):")
    lines += [f"  {i}: {show(old.severities[i])} -> {show(new.severities[i])}" for i in changed]
    lines.append(f"dynamic rule_id sites changed ({len(sites_added) + len(sites_removed)}):")
    lines += [f"  + {f}: rule_id={expr}" for f, expr in sites_added]
    lines += [f"  - {f}: rule_id={expr}" for f, expr in sites_removed]
    lines.append(f"not mapped in skill_gate/scanner_map.py ({len(unmapped)}; they stay scanner_unmapped, HIGH blocks):")
    lines += [f"  {i}: {show(new.severities[i])}" for i in unmapped]
    missing = sorted(mapped - set(new.severities))
    lines.append(f"note: scanner_map ids not found in the new source ({len(missing)}; no effect on the exit code): "
                 + (" ".join(missing) or "-"))
    return lines, bool(added or removed or changed or sites_added or sites_removed or unmapped)


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print("usage: python3.12 -I tool/skillspector_rule_diff.py OLD_TREE NEW_TREE", file=sys.stderr)
        return 2
    try:
        old, new = extract(Path(argv[0])), extract(Path(argv[1]))
    except ParseError as error:
        print(f"parse error: {error}", file=sys.stderr)
        return 2
    lines, different = diff(old, new, mapped_ids())
    print("\n".join(lines))
    print("result: " + ("DIFFERENT, the owner decides (see docs/SKILLSPECTOR-UPDATE.md)" if different else "no difference"))
    return 1 if different else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

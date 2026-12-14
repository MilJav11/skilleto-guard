Inert data for `tests/test_skillspector_rule_diff.py` (G5a A4): two tiny fake SkillSpector source trees. The `.py` files
are parsed with `ast.parse` by `tool/skillspector_rule_diff.py` and never imported or run. No `__init__.py`, no exec bit.
`old` -> `new`: P1 HIGH -> CRITICAL, E1 removed, SC2 and ZZ9 added (ZZ9 is not in skill_gate/scanner_map.py),
one dynamic `rule_id` site added.

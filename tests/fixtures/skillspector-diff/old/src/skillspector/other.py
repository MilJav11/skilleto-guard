# Fake SkillSpector source (data only). `_finding` is not defined in this file, so this call is not bound.


def unrelated(path, seen):
    seen.add("ZZ7")
    return _finding("ZZ5", "m", path, severity="HIGH")

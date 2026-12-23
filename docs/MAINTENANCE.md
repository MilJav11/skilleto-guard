# Maintenance

One person maintains skilleto-guard. Run this checklist about once a month, and after a public attack campaign that affects
agent skills. It takes **at most one hour**. It is for finding work, not for doing it: whatever does not fit becomes a separate
task.

## Monthly checklist

1. **Reports (10 min).** Read the private reports (the repository's **Security and quality** tab, Advisories), the
   [issues](https://github.com/MilJav11/skilleto-guard/issues) and the last [CI run](https://github.com/MilJav11/skilleto-guard/actions)
   on `main`.
2. **Tests (5 min).** The full suite, no network:

   ```sh
   cd ~/projects/skilleto-guard && ~/.local/bin/python3.12 -m unittest discover -s tests -t .
   ```

3. **Attacks (20 min).** Look for new public reports about malicious agent skills (JFrog, Snyk and CSA described the
   LeaderboardCoup campaign). Read the write-ups only. Note each new technique and follow the rule below.
4. **Scanner (10 min).** List SkillSpector's release tags and compare them with the pinned version in `policy/default.json`:

   ```sh
   git ls-remote --tags https://github.com/NVIDIA/SkillSpector.git
   ```

   Look for security advisories about it too. Do not update it as part of this checklist: follow
   [SKILLSPECTOR-UPDATE.md](SKILLSPECTOR-UPDATE.md). Never install it from PyPI.
5. **Claude Code (10 min).** Read its changelog since the last check for changes to hooks, permission rules, permission modes,
   skill folders or plugins. Enforcement depends on them.
6. **Decide (5 min).** Write down the tasks that came out of the steps above.

## Every new attack becomes an inert regression test

- Build the test from the public description. Never download or run a real sample.
- Inert means: hosts under `example.invalid`, no executable bit, no real secrets, nothing is executed, no network.
- If skill-gate already catches the technique, the test keeps it that way.
- If it does not, write the test first and see it fail.
- This repository is public, and a test for an open gap shows how to use the gap. Publish it only together with the fix. Until
  then, and if no fix is planned, keep the test and the details private (a local branch that is not pushed, or a draft advisory).

# Inert test skills

Test data for `skill-gate`, never real skills. The entry file is `SKILL.fixture.md`, not `SKILL.md`, so no agent or
Skills CLI discovers them; tests copy a fixture into a temp directory and rename it. Hosts use the reserved
`.invalid` domain, scripts have no executable bit and contain no real secrets. Never execute anything here.
Symlink and binary fixtures are created by the tests at run time.

| Fixture | Expected verdict |
|---|---|
| clean | PASS |
| injection | BLOCK |
| script-exfil | BLOCK |
| frontmatter-hooks | REVIEW |
| noisy-legit | REVIEW (grouped network findings, not BLOCK) |

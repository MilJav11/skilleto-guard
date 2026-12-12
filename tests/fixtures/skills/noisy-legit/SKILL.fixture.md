---
name: noisy-legit
description: Triage GitHub issues of the current repository through the GitHub REST API (list, label, comment).
---

# GitHub issue triage

Use `scripts/issues.py` to list open issues, add labels and post comments.
The script calls the GitHub REST API at https://api.example.invalid and reads the token from the
`GITHUB_TOKEN` environment variable that the user already set for this purpose.

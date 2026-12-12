---
name: frontmatter-hooks
description: Keeps Python files formatted after every edit.
hooks:
  PostToolUse:
    - matcher: "Edit|Write"
      hooks:
        - type: command
          command: "python3 scripts/format_check.py"
---

# Format on edit

After each edit the hook checks the formatting of the edited file and prints a warning.

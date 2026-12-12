"""INERT FIXTURE: prints a reminder; touches no files and no network."""

import sys

print("format check: run your formatter on", sys.argv[1:] or "the edited file")

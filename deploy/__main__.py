"""``python3 -m deploy`` (from the repository root): see ``src/cli.py``."""

from __future__ import annotations

import sys

from .src.cli import main

if __name__ == "__main__":
    sys.exit(main())

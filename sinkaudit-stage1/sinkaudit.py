#!/usr/bin/env python3
"""sinkaudit launcher - keeps the v4.5 `python sinkaudit.py ./site -o out` ergonomic while the
implementation lives in the `sinkaudit/` package. Runs fine from anywhere; adds its own dir to
the path so the package is importable without installation."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from sinkaudit.cli import main  # noqa: E402

if __name__ == "__main__":
    main()

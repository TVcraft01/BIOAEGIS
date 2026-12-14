"""Run BIOAEGIS's test suite with the installed private interpreter."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path


def run() -> int:
    root = Path(__file__).resolve().parent.parent
    tests = root / "tests"
    if not tests.is_dir():
        print("BIOAEGIS tests are not included in the installed package.")
        print("Run 'python -m pytest -q' from the source checkout instead.")
        return 2
    try:
        import pytest  # noqa: F401
    except ImportError:
        print("pytest is not installed in this environment.")
        print("Install it with: python -m pip install pytest")
        return 2
    result = subprocess.run([sys.executable, "-m", "pytest", "-q", str(tests)], cwd=root, check=False)
    return result.returncode

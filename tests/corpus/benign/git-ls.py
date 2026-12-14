"""Print a short summary of the current repository."""

from __future__ import annotations

import subprocess


def run(command: list[str]) -> str:
    result = subprocess.run(command, capture_output=True, text=True, check=True)
    return result.stdout.strip()


def main() -> None:
    print(run(["git", "status", "--short"]))
    print(run(["git", "log", "--oneline", "-5"]))
    print(run(["ls", "-la"]))


if __name__ == "__main__":
    main()

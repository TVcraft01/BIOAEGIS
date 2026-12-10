#!/usr/bin/env bash
# Run the BIOAEGIS benchmark again, in one command.
#
#   tools/bench.sh                 # 3 runs each, 60 seconds idle and watcher
#   tools/bench.sh --reps 1        # a quick look
#   sudo tools/bench.sh            # true cold runs (drops the file cache)
#
# The method and the numbers from the first run are in docs/BENCH.md.
# Nothing is quarantined. Set BIOAEGIS=/path/to/bioaegis to choose the program,
# or BIOAEGIS_PYTHON to choose the Python that runs this harness.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo="$(dirname "$here")"

python="${BIOAEGIS_PYTHON:-}"
if [ -z "$python" ]; then
    if [ -x "$repo/.venv/bin/python" ]; then
        python="$repo/.venv/bin/python"
    else
        python="$(command -v python3)"
    fi
fi

exec "$python" -u "$here/bench.py" "$@"

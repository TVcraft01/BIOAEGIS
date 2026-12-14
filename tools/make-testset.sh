#!/usr/bin/env bash
# Build a harmless test set for BIOAEGIS.
#
#   bash tools/make-testset.sh              # writes <repo>/.testset
#   bash tools/make-testset.sh --scan       # also scan every sample and print a table
#   bash tools/make-testset.sh /tmp/set     # write to another folder
#
# The EICAR string below is the standard antivirus test string. It is not
# malware, and it cannot harm a computer. No live malware is used or needed.
# The folder is git-ignored, so it is never committed.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo="$(dirname "$here")"
scan=0
out=""
for arg in "$@"; do
    case "$arg" in
        --scan) scan=1 ;;
        *) out="$arg" ;;
    esac
done
out="${out:-$repo/.testset}"
case "$out" in
    /*) ;;
    *) out="$(pwd)/$out" ;;
esac

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

# The test string is held in two halves. No single line of this script has
# the whole signature, so a scan of our own repo stays clean. Scan the files
# this script writes to test detection.
eicar() {
    head='X5O!P%@AP[4\PZX54(P^)'
    tail='7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*'
    printf '%s%s\n' "$head" "$tail" > "$1"
}

rm -rf "$out"
mkdir -p "$out/found" "$out/clean"
eicar "$work/eicar.txt"

# 1. The test string in a plain file, and in files with a misleading name.
cp "$work/eicar.txt" "$out/found/eicar.txt"
cp "$work/eicar.txt" "$out/found/eicar.txt.exe"
cp "$work/eicar.txt" "$out/found/eicar.pdf"

# 2. One archive of each kind. -X leaves out extra file attributes.
(
    cd "$work"
    zip -q -X "$out/found/eicar.zip" eicar.txt
    tar -cf "$out/found/eicar.tar" eicar.txt
    tar -czf "$out/found/eicar.tar.gz" eicar.txt
)
gzip -c "$work/eicar.txt" > "$out/found/eicar.txt.gz"
xz -c "$work/eicar.txt" > "$out/found/eicar.txt.xz"
if command -v 7z >/dev/null 2>&1; then
    ( cd "$work" && 7z a -bd "$out/found/eicar.7z" eicar.txt >/dev/null )
else
    echo "note: 7z is not installed, so eicar.7z is not in the set"
fi

# 3. An archive inside an archive.
(
    cd "$work"
    zip -q -X inner.zip eicar.txt
    zip -q -X "$out/found/nested.zip" inner.zip
)

# 4. An encrypted archive. The password is in this script; the file is safe.
if ( cd "$work" && zip -q -X -P secret "$out/found/eicar-encrypted.zip" eicar.txt ); then
    :
else
    echo "note: this zip cannot encrypt, so eicar-encrypted.zip is not in the set"
    rm -f "$out/found/eicar-encrypted.zip"
fi

# 5. The test string split across two files.
head -c 34 "$work/eicar.txt" > "$out/found/eicar-split.aa"
tail -c +35 "$work/eicar.txt" > "$out/found/eicar-split.ab"

# 6. Lookalikes that must NOT be reported. Each one is ordinary text.
cat > "$out/clean/notes.txt" <<'EOF'
EICAR is the standard test string for antivirus programs.
This file talks about it, but it does not contain it.
EOF
cat > "$out/clean/invoice.pdf.exe" <<'EOF'
Ordinary text with a double extension in the name. Nothing runs.
EOF
cat > "$out/clean/install.sh" <<'EOF'
#!/bin/sh
# A normal download that is saved, not run.
curl -fsSL -o /tmp/page.html https://example.invalid/page
EOF
cat > "$out/clean/patterns.py" <<'EOF'
import re

# A pattern table is data. It must not be reported as a command.
PATTERNS = (("connect-back", re.compile(rb"connect-back")),)
EOF
# Two harmless lookalikes with part names: the halves of a text file, and
# the halves of a fixed binary block. The joined content must stay quiet.
printf 'The quick brown fox jumps over the lazy dog.\n' > "$work/textfile"
head -c 25 "$work/textfile" > "$out/clean/notes.part1"
tail -c +26 "$work/textfile" > "$out/clean/notes.part2"
printf '\000\001\002\003\004\005\006\007\010\011\012\013\014\015\016\017' > "$work/blob"
head -c 8 "$work/blob" > "$out/clean/blob.001"
tail -c +9 "$work/blob" > "$out/clean/blob.002"
( cd "$out/clean" && zip -q -X bundle.zip notes.txt && tar -czf notes.tar.gz notes.txt )

printf 'Test set: %s\n' "$out"
printf 'found samples: %s\nclean samples: %s\n' \
    "$(find "$out/found" -type f | wc -l)" \
    "$(find "$out/clean" -type f | wc -l)"
printf 'clean trees: %s and /usr/lib/python3.12\n' "$repo"

if [ "$scan" -eq 1 ]; then
    program="${BIOAEGIS:-}"
    if [ -z "$program" ]; then
        if [ -x "$repo/.venv/bin/bioaegis" ]; then
            program="$repo/.venv/bin/bioaegis"
        else
            program="$(command -v bioaegis)"
        fi
    fi
    printf '\n| sample | result | exit code | what was reported |\n'
    printf '|---|---|---|---|\n'
    for file in "$out"/found/* "$out"/clean/*; do
        set +e
        output="$("$program" scan "$file" 2>&1)"
        code=$?
        set -e
        first="$(printf '%s\n' "$output" | awk '/^\[/{sub(/^\[[0-9]+\] /, ""); print; exit}')"
        if [ -n "$first" ]; then
            result="found"
        else
            result="clean"
        fi
        printf '| %s | %s | %s | %s |\n' "$(basename "$file")" "$result" "$code" "${first:-no finding}"
    done

    # A split signature only shows up when the folder is scanned, because the
    # scanner joins neighbouring part files.
    printf '\nSplit check on the found folder:\n'
    folder_output="$("$program" scan "$out/found" 2>&1)" || true
    printf '%s\n' "$folder_output" | grep -B3 -A2 'split-signature' || echo "  no split finding"

    printf '\nClean folder scan:\n'
    clean_output="$("$program" scan "$out/clean" 2>&1)" || true
    if printf '%s\n' "$clean_output" | grep -q '^\['; then
        printf '  WARNING: the clean folder reported a finding\n'
        printf '%s\n' "$clean_output" | grep -A3 '^\['
    else
        printf '  clean: no findings\n'
    fi
fi

# Detection test run

This page records what BIOAEGIS found on a harmless test set, on 10 December
2026, on the machine described in [BENCH.md](BENCH.md).

The set holds no live malware. The only test virus is the **EICAR string**,
which is a fixed piece of text that every antivirus product is meant to flag.
It cannot harm a computer. Nothing is downloaded.

Build the set again with:

```bash
bash tools/make-testset.sh --scan
```

The set is written to `.testset/`, which is git-ignored. `--scan` prints the
same table again in the terminal.

## What the scanner looks at inside archives

BIOAEGIS opens zip, jar, whl, apk, tar, tar.gz, gz, xz, and 7z files in memory
and runs the same checks on every member. A finding names the path inside the
archive, for example `eicar.zip:eicar.txt`.

- **Nesting:** up to 3 archives deep. A fourth level is reported as
  `archive-depth-limit`, and the finding says it was not opened.
- **Size guard:** at most 1000 members per archive, 32 MB per member, 100 MB
  in total, and 64 MB for the archive file itself. When a guard stops the
  work, the finding says which guard and gives the number.
- **Encrypted archives:** the member bytes are not read. The archive itself is
  reported as `archive-encrypted` with a one-line note. It never crashes.
- **7z:** read when the `7z` program is installed. Without it, the file is
  reported as `archive-no-tool`.
- **Damaged archives:** reported as `archive-unreadable`, with no crash.

## Results

"Reported" is the path inside the archive and the signal. The exit code is the
program's own exit code: 1 means a HIGH finding.

| sample | result | exit code | what was reported | ClamAV |
|---|---|---|---|---|
| `eicar.txt` | found | 1 | HIGH 100, `eicar-test-signature` | |
| `eicar.txt.exe` | found | 1 | HIGH 100, `eicar-test-signature` | |
| `eicar.pdf` | found | 1 | HIGH 100, `eicar-test-signature` | |
| `eicar.zip` | found | 1 | HIGH 100, `eicar.zip:eicar.txt` | |
| `eicar.tar` | found | 1 | HIGH 100, `eicar.tar:eicar.txt` | |
| `eicar.tar.gz` | found | 1 | HIGH 100, `eicar.tar.gz:eicar.txt` | |
| `eicar.txt.gz` | found | 1 | HIGH 100, `eicar.txt.gz:eicar.txt` | |
| `eicar.txt.xz` | found | 1 | HIGH 100, `eicar.txt.xz:eicar.txt` | |
| `eicar.7z` | not built | - | 7z is not installed on this machine | |
| `nested.zip` | found | 1 | HIGH 100, `nested.zip:inner.zip:eicar.txt` | |
| `eicar-encrypted.zip` | reported, not read | 0 | LOW 8, `archive-encrypted`; the note says the bytes were not scanned | |
| `eicar-split.aa` | missed | 0 | no finding: the first half of the string | |
| `eicar-split.ab` | missed | 0 | no finding: the second half of the string | |
| `notes.txt` | clean | 0 | no finding | |
| `invoice.pdf.exe` | clean | 0 | no finding (a name alone is not evidence) | |
| `install.sh` | clean | 0 | no finding (a download that is saved, not run) | |
| `patterns.py` | clean | 0 | no finding (a pattern table is data, not a command) | |
| `bundle.zip` | clean | 0 | no finding (a zip with one text file) | |
| `notes.tar.gz` | clean | 0 | no finding | |

The clean trees from the same set:

| tree | warnings | what they were |
|---|---|---|
| this repo | 0 | - |
| `/usr/lib/python3.12` | 16 | all LOW 3, `executable` permission only |

## ClamAV

ClamAV is not installed on this machine, so its column is empty. Nothing here
is guessed.

To fill the column, install ClamAV with `sudo apt install clamav`, run
`sudo freshclam`, then scan the same files with
`clamscan --infected --no-summary .testset/found/* .testset/clean/*` and add
the result to the table.

## Count

- 9 of 9 readable samples that hold the whole test string are caught at HIGH,
  including the archive inside the archive.
- 1 more is reported but not read: the encrypted zip. Its content cannot be
  checked without the password, and the finding says so.
- 2 are missed: the two halves of the string. The scanner checks one file at a
  time and does not join them.
- 6 of 6 harmless lookalikes stay clean, and so does our own repo.

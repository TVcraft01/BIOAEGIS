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

## A signature split across files

When a folder is scanned, BIOAEGIS also joins small runs of neighbouring
files. A file is joined with the next one, and with the next two, when:

- each part is under 256 KB, and the joined run is at most 1 MB;
- the names mark them as parts of one set: `.part1`, `.part2`, `.1of2`,
  `.001`, or `.aa` / `.ab`.

The check reports `split-signature`, and the finding names both files, for
example `split across virus.001 + virus.002`. The score is 90, so it is HIGH
and the exit code is 1. Two files with unrelated names are not joined, and a
single part on its own cannot be joined.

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
| `eicar-split.aa` + `eicar-split.ab` | found in a folder scan | 1 | HIGH 100, `split-signature`; the finding names both parts | |
| `blob.001` + `blob.002` | clean | 0 | no finding: two halves of a fixed binary block | |
| `notes.part1` + `notes.part2` | clean | 0 | no finding: two halves of a text file | |
| `notes.txt` | clean | 0 | no finding | |
| `invoice.pdf.exe` | clean | 0 | no finding (a name alone is not evidence) | |
| `install.sh` | clean | 0 | no finding (a download that is saved, not run) | |
| `patterns.py` | clean | 0 | no finding (a pattern table is data, not a command) | |
| `bundle.zip` | clean | 0 | no finding (a zip with one text file) | |
| `notes.tar.gz` | clean | 0 | no finding | |

A single part file on its own is clean: joining only happens when a folder is
scanned, because that is where the neighbours are.

The clean trees from the same set:

| tree | warnings | what they were |
|---|---|---|
| this repo | 0 | - |
| `/usr/lib/python3.12` | 16 | all LOW 3, `executable` permission only |

## ClamAV

ClamAV is not installed on this machine, so its column is empty. Nothing here
is guessed.

On your own Linux PC, fill the column with these exact commands:

```bash
sudo pacman -S clamav
sudo freshclam
bash tools/make-testset.sh --scan
```

The first command installs ClamAV. The second downloads its signatures; it
needs network and it can take a minute. The third builds the set and scans it.
The set does not change, so the BIOAEGIS column must stay the same.

To get the ClamAV column itself, scan the same files with ClamAV:

```bash
clamscan --infected --no-summary .testset/found/* .testset/clean/*
```

What to expect: a line that ends in `FOUND` for each readable sample that
holds the test string: the plain file, the two renamed files, zip, tar,
tar.gz, gz, xz, and the nested zip. The name ClamAV prints is usually
`Eicar-Test-Signature`. Expect no line for the two split halves, because
ClamAV, like BIOAEGIS, checks one file at a time. The encrypted zip cannot be
read without the password (`secret`), so expect a warning or a skip for it.
These are expectations, not measurements. Put your own output in the table
when you run it.

## Count

- 9 of 9 readable samples that hold the whole test string are caught at HIGH,
  including the archive inside the archive.
- 1 more is reported but not read: the encrypted zip. Its content cannot be
  checked without the password, and the finding says so.
- 2 parts that form the test string are caught too when the folder is
  scanned, through the `split-signature` check.
- 8 harmless lookalikes stay clean, and so does our own repo. Two of them are
  parts of a text file and parts of a binary block, with part names on
  purpose: joined, they must stay quiet.

## Changed since the first report

| item | first run | now |
|---|---|---|
| EICAR inside a zip | missed | found |
| EICAR split over two part files | missed | found in a folder scan |
| start time (`--version`) | 554 ms | 201 ms |
| peak memory of a scan | 330 MB | 38 MB |

The start time and the memory numbers come from [BENCH.md](BENCH.md).

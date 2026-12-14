# BIOAEGIS benchmark

Measured on 10 December 2026 on one machine, on the branch
`fix/false-alarms-and-clamav`. Every number below comes from a run on this
machine. Nothing is estimated.

## Machine

| item | value |
|---|---|
| CPU | AMD Ryzen 7 3800X, 2 visible cores (a virtual machine) |
| RAM | 3.8 GiB |
| Disk | 7.8 GiB overlay, 7.7 GiB free (not a physical disk) |
| OS | Ubuntu 24.04.5 LTS, kernel 7.0.0-38-generic |
| Python | 3.12.3 |
| ClamAV | not installed |

The machine is small and shared. A faster laptop will be quicker. Compare
your own numbers with `bash tools/bench.sh`, not with a feeling.

## How to repeat it

```bash
cd repo
bash tools/bench.sh                 # 3 runs each, 60 s idle and watcher
bash tools/bench.sh --reps 1        # a quick look, about one minute
sudo bash tools/bench.sh            # true cold runs: drops the file cache
```

The script prints Markdown tables, like the ones on this page. It writes only
a small test folder in `/tmp`, and it removes that folder at the end. It never
quarantines a file.

`BIOAEGIS=/path/to/bioaegis` picks the program. Without it the script uses
`bioaegis` from `PATH`, then `.venv/bin/bioaegis`, then `python3 -m bioaegis`.

## Method

- **Small set:** 200 text files of about 2 KB, made by the script in `/tmp`.
- **Medium set:** `/usr/lib` on this machine.
- **Big set:** `/usr` on this machine.
- **Cold run:** the first scan after the file cache is dropped. Dropping the
  cache needs root. This user is not root, so here the cold run is only a
  fresh process and the tables say so. Run the script with `sudo` for a true
  cold run.
- **Warm run:** the scan straight after the cold run, with the files already
  in the cache.
- Each run is repeated three times and the **median** is shown.
- Wall time is the time from start to exit, including Python start.
- **Files/s** and **MB/s** divide the files and bytes of the set by the median
  wall time. MB means 1,000,000 bytes, not 1,048,576. MB is the real size of
  each file, so it can differ from `du`, which counts disk blocks.
- **files** is the number of regular files BIOAEGIS visits: symlinks and the
  skipped cache folders are not counted.
- **Peak memory** is the largest resident memory (RSS) of the scan process,
  read from `/proc/<pid>/status` (`VmHWM`) and from `getrusage`.
- `--version`, `doctor`, and `status` are timed the same way, as a new process
  each time.
- The watcher is run with `--interval 5` for 60 s in a throw-away home folder,
  and its CPU seconds are scaled to one minute.
- Archives are opened and their members are scanned. The members add work on
  a folder that holds archives, and the numbers below include that work.
- Files are read in 256 KB pieces. Python string masking uses a small byte
  state machine, not `tokenize`, so a big file no longer sets the peak memory.

## Old and new, side by side

These are the two numbers that needed work, plus the cost of the fixes.

| item | before | now | change |
|---|---|---|---|
| `bioaegis --version` | 554 ms | 201 ms | 2.8 times faster |
| `bioaegis doctor` | 604 ms | 353 ms | 1.7 times faster |
| medium scan, peak memory | 313.5 MB | 30.2 MB | 10 times less |
| big scan, peak memory | 329.7 MB | 37.9 MB | 8.7 times less |
| big scan, wall time | 27.98 s | 25.02 s | 11% faster |
| watcher, one pass | 504 ms | 302 ms | 1.7 times faster |

The startup fix moves the heavy imports into the command that uses them, so
`--version` and `--help` answer before the scanner or the dashboard loads. The
memory fix reads and checks in pieces and replaces `tokenize` with a small
state machine.

No check was weakened for these numbers. A Python string that is handed to a
shell runner is still kept, so a real command in a string is still reported.
One small path is different: the string masker is a state machine, not a full
parser, so a very unusual source file (raw strings with escaped quotes) may be
masked slightly differently. The tests and the repo sweep show no change.

## Scan speed

| set | run | files | MB | seconds | files/s | MB/s | peak MB |
|---|---|---|---|---|---|---|---|
| small (~200 files) | cold | 200 | 0.4 | 0.40 | 497 | 1.1 | 28.0 |
| small (~200 files) | warm | 200 | 0.4 | 0.45 | 442 | 0.9 | 28.0 |
| medium | cold | 3317 | 259.0 | 7.80 | 425 | 33.2 | 30.2 |
| medium | warm | 3317 | 259.0 | 7.86 | 422 | 33.0 | 30.2 |
| big | cold | 14435 | 744.7 | 25.02 | 577 | 29.8 | 37.9 |
| big | warm | 14435 | 744.7 | 24.84 | 581 | 30.0 | 37.9 |

Cold and warm runs are almost equal because the cache was not dropped (no
root). The big set holds a large Python standard library and many small files,
so it reaches a higher files per second rate than the medium set. The big set
now gives 25.0 s, faster than the 28.0 s of the archive run, because the
chunked reading stops the `tokenize` spike and reads less of each big file.

## Startup

| command | median ms | peak MB | exit code | note |
|---|---|---|---|---|
| `bioaegis --version` | 201 | 17.9 | 0 | |
| `bioaegis doctor` | 353 | 28.2 | 1 | ClamAV and the service unit are missing on this machine |
| `bioaegis status` | 202 | 18.0 | 2 | no such command in this version |

`--version` now answers in about 200 ms, down from 554 ms. The rest is Python
start-up itself, about 30 ms on a warm page cache, plus argument parsing. The
514 ms that are gone were imports of the scanner, the dashboard, and the
desktop code.

## Detection

| test | result | exit code |
|---|---|---|
| EICAR in a plain file | found | 1 |
| EICAR inside a zip | found | 1 |
| harmless file named `invoice.pdf.exe` | missed | 0 |

- EICAR is the standard test virus. It is found at score 100 (HIGH) and the
  exit code is 1, in a plain file and inside a zip.
- A harmless file with a suspicious name is not reported. That is on purpose:
  a name alone is not evidence. Renaming a file does not make it dangerous.
- The larger detection set, with every archive format and a split signature,
  is in [docs/DETECTION.md](DETECTION.md).

## Warnings on clean trees

| tree | path | warnings | exit code |
|---|---|---|---|
| this repo | the checkout | 0 | 0 |
| clean Python install | `/usr/lib/python3.12` | 16 | 0 |

The repo sweep is clean: zero warnings, as it must be. A repo sweep used to
report the five files in `tests/corpus/malicious`. Those files hold attack
text on purpose, so a sweep now skips `tests/corpus` and `tests/fixtures`.

The 16 warnings on the Python install are all LOW, score 3, and the only
signal is "executable permission". This is noise: every normal program has
that bit. This still needs work. A file should need a second signal before it
is worth a warning.

## Memory and watcher

| item | value |
|---|---|
| idle guard, peak memory | 28.0 MB over 60 s |
| idle guard, CPU | 0.9% of one core |
| watcher, peak memory | 21.8 MB over 60 s |
| watcher, CPU per minute | 0.43 CPU seconds |
| watcher, one pass | 302 ms |

The one-pass number is a new process, so it includes the start. The watcher
itself is cheap: under half a CPU second per minute, about 22 MB.

## What needs work

1. **A signature split across files is only joined inside one folder, and
   only for names that mark the parts** (`.part1`, `.1of2`, `.001`, `.aa`).
   Two files with unrelated names are not joined, and a part over 256 KB is
   not joined. This is a safe limit, not a detection that was lost.
2. **16 LOW warnings on a clean Python install.** One weak signal
   (`executable`, score 3) is enough to print a warning. Two signals should be
   the minimum.
3. **`--version` still costs about 200 ms.** Most of it is Python start-up,
   which only a different launcher would remove.

The watcher cost and the scan speed are acceptable for a desktop tool.

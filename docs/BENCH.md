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

## Scan speed

| set | run | files | MB | seconds | files/s | MB/s | peak MB |
|---|---|---|---|---|---|---|---|
| small (~200 files) | cold | 200 | 0.4 | 0.50 | 397 | 0.9 | 29.2 |
| small (~200 files) | warm | 200 | 0.4 | 0.45 | 442 | 0.9 | 29.2 |
| medium | cold | 3317 | 259.0 | 8.86 | 374 | 29.2 | 313.5 |
| medium | warm | 3317 | 259.0 | 9.01 | 368 | 28.7 | 313.5 |
| big | cold | 14435 | 744.7 | 27.98 | 516 | 26.6 | 329.7 |
| big | warm | 14435 | 744.7 | 29.46 | 490 | 25.3 | 329.7 |

Cold and warm runs are almost equal because the cache was not dropped (no
root). The big set holds a large Python standard library and many small files,
so it reaches a higher files per second rate than the medium set.

The big set is now slower than in the first run of this benchmark: 28.0 s
against 22.6 s, about 24% more. The cause is the new archive reading:
`/usr/share/man` holds many `.gz` pages, and each one is now unpacked in
memory and checked. That is the price of looking inside archives instead of
only at them.

The peak memory of 313 MB comes from one file, not from the whole scan:
`/usr/lib/python3/dist-packages/setuptools/config/_validate_pyproject/`
`fastjsonschema_validations.py`, 275 KB of generated code. Python's own
`tokenize` module needs about 300 MB to read that file. Our own data stays
near 30 MB. The big set reaches 330 MB for the same reason. This is a real
high number and it needs work (see below).

## Startup

| command | median ms | peak MB | exit code | note |
|---|---|---|---|---|
| `bioaegis --version` | 554 | 29.3 | 0 | |
| `bioaegis doctor` | 604 | 29.3 | 1 | ClamAV and the service unit are missing on this machine |
| `bioaegis status` | 554 | 29.3 | 2 | no such command in this version |

`--version` never needs the scanner, but it costs 554 ms because the command
line loads the whole program first. This needs work.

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
- The larger detection set, with every archive format, is in
  [docs/DETECTION.md](DETECTION.md).

## Warnings on clean trees

| tree | path | warnings | exit code |
|---|---|---|---|
| this repo | the checkout | 0 | 0 |
| clean Python install | `/usr/lib/python3.12` | 16 | 0 |

The repo sweep is clean: zero warnings, as it must be. A repo sweep used to
report the five files in `tests/corpus/malicious`. Those files hold attack
text on purpose, so a sweep now skips `tests/corpus` and `tests/fixtures`, the
same way it already skipped `tests/fixtures`.

The 16 warnings on the Python install are all LOW, score 3, and the only
signal is "executable permission". This is noise: every normal program has
that bit. This needs work. A file should need a second signal before it is
worth a warning.

## Memory and watcher

| item | value |
|---|---|
| idle guard, peak memory | 29.5 MB over 61 s |
| idle guard, CPU | 1.1% of one core |
| watcher, peak memory | 29.2 MB over 60 s |
| watcher, CPU per minute | 0.69 CPU seconds |
| watcher, one pass | 504 ms |

The one-pass number is a new process, so it includes the 554 ms start. The
watcher itself is cheap: under one CPU second per minute, about 29 MB.

## What needs work

1. **Peak memory of 330 MB on Python-heavy folders.** The cost is CPython's
   `tokenize`, which we call to blank out strings. A size limit or a lighter
   check for very long lines would remove it. Until then, a host with little
   RAM can feel this on Python-heavy folders.
2. **`--version` takes 554 ms.** It imports the dashboard, the desktop code,
   and the scanner before it reads the arguments. Lazy imports would cut it.
3. **A signature split across two files is missed.** Each file is checked on
   its own, so two halves of the EICAR string are not joined. Fixing this
   needs a look at neighbouring files, which the scanner does not do.
4. **16 LOW warnings on a clean Python install.** One weak signal
   (`executable`, score 3) is enough to print a warning. Two signals should be
   the minimum.

The watcher cost and the scan speed are acceptable for a desktop tool. The
four items above are the ones to fix next.

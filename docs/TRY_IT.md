# Try BIOAEGIS on Linux

This page shows how to install BIOAEGIS from a checkout and see the guard work.
Use a temporary home folder. The trial does not touch your own files.

## 1. Install in a throwaway environment

```bash
python3 -m venv /tmp/bioaegis-try
/tmp/bioaegis-try/bin/pip install /path/to/BIOAEGIS
```

## 2. Use a temporary home

```bash
export HOME=/tmp/bioaegis-home
mkdir -p "$HOME/Documents"
B=/tmp/bioaegis-try/bin/bioaegis
```

## 3. Scan a normal folder and the test corpus

```bash
mkdir -p "$HOME/Documents/notes"
printf 'hello\n' > "$HOME/Documents/notes/hello.txt"
$B scan "$HOME/Documents/notes"
$B scan /path/to/BIOAEGIS/tests/corpus/malicious
```

The first scan says `No suspicious findings.` The second lists the test files.

## 4. Learn the process baseline

```bash
$B watch --baseline
$B watch --once
$B watch --review
```

## 5. Start the guard and the console

```bash
$B protect --sweep-interval 30 --telemetry-interval 5 &
$B dashboard --port 8765 &
```

Open <http://127.0.0.1:8765> in a browser.

## 6. See a detection

With the guard running, put the EICAR test file in Documents:

```bash
printf 'X5O!P%%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*' > "$HOME/Documents/eicar.com"
sleep 3
$B quarantine list
```

The file is moved to quarantine, not deleted. The console shows one finding.
Restore it with the path from the list:

```bash
$B quarantine restore <quarantine path>
```

## 7. Stop

```bash
kill %1 %2
```

## Notes

- The console listens on `127.0.0.1` only.
- ClamAV is optional. Without it, deep scans use the built-in analysis.
- A pip install has no installation manifest. The console shows
  `OK (manual install)` and says the tamper check only covers the official
  installer. This is expected. The official `install.sh` writes the manifest.
- Run `$B doctor` to check the setup. It prints one line for each item.
- Run `$B doctor --fix` to create the config folder and the process baseline.

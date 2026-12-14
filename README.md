# BIOAEGIS

BIOAEGIS is a defensive security tool for one Linux user. It watches your
folders, scans files, reports suspicious behavior, and quarantines a file
only at high confidence. It never kills a process.

## Install

```bash
curl -fsSL https://raw.githubusercontent.com/TVcraft01/BIOAEGIS/main/install.sh | bash
```

For a server with no display:

```bash
curl -fsSL https://raw.githubusercontent.com/TVcraft01/BIOAEGIS/main/install.sh | bash -s -- --no-desktop
```

The installer writes only inside your home folder and does not use sudo.
The program goes in `~/.local/lib/bioaegis`. Your data goes in
`~/.local/share/bioaegis` (config, quarantine, status, log, and manifest).

If the installer says the service is not running, start the guard yourself:

```bash
bioaegis protect
```

## Four commands

1. `bioaegis doctor` — check the setup. Use `bioaegis doctor --fix` to create
   the config folder and the process baseline.
2. `bioaegis watch --baseline` — learn what normally runs. Later,
   `bioaegis watch --review` lists new programs. Accept one with
   `bioaegis watch --accept <path>`.
3. `bioaegis scan ~/Downloads` — scan a folder. Add `--quarantine` to move
   high-confidence findings aside. Exit code 1 means a HIGH finding.
4. `bioaegis dashboard` — open the local console at <http://127.0.0.1:8765>.
   On a desktop install, the console also starts at login.

## Quarantine

```bash
bioaegis quarantine list
bioaegis quarantine restore <path>
```

A restore checks the SHA-256 before it moves the file back.

## Remove

```bash
curl -fsSL https://raw.githubusercontent.com/TVcraft01/BIOAEGIS/main/install.sh | bash -s -- --uninstall
```

This keeps your data. Add `--purge` to remove the data too.

## What it is not

BIOAEGIS is research software. It is not a replacement for a proven antivirus
or EDR product. It does not claim complete detection, kernel prevention, or
immunity to a privileged attacker. See [docs/VALIDATION.md](docs/VALIDATION.md).

## Branch `fix/false-alarms-and-clamav`

This branch separates the program from your data. The program goes in
`~/.local/lib/bioaegis`. Your data goes in `~/.local/share/bioaegis`. The
installer moves your old data on install and on first use, and it keeps the
quarantine. A server can install with `--no-desktop`. All 128 tests pass.
Two checks are still unproven: the systemd service on a real machine, and
the desktop window on a real display.

## More

- [docs/TRY_IT.md](docs/TRY_IT.md) — a first run with the EICAR test file.
- [docs/BENCH.md](docs/BENCH.md) — speed and memory on one real machine, and
  how to repeat it.
- [docs/DETECTION.md](docs/DETECTION.md) — a harmless test set with EICAR in
  every archive format, and what the scan found.
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — how it works.
- [SECURITY.md](SECURITY.md) — report a vulnerability.
- [LICENSE](LICENSE) — MIT.

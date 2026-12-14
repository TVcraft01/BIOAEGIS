# Try BIOAEGIS on Linux

This page shows how to install BIOAEGIS for one user and see the guard work.
The installer writes only inside your home folder. It does not use sudo.

## 1. Install

From a checkout:

```bash
bash install.sh
```

Or use the one-line command:

```bash
curl -fsSL https://raw.githubusercontent.com/TVcraft01/BIOAEGIS/main/install.sh | bash
```

For a server with no display:

```bash
bash install.sh --no-desktop
```

The installer:

- puts the program in `~/.local/lib/bioaegis`;
- puts your data in `~/.local/share/bioaegis`:
  `config/`, `quarantine/`, `state/`, `logs/`, and the manifest;
- creates a private Python environment in the program folder;
- puts the `bioaegis` command in `~/.local/bin`;
- writes the systemd user unit when systemd is present;
- on a desktop install, writes the menu entry and the login startup;
- keeps old data in the data folder and moves the old `~/.config/bioaegis`
  config into `~/.local/share/bioaegis/config`;
- runs the test suite.

The migration prints one short line about what moved. It keeps the
quarantine. If a move fails, the old copy stays in place and the installer
says so.

If `~/.local/bin` is not in your PATH, the installer prints the line to add.
If systemd is missing, it says so and gives the manual start command.

With `--no-desktop`, the installer skips the desktop runtime, the menu entry,
and the login startup. The command, the service unit, and the guard still
work. Use `bioaegis dashboard` for the console.

## 2. Check the setup

```bash
bioaegis doctor
```

If the config folder or the process baseline is missing:

```bash
bioaegis doctor --fix
```

## 3. Learn the process baseline

```bash
bioaegis watch --baseline
bioaegis watch --once
bioaegis watch --review
```

## 4. Start the guard and the console

If the installer enabled the user service, the guard is already running:

```bash
systemctl --user status bioaegis-user.service
```

If the service is not running:

```bash
bioaegis protect --sweep-interval 30 --telemetry-interval 5 &
```

Start the console:

```bash
bioaegis dashboard --port 8765 &
```

Open <http://127.0.0.1:8765>.

On a desktop install, the console also starts at login.

## 5. See a detection

With the guard running, put the EICAR test file in Documents:

```bash
printf 'X5O!P%%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*' > "$HOME/Documents/eicar.com"
sleep 3
bioaegis quarantine list
```

The file is moved to quarantine, not deleted. The console shows one finding.
Restore it with the path from the list:

```bash
bioaegis quarantine restore <quarantine path>
```

## 6. Stop

If you started the guard yourself:

```bash
kill %1 %2
```

If the user service is running:

```bash
systemctl --user stop bioaegis-user.service
```

## 7. Uninstall

From a checkout:

```bash
bash install.sh --uninstall
```

If you installed with the one-line command:

```bash
curl -fsSL https://raw.githubusercontent.com/TVcraft01/BIOAEGIS/main/install.sh | bash -s -- --uninstall
```

This removes the program, the command, the menu entry, and the service unit.
It keeps your data in `~/.local/share/bioaegis`: the config, the quarantine,
the status, the log, and the manifest.

To remove the data too:

```bash
bash install.sh --uninstall --purge
```

## Notes

- The console listens on `127.0.0.1` only.
- ClamAV is optional. Without it, deep scans use the built-in analysis.
- The official installer writes the installation manifest in the data
  folder, so the console shows `OK`.
- A pip install has no manifest. The console shows `OK (manual install)`.
- Run `bioaegis doctor` to check the setup. It prints one line for each item.
- Run `bioaegis doctor --fix` to create the config folder and the process
  baseline.

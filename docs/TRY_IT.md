# Try BIOAEGIS on Linux

This page shows how to install BIOAEGIS for one user and see the guard work.
The installer writes only inside your home folder. It does not use sudo.

## 1. Install

From a checkout:

```bash
bash install.sh
```

Or use the one-line command from the README:

```bash
curl -fsSL https://raw.githubusercontent.com/TVcraft01/BIOAEGIS/main/install.sh | bash
```

The installer:

- copies the program to `~/.local/share/bioaegis`;
- creates a private Python environment there;
- puts the `bioaegis` command in `~/.local/bin`;
- writes the systemd user unit, the menu entry, and the login startup;
- writes the installation manifest;
- runs the test suite.

If `~/.local/bin` is not in your PATH, the installer prints the line to add.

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
It keeps `~/.config/bioaegis` and the quarantine.

To remove those too:

```bash
bash install.sh --uninstall --purge
```

## Notes

- The console listens on `127.0.0.1` only.
- ClamAV is optional. Without it, deep scans use the built-in analysis.
- The official installer writes the installation manifest, so the console shows `OK`.
- A pip install has no manifest. The console shows `OK (manual install)`.
- Run `bioaegis doctor` to check the setup. It prints one line for each item.
- Run `bioaegis doctor --fix` to create the config folder and the process baseline.

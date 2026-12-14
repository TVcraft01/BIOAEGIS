#!/usr/bin/env bash
set -euo pipefail

INSTALLER_VERSION="2026-12-09.14"
REPO_URL="${BIOAEGIS_REPO_URL:-https://github.com/TVcraft01/BIOAEGIS.git}"
REPO_BRANCH="${BIOAEGIS_REPO_BRANCH:-main}"
[ -n "${HOME:-}" ] || { printf '[BIOAEGIS] ERROR: HOME is not set. Run this as your normal user.\n' >&2; exit 1; }
HOME="${HOME%/}"
[ -n "$HOME" ] || HOME="/"

# The program and the user data are separate.
PROGRAM_DIR="${BIOAEGIS_HOME:-$HOME/.local/lib/bioaegis}"
DATA_DIR="${BIOAEGIS_DATA:-$HOME/.local/share/bioaegis}"
BIN_DIR="${BIOAEGIS_BIN:-$HOME/.local/bin}"
CONFIG_DIR="$DATA_DIR/config"
QUARANTINE_DIR="$DATA_DIR/quarantine"
STATE_DIR="$DATA_DIR/state"
LOG_DIR="$DATA_DIR/logs"
OLD_CONFIG_DIR="$HOME/.config/bioaegis"

LAUNCHER="$BIN_DIR/bioaegis"
APP_LAUNCHER="$BIN_DIR/bioaegis-app"
SERVICE_DIR="$HOME/.config/systemd/user"
SERVICE_FILE="$SERVICE_DIR/bioaegis-user.service"
UPDATE_SERVICE_FILE="$SERVICE_DIR/bioaegis-update.service"
UPDATE_TIMER_FILE="$SERVICE_DIR/bioaegis-update.timer"
APP_DIR="$HOME/.local/share/applications"
DESKTOP_FILE="$APP_DIR/bioaegis.desktop"
AUTOSTART_DIR="$HOME/.config/autostart"
AUTOSTART_FILE="$AUTOSTART_DIR/bioaegis.desktop"
CACHE_DIR="$HOME/.cache/bioaegis"

MODE="install"
PURGE=0
NO_DESKTOP=0

say() { printf '[BIOAEGIS] %s\n' "$1"; }
fatal() { printf '[BIOAEGIS] ERROR: %s\n' "$1" >&2; exit 1; }

desktop_wanted() { [ "$NO_DESKTOP" = "0" ]; }
write_menu() { desktop_wanted; }
write_autostart() { desktop_wanted; }
desktop_extras() {
    if desktop_wanted; then
        case "$(uname -s)" in
            Linux) printf 'desktop-qt,updates' ;;
            *) printf 'desktop,updates' ;;
        esac
    else
        printf 'updates'
    fi
}

usage() {
    cat <<EOF
Usage: install.sh [--no-desktop] [--uninstall [--purge]]

  (no option)        Install or replace BIOAEGIS for this user.
  --no-desktop       Install for a server with no display. Skip the desktop
                     runtime, the menu entry, and the login startup.
  --uninstall        Remove the program, launchers, and service unit.
                     Keep your data.
  --purge            With --uninstall, also remove your data.
  --help             Show this text.

Environment:
  BIOAEGIS_HOME          Program folder (default: ~/.local/lib/bioaegis)
  BIOAEGIS_DATA          Data folder (default: ~/.local/share/bioaegis)
  BIOAEGIS_BIN           Launcher folder (default: ~/.local/bin)
  BIOAEGIS_REPO_URL      Git source (default: the public repository)
  BIOAEGIS_REPO_BRANCH   Git branch (default: main)
EOF
}

for arg in "$@"; do
    case "$arg" in
        --uninstall) MODE="uninstall" ;;
        --purge) PURGE=1 ;;
        --no-desktop) NO_DESKTOP=1 ;;
        --help|-h) usage; exit 0 ;;
        *) fatal "Unknown option: $arg. Use --help." ;;
    esac
done

if [ "$PURGE" = "1" ] && [ "$MODE" != "uninstall" ]; then
    fatal "--purge is only used with --uninstall."
fi

# Resolve the paths before any change. The installer must stay inside the
# user's home folder, so a bad BIOAEGIS_HOME cannot delete a system path.
resolve() {
    if command -v python3 >/dev/null 2>&1; then
        python3 -c 'import os,sys; print(os.path.realpath(sys.argv[1]))' "$1"
    else
        printf '%s\n' "$1"
    fi
}
HOME_REAL="$(resolve "$HOME")"
PROGRAM_DIR="$(resolve "$PROGRAM_DIR")"
DATA_DIR="$(resolve "$DATA_DIR")"
BIN_DIR="$(resolve "$BIN_DIR")"
if [ "$HOME_REAL" != "/" ]; then
    case "$PROGRAM_DIR" in
        "$HOME_REAL"/*) ;;
        *) fatal "BIOAEGIS_HOME must be inside your home folder." ;;
    esac
    case "$DATA_DIR" in
        "$HOME_REAL"/*) ;;
        *) fatal "BIOAEGIS_DATA must be inside your home folder." ;;
    esac
    case "$BIN_DIR" in
        "$HOME_REAL"/*) ;;
        *) fatal "BIOAEGIS_BIN must be inside your home folder." ;;
    esac
fi
case "$PROGRAM_DIR" in
    "$DATA_DIR"|"$DATA_DIR"/*) fatal "BIOAEGIS_HOME must be outside the data folder." ;;
esac
case "$DATA_DIR" in
    "$PROGRAM_DIR"/*) fatal "BIOAEGIS_DATA must be outside the program folder." ;;
esac

# Remove old program files that sit in the data folder. Keep the data.
remove_old_program() {
    if [ -d "$DATA_DIR/.git" ] || [ -d "$DATA_DIR/.venv" ]; then
        say "Old program files are in the data folder; keeping your data"
        for name in .git .venv bioaegis bioaegis.egg-info build service tests docs \
            benchmarks dashboard updates assets pyproject.toml install.sh \
            requirements-dev.txt README.md LICENSE SECURITY.md CONTRIBUTING.md \
            CODE_OF_CONDUCT.md .github .gitignore; do
            if [ -e "$DATA_DIR/$name" ]; then
                if ! rm -rf "$DATA_DIR/$name"; then
                    say "Could not remove $DATA_DIR/$name; kept it"
                fi
            fi
        done
    fi
}

# Move the old config and the old program files out of the data folder.
migrate_data() {
    local line
    if line="$(PYTHONPATH="$TMP_REPO" "$PYTHON" -c '
import sys
from pathlib import Path
from bioaegis.migrate import migrate_data

result = migrate_data(Path(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3]))
if result.moved or result.failed:
    print(result.summary(Path(sys.argv[2])))
' "$DATA_DIR" "$DATA_DIR" "$OLD_CONFIG_DIR" 2>/dev/null)"; then
        [ -n "$line" ] && say "$line"
    else
        say "Could not move the old config; kept it at $OLD_CONFIG_DIR"
    fi
    remove_old_program
}

uninstall() {
    say "Uninstalling BIOAEGIS"
    if command -v systemctl >/dev/null 2>&1; then
        systemctl --user disable --now bioaegis-user.service >/dev/null 2>&1 || true
        systemctl --user disable --now bioaegis-update.timer >/dev/null 2>&1 || true
        systemctl --user daemon-reload >/dev/null 2>&1 || true
        say "Stopped the user service if it was running"
    else
        say "systemd is not installed; no service to stop"
    fi

    rm -f "$SERVICE_FILE" "$UPDATE_SERVICE_FILE" "$UPDATE_TIMER_FILE"
    say "Removed the service unit files"
    rm -f "$LAUNCHER" "$APP_LAUNCHER"
    say "Removed the command launchers"
    rm -f "$DESKTOP_FILE" "$AUTOSTART_FILE"
    say "Removed the menu entry and login startup"

    remove_old_program
    if [ -d "$PROGRAM_DIR" ]; then
        rm -rf "$PROGRAM_DIR"
        say "Removed the program folder"
    else
        say "The program folder was not present"
    fi

    if [ "$PURGE" = "1" ]; then
        rm -rf "$DATA_DIR"
        say "Removed the data folder"
        rm -rf "$CACHE_DIR"
        say "Removed the cache folder"
        rm -rf "$OLD_CONFIG_DIR"
        say "Removed the old config folder if it was there"
    else
        say "Kept your data: $DATA_DIR"
    fi
    say "BIOAEGIS is uninstalled."
}

install() {
    command -v git >/dev/null 2>&1 || fatal "git is required. Install it with your distribution package manager."
    command -v python3 >/dev/null 2>&1 || fatal "python3 is required. Install it with your distribution package manager."
    command -v mktemp >/dev/null 2>&1 || fatal "mktemp is required."
    command -v uname >/dev/null 2>&1 || fatal "uname is required."

    PYTHON="$(command -v python3)"

    say "Installer $INSTALLER_VERSION"
    say "Program folder: $PROGRAM_DIR"
    say "Data folder: $DATA_DIR"
    mkdir -p "$(dirname "$PROGRAM_DIR")" "$BIN_DIR" "$CACHE_DIR"
    mkdir -p "$DATA_DIR" "$CONFIG_DIR" "$QUARANTINE_DIR" "$STATE_DIR" "$LOG_DIR"
    chmod 700 "$DATA_DIR" "$CONFIG_DIR" "$QUARANTINE_DIR" "$STATE_DIR" "$LOG_DIR"

    TMP_PARENT="$(mktemp -d "$CACHE_DIR/install.XXXXXX")"
    TMP_REPO="$TMP_PARENT/repo"
    cleanup() { rm -rf "$TMP_PARENT"; }
    trap cleanup EXIT

    say "Downloading BIOAEGIS from $REPO_URL ($REPO_BRANCH)"
    if ! git clone --quiet --branch "$REPO_BRANCH" --single-branch "$REPO_URL" "$TMP_REPO"; then
        fatal "Could not download BIOAEGIS. Check your network and the source URL."
    fi

    [ -f "$TMP_REPO/pyproject.toml" ] || fatal "pyproject.toml is missing from the source."
    [ -f "$TMP_REPO/bioaegis/__main__.py" ] || fatal "The downloaded BIOAEGIS package is incomplete."
    if desktop_wanted; then
        [ -f "$TMP_REPO/bioaegis/app.py" ] || fatal "The desktop launcher is missing from the source."
    fi
    [ -f "$TMP_REPO/bioaegis/protection.py" ] || fatal "The continuous protection engine is missing from the source."
    [ -f "$TMP_REPO/bioaegis/tamper.py" ] || fatal "The installation integrity module is missing from the source."
    [ -f "$TMP_REPO/bioaegis/updates.py" ] || fatal "The signed update verifier is missing from the source."
    [ -f "$TMP_REPO/bioaegis/trusted_update_key.pem" ] || fatal "The update trust anchor is missing from the source."
    [ -f "$TMP_REPO/requirements-dev.txt" ] || fatal "requirements-dev.txt is missing from the source."
    [ -d "$TMP_REPO/tests" ] || fatal "The BIOAEGIS test suite is missing from the source."
    [ -f "$TMP_REPO/service/bioaegis-user.service" ] || fatal "The protection service template is missing from the source."
    [ -f "$TMP_REPO/service/bioaegis-update.service" ] || fatal "The update service template is missing from the source."
    [ -f "$TMP_REPO/service/bioaegis-update.timer" ] || fatal "The update timer template is missing from the source."

    if command -v systemctl >/dev/null 2>&1; then
        systemctl --user stop bioaegis-user.service >/dev/null 2>&1 || true
        systemctl --user stop bioaegis-update.timer >/dev/null 2>&1 || true
    fi

    CURRENT_DIR="$(pwd -P)"
    case "$CURRENT_DIR/" in
        "$PROGRAM_DIR"/*)
            say "Current directory is inside the program folder; moving the shell to $HOME"
            cd "$HOME"
            ;;
    esac

    if [ -d "$PROGRAM_DIR/.git" ]; then
        say "Existing program found; replacing it and keeping your data"
        rm -rf "$PROGRAM_DIR"
    elif [ -e "$PROGRAM_DIR" ]; then
        fatal "$PROGRAM_DIR exists but is not a BIOAEGIS checkout. Set BIOAEGIS_HOME to another path."
    fi

    # Move old data before the new program is put in place.
    migrate_data

    mv "$TMP_REPO" "$PROGRAM_DIR"
    [ -f "$PROGRAM_DIR/bioaegis/__init__.py" ] || fatal "BIOAEGIS package was not installed at the expected path."
    [ -f "$PROGRAM_DIR/bioaegis/__main__.py" ] || fatal "BIOAEGIS entry point was not installed at the expected path."

    say "Creating Python virtual environment"
    rm -rf "$PROGRAM_DIR/.venv"
    if ! "$PYTHON" -m venv "$PROGRAM_DIR/.venv"; then
        fatal "Could not create the Python virtual environment."
    fi
    VENV_DIR="$PROGRAM_DIR/.venv"
    VENV_PYTHON="$VENV_DIR/bin/python"
    VENV_BIOAEGIS="$VENV_DIR/bin/bioaegis"
    VENV_APP="$VENV_DIR/bin/bioaegis-app"
    [ -x "$VENV_PYTHON" ] || fatal "Could not create the Python virtual environment."

    EXTRAS="$(desktop_extras)"
    if desktop_wanted; then
        say "Installing BIOAEGIS, the desktop runtime, the update verifier, and the test dependencies"
    else
        say "Installing BIOAEGIS, the update verifier, and the test dependencies (no desktop)"
    fi
    "$VENV_PYTHON" -m pip install --upgrade pip >/dev/null
    if ! "$VENV_PYTHON" -m pip install "${PROGRAM_DIR}[$EXTRAS]"; then
        fatal "Could not install the Python packages. Check your network and try again."
    fi
    if ! "$VENV_PYTHON" -m pip install -r "$PROGRAM_DIR/requirements-dev.txt"; then
        fatal "Could not install the test dependencies. Check your network and try again."
    fi

    say "Verifying BIOAEGIS package"
    if desktop_wanted; then
        "$VENV_PYTHON" -c 'import bioaegis; import bioaegis.__main__; import bioaegis.app; import bioaegis.protection; import bioaegis.tamper; import bioaegis.updates; print(f"BIOAEGIS {bioaegis.__version__} OK")'
    else
        "$VENV_PYTHON" -c 'import bioaegis; import bioaegis.__main__; import bioaegis.protection; import bioaegis.tamper; import bioaegis.updates; print(f"BIOAEGIS {bioaegis.__version__} OK")'
    fi

    say "Running BIOAEGIS self-tests"
    if ! "$VENV_PYTHON" -m pytest -q "$PROGRAM_DIR/tests"; then
        fatal "The BIOAEGIS self-tests failed. The installation is not complete."
    fi

    mkdir -p "$HOME/Downloads" "$HOME/Desktop" "$HOME/Documents"

    say "Creating the private config folder"
    mkdir -p "$CONFIG_DIR"
    chmod 700 "$CONFIG_DIR"

    say "Creating installation integrity manifest"
    if ! BIOAEGIS_HOME="$PROGRAM_DIR" BIOAEGIS_DATA="$DATA_DIR" "$VENV_PYTHON" -c 'from bioaegis.tamper import write_manifest; import os; write_manifest(os.environ["BIOAEGIS_HOME"], manifest_root=os.environ["BIOAEGIS_DATA"])'; then
        fatal "Could not write the installation manifest."
    fi

    cat > "$LAUNCHER" <<EOF
#!/usr/bin/env bash
set -euo pipefail
export BIOAEGIS_HOME="$PROGRAM_DIR"
export BIOAEGIS_DATA="$DATA_DIR"
exec "$VENV_BIOAEGIS" "\$@"
EOF
    chmod +x "$LAUNCHER"

    if write_menu; then
        cat > "$APP_LAUNCHER" <<EOF
#!/usr/bin/env bash
set -euo pipefail
export BIOAEGIS_HOME="$PROGRAM_DIR"
export BIOAEGIS_DATA="$DATA_DIR"
exec "$VENV_APP" "\$@"
EOF
        chmod +x "$APP_LAUNCHER"
    else
        rm -f "$APP_LAUNCHER"
    fi

    case ":$PATH:" in
        *":$BIN_DIR:"*) ;;
        *)
            say "Add $BIN_DIR to PATH to run 'bioaegis' from any folder:"
            say "  export PATH=\"$BIN_DIR:\$PATH\""
            ;;
    esac

    SERVICE_STARTED=0
    if command -v systemctl >/dev/null 2>&1; then
        say "Installing the user service unit"
        mkdir -p "$SERVICE_DIR"
        sed -e "s|%h/.local/lib/bioaegis|$PROGRAM_DIR|g" \
            -e "s|%h/.local/share/bioaegis|$DATA_DIR|g" \
            -e "s|%h/.local/bin|$BIN_DIR|g" \
            -e "s|%h/.cache/bioaegis|$CACHE_DIR|g" \
            "$PROGRAM_DIR/service/bioaegis-user.service" > "$SERVICE_FILE"
        sed -e "s|%h/.local/lib/bioaegis|$PROGRAM_DIR|g" \
            -e "s|%h/.local/share/bioaegis|$DATA_DIR|g" \
            -e "s|%h/.local/bin|$BIN_DIR|g" \
            -e "s|%h/.cache/bioaegis|$CACHE_DIR|g" \
            "$PROGRAM_DIR/service/bioaegis-update.service" > "$UPDATE_SERVICE_FILE"
        cp "$PROGRAM_DIR/service/bioaegis-update.timer" "$UPDATE_TIMER_FILE"
        if systemctl --user daemon-reload >/dev/null 2>&1; then
            if systemctl --user enable --now bioaegis-user.service >/dev/null 2>&1; then
                SERVICE_STARTED=1
                say "Protection service enabled and started"
            else
                say "Protection service could not be started; run: bioaegis protect"
            fi
            if systemctl --user enable --now bioaegis-update.timer >/dev/null 2>&1; then
                say "Signed update checks scheduled"
            else
                say "Signed update timer could not be enabled"
            fi
        else
            say "systemd user manager is not reachable; the service was not enabled"
            say "Start the guard yourself with: bioaegis protect"
        fi
    else
        say "systemd is not installed; the service was not enabled"
        say "Start the guard yourself with: bioaegis protect"
    fi

    if write_menu; then
        mkdir -p "$APP_DIR"
        cat > "$DESKTOP_FILE" <<EOF
[Desktop Entry]
Type=Application
Name=BIOAEGIS Security Console
Comment=Biologically inspired defensive security console
Exec=$APP_LAUNCHER
Icon=security-high
Terminal=false
Categories=Security;System;
StartupNotify=true
EOF
        chmod 0644 "$DESKTOP_FILE"
    else
        rm -f "$DESKTOP_FILE"
    fi

    if write_autostart; then
        mkdir -p "$AUTOSTART_DIR"
        cat > "$AUTOSTART_FILE" <<EOF
[Desktop Entry]
Type=Application
Name=BIOAEGIS Security Console
Comment=Start BIOAEGIS security console
Exec=$APP_LAUNCHER
Icon=security-high
Terminal=false
X-GNOME-Autostart-enabled=true
X-KDE-autostart-after=panel
EOF
        chmod 0644 "$AUTOSTART_FILE"
    else
        rm -f "$AUTOSTART_FILE"
    fi

    say "Installation complete."
    if [ "$SERVICE_STARTED" = "1" ]; then
        say "BIOAEGIS protection runs in the background automatically."
    else
        say "BIOAEGIS protection is not running yet. Start it with: bioaegis protect"
    fi
    if desktop_wanted; then
        say "The security console is registered in the application menu and desktop login startup."
    else
        say "The desktop console was skipped. Use 'bioaegis dashboard' to open the local console."
    fi
    say "Signed update verification is installed; updates are fail-closed until a signed release manifest is enabled."

    if desktop_wanted && [ "${BIOAEGIS_NO_AUTOSTART:-0}" != "1" ] && { [ -n "${DISPLAY:-}" ] || [ -n "${WAYLAND_DISPLAY:-}" ]; }; then
        nohup "$APP_LAUNCHER" >"$LOG_DIR/app.log" 2>&1 &
        say "Security console started"
    fi
}

# The test runner sources this file to check the install plan. It must not
# run an install.
if [ "${BIOAEGIS_TEST_SOURCE:-0}" = "1" ]; then
    return 0
fi

if [ "$MODE" = "uninstall" ]; then
    uninstall
else
    install
fi

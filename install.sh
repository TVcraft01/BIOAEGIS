#!/usr/bin/env bash
set -euo pipefail

INSTALLER_VERSION="2026-12-09.13"
REPO_URL="${BIOAEGIS_REPO_URL:-https://github.com/TVcraft01/BIOAEGIS.git}"
REPO_BRANCH="${BIOAEGIS_REPO_BRANCH:-main}"
[ -n "${HOME:-}" ] || { printf '[BIOAEGIS] ERROR: HOME is not set. Run this as your normal user.\n' >&2; exit 1; }
HOME="${HOME%/}"
[ -n "$HOME" ] || HOME="/"
INSTALL_DIR="${BIOAEGIS_HOME:-$HOME/.local/share/bioaegis}"
BIN_DIR="${BIOAEGIS_BIN:-$HOME/.local/bin}"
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
CONFIG_DIR="$HOME/.config/bioaegis"

MODE="install"
PURGE=0

say() { printf '[BIOAEGIS] %s\n' "$1"; }
fatal() { printf '[BIOAEGIS] ERROR: %s\n' "$1" >&2; exit 1; }

usage() {
    cat <<EOF
Usage: install.sh [--uninstall [--purge]]

  (no option)        Install or replace BIOAEGIS for this user.
  --uninstall        Remove the program, launchers, and service unit.
                     Keep the config folder and the quarantine.
  --purge            With --uninstall, also remove the config folder
                     and the quarantine.
  --help             Show this text.

Environment:
  BIOAEGIS_HOME          Install folder (default: ~/.local/share/bioaegis)
  BIOAEGIS_BIN           Launcher folder (default: ~/.local/bin)
  BIOAEGIS_REPO_URL      Git source (default: the public repository)
  BIOAEGIS_REPO_BRANCH   Git branch (default: main)
EOF
}

for arg in "$@"; do
    case "$arg" in
        --uninstall) MODE="uninstall" ;;
        --purge) PURGE=1 ;;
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
INSTALL_DIR="$(resolve "$INSTALL_DIR")"
BIN_DIR="$(resolve "$BIN_DIR")"
if [ "$HOME_REAL" != "/" ]; then
    case "$INSTALL_DIR" in
        "$HOME_REAL"/*) ;;
        *) fatal "BIOAEGIS_HOME must be inside your home folder." ;;
    esac
    case "$BIN_DIR" in
        "$HOME_REAL"/*) ;;
        *) fatal "BIOAEGIS_BIN must be inside your home folder." ;;
    esac
fi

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

    if [ -d "$INSTALL_DIR" ]; then
        if [ "$PURGE" = "1" ]; then
            rm -rf "$INSTALL_DIR"
            say "Removed the install folder and the quarantine"
        else
            # Keep the quarantine. Remove everything else in the install
            # folder, then leave the folder with only the quarantine.
            find "$INSTALL_DIR" -mindepth 1 -maxdepth 1 ! -name quarantine -exec rm -rf {} +
            say "Removed the program and kept the quarantine"
        fi
    else
        say "The install folder was not present"
    fi

    if [ "$PURGE" = "1" ]; then
        rm -rf "$CONFIG_DIR"
        say "Removed the config folder"
        rm -rf "$CACHE_DIR"
        say "Removed the cache folder"
    else
        say "Kept the config folder: $CONFIG_DIR"
        say "Kept the quarantine: $INSTALL_DIR/quarantine"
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
    say "Installing to $INSTALL_DIR"
    mkdir -p "$(dirname "$INSTALL_DIR")" "$BIN_DIR" "$CACHE_DIR"

    TMP_PARENT="$(mktemp -d "$CACHE_DIR/install.XXXXXX")"
    TMP_REPO="$TMP_PARENT/repo"
    QUARANTINE_BACKUP=""
    restore_quarantine() {
        # A failed install must not delete the owner's quarantined files.
        if [ -n "$QUARANTINE_BACKUP" ] && [ -d "$QUARANTINE_BACKUP" ] && [ -d "$INSTALL_DIR" ]; then
            rm -rf "$INSTALL_DIR/quarantine"
            if mv "$QUARANTINE_BACKUP" "$INSTALL_DIR/quarantine"; then
                QUARANTINE_BACKUP=""
            fi
        fi
    }
    cleanup() { restore_quarantine; rm -rf "$TMP_PARENT"; }
    trap cleanup EXIT

    say "Downloading BIOAEGIS from $REPO_URL ($REPO_BRANCH)"
    if ! git clone --quiet --branch "$REPO_BRANCH" --single-branch "$REPO_URL" "$TMP_REPO"; then
        fatal "Could not download BIOAEGIS. Check your network and the source URL."
    fi

    [ -f "$TMP_REPO/pyproject.toml" ] || fatal "pyproject.toml is missing from the source."
    [ -f "$TMP_REPO/bioaegis/__main__.py" ] || fatal "The downloaded BIOAEGIS package is incomplete."
    [ -f "$TMP_REPO/bioaegis/app.py" ] || fatal "The desktop launcher is missing from the source."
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
        "$INSTALL_DIR"/*)
            say "Current directory is inside the installation; moving the shell to $HOME before replacement"
            cd "$HOME"
            ;;
    esac

    # The quarantine lives inside the install folder. Move it aside before
    # replacing the program, then put it back. A reinstall must not delete
    # the owner's quarantined files. The backup lives in the cache folder,
    # not the temporary clone folder, so a failure keeps the data.
    if [ -d "$INSTALL_DIR/quarantine" ]; then
        QUARANTINE_BACKUP="$CACHE_DIR/quarantine-backup.$$"
        mv "$INSTALL_DIR/quarantine" "$QUARANTINE_BACKUP"
        say "Kept the existing quarantine"
    fi

    if [ -d "$INSTALL_DIR/.git" ]; then
        say "Existing installation found; replacing the program and keeping your data"
        rm -rf "$INSTALL_DIR"
    elif [ -e "$INSTALL_DIR" ]; then
        fatal "$INSTALL_DIR exists but is not a BIOAEGIS checkout. Set BIOAEGIS_HOME to another path."
    fi

    mv "$TMP_REPO" "$INSTALL_DIR"
    if [ -n "$QUARANTINE_BACKUP" ]; then
        mv "$QUARANTINE_BACKUP" "$INSTALL_DIR/quarantine"
        QUARANTINE_BACKUP=""
    fi
    [ -f "$INSTALL_DIR/bioaegis/__init__.py" ] || fatal "BIOAEGIS package was not installed at the expected path."
    [ -f "$INSTALL_DIR/bioaegis/__main__.py" ] || fatal "BIOAEGIS entry point was not installed at the expected path."

    say "Creating Python virtual environment"
    rm -rf "$INSTALL_DIR/.venv"
    if ! "$PYTHON" -m venv "$INSTALL_DIR/.venv"; then
        fatal "Could not create the Python virtual environment."
    fi
    VENV_DIR="$INSTALL_DIR/.venv"
    VENV_PYTHON="$VENV_DIR/bin/python"
    VENV_BIOAEGIS="$VENV_DIR/bin/bioaegis"
    VENV_APP="$VENV_DIR/bin/bioaegis-app"
    [ -x "$VENV_PYTHON" ] || fatal "Could not create the Python virtual environment."

    say "Installing BIOAEGIS package, desktop runtime, update verifier, and test dependencies"
    "$VENV_PYTHON" -m pip install --upgrade pip >/dev/null
    case "$(uname -s)" in
        Linux)
            say "Linux detected; installing the Qt desktop backend"
            if ! "$VENV_PYTHON" -m pip install "${INSTALL_DIR}[desktop-qt,updates]"; then
                fatal "Could not install the Python packages. Check your network and try again."
            fi
            ;;
        *)
            if ! "$VENV_PYTHON" -m pip install "${INSTALL_DIR}[desktop,updates]"; then
                fatal "Could not install the Python packages. Check your network and try again."
            fi
            ;;
    esac
    if ! "$VENV_PYTHON" -m pip install -r "$INSTALL_DIR/requirements-dev.txt"; then
        fatal "Could not install the test dependencies. Check your network and try again."
    fi

    say "Verifying BIOAEGIS package"
    "$VENV_PYTHON" -c 'import bioaegis; import bioaegis.__main__; import bioaegis.app; import bioaegis.protection; import bioaegis.tamper; import bioaegis.updates; print(f"BIOAEGIS {bioaegis.__version__} OK")'

    say "Running BIOAEGIS self-tests"
    if ! "$VENV_PYTHON" -m pytest -q "$INSTALL_DIR/tests"; then
        fatal "The BIOAEGIS self-tests failed. The installation is not complete."
    fi

    mkdir -p "$HOME/Downloads" "$HOME/Desktop" "$HOME/Documents" "$CACHE_DIR"

    say "Creating the private config folder"
    mkdir -p "$CONFIG_DIR"
    chmod 700 "$CONFIG_DIR"

    say "Creating installation integrity manifest"
    if ! BIOAEGIS_HOME="$INSTALL_DIR" "$VENV_PYTHON" -c 'from bioaegis.tamper import write_manifest; import os; write_manifest(os.environ["BIOAEGIS_HOME"])'; then
        fatal "Could not write the installation manifest."
    fi

    cat > "$LAUNCHER" <<EOF
#!/usr/bin/env bash
set -euo pipefail
export BIOAEGIS_HOME="$INSTALL_DIR"
exec "$VENV_BIOAEGIS" "\$@"
EOF
    chmod +x "$LAUNCHER"

    cat > "$APP_LAUNCHER" <<EOF
#!/usr/bin/env bash
set -euo pipefail
export BIOAEGIS_HOME="$INSTALL_DIR"
exec "$VENV_APP" "\$@"
EOF
    chmod +x "$APP_LAUNCHER"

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
        sed -e "s|%h/.local/share/bioaegis|$INSTALL_DIR|g" \
            -e "s|%h/.local/bin|$BIN_DIR|g" \
            -e "s|%h/.cache/bioaegis|$CACHE_DIR|g" \
            "$INSTALL_DIR/service/bioaegis-user.service" > "$SERVICE_FILE"
        sed -e "s|%h/.local/share/bioaegis|$INSTALL_DIR|g" \
            -e "s|%h/.local/bin|$BIN_DIR|g" \
            -e "s|%h/.cache/bioaegis|$CACHE_DIR|g" \
            "$INSTALL_DIR/service/bioaegis-update.service" > "$UPDATE_SERVICE_FILE"
        cp "$INSTALL_DIR/service/bioaegis-update.timer" "$UPDATE_TIMER_FILE"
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

    say "Installation complete."
    if [ "$SERVICE_STARTED" = "1" ]; then
        say "BIOAEGIS protection runs in the background automatically."
    else
        say "BIOAEGIS protection is not running yet. Start it with: bioaegis protect"
    fi
    say "The security console is registered in the application menu and desktop login startup."
    say "Signed update verification is installed; updates are fail-closed until a signed release manifest is enabled."

    if [ "${BIOAEGIS_NO_AUTOSTART:-0}" != "1" ] && { [ -n "${DISPLAY:-}" ] || [ -n "${WAYLAND_DISPLAY:-}" ]; }; then
        nohup "$APP_LAUNCHER" >"$CACHE_DIR/app.log" 2>&1 &
        say "Security console started"
    fi
}

if [ "$MODE" = "uninstall" ]; then
    uninstall
else
    install
fi

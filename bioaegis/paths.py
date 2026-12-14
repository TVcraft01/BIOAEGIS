"""User data paths for BIOAEGIS.

The program lives in ``~/.local/lib/bioaegis``. User data lives in
``~/.local/share/bioaegis``: config, quarantine, state, logs, and the
installation manifest. This module is the one place that decides those
paths, so the program and the service cannot drift.
"""

from __future__ import annotations

import os
from pathlib import Path


def data_dir() -> Path:
    """Return the folder for user data."""
    return Path(
        os.environ.get("BIOAEGIS_DATA", Path.home() / ".local" / "share" / "bioaegis")
    )


def config_dir() -> Path:
    """Return the folder for the baseline, acceptance log, and key."""
    return data_dir() / "config"


def quarantine_dir() -> Path:
    """Return the folder for quarantined files."""
    return data_dir() / "quarantine"


def state_dir() -> Path:
    """Return the folder for the shared status file."""
    return Path(os.environ.get("BIOAEGIS_STATE_DIR", data_dir() / "state"))


def log_dir() -> Path:
    """Return the folder for runtime logs."""
    return data_dir() / "logs"


def manifest_path() -> Path:
    """Return the installation manifest path."""
    return data_dir() / ".integrity-manifest.json"


def signature_path() -> Path:
    """Return the installation manifest signature path."""
    return data_dir() / ".integrity-manifest.sig"


def legacy_config_dir() -> Path:
    """Return the old config folder, used only for the migration."""
    return Path.home() / ".config" / "bioaegis"

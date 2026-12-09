"""Persistent local health state shared by the protection service and dashboard."""

from __future__ import annotations

import json
import os
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def state_root() -> Path:
    root = Path(os.environ.get("BIOAEGIS_STATE_DIR", Path.home() / ".local" / "share" / "bioaegis" / "state"))
    root.mkdir(parents=True, exist_ok=True)
    return root


def status_path() -> Path:
    return state_root() / "status.json"


def protection_state(
    running: bool,
    tamper_state: str,
    issues: tuple[str, ...] = (),
) -> tuple[str, str, str]:
    """Return (status, label, note) for the status file and the console.

    This is the one place that decides what a protection state is called.
    The status file stores all three values, and the console shows the label
    and note from that file. The two cannot drift.

    A missing installation manifest means the package was installed by hand.
    That is not a failure. Only a manifest that exists and does not verify is
    a failure.
    """
    if not running:
        return "stopped", "STOPPED", "The protection service is not running."
    if tamper_state == "failed":
        detail = "; ".join(issues) or "unknown issue"
        return "degraded", "DEGRADED", f"Installation integrity check failed: {detail}"
    if tamper_state == "manual":
        return (
            "manual",
            "OK (manual install)",
            "Installed by hand. The tamper check only covers the official installer.",
        )
    return "protected", "OK", "Installation integrity check passed."


def write_status(payload: dict[str, Any]) -> None:
    target = status_path()
    target.parent.mkdir(parents=True, exist_ok=True)
    data = dict(payload)
    data.setdefault("updated_at", datetime.now(timezone.utc).isoformat())
    fd, temporary = tempfile.mkstemp(prefix="status.", suffix=".tmp", dir=target.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(data, handle, indent=2, sort_keys=True)
            handle.write("\n")
        os.replace(temporary, target)
    finally:
        try:
            Path(temporary).unlink()
        except FileNotFoundError:
            pass


def read_status() -> dict[str, Any]:
    try:
        return json.loads(status_path().read_text(encoding="utf-8"))
    except (OSError, ValueError, TypeError, json.JSONDecodeError):
        return {"running": False, "status": "unknown"}

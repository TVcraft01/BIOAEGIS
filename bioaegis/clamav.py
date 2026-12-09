"""ClamAV detection and signature-database status for BIOAEGIS.

ClamAV is optional. When it is installed, BIOAEGIS uses it as the main
signature source for deep scans. When it is missing, BIOAEGIS keeps working
with its built-in behavioral analysis and says so in one line.
"""

from __future__ import annotations

import shutil
import subprocess
from dataclasses import dataclass
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path

# Common places where a distribution or a source build keeps the signatures.
DEFAULT_DATABASE_DIRS = (
    Path("/var/lib/clamav"),
    Path("/usr/local/share/clamav"),
    Path.home() / ".local" / "share" / "clamav",
)
DATABASE_SUFFIXES = frozenset({".cvd", ".cld"})
STALE_AFTER_DAYS = 7
COMMAND_TIMEOUT_SECONDS = 5


@dataclass(frozen=True)
class ClamAVStatus:
    """What BIOAEGIS found on this machine about ClamAV."""

    clamscan: str | None
    freshclam: str | None
    version: str | None
    database: Path | None
    database_updated: datetime | None

    @property
    def available(self) -> bool:
        return self.clamscan is not None

    @property
    def database_present(self) -> bool:
        return self.database is not None or self.database_updated is not None

    @property
    def database_age_days(self) -> float | None:
        if self.database_updated is None:
            return None
        age = datetime.now(timezone.utc) - self.database_updated
        return max(0.0, age.total_seconds() / 86400)

    def summary(self) -> str:
        """Return one plain line for status output."""
        if not self.available:
            return "ClamAV not installed; deep scan uses built-in behavioral analysis only."

        tool = f"ClamAV {self.version}" if self.version else "ClamAV"
        if not self.database_present:
            if self.freshclam:
                return f"{tool} found, but no signature database; run freshclam to add one."
            return f"{tool} found, but no signature database and freshclam is missing; signature scanning is off."

        age = self.database_age_days or 0.0
        age_text = "less than 1 day" if age < 1 else f"{int(age)} days"
        line = f"{tool} with a signature database {age_text} old."
        if age > STALE_AFTER_DAYS:
            line += " Signatures are old; run freshclam to refresh."
        return line

    def as_dict(self) -> dict[str, object]:
        """Return a JSON-friendly form for the shared status file."""
        age = self.database_age_days
        return {
            "installed": self.available,
            "clamscan": self.clamscan,
            "freshclam": self.freshclam,
            "version": self.version,
            "database": str(self.database) if self.database is not None else None,
            "database_updated": (
                self.database_updated.isoformat() if self.database_updated is not None else None
            ),
            "database_age_days": round(age, 1) if age is not None else None,
            "summary": self.summary(),
        }


def find_database(database_dirs: tuple[Path, ...] | None = None) -> Path | None:
    """Return the newest ClamAV signature file, or None when there is none."""
    newest: Path | None = None
    newest_time = -1.0
    for directory in (database_dirs or DEFAULT_DATABASE_DIRS):
        try:
            entries = list(Path(directory).expanduser().iterdir())
        except (OSError, PermissionError):
            continue
        for entry in entries:
            if entry.suffix.lower() not in DATABASE_SUFFIXES:
                continue
            try:
                if not entry.is_file():
                    continue
                updated = entry.stat().st_mtime
            except OSError:
                continue
            if updated > newest_time:
                newest, newest_time = entry, updated
    return newest


@lru_cache(maxsize=8)
def _clamscan_version(clamscan: str) -> tuple[str | None, datetime | None]:
    """Read the version and signature date from "clamscan --version".

    Example output: ClamAV 1.4.2/27570/Wed Oct  8 08:35:42 2025
    The date is a fallback for when the database directory is not readable.
    """
    try:
        result = subprocess.run(
            [clamscan, "--version"],
            capture_output=True,
            text=True,
            timeout=COMMAND_TIMEOUT_SECONDS,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None, None

    lines = result.stdout.strip().splitlines()
    if not lines:
        return None, None
    parts = lines[0].split("/")
    version = parts[0].removeprefix("ClamAV").strip() or None
    updated = None
    if len(parts) >= 3:
        try:
            stamp = " ".join(parts[2].split())
            updated = datetime.strptime(stamp, "%a %b %d %H:%M:%S %Y").replace(tzinfo=timezone.utc)
        except ValueError:
            updated = None
    return version, updated


def clamav_status(database_dirs: tuple[Path, ...] | None = None) -> ClamAVStatus:
    """Find the ClamAV programs and the signature database if they exist."""
    clamscan = shutil.which("clamscan")
    freshclam = shutil.which("freshclam")
    version = None
    updated = None
    if clamscan:
        version, updated = _clamscan_version(clamscan)

    database = find_database(database_dirs)
    if database is not None:
        try:
            updated = datetime.fromtimestamp(database.stat().st_mtime, timezone.utc)
        except OSError:
            pass

    return ClamAVStatus(clamscan, freshclam, version, database, updated)

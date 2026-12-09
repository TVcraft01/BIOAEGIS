"""Move user data out of the old install folder.

The first installer put the program and the data in the same folder:
``~/.local/share/bioaegis``. The program now lives in
``~/.local/lib/bioaegis`` and the data stays in
``~/.local/share/bioaegis``. The old config folder at
``~/.config/bioaegis`` moves into the data folder.

The move is best effort. If one item fails, its old copy stays in place
and the caller prints one line. The quarantine is moved like any other
data item, so it is never deleted.
"""

from __future__ import annotations

import shutil
from dataclasses import dataclass
from pathlib import Path

# Items that belong to the user, not to the program.
DATA_ITEMS = (
    "config",
    "quarantine",
    "state",
    "logs",
    ".integrity-manifest.json",
    ".integrity-manifest.sig",
)


@dataclass(frozen=True)
class MigrationResult:
    """What the migration moved, kept, or could not move."""

    moved: tuple[str, ...] = ()
    kept: tuple[str, ...] = ()
    failed: tuple[str, ...] = ()
    already: bool = False

    def summary(self, target: Path | None = None) -> str:
        """Return one short line for the installer or the CLI."""
        if self.failed:
            return f"Could not move {', '.join(self.failed)}; kept the old copy."
        if self.moved:
            place = target or (Path.home() / ".local" / "share" / "bioaegis")
            return f"Moved {', '.join(self.moved)} into {place}."
        if self.already:
            return "User data is already in the new place."
        return ""


def _move(source: Path, destination: Path) -> str:
    """Move one item. Never overwrite an item that is already there."""
    if destination.exists():
        return "kept"
    destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.move(str(source), str(destination))
    return "moved"


def migrate_data(
    old_install: Path,
    data_root: Path,
    old_config: Path | None = None,
) -> MigrationResult:
    """Move data from an old install folder and the old config folder.

    ``old_install`` may be the same path as ``data_root``. In that case the
    data is already in the new place, and only the old config folder moves.
    """
    old = Path(old_install).expanduser()
    data = Path(data_root).expanduser()
    moved: list[str] = []
    kept: list[str] = []
    failed: list[str] = []

    try:
        old_real = old.resolve()
        data_real = data.resolve()
    except OSError:
        old_real, data_real = old, data

    if old_real != data_real and old.is_dir():
        for name in DATA_ITEMS:
            source = old / name
            if not source.exists():
                continue
            try:
                outcome = _move(source, data / name)
            except OSError:
                failed.append(name)
            else:
                (moved if outcome == "moved" else kept).append(name)

    if old_config is not None:
        old_cfg = Path(old_config).expanduser()
        target = data / "config"
        try:
            same = old_cfg.resolve() == target.resolve()
        except OSError:
            same = False
        if old_cfg.is_dir() and not same:
            target.mkdir(parents=True, exist_ok=True)
            for item in sorted(old_cfg.iterdir()):
                destination = target / item.name
                if destination.exists():
                    kept.append(f"config/{item.name}")
                    continue
                try:
                    shutil.move(str(item), str(destination))
                except OSError:
                    failed.append(f"config/{item.name}")
                else:
                    moved.append(f"config/{item.name}")
            try:
                old_cfg.rmdir()
            except OSError:
                pass

    already = old_real == data_real and not moved and not failed
    return MigrationResult(tuple(moved), tuple(kept), tuple(failed), already)


def ensure_layout() -> MigrationResult:
    """Run the data migration on first use. Safe to call many times."""
    from . import paths

    return migrate_data(
        paths.data_dir(),
        paths.data_dir(),
        paths.legacy_config_dir(),
    )

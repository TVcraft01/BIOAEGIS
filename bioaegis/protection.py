"""Continuous Linux endpoint protection orchestrator for BIOAEGIS."""

from __future__ import annotations

import os
import signal
import time
from datetime import datetime, timezone
from pathlib import Path

from . import paths
from .clamav import clamav_status
from .host_engine import HostEngine
from .network_scanner import NetworkScanner
from .persistence_scanner import PersistenceScanner
from .process_watcher import ProcessWatcher, summarize
from .realtime import InotifyMonitor
from .runtime_scanner import RuntimeScanner
from .status import protection_state, status_path, write_status
from .tamper import integrity_state

DEFAULT_EVENT_TIMEOUT = 0.35
DEFAULT_SWEEP_INTERVAL = 60.0
DEFAULT_TELEMETRY_INTERVAL = 5.0


def protected_roots() -> tuple[Path, ...]:
    """Return existing user content directories suitable for real-time watch."""
    home = Path.home()
    candidates: list[Path] = []
    config = home / ".config" / "user-dirs.dirs"
    if config.is_file():
        try:
            for line in config.read_text(encoding="utf-8", errors="replace").splitlines():
                line = line.strip()
                if not line.startswith("XDG_") or "=" not in line:
                    continue
                _, value = line.split("=", 1)
                value = value.strip().strip('"')
                if value.startswith("$HOME"):
                    value = str(home) + value.removeprefix("$HOME")
                path = Path(os.path.expandvars(value)).expanduser()
                if path.is_dir():
                    candidates.append(path.resolve())
        except OSError:
            pass

    for name in ("Downloads", "Desktop", "Documents"):
        path = home / name
        if path.is_dir():
            candidates.append(path.resolve())

    unique: dict[Path, None] = {}
    for path in candidates:
        unique[path] = None
    return tuple(unique)


class ProtectionService:
    """Event-driven protection plus periodic safety sweeps and telemetry."""

    def __init__(
        self,
        roots: tuple[Path, ...] | None = None,
        sweep_interval: float = DEFAULT_SWEEP_INTERVAL,
        telemetry_interval: float = DEFAULT_TELEMETRY_INTERVAL,
        deep: bool = False,
    ) -> None:
        self.roots = roots or protected_roots()
        if not self.roots:
            raise ValueError("No protected user directories exist")
        if sweep_interval <= 0 or telemetry_interval <= 0:
            raise ValueError("protection intervals must be greater than zero")
        self.sweep_interval = sweep_interval
        self.telemetry_interval = telemetry_interval
        self.engine = HostEngine(deep=deep)
        self.clamav = clamav_status()
        self.process_watcher = ProcessWatcher()
        self.process_status: dict[str, object] = {
            "last_pass": None,
            "seen": 0,
            "low": 0,
            "medium": 0,
            "high": 0,
            "baseline_present": False,
            "baseline_path": str(self.process_watcher.baseline_path),
            "note": "No process pass has run yet.",
            "flagged": [],
        }
        self._baseline_notice_shown = False
        self.runtime = RuntimeScanner()
        self.persistence = PersistenceScanner()
        self.network = NetworkScanner()
        self._stop = False
        self._last_sweep = 0.0
        self._last_telemetry = 0.0
        self._findings = 0
        self._quarantined = 0
        self._last_error: str | None = None
        # "manual" means no installation manifest was found. The first
        # telemetry pass replaces this with the real state.
        self._tamper_state = "manual"
        self._tamper_issues: tuple[str, ...] = ()
        # The official installer writes the manifest at BIOAEGIS_HOME. A pip
        # install has no such variable, so fall back to the package folder.
        self._install_root = Path(
            os.environ.get("BIOAEGIS_HOME", Path(__file__).resolve().parents[1])
        ).resolve()
        # The manifest is user data, separate from the program folder.
        self._data_root = paths.data_dir().resolve()

    def stop(self, *_args: object) -> None:
        self._stop = True

    def _state(self, running: bool, last_event: str | None = None, **extra: object) -> None:
        status, label, note = protection_state(
            running, self._tamper_state, self._tamper_issues
        )
        write_status(
            {
                "status": status,
                "state_label": label,
                "state_note": note,
                "running": running,
                "pid": os.getpid(),
                "roots": [str(root) for root in self.roots],
                "findings": self._findings,
                "quarantined": self._quarantined,
                "last_error": self._last_error,
                "tamper_ok": self._tamper_state != "failed",
                "tamper_state": self._tamper_state,
                "tamper_issues": list(self._tamper_issues),
                "clamav": self.clamav.as_dict(),
                "processes": self.process_status,
                "last_event": last_event,
                "last_sweep": datetime.fromtimestamp(self._last_sweep, timezone.utc).isoformat() if self._last_sweep else None,
                "updated_at": datetime.now(timezone.utc).isoformat(),
                **extra,
            }
        )

    @staticmethod
    def _is_under(path: Path, roots: tuple[Path, ...]) -> bool:
        resolved = path.resolve()
        return any(resolved == root or root in resolved.parents for root in roots)

    def _scan_event(self, path: Path) -> None:
        if not path.exists() or path.is_dir() or path.is_symlink():
            return
        if not self._is_under(path, self.roots):
            return
        for result in self.engine.scan(str(path), quarantine=True, automatic=True):
            self._findings += 1
            if result.quarantined:
                self._quarantined += 1
            self._state(True, str(path), last_action=result.message, confidence=result.confidence_level)

    def _process_cycle(self) -> None:
        """Read running processes and keep the report. Nothing is changed."""
        baseline = self.process_watcher.load_baseline()
        facts = self.process_watcher.collect()
        findings = self.process_watcher.evaluate(facts, baseline)
        self.process_status = summarize(
            facts, findings, baseline, self.process_watcher.baseline_path
        )
        if baseline is None and not self._baseline_notice_shown:
            # Say it once in the service log, then keep running.
            print(str(self.process_status["note"]))
            self._baseline_notice_shown = True

    def _telemetry_cycle(self) -> None:
        self._tamper_state, self._tamper_issues = integrity_state(
            self._install_root, manifest_root=self._data_root
        )
        self.clamav = clamav_status()
        self._process_cycle()
        for item in self.runtime.scan():
            if item.score >= 4:
                executable = Path(item.executable)
                if executable.is_file() and self._is_under(executable, self.roots):
                    for result in self.engine.scan(str(executable), quarantine=True, automatic=True):
                        self._findings += 1
                        if result.quarantined:
                            self._quarantined += 1
        self.persistence.scan()
        self.network.scan()

    def _sweep(self) -> None:
        for root in self.roots:
            for result in self.engine.scan(str(root), quarantine=True, automatic=True):
                self._findings += 1
                if result.quarantined:
                    self._quarantined += 1
        self._last_sweep = time.time()

    def startup_lines(self, first_run: bool) -> tuple[str, ...]:
        """Return the short startup text. The first run explains the guard."""
        if not first_run:
            return (
                f"BIOAEGIS protection: watching {len(self.roots)} location(s). "
                "Press Ctrl+C to stop.",
            )
        folders = ", ".join(str(root) for root in self.roots)
        return (
            "BIOAEGIS guard, first run",
            f"Watches: {folders}",
            "Quarantines only at HIGH confidence, after a second check.",
            "Never kills a process.",
            f"Log: {status_path()}",
            "Press Ctrl+C to stop.",
        )

    def run(self) -> int:
        signal.signal(signal.SIGTERM, self.stop)
        signal.signal(signal.SIGINT, self.stop)
        monitors = []
        first_run = not status_path().exists()
        self._tamper_state, self._tamper_issues = integrity_state(
            self._install_root, manifest_root=self._data_root
        )
        for line in self.startup_lines(first_run):
            print(line, flush=True)
        self._state(True)
        try:
            for root in self.roots:
                monitors.append(InotifyMonitor(root))

            while not self._stop:
                now = time.monotonic()
                for monitor in monitors:
                    for path in monitor.poll(DEFAULT_EVENT_TIMEOUT):
                        try:
                            self._scan_event(path)
                        except (OSError, ValueError) as exc:
                            self._last_error = str(exc)
                            self._state(True, str(path))
                    if monitor.overflowed:
                        self._sweep()

                if now - self._last_telemetry >= self.telemetry_interval:
                    try:
                        self._telemetry_cycle()
                    except (OSError, ValueError) as exc:
                        self._last_error = str(exc)
                    self._last_telemetry = now
                    self._state(True)

                if now - self._last_sweep >= self.sweep_interval:
                    try:
                        self._sweep()
                    except (OSError, ValueError) as exc:
                        self._last_error = str(exc)
                    self._state(True)

            return 0
        finally:
            for monitor in monitors:
                monitor.close()
            self._state(False)


def run_protection(**kwargs: object) -> int:
    return ProtectionService(**kwargs).run()

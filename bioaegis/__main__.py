"""Command-line entry point for BIOAEGIS."""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
import time
from pathlib import Path

from . import __version__

# The heavy parts of the program are imported inside the command that needs
# them. This keeps ``--version`` and ``--help`` quick: they answer before the
# scanner, the dashboard, or the desktop code is loaded.


def _scan_command(target: str, quarantine: bool, deep: bool) -> int:
    from .clamav import clamav_status
    from .host_engine import HostEngine

    engine = HostEngine(deep=deep)
    print(f"BIOAEGIS scan: {target}")
    print(f"Quarantine: {'ENABLED' if quarantine else 'DISABLED (detection only)'}")
    print(f"Scan depth: {'DEEP (full hashes + ClamAV)' if deep else 'NORMAL (selective bounded static analysis)'}")
    print(f"Signatures: {clamav_status().summary()}")
    print()
    try:
        results = engine.scan(target, quarantine=quarantine)
    except FileNotFoundError:
        print(f"ERROR: path not found: {target}")
        return 2
    except (OSError, ValueError) as exc:
        print(f"ERROR: {exc}")
        return 2
    if not results:
        print("No suspicious findings.")
        return 0
    for result in results:
        print(f"[{result.finding.score:02d}] {result.confidence_level} {result.finding.path}")
        print(f"     SHA-256: {result.finding.sha256}")
        print(f"     Signals: {', '.join(sorted(result.finding.behaviors))}")
        if result.finding.evidence:
            print(f"     Evidence: {'; '.join(result.finding.evidence)}")
        print(f"     Action: {result.message}")
        if result.quarantine_record:
            print(f"     Quarantine: {result.quarantine_record.quarantine_path}")
        print()
    # A script must be able to tell clean from found. LOW and MEDIUM
    # findings stay exit 0; only a HIGH finding changes the exit code.
    return 1 if any(result.confidence_level == "HIGH" for result in results) else 0


def clamav_status():
    """Return the ClamAV status, and load ClamAV only when doctor runs."""
    from .clamav import clamav_status as real_status

    return real_status()


def _doctor_checks() -> list[tuple[bool, str]]:
    """Build the doctor checklist. This function changes nothing."""
    import shutil

    from . import paths
    from .process_watcher import ProcessWatcher
    from .protection import protected_roots

    checks: list[tuple[bool, str]] = []

    version = sys.version_info
    checks.append((
        version >= (3, 12),
        f"Python {version.major}.{version.minor}.{version.micro} (need 3.12 or newer)",
    ))

    config = paths.config_dir()
    if config.is_dir():
        mode = config.stat().st_mode & 0o777
        private = (mode & 0o077) == 0
        checks.append((
            private,
            f"Config folder {config} mode {mode:o}" + ("" if private else " (should be 700)"),
        ))
    else:
        checks.append((
            False,
            f"Config folder {config} is missing (run 'bioaegis watch --baseline')",
        ))

    clam = clamav_status()
    if not clam.available:
        checks.append((False, "ClamAV not installed (optional; deep scan uses built-in analysis)"))
    elif not clam.database_present:
        checks.append((False, "ClamAV found, but no signature database (run freshclam)"))
    else:
        age = clam.database_age_days or 0.0
        fresh = age <= 7
        checks.append((
            fresh,
            f"ClamAV database is {age:.1f} day(s) old" + ("" if fresh else " (run freshclam)"),
        ))

    watcher = ProcessWatcher()
    baseline = watcher.baseline_path.is_file()
    checks.append((
        baseline,
        f"Process baseline {watcher.baseline_path}"
        + ("" if baseline else " is missing (run 'bioaegis watch --baseline')"),
    ))

    roots = protected_roots()
    checks.append((
        bool(roots),
        "Watched folders: "
        + (", ".join(str(root) for root in roots) if roots else "none found (create Documents, Desktop, or Downloads)"),
    ))

    unit = Path.home() / ".config" / "systemd" / "user" / "bioaegis-user.service"
    if unit.is_file():
        checks.append((True, f"Service unit {unit}"))
    elif shutil.which("systemctl") is None:
        checks.append((
            False,
            "Service unit: systemd is not installed (start the guard with 'bioaegis protect')",
        ))
    else:
        checks.append((False, f"Service unit {unit} is not installed (run install.sh)"))
    return checks


def _doctor_command() -> int:
    """Check the common setup problems and print one line for each."""
    checks = _doctor_checks()
    for ok, text in checks:
        print(f"[{'✓' if ok else '✗'}] {text}")

    failed = sum(1 for ok, _ in checks if not ok)
    print()
    if failed:
        print(f"{failed} check(s) failed.")
        return 1
    print("All checks passed.")
    return 0


def _doctor_fix_command() -> int:
    """Fix the two safe items, then run the same checks again.

    Only the config folder and the process baseline are changed. Both are
    local files that BIOAEGIS owns. ClamAV and the systemd unit change the
    machine, so the owner must install them.
    """
    from . import paths
    from .process_watcher import ProcessWatcher

    config = paths.config_dir()
    watcher = ProcessWatcher()
    fixes: list[str] = []

    if not config.is_dir():
        fixes.append(f"Create the config folder {config} with mode 700.")
    elif config.stat().st_mode & 0o077:
        fixes.append(f"Set the config folder {config} to mode 700.")
    if not watcher.baseline_path.is_file():
        fixes.append(f"Record the process baseline at {watcher.baseline_path}.")

    if not fixes:
        print("Nothing to fix. The config folder and the process baseline are in place.")
        print()
    else:
        print("BIOAEGIS doctor --fix will do this:")
        for line in fixes:
            print(f"  - {line}")
        print()
        try:
            if not config.is_dir():
                config.mkdir(parents=True, exist_ok=True)
            config.chmod(0o700)
            if not watcher.baseline_path.is_file():
                watcher.record_baseline()
        except OSError as exc:
            print(f"ERROR: {exc}")
            return 2
        print("Done.")
        print()

    checks = _doctor_checks()
    for ok, text in checks:
        print(f"[{'✓' if ok else '✗'}] {text}")
    failed = sum(1 for ok, _ in checks if not ok)
    print()

    # These two items are never changed by --fix. Tell the owner the exact
    # command instead of guessing on their machine.
    clam = clamav_status()
    if not clam.available:
        print("ClamAV is optional. To install it on Debian or Ubuntu, run:")
        print("  sudo apt install clamav && sudo freshclam")
    elif not clam.database_present or (clam.database_age_days or 0.0) > 7:
        print("ClamAV signatures are missing or old. To refresh them, run:")
        print("  sudo freshclam")

    unit = Path.home() / ".config" / "systemd" / "user" / "bioaegis-user.service"
    if not unit.is_file():
        print("The service unit is installed by the official installer. To install it, run:")
        print("  curl -fsSL https://raw.githubusercontent.com/TVcraft01/BIOAEGIS/main/install.sh | bash")

    if failed:
        print()
        print(f"{failed} check(s) still failed.")
        return 1
    print()
    print("All checks passed.")
    return 0


def _audit_command(target: str, deep: bool) -> int:
    from .audit import Auditor
    from .clamav import clamav_status

    print(f"BIOAEGIS audit: {target}")
    print(f"Mode: {'DEEP' if deep else 'NORMAL'}")
    print(f"Signatures: {clamav_status().summary()}")
    print()
    try:
        report = Auditor(deep=deep).run(target)
    except FileNotFoundError:
        print(f"ERROR: path not found: {target}")
        return 2
    except (OSError, ValueError) as exc:
        print(f"ERROR: {exc}")
        return 2
    print(f"FILE FINDINGS       : {len(report.host)}")
    print(f"RUNTIME FINDINGS    : {len(report.runtime)}")
    print(f"PERSISTENCE FINDINGS: {len(report.persistence)}")
    print(f"LISTENERS           : {len(report.network)}")
    for item in report.host:
        print(f"  FILE     [{item.finding.score:02d}] {item.finding.path}")
        print(f"           {'; '.join(item.finding.evidence)}")
    for item in report.runtime:
        print(f"  PROCESS  [{item.score:02d}] PID {item.pid}: {item.command_line}")
        print(f"           {'; '.join(sorted(item.signals))}")
    for item in report.persistence:
        print(f"  PERSIST  [{item.score:02d}] {item.path}")
        print(f"           {'; '.join(item.evidence)}")
    for item in report.network:
        print(f"  LISTEN   {item.protocol} {item.address}:{item.port}")
    return 0


def _monitor_command(target: str, interval: float, quarantine: bool, deep: bool, once: bool) -> int:
    from .monitor import Monitor

    try:
        return Monitor(target, interval=interval, deep=deep).run(quarantine=quarantine, once=once)
    except (OSError, ValueError) as exc:
        print(f"ERROR: {exc}")
        return 2


def _watch_pass(watcher: ProcessWatcher, seen: set[tuple[int, str, tuple[str, ...]]] | None = None) -> None:
    facts = watcher.collect()
    findings = watcher.evaluate(facts)
    if seen is not None:
        findings = [
            item for item in findings
            if (item.pid, item.executable, tuple(sorted(item.signals))) not in seen
        ]
        for item in findings:
            seen.add((item.pid, item.executable, tuple(sorted(item.signals))))
        if not findings:
            return

    flagged = [item for item in findings if item.confidence != "LOW"]
    single = [item for item in findings if item.confidence == "LOW"]
    print(f"Processes observed: {len(facts)}")
    if not flagged:
        print("No process with two or more signals.")
    for item in flagged:
        age = f"{item.age_seconds}s" if item.age_seconds is not None else "unknown"
        print(f"[{item.pid}] {item.confidence} {item.executable}")
        print(f"     user={item.user} parent={item.parent_pid} age={age}")
        print(f"     signals: {', '.join(sorted(item.signals))}")
        print(f"     why: {item.reason}")
    if single:
        print()
        print("One signal only (LOW confidence, not reported as a threat):")
        for item in single:
            print(f"[{item.pid}] LOW {item.executable}: {', '.join(sorted(item.signals))}")
    print()


def _watch_parent(item) -> str:
    return f"parent {item.parent_pid}" if item.parent_pid is not None else "parent unknown"


def _watch_accepted(watcher) -> int:
    from .process_watcher import read_accept_log

    entries, corrupt = read_accept_log(watcher.accepted_log_path)
    if corrupt:
        print(f"Warning: skipped {corrupt} corrupt line(s) in {watcher.accepted_log_path}.")
    if not entries:
        print("Nothing accepted yet.")
        return 0

    print(f"Accepted executables (newest last): {watcher.accepted_log_path}")
    print()
    print(f"{'TIME':<25} {'MODE':<7} {'EXECUTABLE':<45} {'SIGNALS':<30} REASON")
    for entry in entries:
        signals = ", ".join(entry.signals) or "-"
        print(
            f"{entry.timestamp:<25} {entry.mode:<7} {entry.executable:<45} "
            f"{signals:<30} {entry.reason or '-'}"
        )
    return 0


def _watch_revoke(watcher: ProcessWatcher, path: str, reason: str) -> int:
    if not path:
        print("ERROR: a path is required for --revoke")
        return 2
    if watcher.load_baseline() is None:
        print("No baseline yet. Nothing to revoke.")
        return 2

    result = watcher.revoke(path, reason)
    if result.baseline is None:
        print(f"Not in the baseline: {path}")
        print("Nothing was changed.")
        return 1

    print(f"Removed: {result.revoked}")
    print(f"Baseline now has {len(result.baseline.executables)} executable path(s).")
    print(f"Log: {watcher.accepted_log_path}")
    return 0


def _watch_review(watcher: ProcessWatcher) -> int:
    if watcher.load_baseline() is None:
        print("No baseline yet. Run 'bioaegis watch --baseline' first.")
        return 0

    unseen = watcher.review()
    if not unseen:
        print("No unseen executables.")
        return 0

    print("Unseen executables:")
    for item in unseen:
        print(
            f"[{item.pid}] {item.executable} ({_watch_parent(item)}) "
            f"signals: {', '.join(sorted(item.signals))}"
        )
    print(f"{len(unseen)} unseen process(es).")
    return 0


def _watch_accept(
    watcher: ProcessWatcher,
    accept: str | None,
    accept_all: bool,
    force: bool,
) -> int:
    if accept_all:
        baseline = watcher.load_baseline()
        if baseline is None:
            print("No baseline yet. Run 'bioaegis watch --baseline' first, then review.")
            return 2
        unseen = watcher.review(baseline=baseline)
        if not unseen:
            print("No unseen executables to accept.")
            return 0
        print("Unseen executables:")
        for item in unseen:
            print(
                f"[{item.pid}] {item.executable} ({_watch_parent(item)}) "
                f"signals: {', '.join(sorted(item.signals))}"
            )
        print()
        paths = sorted({item.executable for item in unseen})
    else:
        if not accept:
            print("ERROR: a path is required for --accept")
            return 2
        paths = [accept]

    result = watcher.accept(paths, force=force)
    if result.baseline is None:
        print("Cannot accept these programs without --force:")
        for item in result.flagged:
            print(f"[{item.pid}] {item.confidence} {item.executable}: {', '.join(sorted(item.signals))}")
            print(f"     why: {item.reason}")
        print("Nothing was changed. Review the signals, then repeat with --force if you are sure.")
        return 1

    if result.flagged:
        print("WARNING: accepted with two or more signals (--force):")
        for item in result.flagged:
            print(f"[{item.pid}] {item.confidence} {item.executable}: {', '.join(sorted(item.signals))}")
            print(f"     why: {item.reason}")
        print()

    for path in result.accepted:
        print(f"Added: {path}")
    print(f"Added {len(result.accepted)} executable path(s) to the baseline.")
    print(f"Baseline: {watcher.baseline_path}")
    return 0


def _watch_command(
    once: bool,
    record_baseline: bool,
    interval: float,
    review: bool,
    accepted: bool,
    accept: str | None,
    accept_all: bool,
    revoke: str | None,
    reason: str,
    force: bool,
) -> int:
    from .process_watcher import ProcessWatcher

    if interval <= 0:
        print("ERROR: interval must be greater than zero")
        return 2

    chosen = [
        name for name, active in (
            ("--baseline", record_baseline),
            ("--review", review),
            ("--accepted", accepted),
            ("--accept", accept is not None),
            ("--accept-all", accept_all),
            ("--revoke", revoke is not None),
        ) if active
    ]
    if len(chosen) > 1:
        print(f"ERROR: use only one of {', '.join(chosen)}")
        return 2
    if force and not accept and not accept_all:
        print("ERROR: --force is only used with --accept or --accept-all")
        return 2
    if reason and revoke is None:
        print("ERROR: --reason is only used with --revoke")
        return 2

    watcher = ProcessWatcher()
    print("BIOAEGIS process watch")
    print("Mode: read-only /proc observation; nothing is stopped, traced, or changed")
    print(f"Baseline: {watcher.baseline_path}")
    print()

    if record_baseline:
        baseline = watcher.record_baseline()
        print(
            f"Baseline recorded: {len(baseline.executables)} executable(s), "
            f"{len(baseline.pairs)} parent-child pair(s)."
        )
        return 0

    if accepted:
        return _watch_accepted(watcher)
    if review:
        return _watch_review(watcher)
    if revoke is not None:
        return _watch_revoke(watcher, revoke, reason)
    if accept is not None or accept_all:
        return _watch_accept(watcher, accept, accept_all, force)

    if not watcher.baseline_path.exists():
        print("No baseline yet. Run 'bioaegis watch --baseline' to learn this machine.")
        print()

    if once:
        _watch_pass(watcher)
        return 0

    print(f"Continuous observation every {interval:g}s. Press Ctrl+C to stop.")
    print()
    seen: set[tuple[int, str, tuple[str, ...]]] = set()
    try:
        while True:
            _watch_pass(watcher, seen)
            time.sleep(interval)
    except KeyboardInterrupt:
        print("BIOAEGIS process watch stopped.")
        return 0


def _update_command(apply_update: bool) -> int:
    try:
        from .updates import apply_wheel, check_for_update, download_and_verify
    except ImportError:
        print("Signed update verifier is not installed.")
        return 2

    update = check_for_update(__version__)
    if update is None:
        print("BIOAEGIS update channel: no signed update available.")
        return 0

    print(f"BIOAEGIS update available: {__version__} -> {update.version}")
    if not apply_update:
        print("Update not applied. The signed release has passed verification.")
        return 0

    root = Path(os.environ.get("BIOAEGIS_HOME", Path.cwd())).resolve()
    if not (root / "pyproject.toml").is_file():
        raise RuntimeError(f"BIOAEGIS installation root not found: {root}")

    wheel = download_and_verify(update)
    apply_wheel(wheel, root)

    # The wheel changes the active venv package. Rebuild the install manifest and
    # restart the protection worker so long-lived service processes load the new code.
    from .tamper import write_manifest

    write_manifest(root, manifest_root=paths.data_dir())
    try:
        subprocess.run(
            ["systemctl", "--user", "restart", "bioaegis-user.service"],
            check=False,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=15,
        )
    except (OSError, subprocess.SubprocessError):
        pass

    print(f"BIOAEGIS updated to {update.version}.")
    return 0


def _quarantine_command(action: str, path: str | None) -> int:
    from datetime import datetime, timezone

    from .quarantine import Quarantine

    quarantine = Quarantine()
    try:
        records = quarantine.list()
        if action == "list":
            if not records:
                print("BIOAEGIS quarantine: empty")
                return 0
            print("BIOAEGIS quarantine")
            for record in records:
                status = "RESTORED" if record.restored_at is not None else "ISOLATED"
                print(f"[{status}] {record.quarantine_path}")
                print(f"  Original: {record.original_path}")
                print(f"  SHA-256 : {record.sha256}")
            return 0
        if path is None:
            print("ERROR: a quarantine path is required for restore")
            return 2
        record = quarantine.restore(path)
        restored = datetime.fromtimestamp(record.restored_at or 0, tz=timezone.utc).isoformat()
        print("BIOAEGIS quarantine restore")
        print(f"  Restored: {record.original_path}")
        print(f"  SHA-256 : {record.sha256}")
        print(f"  Verified: {restored}")
        return 0
    except (OSError, ValueError) as exc:
        print(f"ERROR: {exc}")
        return 2


def _migrate_once() -> None:
    """Move old user data on first use. Print one line only when it moves."""
    from .migrate import ensure_layout

    result = ensure_layout()
    if result.moved or result.failed:
        print(result.summary(paths.data_dir()))


def main() -> None:
    parser = argparse.ArgumentParser(prog="bioaegis", description="BIOAEGIS biological-inspired defensive system")
    parser.add_argument("--version", action="version", version=f"BIOAEGIS {__version__}")
    subparsers = parser.add_subparsers(dest="command")

    scan = subparsers.add_parser("scan", help="Scan a file or directory")
    scan.add_argument("target")
    scan.add_argument("--quarantine", action="store_true")
    scan.add_argument("--deep", action="store_true")

    audit = subparsers.add_parser("audit", help="Read-only file, process, persistence, and network audit")
    audit.add_argument("target")
    audit.add_argument("--deep", action="store_true")

    monitor = subparsers.add_parser("monitor", help="Continuously poll defensive telemetry")
    monitor.add_argument("target")
    monitor.add_argument("--interval", type=float, default=5.0)
    monitor.add_argument("--quarantine", action="store_true")
    monitor.add_argument("--deep", action="store_true")
    monitor.add_argument("--once", action="store_true")

    protect = subparsers.add_parser("protect", help="Run continuous event-driven endpoint protection")
    protect.add_argument("--sweep-interval", type=float, default=60.0)
    protect.add_argument("--telemetry-interval", type=float, default=5.0)
    protect.add_argument("--deep", action="store_true")

    update = subparsers.add_parser("update", help="Check or apply a signed BIOAEGIS release")
    update.add_argument("--apply", action="store_true", help="Install a verified update")

    dashboard = subparsers.add_parser("dashboard", help="Serve the local BIOAEGIS security console")
    dashboard.add_argument("--host", default="127.0.0.1", help="Bind address (default: loopback only)")
    dashboard.add_argument("--port", type=int, default=8765, help="HTTP port")

    watch = subparsers.add_parser("watch", help="Observe running processes without acting")
    watch.add_argument("--once", action="store_true", help="Run one pass and exit")
    watch.add_argument("--baseline", action="store_true", help="Record the normal process baseline")
    watch.add_argument("--review", action="store_true", help="List unseen executables and exit")
    watch.add_argument("--accepted", action="store_true", help="Show the acceptance log and exit")
    watch.add_argument("--accept", metavar="PATH", help="Add one executable path to the baseline")
    watch.add_argument("--accept-all", action="store_true", help="Add every unseen executable to the baseline")
    watch.add_argument("--revoke", metavar="PATH", help="Remove one executable path from the baseline")
    watch.add_argument("--reason", default="", help="Short reason for --revoke")
    watch.add_argument("--force", action="store_true", help="Allow a path with two or more signals")
    watch.add_argument("--interval", type=float, default=5.0, help="Seconds between passes in continuous mode")

    quarantine = subparsers.add_parser("quarantine", help="Inspect or safely restore quarantined files")
    quarantine_subparsers = quarantine.add_subparsers(dest="quarantine_action", required=True)
    quarantine_subparsers.add_parser("list", help="List quarantined files")
    restore = quarantine_subparsers.add_parser("restore", help="Restore one quarantined file")
    restore.add_argument("path")

    doctor = subparsers.add_parser("doctor", help="Check the local setup and print one line for each item")
    doctor.add_argument("--fix", action="store_true", help="Create the config folder and the process baseline if they are missing")
    subparsers.add_parser("redteam", help="Run safe local red-team detection and memory tests")
    subparsers.add_parser("test", help="Run the test suite from a source checkout")

    # ``--version`` and ``--help`` stop inside parse_args, before this line.
    # They never touch the data folder or the scanner.
    args = parser.parse_args()
    _migrate_once()
    if args.command == "scan":
        raise SystemExit(_scan_command(args.target, args.quarantine, args.deep))
    if args.command == "audit":
        raise SystemExit(_audit_command(args.target, args.deep))
    if args.command == "monitor":
        raise SystemExit(_monitor_command(args.target, args.interval, args.quarantine, args.deep, args.once))
    if args.command == "protect":
        from .protection import run_protection

        try:
            raise SystemExit(
                run_protection(
                    sweep_interval=args.sweep_interval,
                    telemetry_interval=args.telemetry_interval,
                    deep=args.deep,
                )
            )
        except ValueError as exc:
            print(f"ERROR: {exc}")
            raise SystemExit(2)
    if args.command == "update":
        raise SystemExit(_update_command(args.apply))
    if args.command == "dashboard":
        from .dashboard import serve as dashboard_serve

        raise SystemExit(dashboard_serve(host=args.host, port=args.port))
    if args.command == "watch":
        raise SystemExit(
            _watch_command(
                args.once, args.baseline, args.interval,
                args.review, args.accepted, args.accept, args.accept_all,
                args.revoke, args.reason, args.force,
            )
        )
    if args.command == "quarantine":
        raise SystemExit(_quarantine_command(args.quarantine_action, getattr(args, "path", None)))
    if args.command == "doctor":
        raise SystemExit(_doctor_fix_command() if args.fix else _doctor_command())
    if args.command == "redteam":
        from .redteam import run as redteam_run

        raise SystemExit(redteam_run())
    if args.command == "test":
        from .test_runner import run as test_run

        raise SystemExit(test_run())
    from .tui import run

    run()


if __name__ == "__main__":
    main()

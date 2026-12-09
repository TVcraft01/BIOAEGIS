"""Read-only Linux process watcher for BIOAEGIS.

The watcher reads /proc and reports what running programs look like.
It never stops a process, never traces it, and never changes it.

A process is only reported when at least two independent signals agree.
One signal on its own is logged at low confidence, because it is common.
"""

from __future__ import annotations

import json
import os
import pwd
import tempfile
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath

DEFAULT_INTERVAL_SECONDS = 5.0
DELETED_SUFFIX = " (deleted)"

# Keep the last 1000 acceptance lines. A person can review that much, and a
# cap stops the file from growing without limit on a long-lived machine.
MAX_ACCEPT_LOG_LINES = 1000
TEMP_ROOTS = ("/tmp/", "/var/tmp/", "/dev/shm/")
STARTUP_MARKERS = ("/.config/autostart/", "/.config/systemd/user/")
STARTUP_NAMES = frozenset({".profile", ".bash_profile", ".bash_login", ".bashrc", ".zshrc"})

# Each signal has a short label and a plain phrase for the reason sentence.
SIGNAL_TEXT = {
    "temp-execution": "runs from a temporary directory",
    "deleted-executable": "runs from a deleted executable",
    "network-connection": "has a network connection",
    "startup-write": "writes to a startup location",
    "unseen-process": "is not part of the learned baseline",
}


def default_baseline_path() -> Path:
    """Return the baseline path next to the immune-memory key."""
    return Path.home() / ".config" / "bioaegis" / "process-baseline.json"


@dataclass(frozen=True)
class ProcessFacts:
    """One read-only snapshot of a process."""

    pid: int
    executable: str
    deleted: bool
    temp: bool
    parent_pid: int | None
    parent_executable: str | None
    user: str
    age_seconds: int | None
    network: bool
    startup_write: bool


@dataclass(frozen=True)
class ProcessBaseline:
    """What normally runs on this machine."""

    executables: frozenset[str]
    pairs: frozenset[tuple[str, str]]
    updated_at: str | None = None


@dataclass(frozen=True)
class ProcessFinding:
    """A process that has at least one signal."""

    pid: int
    executable: str
    parent_pid: int | None
    user: str
    age_seconds: int | None
    signals: frozenset[str]
    score: int
    confidence: str
    reason: str


@dataclass(frozen=True)
class AcceptResult:
    """What happened when the owner accepted one or more paths.

    A baseline of None means the request was refused and nothing changed.
    """

    accepted: tuple[str, ...]
    flagged: tuple[ProcessFinding, ...]
    baseline: ProcessBaseline | None


@dataclass(frozen=True)
class AcceptedEntry:
    """One line from the acceptance log."""

    timestamp: str
    executable: str
    mode: str
    signals: tuple[str, ...]
    reason: str = ""


@dataclass(frozen=True)
class RevokeResult:
    """What happened when the owner removed a path from the baseline.

    A baseline of None means the path was not there and nothing changed.
    """

    revoked: str | None
    baseline: ProcessBaseline | None


class ProcessWatcher:
    """Read /proc, learn a baseline, and compare later runs against it."""

    def __init__(
        self,
        proc_root: str | Path = "/proc",
        baseline_path: str | Path | None = None,
    ) -> None:
        self.proc_root = Path(proc_root)
        self.baseline_path = Path(baseline_path) if baseline_path is not None else default_baseline_path()

    def collect(self) -> list[ProcessFacts]:
        """Read facts for every process that exposes an executable path."""
        try:
            pids = sorted(
                int(entry.name) for entry in self.proc_root.iterdir() if entry.name.isdigit()
            )
        except (OSError, PermissionError):
            return []

        network_inodes = self._network_inodes()
        uptime = self._uptime_seconds()
        facts: list[ProcessFacts] = []
        for pid in pids:
            item = self._facts(pid, network_inodes, uptime)
            if item is not None:
                facts.append(item)

        # The parent executable is only known after all processes are read.
        by_pid = {item.pid: item.executable for item in facts}
        return [
            replace(item, parent_executable=by_pid.get(item.parent_pid))
            for item in facts
        ]

    def _facts(
        self,
        pid: int,
        network_inodes: set[str],
        uptime: float | None,
    ) -> ProcessFacts | None:
        proc = self.proc_root / str(pid)
        try:
            target = os.readlink(proc / "exe")
        except (OSError, PermissionError):
            target = self._command_fallback(proc)
        if not target:
            return None

        deleted = target.endswith(DELETED_SUFFIX)
        executable = target.removesuffix(DELETED_SUFFIX)
        parent_pid, start_ticks = self._read_stat(proc)
        links = self._fd_links(proc)

        network = any(
            link.startswith("socket:[") and link.endswith("]") and link[8:-1] in network_inodes
            for link in links.values()
        )
        startup_write = any(
            self._is_startup_path(link)
            and self._fd_is_writable(proc, name)
            for name, link in links.items()
        )

        return ProcessFacts(
            pid=pid,
            executable=executable,
            deleted=deleted,
            temp=executable.startswith(TEMP_ROOTS),
            parent_pid=parent_pid,
            parent_executable=None,
            user=self._user(proc),
            age_seconds=self._age_seconds(start_ticks, uptime),
            network=network,
            startup_write=startup_write,
        )

    def _read_stat(self, proc: Path) -> tuple[int | None, int | None]:
        """Return (parent pid, start time in clock ticks)."""
        try:
            text = (proc / "stat").read_text(encoding="utf-8", errors="replace")
        except (OSError, PermissionError):
            return None, None
        # The command name can contain spaces, so split after the last ")".
        fields = text.rpartition(")")[2].split()
        if len(fields) < 20:
            return None, None
        try:
            return int(fields[1]), int(fields[19])
        except ValueError:
            return None, None

    def _user(self, proc: Path) -> str:
        """Return the user name of the process owner."""
        uid = None
        try:
            for line in (proc / "status").read_text(encoding="utf-8", errors="replace").splitlines():
                if line.startswith("Uid:"):
                    uid = int(line.split()[1])
                    break
        except (OSError, PermissionError, ValueError, IndexError):
            uid = None
        if uid is None:
            try:
                uid = proc.stat().st_uid
            except (OSError, PermissionError):
                return "unknown"
        try:
            return pwd.getpwuid(uid).pw_name
        except KeyError:
            return str(uid)

    def _age_seconds(self, start_ticks: int | None, uptime: float | None) -> int | None:
        if start_ticks is None or uptime is None:
            return None
        try:
            ticks = os.sysconf("SC_CLK_TCK")
        except (ValueError, OSError):
            ticks = 100
        return max(0, int(uptime - start_ticks / ticks))

    def _uptime_seconds(self) -> float | None:
        try:
            return float((self.proc_root / "uptime").read_text(encoding="utf-8").split()[0])
        except (OSError, PermissionError, ValueError, IndexError):
            return None

    @staticmethod
    def _command_fallback(proc: Path) -> str:
        """Use argv[0] when the exe link cannot be read."""
        try:
            first = (proc / "cmdline").read_bytes().split(b"\x00", 1)[0]
        except (OSError, PermissionError):
            return ""
        return first.decode("utf-8", "replace")

    @staticmethod
    def _fd_links(proc: Path) -> dict[str, str]:
        """Return a map of file descriptor name to its link target."""
        links: dict[str, str] = {}
        try:
            entries = list((proc / "fd").iterdir())
        except (OSError, PermissionError):
            return links
        for entry in entries:
            if not entry.name.isdigit():
                continue
            try:
                links[entry.name] = os.readlink(entry)
            except (OSError, PermissionError):
                continue
        return links

    def _network_inodes(self) -> set[str]:
        """Collect the socket inodes from /proc/net/tcp and /proc/net/tcp6."""
        inodes: set[str] = set()
        for name in ("tcp", "tcp6"):
            try:
                lines = (self.proc_root / "net" / name).read_text(
                    encoding="utf-8", errors="replace"
                ).splitlines()[1:]
            except (OSError, PermissionError):
                continue
            for line in lines:
                fields = line.split()
                if len(fields) >= 10:
                    inodes.add(fields[9])
        return inodes

    @staticmethod
    def _is_startup_path(target: str) -> bool:
        if PurePosixPath(target).name in STARTUP_NAMES:
            return True
        return any(marker in target for marker in STARTUP_MARKERS)

    @staticmethod
    def _fd_is_writable(proc: Path, fd_name: str) -> bool:
        """True when the file was opened for writing."""
        flags = 0
        try:
            for line in (proc / "fdinfo" / fd_name).read_text(encoding="utf-8").splitlines():
                if line.startswith("flags:"):
                    flags = int(line.split()[1], 8)
                    break
        except (OSError, PermissionError, ValueError, IndexError):
            return False
        return flags & os.O_ACCMODE in (os.O_WRONLY, os.O_RDWR)

    def learn(self, facts: list[ProcessFacts]) -> ProcessBaseline:
        """Build a baseline from one snapshot."""
        executables = {item.executable for item in facts}
        pairs = {
            (item.parent_executable, item.executable)
            for item in facts
            if item.parent_executable
        }
        return ProcessBaseline(
            frozenset(executables),
            frozenset(pairs),
            datetime.now(timezone.utc).isoformat(),
        )

    def save_baseline(self, baseline: ProcessBaseline) -> None:
        payload = {
            "version": 1,
            "updated_at": baseline.updated_at,
            "executables": sorted(baseline.executables),
            "pairs": [list(pair) for pair in sorted(baseline.pairs)],
        }
        parent = self.baseline_path.parent
        created = not parent.exists()
        parent.mkdir(parents=True, exist_ok=True)
        if created:
            # The baseline and the acceptance log are private. Keep the
            # folder closed to other users on a new install.
            try:
                parent.chmod(0o700)
            except OSError:
                pass
        fd, temporary = tempfile.mkstemp(
            prefix="process-baseline.", suffix=".tmp", dir=self.baseline_path.parent
        )
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(payload, handle, indent=2, sort_keys=True)
                handle.write("\n")
            os.replace(temporary, self.baseline_path)
            self.baseline_path.chmod(0o600)
        finally:
            try:
                Path(temporary).unlink()
            except FileNotFoundError:
                pass

    def load_baseline(self) -> ProcessBaseline | None:
        """Load a baseline, or return None when it is missing or broken."""
        try:
            payload = json.loads(self.baseline_path.read_text(encoding="utf-8"))
            executables = frozenset(str(item) for item in payload["executables"])
            pairs = frozenset((str(left), str(right)) for left, right in payload["pairs"])
        except (OSError, PermissionError, ValueError, KeyError, TypeError, json.JSONDecodeError):
            return None
        return ProcessBaseline(executables, pairs, payload.get("updated_at"))

    @property
    def accepted_log_path(self) -> Path:
        """The log sits beside the baseline, in the BIOAEGIS config folder."""
        return self.baseline_path.with_name("accepted.log")

    def record_baseline(self) -> ProcessBaseline:
        """Read the machine now and save what normally runs."""
        baseline = self.learn(self.collect())
        self.save_baseline(baseline)
        return baseline

    def revoke(self, path: str, reason: str = "") -> RevokeResult:
        """Remove one executable path and its pairs from the baseline.

        Only the baseline and the log change. No file, status entry, or
        quarantine record is touched.
        """
        baseline = self.load_baseline()
        if baseline is None:
            return RevokeResult(None, None)

        target = os.path.abspath(os.path.expanduser(str(path)))
        if target not in baseline.executables:
            return RevokeResult(None, None)

        executables = set(baseline.executables) - {target}
        pairs = {pair for pair in baseline.pairs if pair[1] != target}
        updated = ProcessBaseline(
            frozenset(executables),
            frozenset(pairs),
            datetime.now(timezone.utc).isoformat(),
        )
        self.save_baseline(updated)

        # Record the signals that were present when the owner revoked it.
        signals: set[str] = set()
        for item in self.collect():
            if item.executable == target:
                signals.update(self._signals(item, baseline))
        self._write_log([(target, "revoked", signals, reason)])
        return RevokeResult(target, updated)

    def review(
        self,
        facts: list[ProcessFacts] | None = None,
        baseline: ProcessBaseline | None = None,
    ) -> list[ProcessFinding]:
        """List running programs that are not in the baseline."""
        if facts is None:
            facts = self.collect()
        if baseline is None:
            baseline = self.load_baseline()
        if baseline is None:
            return []
        return [
            item for item in self.evaluate(facts, baseline)
            if "unseen-process" in item.signals
        ]

    def accept(self, executables: list[str] | set[str], force: bool = False) -> AcceptResult:
        """Add executable paths to the baseline and save it.

        A running program with two or more signals is refused unless force is
        true. The status history is not touched; only the baseline file
        changes.
        """
        facts = self.collect()
        baseline = self.load_baseline()
        # Keep the path text stable. Do not resolve symlinks, because /proc
        # reports the path that the kernel used to start the program.
        requested = {os.path.abspath(os.path.expanduser(str(value))) for value in executables}

        flagged: list[ProcessFinding] = []
        signals_by_path: dict[str, set[str]] = {}
        for item in facts:
            if item.executable not in requested:
                continue
            signals = self._signals(item, baseline)
            signals_by_path.setdefault(item.executable, set()).update(signals)
            if len(signals) >= 2:
                flagged.append(self._finding(item, signals))

        if flagged and not force:
            return AcceptResult((), tuple(flagged), None)

        known_executables = set(baseline.executables) if baseline else set()
        known_pairs = set(baseline.pairs) if baseline else set()
        known_executables.update(requested)

        # Add the parent-child pairs seen for these paths. Without them the
        # pair check would keep a newly accepted program unseen.
        for item in facts:
            if item.executable in requested and item.parent_executable:
                known_pairs.add((item.parent_executable, item.executable))

        updated = ProcessBaseline(
            frozenset(known_executables),
            frozenset(known_pairs),
            datetime.now(timezone.utc).isoformat(),
        )
        self.save_baseline(updated)
        accepted = tuple(sorted(requested))
        self._write_accept_log(accepted, signals_by_path, forced=force and bool(flagged))
        return AcceptResult(accepted, tuple(flagged), updated)

    def _write_accept_log(
        self,
        paths: tuple[str, ...],
        signals_by_path: dict[str, set[str]],
        forced: bool,
    ) -> None:
        """Record each accepted path. Only the path and its signals are written."""
        if not paths:
            return
        mode = "forced" if forced else "normal"
        self._write_log([
            (path, mode, signals_by_path.get(path, set()), "")
            for path in paths
        ])

    def _write_log(self, entries: list[tuple[str, str, set[str], str]]) -> None:
        """Write log lines in one shared format.

        A reason is free text, so it is kept on one line and short. This keeps
        the log a simple table that a person can read.
        """
        if not entries:
            return
        timestamp = datetime.now().astimezone().isoformat(timespec="seconds")
        lines = []
        for path, mode, signals, reason in entries:
            signal_text = ",".join(sorted(signals)) or "-"
            reason_text = " ".join(str(reason).split())[:200]
            line = f"{timestamp}\t{path}\t{mode}\t{signal_text}"
            # An empty reason keeps the old four-field line. A reason adds
            # one field, so an older reader still accepts both forms.
            if reason_text:
                line += f"\t{reason_text}"
            lines.append(line)
        try:
            append_accept_log(self.accepted_log_path, lines)
        except OSError:
            # The baseline is already saved. A log write failure must not
            # break the accept or revoke step.
            pass

    def evaluate(
        self,
        facts: list[ProcessFacts],
        baseline: ProcessBaseline | None = None,
    ) -> list[ProcessFinding]:
        """Apply the signals and keep every process that has at least one."""
        if baseline is None:
            baseline = self.load_baseline()

        findings: list[ProcessFinding] = []
        for item in facts:
            signals = self._signals(item, baseline)
            if not signals:
                continue
            findings.append(self._finding(item, signals))
        return findings

    @staticmethod
    def _finding(item: ProcessFacts, signals: set[str]) -> ProcessFinding:
        score, confidence = _confidence(signals)
        return ProcessFinding(
            pid=item.pid,
            executable=item.executable,
            parent_pid=item.parent_pid,
            user=item.user,
            age_seconds=item.age_seconds,
            signals=frozenset(signals),
            score=score,
            confidence=confidence,
            reason=_reason(signals),
        )

    def scan(self, baseline: ProcessBaseline | None = None) -> list[ProcessFinding]:
        return self.evaluate(self.collect(), baseline)

    @staticmethod
    def _signals(item: ProcessFacts, baseline: ProcessBaseline | None) -> set[str]:
        signals: set[str] = set()
        if item.temp:
            signals.add("temp-execution")
        if item.deleted:
            signals.add("deleted-executable")
        if item.network:
            signals.add("network-connection")
        if item.startup_write:
            signals.add("startup-write")
        if baseline is not None:
            pair = (item.parent_executable, item.executable)
            known_pair = not item.parent_executable or pair in baseline.pairs
            if item.executable not in baseline.executables or not known_pair:
                # A new executable and a new parent-child pair are the same
                # observation, so they count as one signal, not two.
                signals.add("unseen-process")
        return signals


def append_accept_log(path: Path, lines: list[str]) -> None:
    """Append acceptance lines and keep only the newest ones."""
    try:
        existing = path.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeDecodeError):
        existing = []
    combined = (existing + lines)[-MAX_ACCEPT_LOG_LINES:]
    created = not path.parent.exists()
    path.parent.mkdir(parents=True, exist_ok=True)
    if created:
        try:
            path.parent.chmod(0o700)
        except OSError:
            pass
    fd, temporary = tempfile.mkstemp(prefix="accepted.", suffix=".tmp", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write("\n".join(combined) + "\n")
        os.replace(temporary, path)
        path.chmod(0o600)
    finally:
        try:
            Path(temporary).unlink()
        except FileNotFoundError:
            pass


def read_accept_log(path: Path) -> tuple[list[AcceptedEntry], int]:
    """Read the acceptance log and count lines that cannot be parsed."""
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return [], 0
    except (OSError, UnicodeDecodeError):
        return [], 1

    entries: list[AcceptedEntry] = []
    corrupt = 0
    for line in text.splitlines():
        if not line.strip():
            continue
        parts = line.split("\t")
        if len(parts) not in (4, 5):
            corrupt += 1
            continue
        timestamp, executable, mode, signals = parts[:4]
        reason = parts[4] if len(parts) == 5 else ""
        try:
            datetime.fromisoformat(timestamp)
        except ValueError:
            corrupt += 1
            continue
        if not executable or mode not in {"normal", "forced", "revoked"}:
            corrupt += 1
            continue
        entries.append(
            AcceptedEntry(
                timestamp,
                executable,
                mode,
                tuple(item for item in signals.split(",") if item and item != "-"),
                reason,
            )
        )
    return entries, corrupt


def summarize(
    facts: list[ProcessFacts],
    findings: list[ProcessFinding],
    baseline: ProcessBaseline | None,
    baseline_path: Path,
    top: int = 5,
) -> dict[str, object]:
    """Build the small process block for the shared status file and dashboard.

    Only flagged processes are listed. A LOW note stays a count, so the block
    is short and an older reader can ignore it without trouble.
    """
    counts = {"LOW": 0, "MEDIUM": 0, "HIGH": 0}
    for item in findings:
        if item.confidence in counts:
            counts[item.confidence] += 1

    flagged = sorted(
        (item for item in findings if item.confidence != "LOW"),
        key=lambda item: (-item.score, item.pid),
    )[:top]

    if baseline is None:
        note = "No process baseline yet. Run 'bioaegis watch --baseline' to learn this machine."
    else:
        note = (
            f"Baseline in use: {len(baseline.executables)} executable(s), "
            f"{len(baseline.pairs)} parent-child pair(s)."
        )

    return {
        "last_pass": datetime.now(timezone.utc).isoformat(),
        "seen": len(facts),
        "low": counts["LOW"],
        "medium": counts["MEDIUM"],
        "high": counts["HIGH"],
        "baseline_present": baseline is not None,
        "baseline_path": str(baseline_path),
        "note": note,
        "flagged": [
            {
                "pid": item.pid,
                "executable": item.executable,
                "confidence": item.confidence,
                "signals": sorted(item.signals),
                "reason": item.reason,
            }
            for item in flagged
        ],
    }


def _confidence(signals: set[str]) -> tuple[int, str]:
    """Two independent signals agree: report. One is only a low note."""
    if len(signals) >= 3:
        return 90, "HIGH"
    if len(signals) == 2:
        return 60, "MEDIUM"
    return 20, "LOW"


def _reason(signals: set[str]) -> str:
    phrases = [SIGNAL_TEXT[name] for name in sorted(signals)]
    if len(phrases) == 1:
        joined = phrases[0]
    else:
        joined = ", ".join(phrases[:-1]) + " and " + phrases[-1]
    return f"This process {joined}."

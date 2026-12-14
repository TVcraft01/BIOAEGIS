"""Local BIOAEGIS security dashboard server."""

from __future__ import annotations

import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from . import __version__
from .host_engine import HostEngine
from .memory import ImmuneMemory
from .process_watcher import ProcessFinding, ProcessWatcher, read_accept_log
from .quarantine import Quarantine
from .status import read_status

ASSETS = Path(__file__).with_name("dashboard_static")
MIME = {".html": "text/html; charset=utf-8", ".css": "text/css; charset=utf-8", ".js": "application/javascript; charset=utf-8"}


def health_payload() -> dict[str, object]:
    """Build the /api/health body from the shared status file.

    The status file is passed through unchanged, so a new block such as the
    process section is visible here and an older block is simply absent.
    """
    health = read_status()
    return {
        "status": health.get("status", "unknown"),
        "version": __version__,
        "local": True,
        "protection": health,
    }


def _process_watcher() -> ProcessWatcher:
    """Return the watcher used by the dashboard's process controls."""
    return ProcessWatcher()


def _process_entry(item: ProcessFinding) -> dict[str, object]:
    """Shape one process for the browser without losing the why sentence."""
    return {
        "pid": item.pid,
        "executable": item.executable,
        "parent_pid": item.parent_pid,
        "confidence": item.confidence,
        "signals": sorted(item.signals),
        "reason": item.reason,
        "risky": len(item.signals) >= 2,
    }


def watch_snapshot() -> dict[str, object]:
    """Return the unseen executables and the recent acceptance log."""
    watcher = _process_watcher()
    entries, corrupt = read_accept_log(watcher.accepted_log_path)
    recent = [
        {
            "timestamp": entry.timestamp,
            "executable": entry.executable,
            "mode": entry.mode,
            "signals": list(entry.signals),
            "reason": entry.reason,
        }
        for entry in entries[-5:]
    ]
    log_fields = {
        "accepted": recent,
        "accepted_log": str(watcher.accepted_log_path),
        "accepted_corrupt": corrupt,
    }

    baseline = watcher.load_baseline()
    if baseline is None:
        return {
            "ok": True,
            "baseline": False,
            "baseline_count": 0,
            "unseen": [],
            "message": "No baseline yet. Run 'bioaegis watch --baseline' first.",
            **log_fields,
        }
    unseen = watcher.review(baseline=baseline)
    return {
        "ok": True,
        "baseline": True,
        "baseline_count": len(baseline.executables),
        "unseen": [_process_entry(item) for item in unseen],
        **log_fields,
    }


def revoke_request(path: str, reason: str = "") -> tuple[int, dict[str, object]]:
    """Remove one path from the baseline from the dashboard.

    Only the baseline and the log change. No file or status entry is touched.
    """
    if not path:
        return 400, {"ok": False, "message": "A path is required."}

    watcher = _process_watcher()
    result = watcher.revoke(path, reason)
    if result.baseline is None:
        return 404, {"ok": False, "message": f"Not in the baseline: {path}"}

    return 200, {
        "ok": True,
        "revoked": result.revoked,
        "baseline_count": len(result.baseline.executables),
        "message": f"Removed {result.revoked} from the baseline.",
    }


def accept_request(path: str, accept_all: bool, force: bool) -> tuple[int, dict[str, object]]:
    """Accept one path or every unseen path from the dashboard.

    A program with two or more signals is refused unless force is true.
    Accepting changes only the baseline, never the status history.
    """
    watcher = _process_watcher()
    if accept_all:
        baseline = watcher.load_baseline()
        if baseline is None:
            return 409, {
                "ok": False,
                "message": "No baseline yet. Run 'bioaegis watch --baseline' first.",
            }
        paths = sorted({item.executable for item in watcher.review(baseline=baseline)})
        if not paths:
            return 200, {
                "ok": True,
                "accepted": [],
                "count": 0,
                "baseline_count": len(baseline.executables),
                "message": "No unseen executables to accept.",
            }
    else:
        if not path:
            return 400, {"ok": False, "message": "A path is required."}
        paths = [path]

    result = watcher.accept(paths, force=force)
    if result.baseline is None:
        return 409, {
            "ok": False,
            "error": "refused",
            "message": (
                "This program has two or more signals. Review it and confirm, "
                "or run 'bioaegis watch --accept ... --force' yourself."
            ),
            "flagged": [_process_entry(item) for item in result.flagged],
        }

    return 200, {
        "ok": True,
        "accepted": list(result.accepted),
        "count": len(result.accepted),
        "baseline_count": len(result.baseline.executables),
        "flagged": [_process_entry(item) for item in result.flagged],
    }


def _json_default(value: object) -> object:
    if hasattr(value, "__dict__"):
        return value.__dict__
    if hasattr(value, "_asdict"):
        return value._asdict()  # type: ignore[attr-defined]
    raise TypeError(type(value).__name__)


class _Handler(BaseHTTPRequestHandler):
    server_version = "BIOAEGIS-Dashboard/2.1"

    def _send(self, status: int, body: bytes, content_type: str) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _json(self, status: int, payload: object) -> None:
        self._send(status, json.dumps(payload, default=_json_default).encode("utf-8"), "application/json; charset=utf-8")

    def _asset(self, relative: str) -> None:
        target = (ASSETS / relative).resolve()
        root = ASSETS.resolve()
        if root not in target.parents and target != root:
            self._json(404, {"error": "not found"})
            return
        if not target.is_file():
            self._json(404, {"error": "not found"})
            return
        self._send(200, target.read_bytes(), MIME.get(target.suffix, "application/octet-stream"))

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path
        if path == "/":
            return self._asset("index.html")
        if path.startswith("/dashboard/"):
            return self._asset(path.removeprefix("/dashboard/"))
        if path == "/api/health":
            return self._json(200, health_payload())
        if path == "/api/watch":
            return self._json(200, watch_snapshot())
        if path == "/api/memory":
            memory = ImmuneMemory()
            memory.load()
            return self._json(200, {"count": len(memory.entries), "entries": [
                {"name": e.name, "trigger": sorted(e.trigger), "actions": list(e.actions), "rationale": e.rationale}
                for e in memory.entries
            ]})
        if path == "/api/quarantine":
            records = Quarantine().list()
            return self._json(200, {"count": len(records), "records": [
                {"original_path": r.original_path, "quarantine_path": r.quarantine_path, "sha256": r.sha256, "restored_at": r.restored_at}
                for r in records
            ]})
        self._json(404, {"error": "not found"})

    def _revoke_process(self) -> None:
        """Handle the dashboard's Remove buttons."""
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            return self._json(400, {"ok": False, "message": "Invalid content length."})
        if length > 4096:
            return self._json(413, {"ok": False, "message": "Request too large."})
        try:
            raw = self.rfile.read(length).decode("utf-8", errors="strict")
            form = parse_qs(raw, strict_parsing=False)
        except (UnicodeDecodeError, ValueError):
            return self._json(400, {"ok": False, "message": "Invalid request body."})
        status, payload = revoke_request(
            form.get("path", [""])[0],
            form.get("reason", [""])[0],
        )
        self._json(status, payload)

    def _accept_process(self) -> None:
        """Handle the dashboard's accept controls."""
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            return self._json(400, {"ok": False, "message": "Invalid content length."})
        if length > 4096:
            return self._json(413, {"ok": False, "message": "Request too large."})
        try:
            raw = self.rfile.read(length).decode("utf-8", errors="strict")
            form = parse_qs(raw, strict_parsing=False)
        except (UnicodeDecodeError, ValueError):
            return self._json(400, {"ok": False, "message": "Invalid request body."})
        status, payload = accept_request(
            form.get("path", [""])[0],
            form.get("all", ["0"])[0] == "1",
            form.get("force", ["0"])[0] == "1",
        )
        self._json(status, payload)

    def do_POST(self) -> None:
        path = urlparse(self.path).path
        if path == "/api/watch/accept":
            return self._accept_process()
        if path == "/api/watch/revoke":
            return self._revoke_process()
        if path != "/api/scan":
            return self._json(404, {"error": "not found"})
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            return self._json(400, {"error": "invalid content length"})
        if length > 4096:
            return self._json(413, {"error": "request too large"})
        try:
            raw = self.rfile.read(length).decode("utf-8", errors="strict")
            form = parse_qs(raw, strict_parsing=False)
        except (UnicodeDecodeError, ValueError):
            return self._json(400, {"error": "invalid request body"})
        target = form.get("target", [""])[0]
        deep = form.get("deep", ["0"])[0] == "1"
        quarantine = form.get("quarantine", ["0"])[0] == "1"
        if not target or len(target) > 4096:
            return self._json(400, {"error": "invalid target"})
        try:
            results = HostEngine(deep=deep).scan(target, quarantine=quarantine)
        except (OSError, ValueError) as exc:
            return self._json(400, {"error": str(exc)})
        payload = []
        for result in results:
            finding = result.finding
            payload.append({
                "score": finding.score,
                "confidence": result.confidence_level,
                "path": finding.path,
                "behaviors": sorted(finding.behaviors),
                "message": result.message,
            })
        self._json(200, {"results": payload})

    def log_message(self, format: str, *args: object) -> None:
        return


def serve(host: str = "127.0.0.1", port: int = 8765) -> int:
    """Serve the local dashboard, loopback-only by default."""
    try:
        server = ThreadingHTTPServer((host, port), _Handler)
    except OSError as exc:
        reason = exc.strerror or str(exc)
        print(f"ERROR: cannot start the dashboard on {host}:{port}: {reason}")
        return 1
    print(f"BIOAEGIS dashboard: http://{host}:{port}", flush=True)
    print("Press Ctrl+C to stop.", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0

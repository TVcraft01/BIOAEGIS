import json
import shutil
from pathlib import Path

FIXTURE_STATUS = Path(__file__).resolve().parent / "fixtures" / "status.json"
FIXTURE_PROC = Path(__file__).resolve().parent / "fixtures" / "proc"


def _stat_line(pid: int, name: str, ppid: int, start: int) -> str:
    return (
        f"{pid} ({name}) S {ppid} {pid} {pid} 0 -1 4194560 100 0 0 0 0 0 0 0 20 0 1 0 "
        f"{start} 1000000 100 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n"
    )


def _add_process(proc, pid, executable, ppid=200, start=9500):
    directory = proc / str(pid)
    directory.mkdir()
    (directory / "status").write_text(
        f"Name:\ttool\nState:\tS (sleeping)\nPid:\t{pid}\nPPid:\t{ppid}\n"
        "Uid:\t1000\t1000\t1000\t1000\n",
        encoding="utf-8",
    )
    (directory / "stat").write_text(_stat_line(pid, "tool", ppid, start), encoding="utf-8")
    (directory / "exe").symlink_to(executable)


def _use_watcher(monkeypatch, tmp_path):
    """Point the dashboard at a fixture /proc tree and a fresh baseline."""
    import bioaegis.dashboard as dashboard
    from bioaegis.process_watcher import ProcessWatcher

    proc = tmp_path / "proc"
    shutil.copytree(FIXTURE_PROC, proc, symlinks=True)
    watcher = ProcessWatcher(proc_root=proc, baseline_path=tmp_path / "baseline.json")
    watcher.record_baseline()
    _add_process(proc, 800, "/usr/bin/newtool")
    monkeypatch.setattr(dashboard, "_process_watcher", lambda: watcher)
    return watcher


def _http_request(server, method, path, body=None):
    import http.client

    connection = http.client.HTTPConnection("127.0.0.1", server.server_address[1], timeout=5)
    headers = {"Content-Type": "application/x-www-form-urlencoded"} if body is not None else {}
    connection.request(method, path, body=body, headers=headers)
    response = connection.getresponse()
    payload = json.loads(response.read().decode("utf-8"))
    connection.close()
    return response.status, payload


def _install_fixture(monkeypatch, tmp_path):
    """Put the fixture where the status reader looks for it."""
    shutil.copy2(FIXTURE_STATUS, tmp_path / "status.json")
    monkeypatch.setenv("BIOAEGIS_STATE_DIR", str(tmp_path))


def test_status_file_keeps_existing_keys_and_adds_process_block(monkeypatch, tmp_path):
    from bioaegis.status import read_status

    _install_fixture(monkeypatch, tmp_path)
    data = read_status()

    assert data["running"] is True
    assert data["findings"] == 3
    processes = data["processes"]
    assert processes["seen"] == 42
    assert processes["low"] == 3
    assert processes["medium"] == 1
    assert processes["high"] == 0
    assert processes["flagged"][0]["signals"] == ["network-connection", "temp-execution"]
    assert "runs from a temporary directory" in processes["flagged"][0]["reason"]


def test_health_payload_exposes_process_numbers_and_why(monkeypatch, tmp_path):
    from bioaegis.dashboard import health_payload

    _install_fixture(monkeypatch, tmp_path)
    payload = health_payload()

    assert payload["status"] == "protected"
    processes = payload["protection"]["processes"]
    assert processes["seen"] == 42
    assert processes["medium"] == 1
    assert processes["flagged"][0]["reason"] == (
        "This process has a network connection and runs from a temporary directory."
    )


def test_old_status_without_process_block_still_reads(monkeypatch, tmp_path):
    from bioaegis.dashboard import health_payload
    from bioaegis.status import read_status

    monkeypatch.setenv("BIOAEGIS_STATE_DIR", str(tmp_path))
    (tmp_path / "status.json").write_text(
        json.dumps({"running": True, "status": "protected"}),
        encoding="utf-8",
    )

    data = read_status()
    assert data["running"] is True
    assert "processes" not in data
    # The dashboard must not fail when the block is absent.
    assert health_payload()["protection"]["status"] == "protected"


def test_protection_status_includes_process_pass(monkeypatch, tmp_path):
    from bioaegis.process_watcher import ProcessWatcher
    from bioaegis.protection import ProtectionService
    from bioaegis.status import read_status

    monkeypatch.setenv("BIOAEGIS_STATE_DIR", str(tmp_path / "state"))
    service = ProtectionService(roots=(tmp_path,), sweep_interval=60.0, telemetry_interval=60.0)
    fixture = Path(__file__).resolve().parent / "fixtures" / "proc"
    service.process_watcher = ProcessWatcher(
        proc_root=fixture, baseline_path=tmp_path / "baseline.json"
    )
    service._process_cycle()
    service._state(True)

    processes = read_status()["processes"]
    assert processes["seen"] == 7
    assert processes["low"] == 1
    assert processes["medium"] == 2
    assert processes["high"] == 0
    assert processes["baseline_present"] is False
    assert "No process baseline yet" in processes["note"]
    assert processes["flagged"][0]["reason"].endswith(".")


def test_watch_snapshot_and_accept_one(monkeypatch, tmp_path):
    from bioaegis.dashboard import accept_request, watch_snapshot

    watcher = _use_watcher(monkeypatch, tmp_path)
    snapshot = watch_snapshot()
    assert snapshot["baseline"] is True
    assert [item["executable"] for item in snapshot["unseen"]] == ["/usr/bin/newtool"]
    assert snapshot["unseen"][0]["signals"] == ["unseen-process"]
    assert snapshot["unseen"][0]["risky"] is False

    status, payload = accept_request("/usr/bin/newtool", accept_all=False, force=False)
    assert status == 200
    assert payload["accepted"] == ["/usr/bin/newtool"]
    assert payload["count"] == 1
    assert payload["baseline_count"] == len(watcher.load_baseline().executables)
    snapshot = watch_snapshot()
    assert snapshot["unseen"] == []
    assert snapshot["accepted"][-1]["executable"] == "/usr/bin/newtool"
    assert snapshot["accepted"][-1]["mode"] == "normal"
    assert snapshot["accepted_log"].endswith("accepted.log")


def test_accept_endpoint_refuses_risky_program_without_force(monkeypatch, tmp_path):
    from bioaegis.dashboard import accept_request

    watcher = _use_watcher(monkeypatch, tmp_path)
    before = watcher.load_baseline()

    status, payload = accept_request("/tmp/.hidden-dropper", accept_all=False, force=False)
    assert status == 409
    assert payload["ok"] is False
    assert payload["flagged"][0]["pid"] == 4242
    assert {"network-connection", "temp-execution"} <= set(payload["flagged"][0]["signals"])
    assert watcher.load_baseline().executables == before.executables

    status, payload = accept_request("/tmp/.hidden-dropper", accept_all=False, force=True)
    assert status == 200
    assert payload["accepted"] == ["/tmp/.hidden-dropper"]
    assert payload["flagged"][0]["pid"] == 4242


def test_accept_all_endpoint_adds_every_unseen(monkeypatch, tmp_path):
    from bioaegis.dashboard import accept_request

    watcher = _use_watcher(monkeypatch, tmp_path)
    _add_process(watcher.proc_root, 801, "/usr/bin/secondtool", start=9600)

    status, payload = accept_request("", accept_all=True, force=False)
    assert status == 200
    assert set(payload["accepted"]) == {"/usr/bin/newtool", "/usr/bin/secondtool"}
    assert payload["count"] == 2


def test_watch_endpoints_are_routed(monkeypatch, tmp_path):
    import threading
    from http.server import ThreadingHTTPServer

    import bioaegis.dashboard as dashboard

    _use_watcher(monkeypatch, tmp_path)
    server = ThreadingHTTPServer(("127.0.0.1", 0), dashboard._Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        status, snapshot = _http_request(server, "GET", "/api/watch")
        assert status == 200
        assert snapshot["baseline"] is True
        assert [item["executable"] for item in snapshot["unseen"]] == ["/usr/bin/newtool"]

        status, payload = _http_request(
            server, "POST", "/api/watch/accept", "path=%2Fusr%2Fbin%2Fnewtool"
        )
        assert status == 200
        assert payload["accepted"] == ["/usr/bin/newtool"]
        assert payload["count"] == 1

        status, snapshot = _http_request(server, "GET", "/api/watch")
        assert snapshot["unseen"] == []
    finally:
        server.shutdown()
        server.server_close()


def test_revoke_endpoint_is_routed(monkeypatch, tmp_path):
    import threading
    from http.server import ThreadingHTTPServer

    import bioaegis.dashboard as dashboard
    from bioaegis.dashboard import accept_request, watch_snapshot

    watcher = _use_watcher(monkeypatch, tmp_path)
    accept_request("/usr/bin/newtool", accept_all=False, force=False)
    assert watch_snapshot()["unseen"] == []

    server = ThreadingHTTPServer(("127.0.0.1", 0), dashboard._Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        status, payload = _http_request(
            server, "POST", "/api/watch/revoke", "path=%2Fusr%2Fbin%2Fnewtool"
        )
        assert status == 200
        assert payload["revoked"] == "/usr/bin/newtool"
        assert payload["baseline_count"] == len(watcher.load_baseline().executables)
        assert [item["executable"] for item in watch_snapshot()["unseen"]] == ["/usr/bin/newtool"]

        status, payload = _http_request(
            server, "POST", "/api/watch/revoke", "path=%2Fusr%2Fbin%2Fnot-there"
        )
        assert status == 404
        assert payload["ok"] is False
    finally:
        server.shutdown()
        server.server_close()


def test_dashboard_assets_show_process_section():
    import bioaegis.dashboard as dashboard

    static = Path(dashboard.__file__).resolve().parent / "dashboard_static"
    html = (static / "index.html").read_text(encoding="utf-8")
    script = (static / "app.js").read_text(encoding="utf-8")

    for element in (
        "process-seen",
        "process-low",
        "process-medium",
        "process-high",
        "process-note",
        "process-table",
    ):
        assert f'id="{element}"' in html
    assert "processTable(processes.flagged)" in script
    assert "esc(p.reason)" in script
    assert 'id="process-unseen"' in html
    assert 'id="process-accept-all"' in html
    assert "unseenTable" in script
    assert "/api/watch/accept" in script
    assert "local helper is not running" in script
    assert 'id="process-accepted"' in html
    assert 'id="process-log"' in html
    assert "acceptedTable" in script
    assert "/api/watch/revoke" in script
    assert "Confirm remove" in script

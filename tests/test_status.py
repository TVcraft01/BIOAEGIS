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


def test_protection_state_labels_from_one_source():
    from bioaegis.status import protection_state

    assert protection_state(True, "ok") == (
        "protected",
        "OK",
        "Installation integrity check passed.",
    )

    status, label, note = protection_state(True, "manual")
    assert status == "manual"
    assert label == "OK (manual install)"
    assert "official installer" in note

    status, label, note = protection_state(True, "failed", ("modified: bioaegis/x.py",))
    assert status == "degraded"
    assert label == "DEGRADED"
    assert "modified: bioaegis/x.py" in note

    assert protection_state(False, "ok")[0] == "stopped"


def test_status_file_uses_the_same_labels(monkeypatch, tmp_path):
    from bioaegis.protection import ProtectionService
    from bioaegis.status import read_status

    monkeypatch.setenv("BIOAEGIS_STATE_DIR", str(tmp_path / "state"))
    service = ProtectionService(roots=(tmp_path,), sweep_interval=60.0, telemetry_interval=60.0)

    service._tamper_state = "manual"
    service._state(True)
    data = read_status()
    assert data["status"] == "manual"
    assert data["state_label"] == "OK (manual install)"
    assert data["tamper_ok"] is True
    assert "official installer" in data["state_note"]

    service._tamper_state = "failed"
    service._tamper_issues = ("modified: bioaegis/x.py",)
    service._state(True)
    data = read_status()
    assert data["status"] == "degraded"
    assert data["state_label"] == "DEGRADED"
    assert data["tamper_ok"] is False
    assert "modified: bioaegis/x.py" in data["state_note"]


def test_first_run_summary_is_short(monkeypatch, tmp_path):
    from bioaegis.protection import ProtectionService

    monkeypatch.setenv("BIOAEGIS_STATE_DIR", str(tmp_path / "state"))
    service = ProtectionService(roots=(tmp_path,), sweep_interval=60.0, telemetry_interval=60.0)

    lines = service.startup_lines(True)
    assert len(lines) <= 6
    text = "\n".join(lines)
    assert "Watches:" in text
    assert "HIGH confidence" in text
    assert "Never kills a process." in text
    assert "Log:" in text
    assert len(service.startup_lines(False)) == 1


def test_doctor_good_case(monkeypatch, tmp_path, capsys):
    from types import SimpleNamespace

    import bioaegis.__main__ as cli

    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    config = home / ".local" / "share" / "bioaegis" / "config"
    config.mkdir(parents=True)
    config.chmod(0o700)
    (config / "process-baseline.json").write_text("{}", encoding="utf-8")
    (home / "Documents").mkdir()
    unit = home / ".config" / "systemd" / "user"
    unit.mkdir(parents=True)
    (unit / "bioaegis-user.service").write_text("[Unit]\n", encoding="utf-8")
    monkeypatch.setattr(
        cli,
        "clamav_status",
        lambda: SimpleNamespace(available=True, database_present=True, database_age_days=1.0),
    )

    assert cli._doctor_command() == 0
    output = capsys.readouterr().out
    assert "All checks passed." in output
    assert output.count("✓") == 6


def test_doctor_bad_case(monkeypatch, tmp_path, capsys):
    from types import SimpleNamespace

    import bioaegis.__main__ as cli

    home = tmp_path / "empty"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setattr(
        cli,
        "clamav_status",
        lambda: SimpleNamespace(available=False, database_present=False, database_age_days=None),
    )

    assert cli._doctor_command() == 1
    output = capsys.readouterr().out
    assert "check(s) failed." in output
    assert "✗" in output


def test_protection_uses_bioaegis_home_for_manifest(monkeypatch, tmp_path):
    from bioaegis.protection import ProtectionService

    monkeypatch.setenv("BIOAEGIS_HOME", str(tmp_path))
    service = ProtectionService(roots=(tmp_path,), sweep_interval=60.0, telemetry_interval=60.0)
    assert service._install_root == tmp_path.resolve()


def test_doctor_fix_on_fresh_home(monkeypatch, tmp_path, capsys):
    from types import SimpleNamespace

    import bioaegis.__main__ as cli

    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    (home / "Documents").mkdir()
    monkeypatch.setattr(
        cli,
        "clamav_status",
        lambda: SimpleNamespace(available=False, database_present=False, database_age_days=None),
    )

    assert cli._doctor_fix_command() == 1
    output = capsys.readouterr().out
    config = home / ".local" / "share" / "bioaegis" / "config"
    assert config.is_dir()
    assert config.stat().st_mode & 0o777 == 0o700
    assert (config / "process-baseline.json").is_file()
    assert "will do this" in output
    assert "Create the config folder" in output
    assert "Record the process baseline" in output
    assert "sudo apt install clamav" in output
    assert "install.sh" in output
    assert not (home / ".config" / "systemd" / "user" / "bioaegis-user.service").exists()


def test_doctor_fix_noop(monkeypatch, tmp_path, capsys):
    from types import SimpleNamespace

    import bioaegis.__main__ as cli

    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    config = home / ".local" / "share" / "bioaegis" / "config"
    config.mkdir(parents=True)
    config.chmod(0o700)
    baseline = config / "process-baseline.json"
    baseline.write_text('{"marker": true}\n', encoding="utf-8")
    (home / "Documents").mkdir()
    unit = home / ".config" / "systemd" / "user"
    unit.mkdir(parents=True)
    (unit / "bioaegis-user.service").write_text("[Unit]\n", encoding="utf-8")
    monkeypatch.setattr(
        cli,
        "clamav_status",
        lambda: SimpleNamespace(available=True, database_present=True, database_age_days=1.0),
    )

    assert cli._doctor_fix_command() == 0
    output = capsys.readouterr().out
    assert "Nothing to fix." in output
    assert "All checks passed." in output
    assert baseline.read_text(encoding="utf-8") == '{"marker": true}\n'
    assert config.stat().st_mode & 0o777 == 0o700


def test_doctor_fix_closes_an_open_config_folder(monkeypatch, tmp_path, capsys):
    from types import SimpleNamespace

    import bioaegis.__main__ as cli

    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    config = home / ".local" / "share" / "bioaegis" / "config"
    config.mkdir(parents=True)
    config.chmod(0o755)
    (config / "process-baseline.json").write_text("{}\n", encoding="utf-8")
    (home / "Documents").mkdir()
    unit = home / ".config" / "systemd" / "user"
    unit.mkdir(parents=True)
    (unit / "bioaegis-user.service").write_text("[Unit]\n", encoding="utf-8")
    monkeypatch.setattr(
        cli,
        "clamav_status",
        lambda: SimpleNamespace(available=True, database_present=True, database_age_days=1.0),
    )

    assert cli._doctor_fix_command() == 0
    output = capsys.readouterr().out
    assert "Set the config folder" in output
    assert config.stat().st_mode & 0o777 == 0o700


def test_doctor_fix_refuses_clamav_and_unit(monkeypatch, tmp_path, capsys):
    from types import SimpleNamespace

    import bioaegis.__main__ as cli

    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    (home / "Documents").mkdir()
    monkeypatch.setattr(
        cli,
        "clamav_status",
        lambda: SimpleNamespace(available=False, database_present=False, database_age_days=None),
    )

    assert cli._doctor_fix_command() == 1
    output = capsys.readouterr().out
    assert "sudo apt install clamav && sudo freshclam" in output
    assert (
        "curl -fsSL https://raw.githubusercontent.com/TVcraft01/BIOAEGIS/main/install.sh | bash"
        in output
    )
    assert not (home / ".config" / "systemd" / "user" / "bioaegis-user.service").exists()


def test_doctor_fix_error_returns_2(monkeypatch, tmp_path, capsys):
    from types import SimpleNamespace

    import bioaegis.__main__ as cli

    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    config = home / ".local" / "share" / "bioaegis" / "config"
    config.parent.mkdir(parents=True)
    config.write_text("not a folder", encoding="utf-8")
    monkeypatch.setattr(
        cli,
        "clamav_status",
        lambda: SimpleNamespace(available=False, database_present=False, database_age_days=None),
    )

    assert cli._doctor_fix_command() == 2
    assert "ERROR:" in capsys.readouterr().out


def test_doctor_without_fix_changes_nothing(monkeypatch, tmp_path):
    from types import SimpleNamespace

    import bioaegis.__main__ as cli

    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    (home / "Documents").mkdir()
    monkeypatch.setattr(
        cli,
        "clamav_status",
        lambda: SimpleNamespace(available=False, database_present=False, database_age_days=None),
    )

    assert cli._doctor_command() == 1
    assert not (home / ".local" / "share" / "bioaegis" / "config").exists()


def test_scan_exit_codes(tmp_path):
    from bioaegis.__main__ import _scan_command

    normal = tmp_path / "hello.txt"
    normal.write_text("hello\n", encoding="utf-8")
    assert _scan_command(str(normal), False, False) == 0

    eicar = tmp_path / "eicar.com.txt"
    eicar.write_text(
        "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*",
        encoding="utf-8",
    )
    assert _scan_command(str(eicar), False, False) == 1

    assert _scan_command(str(tmp_path / "missing"), False, False) == 2


def test_revoke_endpoint_accepts_a_reason(monkeypatch, tmp_path):
    import threading
    from http.server import ThreadingHTTPServer

    import bioaegis.dashboard as dashboard
    from bioaegis.dashboard import accept_request
    from bioaegis.process_watcher import read_accept_log

    watcher = _use_watcher(monkeypatch, tmp_path)
    accept_request("/usr/bin/newtool", accept_all=False, force=False)

    server = ThreadingHTTPServer(("127.0.0.1", 0), dashboard._Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        status, payload = _http_request(
            server,
            "POST",
            "/api/watch/revoke",
            "path=%2Fusr%2Fbin%2Fnewtool&reason=wrong+choice",
        )
        assert status == 200
        assert payload["revoked"] == "/usr/bin/newtool"
    finally:
        server.shutdown()
        server.server_close()

    entries, corrupt = read_accept_log(watcher.accepted_log_path)
    assert corrupt == 0
    assert entries[-1].mode == "revoked"
    assert entries[-1].reason == "wrong choice"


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
    assert "state_label" in script
    assert "state_note" in script
    assert "data-reason" in script
    assert 'maxlength="200"' in script
    assert "renderAccepted" in script

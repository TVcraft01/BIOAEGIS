import json
import shutil
from pathlib import Path

FIXTURE_STATUS = Path(__file__).resolve().parent / "fixtures" / "status.json"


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

import shutil
from pathlib import Path

FIXTURE = Path(__file__).resolve().parent / "fixtures" / "proc"


def _stat_line(pid: int, name: str, ppid: int, start: int) -> str:
    return (
        f"{pid} ({name}) S {ppid} {pid} {pid} 0 -1 4194560 100 0 0 0 0 0 0 0 20 0 1 0 "
        f"{start} 1000000 100 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n"
    )


def test_process_watcher_flags_two_signals_and_ignores_normal_processes(tmp_path):
    from bioaegis.process_watcher import ProcessWatcher

    watcher = ProcessWatcher(proc_root=FIXTURE, baseline_path=tmp_path / "baseline.json")
    findings = {item.pid: item for item in watcher.scan()}

    # Only the processes with a signal appear. The normal ones are quiet.
    assert set(findings) == {300, 4242, 600}

    flagged = findings[4242]
    assert flagged.executable == "/tmp/.hidden-dropper"
    assert flagged.signals == frozenset({"temp-execution", "network-connection"})
    assert flagged.confidence == "MEDIUM"
    assert "runs from a temporary directory" in flagged.reason
    assert flagged.reason.endswith(".")

    deleted = findings[600]
    assert deleted.signals == frozenset({"deleted-executable", "startup-write"})
    assert deleted.confidence == "MEDIUM"

    # One signal alone is only a low-confidence note.
    assert findings[300].signals == frozenset({"network-connection"})
    assert findings[300].confidence == "LOW"


def test_baseline_is_saved_and_a_new_process_is_only_one_signal(tmp_path):
    from bioaegis.process_watcher import ProcessWatcher

    proc = tmp_path / "proc"
    shutil.copytree(FIXTURE, proc, symlinks=True)
    baseline_path = tmp_path / "baseline.json"
    watcher = ProcessWatcher(proc_root=proc, baseline_path=baseline_path)

    baseline = watcher.record_baseline()
    assert "/usr/bin/bash" in baseline.executables
    assert ("/usr/bin/bash", "/tmp/.hidden-dropper") in baseline.pairs
    assert baseline_path.is_file()

    new = proc / "800"
    new.mkdir()
    (new / "status").write_text(
        "Name:\tnewtool\nState:\tS (sleeping)\nPid:\t800\nPPid:\t200\n"
        "Uid:\t1000\t1000\t1000\t1000\n",
        encoding="utf-8",
    )
    (new / "stat").write_text(_stat_line(800, "newtool", 200, 9500), encoding="utf-8")
    (new / "exe").symlink_to("/usr/bin/newtool")

    fresh = ProcessWatcher(proc_root=proc, baseline_path=baseline_path)
    loaded = fresh.load_baseline()
    assert loaded is not None
    assert loaded.executables == baseline.executables

    findings = {item.pid: item for item in fresh.scan()}
    assert findings[800].signals == frozenset({"unseen-process"})
    assert findings[800].confidence == "LOW"

    # Behaviour still counts after a baseline exists.
    assert findings[4242].signals == frozenset({"temp-execution", "network-connection"})
    assert findings[4242].confidence == "MEDIUM"
    assert 200 not in findings and 650 not in findings


def test_read_only_startup_fd_is_not_a_write(tmp_path):
    from bioaegis.process_watcher import ProcessWatcher

    watcher = ProcessWatcher(proc_root=FIXTURE, baseline_path=tmp_path / "baseline.json")
    facts = {item.pid: item for item in watcher.collect()}

    assert facts[600].startup_write is True
    assert facts[650].startup_write is False


def test_process_summary_counts_and_missing_baseline_note(tmp_path):
    from bioaegis.process_watcher import ProcessWatcher, summarize

    watcher = ProcessWatcher(proc_root=FIXTURE, baseline_path=tmp_path / "baseline.json")
    facts = watcher.collect()
    findings = watcher.evaluate(facts, None)
    summary = summarize(facts, findings, None, watcher.baseline_path)

    assert summary["seen"] == 7
    assert summary["low"] == 1
    assert summary["medium"] == 2
    assert summary["high"] == 0
    assert summary["baseline_present"] is False
    assert "No process baseline yet" in summary["note"]
    assert summary["flagged"][0]["reason"].endswith(".")


def test_broken_baseline_is_ignored(tmp_path):
    from bioaegis.process_watcher import ProcessWatcher

    baseline_path = tmp_path / "baseline.json"
    baseline_path.write_text("{not json", encoding="utf-8")
    watcher = ProcessWatcher(proc_root=FIXTURE, baseline_path=baseline_path)

    assert watcher.load_baseline() is None
    assert len(watcher.scan()) == 3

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


def _add_process(proc, pid, executable, ppid=200, start=9500, socket_inode=None):
    directory = proc / str(pid)
    directory.mkdir()
    (directory / "status").write_text(
        f"Name:\ttool\nState:\tS (sleeping)\nPid:\t{pid}\nPPid:\t{ppid}\n"
        "Uid:\t1000\t1000\t1000\t1000\n",
        encoding="utf-8",
    )
    (directory / "stat").write_text(_stat_line(pid, "tool", ppid, start), encoding="utf-8")
    (directory / "exe").symlink_to(executable)
    if socket_inode is not None:
        (directory / "fd").mkdir()
        (directory / "fd" / "3").symlink_to(f"socket:[{socket_inode}]")


def test_review_lists_unseen_processes_with_signals(tmp_path):
    from bioaegis.process_watcher import ProcessWatcher

    proc = tmp_path / "proc"
    shutil.copytree(FIXTURE, proc, symlinks=True)
    watcher = ProcessWatcher(proc_root=proc, baseline_path=tmp_path / "baseline.json")
    watcher.record_baseline()
    _add_process(proc, 800, "/usr/bin/newtool")
    _add_process(proc, 900, "/tmp/.new-dropper", socket_inode="30001")

    unseen = {item.pid: item for item in watcher.review()}
    assert set(unseen) == {800, 900}
    assert unseen[800].signals == frozenset({"unseen-process"})
    assert unseen[800].parent_pid == 200
    assert {"unseen-process", "temp-execution", "network-connection"} <= unseen[900].signals


def test_accept_one_path_adds_it_and_its_parent_pair(tmp_path):
    from bioaegis.process_watcher import ProcessWatcher

    proc = tmp_path / "proc"
    shutil.copytree(FIXTURE, proc, symlinks=True)
    watcher = ProcessWatcher(proc_root=proc, baseline_path=tmp_path / "baseline.json")
    watcher.record_baseline()
    _add_process(proc, 800, "/usr/bin/newtool")

    result = watcher.accept(["/usr/bin/newtool"])
    assert result.accepted == ("/usr/bin/newtool",)
    assert result.flagged == ()
    assert result.baseline is not None

    loaded = watcher.load_baseline()
    assert loaded is not None
    assert "/usr/bin/newtool" in loaded.executables
    assert ("/usr/bin/bash", "/usr/bin/newtool") in loaded.pairs
    assert watcher.review() == []


def test_accept_all_records_every_unseen_executable(tmp_path):
    from bioaegis.process_watcher import ProcessWatcher

    proc = tmp_path / "proc"
    shutil.copytree(FIXTURE, proc, symlinks=True)
    watcher = ProcessWatcher(proc_root=proc, baseline_path=tmp_path / "baseline.json")
    watcher.record_baseline()
    _add_process(proc, 800, "/usr/bin/newtool")
    _add_process(proc, 801, "/usr/bin/secondtool", start=9600)

    paths = [item.executable for item in watcher.review()]
    result = watcher.accept(paths)

    assert set(result.accepted) == {"/usr/bin/newtool", "/usr/bin/secondtool"}
    assert watcher.review() == []


def test_accept_refuses_two_signals_without_force(tmp_path):
    from bioaegis.process_watcher import ProcessWatcher

    proc = tmp_path / "proc"
    shutil.copytree(FIXTURE, proc, symlinks=True)
    watcher = ProcessWatcher(proc_root=proc, baseline_path=tmp_path / "baseline.json")
    watcher.record_baseline()
    before = watcher.load_baseline()
    _add_process(proc, 900, "/tmp/.new-dropper", socket_inode="30001")

    refused = watcher.accept(["/tmp/.new-dropper"])
    assert refused.accepted == ()
    assert refused.baseline is None
    assert [item.pid for item in refused.flagged] == [900]
    assert watcher.load_baseline().executables == before.executables

    forced = watcher.accept(["/tmp/.new-dropper"], force=True)
    assert forced.accepted == ("/tmp/.new-dropper",)
    assert forced.baseline is not None
    assert "/tmp/.new-dropper" in watcher.load_baseline().executables
    assert [item.pid for item in forced.flagged] == [900]


def test_accept_with_corrupt_baseline_starts_fresh(tmp_path):
    from bioaegis.process_watcher import ProcessWatcher

    proc = tmp_path / "proc"
    shutil.copytree(FIXTURE, proc, symlinks=True)
    baseline_path = tmp_path / "baseline.json"
    baseline_path.write_text("{not json", encoding="utf-8")
    watcher = ProcessWatcher(proc_root=proc, baseline_path=baseline_path)

    assert watcher.review() == []
    result = watcher.accept(["/usr/bin/git"])
    assert result.accepted == ("/usr/bin/git",)

    loaded = watcher.load_baseline()
    assert loaded is not None
    assert "/usr/bin/git" in loaded.executables


def test_accept_writes_a_log_line(tmp_path):
    from datetime import datetime

    from bioaegis.process_watcher import ProcessWatcher, read_accept_log

    proc = tmp_path / "proc"
    shutil.copytree(FIXTURE, proc, symlinks=True)
    watcher = ProcessWatcher(proc_root=proc, baseline_path=tmp_path / "baseline.json")
    watcher.record_baseline()
    _add_process(proc, 800, "/usr/bin/newtool")

    watcher.accept(["/usr/bin/newtool"])

    fields = watcher.accepted_log_path.read_text(encoding="utf-8").rstrip("\n").split("\t")
    assert len(fields) == 4
    assert fields[1] == "/usr/bin/newtool"
    assert fields[2] == "normal"
    assert fields[3] == "unseen-process"

    entries, corrupt = read_accept_log(watcher.accepted_log_path)
    assert corrupt == 0
    assert len(entries) == 1
    assert datetime.fromisoformat(entries[0].timestamp).utcoffset() is not None


def test_forced_accept_is_marked_in_the_log(tmp_path):
    from bioaegis.process_watcher import ProcessWatcher, read_accept_log

    proc = tmp_path / "proc"
    shutil.copytree(FIXTURE, proc, symlinks=True)
    watcher = ProcessWatcher(proc_root=proc, baseline_path=tmp_path / "baseline.json")
    watcher.record_baseline()
    _add_process(proc, 900, "/tmp/.new-dropper", socket_inode="30001")

    watcher.accept(["/tmp/.new-dropper"], force=True)

    entries, _ = read_accept_log(watcher.accepted_log_path)
    assert entries[-1].mode == "forced"
    assert {"unseen-process", "temp-execution", "network-connection"} <= set(entries[-1].signals)


def test_revoke_removes_path_and_parent_pairs(tmp_path):
    from bioaegis.process_watcher import ProcessWatcher

    proc = tmp_path / "proc"
    shutil.copytree(FIXTURE, proc, symlinks=True)
    watcher = ProcessWatcher(proc_root=proc, baseline_path=tmp_path / "baseline.json")
    watcher.record_baseline()
    _add_process(proc, 800, "/usr/bin/newtool")
    watcher.accept(["/usr/bin/newtool"])
    assert ("/usr/bin/bash", "/usr/bin/newtool") in watcher.load_baseline().pairs

    result = watcher.revoke("/usr/bin/newtool")
    assert result.revoked == "/usr/bin/newtool"
    assert result.baseline is not None

    loaded = watcher.load_baseline()
    assert "/usr/bin/newtool" not in loaded.executables
    assert ("/usr/bin/bash", "/usr/bin/newtool") not in loaded.pairs

    unseen = {item.pid: item for item in watcher.review()}
    assert 800 in unseen
    assert "unseen-process" in unseen[800].signals


def test_revoke_missing_path_changes_nothing(tmp_path):
    from bioaegis.process_watcher import ProcessWatcher

    proc = tmp_path / "proc"
    shutil.copytree(FIXTURE, proc, symlinks=True)
    watcher = ProcessWatcher(proc_root=proc, baseline_path=tmp_path / "baseline.json")
    watcher.record_baseline()
    before = watcher.load_baseline()

    result = watcher.revoke("/usr/bin/not-there")
    assert result.revoked is None
    assert result.baseline is None
    assert watcher.load_baseline().executables == before.executables
    assert not watcher.accepted_log_path.exists()


def test_revoke_writes_a_log_line_with_reason(tmp_path):
    from bioaegis.process_watcher import ProcessWatcher, read_accept_log

    proc = tmp_path / "proc"
    shutil.copytree(FIXTURE, proc, symlinks=True)
    watcher = ProcessWatcher(proc_root=proc, baseline_path=tmp_path / "baseline.json")
    watcher.record_baseline()
    _add_process(proc, 800, "/usr/bin/newtool")
    watcher.accept(["/usr/bin/newtool"])

    watcher.revoke("/usr/bin/newtool", reason="wrong choice")

    entries, corrupt = read_accept_log(watcher.accepted_log_path)
    assert corrupt == 0
    assert [entry.mode for entry in entries] == ["normal", "revoked"]
    assert entries[-1].executable == "/usr/bin/newtool"
    assert entries[-1].reason == "wrong choice"
    assert entries[-1].signals == ()


def test_revoke_without_reason_writes_four_fields(tmp_path):
    from bioaegis.process_watcher import ProcessWatcher

    proc = tmp_path / "proc"
    shutil.copytree(FIXTURE, proc, symlinks=True)
    watcher = ProcessWatcher(proc_root=proc, baseline_path=tmp_path / "baseline.json")
    watcher.record_baseline()
    _add_process(proc, 800, "/usr/bin/newtool")
    watcher.accept(["/usr/bin/newtool"])
    watcher.revoke("/usr/bin/newtool")

    fields = watcher.accepted_log_path.read_text(encoding="utf-8").splitlines()[-1].split("\t")
    assert len(fields) == 4
    assert fields[1] == "/usr/bin/newtool"
    assert fields[2] == "revoked"


def test_revoke_reason_is_capped_and_one_line(tmp_path):
    from bioaegis.process_watcher import ProcessWatcher, read_accept_log

    proc = tmp_path / "proc"
    shutil.copytree(FIXTURE, proc, symlinks=True)
    watcher = ProcessWatcher(proc_root=proc, baseline_path=tmp_path / "baseline.json")
    watcher.record_baseline()
    _add_process(proc, 800, "/usr/bin/newtool")
    watcher.accept(["/usr/bin/newtool"])
    watcher.revoke("/usr/bin/newtool", reason="x" * 300 + "\nsecond line")

    entries, corrupt = read_accept_log(watcher.accepted_log_path)
    assert corrupt == 0
    assert entries[-1].reason == "x" * 200
    assert "\n" not in entries[-1].reason


def test_corrupt_log_line_is_skipped(tmp_path):
    from bioaegis.process_watcher import read_accept_log

    log = tmp_path / "accepted.log"
    log.write_text(
        "2026-12-09T21:30:00+00:00\t/usr/bin/git\tnormal\t-\n"
        "this line is broken\n"
        "2026-12-09T21:31:00+00:00\t/usr/bin/git\tmaybe\t-\n",
        encoding="utf-8",
    )

    entries, corrupt = read_accept_log(log)
    assert len(entries) == 1
    assert entries[0].executable == "/usr/bin/git"
    assert corrupt == 2
    assert read_accept_log(tmp_path / "missing.log") == ([], 0)


def test_accept_log_is_capped(tmp_path):
    from bioaegis.process_watcher import MAX_ACCEPT_LOG_LINES, append_accept_log

    log = tmp_path / "accepted.log"
    lines = [
        f"2026-12-09T21:30:00+00:00\t/usr/bin/tool{index}\tnormal\t-"
        for index in range(MAX_ACCEPT_LOG_LINES + 5)
    ]
    append_accept_log(log, lines)

    content = log.read_text(encoding="utf-8").splitlines()
    assert len(content) == MAX_ACCEPT_LOG_LINES
    assert "\t/usr/bin/tool5\t" in content[0]
    assert "\t/usr/bin/tool1004\t" in content[-1]
    assert "\t/usr/bin/tool4\t" not in "\n".join(content)


def test_accepted_view_prints_table_and_warns(tmp_path, capsys):
    from bioaegis.__main__ import _watch_accepted
    from bioaegis.process_watcher import ProcessWatcher

    log = tmp_path / "accepted.log"
    log.write_text(
        "2026-12-09T21:30:00+00:00\t/usr/bin/git\tnormal\tunseen-process\n"
        "broken line\n",
        encoding="utf-8",
    )
    watcher = ProcessWatcher(proc_root=FIXTURE, baseline_path=tmp_path / "baseline.json")

    assert _watch_accepted(watcher) == 0
    output = capsys.readouterr().out
    assert "Warning: skipped 1 corrupt line(s)" in output
    assert "TIME" in output
    assert "/usr/bin/git" in output
    assert "normal" in output


def test_accepted_view_says_nothing_accepted(tmp_path, capsys):
    from bioaegis.__main__ import _watch_accepted
    from bioaegis.process_watcher import ProcessWatcher

    watcher = ProcessWatcher(proc_root=FIXTURE, baseline_path=tmp_path / "baseline.json")
    assert _watch_accepted(watcher) == 0
    assert "Nothing accepted yet." in capsys.readouterr().out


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

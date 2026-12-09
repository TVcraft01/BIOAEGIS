"""Tests for moving user data out of the old install folder."""

from pathlib import Path

from bioaegis.migrate import migrate_data


def _old_install(root: Path) -> Path:
    (root / "quarantine").mkdir(parents=True)
    (root / "quarantine" / "keep.txt").write_text("keep\n", encoding="utf-8")
    (root / "state").mkdir()
    (root / "state" / "status.json").write_text("{}\n", encoding="utf-8")
    (root / ".integrity-manifest.json").write_text("{}\n", encoding="utf-8")
    (root / "bioaegis").mkdir()
    (root / "bioaegis" / "old.py").write_text("old\n", encoding="utf-8")
    return root


def test_migration_moves_data_and_config(tmp_path):
    old = _old_install(tmp_path / "old")
    old_config = tmp_path / "old-config"
    (old_config / "sub").mkdir(parents=True)
    (old_config / "process-baseline.json").write_text("{}\n", encoding="utf-8")
    (old_config / "sub" / "accepted.log").write_text("line\n", encoding="utf-8")
    data = tmp_path / "data"

    result = migrate_data(old, data, old_config)

    assert (data / "quarantine" / "keep.txt").read_text(encoding="utf-8") == "keep\n"
    assert (data / "state" / "status.json").is_file()
    assert (data / ".integrity-manifest.json").is_file()
    assert (data / "config" / "process-baseline.json").is_file()
    assert (data / "config" / "sub" / "accepted.log").is_file()
    assert not (old / "quarantine").exists()
    assert not old_config.exists()
    assert "quarantine" in result.moved
    assert "config/process-baseline.json" in result.moved
    assert result.failed == ()


def test_already_migrated_is_a_noop(tmp_path):
    data = tmp_path / "data"
    (data / "config").mkdir(parents=True)
    (data / "quarantine").mkdir()
    (data / "quarantine" / "keep.txt").write_text("keep\n", encoding="utf-8")
    before = sorted(str(path.relative_to(data)) for path in data.rglob("*"))

    result = migrate_data(data, data, tmp_path / "missing-config")

    assert result.moved == ()
    assert result.failed == ()
    assert result.already is True
    after = sorted(str(path.relative_to(data)) for path in data.rglob("*"))
    assert before == after


def test_failed_move_keeps_the_old_copy(monkeypatch, tmp_path):
    old = _old_install(tmp_path / "old")
    data = tmp_path / "data"

    def fail(*_args, **_kwargs):
        raise OSError("disk is full")

    monkeypatch.setattr("bioaegis.migrate.shutil.move", fail)

    result = migrate_data(old, data, None)

    assert "quarantine" in result.failed
    assert (old / "quarantine" / "keep.txt").read_text(encoding="utf-8") == "keep\n"
    assert "Could not move" in result.summary(data)


def test_ensure_layout_moves_the_old_config(monkeypatch, tmp_path):
    from bioaegis.migrate import ensure_layout

    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    old = home / ".config" / "bioaegis"
    old.mkdir(parents=True)
    (old / "process-baseline.json").write_text("{}\n", encoding="utf-8")

    result = ensure_layout()

    assert "config/process-baseline.json" in result.moved
    assert (home / ".local" / "share" / "bioaegis" / "config" / "process-baseline.json").is_file()
    assert not old.exists()

"""Tests for a signature that is cut across neighbouring part files."""

from __future__ import annotations

from pathlib import Path

from bioaegis import host_scanner
from bioaegis.host_scanner import EICAR_TEST_SIGNATURE, HostScanner


def write_parts(folder: Path, names: list[str], data: bytes) -> list[Path]:
    """Cut data into equal pieces and write one piece per name."""
    size = len(data) // len(names)
    pieces = [data[index * size:(index + 1) * size] for index in range(len(names) - 1)]
    pieces.append(data[(len(names) - 1) * size:])
    paths = []
    for name, piece in zip(names, pieces):
        path = folder / name
        path.write_bytes(piece)
        paths.append(path)
    return paths


def split_findings(folder: Path):
    return [
        item for item in HostScanner().scan(folder)
        if "split-signature" in item.behaviors
    ]


def test_split_eicar_with_part_numbers_is_found(tmp_path):
    paths = write_parts(tmp_path, ["virus.part1", "virus.part2"], EICAR_TEST_SIGNATURE)

    findings = split_findings(tmp_path)

    assert len(findings) == 1
    assert findings[0].score >= 80
    evidence = " ".join(findings[0].evidence)
    assert str(paths[0]) in evidence and str(paths[1]) in evidence


def test_split_eicar_with_numeric_suffix_is_found(tmp_path):
    write_parts(tmp_path, ["virus.001", "virus.002"], EICAR_TEST_SIGNATURE)

    assert len(split_findings(tmp_path)) == 1


def test_split_eicar_with_1of2_names_is_found(tmp_path):
    write_parts(tmp_path, ["virus.1of2", "virus.2of2"], EICAR_TEST_SIGNATURE)

    assert len(split_findings(tmp_path)) == 1


def test_split_eicar_with_letter_suffix_is_found(tmp_path):
    write_parts(tmp_path, ["virus.aa", "virus.ab"], EICAR_TEST_SIGNATURE)

    assert len(split_findings(tmp_path)) == 1


def test_three_parts_are_joined_in_order(tmp_path):
    write_parts(tmp_path, ["virus.001", "virus.002", "virus.003"], EICAR_TEST_SIGNATURE)

    findings = split_findings(tmp_path)

    assert len(findings) == 1
    assert "virus.003" in " ".join(findings[0].evidence)


def test_two_halves_of_a_binary_blob_stay_quiet(tmp_path):
    blob = bytes(range(64))
    write_parts(tmp_path, ["thing.001", "thing.002"], blob)

    assert HostScanner().scan(tmp_path) == []


def test_two_parts_of_a_text_file_stay_quiet(tmp_path):
    text = b"The quick brown fox jumps over the lazy dog, twice over.\n" * 2
    write_parts(tmp_path, ["notes.part1", "notes.part2"], text)

    assert HostScanner().scan(tmp_path) == []


def test_files_without_part_names_are_not_joined(tmp_path):
    write_parts(tmp_path, ["alpha.txt", "beta.txt"], EICAR_TEST_SIGNATURE)

    assert split_findings(tmp_path) == []


def test_same_stem_but_no_part_marker_is_not_joined(tmp_path):
    write_parts(tmp_path, ["thing.txt", "thing.bin"], EICAR_TEST_SIGNATURE)

    assert split_findings(tmp_path) == []


def test_a_large_part_is_not_read_for_joining(tmp_path):
    big = EICAR_TEST_SIGNATURE + b"x" * host_scanner.MAX_SPLIT_PART_BYTES
    (tmp_path / "virus.001").write_bytes(big)
    (tmp_path / "virus.002").write_bytes(b"tail")

    assert split_findings(tmp_path) == []


def test_the_join_cap_is_enforced(tmp_path, monkeypatch):
    monkeypatch.setattr(host_scanner, "MAX_SPLIT_JOIN_BYTES", 10)
    write_parts(tmp_path, ["virus.001", "virus.002"], EICAR_TEST_SIGNATURE)

    assert split_findings(tmp_path) == []


def test_a_split_signature_is_reported_with_both_files(tmp_path):
    paths = write_parts(tmp_path, ["virus.001", "virus.002"], EICAR_TEST_SIGNATURE)

    findings = split_findings(tmp_path)

    assert findings[0].path == paths[0]
    assert "eicar-test-signature" in findings[0].behaviors

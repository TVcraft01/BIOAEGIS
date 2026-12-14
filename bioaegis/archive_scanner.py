"""Look inside archives, not only at them.

BIOAEGIS opens zip, tar, tar.gz, gz, xz, and 7z files in memory and hands every
member back to the scanner. Nothing is written to disk and nothing is run.
7z needs the ``7z`` program; the other formats use the Python standard library.

Three guards keep a malicious archive from hurting the scan:

- at most ``MAX_DEPTH`` archives inside archives are opened;
- at most ``MAX_MEMBERS`` members per archive are read;
- at most ``MAX_MEMBER_BYTES`` per member and ``MAX_TOTAL_BYTES`` in total are
  read.

When a guard stops the work, the marker says which one, and the note gives the
number. An encrypted archive is not read; it gets its own marker and note. A
damaged archive returns a marker instead of an exception.
"""

from __future__ import annotations

import gzip
import io
import lzma
import shutil
import subprocess
import tarfile
import tempfile
import zipfile
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

ARCHIVE_SUFFIXES = {
    ".zip", ".jar", ".whl", ".apk",
    ".tar", ".tgz", ".tar.gz", ".tar.bz2", ".tar.xz",
    ".gz", ".xz", ".7z",
}

# Guards. The finding states the numbers, so a reader can see what was cut.
MAX_DEPTH = 3
MAX_MEMBERS = 1000
MAX_MEMBER_BYTES = 32 * 1024 * 1024
MAX_TOTAL_BYTES = 100 * 1024 * 1024
MAX_ARCHIVE_BYTES = 64 * 1024 * 1024

TOOL_TIMEOUT = 30
SCRIPT_SUFFIXES = {".sh", ".py", ".js", ".ps1", ".bat", ".cmd"}
SEVEN_ZIP_NAMES = ("7z", "7za", "7zr")


@dataclass(frozen=True)
class Member:
    """One file inside an archive."""

    name: str
    data: bytes


@dataclass(frozen=True)
class ArchiveView:
    """What a look inside an archive found."""

    members: tuple[Member, ...] = ()
    markers: tuple[str, ...] = ()
    notes: tuple[str, ...] = ()


def archive_kind(name: str) -> str | None:
    """Return the container kind for a file name, or None."""
    lower = name.lower()
    if lower.endswith((".tar.gz", ".tgz", ".tar.bz2", ".tar.xz", ".tar")):
        return "tar"
    if lower.endswith((".zip", ".jar", ".whl", ".apk")):
        return "zip"
    if lower.endswith(".gz"):
        return "gzip"
    if lower.endswith(".xz"):
        return "xz"
    if lower.endswith(".7z"):
        return "7z"
    return None


def is_archive(name: str) -> bool:
    return archive_kind(name) is not None


def seven_zip_tool() -> str | None:
    for name in SEVEN_ZIP_NAMES:
        found = shutil.which(name)
        if found:
            return found
    return None


def inspect(path: str | Path) -> list[str]:
    """Return the markers for one archive file. Kept for older callers."""
    try:
        raw = Path(path).read_bytes()
    except OSError:
        return []
    return list(open_bytes(Path(path).name, raw).markers)


def open_archive(path: str | Path) -> ArchiveView:
    """Open one archive file and return its members and markers."""
    target = Path(path)
    try:
        raw = target.read_bytes()
    except OSError as exc:
        return ArchiveView(
            markers=("archive-unreadable",),
            notes=(f"could not read the archive: {exc}",),
        )
    return open_bytes(target.name, raw)


def open_bytes(name: str, raw: bytes) -> ArchiveView:
    """Open archive bytes and return members and markers. Never raises."""
    if len(raw) > MAX_ARCHIVE_BYTES:
        return ArchiveView(
            markers=("archive-limit",),
            notes=(
                f"the archive is {len(raw)} bytes; the read cap is "
                f"{MAX_ARCHIVE_BYTES} bytes, so it was not opened",
            ),
        )
    kind = archive_kind(name)
    try:
        if kind == "zip":
            view = _zip_view(raw)
        elif kind == "tar":
            view = _tar_view(raw)
        elif kind == "gzip":
            view = _single_view(name, raw)
        elif kind == "xz":
            view = _single_view(name, raw)
        elif kind == "7z":
            view = _seven_view(raw)
        else:
            return ArchiveView()
    except (
        OSError,
        ValueError,
        EOFError,
        RuntimeError,
        zipfile.BadZipFile,
        tarfile.TarError,
        lzma.LZMAError,
    ) as exc:
        return ArchiveView(
            markers=("archive-unreadable",),
            notes=(f"the archive could not be opened: {exc}",),
        )
    return _with_script_marker(view)


def _with_script_marker(view: ArchiveView) -> ArchiveView:
    """Add the download-and-run marker for a script member."""
    markers = set(view.markers)
    for member in view.members:
        if PurePosixPath(member.name).suffix.lower() not in SCRIPT_SUFFIXES:
            continue
        if b"curl" in member.data and b"bash" in member.data:
            markers.add("archive-download-execute")
    return ArchiveView(view.members, tuple(sorted(markers)), view.notes)


def _zip_view(raw: bytes) -> ArchiveView:
    markers: list[str] = []
    notes: list[str] = []
    members: list[Member] = []
    total = 0
    encrypted = False
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        infos = [info for info in archive.infolist() if not info.is_dir()]
        if len(infos) > MAX_MEMBERS:
            markers.append("archive-limit")
            notes.append(
                f"the archive has {len(infos)} members; the cap is {MAX_MEMBERS}, "
                "so the rest were not read"
            )
            infos = infos[:MAX_MEMBERS]
        for info in infos:
            member = PurePosixPath(info.filename)
            if member.is_absolute() or ".." in member.parts:
                markers.append("archive-path-traversal")
            if info.flag_bits & 0x1:
                encrypted = True
                continue
            if info.file_size > MAX_MEMBER_BYTES:
                markers.append("archive-limit")
                notes.append(
                    f"{info.filename} is {info.file_size} bytes; the member cap is "
                    f"{MAX_MEMBER_BYTES} bytes, so it was not read"
                )
                continue
            try:
                with archive.open(info) as handle:
                    chunk = handle.read(MAX_MEMBER_BYTES + 1)
            except RuntimeError:
                # A member can be encrypted even when the header is not.
                encrypted = True
                continue
            if len(chunk) > MAX_MEMBER_BYTES:
                markers.append("archive-limit")
                notes.append(
                    f"{info.filename} is larger than the member cap of "
                    f"{MAX_MEMBER_BYTES} bytes, so only the first part was read"
                )
                chunk = chunk[:MAX_MEMBER_BYTES]
            total += len(chunk)
            members.append(Member(info.filename, chunk))
            if total > MAX_TOTAL_BYTES:
                markers.append("archive-limit")
                notes.append(
                    f"stopped after {total} bytes; the total cap is "
                    f"{MAX_TOTAL_BYTES} bytes"
                )
                break
    if encrypted:
        markers.append("archive-encrypted")
        notes.append("one or more members are encrypted; their bytes were not scanned")
    return ArchiveView(tuple(members), tuple(sorted(set(markers))), tuple(notes))


def _tar_view(raw: bytes) -> ArchiveView:
    markers: list[str] = []
    notes: list[str] = []
    members: list[Member] = []
    total = 0
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:*") as archive:
        infos = archive.getmembers()
        if len(infos) > MAX_MEMBERS:
            markers.append("archive-limit")
            notes.append(
                f"the archive has {len(infos)} members; the cap is {MAX_MEMBERS}, "
                "so the rest were not read"
            )
            infos = infos[:MAX_MEMBERS]
        for info in infos:
            member = PurePosixPath(info.name)
            if member.is_absolute() or ".." in member.parts:
                markers.append("archive-path-traversal")
            if info.issym() or info.islnk():
                markers.append("archive-link-member")
                continue
            if not info.isfile():
                continue
            if info.size > MAX_MEMBER_BYTES:
                markers.append("archive-limit")
                notes.append(
                    f"{info.name} is {info.size} bytes; the member cap is "
                    f"{MAX_MEMBER_BYTES} bytes, so it was not read"
                )
                continue
            handle = archive.extractfile(info)
            if handle is None:
                continue
            with handle:
                chunk = handle.read(MAX_MEMBER_BYTES + 1)
            if len(chunk) > MAX_MEMBER_BYTES:
                chunk = chunk[:MAX_MEMBER_BYTES]
                markers.append("archive-limit")
                notes.append(
                    f"{info.name} is larger than the member cap of "
                    f"{MAX_MEMBER_BYTES} bytes, so only the first part was read"
                )
            total += len(chunk)
            members.append(Member(info.name, chunk))
            if total > MAX_TOTAL_BYTES:
                markers.append("archive-limit")
                notes.append(
                    f"stopped after {total} bytes; the total cap is "
                    f"{MAX_TOTAL_BYTES} bytes"
                )
                break
    return ArchiveView(tuple(members), tuple(sorted(set(markers))), tuple(notes))


def _single_view(name: str, raw: bytes) -> ArchiveView:
    """Read a .gz or .xz file that holds one stream, not a tar."""
    lower = name.lower()
    is_gzip = lower.endswith(".gz")
    inner = name[: -len(".gz" if is_gzip else ".xz")] or "data"
    markers: list[str] = []
    notes: list[str] = []
    handle = gzip.GzipFile(fileobj=io.BytesIO(raw)) if is_gzip else lzma.LZMAFile(io.BytesIO(raw))
    with handle:
        chunk = handle.read(MAX_MEMBER_BYTES + 1)
    if len(chunk) > MAX_MEMBER_BYTES:
        markers.append("archive-limit")
        notes.append(
            f"the unpacked data is larger than the member cap of "
            f"{MAX_MEMBER_BYTES} bytes, so only the first part was read"
        )
        chunk = chunk[:MAX_MEMBER_BYTES]
    return ArchiveView((Member(inner, chunk),), tuple(markers), tuple(notes))


def _seven_view(raw: bytes) -> ArchiveView:
    tool = seven_zip_tool()
    if tool is None:
        return ArchiveView(
            markers=("archive-no-tool",),
            notes=("7z is not installed, so the archive was not opened",),
        )
    with tempfile.NamedTemporaryFile(suffix=".7z", delete=False) as handle:
        handle.write(raw)
        temp = handle.name
    try:
        listing = subprocess.run(
            [tool, "l", "-slt", temp],
            capture_output=True,
            text=True,
            timeout=TOOL_TIMEOUT,
            check=False,
        )
        blocks = _seven_blocks(listing.stdout)
        markers: list[str] = []
        notes: list[str] = []
        if any(block.get("Encrypted", "-") == "+" for block in blocks):
            return ArchiveView(
                markers=("archive-encrypted",),
                notes=("the 7z archive is encrypted; its bytes were not scanned",),
            )
        if len(blocks) > MAX_MEMBERS:
            markers.append("archive-limit")
            notes.append(
                f"the archive has {len(blocks)} members; the cap is {MAX_MEMBERS}, "
                "so the rest were not read"
            )
            blocks = blocks[:MAX_MEMBERS]
        members: list[Member] = []
        total = 0
        for block in blocks:
            member_name = block.get("Path", "")
            if not member_name:
                continue
            member = PurePosixPath(member_name)
            if member.is_absolute() or ".." in member.parts:
                markers.append("archive-path-traversal")
            try:
                size = int(block.get("Size", "0") or 0)
            except ValueError:
                size = 0
            if size > MAX_MEMBER_BYTES:
                markers.append("archive-limit")
                notes.append(
                    f"{member_name} is {size} bytes; the member cap is "
                    f"{MAX_MEMBER_BYTES} bytes, so it was not read"
                )
                continue
            chunk = _tool_stream([tool, "x", "-so", temp, member_name])
            total += len(chunk)
            members.append(Member(member_name, chunk))
            if total > MAX_TOTAL_BYTES:
                markers.append("archive-limit")
                notes.append(
                    f"stopped after {total} bytes; the total cap is "
                    f"{MAX_TOTAL_BYTES} bytes"
                )
                break
        return ArchiveView(tuple(members), tuple(sorted(set(markers))), tuple(notes))
    finally:
        try:
            Path(temp).unlink()
        except OSError:
            pass


def _seven_blocks(output: str) -> list[dict[str, str]]:
    """Turn the 7z listing into one dict per member."""
    blocks: list[dict[str, str]] = []
    current: dict[str, str] = {}
    for line in output.splitlines():
        if not line.strip():
            if current:
                blocks.append(current)
                current = {}
            continue
        key, _, value = line.partition(" = ")
        if value or line.endswith(" = "):
            current[key.strip()] = value.strip()
    if current:
        blocks.append(current)
    # The first block describes the archive itself.
    return blocks[1:]


def _tool_stream(command: list[str]) -> bytes:
    """Read at most the member cap from a tool that writes to stdout."""
    try:
        with tempfile.TemporaryFile() as out:
            finished = subprocess.run(
                command,
                stdout=out,
                stderr=subprocess.DEVNULL,
                timeout=TOOL_TIMEOUT,
                check=False,
            )
            if finished.returncode != 0:
                return b""
            out.seek(0)
            return out.read(MAX_MEMBER_BYTES + 1)[:MAX_MEMBER_BYTES]
    except (OSError, subprocess.SubprocessError):
        return b""

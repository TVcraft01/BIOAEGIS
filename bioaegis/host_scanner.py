"""Read-only host analysis for BIOAEGIS."""

from __future__ import annotations

import hashlib
import os
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path

from .archive_scanner import (
    MAX_ARCHIVE_BYTES,
    MAX_DEPTH,
    is_archive,
    open_bytes,
)
from .clamav import clamav_status
from .confidence import fuse

NORMAL_ANALYSIS_BYTES = 512 * 1024
DEEP_ANALYSIS_BYTES = 8 * 1024 * 1024
NORMAL_SNIFF_BYTES = 4 * 1024
TEXT_SAMPLE_BYTES = 256 * 1024
CLAMAV_TIMEOUT_SECONDS = 30
TEXT_LIKELIHOOD_MIN = 0.85

# Files are read in fixed pieces, so one big file cannot fill the memory.
CHUNK_BYTES = 256 * 1024
OVERLAP_BYTES = 4096

# A signature split across files is only joined for small parts with clear
# part names, and only up to this much data.
MAX_SPLIT_PART_BYTES = 256 * 1024
MAX_SPLIT_JOIN_BYTES = 1024 * 1024
SPLIT_SIGNATURE_WEIGHT_LABEL = "split-signature"
PART_MARKERS = (
    re.compile(r"^(?P<stem>.+?)\.part(?P<order>\d+)$", re.IGNORECASE),
    re.compile(r"^(?P<stem>.+?)\.(?P<order>\d+)(?:of|_of_)(?P<total>\d+)$", re.IGNORECASE),
    re.compile(r"^(?P<stem>.+?)\.(?P<order>\d{3,})$"),
    re.compile(r"^(?P<stem>.+?)\.(?P<order>a[a-z])$", re.IGNORECASE),
)
EICAR_TEST_SIGNATURE = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"

# These patterns look for commands that a file could run. Each one is kept
# narrow so that normal shell code and normal prose do not raise a high score.
SUSPICIOUS_PATTERNS = (
    # A download is handed to a shell, for example "curl URL | bash".
    ("download-and-execute", re.compile(rb"(?:curl|wget)[^\r\n]{0,300}(?:\\[ \t]*(?:\r?\n)[ \t]*)?(?:\||;)[^\r\n]{0,100}(?:sh|bash)")),
    # A download is evaluated as code, for example "eval \"$(curl URL)\"".
    ("download-eval", re.compile(rb"(?:eval|source|exec)[ \t\r\n]*(?:[\"']?\$\([ \t\r\n]*)?(?:curl|wget)[^\n]{0,300}\)?")),
    # An interpreter is started with inline code.
    ("script-interpreter-command", re.compile(rb"(?:^|[;&|])[ \t]*(?:python3?|perl|ruby|node|php|bash|sh|zsh)[ \t]+(?:-c|--eval|-e)[ \t]")),
    # An encoded payload is decoded and then handed to an interpreter.
    ("obfuscated-command", re.compile(rb"(?:printf|echo)[^\n]{0,200}(?:base64|\\x[0-9a-f]{2})[^\n]{0,200}(?:bash|sh|python)")),
    ("base64-payload", re.compile(rb"base64[ \t]+(?:-d|--decode)")),
    # A network socket is used as a shell.
    ("reverse-shell", re.compile(rb"(?:/dev/tcp/|nc[ \t]+[^\n]{0,80}-e[ \t]+(?:/bin/)?(?:sh|bash)|socat[^\n]{0,120}exec)")),
    ("destructive-command", re.compile(rb"(?:rm[ \t]+-rf[ \t]+/|mkfs\.|dd[ \t]+if=/dev/(?:zero|random))")),
    # A program is started straight from a temporary directory. A command that
    # only reads from a temporary file does not match.
    ("suspicious-temp-execution", re.compile(rb"(?:^|[\r\n;&|(][ \t]*)(?:\./)?(?:/tmp/|/var/tmp/|/dev/shm/)\S+")),
    # A startup file is changed on the same line that downloads and runs code.
    # The startup path can come before the download (a systemd unit) or after
    # it (an append to ~/.bashrc), so both orders are checked.
    ("suspicious-persistence", re.compile(
        rb"(?:\.config/autostart/|systemd/user/|\.(?:profile|bashrc|zshrc)|crontab)[^\r\n]{0,160}(?:curl|wget)[^\r\n]{0,160}(?:\||;|&&)[ \t]*(?:sh|bash)\b"
        rb"|(?:curl|wget)[^\r\n]{0,160}(?:\||;|&&)[ \t]*(?:sh|bash)\b[^\r\n]{0,160}(?:\.config/autostart/|systemd/user/|\.(?:profile|bashrc|zshrc)|crontab)"
    )),
)

TEXT_EXTENSIONS = {
    ".bash", ".c", ".cc", ".cpp", ".css", ".csv", ".conf", ".fish", ".go",
    ".h", ".hpp", ".html", ".htm", ".ini", ".java", ".js", ".json", ".jsx",
    ".log", ".md", ".php", ".pl", ".py", ".rb", ".rs", ".sh", ".sql", ".svg",
    ".toml", ".ts", ".tsx", ".txt", ".xml", ".yaml", ".yml", ".zsh",
}

# Documentation shows example commands. The file itself never runs them, so
# command patterns are not applied to these files.
DOCUMENT_EXTENSIONS = {".md", ".rst"}

# Some strings are data (a pattern definition, a test fixture). Other strings
# are handed to a shell runner. Only the second kind is worth matching.
SHELL_RUNNER_CONTEXT = re.compile(
    r"(?:os\.system|os\.popen|subprocess\.\w+|Popen|eval|exec)\s*\([^()]{0,200}$"
)

def _part_of(name: str) -> tuple[str, int] | None:
    """Return (stem, order) when a name looks like one part of a set."""
    for pattern in PART_MARKERS:
        match = pattern.match(name)
        if match is None:
            continue
        order = match.group("order")
        if order.isdigit():
            return match.group("stem"), int(order)
        # .aa, .ab, and so on: a is 1, b is 2.
        return match.group("stem"), ord(order[-1].lower()) - ord("a") + 1
    return None


class _PythonMasker:
    """Blank Python string and comment text, and keep the code shape.

    This is a small state machine over bytes, not ``tokenize``. ``tokenize``
    needs about 300 MB for one 275 KB generated file. This needs a few KB, and
    it works one chunk at a time. A string that is handed to a shell runner is
    kept as it is, because that text can really run.
    """

    def __init__(self) -> None:
        self.quote = 0
        self.triple = False
        self.comment = False
        self.escape = False
        self.keep = False
        self.context = b""

    def feed(self, data: bytes) -> bytes:
        out = bytearray()
        index = 0
        length = len(data)
        while index < length:
            char = data[index]
            if self.comment:
                if char == 10:
                    self.comment = False
                    out.append(char)
                else:
                    out.append(32)
                index += 1
                continue
            if self.quote:
                if self.escape:
                    self.escape = False
                    out.append(char if self.keep else 32)
                    index += 1
                    continue
                if char == 92 and not self.keep:
                    self.escape = True
                    out.append(32)
                    index += 1
                    continue
                if self.triple and data[index:index + 3] == bytes([self.quote]) * 3:
                    out.extend(bytes([self.quote]) * 3 if self.keep else b"   ")
                    self.quote = 0
                    self.triple = False
                    self.keep = False
                    index += 3
                    continue
                if not self.triple and char == self.quote:
                    out.append(char if self.keep else 32)
                    self.quote = 0
                    self.keep = False
                    index += 1
                    continue
                if char == 10 and not self.triple:
                    # A single-line string that is not closed ends here.
                    self.quote = 0
                    self.keep = False
                    out.append(char)
                    index += 1
                    continue
                out.append(char if self.keep else 32)
                index += 1
                continue
            if char == 35:
                self.comment = True
                out.append(32)
                index += 1
                continue
            if char in (39, 34):
                triple = data[index:index + 3] == bytes([char]) * 3
                before = (self.context + data[:index])[-300:]
                self.keep = bool(
                    SHELL_RUNNER_CONTEXT.search(before.decode("utf-8", "replace"))
                )
                self.quote = char
                self.triple = triple
                step = 3 if triple else 1
                out.extend(data[index:index + step] if self.keep else b" " * step)
                index += step
                continue
            out.append(char)
            index += 1
        self.context = (self.context + data)[-300:]
        return bytes(out)


@dataclass(frozen=True)
class HostFinding:
    path: Path
    sha256: str
    behaviors: frozenset[str]
    score: int
    evidence: tuple[str, ...]
    clamav: str | None = None


class HostScanner:
    """Read-only scanner. It never executes, deletes, or quarantines files."""

    def __init__(self, max_bytes: int | None = None, deep: bool = False) -> None:
        self.deep = deep
        self.max_bytes = max_bytes if max_bytes is not None else (
            DEEP_ANALYSIS_BYTES if deep else NORMAL_ANALYSIS_BYTES
        )
        # ClamAV is optional. Deep scans use it as the main signature source
        # when it is installed, and continue without it when it is missing.
        self.clamav_status = clamav_status()
        self.clamscan = self.clamav_status.clamscan

    def scan(self, target: str | Path) -> list[HostFinding]:
        root = Path(target).expanduser().resolve()
        if not root.exists():
            raise FileNotFoundError(root)
        files = [root] if root.is_file() else list(self._walk(root))
        clamav_hits = self._clamav(root) if self.deep and self.clamscan else {}

        findings: list[HostFinding] = []
        for path in files:
            findings.extend(self._inspect(path, clamav_hits))
        if root.is_dir():
            findings.extend(self._split_findings(files))
        return findings

    def _walk(self, root: Path):
        skip_names = {
            ".cache", ".npm", ".cargo", ".rustup", ".venv", "node_modules",
                        "__pycache__", ".gradle", ".m2", ".git", ".pytest_cache",
                ".mypy_cache", ".ruff_cache",
                # The test set from tools/make-testset.sh holds EICAR on
                # purpose. It is never committed. Scan a sample directly.
                ".testset",
            }
        for current, dirs, files in os.walk(root, followlinks=False):
            dirs[:] = [
                d for d in dirs
                if d not in skip_names
                and not (Path(current) / d).is_symlink()
                # Test fixtures and the malicious corpus contain attack text
                # on purpose. A sweep that visits them would report the
                # project's own tests as malware. Scan such a file directly
                # to check detection.
                and not (d in {"fixtures", "corpus"} and Path(current).name == "tests")
                and d != ".testset"
                # Generated package metadata repeats the documentation text.
                and not d.endswith(".egg-info")
            ]
            for name in files:
                path = Path(current) / name
                if path.is_symlink() or not path.is_file():
                    continue
                yield path

    def _inspect(self, path: Path, clamav_hits: dict[Path, str]) -> list[HostFinding]:
        try:
            stat = path.stat()
        except (OSError, PermissionError):
            return []

        behaviors: set[str] = set()
        evidence: list[str] = []

        if bool(stat.st_mode & 0o111):
            behaviors.add("executable")
            evidence.append("executable permission")
        if path.name.startswith(".") and bool(stat.st_mode & 0o111):
            behaviors.add("hidden_executable")
            evidence.append("hidden executable filename")

        clamav = clamav_hits.get(path.resolve())
        if clamav:
            behaviors.add("malware_signature")
            evidence.append(f"ClamAV: {clamav}")

        if is_archive(path.name):
            return self._archive_findings(path, behaviors, evidence)

        should_read = self.deep or bool(stat.st_mode & 0o111) or path.suffix.lower() in TEXT_EXTENSIONS
        try:
            handle = path.open("rb")
        except (OSError, PermissionError):
            return []
        with handle:
            if not should_read:
                sniff = handle.read(NORMAL_SNIFF_BYTES)
                if not self._is_text_like(path, sniff):
                    finding = self._finding_if_scored(path, behaviors, evidence, clamav)
                    return [finding] if finding is not None else []
                handle.seek(0)
            found, found_evidence = self._stream_marks(path, handle, self.max_bytes)
        behaviors |= found
        evidence.extend(found_evidence)
        finding = self._finding_if_scored(path, behaviors, evidence, clamav)
        return [finding] if finding is not None else []

    def _stream_marks(self, path: Path, handle, limit: int) -> tuple[set[str], list[str]]:
        """Check one file in fixed pieces, so its size does not set peak memory."""
        behaviors: set[str] = set()
        evidence: list[str] = []
        masker = _PythonMasker() if path.suffix.lower() == ".py" else None
        check_patterns = path.suffix.lower() not in DOCUMENT_EXTENSIONS
        text_checked = False
        text_like = False
        raw_overlap = b""
        masked_overlap = b""
        seen = 0
        while seen < limit:
            chunk = handle.read(min(CHUNK_BYTES, limit - seen))
            if not chunk:
                break
            seen += len(chunk)
            window = raw_overlap + chunk

            if "eicar-test-signature" not in behaviors and EICAR_TEST_SIGNATURE in window:
                behaviors.add("eicar-test-signature")
                evidence.append("EICAR test signature")

            if not text_checked:
                text_like = self._is_text_like(path, window[:TEXT_SAMPLE_BYTES])
                text_checked = True

            if check_patterns and text_like:
                if masker is not None:
                    masked = masker.feed(chunk)
                    text_window = masked_overlap + masked
                    masked_overlap = text_window[-OVERLAP_BYTES:]
                else:
                    text_window = window
                for label, pattern in SUSPICIOUS_PATTERNS:
                    if label not in behaviors and pattern.search(text_window):
                        behaviors.add(label)
                        evidence.append(label)

            raw_overlap = window[-OVERLAP_BYTES:]
        return behaviors, evidence

    def _split_findings(self, files: list[Path]) -> list[HostFinding]:
        """Join small runs of neighbouring part files and check the result."""
        groups: dict[tuple[str, str], list[tuple[int, Path]]] = {}
        for path in files:
            part = _part_of(path.name)
            if part is None:
                continue
            try:
                if path.stat().st_size >= MAX_SPLIT_PART_BYTES:
                    continue
            except OSError:
                continue
            stem, order = part
            groups.setdefault((str(path.parent), stem), []).append((order, path))

        findings: list[HostFinding] = []
        reported: set[tuple[str, ...]] = set()
        for items in groups.values():
            items.sort(key=lambda item: item[0])
            paths = [path for _, path in items]
            for size in (2, 3):
                for index in range(len(paths) - size + 1):
                    window = paths[index:index + size]
                    key = tuple(str(path) for path in window)
                    if any(set(key) >= set(previous) for previous in reported):
                        continue
                    joined = self._join_window(window)
                    if joined is None:
                        continue
                    marks, evidence = self._content_marks(window[0], joined)
                    if not marks:
                        continue
                    names = " + ".join(str(path) for path in window)
                    finding = self._bytes_finding(
                        window[0],
                        marks | {"split-signature"},
                        [f"split across {names}"] + evidence,
                        joined,
                    )
                    if finding is not None:
                        findings.append(finding)
                        reported.add(key)
        return findings

    @staticmethod
    def _join_window(window: list[Path]) -> bytes | None:
        total = 0
        parts: list[bytes] = []
        for path in window:
            try:
                total += path.stat().st_size
                if total > MAX_SPLIT_JOIN_BYTES:
                    return None
                parts.append(path.read_bytes())
            except OSError:
                return None
        return b"".join(parts)

    def _content_marks(self, virtual: Path, sample: bytes) -> tuple[set[str], list[str]]:
        """Run the content checks on bytes that may come from inside an archive."""
        behaviors: set[str] = set()
        evidence: list[str] = []
        if EICAR_TEST_SIGNATURE in sample:
            behaviors.add("eicar-test-signature")
            evidence.append("EICAR test signature")

        if (
            virtual.suffix.lower() not in DOCUMENT_EXTENSIONS
            and self._is_text_like(virtual, sample[:TEXT_SAMPLE_BYTES])
        ):
            # Python strings are data. Mask them so that a pattern table or
            # a test fixture is not reported as a command. A string passed
            # to a shell runner is kept, because that text can really run.
            analysed = (
                self._python_without_strings(sample)
                if virtual.suffix.lower() == ".py"
                else sample
            )
            for label, pattern in SUSPICIOUS_PATTERNS:
                if pattern.search(analysed):
                    behaviors.add(label)
                    evidence.append(label)
        return behaviors, evidence

    def _archive_findings(
        self, path: Path, behaviors: set[str], evidence: list[str]
    ) -> list[HostFinding]:
        """Open one archive and scan every member with the same checks."""
        try:
            raw = path.read_bytes()
        except (OSError, PermissionError):
            return []
        if len(raw) > MAX_ARCHIVE_BYTES:
            finding = self._finding_if_scored(
                path,
                behaviors | {"archive-limit"},
                evidence + [
                    f"the archive is {len(raw)} bytes; the read cap is "
                    f"{MAX_ARCHIVE_BYTES} bytes, so it was not opened"
                ],
                None,
            )
            return [finding] if finding is not None else []
        return self._scan_archive(str(path), path.name, raw, behaviors, evidence, 1)

    def _scan_archive(
        self,
        label: str,
        name: str,
        raw: bytes,
        inherited: set[str],
        inherited_evidence: list[str],
        depth: int,
    ) -> list[HostFinding]:
        view = open_bytes(name, raw)
        findings: list[HostFinding] = []
        container = inherited | set(view.markers)
        if container:
            finding = self._bytes_finding(
                label, container, inherited_evidence + list(view.notes), raw
            )
            if finding is not None:
                findings.append(finding)
        for member in view.members:
            virtual = f"{label}:{member.name}"
            if is_archive(member.name):
                if depth >= MAX_DEPTH:
                    finding = self._bytes_finding(
                        virtual,
                        {"archive-depth-limit"},
                        [
                            f"this archive is nested deeper than {MAX_DEPTH} "
                            "levels, so it was not opened"
                        ],
                        member.data,
                    )
                    if finding is not None:
                        findings.append(finding)
                else:
                    findings.extend(
                        self._scan_archive(virtual, member.name, member.data, set(), [], depth + 1)
                    )
                continue
            found, found_evidence = self._content_marks(
                Path(member.name), member.data[: self.max_bytes]
            )
            finding = self._bytes_finding(virtual, found, found_evidence, member.data)
            if finding is not None:
                findings.append(finding)
        return findings

    def _bytes_finding(
        self,
        label: str,
        behaviors: set[str],
        evidence: list[str],
        data: bytes,
    ) -> HostFinding | None:
        """Build a finding for a member, with the path inside the archive."""
        confidence = fuse(behaviors)
        if confidence.score == 0:
            return None
        return HostFinding(
            Path(label),
            hashlib.sha256(data).hexdigest(),
            frozenset(behaviors),
            confidence.score,
            tuple(sorted(set(evidence))),
        )

    def _finding_if_scored(
        self,
        path: Path,
        behaviors: set[str],
        evidence: list[str],
        clamav: str | None,
    ) -> HostFinding | None:
        confidence = fuse(behaviors, external_hits=1 if clamav else 0)
        if confidence.score == 0:
            return None
        try:
            sha256 = self._hash_file(path)
        except (OSError, PermissionError):
            return None
        return HostFinding(path, sha256, frozenset(behaviors), confidence.score, tuple(sorted(set(evidence))), clamav)

    @staticmethod
    def _is_text_like(path: Path, sample: bytes) -> bool:
        if path.suffix.lower() in TEXT_EXTENSIONS:
            return True
        if not sample or b"\x00" in sample:
            return False
        try:
            sample.decode("utf-8")
        except UnicodeDecodeError:
            return False
        printable = sum(sample.count(bytes((value,))) for value in range(32, 127))
        allowed = printable + sample.count(b"\t") + sample.count(b"\n") + sample.count(b"\r") + sample.count(b"\f") + sample.count(b"\b")
        return (allowed / len(sample)) >= TEXT_LIKELIHOOD_MIN

    @staticmethod
    def _python_without_strings(sample: bytes) -> bytes:
        """Return Python source with string and comment text blanked out.

        The quotes stay in place, so the code around them keeps its shape.
        A string that is passed to a shell runner is left as it is.
        """
        return _PythonMasker().feed(sample)

    @staticmethod
    def _hash_file(path: Path) -> str:
        digest = hashlib.sha256()
        with path.open("rb") as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(chunk)
        return digest.hexdigest()

    def _clamav(self, target: Path) -> dict[Path, str]:
        if not self.clamscan:
            return {}
        try:
            result = subprocess.run(
                [self.clamscan, "--infected", "--no-summary", "--recursive", "--", str(target)],
                capture_output=True,
                text=True,
                timeout=CLAMAV_TIMEOUT_SECONDS,
                check=False,
            )
        except (OSError, subprocess.SubprocessError):
            return {}

        if result.returncode != 1:
            return {}

        hits: dict[Path, str] = {}
        for line in result.stdout.splitlines():
            if not line.endswith(" FOUND"):
                continue
            path_text, _, threat = line.rpartition(": ")
            if not path_text or not threat:
                continue
            hits[Path(path_text).resolve()] = threat.removesuffix(" FOUND")
        return hits

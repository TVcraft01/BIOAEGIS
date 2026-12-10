"""Read-only host analysis for BIOAEGIS."""

from __future__ import annotations

import hashlib
import io
import os
import re
import subprocess
import tokenize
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

# Python 3.12 gives f-strings their own token types.
MASKED_TOKEN_TYPES = {tokenize.STRING, tokenize.COMMENT}
_FSTRING_MIDDLE = getattr(tokenize, "FSTRING_MIDDLE", None)
if _FSTRING_MIDDLE is not None:
    MASKED_TOKEN_TYPES.add(_FSTRING_MIDDLE)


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
        files = [root] if root.is_file() else self._walk(root)
        clamav_hits = self._clamav(root) if self.deep and self.clamscan else {}

        findings: list[HostFinding] = []
        for path in files:
            findings.extend(self._inspect(path, clamav_hits))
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
        if not should_read:
            try:
                with path.open("rb") as handle:
                    sniff = handle.read(NORMAL_SNIFF_BYTES)
            except (OSError, PermissionError):
                return []
            if not self._is_text_like(path, sniff):
                finding = self._finding_if_scored(path, behaviors, evidence, clamav)
                return [finding] if finding is not None else []

        try:
            with path.open("rb") as handle:
                sample = handle.read(self.max_bytes)
        except (OSError, PermissionError):
            return []

        found, found_evidence = self._content_marks(path, sample)
        behaviors |= found
        evidence.extend(found_evidence)
        finding = self._finding_if_scored(path, behaviors, evidence, clamav)
        return [finding] if finding is not None else []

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
        try:
            text = sample.decode("utf-8")
            tokens = list(tokenize.generate_tokens(io.StringIO(text).readline))
        except (UnicodeDecodeError, tokenize.TokenError, IndentationError, SyntaxError):
            return sample

        characters = list(text)
        line_offsets = [0]
        for line in text.splitlines(keepends=True):
            line_offsets.append(line_offsets[-1] + len(line))

        def position(row: int, column: int) -> int:
            return line_offsets[row - 1] + column

        for token in tokens:
            if token.type not in MASKED_TOKEN_TYPES:
                continue
            start = position(*token.start)
            end = position(*token.end)
            if SHELL_RUNNER_CONTEXT.search(text[max(0, start - 300):start]):
                continue
            for index in range(start, end):
                if characters[index] not in "\r\n":
                    characters[index] = " "
        return "".join(characters).encode("utf-8")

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

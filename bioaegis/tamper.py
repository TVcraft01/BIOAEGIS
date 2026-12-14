"""Installation integrity manifest for BIOAEGIS tamper detection.

The manifest is user data. It lives in the data folder, not in the
program folder, so an uninstall can keep it and a reinstall can replace
the program without losing the record.
"""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
from pathlib import Path

from . import paths
from .integrity import sign, verify

MANIFEST_NAME = ".integrity-manifest.json"
SIGNATURE_NAME = ".integrity-manifest.sig"
CRITICAL_DIRS = ("bioaegis", "service", "assets")
CRITICAL_FILES = ("pyproject.toml",)


def manifest_path(root: str | Path, manifest_root: str | Path | None = None) -> Path:
    """Return the manifest path. It can differ from the program root."""
    base = Path(manifest_root) if manifest_root is not None else Path(root)
    return base / MANIFEST_NAME


def signature_path(root: str | Path, manifest_root: str | Path | None = None) -> Path:
    """Return the manifest signature path."""
    base = Path(manifest_root) if manifest_root is not None else Path(root)
    return base / SIGNATURE_NAME


def _active_package(root: Path) -> Path | None:
    site_packages = root / ".venv" / "lib"
    if not site_packages.is_dir():
        return None
    matches = sorted(site_packages.glob("python*/site-packages/bioaegis"))
    return matches[0] if matches else None


def _files(root: Path) -> list[Path]:
    paths: list[Path] = []
    for relative in CRITICAL_FILES:
        candidate = root / relative
        if candidate.is_file():
            paths.append(candidate)
    for directory in CRITICAL_DIRS:
        base = root / directory
        if not base.is_dir():
            continue
        for path in base.rglob("*"):
            if path.is_file() and not path.is_symlink():
                paths.append(path)

    package = _active_package(root)
    if package is not None:
        for path in package.rglob("*"):
            if path.is_file() and not path.is_symlink():
                paths.append(path)
    return sorted(set(paths))


def _digest(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _atomic(path: Path, payload: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix=path.name + ".", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
        path.chmod(0o600)
    finally:
        try:
            Path(temporary).unlink()
        except FileNotFoundError:
            pass


def _key_path(key_path: str | Path | None) -> Path:
    return Path(
        key_path
        or os.environ.get("BIOAEGIS_INTEGRITY_KEY", paths.config_dir() / "integrity.key")
    )


def write_manifest(
    root: str | Path,
    key_path: str | Path | None = None,
    manifest_root: str | Path | None = None,
) -> Path:
    """Hash the program at root and write the manifest in manifest_root."""
    root_path = Path(root).resolve()
    manifest_dir = Path(manifest_root).resolve() if manifest_root is not None else root_path
    key = _key_path(key_path)
    data = {
        "version": 2,
        "files": {
            str(path.relative_to(root_path)): _digest(path)
            for path in _files(root_path)
        },
    }
    payload = (json.dumps(data, indent=2, sort_keys=True) + "\n").encode("utf-8")
    _atomic(manifest_path(root_path, manifest_dir), payload)
    _atomic(signature_path(root_path, manifest_dir), (sign(payload, key) + "\n").encode("ascii"))
    return manifest_path(root_path, manifest_dir)


def integrity_state(
    root: str | Path,
    key_path: str | Path | None = None,
    manifest_root: str | Path | None = None,
) -> tuple[str, tuple[str, ...]]:
    """Return 'ok', 'manual', or 'failed' for the installation manifest.

    A missing manifest means the package was installed by hand, not by the
    official installer. That is not a failure. A manifest that exists but
    does not verify is a failure, so the check stays fail closed.
    """
    root_path = Path(root).resolve()
    if (
        not manifest_path(root_path, manifest_root).is_file()
        or not signature_path(root_path, manifest_root).is_file()
    ):
        return "manual", ()
    ok, issues = verify_manifest(root_path, key_path, manifest_root)
    return ("ok" if ok else "failed"), issues


def verify_manifest(
    root: str | Path,
    key_path: str | Path | None = None,
    manifest_root: str | Path | None = None,
) -> tuple[bool, tuple[str, ...]]:
    """Check the manifest and the files under root."""
    root_path = Path(root).resolve()
    manifest = manifest_path(root_path, manifest_root)
    signature = signature_path(root_path, manifest_root)
    key = _key_path(key_path)
    try:
        payload = manifest.read_bytes()
        sig = signature.read_text(encoding="ascii").strip()
        if not verify(payload, sig, key):
            return False, ("installation manifest signature mismatch",)
        data = json.loads(payload.decode("utf-8"))
        if data.get("version") != 2:
            return False, ("unsupported installation manifest version",)
        expected = data.get("files", {})
        if not isinstance(expected, dict):
            return False, ("invalid installation manifest",)
        issues: list[str] = []
        current = {str(path.relative_to(root_path)): _digest(path) for path in _files(root_path)}
        for relative, digest in expected.items():
            path = root_path / relative
            if not path.is_file():
                issues.append(f"missing: {relative}")
                continue
            if current.get(relative) != digest:
                issues.append(f"modified: {relative}")
        for relative in current.keys() - expected.keys():
            issues.append(f"unexpected: {relative}")
        return not issues, tuple(sorted(issues))
    except (OSError, ValueError, TypeError, json.JSONDecodeError):
        return False, ("installation manifest unavailable or malformed",)

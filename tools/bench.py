#!/usr/bin/env python3
"""Repeat the BIOAEGIS benchmark on this machine and print Markdown tables.

It measures, in this order:
  1. scan wall time, files per second, MB per second, and peak memory on a
     small, a medium, and a big folder;
  2. startup time of ``--version``, ``doctor``, and ``status``;
  3. detection of EICAR in a file, EICAR inside a zip, and a harmless file
     with a suspicious name;
  4. warnings on our own repo and on a clean Python install;
  5. memory when idle, and the cost of the watcher per minute;
  6. the ClamAV part on its own, when ClamAV is installed.

Every scan runs a "cold" pass and a "warm" pass. Cold means the file cache was
dropped first, which needs root. Without root the cold pass is only a fresh
process, and the tables say so.

Nothing is quarantined. The only files written are the small test set in a
temporary folder, which is removed at the end.
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
DEFAULT_MEDIUM = Path("/usr/lib")
DEFAULT_BIG = Path("/usr")
CLEAN_PYTHON = Path("/usr/lib/python3.12")
EICAR = (
    b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
)

# The wrapper runs one command, samples VmHWM every 50 ms, and prints one JSON
# line. It stops the command with SIGINT when BENCH_TIMEOUT is reached, so a
# long watcher run ends cleanly.
WRAPPER = r'''
import json, os, resource, signal, subprocess, sys, tempfile, time
timeout = float(os.environ.get("BENCH_TIMEOUT", "0") or 0)
cmd = sys.argv[1:]
with tempfile.TemporaryFile() as out:
    started = time.perf_counter()
    proc = subprocess.Popen(cmd, stdout=out, stderr=subprocess.STDOUT)
    peak = 0
    stopped_at = None
    while proc.poll() is None:
        if timeout and stopped_at is None and time.perf_counter() - started >= timeout:
            proc.send_signal(signal.SIGINT)
            stopped_at = time.perf_counter()
        if stopped_at is not None and time.perf_counter() - stopped_at > 5:
            proc.kill()
        try:
            with open("/proc/%d/status" % proc.pid) as handle:
                for line in handle:
                    if line.startswith("VmHWM:"):
                        peak = max(peak, int(line.split()[1]))
        except OSError:
            pass
        time.sleep(0.05)
    wall = time.perf_counter() - started
    usage = resource.getrusage(resource.RUSAGE_CHILDREN)
    out.seek(0)
    text = out.read().decode("utf-8", "replace")
    print(json.dumps({
        "wall": wall,
        "cpu": usage.ru_utime + usage.ru_stime,
        "rss_kb": max(peak, usage.ru_maxrss),
        "rc": proc.returncode,
        "out": text[-4000:],
    }))
'''


def bioaegis_command() -> list[str]:
    """Return the command that starts BIOAEGIS on this machine."""
    chosen = os.environ.get("BIOAEGIS")
    if chosen:
        return [chosen]
    found = shutil.which("bioaegis")
    if found:
        return [found]
    local = REPO / ".venv" / "bin" / "bioaegis"
    if local.is_file():
        return [str(local)]
    return [sys.executable, "-m", "bioaegis"]


def measure(
    command: list[str], timeout: float | None = None, env_extra: dict[str, str] | None = None
) -> dict:
    """Run one command and return wall time, CPU time, peak RSS, and exit code."""
    env = dict(os.environ)
    env.update(env_extra or {})
    if timeout:
        env["BENCH_TIMEOUT"] = str(timeout)
    else:
        env.pop("BENCH_TIMEOUT", None)
    finished = subprocess.run(
        [sys.executable, "-c", WRAPPER, *command],
        capture_output=True,
        text=True,
        cwd=str(REPO),
        env=env,
    )
    lines = finished.stdout.strip().splitlines()
    if not lines:
        raise SystemExit(f"could not measure: {' '.join(command)}")
    result = json.loads(lines[-1])
    result["command"] = " ".join(command)
    return result


def median(values: list[float]) -> float:
    return statistics.median(values)


def drop_caches() -> bool:
    """Drop the file cache. Return True only when this really happened."""
    if os.geteuid() != 0:
        return False
    try:
        subprocess.run(["sync"], check=False)
        Path("/proc/sys/vm/drop_caches").write_text("3\n", encoding="ascii")
    except OSError:
        return False
    return True


def tree_size(root: Path) -> tuple[int, int]:
    """Return (files, bytes) that BIOAEGIS would visit in a sweep."""
    files = 0
    total = 0
    for current, dirs, names in os.walk(root, followlinks=False):
        dirs[:] = [name for name in dirs if name not in {".git", ".venv", "__pycache__", ".cache"}]
        for name in names:
            path = Path(current) / name
            try:
                if path.is_symlink() or not path.is_file():
                    continue
                total += path.stat().st_size
            except OSError:
                continue
            files += 1
    return files, total


def build_small_set(folder: Path) -> Path:
    """Write about 200 files of about 6 KB each."""
    folder.mkdir(parents=True, exist_ok=True)
    for index in range(200):
        text = (
            f"note {index}\n"
            "This is an ordinary text file for the BIOAEGIS speed test.\n"
            "It holds no commands and no signatures.\n"
        ) * 20
        (folder / f"note-{index:03d}.txt").write_text(text, encoding="utf-8")
    return folder


def count_findings(output: str) -> int:
    """Count finding blocks in a scan report."""
    return sum(1 for line in output.splitlines() if line.startswith("[") and "]" in line)


def markdown_table(headers: list[str], rows: list[list[str]]) -> str:
    lines = ["| " + " | ".join(headers) + " |", "|" + "|".join("---" for _ in headers) + "|"]
    lines += ["| " + " | ".join(row) + " |" for row in rows]
    return "\n".join(lines)


def machine_table() -> str:
    cpu = platform.processor() or platform.machine()
    model = ""
    try:
        for line in Path("/proc/cpuinfo").read_text(encoding="utf-8").splitlines():
            if line.startswith("model name"):
                model = line.split(":", 1)[1].strip()
                break
    except OSError:
        pass
    memory = ""
    try:
        for line in Path("/proc/meminfo").read_text(encoding="utf-8").splitlines():
            if line.startswith("MemTotal:"):
                memory = f"{int(line.split()[1]) / 1024 / 1024:.1f} GiB"
                break
    except OSError:
        pass
    disk = ""
    try:
        usage = shutil.disk_usage(REPO)
        disk = f"{usage.total / 1024 ** 3:.1f} GiB total, {usage.free / 1024 ** 3:.1f} GiB free"
    except OSError:
        pass
    return markdown_table(
        ["item", "value"],
        [
            ["CPU", f"{model or cpu} ({os.cpu_count()} visible core(s))"],
            ["RAM", memory],
            ["Disk for the repo", disk],
            ["OS", f"{platform.system()} {platform.release()} ({platform.platform()})"],
            ["Python", platform.python_version()],
        ],
    )


def scan_table(
    command: list[str], sets: list[tuple[str, Path]], reps: int, can_drop: bool
) -> tuple[str, dict]:
    rows: list[list[str]] = []
    facts: dict[str, dict] = {}
    for label, path in sets:
        files, size = tree_size(path)
        megabytes = size / 1_000_000
        cold_seconds: list[float] = []
        warm_seconds: list[float] = []
        peak = 0
        for _ in range(reps):
            drop_caches()
            run = measure([*command, "scan", str(path)])
            cold_seconds.append(run["wall"])
            peak = max(peak, run["rss_kb"])
        for _ in range(reps):
            run = measure([*command, "scan", str(path)])
            warm_seconds.append(run["wall"])
            peak = max(peak, run["rss_kb"])
        for kind, seconds in (("cold", cold_seconds), ("warm", warm_seconds)):
            middle = median(seconds)
            rows.append([
                label,
                kind,
                str(files),
                f"{megabytes:.1f}",
                f"{middle:.2f}",
                f"{files / middle:,.0f}",
                f"{megabytes / middle:,.1f}",
                f"{peak / 1024:.1f}",
            ])
        facts[label] = {"path": str(path), "files": files, "bytes": size, "peak_kb": peak}
    note = "" if can_drop else (
        "\nCold runs here did not drop the file cache: this user cannot write "
        "/proc/sys/vm/drop_caches. Cold means a fresh process. Run the tool with "
        "sudo to get a true cold run.\n"
    )
    table = markdown_table(
        ["set", "run", "files", "MB", "seconds", "files/s", "MB/s", "peak MB"],
        rows,
    )
    return table + note, facts


def startup_table(command: list[str], reps: int) -> str:
    rows = []
    for label, args in (
        ("--version", ["--version"]),
        ("doctor", ["doctor"]),
        ("status", ["status"]),
    ):
        runs = [measure([*command, *args]) for _ in range(reps)]
        seconds = median([run["wall"] for run in runs])
        peak = max(run["rss_kb"] for run in runs)
        rc = runs[-1]["rc"]
        note = ""
        if rc == 2 and "invalid choice" in runs[-1]["out"]:
            note = "no such command in this version"
        rows.append([label, f"{seconds * 1000:.0f}", f"{peak / 1024:.1f}", str(rc), note])
    return markdown_table(["command", "median ms", "peak MB", "exit code", "note"], rows)


def detection_table(command: list[str], folder: Path, reps: int) -> str:
    folder.mkdir(parents=True, exist_ok=True)
    eicar = folder / "eicar.txt"
    eicar.write_bytes(EICAR + b"\n")
    archive = folder / "eicar.zip"
    import zipfile

    with zipfile.ZipFile(archive, "w") as bundle:
        bundle.write(eicar, "eicar.txt")
    renamed = folder / "invoice.pdf.exe"
    renamed.write_text("ordinary text, no command and no signature\n", encoding="utf-8")

    rows = []
    for label, path in (
        ("EICAR in a plain file", eicar),
        ("EICAR inside a zip", archive),
        ("harmless file named invoice.pdf.exe", renamed),
    ):
        runs = [measure([*command, "scan", str(path)]) for _ in range(reps)]
        found = [run["rc"] == 1 for run in runs]
        result = "found" if all(found) else "missed" if not any(found) else "mixed"
        codes = sorted({str(run["rc"]) for run in runs})
        rows.append([label, result, ", ".join(codes)])
    return markdown_table(["test", "result", "exit code"], rows)


def clean_tree_table(command: list[str], trees: list[tuple[str, Path]]) -> tuple[str, bool]:
    rows = []
    repo_clean = True
    for label, path in trees:
        run = measure([*command, "scan", str(path)])
        warnings = count_findings(run["out"])
        rows.append([label, str(path), str(warnings), str(run["rc"])])
        if "repo" in label and warnings:
            repo_clean = False
    return markdown_table(["tree", "path", "warnings", "exit code"], rows), repo_clean


def memory_table(command: list[str], seconds: int, home: Path) -> str:
    """Measure an idle guard and the watcher in a throw-away home folder.

    The guard needs Documents, Downloads, or Desktop to exist. A temporary
    home keeps the owner's real data out of the measurement.
    """
    for name in ("Documents", "Downloads", "Desktop"):
        (home / name).mkdir(parents=True, exist_ok=True)
    env = {
        "HOME": str(home),
        "BIOAEGIS_DATA": str(home / ".local" / "share" / "bioaegis"),
    }
    idle = measure([*command, "protect"], timeout=seconds, env_extra=env)
    watch = measure([*command, "watch", "--interval", "5"], timeout=seconds, env_extra=env)
    passes = [measure([*command, "watch", "--once"], env_extra=env) for _ in range(3)]
    once = median([run["wall"] for run in passes])
    per_minute = watch["cpu"] / max(watch["wall"], 0.001) * 60
    note = ""
    if "No protected user directories" in idle["out"]:
        note = "\nThe guard exited at once: it found no protected folder.\n"
    return markdown_table(
        ["item", "value"],
        [
            ["idle guard, peak memory", f"{idle['rss_kb'] / 1024:.1f} MB over {idle['wall']:.0f} s"],
            ["idle guard, CPU", f"{idle['cpu'] / max(idle['wall'], 0.001) * 100:.1f}% of one core"],
            ["watcher, peak memory", f"{watch['rss_kb'] / 1024:.1f} MB over {watch['wall']:.0f} s"],
            ["watcher, CPU per minute", f"{per_minute:.2f} CPU seconds"],
            ["watcher, one pass", f"{once * 1000:.0f} ms"],
        ],
    ) + note


def clamav_table(command: list[str], sets: list[tuple[str, Path]]) -> str:
    clamscan = shutil.which("clamscan")
    if not clamscan:
        return (
            "ClamAV is not installed on this machine, so the ClamAV part is not "
            "measured. The scan numbers above are our own checks only.\n"
        )
    rows = []
    for label, path in sets:
        own = measure([*command, "scan", str(path)])
        call = measure([clamscan, "--infected", "--no-summary", "--recursive", "--", str(path)])
        rows.append([
            label,
            f"{own['wall']:.2f}",
            f"{call['wall']:.2f}",
            f"{call['rss_kb'] / 1024:.1f}",
        ])
    return markdown_table(["set", "our checks, s", "ClamAV, s", "ClamAV peak MB"], rows)


def main() -> int:
    parser = argparse.ArgumentParser(description="Benchmark BIOAEGIS and print Markdown tables")
    parser.add_argument("--reps", type=int, default=3, help="runs per measurement (default 3)")
    parser.add_argument("--seconds", type=int, default=60, help="seconds for the idle and watcher runs")
    parser.add_argument("--small", type=Path, help="small folder (default: 200 generated files)")
    parser.add_argument("--medium", type=Path, default=Path(os.environ.get("BENCH_MEDIUM", DEFAULT_MEDIUM)))
    parser.add_argument("--big", type=Path, default=Path(os.environ.get("BENCH_BIG", DEFAULT_BIG)))
    parser.add_argument("--json", type=Path, help="also write the raw numbers here")
    parser.add_argument(
        "--only",
        default="scan,startup,detection,clean,memory,clamav",
        help="comma-separated parts to run: scan, startup, detection, clean, memory, clamav",
    )
    args = parser.parse_args()
    if args.reps < 1:
        raise SystemExit("--reps must be 1 or more")
    wanted = {part.strip() for part in args.only.split(",") if part.strip()}

    command = bioaegis_command()
    can_drop = drop_caches()
    folder = Path(tempfile.mkdtemp(prefix="bioaegis-bench-"))
    raw: dict[str, object] = {"command": command, "can_drop_cache": can_drop}

    try:
        small = build_small_set(folder / "small") if args.small is None else args.small
        sets = [("small (~200 files)", small)]
        if args.medium.is_dir():
            sets.append(("medium", args.medium))
        if args.big.is_dir():
            sets.append(("big", args.big))

        print("# BIOAEGIS benchmark\n")
        print("## Machine\n")
        print(machine_table(), "\n")
        if "scan" in wanted:
            print("## Scan speed\n")
            table, facts = scan_table(command, sets, args.reps, can_drop)
            raw["scan"] = facts
            print(table)
        if "startup" in wanted:
            print("## Startup\n")
            print(startup_table(command, args.reps), "\n")
        if "detection" in wanted:
            print("## Detection\n")
            print(detection_table(command, folder / "detection", args.reps), "\n")
        if "clean" in wanted:
            print("## Warnings on clean trees\n")
            trees = [("this repo", REPO)]
            if CLEAN_PYTHON.is_dir():
                trees.append(("clean Python install", CLEAN_PYTHON))
            table, repo_clean = clean_tree_table(command, trees)
            print(table)
            if not repo_clean:
                print("\nWARNING: the repo scan reported a finding. That is a bug to fix.\n")
            print()
        if "memory" in wanted:
            print("## Memory and watcher\n")
            print(memory_table(command, args.seconds, folder / "home"), "\n")
        if "clamav" in wanted:
            print("## ClamAV part\n")
            print(clamav_table(command, sets), "\n")
    finally:
        shutil.rmtree(folder, ignore_errors=True)

    if args.json:
        args.json.write_text(json.dumps(raw, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

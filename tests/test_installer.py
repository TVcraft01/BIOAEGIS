"""Check the installer plan for a desktop and a server."""

import os
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
INSTALLER = ROOT / "install.sh"


def _plan(tmp_path: Path, args: list[str]) -> dict[str, str]:
    home = tmp_path / "home"
    home.mkdir()
    quoted = " ".join(f"'{item}'" for item in args)
    script = f"""
set -- {quoted}
source "$INSTALLER"
if desktop_wanted; then desktop=yes; else desktop=no; fi
if write_menu; then menu=yes; else menu=no; fi
if write_autostart; then autostart=yes; else autostart=no; fi
printf '%s\\n' "desktop=$desktop"
printf '%s\\n' "extras=$(desktop_extras)"
printf '%s\\n' "menu=$menu"
printf '%s\\n' "autostart=$autostart"
printf '%s\\n' "program=$PROGRAM_DIR"
printf '%s\\n' "data=$DATA_DIR"
"""
    env = {
        **os.environ,
        "HOME": str(home),
        "BIOAEGIS_TEST_SOURCE": "1",
        "INSTALLER": str(INSTALLER),
    }
    completed = subprocess.run(
        ["bash", "-c", script],
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )
    result: dict[str, str] = {}
    for line in completed.stdout.splitlines():
        key, _, value = line.partition("=")
        result[key] = value
    return result


def test_desktop_install_writes_the_menu_and_startup(tmp_path):
    plan = _plan(tmp_path, [])
    assert plan["desktop"] == "yes"
    assert plan["extras"] == "desktop-qt,updates"
    assert plan["menu"] == "yes"
    assert plan["autostart"] == "yes"


def test_no_desktop_install_skips_the_menu_and_startup(tmp_path):
    plan = _plan(tmp_path, ["--no-desktop"])
    assert plan["desktop"] == "no"
    assert plan["extras"] == "updates"
    assert plan["menu"] == "no"
    assert plan["autostart"] == "no"


def test_program_and_data_are_separate(tmp_path):
    plan = _plan(tmp_path, [])
    home = tmp_path / "home"
    assert plan["program"] == str(home / ".local" / "lib" / "bioaegis")
    assert plan["data"] == str(home / ".local" / "share" / "bioaegis")

#!/usr/bin/env python3
"""Silent single-instance desktop app launcher for AvyVM Control Center."""
from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import time
import urllib.request
import webbrowser
from pathlib import Path

HERE = Path(__file__).resolve().parent
SERVER_PY = HERE / "server.py"
INSTANCE_FILE = HERE / ".instance.json"
APP_PROFILE_DIR = HERE / "app-profile"

BROWSER_CANDIDATES = [
    Path(r"C:\Program Files\BraveSoftware\Brave-Browser\Application\brave.exe"),
    Path(r"C:\Program Files (x86)\BraveSoftware\Brave-Browser\Application\brave.exe"),
    Path(r"C:\Program Files\Google\Chrome\Application\chrome.exe"),
    Path(r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe"),
]


def _port_open(port: int, timeout: float = 0.5) -> bool:
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=timeout):
            return True
    except OSError:
        return False


def _http_alive(url: str) -> bool:
    try:
        with urllib.request.urlopen(url, timeout=1.5) as r:
            return r.status == 200
    except Exception:
        return False


def _existing_instance_url() -> str | None:
    if not INSTANCE_FILE.is_file():
        return None
    try:
        data = json.loads(INSTANCE_FILE.read_text(encoding="utf-8"))
        port = int(data.get("port", 0))
        url = str(data.get("url", ""))
        if port > 0 and url and _port_open(port) and _http_alive(url):
            return url
    except Exception:
        pass
    return None


def _start_server() -> str:
    py_exe = Path(sys.executable)
    pyw_exe = py_exe.with_name("pythonw.exe")
    runner = str(pyw_exe if pyw_exe.is_file() else py_exe)

    # Clear stale instance metadata before spawning
    if INSTANCE_FILE.is_file():
        try:
            INSTANCE_FILE.unlink()
        except OSError:
            pass

    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000) | getattr(subprocess, "DETACHED_PROCESS", 0x00000008)
    subprocess.Popen(
        [runner, str(SERVER_PY)],
        cwd=str(HERE),
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        stdin=subprocess.DEVNULL,
        creationflags=flags,
        close_fds=True,
    )

    deadline = time.monotonic() + 8.0
    while time.monotonic() < deadline:
        url = _existing_instance_url()
        if url:
            return url
        time.sleep(0.15)
    raise RuntimeError("Timed out waiting for AvyVM Control Center backend to start.")


def _open_chromeless_window(url: str) -> None:
    for browser in BROWSER_CANDIDATES:
        if browser.is_file():
            APP_PROFILE_DIR.mkdir(parents=True, exist_ok=True)
            subprocess.Popen(
                [
                    str(browser),
                    f"--app={url}",
                    f"--user-data-dir={APP_PROFILE_DIR}",
                    "--window-size=1280,840",
                    "--no-first-run",
                    "--no-default-browser-check",
                ],
                cwd=str(HERE),
            )
            return
    webbrowser.open(url)


def main() -> int:
    url = _existing_instance_url() or _start_server()
    _open_chromeless_window(url)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

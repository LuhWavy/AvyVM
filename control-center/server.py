#!/usr/bin/env python3
"""AvyVM Control Center loopback HTTP backend (pure Python 3 stdlib)."""
from __future__ import annotations

import argparse
import datetime
import hashlib
import hmac
import json
import os
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List, Optional

HERE = Path(__file__).resolve().parent
PROJECT_ROOT = HERE.parent
AI_CONTROL_DIR = PROJECT_ROOT / "ai-control"
UI_DIR = HERE / "ui"
INSTANCE_FILE = HERE / ".instance.json"
DEFAULT_PROFILE_PATH = AI_CONTROL_DIR / "vm_profile_qemu.json"
MCP_SNIPPET_PATH = AI_CONTROL_DIR / "mcp-config-qemu-snippet.json"
VM_DOWNLOADS_DIR = Path.home() / "Desktop" / "AvyVM" / "VM-Downloads"

if str(AI_CONTROL_DIR) not in sys.path:
    sys.path.insert(0, str(AI_CONTROL_DIR))

from vm_controller import ControllerError, VMController  # noqa: E402
from vm_mcp_server import TOOLS_SPEC  # noqa: E402


AUTO_SYNC_SCRIPT = PROJECT_ROOT / "windows-host" / "qemu" / "auto_sync.py"
AUTO_SYNC_STATUS = PROJECT_ROOT / "windows-host" / "qemu" / ".auto_sync_status.json"
AUTO_SYNC_LOCK = PROJECT_ROOT / "windows-host" / "qemu" / ".auto_sync.lock"
AUTO_SYNC_DROP_DIR = Path.home() / "Desktop" / "AvyVM" / "VM-Drop"


def _win_pid_alive(pid: Optional[int]) -> bool:
    if not pid or pid <= 0:
        return False
    try:
        import ctypes
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        handle = k32.OpenProcess(0x00100000, False, int(pid))
        if not handle:
            return False
        try:
            return k32.WaitForSingleObject(handle, 0) != 0
        finally:
            k32.CloseHandle(handle)
    except Exception:
        return False


class ClipboardSyncManager:
    """Coordinates with the standalone auto_sync.py Host <-> VM daemon (no console window)."""

    def __init__(self, controller_factory: Any, profile_path: Optional[Path] = None) -> None:
        self._make_ctrl = controller_factory
        self._profile_path = Path(profile_path) if profile_path else DEFAULT_PROFILE_PATH
        self._lock = threading.Lock()
        self.last_error: Optional[str] = None

    def _read_status_file(self) -> Dict[str, Any]:
        for path in (AUTO_SYNC_STATUS, AUTO_SYNC_LOCK):
            try:
                if path.is_file():
                    data = json.loads(path.read_text(encoding="utf-8"))
                    if isinstance(data, dict):
                        return data
            except Exception:
                pass
        return {}

    def _active_pid(self) -> Optional[int]:
        data = self._read_status_file()
        pid = data.get("pid")
        try:
            pid_int = int(pid) if pid is not None else None
        except (TypeError, ValueError):
            pid_int = None
        if pid_int and _win_pid_alive(pid_int):
            if AUTO_SYNC_STATUS.is_file():
                try:
                    st = json.loads(AUTO_SYNC_STATUS.read_text(encoding="utf-8"))
                    if st.get("running") is False:
                        return None
                except Exception:
                    pass
            return pid_int
        return None

    def status(self) -> Dict[str, Any]:
        with self._lock:
            pid = self._active_pid()
            running = pid is not None
            data: Dict[str, Any] = {}
            if AUTO_SYNC_STATUS.is_file():
                try:
                    data = json.loads(AUTO_SYNC_STATUS.read_text(encoding="utf-8"))
                except Exception:
                    data = {}

            connected = bool(data.get("connected", False)) if running else False
            if not running:
                last_event = "Stopped"
            elif connected:
                direction = data.get("last_direction")
                kind = data.get("last_kind")
                detail = data.get("last_detail")
                if direction and detail:
                    arrow = "Host -> VM" if direction == "host_to_vm" else "VM -> Host"
                    last_event = f"Connected · {arrow} ({kind}: {detail})"
                else:
                    last_event = "Connected (instant text & files + VM-Drop)"
            else:
                last_event = "Running · waiting for guest SSH/deskbridge"

            return {
                "running": running,
                "connected": connected,
                "pid": pid,
                "last_event": last_event,
                "last_error": data.get("last_error") if running else self.last_error,
                "sync_count": int(data.get("synced_count", 0)) if data else 0,
                "drop_dir": str(data.get("drop_dir") or AUTO_SYNC_DROP_DIR),
            }

    def start(self, interval: float = 1.6) -> Dict[str, Any]:
        del interval
        with self._lock:
            if self._active_pid() is not None:
                return self.status()
            if not AUTO_SYNC_SCRIPT.is_file():
                self.last_error = f"Missing {AUTO_SYNC_SCRIPT}"
                return self.status()
            py_dir = Path(sys.executable).parent
            pyw = py_dir / "pythonw.exe"
            exe = str(pyw) if pyw.is_file() else sys.executable
            flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
            subprocess.Popen(
                [exe, str(AUTO_SYNC_SCRIPT), "--profile", str(self._profile_path)],
                cwd=str(AUTO_SYNC_SCRIPT.parent),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                creationflags=flags,
            )
            self.last_error = None
        for _ in range(10):
            if self._active_pid() is not None:
                break
            time.sleep(0.1)
        return self.status()

    def stop(self) -> Dict[str, Any]:
        with self._lock:
            pid = self._active_pid()
            if pid:
                try:
                    subprocess.run(
                        ["taskkill.exe", "/PID", str(pid), "/T", "/F"],
                        capture_output=True,
                        timeout=5,
                        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                    )
                except Exception as exc:
                    self.last_error = str(exc)
            if AUTO_SYNC_STATUS.is_file():
                try:
                    data = json.loads(AUTO_SYNC_STATUS.read_text(encoding="utf-8"))
                    data["running"] = False
                    data["connected"] = False
                    AUTO_SYNC_STATUS.write_text(json.dumps(data, indent=2), encoding="utf-8")
                except Exception:
                    pass
        return self.status()


class AppState:
    """Thread-safe shared state for the Control Center HTTP server."""

    def __init__(self, profile_path: Path, auth_token: str, auto_exit: bool) -> None:
        self.profile_path = profile_path
        self.auth_token = auth_token
        self.auto_exit = auto_exit
        self.lock = threading.RLock()
        self.last_heartbeat = time.monotonic()
        self.seen_client = False
        self.shutdown_event = threading.Event()
        self.httpd: Optional[ThreadingHTTPServer] = None
        self.clipboard_sync = ClipboardSyncManager(self.make_controller, self.profile_path)

    def make_controller(self) -> VMController:
        return VMController(profile_path=self.profile_path)

    def touch_heartbeat(self) -> None:
        self.seen_client = True
        self.last_heartbeat = time.monotonic()


def _sanitize_filename(name: str) -> str:
    base = os.path.basename(urllib.parse.unquote(name or "").strip())
    if not base or base in (".", "..") or any(ch in base for ch in '<>:"/\\|?*\0'):
        raise ControllerError(f"Invalid filename: {name!r}")
    return base


def _mime_type(path: Path) -> str:
    ext = path.suffix.lower()
    return {
        ".html": "text/html; charset=utf-8",
        ".css": "text/css; charset=utf-8",
        ".js": "application/javascript; charset=utf-8",
        ".png": "image/png",
        ".ico": "image/x-icon",
        ".json": "application/json; charset=utf-8",
    }.get(ext, "application/octet-stream")


def build_handler(state: AppState):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:
            return

        def _send_bytes(self, code: int, body: bytes, content_type: str, extra_headers: Optional[Dict[str, str]] = None) -> None:
            self.send_response(code)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            if extra_headers:
                for k, v in extra_headers.items():
                    self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def _send_json(self, code: int, payload: Any) -> None:
            raw = json.dumps(payload, indent=2).encode("utf-8")
            self._send_bytes(code, raw, "application/json; charset=utf-8")

        def _require_auth(self) -> bool:
            token = self.headers.get("X-Control-Token", "")
            if not token or not hmac.compare_digest(token, state.auth_token):
                self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error": "Forbidden: missing or invalid X-Control-Token"})
                return False
            return True

        def _read_json_body(self, max_bytes: int = 2 * 1024 * 1024) -> Dict[str, Any]:
            cl = self.headers.get("Content-Length")
            if not cl or not cl.isdigit():
                return {}
            length = int(cl)
            if length > max_bytes:
                raise ControllerError(f"Request payload too large ({length} bytes)")
            raw = self.rfile.read(length) if length > 0 else b""
            if not raw.strip():
                return {}
            return json.loads(raw.decode("utf-8"))

        def do_GET(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path
            qs = urllib.parse.parse_qs(parsed.query)

            # Static UI routes (loopback only)
            if not path.startswith("/api/"):
                rel = "index.html" if path in ("/", "") else path.lstrip("/")
                target = (UI_DIR / rel).resolve()
                if not str(target).startswith(str(UI_DIR.resolve())) or not target.is_file():
                    self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "Not found"})
                    return
                if target.name == "index.html":
                    state.touch_heartbeat()
                    html = target.read_text(encoding="utf-8")
                    meta = f'<meta name="cc-token" content="{state.auth_token}">'
                    html = html.replace("<!--CC_TOKEN_META-->", meta, 1)
                    self._send_bytes(HTTPStatus.OK, html.encode("utf-8"), "text/html; charset=utf-8")
                    return
                self._send_bytes(HTTPStatus.OK, target.read_bytes(), _mime_type(target))
                return

            if not self._require_auth():
                return

            try:
                ctrl = state.make_controller()
                if path == "/api/status":
                    st = ctrl.status(check_ssh=True)
                    try:
                        dbg = ctrl.debug_server("status") if st["ssh"]["reachable"] else {"running": False, "listening": False}
                    except Exception:
                        dbg = {"running": False, "listening": False}
                    self._send_json(HTTPStatus.OK, {
                        "ok": True,
                        **st,
                        "debug_server": dbg,
                        "clipboard_sync": state.clipboard_sync.status(),
                        "profile_summary": {
                            "qemu_memory_mb": ctrl.profile.qemu_memory_mb,
                            "qemu_cpu_brand": ctrl.profile.qemu_cpu_brand,
                            "qemu_stealth": ctrl.profile.qemu_stealth,
                            "qemu_usb_tablet": ctrl.profile.qemu_usb_tablet,
                            "qemu_oem_tables": ctrl.profile.qemu_oem_tables,
                            "ai_work_dir": ctrl.profile.ai_work_dir,
                        },
                    })
                    return

                if path == "/api/screenshot":
                    shot_dir = HERE / ".tmp" / f"shot-{secrets.token_hex(6)}"
                    shot_dir.mkdir(parents=True, exist_ok=True)
                    try:
                        out = shot_dir / "frame.png"
                        with state.lock:
                            ctrl.screenshot(str(out), include_base64=False)
                        data = out.read_bytes()
                    finally:
                        shutil.rmtree(shot_dir, ignore_errors=True)
                    self._send_bytes(HTTPStatus.OK, data, "image/png")
                    return

                if path == "/api/workspace":
                    rel = (qs.get("path") or [""])[0]
                    self._send_json(HTTPStatus.OK, ctrl.workspace("list", rel_path=rel))
                    return

                if path == "/api/workspace/read":
                    rel = (qs.get("path") or [""])[0]
                    enc = (qs.get("encoding") or ["utf-8"])[0]
                    self._send_json(HTTPStatus.OK, ctrl.workspace("read", rel_path=rel, encoding=enc))
                    return

                if path == "/api/clipboard":
                    refresh = (qs.get("refresh") or ["1"])[0] == "1"
                    vm_clip = None
                    vm_err = None
                    if refresh:
                        try:
                            vm_clip = ctrl.clipboard("get_vm")
                        except ControllerError as exc:
                            vm_err = str(exc)
                    self._send_json(HTTPStatus.OK, {
                        "ok": True,
                        "vm_clipboard": vm_clip,
                        "vm_error": vm_err,
                        "clipboard_sync": state.clipboard_sync.status(),
                    })
                    return

                if path == "/api/scyllahide":
                    prof = (qs.get("profile") or [None])[0]
                    profs = ctrl.scyllahide_config("list_profiles")
                    cur = ctrl.scyllahide_config("get", profile=prof)
                    self._send_json(HTTPStatus.OK, {
                        "ok": True,
                        "ini_path": cur.get("ini_path"),
                        "current_profile": cur.get("current_profile"),
                        "selected_profile": cur.get("profile"),
                        "profiles": profs.get("profiles", []),
                        "settings": cur.get("settings", {}),
                    })
                    return

                if path == "/api/debug-server":
                    self._send_json(HTTPStatus.OK, ctrl.debug_server("status"))
                    return

                if path == "/api/processes":
                    flt = (qs.get("filter") or [""])[0]
                    net = (qs.get("network") or ["1"])[0] != "0"
                    self._send_json(HTTPStatus.OK, ctrl.proc_list(filter_name=flt, include_network=net, include_cmdline=True))
                    return

                if path == "/api/processes/inspect":
                    tgt = (qs.get("target") or [""])[0]
                    self._send_json(HTTPStatus.OK, ctrl.proc_inspect(tgt, include_dlls=True, include_network=True))
                    return

                if path == "/api/snapshots":
                    self._send_json(HTTPStatus.OK, ctrl.snapshot_list())
                    return

                if path == "/api/profile":
                    prof_res = ctrl.profile_config("get")
                    snippet = ""
                    if MCP_SNIPPET_PATH.is_file():
                        snippet = MCP_SNIPPET_PATH.read_text(encoding="utf-8")
                    self._send_json(HTTPStatus.OK, {
                        **prof_res,
                        "mcp_snippet": snippet,
                        "mcp_tools": [{"name": t["name"], "description": t["description"]} for t in TOOLS_SPEC],
                    })
                    return

                self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": f"Unknown API endpoint: {path}"})

            except ControllerError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": str(exc), "details": exc.details})
            except Exception as exc:
                self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"ok": False, "error": f"{type(exc).__name__}: {exc}"})

        def do_POST(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path

            if not path.startswith("/api/"):
                self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "Not found"})
                return
            if not self._require_auth():
                return

            try:
                ctrl = state.make_controller()

                if path == "/api/files/upload":
                    cl = self.headers.get("Content-Length")
                    if not cl or not cl.isdigit():
                        raise ControllerError("Missing Content-Length for file upload.")
                    size = int(cl)
                    if size <= 0 or size > 256 * 1024 * 1024:
                        raise ControllerError("File upload size must be between 1 byte and 256 MiB.")
                    filename = _sanitize_filename(self.headers.get("X-Filename", ""))
                    subdir = self.headers.get("X-Dest-Subdir", "Inbox").strip() or "Inbox"
                    clean_sub = ctrl._validate_rel_path(subdir)
                    payload = self.rfile.read(size)
                    sha = hashlib.sha256(payload).hexdigest()

                    dest_dir = ctrl.profile.ai_work_dir.rstrip("\\") + (f"\\{clean_sub}" if clean_sub else "")
                    remote_path = f"{dest_dir}\\{filename}"
                    ctrl.exec(f"New-Item -ItemType Directory -Force -Path '{dest_dir}' | Out-Null", powershell=True, timeout=20)
                    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
                        local_tmp = Path(td) / filename
                        local_tmp.write_bytes(payload)
                        ctrl.upload(str(local_tmp), remote_path, timeout=240)
                    clipboard_staged = False
                    if self.headers.get("X-Clipboard-Copy", "1") != "0":
                        try:
                            st_res = ctrl.exec(
                                rf'& "C:\Users\Alex\Tools\StealthVM\deskbridge.exe" --set-files "{remote_path}"',
                                powershell=True,
                                timeout=8,
                            )
                            clipboard_staged = bool(st_res.get("ok"))
                        except Exception:
                            clipboard_staged = False
                    self._send_json(HTTPStatus.OK, {
                        "ok": True,
                        "filename": filename,
                        "remote_path": remote_path,
                        "size_bytes": len(payload),
                        "sha256": sha,
                        "clipboard_staged": clipboard_staged,
                    })
                    return

                # Always drain JSON request body before handling any non-upload POST so HTTP/1.1 keep-alive stays synced.
                body = self._read_json_body()

                if path == "/api/heartbeat":
                    state.touch_heartbeat()
                    self._send_json(HTTPStatus.OK, {"ok": True})
                    return

                if path == "/api/shutdown":
                    self._send_json(HTTPStatus.OK, {"ok": True, "message": "Control Center server shutting down."})
                    state.shutdown_event.set()
                    if state.httpd:
                        threading.Thread(target=state.httpd.shutdown, daemon=True).start()
                    return

                if path == "/api/lifecycle":
                    act = str(body.get("action", "")).lower()
                    if act == "start":
                        res = ctrl.start(
                            headless=bool(body.get("headless", False)),
                            memory_mb=body.get("memory_mb"),
                            cpu_brand=body.get("cpu_brand"),
                            wait_for_ssh=bool(body.get("wait", True)),
                            wait_timeout=int(body.get("timeout", 120)),
                        )
                    elif act == "stop":
                        res = ctrl.stop(
                            acpi=bool(body.get("acpi", True)),
                            wait=bool(body.get("wait", True)),
                            wait_timeout=int(body.get("timeout", 90)),
                        )
                    elif act == "resume":
                        res = ctrl.resume()
                    elif act == "reboot":
                        # For QEMU WHPX reliability, soft stop + start guarantees clean cold UEFI boot
                        if ctrl._backend() == "qemu" and not bool(body.get("raw_reset", False)):
                            ctrl.stop(acpi=True, wait=True, wait_timeout=90)
                            res = ctrl.start(wait_for_ssh=True, wait_timeout=120)
                            res["action"] = "reboot"
                            res["method"] = "clean_cold_cycle"
                        else:
                            res = ctrl.reboot(hard=bool(body.get("hard", False)))
                    else:
                        raise ControllerError(f"Unknown lifecycle action: {act}")
                    self._send_json(HTTPStatus.OK, res)
                    return

                if path == "/api/screenshot/save":
                    VM_DOWNLOADS_DIR.mkdir(parents=True, exist_ok=True)
                    ts = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
                    out = VM_DOWNLOADS_DIR / f"vm-shot-{ts}.png"
                    with state.lock:
                        res = ctrl.screenshot(str(out), include_base64=False)
                    self._send_json(HTTPStatus.OK, res)
                    return

                if path == "/api/hid/type":
                    out: Dict[str, Any] = {"ok": True}
                    if body.get("text"):
                        out["type"] = ctrl.type_text(str(body["text"]))
                    if body.get("key"):
                        out["key"] = ctrl.send_key(str(body["key"]))
                    if "type" not in out and "key" not in out:
                        raise ControllerError("Provide 'text' and/or 'key'.")
                    self._send_json(HTTPStatus.OK, out)
                    return

                if path == "/api/hid/mouse":
                    res = ctrl.mouse(
                        action=str(body["action"]),
                        x=body.get("x"),
                        y=body.get("y"),
                        button=str(body.get("button", "left")),
                        screen_width=int(body.get("screen_width", 1920)),
                        screen_height=int(body.get("screen_height", 1080)),
                        x2=body.get("x2"),
                        y2=body.get("y2"),
                        scroll_clicks=int(body.get("scroll_clicks", 3)),
                    )
                    self._send_json(HTTPStatus.OK, res)
                    return

                if path == "/api/gui/launch":
                    res = ctrl.gui_launch(
                        target=str(body["target"]),
                        args=str(body.get("args", "")),
                        workdir=str(body.get("workdir", "")),
                        wait_sec=float(body.get("wait_sec", 0.6)),
                    )
                    self._send_json(HTTPStatus.OK, res)
                    return

                if path == "/api/ssh-shell":
                    ssh_args = " ".join(
                        [f'"{ctrl.ssh_bin}"', "-p", str(ctrl.profile.ssh_port), "-i", f'"{ctrl.profile.ssh_key}"',
                         f"{ctrl.profile.ssh_user}@{ctrl.profile.ssh_host}"]
                    )
                    wt = shutil.which("wt.exe")
                    if wt:
                        subprocess.Popen([wt, "cmd.exe", "/k", ssh_args])
                    else:
                        subprocess.Popen(
                            ["cmd.exe", "/k", ssh_args],
                            creationflags=subprocess.CREATE_NEW_CONSOLE,  # type: ignore[attr-defined]
                        )
                    self._send_json(HTTPStatus.OK, {"ok": True, "action": "ssh_shell_opened"})
                    return

                if path == "/api/exec":
                    res = ctrl.exec(
                        command=str(body["command"]),
                        powershell=bool(body.get("powershell", False)),
                        timeout=int(body.get("timeout", 60)),
                    )
                    self._send_json(HTTPStatus.OK, res)
                    return

                if path == "/api/workspace/write":
                    res = ctrl.workspace(
                        "write",
                        rel_path=str(body["rel_path"]),
                        content=str(body.get("content", "")),
                        encoding=str(body.get("encoding", "utf-8")),
                    )
                    self._send_json(HTTPStatus.OK, res)
                    return

                if path == "/api/workspace/mkdir":
                    res = ctrl.workspace("mkdir", rel_path=str(body["rel_path"]))
                    self._send_json(HTTPStatus.OK, res)
                    return

                if path == "/api/workspace/delete":
                    res = ctrl.workspace("delete", rel_path=str(body["rel_path"]))
                    self._send_json(HTTPStatus.OK, res)
                    return

                if path == "/api/files/download":
                    remote = str(body["remote_path"])
                    VM_DOWNLOADS_DIR.mkdir(parents=True, exist_ok=True)
                    name = Path(remote.replace("\\", "/")).name
                    dst = VM_DOWNLOADS_DIR / name
                    res = ctrl.download(remote, str(dst), recursive=bool(body.get("recursive", False)))
                    self._send_json(HTTPStatus.OK, res)
                    return

                if path == "/api/clipboard":
                    act = str(body.get("action", "")).lower()
                    if act == "sync_start":
                        st = state.clipboard_sync.start()
                        self._send_json(HTTPStatus.OK, {"ok": True, "clipboard_sync": st})
                        return
                    if act == "sync_stop":
                        st = state.clipboard_sync.stop()
                        self._send_json(HTTPStatus.OK, {"ok": True, "clipboard_sync": st})
                        return
                    res = ctrl.clipboard(act, text=body.get("text"))
                    res["clipboard_sync"] = state.clipboard_sync.status()
                    self._send_json(HTTPStatus.OK, res)
                    return

                if path == "/api/scyllahide":
                    res = ctrl.scyllahide_config(
                        action=str(body.get("action", "get")),
                        profile=body.get("profile"),
                        settings=body.get("settings"),
                    )
                    self._send_json(HTTPStatus.OK, res)
                    return

                if path == "/api/stealth-mode":
                    res = ctrl.stealth_mode(str(body.get("state", "on")))
                    self._send_json(HTTPStatus.OK, res)
                    return

                if path == "/api/debug-server":
                    res = ctrl.debug_server(str(body.get("action", "status")), port=body.get("port"))
                    self._send_json(HTTPStatus.OK, res)
                    return

                if path == "/api/benchmark":
                    suite = str(body.get("suite", "vm-audit"))
                    checks = body.get("checks")
                    res = ctrl.run_benchmark(suite, checks=checks, sleep_sec=int(body.get("sleep_sec", 2)), timeout=300)
                    self._send_json(HTTPStatus.OK, res)
                    return

                if path == "/api/memory-dump":
                    VM_DOWNLOADS_DIR.mkdir(parents=True, exist_ok=True)
                    ts = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
                    fname = _sanitize_filename(body.get("filename") or f"vm-ram-{ts}.elf")
                    out = VM_DOWNLOADS_DIR / fname
                    res = ctrl.memory_dump(str(out), fmt=str(body.get("format", "elf")), paging=bool(body.get("paging", False)))
                    self._send_json(HTTPStatus.OK, res)
                    return

                if path == "/api/re/triage":
                    res = ctrl.re_triage(
                        path=str(body["path"]),
                        run_floss=bool(body.get("run_floss", False)),
                        max_strings=int(body.get("max_strings", 40)),
                    )
                    self._send_json(HTTPStatus.OK, res)
                    return

                if path == "/api/debug/attach":
                    res = ctrl.debug_attach(
                        pid=int(body["pid"]),
                        cdb_cmd=str(body.get("cdb_cmd", ".echo === MODULES ===; lm; .echo === STACKS ===; ~* k 10; r; qd")),
                        non_invasive=bool(body.get("non_invasive", True)),
                    )
                    self._send_json(HTTPStatus.OK, res)
                    return

                if path == "/api/snapshots":
                    act = str(body.get("action", "")).lower()
                    name = str(body.get("name", "")).strip()
                    if not name:
                        raise ControllerError("Snapshot name is required.")
                    if act == "take":
                        res = ctrl.snapshot_take(name, description=str(body.get("description", "")))
                    elif act == "restore":
                        res = ctrl.snapshot_restore(name)
                    elif act == "delete":
                        res = ctrl.snapshot_delete(name)
                    elif act == "stop_and_take":
                        was_running = ctrl.get_power_state().get("power_state") == "running"
                        if was_running:
                            ctrl.stop(acpi=True, wait=True, wait_timeout=90)
                        snap = ctrl.snapshot_take(name, description=str(body.get("description", "")))
                        restarted = None
                        if was_running or bool(body.get("restart", True)):
                            restarted = ctrl.start(wait_for_ssh=True, wait_timeout=150)
                        res = {"ok": True, "action": "stop_and_take", "snapshot": snap, "restarted": restarted}
                    else:
                        raise ControllerError(f"Unknown snapshot action: {act}")
                    self._send_json(HTTPStatus.OK, res)
                    return

                if path == "/api/profile":
                    updates = body.get("updates")
                    with state.lock:
                        res = ctrl.profile_config("set", updates=updates)
                    self._send_json(HTTPStatus.OK, res)
                    return

                self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": f"Unknown API endpoint: {path}"})

            except ControllerError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": str(exc), "details": exc.details})
            except Exception as exc:
                self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"ok": False, "error": f"{type(exc).__name__}: {exc}"})

    return Handler


def _auto_exit_watchdog(state: AppState, idle_timeout: float = 45.0) -> None:
    while not state.shutdown_event.wait(5.0):
        if state.auto_exit and state.seen_client:
            if time.monotonic() - state.last_heartbeat > idle_timeout:
                state.shutdown_event.set()
                if state.httpd:
                    state.httpd.shutdown()
                return


def write_instance_file(port: int, pid: int) -> None:
    INSTANCE_FILE.write_text(json.dumps({"port": port, "pid": pid, "url": f"http://127.0.0.1:{port}/"}), encoding="utf-8")


def remove_instance_file() -> None:
    try:
        if INSTANCE_FILE.is_file():
            INSTANCE_FILE.unlink()
    except OSError:
        pass


def main() -> int:
    parser = argparse.ArgumentParser(description="AvyVM Control Center HTTP server.")
    parser.add_argument("--port", type=int, default=47890, help="Preferred loopback port (falls back to ephemeral if busy)")
    parser.add_argument("--profile", type=Path, default=DEFAULT_PROFILE_PATH)
    parser.add_argument("--no-auto-exit", action="store_true", help="Do not auto-exit when UI closes")
    args = parser.parse_args()

    token = secrets.token_urlsafe(24)
    state = AppState(profile_path=args.profile, auth_token=token, auto_exit=not args.no_auto_exit)
    handler_cls = build_handler(state)

    try:
        httpd = ThreadingHTTPServer(("127.0.0.1", args.port), handler_cls)
    except OSError:
        httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)

    state.httpd = httpd
    bound_port = httpd.server_address[1]
    write_instance_file(bound_port, os.getpid())
    print(json.dumps({"ok": True, "url": f"http://127.0.0.1:{bound_port}/", "port": bound_port}), flush=True)

    if state.auto_exit:
        threading.Thread(target=_auto_exit_watchdog, args=(state,), daemon=True).start()

    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        remove_instance_file()
        httpd.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

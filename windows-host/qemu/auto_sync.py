#!/usr/bin/env python3
"""Always-on low-latency Host <-> VM clipboard and drop-folder bridge.

Connects to ``deskbridge.exe --relay`` inside the guest over a single persistent
OpenSSH channel so host clipboard text/files (``CF_HDROP``) and files dropped
into ``Desktop\\VM-Drop`` sync into the VM in ~100 ms with zero per-paste SSH
process spawning and zero SPICE/vdagent/qemu-ga components inside the guest.
"""

from __future__ import annotations

import argparse
import base64
import ctypes
from ctypes import wintypes
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import queue
import socket
import subprocess
import sys
import threading
import time
from typing import Any, Dict, List, Optional, Sequence, Tuple


QEMU_DIR = Path(__file__).resolve().parent
REPO_ROOT = QEMU_DIR.parent.parent
DEFAULT_PROFILE = REPO_ROOT / "ai-control" / "vm_profile_qemu.json"
STATUS_FILE = QEMU_DIR / ".auto_sync_status.json"
LOCK_FILE = QEMU_DIR / ".auto_sync.lock"
MANIFEST_FILE = QEMU_DIR / ".vm_drop_manifest.json"
DROP_QUEUE_FILE = QEMU_DIR / ".qemu_drop_queue.jsonl"

DROP_DIR = Path(os.path.expanduser("~")) / "Desktop" / "AvyVM" / "VM-Drop"
DOWNLOADS_DIR = Path(os.path.expanduser("~")) / "Desktop" / "AvyVM" / "VM-Downloads"
GUEST_DESKTOP_DIR = r"C:\Users\Alex\Desktop"
GUEST_INBOX_DIR = r"C:\Users\Alex\Desktop\ai work\Inbox"
GUEST_DESKBRIDGE = r"C:\Users\Alex\Tools\StealthVM\deskbridge.exe"

MAX_FILE_BYTES = 512 * 1024 * 1024       # 512 MiB max drop/clipboard transfer
INLINE_STREAM_MAX_BYTES = 32 * 1024 * 1024  # <= 32 MiB streams directly over pipe (<150ms)
STREAM_CHUNK_BYTES = 256 * 1024          # 256 KiB binary frame per pipe chunk
MAX_TEXT_BYTES = 2 * 1024 * 1024         # 2 MiB clipboard text
MUTEX_NAME = "Local\\StealthVMAutoSyncDaemon"

CF_UNICODETEXT = 13
CF_HDROP = 15
GMEM_MOVEABLE = 0x0002
GMEM_ZEROINIT = 0x0040
GHND = GMEM_MOVEABLE | GMEM_ZEROINIT
PROCESS_SYNCHRONIZE = 0x00100000
WAIT_OBJECT_0 = 0
CREATE_NO_WINDOW = 0x08000000


class DROPFILES(ctypes.Structure):
    _fields_ = [
        ("pFiles", wintypes.DWORD),
        ("pt", wintypes.POINT),
        ("fNC", wintypes.BOOL),
        ("fWide", wintypes.BOOL),
    ]


kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
user32 = ctypes.WinDLL("user32", use_last_error=True)
shell32 = ctypes.WinDLL("shell32", use_last_error=True)

kernel32.CreateMutexW.argtypes = [ctypes.c_void_p, wintypes.BOOL, wintypes.LPCWSTR]
kernel32.CreateMutexW.restype = wintypes.HANDLE
kernel32.GlobalAlloc.argtypes = [wintypes.UINT, ctypes.c_size_t]
kernel32.GlobalAlloc.restype = ctypes.c_void_p
kernel32.GlobalLock.argtypes = [ctypes.c_void_p]
kernel32.GlobalLock.restype = ctypes.c_void_p
kernel32.GlobalUnlock.argtypes = [ctypes.c_void_p]
kernel32.GlobalUnlock.restype = wintypes.BOOL
kernel32.GlobalFree.argtypes = [ctypes.c_void_p]
kernel32.GlobalFree.restype = ctypes.c_void_p
kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
kernel32.OpenProcess.restype = wintypes.HANDLE
kernel32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
kernel32.WaitForSingleObject.restype = wintypes.DWORD
kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
kernel32.CloseHandle.restype = wintypes.BOOL

user32.GetClipboardSequenceNumber.argtypes = []
user32.GetClipboardSequenceNumber.restype = wintypes.DWORD
user32.OpenClipboard.argtypes = [wintypes.HWND]
user32.OpenClipboard.restype = wintypes.BOOL
user32.CloseClipboard.argtypes = []
user32.CloseClipboard.restype = wintypes.BOOL
user32.EmptyClipboard.argtypes = []
user32.EmptyClipboard.restype = wintypes.BOOL
user32.IsClipboardFormatAvailable.argtypes = [wintypes.UINT]
user32.IsClipboardFormatAvailable.restype = wintypes.BOOL
user32.GetClipboardData.argtypes = [wintypes.UINT]
user32.GetClipboardData.restype = ctypes.c_void_p
user32.SetClipboardData.argtypes = [wintypes.UINT, ctypes.c_void_p]
user32.SetClipboardData.restype = ctypes.c_void_p

shell32.DragQueryFileW.argtypes = [ctypes.c_void_p, wintypes.UINT, wintypes.LPWSTR, wintypes.UINT]
shell32.DragQueryFileW.restype = wintypes.UINT


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def is_pid_alive(pid: Optional[int]) -> bool:
    if not pid or pid <= 0:
        return False
    handle = kernel32.OpenProcess(PROCESS_SYNCHRONIZE, False, int(pid))
    if not handle:
        return False
    try:
        res = kernel32.WaitForSingleObject(handle, 0)
        return res != WAIT_OBJECT_0
    finally:
        kernel32.CloseHandle(handle)


def load_profile(path: Path) -> Dict[str, Any]:
    data = json.loads(path.read_text(encoding="utf-8"))
    ssh_key = str(data.get("ssh_key", "")).strip()
    if not ssh_key:
        candidate = REPO_ROOT / "ai-control" / "keys" / "vm_ed25519"
        if candidate.is_file():
            ssh_key = str(candidate)
    return {
        "ssh_host": str(data.get("ssh_host", "127.0.0.1")),
        "ssh_port": int(data.get("ssh_port", 2223)),
        "ssh_user": str(data.get("ssh_user", "Alex")),
        "ssh_key": ssh_key,
    }


def detect_openssh(name: str) -> str:
    candidate = Path(r"C:\Windows\System32\OpenSSH") / f"{name}.exe"
    return str(candidate) if candidate.is_file() else f"{name}.exe"


def tcp_open(host: str, port: int, timeout: float = 0.5) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def read_host_clipboard() -> Tuple[Optional[str], Any]:
    """Return ('files', [paths]), ('text', str), or (None, None)."""
    has_files = bool(user32.IsClipboardFormatAvailable(CF_HDROP))
    has_text = bool(user32.IsClipboardFormatAvailable(CF_UNICODETEXT))
    if not has_files and not has_text:
        return None, None

    for _ in range(5):
        if user32.OpenClipboard(None):
            try:
                if has_files:
                    h_drop = user32.GetClipboardData(CF_HDROP)
                    if h_drop:
                        count = shell32.DragQueryFileW(h_drop, 0xFFFFFFFF, None, 0)
                        paths: List[str] = []
                        for i in range(count):
                            length = shell32.DragQueryFileW(h_drop, i, None, 0)
                            if length <= 0:
                                continue
                            buf = ctypes.create_unicode_buffer(length + 1)
                            if shell32.DragQueryFileW(h_drop, i, buf, length + 1) > 0:
                                paths.append(buf.value)
                        if paths:
                            return "files", paths
                if has_text:
                    h_mem = user32.GetClipboardData(CF_UNICODETEXT)
                    if h_mem:
                        ptr = kernel32.GlobalLock(h_mem)
                        if ptr:
                            try:
                                text = ctypes.wstring_at(ptr)
                            finally:
                                kernel32.GlobalUnlock(h_mem)
                            return "text", text
                return None, None
            finally:
                user32.CloseClipboard()
        time.sleep(0.02)
    return None, None


def write_host_text(text: str) -> Optional[int]:
    encoded = text.encode("utf-16-le") + b"\x00\x00"
    for _ in range(5):
        if user32.OpenClipboard(None):
            h_mem = None
            try:
                if not user32.EmptyClipboard():
                    return None
                h_mem = kernel32.GlobalAlloc(GMEM_MOVEABLE, len(encoded))
                if not h_mem:
                    return None
                ptr = kernel32.GlobalLock(h_mem)
                if not ptr:
                    kernel32.GlobalFree(h_mem)
                    h_mem = None
                    return None
                ctypes.memmove(ptr, encoded, len(encoded))
                kernel32.GlobalUnlock(h_mem)
                if not user32.SetClipboardData(CF_UNICODETEXT, h_mem):
                    kernel32.GlobalFree(h_mem)
                    h_mem = None
                    return None
                h_mem = None  # owned by OS
            finally:
                user32.CloseClipboard()
            return int(user32.GetClipboardSequenceNumber())
        time.sleep(0.02)
    return None


def write_host_files(paths: Sequence[str]) -> Optional[int]:
    if not paths:
        return None
    joined = ("\x00".join(paths) + "\x00\x00").encode("utf-16-le")
    total_size = ctypes.sizeof(DROPFILES) + len(joined)
    for _ in range(5):
        if user32.OpenClipboard(None):
            h_mem = None
            try:
                if not user32.EmptyClipboard():
                    return None
                h_mem = kernel32.GlobalAlloc(GHND, total_size)
                if not h_mem:
                    return None
                ptr = kernel32.GlobalLock(h_mem)
                if not ptr:
                    kernel32.GlobalFree(h_mem)
                    h_mem = None
                    return None
                df = DROPFILES.from_address(ptr)
                df.pFiles = ctypes.sizeof(DROPFILES)
                df.fWide = True
                ctypes.memmove(ptr + ctypes.sizeof(DROPFILES), joined, len(joined))
                kernel32.GlobalUnlock(h_mem)
                if not user32.SetClipboardData(CF_HDROP, h_mem):
                    kernel32.GlobalFree(h_mem)
                    h_mem = None
                    return None
                h_mem = None
            finally:
                user32.CloseClipboard()
            return int(user32.GetClipboardSequenceNumber())
        time.sleep(0.02)
    return None


def _win_to_scp_remote(guest_dir: str) -> str:
    norm = guest_dir.replace("\\", "/")
    if not norm.endswith("/"):
        norm += "/"
    return norm


def _scp_base(scp_bin: str, profile: Dict[str, Any]) -> List[str]:
    cmd = [
        scp_bin,
        "-q",
        "-P", str(profile["ssh_port"]),
        "-o", "BatchMode=yes",
        "-o", "StrictHostKeyChecking=no",
        "-o", "UserKnownHostsFile=/dev/null",
        "-o", "LogLevel=ERROR",
        "-o", "ConnectTimeout=5",
    ]
    if profile["ssh_key"]:
        cmd.extend(["-i", profile["ssh_key"]])
    return cmd


def scp_upload_files(
    scp_bin: str,
    profile: Dict[str, Any],
    local_paths: Sequence[Path],
    guest_dir: str = GUEST_INBOX_DIR,
) -> List[str]:
    """Upload host files/folders <= MAX_FILE_BYTES into guest_dir via SFTP scp."""
    files = [p for p in local_paths if p.is_file() and p.stat().st_size <= MAX_FILE_BYTES]
    dirs = [p for p in local_paths if p.is_dir()]
    if not files and not dirs:
        return []
    remote_dir = _win_to_scp_remote(guest_dir)
    target = f"{profile['ssh_user']}@{profile['ssh_host']}:{remote_dir}"
    uploaded: List[str] = []
    if files:
        cmd = _scp_base(scp_bin, profile) + [str(p) for p in files] + [target]
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=180,
            creationflags=CREATE_NO_WINDOW,
        )
        if proc.returncode != 0:
            raise RuntimeError(proc.stderr.strip() or proc.stdout.strip() or f"scp upload exit {proc.returncode}")
        uploaded.extend(os.path.join(guest_dir, p.name) for p in files)
    for d in dirs:
        cmd = _scp_base(scp_bin, profile) + ["-r", str(d), target]
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=300,
            creationflags=CREATE_NO_WINDOW,
        )
        if proc.returncode != 0:
            raise RuntimeError(proc.stderr.strip() or proc.stdout.strip() or f"scp dir upload exit {proc.returncode}")
        uploaded.append(os.path.join(guest_dir, d.name))
    return uploaded


def scp_download_files(
    scp_bin: str,
    profile: Dict[str, Any],
    guest_paths: Sequence[str],
    dest_dir: Path = DOWNLOADS_DIR,
) -> List[Path]:
    dest_dir.mkdir(parents=True, exist_ok=True)
    downloaded: List[Path] = []
    for gp in guest_paths:
        gp_clean = gp.strip()
        if not gp_clean:
            continue
        name = gp_clean.replace("/", "\\").rsplit("\\", 1)[-1]
        if not name or name in (".", ".."):
            continue
        local_dst = dest_dir / name
        remote_spec = f"{profile['ssh_user']}@{profile['ssh_host']}:{gp_clean.replace(chr(92), '/')}"
        cmd = _scp_base(scp_bin, profile) + [remote_spec, str(local_dst)]
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=180,
            creationflags=CREATE_NO_WINDOW,
        )
        if proc.returncode == 0 and local_dst.is_file():
            downloaded.append(local_dst)
    return downloaded


class AutoSyncService:
    def __init__(self, profile_path: Path, watch_pid: Optional[int] = None) -> None:
        self.profile_path = profile_path
        self.profile = load_profile(profile_path)
        self.watch_pid = watch_pid
        self.ssh_bin = detect_openssh("ssh")
        self.scp_bin = detect_openssh("scp")

        self.stop_event = threading.Event()
        self.state_lock = threading.Lock()
        self.send_queue: "queue.Queue[Dict[str, Any]]" = queue.Queue()
        self.reply_queue: "queue.Queue[Dict[str, Any]]" = queue.Queue()
        self.upload_active = threading.Event()
        self.connected_event = threading.Event()

        self.connected = False
        self.last_direction: Optional[str] = None
        self.last_kind: Optional[str] = None
        self.last_sync_at: Optional[str] = None
        self.last_detail: Optional[str] = None
        self.last_error: Optional[str] = None
        self.synced_count = 0

        self.last_host_seq = int(user32.GetClipboardSequenceNumber())
        self.last_own_seq = self.last_host_seq
        self.last_sent_text_hash: Optional[str] = None
        self.last_recv_text_hash: Optional[str] = None
        self.last_recv_ts = 0.0
        self.last_sent_ts = 0.0

        self.drop_manifest: Dict[str, List[int]] = self._load_manifest()
        self.pending_drop: Dict[str, Tuple[int, int, float]] = {}

        DROP_DIR.mkdir(parents=True, exist_ok=True)
        DOWNLOADS_DIR.mkdir(parents=True, exist_ok=True)

    def _load_manifest(self) -> Dict[str, List[int]]:
        try:
            if MANIFEST_FILE.is_file():
                data = json.loads(MANIFEST_FILE.read_text(encoding="utf-8"))
                if isinstance(data, dict):
                    return data
        except Exception:
            pass
        # Pre-seed existing files on first run? Leave empty only if manifest exists,
        # otherwise seed current entries so pre-existing files aren't pushed unexpectedly.
        seeded: Dict[str, List[int]] = {}
        if DROP_DIR.is_dir():
            for entry in DROP_DIR.iterdir():
                if entry.is_file():
                    st = entry.stat()
                    seeded[entry.name] = [int(st.st_mtime_ns), int(st.st_size)]
        return seeded

    def _save_manifest(self) -> None:
        try:
            tmp = MANIFEST_FILE.with_suffix(".tmp")
            tmp.write_text(json.dumps(self.drop_manifest, indent=2), encoding="utf-8")
            os.replace(tmp, MANIFEST_FILE)
        except Exception:
            pass

    def write_status(self, running: bool = True) -> None:
        with self.state_lock:
            payload = {
                "running": running,
                "pid": os.getpid(),
                "connected": self.connected,
                "watch_pid": self.watch_pid,
                "drop_dir": str(DROP_DIR),
                "downloads_dir": str(DOWNLOADS_DIR),
                "guest_inbox": GUEST_INBOX_DIR,
                "last_direction": self.last_direction,
                "last_kind": self.last_kind,
                "last_detail": self.last_detail,
                "last_sync_at": self.last_sync_at,
                "synced_count": self.synced_count,
                "last_error": self.last_error,
                "updated_at": _utc_now(),
            }
        try:
            tmp = STATUS_FILE.with_suffix(".tmp")
            tmp.write_text(json.dumps(payload, indent=2), encoding="utf-8")
            os.replace(tmp, STATUS_FILE)
        except Exception:
            pass

    def _record_sync(self, direction: str, kind: str, detail: str) -> None:
        with self.state_lock:
            self.last_direction = direction
            self.last_kind = kind
            self.last_detail = detail
            self.last_sync_at = _utc_now()
            self.synced_count += 1
            self.last_error = None
        self.write_status(True)

    def _set_error(self, msg: Optional[str]) -> None:
        with self.state_lock:
            self.last_error = msg
        self.write_status(True)

    def _ensure_guest_inbox(self) -> None:
        cmd = [
            self.ssh_bin,
            "-p", str(self.profile["ssh_port"]),
            "-o", "BatchMode=yes",
            "-o", "StrictHostKeyChecking=no",
            "-o", "UserKnownHostsFile=/dev/null",
            "-o", "LogLevel=ERROR",
            "-o", "ConnectTimeout=5",
        ]
        if self.profile["ssh_key"]:
            cmd.extend(["-i", self.profile["ssh_key"]])
        cmd.append(f"{self.profile['ssh_user']}@{self.profile['ssh_host']}")
        cmd.append(f'cmd /c if not exist "{GUEST_INBOX_DIR}" mkdir "{GUEST_INBOX_DIR}"')
        subprocess.run(cmd, capture_output=True, timeout=10, creationflags=CREATE_NO_WINDOW)

    def _relay_worker(self) -> None:
        inbox_checked = False
        while not self.stop_event.is_set():
            if not tcp_open(self.profile["ssh_host"], self.profile["ssh_port"], timeout=0.6):
                if self.connected:
                    self.connected = False
                    self.write_status(True)
                self.stop_event.wait(1.5)
                continue

            if not inbox_checked:
                try:
                    self._ensure_guest_inbox()
                    inbox_checked = True
                except Exception:
                    pass

            cmd = [
                self.ssh_bin,
                "-T",
                "-p", str(self.profile["ssh_port"]),
                "-o", "BatchMode=yes",
                "-o", "StrictHostKeyChecking=no",
                "-o", "UserKnownHostsFile=/dev/null",
                "-o", "LogLevel=ERROR",
                "-o", "ServerAliveInterval=15",
                "-o", "ServerAliveCountMax=3",
                "-o", "ConnectTimeout=5",
            ]
            if self.profile["ssh_key"]:
                cmd.extend(["-i", self.profile["ssh_key"]])
            cmd.append(f"{self.profile['ssh_user']}@{self.profile['ssh_host']}")
            cmd.append(f"{GUEST_DESKBRIDGE} --relay")

            proc = subprocess.Popen(
                cmd,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8",
                errors="replace",
                bufsize=1,
                creationflags=CREATE_NO_WINDOW,
            )

            proc_alive = threading.Event()
            proc_alive.set()

            def _reader() -> None:
                assert proc.stdout is not None
                try:
                    for raw_line in proc.stdout:
                        line = raw_line.strip()
                        if not line:
                            continue
                        try:
                            msg = json.loads(line)
                        except json.JSONDecodeError:
                            continue
                        self._handle_guest_message(msg)
                finally:
                    proc_alive.clear()

            reader_t = threading.Thread(target=_reader, daemon=True)
            reader_t.start()

            try:
                assert proc.stdin is not None
                proc.stdin.write('{"t":"ping"}\n')
                proc.stdin.flush()
            except OSError:
                proc_alive.clear()

            while not self.stop_event.is_set() and proc_alive.is_set() and proc.poll() is None:
                if not self.connected_event.wait(timeout=0.2):
                    continue
                try:
                    item = self.send_queue.get(timeout=0.2)
                except queue.Empty:
                    continue
                if item.get("_drop_file_upload"):
                    try:
                        paths = [Path(p) for p in item["local_paths"]]
                        guest_dir = str(item.get("guest_dir") or GUEST_INBOX_DIR)
                        guest_paths = self._transfer_files_fast(proc, paths, guest_dir)
                        if guest_paths:
                            payload = json.dumps({"t": "set_files", "paths": guest_paths})
                            proc.stdin.write(payload + "\n")
                            proc.stdin.flush()
                            self._record_sync("host_to_vm", item.get("kind", "files"), f"{len(guest_paths)} item(s)")
                    except Exception as exc:
                        self._set_error(str(exc))
                else:
                    try:
                        proc.stdin.write(json.dumps(item) + "\n")
                        proc.stdin.flush()
                    except OSError:
                        break

            self.connected = False
            self.connected_event.clear()
            self.write_status(True)
            try:
                if proc.stdin:
                    proc.stdin.close()
            except Exception:
                pass
            try:
                proc.terminate()
                proc.wait(timeout=2)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass
            if not self.stop_event.is_set():
                self.stop_event.wait(1.5)

    def _wait_upload_reply(self, expected_types: Tuple[str, ...], timeout: float = 10.0) -> Dict[str, Any]:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            rem = max(0.05, deadline - time.monotonic())
            try:
                msg = self.reply_queue.get(timeout=rem)
            except queue.Empty:
                break
            mtype = msg.get("t")
            if mtype == "err":
                raise RuntimeError(str(msg.get("msg") or "guest file stream error"))
            if mtype in expected_types:
                return msg
        raise RuntimeError(f"Timed out waiting for guest reply {expected_types}")

    def _stream_single_file(self, proc: subprocess.Popen, local_file: Path, guest_path: str) -> None:
        assert proc.stdin is not None
        while not self.reply_queue.empty():
            try:
                self.reply_queue.get_nowait()
            except queue.Empty:
                break
        self.upload_active.set()
        try:
            proc.stdin.write(json.dumps({"t": "file_begin", "path": guest_path}) + "\n")
            proc.stdin.flush()
            self._wait_upload_reply(("ok",), timeout=8.0)

            with local_file.open("rb") as fh:
                while True:
                    chunk = fh.read(STREAM_CHUNK_BYTES)
                    if not chunk:
                        break
                    b64 = base64.b64encode(chunk).decode("ascii")
                    proc.stdin.write('{"t":"file_chunk","b64":"' + b64 + '"}\n')
            proc.stdin.flush()

            proc.stdin.write('{"t":"file_end","stage_clip":"0"}\n')
            proc.stdin.flush()
            self._wait_upload_reply(("file_saved",), timeout=20.0)
        except Exception:
            try:
                proc.stdin.write('{"t":"file_abort"}\n')
                proc.stdin.flush()
            except OSError:
                pass
            raise
        finally:
            self.upload_active.clear()

    def _transfer_files_fast(self, proc: subprocess.Popen, paths: Sequence[Path], guest_dir: str) -> List[str]:
        inline_files: List[Path] = []
        scp_paths: List[Path] = []
        for p in paths:
            if p.is_file():
                sz = p.stat().st_size
                if sz <= INLINE_STREAM_MAX_BYTES:
                    inline_files.append(p)
                elif sz <= MAX_FILE_BYTES:
                    scp_paths.append(p)
            elif p.is_dir():
                scp_paths.append(p)

        uploaded: List[str] = []
        for p in inline_files:
            gp = os.path.join(guest_dir, p.name)
            self._stream_single_file(proc, p, gp)
            uploaded.append(gp)

        if scp_paths:
            uploaded.extend(scp_upload_files(self.scp_bin, self.profile, scp_paths, guest_dir=guest_dir))
        return uploaded

    def _handle_guest_message(self, msg: Dict[str, Any]) -> None:
        mtype = msg.get("t")
        if mtype == "pong":
            self.connected = True
            self.connected_event.set()
            self.last_error = None
            self.write_status(True)
            return

        if mtype in ("ok", "file_saved") or (mtype == "err" and self.upload_active.is_set()):
            self.reply_queue.put(msg)
            return

        if mtype == "clip_text":
            b64 = msg.get("b64", "")
            try:
                text = base64.b64decode(b64).decode("utf-8", errors="replace")
            except Exception:
                return
            if not text or len(text.encode("utf-8")) > MAX_TEXT_BYTES:
                return
            digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
            if digest == self.last_sent_text_hash and (time.monotonic() - self.last_sent_ts) < 2.5:
                return
            seq = write_host_text(text)
            if seq is not None:
                self.last_own_seq = seq
                self.last_host_seq = seq
                self.last_recv_text_hash = digest
                self.last_recv_ts = time.monotonic()
                self._record_sync("vm_to_host", "text", f"{len(text)} chars")
            return

        if mtype == "clip_files":
            guest_paths = msg.get("paths") or []
            if not isinstance(guest_paths, list) or not guest_paths:
                return
            # Avoid looping files that originated from Inbox right after host_to_vm copy
            try:
                local_files = scp_download_files(self.scp_bin, self.profile, guest_paths)
                if local_files:
                    seq = write_host_files([str(p) for p in local_files])
                    if seq is not None:
                        self.last_own_seq = seq
                        self.last_host_seq = seq
                    self._record_sync("vm_to_host", "files", f"{len(local_files)} file(s)")
            except Exception as exc:
                self._set_error(str(exc))
            return

        if mtype == "err":
            self._set_error(str(msg.get("msg", "deskbridge error")))

    def _clipboard_watcher(self) -> None:
        while not self.stop_event.is_set():
            seq = int(user32.GetClipboardSequenceNumber())
            if seq != self.last_host_seq and seq != self.last_own_seq:
                self.last_host_seq = seq
                if self.connected:
                    kind, data = read_host_clipboard()
                    if kind == "text" and isinstance(data, str) and data:
                        raw = data.encode("utf-8")
                        if len(raw) <= MAX_TEXT_BYTES:
                            digest = hashlib.sha256(raw).hexdigest()
                            if not (digest == self.last_recv_text_hash and (time.monotonic() - self.last_recv_ts) < 2.5):
                                b64 = base64.b64encode(raw).decode("ascii")
                                self.last_sent_text_hash = digest
                                self.last_sent_ts = time.monotonic()
                                self.send_queue.put({"t": "set_text", "b64": b64})
                                self._record_sync("host_to_vm", "text", f"{len(data)} chars")
                    elif kind == "files" and isinstance(data, list):
                        local_paths = [Path(p) for p in data if os.path.isfile(p)]
                        # Skip if every file is inside DOWNLOADS_DIR within 2.5s of VM->Host download
                        from_downloads = all(
                            str(p.resolve()).lower().startswith(str(DOWNLOADS_DIR.resolve()).lower())
                            for p in local_paths
                        )
                        if local_paths and not (from_downloads and (time.monotonic() - self.last_recv_ts) < 2.5):
                            self.send_queue.put({
                                "_drop_file_upload": True,
                                "kind": "clip_files",
                                "local_paths": [str(p) for p in local_paths],
                            })
            self.stop_event.wait(0.05)

    def _drop_folder_watcher(self) -> None:
        last_status_tick = 0.0
        while not self.stop_event.is_set():
            if self.watch_pid and not is_pid_alive(self.watch_pid):
                self.stop_event.set()
                break

            now = time.monotonic()
            if (now - last_status_tick) >= 2.0:
                last_status_tick = now
                self.write_status(True)

            if self.connected and DROP_DIR.is_dir():
                ready_files: List[Path] = []
                for entry in DROP_DIR.iterdir():
                    if not entry.is_file():
                        continue
                    name = entry.name
                    if name.startswith(".") or name.endswith(".tmp") or name.endswith(".crdownload"):
                        continue
                    try:
                        st = entry.stat()
                    except OSError:
                        continue
                    if st.st_size == 0 or st.st_size > MAX_FILE_BYTES:
                        continue
                    prev = self.drop_manifest.get(name)
                    if prev == [int(st.st_mtime_ns), int(st.st_size)]:
                        continue
                    # Stability check (avoid partial Explorer copies)
                    cand = self.pending_drop.get(name)
                    sig = (int(st.st_mtime_ns), int(st.st_size))
                    if cand is None or cand[:2] != sig:
                        self.pending_drop[name] = (sig[0], sig[1], now)
                        continue
                    if (now - cand[2]) >= 0.08:
                        ready_files.append(entry)
                        self.pending_drop.pop(name, None)

                if ready_files:
                    for p in ready_files:
                        try:
                            st = p.stat()
                            self.drop_manifest[p.name] = [int(st.st_mtime_ns), int(st.st_size)]
                        except OSError:
                            pass
                    self._save_manifest()
                    self.send_queue.put({
                        "_drop_file_upload": True,
                        "kind": "drop_folder",
                        "local_paths": [str(p) for p in ready_files],
                        "guest_dir": GUEST_INBOX_DIR,
                    })

            self.stop_event.wait(0.1)

    def _qemu_drop_queue_watcher(self) -> None:
        """Tail SDL_DROPFILE lines written by QEMU directly when files are dropped onto the VM window."""
        offset = 0
        if DROP_QUEUE_FILE.is_file():
            try:
                offset = DROP_QUEUE_FILE.stat().st_size
            except OSError:
                offset = 0

        while not self.stop_event.is_set():
            if DROP_QUEUE_FILE.is_file():
                try:
                    size = DROP_QUEUE_FILE.stat().st_size
                    if size < offset:
                        offset = 0
                    if size > offset:
                        # Short coalesce window so multi-file drops batch together
                        self.stop_event.wait(0.04)
                        with DROP_QUEUE_FILE.open("rb") as fh:
                            fh.seek(offset)
                            raw = fh.read()
                            offset = fh.tell()
                        batch: List[str] = []
                        seen: set[str] = set()
                        for line in raw.decode("utf-8", errors="replace").splitlines():
                            p = line.strip()
                            if p and p not in seen and os.path.exists(p):
                                seen.add(p)
                                batch.append(p)
                        if batch:
                            self.send_queue.put({
                                "_drop_file_upload": True,
                                "kind": "qemu_window_drop",
                                "local_paths": batch,
                                "guest_dir": GUEST_DESKTOP_DIR,
                            })
                except Exception as exc:
                    self._set_error(f"drop_queue: {exc}")
            else:
                offset = 0
            self.stop_event.wait(0.03)

    def run(self) -> int:
        # Write seeded manifest once so first-run state is clean
        if not MANIFEST_FILE.is_file():
            self._save_manifest()
        try:
            LOCK_FILE.write_text(json.dumps({"pid": os.getpid(), "started_at": _utc_now()}), encoding="utf-8")
        except Exception:
            pass
        self.write_status(True)

        threads = [
            threading.Thread(target=self._relay_worker, daemon=True),
            threading.Thread(target=self._clipboard_watcher, daemon=True),
            threading.Thread(target=self._drop_folder_watcher, daemon=True),
            threading.Thread(target=self._qemu_drop_queue_watcher, daemon=True),
        ]
        for t in threads:
            t.start()

        try:
            while not self.stop_event.is_set():
                self.stop_event.wait(0.5)
        except KeyboardInterrupt:
            self.stop_event.set()
        finally:
            self.connected = False
            self.write_status(False)
            try:
                LOCK_FILE.unlink(missing_ok=True)
            except Exception:
                pass
        return 0


def acquire_single_instance_mutex() -> Any:
    handle = kernel32.CreateMutexW(None, True, MUTEX_NAME)
    err = ctypes.get_last_error()
    if err == 183:  # ERROR_ALREADY_EXISTS
        if handle:
            kernel32.CloseHandle(handle)
        return None
    return handle


def main() -> int:
    parser = argparse.ArgumentParser(description="Instant Host <-> VM clipboard & drop-folder sync daemon.")
    parser.add_argument("--profile", default=str(DEFAULT_PROFILE), help="Path to vm_profile_qemu.json")
    parser.add_argument("--watch-pid", type=int, default=None, help="Optional QEMU PID; exit automatically when it closes.")
    args = parser.parse_args()

    mutex = acquire_single_instance_mutex()
    if mutex is None:
        return 0
    try:
        svc = AutoSyncService(Path(args.profile), watch_pid=args.watch_pid)
        return svc.run()
    finally:
        kernel32.CloseHandle(mutex)


if __name__ == "__main__":
    raise SystemExit(main())

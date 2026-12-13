#!/usr/bin/env python3
"""Pure Python 3 stdlib MCP (Model Context Protocol) stdio JSON-RPC 2.0 Server v2.0.0.

Exposes 24 Host-to-VM tools across:
- Out-of-band hypervisor control (QMP screenshots, keyboard, tablet mouse, RAM dump, power, snapshots)
- Zero-daemon Session 1 bridges (clipboard sync/get/set, interactive GUI app launcher)
- Reverse-engineering & inspection (PE/DIE/FLOSS static triage, process/DLL/socket list, safe workspace)
- Headless & remote debugging (CDB launch & attach, dbgsrv.exe, ScyllaHide INI management)
- Benchmarking & VM customization (vm-audit, al-khaser, anti-debug-audit, vmaware, profile settings)
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
import time
import traceback
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from vm_controller import ControllerError, VMController  # noqa: E402

SERVER_NAME = "avyvm-control"
SERVER_VERSION = "2.0.0"
DEFAULT_PROTOCOL_VERSION = "2024-11-05"
SUPPORTED_PROTOCOL_VERSIONS = {
    "2024-11-05",
    "2025-03-26",
    "2025-06-18",
}


def _log(msg: str) -> None:
    sys.stderr.write(f"[{SERVER_NAME}] {msg}\n")
    sys.stderr.flush()


TOOLS_SPEC: List[Dict[str, Any]] = [
    {
        "name": "vm_status",
        "description": "Query VM power state, SSH reachability, guest hostname, and snapshots across QEMU, VirtualBox, or libvirt.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "check_ssh": {"type": "boolean", "description": "Probe live SSH connectivity (default: true).", "default": True}
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "vm_lifecycle",
        "description": "Start, gracefully/forcibly stop, or reboot the VM (supports QEMU RAM/CPU overrides and SSH wait).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["start", "stop", "reboot"], "description": "Lifecycle operation."},
                "headless": {"type": "boolean", "default": False},
                "acpi": {"type": "boolean", "description": "Graceful SSH/ACPI shutdown on stop (default: true).", "default": True},
                "hard": {"type": "boolean", "description": "Force reset on reboot (default: false).", "default": False},
                "wait": {"type": "boolean", "description": "Wait for state transition (default: false).", "default": False},
                "timeout": {"type": "integer", "default": 90, "minimum": 5},
                "memory_mb": {"type": "integer", "description": "Optional QEMU RAM override in MiB (>=2048)."},
                "cpu_brand": {"type": "string", "description": "Optional QEMU CPU brand string override."},
            },
            "required": ["action"],
            "additionalProperties": False,
        },
    },
    {
        "name": "vm_exec",
        "description": "Execute a cmd or PowerShell (-EncodedCommand) command inside the VM over OpenSSH.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "command": {"type": "string", "description": "Command or PowerShell script to execute."},
                "powershell": {"type": "boolean", "default": False},
                "timeout": {"type": "integer", "default": 60, "minimum": 1},
            },
            "required": ["command"],
            "additionalProperties": False,
        },
    },
    {
        "name": "vm_upload",
        "description": "Upload a local host file or directory into the VM over SFTP/SCP.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "local_path": {"type": "string"},
                "remote_path": {"type": "string"},
                "timeout": {"type": "integer", "default": 180, "minimum": 1},
            },
            "required": ["local_path", "remote_path"],
            "additionalProperties": False,
        },
    },
    {
        "name": "vm_download",
        "description": "Download a file or directory from the VM to the host over SFTP/SCP.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "remote_path": {"type": "string"},
                "local_path": {"type": "string"},
                "recursive": {"type": "boolean", "default": False},
                "timeout": {"type": "integer", "default": 180, "minimum": 1},
            },
            "required": ["remote_path", "local_path"],
            "additionalProperties": False,
        },
    },
    {
        "name": "vm_screenshot",
        "description": "Capture an out-of-band PNG screenshot directly from the hypervisor framebuffer (zero guest footprint).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "out_path": {"type": "string", "description": "Optional host PNG path; defaults to temp file."},
                "include_image": {"type": "boolean", "default": True},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "vm_type",
        "description": "Inject out-of-band HID keyboard text and/or named keys/chords (e.g. 'enter', 'win+r', 'ctrl+v', 'alt+f4').",
        "inputSchema": {
            "type": "object",
            "properties": {
                "text": {"type": "string", "description": "ASCII text to type."},
                "key": {"type": "string", "description": "Named key, chord, or VirtualBox hex scancodes."},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "vm_mouse",
        "description": "Inject out-of-band QMP usb-tablet absolute mouse move, click, double-click, drag, or wheel scroll (zero guest footprint).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": ["move", "click", "double_click", "right_click", "down", "up", "drag", "scroll_up", "scroll_down"],
                },
                "x": {"type": "number", "description": "X coordinate (pixel or normalized 0..1)."},
                "y": {"type": "number", "description": "Y coordinate (pixel or normalized 0..1)."},
                "x2": {"type": "number", "description": "Drag destination X."},
                "y2": {"type": "number", "description": "Drag destination Y."},
                "button": {"type": "string", "enum": ["left", "middle", "right"], "default": "left"},
                "screen_width": {"type": "integer", "default": 1920, "minimum": 1},
                "screen_height": {"type": "integer", "default": 1080, "minimum": 1},
                "scroll_clicks": {"type": "integer", "default": 3, "minimum": 1, "maximum": 20},
            },
            "required": ["action"],
            "additionalProperties": False,
        },
    },
    {
        "name": "vm_clipboard",
        "description": "Read or write VM Session 1 clipboard text cleanly, sync with Host clipboard, or QMP-type Host clipboard.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["get_vm", "set_vm", "host_to_vm", "vm_to_host", "type_host"]},
                "text": {"type": "string", "description": "Text payload when action is 'set_vm'."},
            },
            "required": ["action"],
            "additionalProperties": False,
        },
    },
    {
        "name": "vm_gui_launch",
        "description": "Launch a tool or executable visibly inside Alex's interactive Session 1 desktop (x64dbg, x64dbg-stealth, die, pe-bear, windbg, procmon, procexp, brave, notepad, or path).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string", "description": "Tool alias or executable path inside VM."},
                "args": {"type": "string", "default": ""},
                "workdir": {"type": "string", "default": ""},
                "wait_sec": {"type": "number", "default": 1.5},
                "screenshot_path": {"type": "string", "description": "Optional host PNG path to capture after launch."},
            },
            "required": ["target"],
            "additionalProperties": False,
        },
    },
    {
        "name": "vm_snapshot",
        "description": "List, take, restore, or delete VM snapshots (including offline QCOW2 + UEFI vars sync on QEMU).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["list", "take", "restore", "delete"]},
                "name": {"type": "string"},
                "description": {"type": "string", "default": ""},
            },
            "required": ["action"],
            "additionalProperties": False,
        },
    },
    {
        "name": "vm_memory_dump",
        "description": "Capture an out-of-band guest physical memory dump via QEMU QMP dump-guest-memory (zero guest footprint).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "out_path": {"type": "string", "description": "Host destination path (must not already exist)."},
                "format": {"type": "string", "default": "elf"},
                "paging": {"type": "boolean", "default": False},
                "timeout": {"type": "integer", "default": 180, "minimum": 10},
            },
            "required": ["out_path"],
            "additionalProperties": False,
        },
    },
    {
        "name": "vm_audit",
        "description": "Run vm-audit.exe --json inside the VM and return parsed stealth score and findings.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "vmp_only": {"type": "boolean", "default": False},
                "timeout": {"type": "integer", "default": 60, "minimum": 1},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "vm_benchmark",
        "description": "Run vm-audit, anti-debug-audit, vmaware, or al-khaser (optionally filtered by check suites) and return parsed results.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "suite": {"type": "string", "enum": ["vm-audit", "anti-debug-audit", "vmaware", "al-khaser"]},
                "checks": {"type": "array", "items": {"type": "string"}, "description": "al-khaser --check values (e.g. DEBUG, ANALYSIS_TOOLS, INJECTION, QEMU)."},
                "sleep_sec": {"type": "integer", "default": 2, "minimum": 1},
                "timeout": {"type": "integer", "default": 240, "minimum": 10},
            },
            "required": ["suite"],
            "additionalProperties": False,
        },
    },
    {
        "name": "vm_re_triage",
        "description": "Static RE triage of a file inside VM: SHA-256/MD5, Authenticode signature, PE sections & Shannon entropy, Detect It Easy (diec -j), and strings/FLOSS.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Guest file path to analyze."},
                "run_floss": {"type": "boolean", "default": False, "description": "Use Mandiant FLOSS instead of strings64."},
                "max_strings": {"type": "integer", "default": 40, "minimum": 5, "maximum": 200},
                "timeout": {"type": "integer", "default": 120, "minimum": 10},
            },
            "required": ["path"],
            "additionalProperties": False,
        },
    },
    {
        "name": "vm_proc_list",
        "description": "List running processes (PID, PPID, name, path, RAM, cmdline) and TCP/UDP network endpoints inside VM.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "filter_name": {"type": "string", "default": ""},
                "include_network": {"type": "boolean", "default": True},
                "include_cmdline": {"type": "boolean", "default": True},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "vm_proc_inspect",
        "description": "Inspect a running process by PID or name inside VM, including loaded DLLs (Listdlls64) and TCP connections.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "pid_or_name": {"type": ["integer", "string"], "description": "PID or partial process name."},
                "include_dlls": {"type": "boolean", "default": True},
                "include_network": {"type": "boolean", "default": True},
            },
            "required": ["pid_or_name"],
            "additionalProperties": False,
        },
    },
    {
        "name": "vm_workspace",
        "description": "Safely list, read, write, create folders, inspect hashes, or delete files inside guest 'ai work' directory (path-traversal blocked).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["list", "read", "write", "mkdir", "delete", "info"]},
                "rel_path": {"type": "string", "default": ""},
                "content": {"type": "string", "default": ""},
                "encoding": {"type": "string", "enum": ["utf-8", "hex", "base64"], "default": "utf-8"},
                "max_bytes": {"type": "integer", "default": 65536, "minimum": 1, "maximum": 1048576},
            },
            "required": ["action"],
            "additionalProperties": False,
        },
    },
    {
        "name": "vm_debug_exec",
        "description": "Launch a binary under headless CDB (cdb.exe) inside VM to inspect modules, registers, disassembly, or exceptions.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "exe": {"type": "string"},
                "args": {"type": "string", "default": ""},
                "cdb_cmd": {"type": "string", "default": ".echo === MODULES ===; lm; .echo === REGISTERS ===; r; .echo === DISASM ===; u @rip L10; q"},
                "skip_initial_bp": {"type": "boolean", "default": False},
                "timeout": {"type": "integer", "default": 120, "minimum": 1},
            },
            "required": ["exe"],
            "additionalProperties": False,
        },
    },
    {
        "name": "vm_debug_attach",
        "description": "Attach headless CDB (cdb.exe -p or -pv non-invasive) to a live guest PID and detach cleanly.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "pid": {"type": "integer", "minimum": 1},
                "cdb_cmd": {"type": "string", "default": ".echo === MODULES ===; lm; .echo === STACKS ===; ~* k 10; r; qd"},
                "non_invasive": {"type": "boolean", "default": False},
                "timeout": {"type": "integer", "default": 90, "minimum": 5},
            },
            "required": ["pid"],
            "additionalProperties": False,
        },
    },
    {
        "name": "vm_debug_server",
        "description": "Start, stop, or query status of dbgsrv.exe inside VM for Host WinDbg/CDB remote attach.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["start", "stop", "status"]},
                "port": {"type": "integer"},
            },
            "required": ["action"],
            "additionalProperties": False,
        },
    },
    {
        "name": "vm_scyllahide_config",
        "description": "Read, list profiles, switch active profile, or toggle hooks in guest x64dbg ScyllaHide scylla_hide.ini.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["get", "list_profiles", "set_profile", "set_options"]},
                "profile": {"type": "string", "description": "ScyllaHide profile name (defaults to CurrentProfile)."},
                "settings": {"type": "object", "description": "Key-value INI settings for 'set_options'."},
            },
            "required": ["action"],
            "additionalProperties": False,
        },
    },
    {
        "name": "vm_stealth_mode",
        "description": "Toggle stealth mode 'on' (stops debuggers/listeners, preserves SSH & out-of-band controls) or 'off' (starts dbgsrv).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "state": {"type": "string", "enum": ["on", "off"]},
            },
            "required": ["state"],
            "additionalProperties": False,
        },
    },
    {
        "name": "vm_profile",
        "description": "Inspect or customize VM profile knobs (QEMU RAM, CPU brand, ai_work_dir, tablet/OEM flags, ports).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["get", "set"]},
                "updates": {"type": "object", "description": "Editable profile keys to update."},
            },
            "required": ["action"],
            "additionalProperties": False,
        },
    },
]


class VMMCPServer:
    """JSON-RPC 2.0 MCP server dispatching 24 VM/RE tools to VMController."""

    def __init__(self, controller: VMController) -> None:
        self.controller = controller
        self.initialized = False
        self._tool_handlers: Dict[str, Callable[[Dict[str, Any]], Dict[str, Any]]] = {
            "vm_status": self._tool_status,
            "vm_lifecycle": self._tool_lifecycle,
            "vm_exec": self._tool_exec,
            "vm_upload": self._tool_upload,
            "vm_download": self._tool_download,
            "vm_screenshot": self._tool_screenshot,
            "vm_type": self._tool_type,
            "vm_mouse": self._tool_mouse,
            "vm_clipboard": self._tool_clipboard,
            "vm_gui_launch": self._tool_gui_launch,
            "vm_snapshot": self._tool_snapshot,
            "vm_memory_dump": self._tool_memory_dump,
            "vm_audit": self._tool_audit,
            "vm_benchmark": self._tool_benchmark,
            "vm_re_triage": self._tool_re_triage,
            "vm_proc_list": self._tool_proc_list,
            "vm_proc_inspect": self._tool_proc_inspect,
            "vm_workspace": self._tool_workspace,
            "vm_debug_exec": self._tool_debug_exec,
            "vm_debug_attach": self._tool_debug_attach,
            "vm_debug_server": self._tool_debug_server,
            "vm_scyllahide_config": self._tool_scyllahide_config,
            "vm_stealth_mode": self._tool_stealth_mode,
            "vm_profile": self._tool_profile,
        }

    def _text_result(self, payload: Any, is_error: bool = False) -> Dict[str, Any]:
        text = payload if isinstance(payload, str) else json.dumps(payload, indent=2)
        res: Dict[str, Any] = {"content": [{"type": "text", "text": text}]}
        if is_error:
            res["isError"] = True
        return res

    def _tool_status(self, args: Dict[str, Any]) -> Dict[str, Any]:
        return self._text_result(self.controller.status(check_ssh=bool(args.get("check_ssh", True))))

    def _tool_lifecycle(self, args: Dict[str, Any]) -> Dict[str, Any]:
        action = str(args.get("action", "")).strip().lower()
        if action == "start":
            return self._text_result(
                self.controller.start(
                    headless=bool(args.get("headless", False)),
                    memory_mb=args.get("memory_mb"),
                    cpu_brand=args.get("cpu_brand"),
                    wait_for_ssh=bool(args.get("wait", False)),
                    wait_timeout=int(args.get("timeout", 90)),
                )
            )
        if action == "stop":
            return self._text_result(
                self.controller.stop(
                    acpi=bool(args.get("acpi", True)),
                    wait=bool(args.get("wait", False)),
                    wait_timeout=int(args.get("timeout", 90)),
                )
            )
        if action == "reboot":
            return self._text_result(self.controller.reboot(hard=bool(args.get("hard", False))))
        return self._text_result(f"Unknown lifecycle action '{action}'.", is_error=True)

    def _tool_exec(self, args: Dict[str, Any]) -> Dict[str, Any]:
        command = args.get("command")
        if not isinstance(command, str) or not command.strip():
            return self._text_result("Missing required string parameter: 'command'", is_error=True)
        res = self.controller.exec(
            command,
            powershell=bool(args.get("powershell", False)),
            timeout=int(args.get("timeout", 60)),
        )
        return self._text_result(res, is_error=not res.get("ok", False))

    def _tool_upload(self, args: Dict[str, Any]) -> Dict[str, Any]:
        local_path = args.get("local_path")
        remote_path = args.get("remote_path")
        if not local_path or not remote_path:
            return self._text_result("Both 'local_path' and 'remote_path' are required.", is_error=True)
        return self._text_result(
            self.controller.upload(str(local_path), str(remote_path), timeout=int(args.get("timeout", 180)))
        )

    def _tool_download(self, args: Dict[str, Any]) -> Dict[str, Any]:
        remote_path = args.get("remote_path")
        local_path = args.get("local_path")
        if not remote_path or not local_path:
            return self._text_result("Both 'remote_path' and 'local_path' are required.", is_error=True)
        return self._text_result(
            self.controller.download(
                str(remote_path),
                str(local_path),
                recursive=bool(args.get("recursive", False)),
                timeout=int(args.get("timeout", 180)),
            )
        )

    def _tool_screenshot(self, args: Dict[str, Any]) -> Dict[str, Any]:
        out_path = args.get("out_path")
        if not out_path:
            ts = int(time.time() * 1000)
            out_path = str(Path(tempfile.gettempdir()) / f"vm_screenshot_{ts}.png")
        include_image = bool(args.get("include_image", True))
        res = self.controller.screenshot(str(out_path), include_base64=include_image)
        b64_data = res.pop("base64", None)
        mime_type = res.pop("mime_type", "image/png")
        content: List[Dict[str, Any]] = [{"type": "text", "text": json.dumps(res, indent=2)}]
        if include_image and b64_data:
            content.append({"type": "image", "data": b64_data, "mimeType": mime_type})
        return {"content": content}

    def _tool_type(self, args: Dict[str, Any]) -> Dict[str, Any]:
        text = args.get("text")
        key = args.get("key")
        if not text and not key:
            return self._text_result("Provide at least one of 'text' or 'key'.", is_error=True)
        results: Dict[str, Any] = {"ok": True}
        if text:
            results["type"] = self.controller.type_text(str(text))
        if key:
            results["key"] = self.controller.send_key(str(key))
        return self._text_result(results)

    def _tool_mouse(self, args: Dict[str, Any]) -> Dict[str, Any]:
        return self._text_result(
            self.controller.mouse(
                action=str(args["action"]),
                x=args.get("x"),
                y=args.get("y"),
                button=str(args.get("button", "left")),
                screen_width=int(args.get("screen_width", 1920)),
                screen_height=int(args.get("screen_height", 1080)),
                x2=args.get("x2"),
                y2=args.get("y2"),
                scroll_clicks=int(args.get("scroll_clicks", 3)),
            )
        )

    def _tool_clipboard(self, args: Dict[str, Any]) -> Dict[str, Any]:
        return self._text_result(self.controller.clipboard(str(args["action"]), text=args.get("text")))

    def _tool_gui_launch(self, args: Dict[str, Any]) -> Dict[str, Any]:
        return self._text_result(
            self.controller.gui_launch(
                target=str(args["target"]),
                args=str(args.get("args", "")),
                workdir=str(args.get("workdir", "")),
                wait_sec=float(args.get("wait_sec", 1.5)),
                screenshot_path=args.get("screenshot_path"),
            )
        )

    def _tool_snapshot(self, args: Dict[str, Any]) -> Dict[str, Any]:
        action = str(args.get("action", "")).strip().lower()
        name = args.get("name")
        description = str(args.get("description", ""))
        if action == "list":
            return self._text_result(self.controller.snapshot_list())
        if action in ("take", "restore", "delete") and not name:
            return self._text_result(f"Parameter 'name' is required for snapshot '{action}'.", is_error=True)
        if action == "take":
            return self._text_result(self.controller.snapshot_take(str(name), description=description))
        if action == "restore":
            return self._text_result(self.controller.snapshot_restore(str(name)))
        if action == "delete":
            return self._text_result(self.controller.snapshot_delete(str(name)))
        return self._text_result(f"Unknown snapshot action '{action}'.", is_error=True)

    def _tool_memory_dump(self, args: Dict[str, Any]) -> Dict[str, Any]:
        return self._text_result(
            self.controller.memory_dump(
                out_path=str(args["out_path"]),
                fmt=str(args.get("format", "elf")),
                paging=bool(args.get("paging", False)),
                timeout=int(args.get("timeout", 180)),
            )
        )

    def _tool_audit(self, args: Dict[str, Any]) -> Dict[str, Any]:
        return self._text_result(
            self.controller.audit(vmp_only=bool(args.get("vmp_only", False)), timeout=int(args.get("timeout", 60)))
        )

    def _tool_benchmark(self, args: Dict[str, Any]) -> Dict[str, Any]:
        return self._text_result(
            self.controller.run_benchmark(
                suite=str(args["suite"]),
                checks=args.get("checks"),
                sleep_sec=int(args.get("sleep_sec", 2)),
                timeout=int(args.get("timeout", 240)),
            )
        )

    def _tool_re_triage(self, args: Dict[str, Any]) -> Dict[str, Any]:
        return self._text_result(
            self.controller.re_triage(
                path=str(args["path"]),
                run_floss=bool(args.get("run_floss", False)),
                max_strings=int(args.get("max_strings", 40)),
                timeout=int(args.get("timeout", 120)),
            )
        )

    def _tool_proc_list(self, args: Dict[str, Any]) -> Dict[str, Any]:
        return self._text_result(
            self.controller.proc_list(
                filter_name=str(args.get("filter_name", "")),
                include_network=bool(args.get("include_network", True)),
                include_cmdline=bool(args.get("include_cmdline", True)),
            )
        )

    def _tool_proc_inspect(self, args: Dict[str, Any]) -> Dict[str, Any]:
        return self._text_result(
            self.controller.proc_inspect(
                pid_or_name=args["pid_or_name"],
                include_dlls=bool(args.get("include_dlls", True)),
                include_network=bool(args.get("include_network", True)),
            )
        )

    def _tool_workspace(self, args: Dict[str, Any]) -> Dict[str, Any]:
        return self._text_result(
            self.controller.workspace(
                action=str(args["action"]),
                rel_path=str(args.get("rel_path", "")),
                content=str(args.get("content", "")),
                encoding=str(args.get("encoding", "utf-8")),
                max_bytes=int(args.get("max_bytes", 65536)),
            )
        )

    def _tool_debug_exec(self, args: Dict[str, Any]) -> Dict[str, Any]:
        exe = args.get("exe")
        if not exe:
            return self._text_result("Missing required parameter: 'exe'", is_error=True)
        res = self.controller.debug_exec(
            exe=str(exe),
            args=str(args.get("args", "")),
            cdb_cmd=str(
                args.get(
                    "cdb_cmd",
                    ".echo === MODULES ===; lm; .echo === REGISTERS ===; r; .echo === DISASM ===; u @rip L10; q",
                )
            ),
            skip_initial_bp=bool(args.get("skip_initial_bp", False)),
            timeout=int(args.get("timeout", 120)),
        )
        return self._text_result(res, is_error=not res.get("ok", False))

    def _tool_debug_attach(self, args: Dict[str, Any]) -> Dict[str, Any]:
        res = self.controller.debug_attach(
            pid=int(args["pid"]),
            cdb_cmd=str(args.get("cdb_cmd", ".echo === MODULES ===; lm; .echo === STACKS ===; ~* k 10; r; qd")),
            non_invasive=bool(args.get("non_invasive", False)),
            timeout=int(args.get("timeout", 90)),
        )
        return self._text_result(res, is_error=not res.get("ok", False))

    def _tool_debug_server(self, args: Dict[str, Any]) -> Dict[str, Any]:
        action = str(args.get("action", "")).strip().lower()
        if action not in ("start", "stop", "status"):
            return self._text_result("Parameter 'action' must be one of: start, stop, status.", is_error=True)
        port = args.get("port")
        return self._text_result(
            self.controller.debug_server(action, port=int(port) if port is not None else None)
        )

    def _tool_scyllahide_config(self, args: Dict[str, Any]) -> Dict[str, Any]:
        return self._text_result(
            self.controller.scyllahide_config(
                action=str(args["action"]),
                profile=args.get("profile"),
                settings=args.get("settings"),
            )
        )

    def _tool_stealth_mode(self, args: Dict[str, Any]) -> Dict[str, Any]:
        state = str(args.get("state", "")).strip().lower()
        if state not in ("on", "off"):
            return self._text_result("Parameter 'state' must be 'on' or 'off'.", is_error=True)
        return self._text_result(self.controller.stealth_mode(state))

    def _tool_profile(self, args: Dict[str, Any]) -> Dict[str, Any]:
        return self._text_result(
            self.controller.profile_config(action=str(args["action"]), updates=args.get("updates"))
        )

    # ------------------------------------------------------------------
    # JSON-RPC 2.0 request dispatch
    # ------------------------------------------------------------------

    def handle_message(self, msg: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        if not isinstance(msg, dict):
            return self._error_response(None, -32600, "Invalid Request: expected JSON object")

        method = msg.get("method")
        msg_id = msg.get("id")
        is_notification = "id" not in msg
        params = msg.get("params") if isinstance(msg.get("params"), dict) else {}

        if not isinstance(method, str):
            if is_notification:
                return None
            return self._error_response(msg_id, -32600, "Invalid Request: missing 'method'")

        if method == "notifications/initialized":
            self.initialized = True
            return None
        if method.startswith("notifications/"):
            return None

        if method == "initialize":
            client_version = params.get("protocolVersion")
            negotiated = (
                client_version
                if isinstance(client_version, str) and client_version in SUPPORTED_PROTOCOL_VERSIONS
                else DEFAULT_PROTOCOL_VERSION
            )
            return self._ok_response(
                msg_id,
                {
                    "protocolVersion": negotiated,
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
                },
            )

        if method == "ping":
            return self._ok_response(msg_id, {})

        if method == "tools/list":
            return self._ok_response(msg_id, {"tools": TOOLS_SPEC})

        if method == "tools/call":
            tool_name = params.get("name")
            tool_args = params.get("arguments")
            if tool_args is None:
                tool_args = {}
            if not isinstance(tool_name, str) or tool_name not in self._tool_handlers:
                return self._error_response(msg_id, -32602, f"Unknown tool: {tool_name}")
            if not isinstance(tool_args, dict):
                return self._error_response(msg_id, -32602, "Tool 'arguments' must be an object")

            try:
                result = self._tool_handlers[tool_name](tool_args)
                return self._ok_response(msg_id, result)
            except ControllerError as exc:
                payload = {"ok": False, "error": str(exc), "details": exc.details}
                return self._ok_response(msg_id, self._text_result(payload, is_error=True))
            except Exception as exc:
                _log(f"Tool '{tool_name}' exception:\n{traceback.format_exc()}")
                payload = {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
                return self._ok_response(msg_id, self._text_result(payload, is_error=True))

        if is_notification:
            return None
        return self._error_response(msg_id, -32601, f"Method not found: {method}")

    @staticmethod
    def _ok_response(msg_id: Any, result: Dict[str, Any]) -> Dict[str, Any]:
        return {"jsonrpc": "2.0", "id": msg_id, "result": result}

    @staticmethod
    def _error_response(msg_id: Any, code: int, message: str, data: Any = None) -> Dict[str, Any]:
        err: Dict[str, Any] = {"code": code, "message": message}
        if data is not None:
            err["data"] = data
        return {"jsonrpc": "2.0", "id": msg_id, "error": err}


# ----------------------------------------------------------------------
# Dual-framing stdio transport
# ----------------------------------------------------------------------


def _read_message(stream: Any) -> Tuple[Optional[str], Optional[str]]:
    while True:
        line_bytes = stream.readline()
        if not line_bytes:
            return None, None
        stripped = line_bytes.strip()
        if not stripped:
            continue

        lower = stripped.lower()
        if lower.startswith(b"content-length:"):
            try:
                content_length = int(stripped.split(b":", 1)[1].strip())
            except ValueError as exc:
                raise ValueError(f"Invalid Content-Length header: {stripped!r}") from exc
            while True:
                hdr = stream.readline()
                if not hdr or hdr in (b"\r\n", b"\n"):
                    break
            body = stream.read(content_length)
            if len(body) < content_length:
                return None, None
            return body.decode("utf-8"), "content-length"

        return stripped.decode("utf-8"), "ndjson"


def _write_message(stream: Any, message: Dict[str, Any], framing: str) -> None:
    encoded = json.dumps(message, separators=(",", ":")).encode("utf-8")
    if framing == "content-length":
        header = f"Content-Length: {len(encoded)}\r\n\r\n".encode("ascii")
        stream.write(header + encoded)
    else:
        stream.write(encoded + b"\n")
    stream.flush()


def serve_stdio(server: VMMCPServer) -> int:
    in_stream = sys.stdin.buffer
    out_stream = sys.stdout.buffer

    while True:
        try:
            raw, framing = _read_message(in_stream)
        except Exception as exc:
            _log(f"Transport read error: {exc}")
            err = VMMCPServer._error_response(None, -32700, f"Transport error: {exc}")
            _write_message(out_stream, err, "ndjson")
            continue

        if raw is None or framing is None:
            return 0

        try:
            msg = json.loads(raw)
        except json.JSONDecodeError as exc:
            err = VMMCPServer._error_response(None, -32700, f"Parse error: {exc}")
            _write_message(out_stream, err, framing)
            continue

        resp = server.handle_message(msg)
        if resp is not None:
            _write_message(out_stream, resp, framing)


def main() -> int:
    parser = argparse.ArgumentParser(description="MCP stdio server v2.0.0 for undetected-vm control bridge.")
    parser.add_argument("--profile", type=Path, default=None, help="Path to vm_profile.json")
    ns = parser.parse_args()

    profile_path = ns.profile or (Path(os.environ["VM_PROFILE"]) if os.environ.get("VM_PROFILE") else None)
    controller = VMController(profile_path=profile_path)
    server = VMMCPServer(controller)
    return serve_stdio(server)


if __name__ == "__main__":
    raise SystemExit(main())

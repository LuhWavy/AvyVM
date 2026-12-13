# Host-to-VM AI Control, Reverse-Engineering & Debugging Bridge (`ai-control/`)

Pure Python 3 standard-library control plane + **24-tool MCP stdio JSON-RPC 2.0 server (`v2.0.0`)** for controlling, customizing, introspecting, and reverse-engineering inside the hardened **Native Windows/WHPX QEMU 11.1.3 Windows 10 IoT Enterprise LTSC 2021** VM (as well as VirtualBox and libvirt VMs) **without** installing SPICE `vdagent`, `qemu-ga`, or VirtIO-FS guest daemons.

---

## Architecture Overview

```text
Host (Windows 11)
├── AI Agent (Antigravity / Claude / MCP Client)
│     └── stdio JSON-RPC 2.0 ──► ai-control/vm_mcp_server.py (v2.0.0, 24 tools)
│                                      │
├── CLI Operator                       ▼
│     └── python vm_controller.py --profile vm_profile_qemu.json ...
│           │                               │
│           ├─ Out-of-Band (ZERO Guest      ├─ In-Band (OpenSSH Key Auth,
│           │  Footprint via QMP 4445)      │  BatchMode=yes, Port 2223)
│           │  • Lifecycle (start/stop/rst) │  • cmd / PowerShell (-EncodedCommand)
│           │  • Framebuffer PNG screen     │  • SFTP/SCP upload & download
│           │  • HID keyboard & chords      │  • Static RE Triage (DIE/FLOSS/PE/hashes)
│           │  • HID usb-tablet mouse       │  • Process / DLL / socket inspection
│           │  • Guest physical RAM dump    │  • Path-guarded 'ai work' workspace
│           │  • Offline QCOW2+UEFI snaps   │  • Headless CDB launch/attach + dbgsrv
│           │                               │  • ScyllaHide INI + Session 1 GUI & Clip
│           ▼                               ▼
└── Win10-LTSC-QEMU-Baseline VM (Custom QEMU 11.1.3 WHPX)
      • Loopback-only QMP: 127.0.0.1:4445 (VM name checked)
      • User-mode SSH:     127.0.0.1:2223 -> Guest:22
      • Optional dbgsrv:   127.0.0.1:5005 -> Guest:5005
```

> **Security note:** QMP is bound exclusively to `127.0.0.1` and checks `query-name == vm_name` before executing allowlisted commands. Connect only trusted local AI clients, and never expose QMP/SSH on non-loopback interfaces. Private key files (`ai-control/keys/vm_ed25519`) and local password notes are gitignored and never printed.

---

## Files in `ai-control/`

| File | Purpose |
|---|---|
| `vm_profile_qemu.json` | Customizable Native QEMU profile (SSH/QMP/debug ports, RAM, CPU brand, `ai_work_dir`, tool paths, QEMU bridges). |
| `vm_profile.json` | VirtualBox baseline profile. |
| `vm_controller.py` | Pure stdlib CLI & Python API (`VMController`) supporting QEMU, VirtualBox, and libvirt. |
| `vm_mcp_server.py` | Pure stdlib MCP stdio JSON-RPC 2.0 server `v2.0.0` exposing all 24 tools. |
| `mcp-config-qemu-snippet.json` | Drop-in MCP client config for `vm_profile_qemu.json`. |
| `mcp-config-snippet.json` | Drop-in MCP client config for VirtualBox `vm_profile.json`. |
| `Install-DebugTools.ps1` | Guest debugger/RE installation script. |

---

## Complete 24-Tool MCP Reference

### Lifecycle, Out-of-Band Input & State
| MCP Tool | CLI Equivalent | Purpose |
|---|---|---|
| `vm_status` | `status --json` | VM power state, SSH reachability, guest hostname, and QEMU QCOW2 + UEFI vars snapshot list. |
| `vm_lifecycle` | `start` / `stop` / `reboot` | Start detached QEMU (customizable RAM/CPU/flags), graceful SSH/ACPI or hard stop, soft/hard reboot. |
| `vm_screenshot` | `screenshot <out.png>` | Out-of-band QMP framebuffer PNG capture (returns inline MCP image block). |
| `vm_type` | `type` / `key` | Out-of-band QMP `send-key` ASCII typing, special keys, and chords (`win+r`, `ctrl+v`, `alt+f4`, `ctrl+alt+del`). |
| `vm_mouse` | `mouse <action>` | Out-of-band QMP `input-send-event` `usb-tablet` pointer (`move`, `click`, `double_click`, `right_click`, `drag`, `scroll_up/down`). |
| `vm_clipboard` | `clipboard <action>` | `get_vm`, `set_vm`, `host_to_vm`, `vm_to_host`, or QMP `type_host` (Session 1 on-demand tasks, zero persistent daemon). |
| `vm_gui_launch` | `gui-launch <target>` | Launch GUI tools visibly in Alex's Session 1 desktop (`x64dbg`, `x64dbg-stealth`/`labdbg64`, `die`, `pe-bear`, `windbg`, `procmon`, `procexp`, `autoruns`, `tcpview`, `winobj`, `brave`, `notepad`, or path). |
| `vm_snapshot` | `snapshot <list\|take\|restore\|delete>` | Manage synced QCOW2 + UEFI vars snapshots via `snapshot_manager.py` (offline-safe). |
| `vm_memory_dump` | `memory-dump <out>` | Out-of-band QMP `dump-guest-memory` physical RAM capture (`elf` / `kdump-*`) with zero guest footprint. |

### Execution, File Transfer & AI Workspace
| MCP Tool | CLI Equivalent | Purpose |
|---|---|---|
| `vm_exec` | `exec <cmd> [--powershell]` | Non-interactive OpenSSH `cmd` or PowerShell `-EncodedCommand` execution. |
| `vm_upload` | `upload <local> <remote>` | Upload file/directory to VM over SFTP/SCP. |
| `vm_download` | `download <remote> <local>` | Download file/directory from VM to Host over SFTP/SCP. |
| `vm_workspace` | `workspace <list\|read\|write\|mkdir\|delete\|info>` | Safe path-guarded file operations scoped to guest `C:\Users\Alex\Desktop\ai work`. |

### Reverse Engineering, Introspection & Debugging
| MCP Tool | CLI Equivalent | Purpose |
|---|---|---|
| `vm_re_triage` | `re-triage <path> [--floss]` | Static triage in 1 call: size, SHA-256/MD5, Authenticode signer, PE sections + Shannon entropy, `diec.exe -j`, and `strings64` / Mandiant `FLOSS`. |
| `vm_proc_list` | `proc-list [--filter X]` | Guest running processes (PID, PPID, path, cmdline, RAM MB) + live TCP/UDP endpoints. |
| `vm_proc_inspect` | `proc-inspect <pid_or_name>` | Detailed process view including loaded DLLs (`Listdlls64.exe`) and active sockets. |
| `vm_debug_exec` | `debug-exec --exe <path>` | Launch binary under headless `cdb.exe` and run debugger commands (`lm`, `r`, `u`, `!analyze -v`). |
| `vm_debug_attach` | `debug-attach --pid <pid>` | Attach headless `cdb.exe` (`-p` or `-pv` non-invasive) to a live PID and cleanly detach (`qd`). |
| `vm_debug_server` | `debug-server <start\|stop\|status>` | Start/stop persistent `dbgsrv.exe` inside VM (`-premote tcp:server=127.0.0.1,port=5005`). |
| `vm_scyllahide_config` | `scyllahide <get\|list_profiles\|set_profile\|set_options>` | Inspect/switch/tune `scylla_hide.ini` hooks live without touching desktop mouse/UI. |

### Benchmarking & VM Customization
| MCP Tool | CLI Equivalent | Purpose |
|---|---|---|
| `vm_audit` | `audit [--vmp-only]` | Run `vm-audit.exe --json` and return parsed stealth score & flags. |
| `vm_benchmark` | `benchmark <vm-audit\|anti-debug-audit\|vmaware\|al-khaser>` | Run built-in stealth/anti-debug suites (supports Al-Khaser `--check` filters) with parsed JSON counts. |
| `vm_stealth_mode` | `stealth-mode <on\|off>` | `on` terminates debuggers (`dbgsrv`, `cdb`, `x64dbg`, `labdbg64`, `headless`, `Procmon64`, `procexp64`) while preserving SSH + QMP. |
| `vm_profile` | `profile <get\|set>` | View or persist VM customizations (`qemu_memory_mb`, `qemu_cpu_brand`, `ai_work_dir`, `qemu_usb_tablet`, `qemu_oem_tables`, ports). |

---

## Quick CLI Examples (`vm_profile_qemu.json`)

```powershell
cd C:\Users\malek\.gemini\antigravity\scratch\undetected-vm\ai-control

# Status & VM customization
python .\vm_controller.py --profile .\vm_profile_qemu.json status --json
python .\vm_controller.py --profile .\vm_profile_qemu.json profile get --json
python .\vm_controller.py --profile .\vm_profile_qemu.json profile set --updates-json '{"qemu_memory_mb": 6144}' --json

# Static RE triage & AI workspace
python .\vm_controller.py --profile .\vm_profile_qemu.json re-triage "C:\Windows\System32\notepad.exe" --json
python .\vm_controller.py --profile .\vm_profile_qemu.json workspace list --json

# Session 1 GUI launch, out-of-band HID mouse/keyboard, and clipboard
python .\vm_controller.py --profile .\vm_profile_qemu.json gui-launch x64dbg-stealth --json
python .\vm_controller.py --profile .\vm_profile_qemu.json mouse move --x 960 --y 540 --json
python .\vm_controller.py --profile .\vm_profile_qemu.json clipboard set_vm --text "hello from AI" --json

# ScyllaHide tuning & benchmarks
python .\vm_controller.py --profile .\vm_profile_qemu.json scyllahide get --json
python .\vm_controller.py --profile .\vm_profile_qemu.json benchmark anti-debug-audit --json
python .\vm_controller.py --profile .\vm_profile_qemu.json stealth-mode on --json
```

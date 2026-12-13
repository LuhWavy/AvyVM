# Windows QEMU VM (`custom-11.1.3` stealth runtime + `stock-11.1.0` fallback)

This directory runs the Windows 10 IoT Enterprise LTSC 2021 guest on Windows Hypervisor Platform (WHPX) using either:

- **`custom-11.1.3` (Recommended / `--stealth` preset)**: Standalone custom-compiled Windows/WHPX QEMU 11.1.3 at `..\qemu-native\runtime-11.1.3\` built with `..\qemu-native\qemu-11.1.3-whpx-adapted.patch` (see `docs/06-qemu-11.1.3-whpx-analysis.md`).
- **`stock-11.1.0` (Fallback)**: Unpatched Stefan Weil Windows QEMU 11.1.0 at `runtime-stable\`, preserved intact for baseline comparisons.

> **Honest scope & limits:** This is **not** a verified VMProtect bypass. `vm-audit.exe` and `VMAware` are heuristic benchmarks, not real VMProtect tests. On Windows WHPX, CPUID VM-exit timing (`TIME-01/02`, ~24k cycles) and the lack of PCIe GPU passthrough (`HW-04`) are inherent Windows-host boundaries that cannot be bypassed from userspace QEMU alone.

The separate QCOW2 base was converted from the cleanly stopped VirtualBox VDI and compared byte-for-byte at the guest block level with `qemu-img compare`. The writable session overlay and its UEFI variable store are under `disk/`; the original VirtualBox disk is never passed to QEMU. Changes in the two VMs do not sync. Do not move/delete the QCOW2 base while the overlay depends on it.

## Start and stop

From PowerShell, in this directory:

```powershell
# Recommended: Custom QEMU 11.1.3 with full WHPX stealth preset (GUI)
python .\launch.py --stealth

# Recommended headless + optional dbgsrv forward (127.0.0.1:5005 -> guest 5005)
python .\launch.py --stealth --headless --debug-port 5005

# Optional RAM override (MiB; default is 3072)
python .\launch.py --stealth --memory 4096

# Stock QEMU 11.1.0 fallback (unpatched baseline)
python .\launch.py --runtime stock-11.1.0
python .\launch.py --runtime stock-11.1.0 --headless --cpu-brand 'Intel(R) Core(TM) i7-9750H CPU @ 2.60GHz'

# Inspect exact QEMU command without modifying disks
python .\launch.py --stealth --headless --dry-run
```

What `--stealth` enables on `custom-11.1.3`:
- `-accel whpx,hyperv=off` and `-cpu qemu64,+aes,hypervisor=off,model-id="Intel(R) Core(TM) i7-9750H CPU @ 2.60GHz"` (hides hypervisor present bit and `Microsoft Hv` CPUID leaves; includes `#DB` single-step RIP fix across `CPUID` and `+aes`).
- `-smbios type=0` (`Insyde Corp.`, `V1.12`, `07/28/2020`) and `-smbios type=2` (`CFL`, `Covini_CFS`, `V1.12`) paired with patched SMBIOS Type 0 VM-bit clear, Type 1/3/4/17 Acer PH315-52 defaults, ACPI `ACRSYS`/`ACRPRDCT` + `WAET` removal, PCI subsystem `1025:1343`, and NVMe/IDE storage string cleanup.
- Consumer Intel NIC MAC OUI (`3c:fd:fe:9a:41:28`) on `e1000`.
- Preserves QMP on `127.0.0.1:4445`, SSH on `127.0.0.1:2223`, and optional `--debug-port` forwarding to guest TCP `5005`.

The launcher requires Windows Hypervisor Platform and a running host hypervisor. If WHPX fails, no security settings are changed and the launcher will report the failure. Only one launcher may use the session disk at a time. The display is a standard emulated VGA, not GPU passthrough or accelerated 3D.

### Measured heuristic results (`vm-audit.exe --json`, 24 checks)

*(Heuristic audit only — NOT a real VMProtect test.)*

| Configuration | Hard Flags | Soft Warnings | Passes | Notes |
| --- | :---: | :---: | :---: | --- |
| Stock QEMU 11.1.0 (`qemu64`) | `16 / 24` | `3` | `5` | `hypervisor_bit=true`, `hv_vendor="Microsoft Hv"` |
| Stock QEMU 11.1.0 (`--cpu-brand`) | `15 / 24` | `3` | `6` | Brand string passes; `Microsoft Hv` & QEMU firmware/PCI remain |
| **Promoted Custom QEMU 11.1.3 (`--stealth`) + Hardened Win10 LTSC** | **`6 / 24`** | **`2`** | **`16`** | **`7/7` CPUID PASS** (`hypervisor_bit=false`, `hv_vendor=""`), `FW-01/02/03/05/06` PASS, `HW-02/03` PASS, `TIME-03` PASS, `OS-02` PASS |

Remaining 6 hard flags on promoted `custom-11.1.3 --stealth`:
1. `TIME-01` / `TIME-02`: WHPX userspace CPUID VM-exit overhead (~24.2k cycles, ratio ~147.5x) — inherent Windows WHPX host limit.
2. `HW-04`: Software DXGI Basic Render Driver (`1414`) — no PCIe GPU passthrough on desktop Windows WHPX.
3. `HW-01`: Single remaining virtual PCI ID (`PCI\VEN_1234&DEV_1111` Bochs/QEMU VGA for OVMF GOP; all `1AF4:1100` subsystem hits eliminated).
4. `FW-04` / `OS-01`: Stock OVMF Tianocore `BGRT.OEMTableID="EDK2"` and boot-repopulated `SystemBiosVersion="EDK II - 10000"`.

In another terminal:

```powershell
python .\monitor.py status
python .\monitor.py screenshot C:\path\to\new-screenshot.png  # auto-converts PPM->PNG if runtime lacks libpng
python .\monitor.py powerdown     # ACPI request, wait for QEMU to exit
```

QMP listens on `127.0.0.1:4445`. It has no authentication, and can control the guest and access host files; any local process that can connect can use it. Do not expose it beyond loopback. The guest SSH port is forwarded to `127.0.0.1:2223`; the existing VirtualBox forward uses 2222. If you want Host WinDbg/CDB to attach directly to guest `dbgsrv.exe` over QEMU SLIRP, launch with `--debug-port 5006` (forwards `127.0.0.1:5006` to guest TCP `5005`).

Native QEMU `status`, `exec`, `upload`, `download`, `screenshot`, `audit`, `debug-exec`, `debug-server`, and `stealth-mode` are tested live via `ai-control/vm_profile_qemu.json` (and via MCP using `ai-control/mcp-config-qemu-snippet.json`); see `ai-control/README.md` for full CLI/MCP examples and security notes. Direct SSH verification:

```powershell
ssh -p 2223 -i ..\..\ai-control\keys\vm_ed25519 Alex@127.0.0.1 whoami
```

The guest Windows password for `Alex` has been rotated to a random password stored locally with current-user-only ACLs at `ai-control/keys/guest_password.local.txt` (do not commit or share this file; Ed25519 key auth is used for all automated SSH operations).

## Runtime provenance

`runtime-stable/` is extracted without system installation from Stefan Weil's Windows QEMU 11.1.0 build dated 2026-08-11, linked from [QEMU's download page](https://www.qemu.org/download/). Its installer was checked against the vendor-supplied SHA-512. The vendor describes Windows builds as experimental. [QEMU WHPX documentation](https://www.qemu.org/docs/master/system/whpx.html) documents the Windows host accelerator. A newer December 5 candidate was found to have missing DLLs and is not used by this launcher.

The guest audit executable originally included in the previous session had an unavailable runtime dependency; successful verification requires a working in-guest build. Application compatibility needs to be checked separately.

## Guest debugging tools & hardening

The QEMU guest's writable overlay contains verified debugging tools under `C:\Users\Alex\Tools` (hashes and signatures tracked in `C:\Users\Alex\Tools\verified-tools.json`):

- **x64dbg `2026.05.27` + ScyllaHide `v1.4`**:
  - `C:\Users\Alex\Tools\x64dbg-2026.05.27\release\x64\x64dbg.exe` (Authenticode signed by Duncan Ogilvie)
  - `C:\Users\Alex\Tools\x64dbg-2026.05.27\release\x32\x32dbg.exe` (Authenticode signed by Duncan Ogilvie)
  - ScyllaHide plugins wired into `release\x64\plugins\ScyllaHideX64DBGPlugin.dp64` and `release\x32\plugins\ScyllaHideX64DBGPlugin.dp32` (with `StealthVM_AntiDebug` profile in `scylla_hide.ini`)
- **Debugging Tools for Windows `10.0.22621.755`** (official Microsoft Windows SDK `OptionId.WindowsDesktopDebuggers`, Authenticode signed by Microsoft Corporation, junctioned at `C:\Users\Alex\Tools\WinDbg\x64\`):
  - `cdb.exe`, `dbgsrv.exe`, `windbg.exe`, `kd.exe`
  - Headless CDB (`vm_controller.py ... debug-exec`), persistent `dbgsrv.exe` (`debug-server start|stop|status`), and `stealth-mode on|off` have been verified live over SSH.
- **Sysinternals**:
  - `C:\Users\Alex\Tools\Sysinternals\Strings\strings64.exe` (`2.54`, Microsoft signed)
  - `C:\Users\Alex\Tools\Sysinternals\ListDlls\Listdlls64.exe` (`3.3`, Microsoft signed)
  - Tested live on guest binaries (`notepad.exe` and `sshd.exe`) with `-accepteula`.

No debugger is added to guest startup or left running when `stealth-mode on` is active.

Safe, reversible guest hardening (`C:\Tools\StealthVM\guest-hardening\Harden-GuestVM.ps1 -Apply -Profile Laptop`) has been applied with a timestamped rollback backup under `C:\Tools\StealthVM\guest-hardening\backups\`. Guest-side hardening reduces volatile/PnP OS artifacts and tightens timer coherence, while hypervisor/firmware/PCI-level detections remain governed by QEMU/WHPX.

#!/usr/bin/env python3
"""Run a writable QEMU overlay of the independently converted Windows image.

Auto-adapts RAM, CPU topology, authentic Intel SKU (matching logical thread count
so VMAware THREAD_MISMATCH never triggers on smaller laptops or larger PCs),
SMBIOS Type 7/20 tables, and Intel/AMD host WHPX CPU flags automatically.
"""
import argparse
import ctypes
import json
import msvcrt
import os
import shutil
import socket
import subprocess
import sys
import winreg
from pathlib import Path

HERE = Path(__file__).resolve().parent
RUNTIMES = {
    'stock-11.1.0': HERE / 'runtime-stable',
    'custom-11.1.3': HERE.parent / 'qemu-native' / 'runtime-11.1.3',
}
STEALTH_DEFAULT_MAC = '3c:fd:fe:9a:41:28'
BASE = HERE / 'disk' / 'win10-ltsc-copy.qcow2'
OVERLAY = HERE / 'disk' / 'win10-ltsc-session.qcow2'
VARS = HERE / 'disk' / 'uefi-vars.fd'


class _MEMORYSTATUSEX(ctypes.Structure):
    _fields_ = [
        ('dwLength', ctypes.c_ulong),
        ('dwMemoryLoad', ctypes.c_ulong),
        ('ullTotalPhys', ctypes.c_ulonglong),
        ('ullAvailPhys', ctypes.c_ulonglong),
        ('ullTotalPageFile', ctypes.c_ulonglong),
        ('ullAvailPageFile', ctypes.c_ulonglong),
        ('ullTotalVirtual', ctypes.c_ulonglong),
        ('ullAvailVirtual', ctypes.c_ulonglong),
        ('ullAvailExtendedVirtual', ctypes.c_ulonglong),
    ]


def detect_host_hardware():
    """Detect host total RAM (MiB), logical CPU count, and CPU vendor (Intel vs AMD)."""
    ram_mb = 16384
    try:
        ms = _MEMORYSTATUSEX()
        ms.dwLength = ctypes.sizeof(_MEMORYSTATUSEX)
        if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(ms)):
            ram_mb = int(ms.ullTotalPhys // (1024 * 1024))
    except Exception:
        pass

    logical_cpus = os.cpu_count() or 4
    vendor = 'GenuineIntel'
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r'HARDWARE\DESCRIPTION\System\CentralProcessor\0') as k:
            v, _ = winreg.QueryValueEx(k, 'VendorIdentifier')
            if isinstance(v, str) and v.strip():
                vendor = v.strip()
    except Exception:
        pass
    return ram_mb, logical_cpus, vendor


def select_hardware_tier(host_ram_mb, host_cpus, requested_mem_mb, requested_brand):
    """Select authentic stealth CPU + topology + safe RAM matching this host device."""
    # Pick authentic Acer/Intel SKU whose exact thread count matches -smp (prevents THREAD_MISMATCH)
    if host_cpus >= 12:
        tier = {
            'brand': 'Intel(R) Core(TM) i7-9750H CPU @ 2.60GHz',
            'smp': '12,sockets=1,cores=6,threads=2',
            'cores': 6, 'base_mhz': 2600, 'max_mhz': 4500, 'l3_kb': 12288,
            'family': 6, 'model': 158, 'stepping': 10,
        }
    elif host_cpus >= 8:
        tier = {
            'brand': 'Intel(R) Core(TM) i5-9300H CPU @ 2.40GHz',
            'smp': '8,sockets=1,cores=4,threads=2',
            'cores': 4, 'base_mhz': 2400, 'max_mhz': 4100, 'l3_kb': 8192,
            'family': 6, 'model': 158, 'stepping': 10,
        }
    elif host_cpus >= 4:
        tier = {
            'brand': 'Intel(R) Core(TM) i5-7300HQ CPU @ 2.50GHz',
            'smp': '4,sockets=1,cores=4,threads=1',
            'cores': 4, 'base_mhz': 2500, 'max_mhz': 3500, 'l3_kb': 6144,
            'family': 6, 'model': 158, 'stepping': 9,
        }
    else:
        tier = {
            'brand': 'Intel(R) Core(TM) i3-7100U CPU @ 2.40GHz',
            'smp': '2,sockets=1,cores=2,threads=1',
            'cores': 2, 'base_mhz': 2400, 'max_mhz': 2400, 'l3_kb': 3072,
            'family': 6, 'model': 142, 'stepping': 9,
        }

    if requested_brand and requested_brand.lower() != 'auto':
        tier['brand'] = requested_brand

    # Auto RAM selection (0 = auto), plus safety clamp on smaller laptops (never starve host OS)
    if not requested_mem_mb or requested_mem_mb <= 0:
        if host_ram_mb >= 28000:
            mem_mb = 12288
        elif host_ram_mb >= 14000:
            mem_mb = 8192
        elif host_ram_mb >= 10000:
            mem_mb = 6144
        else:
            mem_mb = 4096
    else:
        max_safe = max(2048, int((host_ram_mb - 2048) // 512) * 512)
        mem_mb = min(requested_mem_mb, max_safe) if host_ram_mb >= 4096 else requested_mem_mb

    tier['memory_mb'] = mem_mb
    tier['l2_cache'] = '16M' if host_ram_mb >= 12000 else '8M'
    tier['vgamem_mb'] = 128 if host_ram_mb >= 12000 else 64
    return tier


def ensure_smbios_tables(mem_mb, cores, l3_kb):
    """Ensure injected SMBIOS Type 7 & Type 20 blobs match current RAM & core tier."""
    smbios_dir = HERE / 'smbios'
    sig_file = smbios_dir / '.profile_sig'
    want_sig = f'{mem_mb}:{cores}:{l3_kb}'
    if sig_file.is_file() and sig_file.read_text(encoding='ascii', errors='ignore').strip() == want_sig:
        return
    gen_script = HERE / 'generate_stealth_smbios.py'
    if gen_script.is_file():
        subprocess.run(
            [sys.executable, str(gen_script), '--memory', str(mem_mb), '--cores', str(cores), '--l3-kb', str(l3_kb)],
            check=True,
            creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0),
        )


def resolve_runtime(runtime_name):
    runtime = RUNTIMES[runtime_name]
    qemu_exe = runtime / 'qemu-system-x86_64.exe'
    staged_exe = runtime / 'qemu-system-x86_64.new.exe'
    if staged_exe.is_file():
        try:
            os.replace(staged_exe, qemu_exe)
        except OSError:
            pass
    return {
        'dir': runtime,
        'qemu': qemu_exe,
        'img': runtime / 'qemu-img.exe',
        'share': runtime / 'share',
        'code': runtime / 'share' / 'edk2-x86_64-code.fd',
        'vars_template': runtime / 'share' / 'edk2-i386-vars.fd',
    }


def require_files(rt):
    for f in (rt['qemu'], rt['img'], BASE, rt['code'], rt['vars_template']):
        if not f.is_file():
            raise RuntimeError('Required file missing: ' + str(f))
    for f in (BASE, OVERLAY, rt['code'], VARS):
        if ',' in str(f):
            raise RuntimeError('QEMU drive paths must not contain commas: ' + str(f))


def qemu_args(args, rt, tier, host_vendor):
    # WHPX failure is explicit; do not silently fall back to software emulation.
    if args.stealth:
        brand = tier['brand']
        accel = 'whpx,hyperv=off'
        # Skylake-Client unlocks AVX2/FMA/SSE4.2/AES-NI/BMI1/BMI2/XSAVE for 2-4x faster
        # DWM/WARP rendering. On AMD hosts, strip Intel-only flags so WHPX starts cleanly.
        if 'AMD' in host_vendor.upper():
            cpu = (
                'Skylake-Client-noTSX-IBRS,-arat,-pcid,-invpcid,-spec-ctrl,-ssbd,'
                'hypervisor=off,vmx=off,mpx=off,intel-pt=off,level=0x14,'
                f'vendor=GenuineIntel,family={tier["family"]},model={tier["model"]},'
                f'stepping={tier["stepping"]},model-id={brand}'
            )
        else:
            cpu = (
                'Skylake-Client-noTSX-IBRS,-arat,hypervisor=off,vmx=off,mpx=off,'
                'intel-pt=off,level=0x14,'
                f'family={tier["family"]},model={tier["model"]},'
                f'stepping={tier["stepping"]},model-id={brand}'
            )
        nic_dev = f'e1000,netdev=net0,mac={STEALTH_DEFAULT_MAC}'
        smp_arg = tier['smp']
    else:
        accel = 'whpx'
        cpu = 'qemu64' if (args.cpu_brand is None or args.cpu_brand.lower() == 'auto') else f'qemu64,model-id={args.cpu_brand}'
        nic_dev = 'e1000,netdev=net0'
        smp_arg = '4'
    netdev = f'user,id=net0,hostfwd=tcp:127.0.0.1:{args.ssh_port}-:22'
    if args.debug_port is not None:
        netdev += f',hostfwd=tcp:127.0.0.1:{args.debug_port}-:5005'
    rw = int(args.res.lower().split('x', 1)[0])
    rh = int(args.res.lower().split('x', 1)[1])
    command = [str(rt['qemu']), '-L', str(rt['share']), '-name', 'Win10-LTSC-QEMU-Baseline',
        '-machine', 'q35', '-accel', accel, '-cpu', cpu, '-m', str(tier['memory_mb']), '-smp', smp_arg,
        '-rtc', 'base=localtime',
        '-drive', f'if=pflash,format=raw,unit=0,readonly=on,file={rt["code"]}',
        '-drive', f'if=pflash,format=raw,unit=1,file={VARS}',
        '-drive', f'if=none,id=osdisk,format=qcow2,cache=writeback,discard=unmap,detect-zeroes=unmap,l2-cache-size={tier["l2_cache"]},file={OVERLAY}',
        '-device', 'ide-hd,drive=osdisk,bus=ide.0',
        '-vga', 'none',
        '-device', f'VGA,addr=01.0,edid=on,xres={rw},yres={rh},vgamem_mb={tier["vgamem_mb"]}',
        '-netdev', netdev,
        '-device', nic_dev,
        '-qmp', f'tcp:127.0.0.1:{args.qmp_port},server=on,wait=off',
        '-boot', 'order=c']
    if args.stealth:
        command += [
            '-smbios', 'type=0,vendor=Insyde Corp.,version=V1.12,date=07/28/2020,release=1.12',
            '-smbios', 'type=2,manufacturer=CFL,product=Covini_CFS,version=V1.12,serial=NBQ5411004009000E32600',
            '-smbios', f'type=4,max-speed={tier["max_mhz"]},current-speed={tier["base_mhz"]}',
        ]
        if not args.no_oem_tables:
            ssdt = HERE / 'acpi' / 'ssdt-thermal.aml'
            if ssdt.is_file():
                rel_ssdt = os.path.relpath(ssdt, rt['dir'])
                command += ['-acpitable', f'file={rel_ssdt}']
            smbios_dir = HERE / 'smbios'
            if smbios_dir.is_dir():
                for sb in sorted(smbios_dir.glob('*.bin')):
                    rel_sb = os.path.relpath(sb, rt['dir'])
                    command += ['-smbios', f'file={rel_sb}']
    if not args.no_usb_tablet:
        command += ['-device', 'ich9-usb-ehci1,id=usb', '-device', 'usb-tablet,bus=usb.0']
    if args.headless:
        command += ['-display', 'none']
    return command


def ensure_free(port):
    with socket.socket() as s:
        s.bind(('127.0.0.1', port))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--runtime', choices=('custom-11.1.3', 'stock-11.1.0'), default=None,
                        help='QEMU runtime binary (default: custom-11.1.3 with --stealth, else stock-11.1.0).')
    parser.add_argument('--stealth', action='store_true',
                        help='Use custom-11.1.3 with WHPX hyperv=off, hypervisor=off, Skylake AVX2, Acer SMBIOS, and Intel MAC.')
    parser.add_argument('--memory', type=int, default=0,
                        help='Guest RAM in MiB (default 0 = auto-size for host PC/laptop: 4/6/8/12 GiB).')
    parser.add_argument('--res', default='1920x1080',
                        help='Default VGA EDID resolution WxH (default: 1920x1080).')
    parser.add_argument('--cpu-brand', default=None,
                        help='Optional explicit CPU brand (or "auto" to match host core count).')
    parser.add_argument('--ssh-port', type=int, default=2223)
    parser.add_argument('--qmp-port', type=int, default=4445)
    parser.add_argument('--debug-port', type=int, default=None,
                        help='Optional host loopback port forwarded to guest dbgsrv TCP 5005 (e.g. 5006).')
    parser.add_argument('--headless', action='store_true')
    parser.add_argument('--no-usb-tablet', action='store_true',
                        help='Disable Intel ICH9 USB2 + usb-tablet absolute pointer (falls back to PS/2 relative mouse).')
    parser.add_argument('--no-oem-tables', action='store_true',
                        help='Skip injecting custom ACPI SSDT and extended SMBIOS .bin structures.')
    parser.add_argument('--no-auto-sync', action='store_true',
                        help='Do not auto-launch Host <-> VM clipboard & drop-folder sync daemon.')
    parser.add_argument('--dry-run', action='store_true')
    args = parser.parse_args()
    if args.cpu_brand is not None and args.cpu_brand.lower() != 'auto':
        if not args.cpu_brand.strip() or len(args.cpu_brand) > 48 or ',' in args.cpu_brand or any(ord(c) < 32 or ord(c) > 126 for c in args.cpu_brand):
            parser.error('CPU brand must contain 1..48 printable ASCII characters and no comma.')
    try:
        rw_s, rh_s = args.res.lower().split('x', 1)
        rw, rh = int(rw_s), int(rh_s)
    except ValueError:
        parser.error('Resolution --res must be in WxH format (e.g. 1920x1080).')
    if not (640 <= rw <= 3840 and 480 <= rh <= 2160):
        parser.error('Resolution --res must have width in 640..3840 and height in 480..2160.')
    if (args.memory != 0 and args.memory < 2048) or not 1 <= args.ssh_port <= 65535 or not 1 <= args.qmp_port <= 65535:
        parser.error('Memory must be 0 (auto) or at least 2048 MiB; ports must be in 1..65535.')
    if args.ssh_port == args.qmp_port:
        parser.error('SSH and QMP ports must differ.')
    if args.debug_port is not None:
        if not 1 <= args.debug_port <= 65535 or args.debug_port in (args.ssh_port, args.qmp_port):
            parser.error('Debug port must be in 1..65535 and distinct from SSH and QMP ports.')
    if args.stealth:
        if args.runtime == 'stock-11.1.0':
            parser.error('--stealth requires --runtime custom-11.1.3 (stock-11.1.0 lacks WHPX hyperv=off).')
        runtime_name = 'custom-11.1.3'
    else:
        runtime_name = args.runtime or 'stock-11.1.0'

    host_ram_mb, host_cpus, host_vendor = detect_host_hardware()
    tier = select_hardware_tier(host_ram_mb, host_cpus, args.memory, args.cpu_brand)
    rt = resolve_runtime(runtime_name)
    require_files(rt)

    if args.stealth and not args.no_oem_tables and not args.dry_run:
        ensure_smbios_tables(tier['memory_mb'], tier['cores'], tier['l3_kb'])

    command = qemu_args(args, rt, tier, host_vendor)
    if args.dry_run:
        print(json.dumps({
            'host': {'ram_mb': host_ram_mb, 'logical_cpus': host_cpus, 'vendor': host_vendor},
            'tier': tier,
            'command': command,
        }, indent=2))
        return 0

    (HERE / 'disk').mkdir(exist_ok=True)
    with open(HERE / 'disk' / 'launcher.lock', 'a+b') as lock:
        try:
            lock.seek(0)
            msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
        except OSError as e:
            raise RuntimeError('Another launcher instance is running.') from e
        ensure_free(args.ssh_port)
        ensure_free(args.qmp_port)
        if args.debug_port is not None:
            ensure_free(args.debug_port)
        if not VARS.exists():
            shutil.copyfile(rt['vars_template'], VARS)
        if not OVERLAY.exists():
            subprocess.run([str(rt['img']), 'create', '-f', 'qcow2', '-F', 'qcow2',
                            '-b', BASE.name, str(OVERLAY)], cwd=str(HERE / 'disk'), check=True,
                           creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
        info = json.loads(subprocess.check_output(
            [str(rt['img']), 'info', '--output=json', str(OVERLAY)],
            creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0),
        ))
        backing_resolved = Path(info.get('full-backing-filename', '')).resolve() if info.get('full-backing-filename') else None
        if info.get('format') != 'qcow2' or backing_resolved != BASE.resolve():
            # Auto-repair moved folder overlays if win10-ltsc-copy.qcow2 sits alongside OVERLAY
            if info.get('format') == 'qcow2' and BASE.is_file():
                subprocess.run([str(rt['img']), 'rebase', '-u', '-b', BASE.name, '-F', 'qcow2', str(OVERLAY)],
                               cwd=str(HERE / 'disk'), check=True,
                               creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
            else:
                raise RuntimeError('Overlay backing image mismatch; refusing to start.')
        mode_desc = f'{runtime_name} (stealth {tier["memory_mb"]} MiB, {tier["smp"]}, {tier["brand"]})' if args.stealth else runtime_name
        print(f'Starting QEMU/WHPX [{mode_desc}]. Host: {host_ram_mb} MiB / {host_cpus}T ({host_vendor}).', flush=True)
        dbg_note = f'; dbgsrv forward: 127.0.0.1:{args.debug_port}->5005' if args.debug_port else ''
        print(f'QMP: 127.0.0.1:{args.qmp_port}; guest SSH: 127.0.0.1:{args.ssh_port}{dbg_note}', flush=True)
        drop_queue = HERE / '.qemu_drop_queue.jsonl'
        try:
            drop_queue.unlink(missing_ok=True)
        except OSError:
            pass
        env = os.environ.copy()
        env['QEMU_DROP_QUEUE'] = str(drop_queue)
        qemu_flags = getattr(subprocess, 'ABOVE_NORMAL_PRIORITY_CLASS', 0)
        proc = subprocess.Popen(command, cwd=str(rt['dir']), env=env, creationflags=qemu_flags)
        if not args.no_auto_sync:
            rust_cli = HERE.parent.parent / 'rust-host' / 'target' / 'release' / 'avyvm.exe'
            auto_sync = HERE / 'auto_sync.py'
            flags = getattr(subprocess, 'CREATE_NO_WINDOW', 0)
            if rust_cli.is_file():
                try:
                    subprocess.Popen(
                        [str(rust_cli), 'sync', '--watch-pid', str(proc.pid)],
                        cwd=str(HERE),
                        stdin=subprocess.DEVNULL,
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                        creationflags=flags,
                    )
                except Exception as exc:
                    print(f'Warning: failed to start avyvm.exe sync: {exc}', flush=True)
            elif auto_sync.is_file():
                py_dir = Path(sys.executable).parent
                pyw = py_dir / 'pythonw.exe'
                sync_py = str(pyw) if pyw.is_file() else sys.executable
                try:
                    subprocess.Popen(
                        [sync_py, str(auto_sync), '--watch-pid', str(proc.pid)],
                        cwd=str(HERE),
                        stdin=subprocess.DEVNULL,
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                        creationflags=flags,
                    )
                except Exception as exc:
                    print(f'Warning: failed to start auto_sync.py: {exc}', flush=True)
        return proc.wait()


if __name__ == '__main__':
    try:
        sys.exit(main())
    except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
        print('Launch failed: ' + str(exc), file=sys.stderr)
        sys.exit(1)

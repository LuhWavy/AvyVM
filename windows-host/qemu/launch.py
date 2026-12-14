#!/usr/bin/env python3
"""Run a writable QEMU overlay of the independently converted Windows image."""
import argparse
import json
import msvcrt
import os
import shutil
import socket
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
RUNTIMES = {
    'stock-11.1.0': HERE / 'runtime-stable',
    'custom-11.1.3': HERE.parent / 'qemu-native' / 'runtime-11.1.3',
}
STEALTH_DEFAULT_CPU_BRAND = 'Intel(R) Core(TM) i7-9750H CPU @ 2.60GHz'
STEALTH_DEFAULT_MAC = '3c:fd:fe:9a:41:28'
STEALTH_SMBIOS_ARGS = [
    '-smbios', 'type=0,vendor=Insyde Corp.,version=V1.12,date=07/28/2020,release=1.12',
    '-smbios', 'type=2,manufacturer=CFL,product=Covini_CFS,version=V1.12,serial=NBQ5411004009000E32600',
    '-smbios', 'type=4,max-speed=4500,current-speed=2600',
]
BASE = HERE / 'disk' / 'win10-ltsc-copy.qcow2'
OVERLAY = HERE / 'disk' / 'win10-ltsc-session.qcow2'
VARS = HERE / 'disk' / 'uefi-vars.fd'


def resolve_runtime(runtime_name):
    runtime = RUNTIMES[runtime_name]
    return {
        'dir': runtime,
        'qemu': runtime / 'qemu-system-x86_64.exe',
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


def qemu_args(args, rt):
    # WHPX failure is explicit; do not silently fall back to software emulation.
    if args.stealth:
        brand = args.cpu_brand or STEALTH_DEFAULT_CPU_BRAND
        accel = 'whpx,hyperv=off'
        # Skylake-Client (Coffee Lake Family 6 Model 158 Stepping 10): unlocks AVX2/FMA/SSE4.2/BMI1/BMI2/AES/XSAVE/PCID/INVPCID
        # for 2-4x faster DWM/WARP rendering & guest responsiveness while keeping authentic i7-9750H CPUID.
        cpu = (
            'Skylake-Client-noTSX-IBRS,-arat,hypervisor=off,vmx=off,mpx=off,'
            'intel-pt=off,level=0x14,'
            f'family=6,model=158,stepping=10,model-id={brand}'
        )
        nic_dev = f'e1000,netdev=net0,mac={STEALTH_DEFAULT_MAC}'
    else:
        accel = 'whpx'
        cpu = 'qemu64' if args.cpu_brand is None else f'qemu64,model-id={args.cpu_brand}'
        nic_dev = 'e1000,netdev=net0'
    netdev = f'user,id=net0,hostfwd=tcp:127.0.0.1:{args.ssh_port}-:22'
    if args.debug_port is not None:
        netdev += f',hostfwd=tcp:127.0.0.1:{args.debug_port}-:5005'
    smp_arg = '12,sockets=1,cores=6,threads=2' if args.stealth else '4'
    command = [str(rt['qemu']), '-L', str(rt['share']), '-name', 'Win10-LTSC-QEMU-Baseline',
        '-machine', 'q35', '-accel', accel, '-cpu', cpu, '-m', str(args.memory), '-smp', smp_arg,
        '-rtc', 'base=localtime',
        '-drive', f'if=pflash,format=raw,unit=0,readonly=on,file={rt["code"]}',
        '-drive', f'if=pflash,format=raw,unit=1,file={VARS}',
        '-drive', f'if=none,id=osdisk,format=qcow2,cache=writeback,discard=unmap,detect-zeroes=unmap,l2-cache-size=16M,file={OVERLAY}',
        '-device', 'ide-hd,drive=osdisk,bus=ide.0',
        '-vga', 'none',
        '-device', f'VGA,addr=01.0,edid=on,xres={int(args.res.lower().split("x", 1)[0])},yres={int(args.res.lower().split("x", 1)[1])},vgamem_mb=128',
        '-netdev', netdev,
        '-device', nic_dev,
        '-qmp', f'tcp:127.0.0.1:{args.qmp_port},server=on,wait=off',
        '-boot', 'order=c']
    if args.stealth:
        command += STEALTH_SMBIOS_ARGS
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
        # Intel ICH9 USB 2.0 (8086:293a, avoids Red Hat 1b36:000d qemu-xhci) + USB 2.0 HID tablet
        # fixes SDL relative PS/2 horizontal mouse sticking/clamping on Windows DPI-scaled hosts.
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
                        help='Use custom-11.1.3 with WHPX hyperv=off, hypervisor=off, +aes, Acer SMBIOS, and Intel MAC.')
    parser.add_argument('--memory', type=int, default=8192, help='Guest RAM in MiB (default 8192 / 8 GiB).')
    parser.add_argument('--res', default='1920x1080',
                        help='Default VGA EDID resolution WxH (default: 1920x1080).')
    parser.add_argument('--cpu-brand', default=None,
                        help='Optional explicit CPU brand (printable ASCII, up to 48 bytes, no comma).')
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
                        help='Do not auto-launch auto_sync.py Host <-> VM clipboard & drop-folder daemon.')
    parser.add_argument('--dry-run', action='store_true')
    args = parser.parse_args()
    if args.cpu_brand is not None:
        if not args.cpu_brand.strip() or len(args.cpu_brand) > 48 or ',' in args.cpu_brand or any(ord(c) < 32 or ord(c) > 126 for c in args.cpu_brand):
            parser.error('CPU brand must contain 1..48 printable ASCII characters and no comma.')
    try:
        rw_s, rh_s = args.res.lower().split('x', 1)
        rw, rh = int(rw_s), int(rh_s)
    except ValueError:
        parser.error('Resolution --res must be in WxH format (e.g. 1920x1080).')
    if not (640 <= rw <= 3840 and 480 <= rh <= 2160):
        parser.error('Resolution --res must have width in 640..3840 and height in 480..2160.')
    if args.memory < 2048 or not 1 <= args.ssh_port <= 65535 or not 1 <= args.qmp_port <= 65535:
        parser.error('Memory must be at least 2048 MiB; ports must be in 1..65535.')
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
    rt = resolve_runtime(runtime_name)
    require_files(rt)
    command = qemu_args(args, rt)
    if args.dry_run:
        print(json.dumps(command, indent=2))
        return 0
    # Keep this lock for the whole QEMU lifetime, preventing duplicate launcher runs.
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
                            '-b', str(BASE), str(OVERLAY)], check=True,
                           creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
        info = json.loads(subprocess.check_output(
            [str(rt['img']), 'info', '--output=json', str(OVERLAY)],
            creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0),
        ))
        if info.get('format') != 'qcow2' or Path(info.get('full-backing-filename', '')).resolve() != BASE.resolve():
            raise RuntimeError('Overlay backing image mismatch; refusing to start.')
        mode_desc = f'{runtime_name} (stealth preset)' if args.stealth else runtime_name
        print(f'Starting QEMU/WHPX [{mode_desc}]. Original VirtualBox disk is never attached.', flush=True)
        dbg_note = f'; dbgsrv forward: 127.0.0.1:{args.debug_port}->5005' if args.debug_port else ''
        print(f'QMP: 127.0.0.1:{args.qmp_port}; guest SSH: 127.0.0.1:{args.ssh_port}{dbg_note}', flush=True)
        drop_queue = HERE / '.qemu_drop_queue.jsonl'
        try:
            drop_queue.unlink(missing_ok=True)
        except OSError:
            pass
        env = os.environ.copy()
        env['QEMU_DROP_QUEUE'] = str(drop_queue)
        # Boost QEMU host process priority slightly to reduce UI/mouse scheduling jitter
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

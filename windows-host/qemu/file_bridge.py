#!/usr/bin/env python3
"""Zero-footprint Host <-> QEMU VM file transfer bridge over Ed25519 SSH/SCP."""
from __future__ import annotations

import argparse
import base64
import json
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
PROJECT_ROOT = HERE.parent.parent
PROFILE_PATH = PROJECT_ROOT / 'ai-control' / 'vm_profile_qemu.json'
DEFAULT_GUEST_INBOX = 'C:/Users/Alex/Desktop/ai work/Inbox'
DEFAULT_HOST_DOWNLOADS = Path.home() / 'Desktop' / 'AvyVM' / 'VM-Downloads'


def load_ssh_cfg(profile_path: Path = PROFILE_PATH) -> dict:
    data = json.loads(profile_path.read_text(encoding='utf-8'))
    return {
        'host': data.get('ssh_host', '127.0.0.1'),
        'port': int(data.get('ssh_port', 2223)),
        'user': data.get('ssh_user', 'Alex'),
        'key': str(data.get('ssh_key', PROJECT_ROOT / 'ai-control' / 'keys' / 'vm_ed25519')),
    }


def _ssh_base(cfg: dict) -> list[str]:
    return [
        'ssh.exe',
        '-o', 'BatchMode=yes',
        '-o', 'StrictHostKeyChecking=accept-new',
        '-o', 'ConnectTimeout=8',
        '-p', str(cfg['port']),
        '-i', cfg['key'],
        f"{cfg['user']}@{cfg['host']}",
    ]


def _scp_base(cfg: dict, recursive: bool = False) -> list[str]:
    args = [
        'scp.exe',
        '-o', 'BatchMode=yes',
        '-o', 'StrictHostKeyChecking=accept-new',
        '-o', 'ConnectTimeout=8',
        '-P', str(cfg['port']),
        '-i', cfg['key'],
    ]
    if recursive:
        args.append('-r')
    return args


def run_guest_ps(cfg: dict, script: str, timeout: int = 30) -> subprocess.CompletedProcess:
    encoded = base64.b64encode(script.encode('utf-16le')).decode('ascii')
    cmd = [*_ssh_base(cfg), f'powershell -NoProfile -NonInteractive -EncodedCommand {encoded}']
    return subprocess.run(
        cmd, capture_output=True, text=True, timeout=timeout, check=False,
        creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0),
    )


def pick_local_files() -> list[Path]:
    ps = (
        "Add-Type -AssemblyName System.Windows.Forms; "
        "$dlg = New-Object System.Windows.Forms.OpenFileDialog; "
        "$dlg.Title = 'Select file(s) to send to Stealth VM (ai work\\Inbox)'; "
        "$dlg.Multiselect = $true; "
        "if ($dlg.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) { "
        "  $dlg.FileNames | ForEach-Object { Write-Output $_ } "
        "}"
    )
    res = subprocess.run(
        ['powershell.exe', '-NoProfile', '-STA', '-Command', ps],
        capture_output=True, text=True, check=False,
        creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0),
    )
    if res.returncode != 0:
        return []
    return [Path(line.strip()) for line in res.stdout.splitlines() if line.strip()]


def cmd_send(cfg: dict, paths: list[str], dest: str) -> int:
    src_paths = [Path(p) for p in paths] if paths else pick_local_files()
    if not src_paths:
        print('No files selected; cancelled.')
        return 0

    for sp in src_paths:
        if not sp.exists():
            print(f'[ERROR] Local path not found: {sp}', file=sys.stderr)
            return 1

    dest_win = dest.replace('/', '\\')
    mk_res = run_guest_ps(
        cfg,
        f"New-Item -ItemType Directory -Force -Path '{dest_win}' | Out-Null",
        timeout=20,
    )
    if mk_res.returncode != 0:
        print(f'[ERROR] Could not reach VM or create {dest_win}: {mk_res.stderr.strip()}', file=sys.stderr)
        return 1

    dest_scp = dest.replace('\\', '/').rstrip('/') + '/'
    for sp in src_paths:
        is_dir = sp.is_dir()
        remote_spec = f'{cfg["user"]}@{cfg["host"]}:{dest_scp}'
        cmd = [*_scp_base(cfg, recursive=is_dir), str(sp), remote_spec]
        res = subprocess.run(
            cmd, capture_output=True, text=True, timeout=300, check=False,
            creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0),
        )
        if res.returncode != 0:
            # Fallback to SFTP / base64 stream if legacy -O fails on any edge path
            print(f'[ERROR] SCP failed for {sp}: {res.stderr.strip() or res.stdout.strip()}', file=sys.stderr)
            return 1
        kind = 'folder' if is_dir else f'{sp.stat().st_size} bytes'
        print(f'[OK] Sent {sp.name} ({kind}) -> {dest_win}\\{sp.name}')
    return 0


def list_guest_files(cfg: dict) -> list[dict]:
    ps = r"""
$items = @()
foreach ($root in @('C:\Users\Alex\Desktop\ai work\Inbox', 'C:\Users\Alex\Desktop\ai work', 'C:\Users\Alex\Desktop')) {
    if (Test-Path $root) {
        Get-ChildItem -Path $root -Force -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -ne 'desktop.ini' } |
            Sort-Object LastWriteTime -Descending |
            Select-Object -First 30 | ForEach-Object {
                $items += [pscustomobject]@{
                    path = $_.FullName
                    is_dir = $_.PSIsContainer
                    size = if ($_.PSIsContainer) { 0 } else { [int64]$_.Length }
                }
            }
    }
}
$items | ConvertTo-Json -Compress
"""
    res = run_guest_ps(cfg, ps, timeout=25)
    if res.returncode != 0:
        raise RuntimeError(res.stderr.strip() or 'Failed to list guest files over SSH')
    raw = (res.stdout or '').strip()
    if not raw:
        return []
    parsed = json.loads(raw)
    if isinstance(parsed, dict):
        return [parsed]
    return parsed


def cmd_get(cfg: dict, remote_path: str | None, out_dir: Path) -> int:
    out_dir.mkdir(parents=True, exist_ok=True)

    is_dir: bool | None = None
    if not remote_path:
        items = list_guest_files(cfg)
        if not items:
            print('No files found in C:\\Users\\Alex\\Desktop\\ai work or Desktop.')
            return 0
        print('Files inside Stealth VM:')
        for idx, it in enumerate(items, 1):
            tag = '[DIR] ' if it['is_dir'] else f"[{it['size']:>9} B]"
            print(f"  {idx:>2}. {tag} {it['path']}")
        print('   0. Cancel')
        choice = input('\nEnter number to download (or paste full guest path): ').strip()
        if not choice or choice == '0':
            print('Cancelled.')
            return 0
        if choice.isdigit():
            n = int(choice)
            if 1 <= n <= len(items):
                remote_path = items[n - 1]['path']
                is_dir = bool(items[n - 1]['is_dir'])
            else:
                print('[ERROR] Invalid selection.', file=sys.stderr)
                return 1
        else:
            remote_path = choice

    if is_dir is None:
        chk = run_guest_ps(
            cfg,
            f"$p='{remote_path}'; if (-not (Test-Path $p)) {{ exit 2 }}; "
            f"if ((Get-Item $p).PSIsContainer) {{ Write-Output 'DIR' }} else {{ Write-Output 'FILE' }}",
            timeout=20,
        )
        if chk.returncode != 0:
            print(f'[ERROR] Guest path not found: {remote_path}', file=sys.stderr)
            return 1
        is_dir = 'DIR' in (chk.stdout or '')

    remote_scp = remote_path.replace('\\', '/')
    remote_spec = f'{cfg["user"]}@{cfg["host"]}:{remote_scp}'
    cmd = [*_scp_base(cfg, recursive=is_dir), remote_spec, str(out_dir)]
    res = subprocess.run(
        cmd, capture_output=True, text=True, timeout=300, check=False,
        creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0),
    )
    if res.returncode != 0:
        print(f'[ERROR] Download failed: {res.stderr.strip() or res.stdout.strip()}', file=sys.stderr)
        return 1
    local_target = out_dir / Path(remote_path.replace('\\', '/')).name
    print(f'[OK] Downloaded {remote_path} -> {local_target}')
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='action', required=True)

    p_send = sub.add_parser('send', help='Send local files/folders to VM Desktop\\ai work\\Inbox')
    p_send.add_argument('paths', nargs='*', help='Local files or folders (opens picker if omitted).')
    p_send.add_argument('--dest', default=DEFAULT_GUEST_INBOX, help='Remote destination folder in VM.')

    p_get = sub.add_parser('get', help='Download a file or folder from VM to Host Desktop\\VM-Downloads')
    p_get.add_argument('remote_path', nargs='?', default=None, help='Remote path in VM (interactive list if omitted).')
    p_get.add_argument('--out', type=Path, default=DEFAULT_HOST_DOWNLOADS, help='Local host destination folder.')

    args = parser.parse_args()
    cfg = load_ssh_cfg()
    if args.action == 'send':
        return cmd_send(cfg, args.paths, args.dest)
    if args.action == 'get':
        return cmd_get(cfg, args.remote_path, args.out)
    return 1


if __name__ == '__main__':
    try:
        sys.exit(main())
    except Exception as exc:
        print(f'[ERROR] {exc}', file=sys.stderr)
        sys.exit(1)

#!/usr/bin/env python3
"""Local QMP control for the QEMU baseline started by launch.py."""
import argparse
import json
import socket
import struct
import sys
import zlib
from pathlib import Path


def _ppm_to_png(ppm_data: bytes) -> bytes:
    idx, n = 0, len(ppm_data)
    def tok():
        nonlocal idx
        while idx < n:
            if ppm_data[idx] in (9, 10, 13, 32):
                idx += 1
            elif ppm_data[idx] == 35:
                while idx < n and ppm_data[idx] != 10:
                    idx += 1
            else:
                break
        s = idx
        while idx < n and ppm_data[idx] not in (9, 10, 13, 32, 35):
            idx += 1
        return ppm_data[s:idx]
    if tok() != b'P6':
        raise RuntimeError('Unsupported PPM magic')
    w, h, mv = int(tok()), int(tok()), int(tok())
    if mv != 255:
        raise RuntimeError('Unsupported PPM maxval')
    if idx < n and ppm_data[idx] in (9, 10, 13, 32):
        idx += 1
    pix = ppm_data[idx : idx + w * h * 3]
    stride = w * 3
    rows = bytearray()
    for y in range(h):
        rows.append(0)
        rows.extend(pix[y * stride : (y + 1) * stride])
    def chunk(t, d):
        return struct.pack('>I', len(d)) + t + d + struct.pack('>I', zlib.crc32(t + d) & 0xFFFFFFFF)
    return b'\x89PNG\r\n\x1a\n' + chunk(b'IHDR', struct.pack('>IIBBBBB', w, h, 8, 2, 0, 0, 0)) + chunk(b'IDAT', zlib.compress(bytes(rows), 6)) + chunk(b'IEND', b'')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--port', type=int, default=4445)
    sub = parser.add_subparsers(dest='action', required=True)
    sub.add_parser('status')
    p = sub.add_parser('screenshot')
    p.add_argument('path', help='PNG output path')
    sub.add_parser('powerdown', help='Ask guest to shut down gracefully')
    args = parser.parse_args()
    with socket.create_connection(('127.0.0.1', args.port), timeout=10) as s:
        with s.makefile('rwb', buffering=0) as f:
            greeting = json.loads(f.readline())
            if 'QMP' not in greeting:
                raise RuntimeError('Unexpected QMP greeting')

            def call(name, arguments=None):
                request = {'execute': name}
                if arguments is not None:
                    request['arguments'] = arguments
                f.write((json.dumps(request) + '\n').encode())
                while True:
                    line = f.readline()
                    if not line:
                        raise RuntimeError('QMP connection closed unexpectedly')
                    result = json.loads(line)
                    if 'error' in result:
                        raise RuntimeError(str(result['error']))
                    if 'return' in result:
                        return result['return']

            call('qmp_capabilities')
            if args.action == 'status':
                print(json.dumps(call('query-status'), indent=2))
            elif args.action == 'screenshot':
                path = Path(args.path).resolve()
                if path.exists():
                    raise RuntimeError('Screenshot path already exists; refusing to overwrite.')
                try:
                    call('screendump', {'filename': str(path), 'format': 'png'})
                except RuntimeError as exc:
                    if 'libpng' not in str(exc).lower():
                        raise
                    ppm_tmp = path.with_suffix('.ppm.tmp')
                    try:
                        call('screendump', {'filename': str(ppm_tmp), 'format': 'ppm'})
                        path.write_bytes(_ppm_to_png(ppm_tmp.read_bytes()))
                    finally:
                        if ppm_tmp.exists():
                            ppm_tmp.unlink()
                print(path)
            elif args.action == 'powerdown':
                call('system_powerdown')
                print('ACPI power button sent. Wait for guest shutdown to complete.')


if __name__ == '__main__':
    try:
        main()
    except (OSError, RuntimeError, ValueError) as exc:
        print('QMP request failed: ' + str(exc), file=sys.stderr)
        sys.exit(1)

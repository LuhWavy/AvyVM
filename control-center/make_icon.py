#!/usr/bin/env python3
"""Generate crisp multi-resolution PNG + ICO icon assets using Python stdlib only."""
from __future__ import annotations

import math
import struct
import zlib
from pathlib import Path
from typing import Iterable, List, Tuple

HERE = Path(__file__).resolve().parent
ASSETS_DIR = HERE / "assets"
UI_DIR = HERE / "ui"


def _png_bytes(width: int, height: int, rgba: bytearray) -> bytes:
    stride = width * 4
    raw = bytearray()
    for y in range(height):
        raw.append(0)
        start = y * stride
        raw.extend(rgba[start : start + stride])

    def chunk(ctype: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(ctype + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + ctype + data + struct.pack(">I", crc)

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0)
    idat = zlib.compress(bytes(raw), level=9)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", idat) + chunk(b"IEND", b"")


def _dist_segment(px: float, py: float, x1: float, y1: float, x2: float, y2: float) -> float:
    vx, vy = x2 - x1, y2 - y1
    wx, wy = px - x1, py - y1
    c1 = vx * wx + vy * wy
    if c1 <= 0.0:
        return math.hypot(px - x1, py - y1)
    c2 = vx * vx + vy * vy
    if c2 <= c1:
        return math.hypot(px - x2, py - y2)
    b = c1 / c2
    return math.hypot(px - (x1 + b * vx), py - (y1 + b * vy))


def _blend(dst: Tuple[float, float, float, float], src: Tuple[int, int, int, float]) -> Tuple[float, float, float, float]:
    dr, dg, db, da = dst
    sr, sg, sb, sa = src
    out_a = sa + da * (1.0 - sa)
    if out_a <= 1e-6:
        return (0.0, 0.0, 0.0, 0.0)
    r = (sr * sa + dr * da * (1.0 - sa)) / out_a
    g = (sg * sa + dg * da * (1.0 - sa)) / out_a
    b = (sb * sa + db * da * (1.0 - sa)) / out_a
    return (r, g, b, out_a)


def _rounded_box_sdf(px: float, py: float, half_w: float, half_h: float, radius: float) -> float:
    qx = abs(px - 0.5) - (half_w - radius)
    qy = abs(py - 0.5) - (half_h - radius)
    return math.hypot(max(qx, 0.0), max(qy, 0.0)) + min(max(qx, qy), 0.0) - radius


def render_icon(size: int) -> bytes:
    """Render an obsidian rounded tile with isometric cube/shield mark + emerald pulse dot."""
    buf = bytearray(size * size * 4)
    aa = max(1.0 / size, 0.008)

    # Isometric cube geometry in normalized [0..1] space
    top = (0.50, 0.22)
    top_r = (0.74, 0.36)
    bot_r = (0.74, 0.64)
    bot = (0.50, 0.78)
    bot_l = (0.26, 0.64)
    top_l = (0.26, 0.36)
    center = (0.50, 0.50)
    outer_edges = [
        (top, top_r),
        (top_r, bot_r),
        (bot_r, bot),
        (bot, bot_l),
        (bot_l, top_l),
        (top_l, top),
    ]
    inner_edges = [(top_l, center), (top_r, center), (center, bot)]
    stroke_half = max(0.022, 1.35 / size)

    for y in range(size):
        py = (y + 0.5) / size
        for x in range(size):
            px = (x + 0.5) / size
            col: Tuple[float, float, float, float] = (0.0, 0.0, 0.0, 0.0)

            # 1. Rounded obsidian base (#0f1117 -> slight top sheen #181b24)
            d_box = _rounded_box_sdf(px, py, 0.45, 0.45, 0.13)
            if d_box < aa:
                alpha = max(0.0, min(1.0, 0.5 - d_box / aa))
                t = max(0.0, min(1.0, (1.0 - py) * 1.1))
                br = int(13 + 11 * t)
                bg = int(15 + 12 * t)
                bb = int(20 + 16 * t)
                col = _blend(col, (br, bg, bb, alpha))

                # Subtle inner hairline border (#ffffff at 14%)
                if abs(d_box + 0.014) < 0.014 + aa:
                    b_cov = max(0.0, min(1.0, 1.0 - abs(d_box + 0.014) / (0.012 + aa * 0.5)))
                    col = _blend(col, (255, 255, 255, b_cov * 0.14 * alpha))

            # 2. Outer isometric wireframe (#f4f4f5)
            d_out = min(_dist_segment(px, py, a[0], a[1], b[0], b[1]) for a, b in outer_edges)
            if d_out < stroke_half + aa:
                cov = max(0.0, min(1.0, (stroke_half + aa - d_out) / (aa * 1.1)))
                col = _blend(col, (244, 244, 245, cov * 0.96))

            # 3. Inner isometric struts (#a1a1aa)
            d_in = min(_dist_segment(px, py, a[0], a[1], b[0], b[1]) for a, b in inner_edges)
            if d_in < stroke_half * 0.85 + aa:
                cov = max(0.0, min(1.0, (stroke_half * 0.85 + aa - d_in) / (aa * 1.1)))
                col = _blend(col, (161, 161, 170, cov * 0.85))

            # 4. Emerald live dot (#22c55e) with subtle dark halo in upper-right corner
            dx, dy = px - 0.77, py - 0.23
            dist_dot = math.hypot(dx, dy)
            dot_r = 0.072
            if dist_dot < dot_r + 0.025 + aa:
                halo_cov = max(0.0, min(1.0, (dot_r + 0.025 + aa - dist_dot) / aa))
                col = _blend(col, (15, 17, 23, halo_cov))
            if dist_dot < dot_r + aa:
                dot_cov = max(0.0, min(1.0, (dot_r + aa - dist_dot) / aa))
                col = _blend(col, (34, 197, 94, dot_cov))

            idx = (y * size + x) * 4
            buf[idx] = int(max(0, min(255, round(col[0]))))
            buf[idx + 1] = int(max(0, min(255, round(col[1]))))
            buf[idx + 2] = int(max(0, min(255, round(col[2]))))
            buf[idx + 3] = int(max(0, min(255, round(col[3] * 255.0))))

    return _png_bytes(size, size, buf)


def write_ico(sizes: Iterable[int], out_path: Path) -> None:
    images: List[Tuple[int, bytes]] = [(s, render_icon(s)) for s in sizes]
    header = struct.pack("<HHH", 0, 1, len(images))
    dir_entries = bytearray()
    payload = bytearray()
    offset = 6 + 16 * len(images)
    for size, png_data in images:
        dim = 0 if size >= 256 else size
        dir_entries.extend(struct.pack("<BBBBHHII", dim, dim, 0, 0, 1, 32, len(png_data), offset))
        payload.extend(png_data)
        offset += len(png_data)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(header + bytes(dir_entries) + bytes(payload))


def main() -> int:
    ASSETS_DIR.mkdir(parents=True, exist_ok=True)
    UI_DIR.mkdir(parents=True, exist_ok=True)
    ico_path = ASSETS_DIR / "stealth-vm.ico"
    fav_path = UI_DIR / "favicon.png"
    write_ico([16, 32, 48, 64, 256], ico_path)
    fav_path.write_bytes(render_icon(64))
    print(f"[OK] Wrote {ico_path} ({ico_path.stat().st_size} bytes)")
    print(f"[OK] Wrote {fav_path} ({fav_path.stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

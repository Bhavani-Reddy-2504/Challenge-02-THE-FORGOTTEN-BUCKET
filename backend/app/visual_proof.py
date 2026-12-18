"""Pure-Python noisy PNG visual forensic badge generator (zero external image libraries)."""

from __future__ import annotations

import hashlib
import hmac
import math
import random
import struct
import zlib
from typing import Dict, List

from .config import get_settings

# Unambiguous 31-char alphabet (excludes 0/O, 1/I/L)
_ALPHABET = "23456789ABCDEFGHJKMNPQRSTUVWXYZ"

# 5x7 crisp bitmap glyphs for every character in _ALPHABET
_FONT_5X7: Dict[str, List[str]] = {
    "2": ["01110", "10001", "00001", "00110", "01000", "10000", "11111"],
    "3": ["11110", "00001", "00001", "01110", "00001", "00001", "11110"],
    "4": ["00010", "00110", "01010", "10010", "11111", "00010", "00010"],
    "5": ["11111", "10000", "11110", "00001", "00001", "10001", "01110"],
    "6": ["00110", "01000", "10000", "11110", "10001", "10001", "01110"],
    "7": ["11111", "00001", "00010", "00100", "01000", "01000", "01000"],
    "8": ["01110", "10001", "10001", "01110", "10001", "10001", "01110"],
    "9": ["01110", "10001", "10001", "01111", "00001", "00010", "01100"],
    "A": ["01110", "10001", "10001", "11111", "10001", "10001", "10001"],
    "B": ["11110", "10001", "10001", "11110", "10001", "10001", "11110"],
    "C": ["01110", "10001", "10000", "10000", "10000", "10001", "01110"],
    "D": ["11100", "10010", "10001", "10001", "10001", "10010", "11100"],
    "E": ["11111", "10000", "10000", "11110", "10000", "10000", "11111"],
    "F": ["11111", "10000", "10000", "11110", "10000", "10000", "10000"],
    "G": ["01110", "10001", "10000", "10111", "10001", "10001", "01111"],
    "H": ["10001", "10001", "10001", "11111", "10001", "10001", "10001"],
    "J": ["00111", "00010", "00010", "00010", "10010", "10010", "01100"],
    "K": ["10001", "10010", "10100", "11000", "10100", "10010", "10001"],
    "M": ["10001", "11011", "10101", "10101", "10001", "10001", "10001"],
    "N": ["10001", "11001", "10101", "10011", "10001", "10001", "10001"],
    "P": ["11110", "10001", "10001", "11110", "10000", "10000", "10000"],
    "Q": ["01110", "10001", "10001", "10001", "10101", "10010", "01101"],
    "R": ["11110", "10001", "10001", "11110", "10100", "10010", "10001"],
    "S": ["01111", "10000", "10000", "01110", "00001", "00001", "11110"],
    "T": ["11111", "00100", "00100", "00100", "00100", "00100", "00100"],
    "U": ["10001", "10001", "10001", "10001", "10001", "10001", "01110"],
    "V": ["10001", "10001", "10001", "10001", "10001", "01010", "00100"],
    "W": ["10001", "10001", "10001", "10101", "10101", "11011", "10001"],
    "X": ["10001", "10001", "01010", "00100", "01010", "10001", "10001"],
    "Y": ["10001", "10001", "01010", "00100", "00100", "00100", "00100"],
    "Z": ["11111", "00001", "00010", "00100", "01000", "10000", "11111"],
}


def derive_visual_proof_code(session_id: str) -> str:
    """Derive a deterministic 6-char visual verification code bound to session_id."""
    settings = get_settings()
    digest = hmac.new(
        settings.hmac_secret.encode("utf-8"),
        f"vproof:{session_id}".encode("utf-8"),
        hashlib.sha256,
    ).digest()
    return "".join(_ALPHABET[digest[i] % len(_ALPHABET)] for i in range(6))


def _png_chunk(tag: bytes, payload: bytes) -> bytes:
    crc = zlib.crc32(tag + payload) & 0xFFFFFFFF
    return struct.pack(">I", len(payload)) + tag + payload + struct.pack(">I", crc)


def render_visual_proof_png(session_id: str) -> bytes:
    """Render a noisy, subtly warped 260x84 RGB PNG containing the 6-char verification code."""
    code = derive_visual_proof_code(session_id)
    rng = random.Random()  # per-render jitter & noise so repeated fetches differ visually
    width, height = 260, 84
    # Base RGB buffer (#051324 deep pelagic navy)
    buf = bytearray([5, 19, 36] * (width * height))

    def set_px(x: int, y: int, r: int, g: int, b: int) -> None:
        if 0 <= x < width and 0 <= y < height:
            idx = (y * width + x) * 3
            buf[idx] = r
            buf[idx + 1] = g
            buf[idx + 2] = b

    # Subtle sonar grid & background noise speckles
    for y in range(0, height, 12):
        for x in range(width):
            set_px(x, y, 10, 35, 58)
    for x in range(0, width, 18):
        for y in range(height):
            set_px(x, y, 10, 35, 58)
    for _ in range(420):
        set_px(
            rng.randrange(width),
            rng.randrange(height),
            rng.randint(15, 45),
            rng.randint(90, 165),
            rng.randint(120, 190),
        )

    # Render each character with jitter, scale, shear, and sinusoidal warp
    phase = rng.uniform(0, 6.28)
    for pos, ch in enumerate(code):
        glyph = _FONT_5X7[ch]
        scale = rng.choice([4, 5])
        base_x = 18 + pos * 38 + rng.randint(-3, 3)
        base_y = 22 + rng.randint(-5, 5)
        shear = rng.uniform(-0.18, 0.18)

        for gy, row in enumerate(glyph):
            for gx, bit in enumerate(row):
                if bit != "1":
                    continue
                for sy in range(scale):
                    for sx in range(scale):
                        px = int(base_x + gx * scale + sx + (gy - 3) * shear * scale)
                        py = int(base_y + gy * scale + sy + math.sin((px * 0.08) + phase) * 2.2)
                        set_px(px, py, 34, 211, 238)

    # Subtle interference wave lines across canvas
    for wave_idx in range(2):
        wy0 = 26 + wave_idx * 28 + rng.randint(-4, 4)
        wphase = rng.uniform(0, 6.28)
        for x in range(8, width - 8):
            wy = int(wy0 + math.sin(x * 0.06 + wphase) * 7)
            set_px(x, wy, 13, 148, 136)

    # Encode RGB PNG (filter byte 0 per scanline)
    stride = width * 3
    raw_scanlines = b"".join(
        b"\x00" + bytes(buf[y * stride : (y + 1) * stride]) for y in range(height)
    )
    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    idat = zlib.compress(raw_scanlines, level=6)
    return (
        b"\x89PNG\r\n\x1a\n"
        + _png_chunk(b"IHDR", ihdr)
        + _png_chunk(b"IDAT", idat)
        + _png_chunk(b"IEND", b"")
    )

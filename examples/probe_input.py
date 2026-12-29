#!/usr/bin/env python3
"""Prove that keyboard input works, and that it needs Dell's message type 246.

The experiment, in order:

  1. two baseline frames, to measure how much the screen changes on its own
  2. type a string with a **standard RFB KeyEvent (type 4)**  -> expect nothing
  3. type the same string with **Dell's KeyEvent (type 246)** -> expect it to appear
  4. send the same number of Backspaces                       -> expect it to go away

Comparison is on raw framebuffer bytes, so spontaneous console output is
measured rather than assumed.

SAFETY: only letters and Backspace are ever sent. Return/Enter is refused
outright, so nothing can be submitted to whatever has the console's focus.

Usage:
  probe_input.py --host <idrac> --user <u> --password <p> [--text xyzzy]
"""
from __future__ import annotations

import argparse
import os
import struct
import sys
import time
import zlib

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from probe_ehtml5 import (IdracWeb, RfbStream, WebSocket,  # noqa: E402
                          dell_key2_exchange, log, rfb_handshake)

XK_BACKSPACE = 0xFF08
FORBIDDEN = {0xFF0D, 0xFF8D, 0x000D}  # Return, KP_Enter, CR -- never sent


def key_event(rfb: RfbStream, keysym: int, down: bool, dell: bool = True,
              led: int = 0) -> None:
    if keysym in FORBIDDEN:
        raise SystemExit(f"refusing to send Return/Enter (keysym 0x{keysym:X})")
    if dell:
        # Dell: type 246, and the second padding byte carries keyboard LED state.
        rfb.send(bytes([246, 1 if down else 0, 0, led]) + struct.pack(">I", keysym))
    else:
        # RFC 6143 type 4, for comparison.
        rfb.send(bytes([4, 1 if down else 0, 0, 0]) + struct.pack(">I", keysym))


def type_text(rfb: RfbStream, text: str, dell: bool) -> None:
    for ch in text:
        key_event(rfb, ord(ch), True, dell)
        key_event(rfb, ord(ch), False, dell)
        time.sleep(0.05)


def press(rfb: RfbStream, keysym: int, times: int, dell: bool = True) -> None:
    for _ in range(times):
        key_event(rfb, keysym, True, dell)
        key_event(rfb, keysym, False, dell)
        time.sleep(0.05)


def grab_raw(rfb: RfbStream, srv: dict) -> bytes:
    """Full-screen Raw update, returned as undecoded framebuffer bytes."""
    rfb.send(struct.pack(">BBHHHH", 3, 0, 0, 0, srv["width"], srv["height"]))
    while True:
        msg = rfb.read(1)[0]
        if msg == 0:
            break
        if msg == 1:
            rfb.read(3)
            _f, n = struct.unpack(">HH", rfb.read(4))
            rfb.read(n * 6)
        elif msg == 2:
            pass
        elif msg == 3:
            rfb.read(3)
            rfb.read(struct.unpack(">I", rfb.read(4))[0])
        else:
            raise SystemExit(f"unexpected server message {msg}")

    rfb.read(1)
    nrects = struct.unpack(">H", rfb.read(2))[0]
    fb = bytearray(srv["width"] * srv["height"] * (srv["bpp"] // 8))
    bypp = srv["bpp"] // 8
    for _ in range(nrects):
        x, y, w, h = struct.unpack(">HHHH", rfb.read(8))
        enc = struct.unpack(">i", rfb.read(4))[0]
        if enc != 0:
            raise SystemExit(f"expected Raw, got encoding {enc}")
        data = rfb.read(w * h * bypp)
        for row in range(h):
            dst = ((y + row) * srv["width"] + x) * bypp
            src = row * w * bypp
            fb[dst:dst + w * bypp] = data[src:src + w * bypp]
    return bytes(fb)


def differing_pixels(a: bytes, b: bytes, bypp: int) -> int:
    return sum(1 for i in range(0, len(a), bypp) if a[i:i + bypp] != b[i:i + bypp])


def save_png(path: str, fb: bytes, srv: dict) -> None:
    """RGB555-in-16-bit -> PNG, via a 65536-entry lookup table (fast enough)."""
    rmax, gmax, bmax = srv["rmax"], srv["gmax"], srv["bmax"]
    rs, gs, bs = srv["rshift"], srv["gshift"], srv["bshift"]
    lut = bytearray(65536 * 3)
    for px in range(65536):
        lut[px * 3] = ((px >> rs) & rmax) * 255 // rmax
        lut[px * 3 + 1] = ((px >> gs) & gmax) * 255 // gmax
        lut[px * 3 + 2] = ((px >> bs) & bmax) * 255 // bmax

    w, h = srv["width"], srv["height"]
    rows = []
    for y in range(h):
        row = bytearray(b"\x00")
        base = y * w * 2
        for x in range(w):
            px = fb[base + x * 2] | (fb[base + x * 2 + 1] << 8)
            row += lut[px * 3:px * 3 + 3]
        rows.append(bytes(row))
    raw = b"".join(rows)

    def chunk(tag: bytes, data: bytes) -> bytes:
        return (struct.pack(">I", len(data)) + tag + data
                + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF))

    with open(path, "wb") as fh:
        fh.write(b"\x89PNG\r\n\x1a\n"
                 + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0))
                 + chunk(b"IDAT", zlib.compress(raw, 6))
                 + chunk(b"IEND", b""))


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--host", default=os.environ.get("IDRAC_HOST"))
    ap.add_argument("--user", default=os.environ.get("IDRAC_USER"))
    ap.add_argument("--password", default=os.environ.get("IDRAC_PASSWORD"))
    ap.add_argument("--text", default="xyzzy", help="letters only; typed then erased")
    ap.add_argument("--outdir", default=".", help="where to write comparison PNGs")
    args = ap.parse_args()
    if not (args.host and args.user and args.password):
        ap.error("need --host/--user/--password")
    if not args.text.isalpha():
        ap.error("--text must be letters only")

    web = IdracWeb(args.host)
    ws = None
    typed_dell = 0
    rfb = None
    try:
        web.login(args.user, args.password)
        p = web.vconsole_tokens()
        ws = WebSocket(args.host, int(p.get("kvmport", 443)),
                       f"/vnc/vconsole?vck={p['VCSID']}", cookie=web.cookie)
        rfb = RfbStream(ws)
        dell_key2_exchange(rfb, p["VCSID2"])
        srv = rfb_handshake(rfb)
        bypp = srv["bpp"] // 8

        rfb.send(struct.pack(">BBHi", 2, 0, 1, 0))  # Raw only, for exact comparison
        log("input", "SetEncodings: [Raw]")

        base1 = grab_raw(rfb, srv)
        time.sleep(1.5)
        base2 = grab_raw(rfb, srv)
        noise = differing_pixels(base1, base2, bypp)
        log("input", f"baseline drift with no input: {noise} px changed")

        results = {}
        reference = base2
        for label, dell in (("standard type 4", False), ("Dell type 246", True)):
            log("input", f"typing {args.text!r} with {label}")
            type_text(rfb, args.text, dell=dell)
            typed_dell = len(args.text)          # pending, whichever method typed it
            time.sleep(1.5)
            typed = grab_raw(rfb, srv)
            appeared = differing_pixels(reference, typed, bypp)
            log("input", f"  -> {appeared} px changed")
            if dell:
                save_png(os.path.join(args.outdir, "input_typed.png"), typed, srv)

            log("input", f"  erasing with {typed_dell} Backspace(s)")
            press(rfb, XK_BACKSPACE, typed_dell, dell=True)
            typed_dell = 0
            time.sleep(1.5)
            erased = grab_raw(rfb, srv)
            residual = differing_pixels(reference, erased, bypp)
            log("input", f"  -> residual vs before typing: {residual} px")
            results[label] = (appeared, residual)
            reference = erased                    # next phase starts from here

        save_png(os.path.join(args.outdir, "input_erased.png"), reference, srv)

        print()
        print(f"  baseline drift, no input        {noise:>8} px")
        for label, (appeared, residual) in results.items():
            print(f"  {label:<30} {appeared:>8} px typed, {residual} px residual after erase")

        floor = max(noise * 3, 32)
        works = {k: v[0] > floor for k, v in results.items()}
        clean = all(v[1] <= max(noise * 2, 16) for v in results.values())
        if all(works.values()):
            verdict = "BOTH message types work -- type 4 is accepted as well as 246"
        elif works.get("Dell type 246") and not works.get("standard type 4"):
            verdict = "only Dell type 246 works"
        elif works.get("standard type 4") and not works.get("Dell type 246"):
            verdict = "only standard type 4 works (unexpected)"
        else:
            verdict = "neither registered -- inconclusive, is anything reading this console?"
        print(f"\nRESULT: {verdict}")
        print(f"        console {'restored cleanly' if clean else 'NOT fully restored -- CHECK IT'}")
        return 0
    finally:
        if rfb is not None and typed_dell:
            # Never leave characters sitting in the console's input buffer.
            try:
                press(rfb, XK_BACKSPACE, typed_dell, dell=True)
                log("input", f"cleanup: erased {typed_dell} leftover character(s)")
            except Exception:
                log("input", "cleanup FAILED -- check the console for stray characters")
        if ws:
            ws.close()
        web.logout()


if __name__ == "__main__":
    sys.exit(main())

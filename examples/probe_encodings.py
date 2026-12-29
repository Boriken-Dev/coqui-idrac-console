#!/usr/bin/env python3
"""Find out which RFB encodings the iDRAC actually emits, and what they cost.

The console probe forces `Raw`, which proves the pipeline but is unusable in
practice (a full 1024x768 16bpp screen is 1.5 MB). This offers the server the
real encoding set and classifies every rectangle it sends back, without fully
decoding pixels -- enough to tell an implementer which decoders they must write
and roughly what bandwidth to expect.

Read-only: it requests framebuffer updates and sends no input.

Usage:
  probe_encodings.py --host <idrac> --user <u> --password <p>
  probe_encodings.py ... --depth 24     # ask for 32bpp/24-depth first
"""
from __future__ import annotations

import argparse
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from probe_ehtml5 import (IdracWeb, RfbStream, WebSocket,  # noqa: E402
                          dell_key2_exchange, log, rfb_handshake)

ENCODINGS = {
    0: "Raw", 1: "CopyRect", 2: "RRE", 5: "Hextile", 7: "Tight", -260: "TightPNG",
    -223: "DesktopSize", -224: "LastRect", -239: "Cursor", -258: "QEMUExtKey",
    -308: "ExtendedDesktopSize", -309: "Xvp", -312: "Fence", -313: "ContinuousUpdates",
}

# Offered in preference order: Tight first, then cheap fallbacks, then Raw.
# Pseudo-encodings are opt-in: offering ExtendedDesktopSize makes this server
# answer a non-incremental request with *only* that pseudo-rectangle.
OFFER = [7, -260, 5, 1, 0, -224]
OFFER_PSEUDO = [-223, -239, -308]


class Counter:
    """Wraps RfbStream to count bytes consumed per rectangle."""

    def __init__(self, rfb: RfbStream) -> None:
        self.rfb = rfb
        self.n = 0

    def read(self, n: int) -> bytes:
        self.n += n
        return self.rfb.read(n)

    def reset(self) -> int:
        n, self.n = self.n, 0
        return n


def read_compact(c: Counter) -> int:
    """Tight's 1-3 byte compact length: 7 bits each, high bit = continue."""
    b = c.read(1)[0]
    value = b & 0x7F
    if b & 0x80:
        b = c.read(1)[0]
        value |= (b & 0x7F) << 7
        if b & 0x80:
            value |= c.read(1)[0] << 14
    return value


def tpixel_size(srv: dict) -> int:
    """Tight's compact pixel: 3 bytes only for 32bpp/24-depth true colour."""
    if srv["true_colour"] and srv["bpp"] == 32 and srv["depth"] == 24:
        return 3
    return srv["bpp"] // 8


def classify_tight(c: Counter, w: int, h: int, srv: dict) -> str:
    tp = tpixel_size(srv)
    ctl = c.read(1)[0]
    comp = ctl >> 4

    if comp == 0x08:
        c.read(tp)
        return "Tight/Fill"
    if comp == 0x09:
        n = read_compact(c)
        c.read(n)
        return f"Tight/JPEG({n}B)"
    if comp == 0x0A:
        n = read_compact(c)
        c.read(n)
        return f"Tight/PNG({n}B)"
    if comp > 0x0A:
        raise SystemExit(f"invalid Tight control byte 0x{ctl:02X}")

    filter_id = 0
    if comp & 0x04:
        filter_id = c.read(1)[0]

    if filter_id == 1:  # palette
        n_colours = c.read(1)[0] + 1
        c.read(n_colours * tp)
        bits = 1 if n_colours <= 2 else 8
        row = (w + 7) // 8 if bits == 1 else w
        raw_len = row * h
        kind = f"Palette({n_colours})"
    elif filter_id == 2:
        raw_len = w * h * tp
        kind = "Gradient"
    else:
        raw_len = w * h * tp
        kind = "Copy"

    if raw_len < 12:
        c.read(raw_len)
        return f"Tight/{kind}/uncompressed"
    n = read_compact(c)
    c.read(n)
    return f"Tight/{kind}/zlib({n}B)"


def skip_hextile(c: Counter, w: int, h: int, srv: dict) -> str:
    """Walk a Hextile rectangle tile by tile, counting bytes."""
    bypp = srv["bpp"] // 8
    raw_tiles = 0
    tiles = 0
    for ty in range(0, h, 16):
        th = min(16, h - ty)
        for tx in range(0, w, 16):
            tw = min(16, w - tx)
            tiles += 1
            mask = c.read(1)[0]
            if mask & 0x01:  # Raw tile
                c.read(tw * th * bypp)
                raw_tiles += 1
                continue
            if mask & 0x02:  # BackgroundSpecified
                c.read(bypp)
            if mask & 0x04:  # ForegroundSpecified
                c.read(bypp)
            if mask & 0x08:  # AnySubrects
                n = c.read(1)[0]
                c.read(n * (bypp + 2) if mask & 0x10 else n * 2)
    return f"Hextile({tiles} tiles, {raw_tiles} raw)"


def pull_update(c: Counter, srv: dict) -> tuple[dict, int]:
    """Request one full-screen update and classify every rectangle."""
    c.rfb.send(struct.pack(">BBHHHH", 3, 0, 0, 0, srv["width"], srv["height"]))

    while True:
        msg = c.rfb.read(1)[0]
        if msg == 0:
            break
        if msg == 1:
            c.rfb.read(3)
            _f, n = struct.unpack(">HH", c.rfb.read(4))
            c.rfb.read(n * 6)
        elif msg == 2:
            pass
        elif msg == 3:
            c.rfb.read(3)
            c.rfb.read(struct.unpack(">I", c.rfb.read(4))[0])
        else:
            raise SystemExit(f"unexpected server message {msg}")

    c.rfb.read(1)
    nrects = struct.unpack(">H", c.rfb.read(2))[0]

    tally: dict[str, list[int]] = {}
    total = 0
    for _ in range(nrects):
        x, y, w, h = struct.unpack(">HHHH", c.rfb.read(8))
        enc = struct.unpack(">i", c.rfb.read(4))[0]
        if enc == -224:  # LastRect
            log("rfb", "  LastRect -- server ends the update early")
            break
        c.reset()
        if enc == 7:
            kind = classify_tight(c, w, h, srv)
        elif enc == 0:
            c.read(w * h * (srv["bpp"] // 8))
            kind = "Raw"
        elif enc == 5:
            kind = skip_hextile(c, w, h, srv)
        elif enc == 2:
            n = struct.unpack(">I", c.read(4))[0]
            bypp = srv["bpp"] // 8
            c.read(bypp + n * (bypp + 8))
            kind = f"RRE({n} subrects)"
        elif enc == 1:
            c.read(4)
            kind = "CopyRect"
        elif enc == -223:
            kind = "DesktopSize(pseudo)"
        elif enc == -308:
            # ExtendedDesktopSize: x = screen count, then 16 bytes per screen.
            screens = c.read(4)[0]
            c.read(screens * 16)
            kind = f"ExtendedDesktopSize(pseudo,{screens} screen)"
        elif enc == -239:
            # Cursor: pixels then a 1-bit-per-pixel mask.
            bypp = srv["bpp"] // 8
            c.read(w * h * bypp + ((w + 7) // 8) * h)
            kind = "Cursor(pseudo)"
        else:
            raise SystemExit(f"rectangle uses {ENCODINGS.get(enc, enc)}; "
                             f"this probe cannot skip it safely")
        used = c.reset()
        total += used
        tally.setdefault(kind.split("(")[0], [0, 0])
        tally[kind.split("(")[0]][0] += 1
        tally[kind.split("(")[0]][1] += used
    return tally, total


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--host", default=os.environ.get("IDRAC_HOST"))
    ap.add_argument("--user", default=os.environ.get("IDRAC_USER"))
    ap.add_argument("--password", default=os.environ.get("IDRAC_PASSWORD"))
    ap.add_argument("--depth", type=int, choices=[16, 24], default=16)
    ap.add_argument("--pseudo", action="store_true",
                    help="also offer DesktopSize/Cursor/ExtendedDesktopSize")
    args = ap.parse_args()
    if not (args.host and args.user and args.password):
        ap.error("need --host/--user/--password")

    web = IdracWeb(args.host)
    ws = None
    try:
        web.login(args.user, args.password)
        p = web.vconsole_tokens()
        port = int(p.get("kvmport", 443))
        ws = WebSocket(args.host, port, f"/vnc/vconsole?vck={p['VCSID']}", cookie=web.cookie)
        rfb = RfbStream(ws)
        dell_key2_exchange(rfb, p["VCSID2"])
        srv = rfb_handshake(rfb)

        if args.depth == 24:
            # Dell gates depth changes behind a vendor message first.
            rfb.send(bytes([247, 0, 0xFA]))
            rfb.send(struct.pack(">BBBBBBBBHHHBBBBBB", 0, 0, 0, 0,
                                 32, 24, 0, 1, 255, 255, 255, 16, 8, 0, 0, 0, 0))
            srv.update({"bpp": 32, "depth": 24, "big_endian": 0, "true_colour": 1,
                        "rmax": 255, "gmax": 255, "bmax": 255,
                        "rshift": 16, "gshift": 8, "bshift": 0})
            log("rfb", "SetPixelFormat: 32bpp depth=24 (after F7 00 FA)")

        encs = OFFER + (OFFER_PSEUDO if args.pseudo else [])
        offer = b"".join(struct.pack(">i", e) for e in encs)
        rfb.send(struct.pack(">BBH", 2, 0, len(encs)) + offer)
        log("rfb", f"SetEncodings: {[ENCODINGS.get(e, e) for e in encs]}")

        c = Counter(rfb)
        raw_equivalent = srv["width"] * srv["height"] * (srv["bpp"] // 8)

        for round_no in (1, 2):
            tally, total = pull_update(c, srv)
            log("rfb", f"update {round_no}: {total} bytes over {sum(v[0] for v in tally.values())} rect(s)")
            for kind, (count, size) in sorted(tally.items()):
                log("rfb", f"    {kind:<24} {count:>4} rect  {size:>9} B")

        print(f"\nFull-screen Raw would be {raw_equivalent} bytes "
              f"({srv['width']}x{srv['height']} @ {srv['bpp']}bpp)")
        return 0
    finally:
        if ws:
            ws.close()
        web.logout()


if __name__ == "__main__":
    sys.exit(main())

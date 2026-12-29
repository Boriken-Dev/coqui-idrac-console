#!/usr/bin/env python3
"""Probe the iDRAC9 eHTML5 **virtual media** channel (`/vnc/vmedia`).

Virtual media is a completely different protocol from the console. It is not
RFB: messages are arrays of little-endian uint32 words, and the roles are
inverted -- the iDRAC is the initiator and the client is a mass-storage device
that answers block reads. Mapping an image does not upload it; the client keeps
the file and serves blocks on demand for as long as the media stays mapped.

Without --iso this only completes the handshake and disconnects, which is safe:
nothing is mapped and the host sees no media.

With --iso it maps the image as a virtual CD/DVD and serves block reads for
--serve seconds, then unmaps cleanly. It never touches boot order or power.

Usage:
  probe_vmedia.py --host <idrac> --user <u> --password <p>
  probe_vmedia.py --host ... --iso test.iso --serve 45
"""
from __future__ import annotations

import argparse
import os
import struct
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from probe_ehtml5 import IdracWeb, WebSocket, hexdump, log  # noqa: E402

# Server -> client
VM_READ_REQUEST = 0x0001
VM_EJECT = 0x0008
VM_CONNECTED = 0x0010
VM_STATUS = 0x0100
VM_AUTH_KEY2 = 0x2000
VM_AUTH_KEY3 = 0x4000

# Client -> server
VM_MAP = 0x0020           # inquiry response: declares the media's geometry
VM_UNMAP_DEVICE = 0x0008  # imageType selects CD(1) / removable(2)
VM_USB_RESET = 0x0200
VM_CLOSE = 0x0400

IMAGE_CD = 1
CD_BLOCK = 2048

NAMES = {
    VM_READ_REQUEST: "READ_REQUEST", VM_EJECT: "EJECT", VM_CONNECTED: "CONNECTED",
    VM_STATUS: "STATUS", VM_AUTH_KEY2: "AUTH_KEY2", VM_AUTH_KEY3: "AUTH_KEY3",
}

STATUS = {
    0: "MSD_SUCCESS", 1: "MSD_FAILED", 4: "UNSUPPORTED_IMAGE_TYPE",
    12: "DATA_READ_ERROR", 23: "VMEDIA_DISABLED", 24: "EJECT_REQUEST_FAILED",
    25: "EJECT_REQUEST_SUCCESS", 26: "USB_RESET_FAILED", 27: "USB_RESET_SUCCESS",
    38: "VMEDIA_MAPPED", 39: "LICENSE_ERR", 40: "VMEDIA_MODE_DETACHED",
    41: "MAX_SESSION_ZERO", 42: "MAX_SESSION_CNT", 70: "PARTITION_MOUNTED",
    83: "AIM_SESSION_KILLED", 84: "LICENSE_DISABLED", 89: "LOGIN_DENIED",
    96: "JAVA_CLIENT_CONNECT", 98: "USER_NOT_PRIVILIGED", 100: "FLOPPY_EMULATION",
}


def words(payload: bytes) -> list[int]:
    n = len(payload) // 4
    return list(struct.unpack("<" + "I" * n, payload[: n * 4]))


def pack(*vals: int) -> bytes:
    return struct.pack("<" + "I" * len(vals), *vals)


def pack_key(key: str) -> list[int]:
    """Pack an ASCII token into uint32 words, 4 chars per word, LSB first."""
    out = []
    for i in range(0, len(key), 4):
        c = key[i:i + 4].ljust(4, "\x00").encode("ascii")
        out.append(c[0] | c[1] << 8 | c[2] << 16 | c[3] << 24)
    return out


def lba_to_msf(lba: int) -> tuple[int, int, int]:
    """CD address in minute/second/frame, with the standard 150-frame offset."""
    total = lba + 150
    return total // (60 * 75), (total // 75) % 60, total % 75


def build_toc(total_blocks: int) -> bytes:
    """A SCSI READ TOC response in MSF form: header + track 1 + lead-out.

    Dell's client builds exactly this array and then uses only its *length*,
    to fill `tocDataLen`. Reconstructed here for reference and to make the
    `--send-toc` failure reproducible; it is not part of the working sequence.
    """
    m0, s0, f0 = lba_to_msf(0)
    m1, s1, f1 = lba_to_msf(total_blocks)
    return bytes([
        0x00, 0x12,              # TOC data length (18 bytes follow)
        0x01, 0x01,              # first track, last track
        0x00, 0x14, 0x01, 0x00,  # track 1: ADR/control 0x14, data track
        0x00, m0, s0, f0,        # track 1 address (MSF)
        0x00, 0x14, 0xAA, 0x00,  # lead-out descriptor (track 0xAA)
        0x00, m1, s1, f1,        # lead-out address (MSF)
    ])


def send_map(ws: WebSocket, vm_token: int, total_blocks: int,
             send_toc: bool = False) -> None:
    """Inquiry response -- 11 words describing the media.

    Field order matches Dell's `msdInqResp`: msgType, imageType, msgLen,
    vmToken, totalNumBlocks, blockSize, cylinders, heads, sectors, flags,
    tocDataLen. Geometry is zero for an ISO; `flags = 1` means read-only.

    `tocDataLen` is 20, but the TOC bytes are **not** sent -- Dell builds the
    array and only ever uses its length. Measured: actually sending those 20
    bytes makes the server answer status 22 (PRE_RD_HDR_IMAGE_TYPE_MISMATCH)
    and hang up, because it parses every message as a uint32 header.
    """
    ws.send(pack(VM_MAP, IMAGE_CD, 28, vm_token,
                 total_blocks, CD_BLOCK, 0, 0, 0, 1, 20))
    log("vmedia", f"client -> 0x0020 MAP: {total_blocks} blocks x {CD_BLOCK} B, read-only")
    if send_toc:  # kept only so the failure is reproducible
        ws.send(build_toc(total_blocks))
        log("vmedia", "client -> 20-byte TOC (expected to be rejected: status 22)")


def send_read_data(ws: WebSocket, image: bytes, vm_token: int, msg_type: int,
                   image_type: int, start: int, count: int, block: int,
                   combined: bool = False, msg_len: int = 28) -> int:
    """Answer a block read: 9-word header, then the raw bytes.

    Dell sends the header and the payload as two separate WebSocket messages;
    `combined` puts them in one, the obvious alternative if the server turns out
    to want them contiguous.
    """
    end = start + count
    data = image[start * block:end * block]
    if len(data) < count * block:               # clamp past end of media
        data = data.ljust(count * block, b"\x00")
    header = pack(msg_type, image_type, msg_len, vm_token,
                  start, count, end, block, len(data))
    if combined:
        ws.send(header + data)
    else:
        ws.send(header)
        ws.send(data)
    return len(data)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--host", default=os.environ.get("IDRAC_HOST"))
    ap.add_argument("--user", default=os.environ.get("IDRAC_USER"))
    ap.add_argument("--password", default=os.environ.get("IDRAC_PASSWORD"))
    ap.add_argument("--iso", help="ISO image to map as a virtual CD/DVD")
    ap.add_argument("--serve", type=float, default=45.0,
                    help="seconds to serve block reads after mapping")
    ap.add_argument("--listen", type=int, default=6,
                    help="frames to observe when not mapping")
    ap.add_argument("--combined", action="store_true",
                    help="send read-data header and payload as one WebSocket message")
    ap.add_argument("--preload", action="store_true",
                    help="send the whole image as the initial chunk")
    ap.add_argument("--send-toc", action="store_true",
                    help="also send the 20 TOC bytes after MAP (reproduces status 22)")
    ap.add_argument("--no-initial", action="store_true",
                    help="do not send the unsolicited first chunk after MAP")
    ap.add_argument("--msg-len", type=int, default=28,
                    help="msgLen field in the read-data header (Dell hardcodes 28)")
    args = ap.parse_args()
    if not (args.host and args.user and args.password):
        ap.error("need --host/--user/--password")

    image = b""
    if args.iso:
        image = open(args.iso, "rb").read()
        if len(image) % CD_BLOCK:
            ap.error(f"image size {len(image)} is not a multiple of {CD_BLOCK}")

    web = IdracWeb(args.host)
    ws = None
    mapped = False
    try:
        web.login(args.user, args.password)
        params = web.vmedia_tokens()
        port = int(params.get("kvmport", 443))
        vmsid, vmsid2 = params["VMSID"], params["VMSID2"]

        log("ws", f"connecting wss://{args.host}:{port}/vnc/vmedia?vmk=<VMSID>")
        ws = WebSocket(args.host, port, f"/vnc/vmedia?vmk={vmsid}", cookie=web.cookie)

        vm_token = 0
        total_blocks = len(image) // CD_BLOCK
        served = 0
        reads = 0
        deadline = None

        while True:
            if deadline and time.time() > deadline:
                log("vmedia", f"served {reads} read request(s), {served} bytes -- done")
                break
            try:
                # While serving, the host goes quiet between reads -- an idle
                # socket is normal, not an error.
                ws.sock.settimeout(2.0 if deadline else 20.0)
                frame = ws.next_frame()
            except TimeoutError:
                continue
            except SystemExit as exc:
                log("vmedia", f"socket ended: {exc}")
                break
            if not frame:
                continue
            w = words(frame)
            if not w:
                continue
            msg = w[0]

            if msg == VM_AUTH_KEY2:
                vm_token = w[3]
                log("vmedia", f"server -> 0x2000 AUTH_KEY2 (vmToken=0x{vm_token:X})")
                body = [VM_AUTH_KEY2, 0, 0x20, vm_token] + pack_key(vmsid2) + [0, 0]
                ws.send(struct.pack("<" + "I" * len(body), *body))
                log("vmedia", "client -> 0x2000 auth response")

            elif msg == VM_CONNECTED:
                vm_token = w[3]
                refreshed = frame[16:].split(b"\x00")[0].decode("ascii", "replace")
                log("vmedia", f"server -> 0x0010 CONNECTED (vmToken=0x{vm_token:X}, "
                              f"refreshed key2={refreshed})")
                if not image:
                    log("vmedia", "no --iso given; handshake complete, disconnecting")
                    break
                send_map(ws, vm_token, total_blocks, args.send_toc)
                mapped = True
                if not args.no_initial:
                    # Dell primes the pipeline with an unsolicited first chunk.
                    first = total_blocks if args.preload else min(32, total_blocks)
                    served += send_read_data(ws, image, vm_token, 1, IMAGE_CD,
                                             0, first, CD_BLOCK,
                                             args.combined, args.msg_len)
                    log("vmedia", f"client -> initial data: blocks 0..{first - 1}")
                deadline = time.time() + args.serve

            elif msg == VM_READ_REQUEST:
                image_type, _, tok, start, count = w[1], w[2], w[3], w[4], w[5]
                block = w[6] if len(w) > 6 else CD_BLOCK
                reads += 1
                served += send_read_data(ws, image, tok or vm_token, msg,
                                         image_type, start, count, block,
                                         args.combined, args.msg_len)
                if reads <= 5 or reads % 25 == 0:
                    log("vmedia", f"server -> READ blocks {start}..{start + count - 1} "
                                  f"({count} x {block} B)  [request #{reads}]")

            elif msg == VM_STATUS:
                code = w[4] if len(w) > 4 else -1
                log("vmedia", f"server -> 0x0100 STATUS {code} "
                              f"({STATUS.get(code, 'unknown')})")
                if code == 42:
                    raise SystemExit("another vmedia session is still held "
                                     "(MaxSessions is 1) -- clear it first")
                if code == 89:
                    raise SystemExit("LOGIN_DENIED -- wrong token for this channel")

            elif msg == VM_EJECT:
                log("vmedia", f"server -> 0x0008 EJECT (imageType={w[1]}) -- host ejected")
                ws.send(pack(VM_UNMAP_DEVICE, w[1], 0, 0))
                mapped = False
                break

            else:
                log("vmedia", f"server -> 0x{msg:04X} ({NAMES.get(msg, 'UNKNOWN')}) "
                              f"{len(frame)} B {hexdump(frame)}")

            if deadline is None and not image and len(w) and msg == VM_CONNECTED:
                break

        if image:
            print(f"\nRESULT: mapped a {total_blocks}-block ISO and served {reads} "
                  f"read request(s) totalling {served} bytes.")
        else:
            print("\nRESULT: /vnc/vmedia handshake completes; channel ready for a mount.")
        return 0
    finally:
        if ws:
            try:
                if mapped:
                    ws.send(pack(VM_UNMAP_DEVICE, IMAGE_CD, 0, 0))
                    log("vmedia", "client -> 0x0008 UNMAP (CD)")
                    time.sleep(1.0)
                ws.send(pack(VM_CLOSE, 0, 0, 0))
                log("vmedia", "client -> 0x0400 graceful close")
                time.sleep(0.5)
            except Exception:
                pass
            ws.close(graceful=False)  # vmedia has no F7 envelope
        web.logout()


if __name__ == "__main__":
    sys.exit(main())

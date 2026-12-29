#!/usr/bin/env python3
"""Probe the Dell iDRAC9 eHTML5 virtual console end to end, using only the stdlib.

Walks the same chain the browser walks:

  1. POST /sysmgmt/2015/bmc/session          -> session cookie + XSRF-TOKEN
  2. GET  /sysmgmt/2015/server/vconsole      -> one-shot VCSID / VCSID2 tokens
  3. wss://<host>/vnc/vconsole?vck=<VCSID>   -> `binary` WebSocket
  4. Dell key2 exchange (F7 B3)              -> unlocks the RFB stream
  5. RFB 3.8 handshake through ServerInit    -> geometry + pixel format

Every wire step is printed, so the transcript is the evidence. With
--screenshot it also pulls one Raw-encoded FramebufferUpdate and writes a PNG.

Usage:
  probe_ehtml5.py --host <idrac> --user <user> --password <password>
  probe_ehtml5.py --host <idrac> --user <user> --password <pw> --screenshot out.png

Credentials may also come from IDRAC_HOST / IDRAC_USER / IDRAC_PASSWORD.
Set PROBE_DEBUG_WIRE=1 to hexdump every WebSocket frame.
"""
from __future__ import annotations

import argparse
import base64
import binascii
import http.client
import json
import os
import socket
import ssl
import struct
import sys
import zlib

DEBUG_WIRE = bool(os.environ.get("PROBE_DEBUG_WIRE"))

# ---------------------------------------------------------------- constants

MSG_DELL = 247  # 0xF7 -- Dell vendor message envelope, both directions
MSG_KEY2_REQUEST = 179  # 0xB3
MSG_CLIENT_LIST_AUTH_KEY = 172  # 0xAC
MSG_GRACEFULL_SHUTDOWN = 169  # 0xA9

DELL_SUBMSG = {
    161: "HOST_POWER_STATE", 162: "NEW_CLIENT_JOINED", 163: "NEW_CHAT_MESSAGE",
    164: "SESSION_IS_SHARED", 165: "SHARING_REQUEST_RECEIVED",
    166: "SHARING_REQUEST_APPROVED", 167: "FIRST_BOOT_DEVICE",
    168: "SYSTEM_LOCKDOWN_STATE", 169: "GRACEFULL_SHUTDOWN",
    170: "STATISTICS_DATA_RECEIVED", 171: "FPS_DATA_RECEIVED",
    172: "CLIENT_LIST_AUTH_KEY", 173: "CLIENT_EXIT", 174: "FRAME_BUFFER_UPDATE",
    175: "VFLASH_PARTITION_LIST", 177: "VFLASH_BOOT_SELECTION",
    178: "KEYBOARD_LED_STATUS", 179: "KEY2_REQUEST_FROM_SERVER",
}

SECURITY_NAMES = {1: "None", 2: "VNC Auth", 16: "Tight", 19: "VeNCrypt", 22: "XVP"}

# ---------------------------------------------------------------- utilities


def log(step: str, msg: str) -> None:
    print(f"[{step}] {msg}", flush=True)


def hexdump(data: bytes, limit: int = 48) -> str:
    tail = "..." if len(data) > limit else ""
    return binascii.hexlify(data[:limit], " ").decode() + tail


def decode_vcsid(vcsid: str) -> bytes:
    """A VCSID is 8 bytes rendered as zero-padded 3-digit decimal triplets.

    Informational only: on the wire the token is sent as its ASCII digits, not
    as these bytes.
    """
    if len(vcsid) % 3:
        raise ValueError(f"VCSID length {len(vcsid)} is not a multiple of 3")
    return bytes(int(vcsid[i : i + 3]) for i in range(0, len(vcsid), 3))


# ---------------------------------------------------------------- stages 1+2


class IdracWeb:
    """The iDRAC9 `restgui` web session -- NOT Redfish.

    Redfish cannot mint a console token; only this session endpoint can.
    """

    def __init__(self, host: str, port: int = 443) -> None:
        self.host = host
        self.port = port
        self.cookie: str | None = None
        self.xsrf: str | None = None
        ctx = ssl._create_unverified_context()
        self.conn = http.client.HTTPSConnection(host, port, context=ctx, timeout=20)

    def login(self, user: str, password: str) -> None:
        # Credentials go in headers, each wrapped in literal double quotes.
        self.conn.request(
            "POST", "/sysmgmt/2015/bmc/session",
            headers={"user": f'"{user}"', "password": f'"{password}"'},
        )
        r = self.conn.getresponse()
        body = r.read()
        if r.status != 201:
            raise SystemExit(f"login failed: HTTP {r.status}: {body[:200]!r}")
        if json.loads(body).get("authResult") != 0:
            raise SystemExit(f"login rejected: {body!r}")

        self.xsrf = r.getheader("XSRF-TOKEN")
        for value in r.getheader("Set-Cookie", "").split(","):
            if "-http-session-" in value:
                self.cookie = value.split(";")[0].strip()
        if not (self.cookie and self.xsrf):
            raise SystemExit("login succeeded but no cookie/XSRF returned")
        log("auth", f"authResult=0  cookie={self.cookie.split('=')[1][:12]}...  xsrf={self.xsrf[:12]}...")

    def vconsole_tokens(self) -> dict[str, str]:
        """Mint one-shot console tokens.

        Needs BOTH the session cookie and the XSRF-TOKEN header; with the
        cookie alone this returns 401.
        """
        self.conn.request(
            "GET", "/sysmgmt/2015/server/vconsole",
            headers={"Cookie": self.cookie, "XSRF-TOKEN": self.xsrf},
        )
        r = self.conn.getresponse()
        body = r.read()
        if r.status != 200:
            raise SystemExit(f"vconsole failed: HTTP {r.status}: {body[:200]!r}")

        location = json.loads(body)["Location"]
        params = dict(p.split("=", 1) for p in location.split("?", 1)[1].split("&"))
        log("token", f"Location={location.split('?')[0]}")
        for key in ("kvmport", "VCSID", "VCSID2"):
            if key in params:
                extra = f"  -> 8 bytes {hexdump(decode_vcsid(params[key]))}" if key.startswith("VCSID") else ""
                log("token", f"{key}={params[key]}{extra}")
        return params

    def vmedia_tokens(self) -> dict[str, str]:
        """Mint one-shot **virtual media** tokens.

        A different endpoint, on a different vintage path, returning
        differently-named tokens (`VMSID`/`VMSID2`). The console's VCSID2 is
        rejected on the vmedia channel with status 89 (LOGIN_DENIED), so the two
        channels genuinely need separate credentials.
        """
        self.conn.request(
            "GET", "/sysmgmt/2018/server/vmedia",
            headers={"Cookie": self.cookie, "XSRF-TOKEN": self.xsrf},
        )
        r = self.conn.getresponse()
        body = r.read()
        if r.status != 200:
            raise SystemExit(f"vmedia launch failed: HTTP {r.status}: {body[:200]!r}")

        location = json.loads(body)["Location"]
        params = dict(p.split("=", 1) for p in location.split("?", 1)[1].split("&"))
        for key in ("kvmport", "VMSID", "VMSID2"):
            if key in params:
                log("token", f"{key}={params[key]}")
        return params

    def logout(self) -> None:
        """Drop the web session.

        iDRAC9 allows only a handful of concurrent WebUI sessions, and a leaked
        one lingers until its idle timeout -- exhausting them makes further
        logins hang, which looks exactly like the console itself failing.
        """
        try:
            self.conn.request(
                "DELETE", "/sysmgmt/2015/bmc/session",
                headers={"Cookie": self.cookie, "XSRF-TOKEN": self.xsrf},
            )
            r = self.conn.getresponse()
            r.read()
            log("auth", f"logout -> HTTP {r.status}")
        except Exception as exc:  # best effort -- never mask the real result
            log("auth", f"logout failed: {exc}")


# ---------------------------------------------------------------- websocket


class WebSocket:
    """Minimal RFC 6455 client: TLS, handshake, binary frames."""

    def __init__(self, host: str, port: int, path: str, subprotocol: str = "binary",
                 cookie: str | None = None, timeout: float = 20.0) -> None:
        ctx = ssl._create_unverified_context()
        raw = socket.create_connection((host, port), timeout=timeout)
        self.sock = ctx.wrap_socket(raw, server_hostname=host)
        self.buf = b""  # raw frame bytes only -- never RFB payload

        key = base64.b64encode(os.urandom(16)).decode()
        cookie_hdr = f"Cookie: {cookie}\r\n" if cookie else ""
        req = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host}:{port}\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\n"
            "Sec-WebSocket-Version: 13\r\n"
            f"Sec-WebSocket-Protocol: {subprotocol}\r\n"
            f"Origin: https://{host}\r\n"
            f"{cookie_hdr}"
            "\r\n"
        )
        self.sock.sendall(req.encode())

        head = b""
        while b"\r\n\r\n" not in head:
            chunk = self.sock.recv(4096)
            if not chunk:
                raise SystemExit("server closed during WebSocket handshake")
            head += chunk
        header_blob, _, rest = head.partition(b"\r\n\r\n")
        self.buf = rest

        status = header_blob.split(b"\r\n")[0].decode(errors="replace")
        if "101" not in status:
            raise SystemExit(f"WebSocket upgrade refused: {status}")
        negotiated = ""
        for line in header_blob.decode(errors="replace").split("\r\n")[1:]:
            if line.lower().startswith("sec-websocket-protocol:"):
                negotiated = line.split(":", 1)[1].strip()
        log("ws", f"{status}  subprotocol={negotiated or '(none)'}")

    def send(self, payload: bytes) -> None:
        mask = os.urandom(4)  # client->server frames MUST be masked (RFC 6455 5.3)
        masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        n = len(payload)
        header = bytearray([0x82])  # FIN + binary
        if n < 126:
            header.append(0x80 | n)
        elif n < 65536:
            header.append(0x80 | 126)
            header += struct.pack(">H", n)
        else:
            header.append(0x80 | 127)
            header += struct.pack(">Q", n)
        self.sock.sendall(bytes(header) + mask + masked)
        if DEBUG_WIRE:
            log("wire", f"send {n}B: {hexdump(payload)}")

    def _want(self, n: int) -> bytes:
        while len(self.buf) < n:
            chunk = self.sock.recv(65536)
            if not chunk:
                raise SystemExit(f"server closed the WebSocket (buffered: {hexdump(self.buf)})")
            self.buf += chunk
        out, self.buf = self.buf[:n], self.buf[n:]
        return out

    def next_frame(self) -> bytes:
        """Return one complete WebSocket frame payload (b'' for control frames)."""
        b0, b1 = self._want(2)
        opcode = b0 & 0x0F
        length = b1 & 0x7F
        if length == 126:
            length = struct.unpack(">H", self._want(2))[0]
        elif length == 127:
            length = struct.unpack(">Q", self._want(8))[0]
        mask = self._want(4) if b1 & 0x80 else None
        payload = self._want(length)
        if mask:
            payload = bytes(c ^ mask[i % 4] for i, c in enumerate(payload))
        if opcode == 0x8:
            raise SystemExit(f"server sent WebSocket Close: {payload[:64]!r}")
        if opcode == 0x9:  # ping -> pong
            self.sock.sendall(b"\x8a" + bytes([len(payload)]) + payload)
            return b""
        if DEBUG_WIRE and payload:
            log("wire", f"recv {len(payload)}B: {hexdump(payload)}")
        return payload

    def close(self, graceful: bool = True) -> None:
        """Close the socket, first telling the iDRAC the console window is going away.

        This matters more than usual: VirtualConsole.1.TimeoutEnable is Disabled
        by default, so a console session dropped without F7 00 F9 stays
        registered and counts against VirtualConsole.1.MaxSessions (6) until
        someone deletes it by hand.
        """
        try:
            if graceful:
                self.send(bytes([MSG_DELL, 0x00, 0xF9]))  # sendWindowCloseEvent
                # Give the iDRAC a moment to act on it before tearing the socket
                # down. Closing immediately can lose the message in flight while
                # the server is still writing -- and a lost F9 means a session
                # that never expires.
                self.sock.settimeout(1.0)
                try:
                    while self.sock.recv(65536):
                        pass
                except Exception:
                    pass
            self.sock.sendall(b"\x88\x80" + os.urandom(4))
            self.sock.close()
        except Exception:
            pass


# ---------------------------------------------------------------- RFB stream


class RfbStream:
    """The RFB byte stream, with Dell vendor messages filtered out.

    Dell sends each F7 message in its own WebSocket frame and its own client
    discards to end-of-frame after handling one -- so the frame boundary IS the
    message boundary. This intercepts such a frame whenever it arrives while the
    RFB stream is empty, i.e. exactly at an RFB message boundary.
    """

    def __init__(self, ws: WebSocket) -> None:
        self.ws = ws
        self.stream = b""
        self.dell: list[tuple[int, bytes]] = []
        self.refreshed_key2: str | None = None

    def _pump(self) -> None:
        while True:
            frame = self.ws.next_frame()
            if not frame:
                continue
            if not self.stream and frame[0] == MSG_DELL and len(frame) >= 2:
                self._handle_dell(frame)
                continue
            self.stream += frame
            return

    def _handle_dell(self, frame: bytes) -> None:
        sub = frame[1]
        name = DELL_SUBMSG.get(sub, f"UNKNOWN_{sub}")
        log("dell", f"server -> F7 {sub:02X} ({name})  {len(frame)} bytes")
        self.dell.append((sub, frame))

        if sub == MSG_GRACEFULL_SHUTDOWN:
            code = frame[2] if len(frame) > 2 else -1
            raise SystemExit(f"server refused/ended the session: GRACEFULL_SHUTDOWN code={code}")

        if sub == MSG_CLIENT_LIST_AUTH_KEY and len(frame) >= 46:
            auth_key = struct.unpack("<I", frame[2:6])[0]
            key2 = frame[6:38].rstrip(b"\x00").decode("ascii", "replace")
            client_id = struct.unpack("<I", frame[38:42])[0]
            privileges = struct.unpack("<I", frame[42:46])[0]
            user = frame[46:].split(b"\x00")[0].decode("ascii", "replace")
            self.refreshed_key2 = key2
            log("dell", f"  auth_key=0x{auth_key:08X} clientID={client_id} "
                        f"privileges=0x{privileges:X} user={user!r}")
            log("dell", f"  refreshed key2={key2}  (replaces VCSID2 for a reconnect)")

    def read(self, n: int) -> bytes:
        while len(self.stream) < n:
            self._pump()
        out, self.stream = self.stream[:n], self.stream[n:]
        return out

    def send(self, payload: bytes) -> None:
        self.ws.send(payload)


def dell_key2_exchange(rfb: RfbStream, vcsid2: str) -> None:
    """Answer the server's opening F7 B3 with the second token.

    The server sends no RFB version until this completes. VCSID2 never travels
    in the URL -- that split is the point of having two tokens.
    """
    frame = rfb.ws.next_frame()
    if not frame or frame[0] != MSG_DELL:
        rfb.stream += frame  # no vendor preamble; hand it to the RFB reader
        log("dell", "no vendor preamble; server went straight to RFB")
        return

    sub = frame[1]
    log("dell", f"server -> F7 {sub:02X} ({DELL_SUBMSG.get(sub, '?')})")
    if sub == MSG_GRACEFULL_SHUTDOWN:
        raise SystemExit(f"server refused the session (code={frame[2] if len(frame) > 2 else -1}); "
                         "bad, reused or expired token?")
    if sub != MSG_KEY2_REQUEST:
        raise SystemExit(f"unexpected preamble F7 {sub:02X}")

    payload = bytes([MSG_DELL, MSG_KEY2_REQUEST]) + vcsid2.encode("ascii") + b"\x00" * 8
    rfb.send(payload)
    log("dell", f"client -> F7 B3 + VCSID2 ({len(vcsid2)} ASCII digits) + 8 NULs = {len(payload)} bytes")


def rfb_handshake(rfb: RfbStream, shared: bool = True) -> dict:
    version = rfb.read(12)
    log("rfb", f"server version: {version.decode(errors='replace').strip()}")
    if not version.startswith(b"RFB "):
        raise SystemExit(f"not an RFB stream: {hexdump(version)}")

    rfb.send(b"RFB 003.008\n")
    log("rfb", "client version: RFB 003.008")

    count = rfb.read(1)[0]
    if count == 0:
        reason = rfb.read(struct.unpack(">I", rfb.read(4))[0])
        raise SystemExit(f"server refused: {reason.decode(errors='replace')}")
    types = list(rfb.read(count))
    log("rfb", f"security types: {[(t, SECURITY_NAMES.get(t, '?')) for t in types]}")

    if 1 not in types:
        raise SystemExit(f"expected security type 1 (None); got {types}")
    rfb.send(bytes([1]))
    log("rfb", "chose type 1 (None) -- the vck/key2 pair is the real credential")

    result = struct.unpack(">I", rfb.read(4))[0]
    if result != 0:
        reason = rfb.read(struct.unpack(">I", rfb.read(4))[0])
        raise SystemExit(f"SecurityResult failed: {reason.decode(errors='replace')}")
    log("rfb", "SecurityResult: 0 (OK)")

    rfb.send(bytes([1 if shared else 0]))
    init = rfb.read(24)
    width, height = struct.unpack(">HH", init[0:4])
    bpp, depth, big_endian, true_colour = init[4:8]
    rmax, gmax, bmax = struct.unpack(">HHH", init[8:14])
    rshift, gshift, bshift = init[14:17]
    name = rfb.read(struct.unpack(">I", init[20:24])[0]).decode(errors="replace")

    log("rfb", f"ServerInit: {width}x{height}  desktop name={name!r}")
    log("rfb", f"  pixel format: {bpp}bpp depth={depth} big_endian={big_endian} true_colour={true_colour}")
    log("rfb", f"  max r/g/b={rmax}/{gmax}/{bmax}  shift r/g/b={rshift}/{gshift}/{bshift}")

    return {"width": width, "height": height, "name": name, "bpp": bpp, "depth": depth,
            "big_endian": big_endian, "true_colour": true_colour,
            "rmax": rmax, "gmax": gmax, "bmax": bmax,
            "rshift": rshift, "gshift": gshift, "bshift": bshift}


def request_raw_frame(rfb: RfbStream, srv: dict) -> bytes | None:
    """Force Raw encoding and pull one full-screen FramebufferUpdate."""
    rfb.send(struct.pack(">BBHi", 2, 0, 1, 0))  # SetEncodings [Raw]
    log("rfb", "SetEncodings: [Raw(0)]")
    rfb.send(struct.pack(">BBHHHH", 3, 0, 0, 0, srv["width"], srv["height"]))
    log("rfb", f"FramebufferUpdateRequest: full screen {srv['width']}x{srv['height']}")

    while True:
        msg = rfb.read(1)[0]
        if msg == 0:
            break
        if msg == 1:  # SetColourMapEntries
            rfb.read(3)
            _first, n = struct.unpack(">HH", rfb.read(4))
            rfb.read(n * 6)
        elif msg == 2:  # Bell
            pass
        elif msg == 3:  # ServerCutText
            rfb.read(3)
            rfb.read(struct.unpack(">I", rfb.read(4))[0])
        else:
            raise SystemExit(f"unexpected server message type {msg}")

    rfb.read(1)  # padding
    nrects = struct.unpack(">H", rfb.read(2))[0]
    log("rfb", f"FramebufferUpdate: {nrects} rectangle(s)")

    bypp = srv["bpp"] // 8
    fb = bytearray(srv["width"] * srv["height"] * 3)
    order = "big" if srv["big_endian"] else "little"

    for i in range(nrects):
        x, y, w, h = struct.unpack(">HHHH", rfb.read(8))
        enc = struct.unpack(">i", rfb.read(4))[0]
        log("rfb", f"  rect {i}: {w}x{h} at {x},{y} encoding={enc}"
                   f"{' (Raw)' if enc == 0 else ''}")
        if enc != 0:
            log("rfb", "  non-Raw rectangle -- stopping decode")
            return None
        data = rfb.read(w * h * bypp)
        for row in range(h):
            base = row * w * bypp
            dst = ((y + row) * srv["width"] + x) * 3
            for col in range(w):
                px = int.from_bytes(data[base + col * bypp : base + (col + 1) * bypp], order)
                r = ((px >> srv["rshift"]) & srv["rmax"]) * 255 // srv["rmax"]
                g = ((px >> srv["gshift"]) & srv["gmax"]) * 255 // srv["gmax"]
                b = ((px >> srv["bshift"]) & srv["bmax"]) * 255 // srv["bmax"]
                fb[dst + col * 3 : dst + col * 3 + 3] = bytes((r, g, b))
    return bytes(fb)


def exercise_commands(rfb: RfbStream) -> None:
    """Send the two read-only vendor commands and show what comes back.

    This is the only live check of the *client to server* direction and of the
    3-byte `F7 00 <op>` header. Deliberately limited to commands that cannot
    disturb the host -- no power, no boot device, no input.
    """
    log("cmd", "client -> F7 00 B2 (QueryHostLEDStatus)")
    rfb.send(bytes([MSG_DELL, 0x00, 0xB2]))
    log("cmd", "client -> F7 00 F7 01 (enable statistics reporting)")
    rfb.send(bytes([MSG_DELL, 0x00, 0xF7, 0x01]))

    # Vendor replies arrive as whole frames; nudge the stream so they are read.
    # The server may simply have nothing more to say, so this must tolerate the
    # socket going quiet -- a read timeout raises TimeoutError, not SystemExit.
    before = len(rfb.dell)
    rfb.send(struct.pack(">BBHHHH", 3, 1, 0, 0, 1, 1))  # tiny incremental request
    original = rfb.ws.sock.gettimeout()
    rfb.ws.sock.settimeout(3.0)
    try:
        for _ in range(12):
            if len(rfb.dell) - before >= 3:
                break
            try:
                rfb._pump()
                rfb.stream = b""  # only vendor messages matter here
            except (TimeoutError, OSError, SystemExit):
                break
    finally:
        rfb.ws.sock.settimeout(original)

    # Put the statistics setting back the way we found it -- this probe should
    # not leave server-side state switched on behind it.
    rfb.send(bytes([MSG_DELL, 0x00, 0xF7, 0x00]))
    log("cmd", "client -> F7 00 F7 00 (statistics back off)")

    for sub, frame in rfb.dell[before:]:
        name = DELL_SUBMSG.get(sub, f"UNKNOWN_{sub}")
        body = frame[2:]
        if sub == 178 and body:                     # KEYBOARD_LED_STATUS
            log("cmd", f"  <- F7 B2 {name}: led_status={body[0]}")
        elif sub == 170 and len(body) >= 6:         # STATISTICS_DATA_RECEIVED
            fr, comp, pkt = struct.unpack("<HHH", body[:6])
            log("cmd", f"  <- F7 AA {name}: frame_rate={fr / 100} compression={comp / 100} packet_rate={pkt}")
        elif sub == 171 and len(body) >= 2:         # FPS_DATA_RECEIVED
            log("cmd", f"  <- F7 AB {name}: fps={struct.unpack('<H', body[:2])[0] / 100}")
        else:
            log("cmd", f"  <- F7 {sub:02X} {name}: {hexdump(body)}")


def write_png(path: str, width: int, height: int, rgb: bytes) -> None:
    """Minimal PNG writer -- avoids pulling in Pillow just to prove pixels arrived."""
    raw = b"".join(b"\x00" + rgb[y * width * 3 : (y + 1) * width * 3] for y in range(height))

    def chunk(tag: bytes, data: bytes) -> bytes:
        return (struct.pack(">I", len(data)) + tag + data
                + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF))

    with open(path, "wb") as fh:
        fh.write(b"\x89PNG\r\n\x1a\n"
                 + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0))
                 + chunk(b"IDAT", zlib.compress(raw, 6))
                 + chunk(b"IEND", b""))


# ---------------------------------------------------------------- main


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--host", default=os.environ.get("IDRAC_HOST"))
    ap.add_argument("--user", default=os.environ.get("IDRAC_USER"))
    ap.add_argument("--password", default=os.environ.get("IDRAC_PASSWORD"))
    ap.add_argument("--screenshot", metavar="PNG", help="pull one Raw frame and write it here")
    ap.add_argument("--vmedia", action="store_true", help="probe /vnc/vmedia instead")
    ap.add_argument("--commands", action="store_true",
                    help="exercise the read-only vendor commands (LED query, stats)")
    args = ap.parse_args()

    if not (args.host and args.user and args.password):
        ap.error("need --host/--user/--password (or IDRAC_HOST/IDRAC_USER/IDRAC_PASSWORD)")

    web = IdracWeb(args.host)
    ws = None
    try:
        web.login(args.user, args.password)
        params = web.vconsole_tokens()

        port = int(params.get("kvmport", 443))
        vcsid, vcsid2 = params["VCSID"], params["VCSID2"]
        path = f"/vnc/vmedia?vmk={vcsid}" if args.vmedia else f"/vnc/vconsole?vck={vcsid}"
        log("ws", f"connecting wss://{args.host}:{port}{path.split('=')[0]}=<VCSID>")

        ws = WebSocket(args.host, port, path, cookie=web.cookie)
        rfb = RfbStream(ws)
        dell_key2_exchange(rfb, vcsid2)
        srv = rfb_handshake(rfb)

        if args.commands:
            exercise_commands(rfb)

        if args.screenshot:
            rgb = request_raw_frame(rfb, srv)
            if rgb:
                write_png(args.screenshot, srv["width"], srv["height"], rgb)
                log("png", f"wrote {args.screenshot} ({srv['width']}x{srv['height']})")

        print("\nRESULT: eHTML5 console = RFB 3.8 over a 'binary' WebSocket at "
              "/vnc/vconsole, gated by a Dell F7 vendor key exchange.")
        return 0
    finally:
        if ws:
            ws.close()
        web.logout()


if __name__ == "__main__":
    sys.exit(main())

# The Dell iDRAC9 eHTML5 Virtual Console protocol

Reverse-engineered against a **PowerEdge R440, iDRAC9 firmware 7.00.00.184**,
and verified end to end by a working from-scratch client
([`examples/probe_ehtml5.py`](../examples/probe_ehtml5.py)) that authenticates,
completes the handshake, pulls a framebuffer and writes it to a PNG.

## Summary

**The eHTML5 console is ordinary RFB 3.8 (VNC) carried over a WebSocket.** It is
not a proprietary video codec. The client is a Dell fork of
[noVNC](https://github.com/novnc/noVNC) — the bundle still carries noVNC's MPL
2.0 headers and its source paths (`projects/shared/assets/dellvconsole/core/...`).

What Dell adds is a **vendor message envelope (type `0xF7`)** that wraps
out-of-band control traffic — power, boot device, session sharing, chat, USB
reset, heartbeat — and, crucially, **a two-token authentication exchange that
must complete before the server will speak RFB at all**. That gate is the only
thing standing between a stock VNC client and a working console.

Once the gate is passed, everything else is standard RFB: standard encodings
(Raw, CopyRect, RRE, Hextile, Tight, TightPNG), standard `KeyEvent` /
`PointerEvent` input, standard `FramebufferUpdate`.

## Corrections to widely-repeated assumptions

These are worth stating plainly, because each one costs real time:

| Claim | Reality |
| --- | --- |
| The video stream is a proprietary/obfuscated codec that is impractical to implement | It is RFB 3.8 with stock encodings. A ~450-line stdlib-only Python client decodes it. |
| `GET /redfish/v1/Managers/iDRAC.Embedded.1/VirtualConsole` returns console session parameters | **That endpoint does not exist** — HTTP 404. Redfish cannot mint a console token at all. |
| A Redfish `X-Auth-Token` session is enough to open the console | It is not. The token comes only from the legacy `restgui` session API. |
| The console listens on port 5900 | On this firmware 5900 is closed. Everything rides 443. `VirtualConsole.1.Port` still reads `5900` and is misleading. |
| It resembles the iDRAC6 KVM protocol (`Informatic/idrac-kvmclient`) | Different protocol. That one is the AMI/JViewer Java applet: raw TCP 5900+5901, AMI iUSB input, custom `msg_type/msg_len/status` framing. Only the 16-byte one-time-token *idea* survives into iDRAC9. |

## Transport

```
wss://<idrac>:443/vnc/vconsole?vck=<VCSID>[&device_id=<id>]     video + input
wss://<idrac>:443/vnc/vmedia?vmk=<VCSID>[&device_id=<id>]       virtual media
```

- TLS on 443. An iDRAC ships with a **self-signed** certificate by default, so a
  client needs an explicit insecure/trust-on-first-use mode out of the box. Sites
  that replace it with one issued by their own CA (as on the machine used here)
  should pin that CA instead — but a client cannot assume either, and must make
  certificate handling configurable rather than hardcoding a bypass.
- **WebSocket subprotocol: `binary`** (the client requests exactly `['binary']`).
- The RFB byte stream is the concatenation of WebSocket binary frame payloads.
  Frame boundaries are *not* RFB message boundaries — except for Dell `0xF7`
  messages, which always occupy a frame of their own (see below).
- The session cookie is sent by the browser automatically; the token in the URL
  is what actually authorises the connection.

## Stage 1 — obtain a web session

The console token is issued only by the legacy `restgui` session API. Redfish
sessions are useless here.

```http
POST /sysmgmt/2015/bmc/session HTTP/1.1
user: "batey"
password: "hunter2"
```

Note the credentials travel as **headers**, each wrapped in literal double
quotes, with no request body.

```http
HTTP/1.1 201 Created
XSRF-TOKEN: 0ce29abe2f6688acf1c2dd000df12d9f
Set-Cookie: -http-session-=9bdfc836...; path=/; SameSite=Strict; httponly; secure

{ "authResult" : 0 }
```

`authResult: 0` means success. Keep both the cookie and the `XSRF-TOKEN`.

## Stage 2 — mint the one-shot console tokens

```http
GET /sysmgmt/2015/server/vconsole HTTP/1.1
Cookie: -http-session-=9bdfc836...
XSRF-TOKEN: 0ce29abe2f6688acf1c2dd000df12d9f
```

**Both** the cookie and the `XSRF-TOKEN` header are required — with the cookie
alone this returns `401`, on a `GET`, which is unusual enough to mislead.

```json
{
  "Location": "https://<idrac>:443/restgui/vconsole/index.html?ip=<idrac>&kvmport=443&title=...&VCSID=141100108170087134083000&VCSID2=186185067163102139123171"
}
```

The response is a launch URL for the browser app; a programmatic client only
needs the query parameters:

| Parameter | Meaning |
| --- | --- |
| `kvmport` | WebSocket port — `443` |
| `VCSID` | Token 1. Goes in the URL as `vck=` |
| `VCSID2` | Token 2. **Never appears in a URL.** Sent over the socket |

### Token encoding

Each token is a 24-character string of **eight zero-padded 3-digit decimal
triplets**, each in `000`–`255` — i.e. 8 bytes rendered as decimal. Together the
pair is the 16 bytes of one-time secret, the same shape as the iDRAC6 `.jnlp`
token.

```
VCSID = 141100108170087134083000  ->  8d 64 6c aa 57 86 53 00
```

**On the wire the token is sent as its ASCII digits, not as the decoded bytes.**
Decoding is only useful for understanding what it is.

Each `GET` mints a fresh pair; tokens are one-shot.

## Stage 3 — the Dell key exchange (the gate)

Immediately after the WebSocket upgrade the **server speaks first**, and it does
not send an RFB version string. It sends a 2-byte Dell message:

```
S->C   F7 B3        MSG_KEY2_REQUEST_FROM_SERVER
```

The client must answer with token 2. **Until it does, the server sends nothing
further and eventually drops the TCP connection** — which reads exactly like an
authorisation failure or a broken console, and is the single biggest trap in
this protocol.

```
C->S   F7 B3 <VCSID2 as 24 ASCII digits> <8 × 0x00>      34 bytes total
```

The 24 digits are zero-padded into a fixed 32-byte field. Note this reply uses
the **2-byte** header `F7 B3` — every *other* client message uses a 3-byte
header `F7 00 <op>`. That inconsistency is real, not a typo.

If the token is wrong, reused or expired, the server replies
`F7 A9 <code>` (`MSG_GRACEFULL_SHUTDOWN`) and closes.

## Stage 4 — RFB 3.8, with interruptions

After the gate, a standard RFB 3.8 handshake runs:

```
S->C   "RFB 003.008\n"
C->S   "RFB 003.008\n"
S->C   F7 AC ...                 <-- Dell message injected mid-handshake
S->C   01 01                     security types: [1 = None]
C->S   01                        choose None
S->C   00 00 00 00               SecurityResult = OK
C->S   01                        ClientInit, shared
S->C   <ServerInit>
```

**The server injects Dell `0xF7` messages into the middle of the RFB handshake.**
A client that assumes the byte after the version exchange is the security-type
count will read `0xF7` as a count of 247 and desynchronise. This is the second
big trap.

`MSG_CLIENT_LIST_AUTH_KEY` (`F7 AC`) carries the session's identity:

| Offset | Size | Field |
| --- | --- | --- |
| 0 | 2 | `F7 AC` |
| 2 | 4 | auth key (LE) |
| 6 | 32 | **refreshed key2**, ASCII digits, NUL-padded |
| 38 | 4 | client ID (LE) |
| 42 | 4 | privilege mask (LE) |
| 46 | .. | username, NUL-terminated, plus the connected-client list |

The **refreshed key2** replaces `VCSID2` for any later reconnect. The **client
ID equals the iDRAC's own session ID** — a session reporting `clientID=22`
appears as `/redfish/v1/SessionService/Sessions/22` with `SessionType: OEM`,
which is how you correlate a console session with something you can delete.

### Security type

The server offers exactly `[1]` (None), and the Dell client's preference order
is `None(1) > XVP(22) > Tight(16) > VNCAuth(2)` — None first, which is inverted
from stock noVNC. There is no VNC password: **the `vck` + key2 pair is the
credential**, and RFB-level auth is deliberately a no-op.

## Encodings: what the server actually sends

Measured with [`examples/probe_encodings.py`](../examples/probe_encodings.py),
which offers the full set and classifies every rectangle byte-exactly.

**The iDRAC does not implement Tight.** Offered `Tight`, `TightPNG`, `Hextile`,
`CopyRect` and `Raw` — in that preference order — it answers with **Hextile**,
every time. Any client that plans to negotiate Tight and fall back to Raw will
fall all the way back to Raw and move 1.5 MB per frame.

Full-screen 1024×768 at 16 bpp, same screen:

| Encoding | Bytes | vs Raw |
| --- | --- | --- |
| Raw | 1,572,864 | 1× |
| **Hextile** | **41,992** | **37× smaller** |

So the decoder that matters is **Hextile** — 16×16 tiles, each with a
subencoding mask (Raw / BackgroundSpecified / ForegroundSpecified /
AnySubrects / SubrectsColoured). It is far simpler than Tight: no zlib, no
JPEG, no palette filters. That is good news for a from-scratch client.

Two behaviours worth knowing:

- **Do not offer `ExtendedDesktopSize` (-308) unless you handle it.** With it
  in the encoding list, a non-incremental full-screen request comes back
  containing *only* a 20-byte `ExtendedDesktopSize` pseudo-rectangle and no
  pixels at all — repeatably. Drop it and the same request returns the screen.
- The server pushes vendor messages (`F7 AF`, `F7 A7`, `F7 A1`, `F7 AB`)
  between framebuffer updates, so the demultiplexer has to stay live for the
  whole session, not just the handshake.

## A second concurrent session gets no video

This is the trap most likely to be mistaken for a broken decoder, because
**everything appears to succeed**.

With one console session already open, a second connection completes the entire
sequence normally — token, key exchange, `RFB 003.008`, security type None,
`ServerInit` reporting 1024×768 — and then receives one vendor message:

```
F7 A4    SESSION_IS_SHARED
```

after which **no framebuffer data ever arrives**. A `FramebufferUpdateRequest`
is simply never answered, and the client sits there until it times out. Nothing
reports an error.

Verified directly by holding one session open and connecting a second: the
second saw only `CLIENT_LIST_AUTH_KEY` and `SESSION_IS_SHARED`, and zero RFB
bytes over an 8-second wait.

So a client must treat `F7 A4` as a state change, not an informational notice:
video is gated until sharing is resolved via the request/approval flow
(`F7 00 F4` from the joiner, `F7 00 F5` from an existing client), and the first
client is the one that decides.

This also corrects the note about `VirtualConsole.1.AccessPrivilege` below. It
does not gate the *first* connection — but as "default action upon session
sharing request timeout" it is exactly the policy that decides what happens to
**later** ones when nobody approves. On the verification machine it reads
`Deny Access`, which is consistent with a second session never being given
video.

Practical consequence: **anything that needs the framebuffer should check
`VirtualConsole.1.ActiveSessions` is 0 first**, or be prepared to drive the
sharing negotiation. The probes in this repo assume an idle console.

### Changing colour depth

The client changes depth by sending `F7 00 FA` followed by a standard
`SetPixelFormat`, with the fields derived as `bits = depth / 3`,
`max = (1 << bits) - 1`, and shifts `bits*2, bits*1, 0`.

**Replicating that byte-for-byte with `depth = 24` made this server stop
sending anything**, and the connection timed out. The cause was not identified.
Until it is, use the pixel format from `ServerInit` unchanged — it works, and
nothing here needs 24-bit colour. Note also that Dell's own formula would put
the shifts at 10/5/0 for 15-bit colour, while this server's `ServerInit`
reports 11/6/0, so the two do not agree even in principle.

### Observed ServerInit

```
1024x768, desktop name "OpenVNC"
16 bpp, depth 16, little-endian, true colour
max r/g/b = 31/31/31,  shift r/g/b = 11/6/0
```

Note `gmax = 31`, not 63: this is **RGB555 packed into a 16-bit word with bit 5
unused**, not RGB565. A client that assumes 565 gets a green channel that is
wrong by a factor of two. (The same 15-bit colour appears in the iDRAC6-era
protocol — the one piece of real lineage.)

The desktop name `OpenVNC` is shared with the iDRAC's separate standard VNC
server on 5901; it does not distinguish the two.

## The Dell `0xF7` vendor envelope

Dell messages always occupy **an entire WebSocket frame**. That is how the
client finds their length: after handling one it discards to end-of-buffer
(`this._sock._rQi = this._sock._rQlen`). A correct implementation should treat a
frame that begins with `0xF7` *at an RFB message boundary* as a vendor message
and consume the whole frame.

### Server → client (`F7 <op> [payload]`)

| Op | Dec | Name |
| --- | --- | --- |
| `A1` | 161 | `HOST_POWER_STATE` |
| `A2` | 162 | `NEW_CLIENT_JOINED` |
| `A3` | 163 | `NEW_CHAT_MESSAGE` |
| `A4` | 164 | `SESSION_IS_SHARED` |
| `A5` | 165 | `SHARING_REQUEST_RECEIVED` |
| `A6` | 166 | `SHARING_REQUEST_APPROVED` |
| `A7` | 167 | `FIRST_BOOT_DEVICE` |
| `A8` | 168 | `SYSTEM_LOCKDOWN_STATE` |
| `A9` | 169 | `GRACEFULL_SHUTDOWN` *(Dell's spelling)* |
| `AA` | 170 | `STATISTICS_DATA_RECEIVED` |
| `AB` | 171 | `FPS_DATA_RECEIVED` |
| `AC` | 172 | `CLIENT_LIST_AUTH_KEY` |
| `AD` | 173 | `CLIENT_EXIT` |
| `AE` | 174 | `FRAME_BUFFER_UPDATE` |
| `AF` | 175 | `VFLASH_PARTITION_LIST` |
| `B1` | 177 | `VFLASH_BOOT_SELECTION` |
| `B2` | 178 | `KEYBOARD_LED_STATUS` |
| `B3` | 179 | `KEY2_REQUEST_FROM_SERVER` |

#### Server → client payloads

Everything after the 2-byte `F7 <op>` header. Multi-byte integers here are
**little-endian**, unlike RFB's big-endian — the two conventions coexist in the
same stream.

| Op | Payload |
| --- | --- |
| `A1` `HOST_POWER_STATE` | `u8` power state |
| `A2` `NEW_CLIENT_JOINED` | `u32` client ID, `char[256]` client name, `char[64]` IP address — both NUL-terminated within their fixed fields |
| `A3` `NEW_CHAT_MESSAGE` | `u32` sender client ID, `char[256]` sender name, then the message to end of frame |
| `A4` `SESSION_IS_SHARED` | none |
| `A5` `SHARING_REQUEST_RECEIVED` | `u32` requesting client ID, `char[256]` name |
| `A6` `SHARING_REQUEST_APPROVED` | `u8` approved mode |
| `A7` `FIRST_BOOT_DEVICE` | `u8` boot device (same enum as `F7 00 F0`) |
| `A8` `SYSTEM_LOCKDOWN_STATE` | `u8` lockdown status |
| `A9` `GRACEFULL_SHUTDOWN` | `u8` reason — see below |
| `AA` `STATISTICS_DATA_RECEIVED` | `u16` frame rate ×100, `u16` compression ×100, `u16` packet rate |
| `AB` `FPS_DATA_RECEIVED` | `u16` fps ×100 |
| `AC` `CLIENT_LIST_AUTH_KEY` | see the table above |
| `AD` `CLIENT_EXIT` | `u32` client ID that left |
| `B2` `KEYBOARD_LED_STATUS` | `u8` LED state — feed this back into `KeyEvent` |

Observed on the wire, confirming the layouts above: `F7 A1 01` (power state
On), `F7 A7 00` (first boot device Normal), `F7 B2 00` (no LEDs lit), and an
8-byte `F7 AA` decoding cleanly as the documented three `u16` fields.

**`A9 GRACEFULL_SHUTDOWN` is not always fatal.** Reason **15** means "no
response from client", and the correct reply is a heartbeat (`F7 00 F6`), not a
teardown. Other reasons do end the session. A client that treats every `A9` as
terminal will drop connections it could have kept.

**Treat client IDs as opaque 4-byte values and echo them verbatim.** They are
little-endian `u32` on the wire, but Dell's own client decodes them with
`b0 + 256*b1 + 256*b2 + 256*b3` — arithmetic that is only correct below 256.
Round-tripping the raw bytes (as `F7 00 F5` sharing-approval does) avoids
disagreeing with the server about who is who.

### Client → server (`F7 00 <op> [args]`)

Note the **3-byte header** `F7 00 <op>` — a zero padding byte the server→client
direction does not use. The key2 reply is the single exception.

This framing is **verified live**, not just read from the client: sending
`F7 00 B2` returns `F7 B2` with the LED state, and `F7 00 F7 01` starts a
stream of `F7 AA` statistics messages. Those are the two commands that cannot
disturb the host, and `probe_ehtml5.py --commands` exercises both.

| Op | Purpose |
| --- | --- |
| `B2` | Query host LED status |
| `F0` | Set boot device — `F7 00 F0 <bootOption>` |
| `F1` | Power operation — `F7 00 F1 <powerOption>` |
| `F3` | Chat message — `F7 00 F3 <len_lo> <len_hi>` then the text, **UTF-16 (2 bytes per character)**; the length field counts *bytes*, i.e. `chars × 2` |
| `F4` | Request session sharing |
| `F5` | Approve sharing — `F7 00 F5 <approvalType> <clientID[4]>` |
| `F6` | **Heartbeat** — every 20 s once connected |
| `F7` | Toggle statistics reporting — `F7 00 F7 <0\|1>` |
| `F8` | Virtual USB reset |
| `F9` | **Window close** — the clean disconnect |
| `FA` | Change pixel depth — `F7 00 FA`, then a standard RFB `SetPixelFormat` |
| `FB` | vFlash boot — `F7 00 FB <len>` then the id string |
| `FC` | Canvas lost focus — lets the server release stuck modifier keys |
| `B3` | Key2 reply — **2-byte header**, the one exception |

### Argument values

`F7 00 F1 <powerOption>`:

| Value | Operation |
| --- | --- |
| 0 | Graceful shutdown |
| 1 | Power off |
| 2 | Warm boot (reset) |
| 3 | Cold boot (power cycle) |
| 4 | Power on |

`F7 00 F0 <bootOption>` — sets the *next* boot device:

| Value | Device | | Value | Device |
| --- | --- | --- | --- | --- |
| 0 | Normal | | 8 | Local SD card |
| 1 | PXE | | 9 | Lifecycle Controller |
| 2 | BIOS setup | | 10 | BIOS boot manager |
| 3 | Local floppy | | 11 | UEFI device path |
| 4 | Local CD/DVD | | 12 | UEFI HTTP |
| 5 | Hard disk | | 13 | Virtual network file 1 |
| 6 | Virtual floppy | | 14 | Virtual network file 2 |
| 7 | Virtual CD/DVD (ISO) | | | |

Both are **privileged and destructive against a live host** — a power option
takes effect immediately with no further confirmation on the wire.

## RFB client messages, and Dell's KeyEvent

| Message | Type | Standard? |
| --- | --- | --- |
| `SetPixelFormat` | 0 | yes |
| `SetEncodings` | 2 | yes |
| `FramebufferUpdateRequest` | 3 | yes |
| `KeyEvent` | 4 **and** 246 | both accepted — see below |
| `PointerEvent` | 5 | yes |
| `ClientCutText` | 6 | yes |
| `QEMUExtendedKeyEvent` | 255 / sub 0 | yes (standard pseudo-encoding) |

Dell's client sends `KeyEvent` as type **246 (0xF6)**, not the standard 4. The
layout is otherwise identical, with the second padding byte repurposed to carry
keyboard LED state:

```
u8   246          message type   (RFC 6143 uses 4)
u8   down         1 = pressed, 0 = released
u8   0            padding
u8   led_status   Dell: caps/num/scroll lock state
u32  keysym       big-endian X11 keysym
```

**The server accepts both.** This was measured, not assumed: typing the same
five characters into a live console with type 4 and with type 246 produced
comparable pixel changes (112 px and 128 px against a 16 px no-input baseline),
and Backspace erased each cleanly. An earlier revision of this document claimed
a stock type-4 message was silently ignored — that was an inference from
reading Dell's client, and it is **wrong**.

Practically, that is good news: an existing RFB engine's `KeyEvent` works
unmodified, and no patching is needed. Use type 246 only if you want to
propagate LED state to the host.

`PointerEvent` is unmodified: `u8 5`, `u8 buttonMask`, `u16 x`, `u16 y`,
big-endian.

## Bonus: a screenshot without opening a console session

```http
GET /sysmgmt/2015/server/preview        # 302 -> refreshes the capture
    X-SYSMGMT-AUTO-REFRESH: true
GET /capconsole/scapture0.png           # the image
```

The iDRAC keeps a low-resolution capture of the host screen. For monitoring, or
for "what is on the screen right now", this costs **no console session** and
none of the session-leak risk described below — usually what someone actually
wants when they ask for the screen.

Two things the names get wrong, both verified:

- **It is a JPEG, not a PNG**, despite the `.png` path *and* a
  `Content-Type: image/png` response header. The bytes begin `FF D8 FF FE` with
  a `Lavc62.11.100` comment — an ffmpeg-encoded JPEG. Decode by content, never
  by extension or content type.
- It is **400×300**, not the console's 1024×768. Enough to read that a machine
  is at a login prompt or a panic; not enough to read a stack trace.

## Virtual media

The `/vnc/vmedia` channel is a completely different protocol with its own token
endpoint — see [`vmedia.md`](vmedia.md).

## Operational constraints

These bite quickly on a real machine:

- **`VirtualConsole.1.MaxSessions` is 6, and `VirtualConsole.1.TimeoutEnable` is
  `Disabled` by default.** A console session closed without sending
  `F7 00 F9` stays registered *indefinitely*. Six leaked sessions lock the
  console out for everyone, with no self-healing. Always send the window-close
  message; clean up strays by deleting the matching `SessionType: OEM` entry
  under `/redfish/v1/SessionService/Sessions/<clientID>`.
  **Sending `F7 00 F9` is not sufficient on its own** — closing the socket
  immediately afterwards can lose it while the server is still writing, and the
  session then leaks exactly as if it had never been sent. Drain the socket for
  about a second after the close message before tearing the transport down.
  Because a leaked session also silently starves the *next* connection of video
  (see the sharing section), one dropped close message presents as a
  mysteriously broken client on the following run.
- **Web sessions leak the same way.** iDRAC9 allows only a handful; exhausting
  them makes further logins *hang* rather than return an error, which looks like
  a network fault. `DELETE /sysmgmt/2015/bmc/session` (with cookie + XSRF)
  returns 200 and releases one.
- **The iDRAC throttles concurrent HTTP requests.** Fetching several static
  assets in parallel produced spurious `404`s that succeeded on a serial retry —
  a 404 from this web server is not reliable evidence that a file is absent.
- **Each console session attaches a virtual USB HID to the host.** The managed
  OS logs `DELL DRAC 5 Virtual Keyboard and Mouse` connect/disconnect events for
  every connection, so probing is visible in the host's kernel log.
- `VirtualConsole.1.AccessPrivilege` is **not** the general access-control gate
  its name suggests — the attribute registry defines it as *"default action upon
  session sharing request timeout"*. It does not block a first connection, so do
  not "fix" it when a lone client fails. It does, however, govern **second and
  later** concurrent sessions; see the sharing section above.

## The controller types on its own when a console closes

With the attribute `AutoOSLockGroup.1.AutoOSLockState` at `Enabled`, the controller presses Windows+L on the server when the
last console closes, to lock its desktop. On a Linux text console that shows as `^[l`, right before the kernel tells that the
virtual keyboard was unplugged. No client sends it: two that share no code and type nothing both left it behind.

## Implementing a client

The minimum viable path:

1. `POST /sysmgmt/2015/bmc/session` → cookie + XSRF.
2. `GET /sysmgmt/2015/server/vconsole` → `VCSID`, `VCSID2`.
3. WebSocket to `/vnc/vconsole?vck=<VCSID>`, subprotocol `binary`.
4. Wait for `F7 B3`; reply `F7 B3 <VCSID2 ASCII> <8 NULs>`.
5. RFB 3.8 handshake, **filtering whole-frame `0xF7` messages** at every step.
6. Security type `None`; `ClientInit` shared.
7. `SetEncodings` / `FramebufferUpdateRequest` / `KeyEvent` / `PointerEvent`
   per RFC 6143 — all standard types work. Prefer **Hextile**, and see the
   `KeyEvent` note above if you want to send LED state.
8. Send `F7 00 F6` every 20 s, and `F7 00 F9` before closing.

Reusing an existing VNC engine is realistic: wrap the WebSocket, run the
`F7 B3` gate, and strip `0xF7` frames before handing the byte stream on. The
engine needs no patching for input, but it must tolerate the vendor messages
that arrive mid-handshake, and it must not assume Tight is available.

## Why there is no packet capture here

The whole exchange is inside TLS to port 443, so a wire capture yields
ciphertext without the session keys. The protocol was recovered instead from the
console's own JavaScript — the iDRAC serves an unobfuscated, source-mapped
Angular bundle at `/restgui/vconsole/main.<hash>.js` (~4 MB unminified,
retaining noVNC's original comments and `MSG_*` constant names) — and then
confirmed by building a client and observing the real byte stream. That is
stronger evidence than a capture: the transcript in `probe_ehtml5.py` *is* a
decrypted capture, annotated.

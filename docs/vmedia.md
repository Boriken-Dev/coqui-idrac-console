# iDRAC9 eHTML5 Virtual Media protocol (`/vnc/vmedia`)

Companion to [`ehtml5.md`](ehtml5.md). Virtual media shares the WebSocket
transport and the two-token authentication *idea* with the console, and nothing
else — it is a different endpoint, a different token pair, and a completely
different wire format.

## The one thing to understand first

**The roles are inverted. The client is the storage device.**

Mapping an ISO does not upload it. The client keeps the file locally, and the
iDRAC — acting as the initiator of a USB mass-storage device presented to the
host — sends **block read requests** that the client must answer with data, for
as long as the media stays mapped. Close the socket and the host's CD-ROM
vanishes mid-read.

That has a hard consequence for any implementation: a virtual media session is a
long-lived server loop with real latency requirements, not a fire-and-forget
upload. The iDRAC also issues read-ahead requests, and the browser client
maintains a two-slot buffer (`dataBuffer0`/`dataBuffer1`) and a request queue to
keep up.

## Verification status

**Mapping is now verified end to end** against a PowerEdge R440 / iDRAC9
7.00.00.184. A 1 MB ISO built by
[`examples/make_test_iso.py`](../examples/make_test_iso.py) was mapped with
[`examples/probe_vmedia.py`](../examples/probe_vmedia.py) and the host really
mounted it:

```
usb 1-14.4.1: Product: iDRAC VIRTUAL MEDIA
usb-storage 1-14.4.1:1.0: USB Mass Storage device detected
scsi 15:0:0:0: CD-ROM            Linux    Virtual CD/DVD   0001 PQ: 0 ANSI: 0
sr 15:0:0:0: [sr0] scsi-1 drive
```

with the iDRAC's own Redfish view agreeing:

```
/redfish/v1/Managers/iDRAC.Embedded.1/VirtualMedia/CD
    Inserted: True      ConnectedVia: Applet
```

Confirmed by measurement: the token endpoint, the `0x2000` authentication
exchange through `0x10 CONNECTED`, the `0x20` MAP message, the mandatory first
data chunk, the block-read request/response cycle (14–15 requests served per
mount, ~123 KB), the `0x8` unmap, the `0x400` graceful close, and status codes
`17`, `22`, `42`, `70` and `89` reproduced from deliberate failures.

Still **not** exercised: host-initiated eject (`0x8` inbound), USB reset
(`0x200`), and removable-disk (`imageType 2`) mapping, whose geometry is derived
from a real MBR rather than being zeroed.

`ConnectedVia: Applet` is worth noting — Redfish reports eHTML5-mapped media the
same way it reports the legacy Java client, and `ImageName` stays empty because
no filename ever crosses the wire.

## Stage 1 — mint virtual media tokens

A **different endpoint on a different path vintage** from the console:

```http
GET /sysmgmt/2018/server/vmedia HTTP/1.1
Cookie: -http-session-=...
XSRF-TOKEN: ...
```

```json
{ "Location": "https://<idrac>:443/restgui/vmedia/index.html?ip=<idrac>&kvmport=443&title=...&ST1=&ST2=&F1=1&VMSID=248245111085027161249077&VMSID2=167195054186094045087181" }
```

`2018`, not `2015` — every `/sysmgmt/2015/...` and `/sysmgmt/2016/...` spelling
returns 404, which makes this endpoint easy to conclude does not exist.

The tokens are named `VMSID` / `VMSID2` and use the same encoding as the
console's (24 ASCII decimal digits = 8 bytes). **They are not interchangeable
with the console's tokens**: presenting `VCSID2` here is rejected with status
`89 LOGIN_DENIED`. `ST1`/`ST2` are empty and `F1=1` on this firmware.

## Stage 2 — connect

```
wss://<idrac>:443/vnc/vmedia?vmk=<VMSID>
```

Subprotocol `binary`, same as the console.

## Wire format

Messages are arrays of **little-endian `uint32` words**, not bytes. Every
message opens with the same 4-word, 16-byte header:

| Word | Field |
| --- | --- |
| 0 | `msgType` |
| 1 | `imageType` — 0 none, 1 CD/DVD, 2 removable, 3 USB |
| 2 | `msgLen` |
| 3 | `vmToken` |

For status messages, word 4 carries the status code.

`msgLen` is the message size beyond this 16-byte header — except in the
read-data header, where the client hardcodes `28`. Rather than deriving a rule,
use the per-message constants given below; they are what the firmware accepts.

## Message types

### Server → client

| Type | Name | Meaning |
| --- | --- | --- |
| `0x0001` | `READ_REQUEST` | Media is mapped; send these blocks |
| `0x0008` | `EJECT` | Host ejected the media; client must confirm by unmapping |
| `0x0010` | `CONNECTED` | Ready to accept a mount. Words 4.. carry a refreshed key2 as ASCII |
| `0x0100` | `STATUS` | Success/error; code in word 4 |
| `0x2000` | `AUTH_KEY2` | Authenticate with key2 |
| `0x4000` | `AUTH_KEY3` | External-drive / JNLP path (legacy Java client) |

### Client → server

| Type | Name | Meaning |
| --- | --- | --- |
| `0x0020` | `MAP` | Inquiry response — declares the mapped media's geometry |
| `0x0001` | `READ_DATA` | Header for a block-read response, followed by raw data |
| `0x0008` | `UNMAP` | Unmap one device; `imageType` selects CD(1) or removable(2) |
| `0x0200` | `USB_RESET` | Reset the virtual USB device |
| `0x0400` | `CLOSE` | Graceful session close |
| `0x2000` | `AUTH_KEY2` | Authentication response |

## The handshake

```
S->C  [0x2000, 0, 0, 0]                        16 bytes, vmToken still 0
C->S  [0x2000, 0, 0x20, 0, <key2 × 6 words>, 0, 0]     48 bytes
S->C  [0x10, 0, 0x20, <vmToken>, <refreshed key2...>]  48 bytes
```

The key is packed 4 ASCII characters per word, **least-significant byte first**:

```
word = c[0] | c[1]<<8 | c[2]<<16 | c[3]<<24
```

24 digits therefore occupy 6 words, followed by 2 zero words — a 32-byte field,
so `msgLen` is `0x20`.

From `CONNECTED` onward, `vmToken` is non-zero and **must be echoed in
subsequent messages**. The refreshed key2 in words 4.. replaces `VMSID2` for a
reconnect.

## Mapping an image

Send an inquiry response (`0x20`) describing the media. For a CD/DVD ISO
(`imageType = 1`, block size **2048**):

| Word | Field | Value |
| --- | --- | --- |
| 0 | `msgType` | `0x20` |
| 1 | `imageType` | `1` |
| 2 | `msgLen` | `28` |
| 3 | `vmToken` | from `CONNECTED` |
| 4 | `totalNumBlocks` | `file_size / 2048` |
| 5 | `blockSize` | `2048` |
| 6 | `cylinders` | `0` for ISO |
| 7 | `heads` | `0` for ISO |
| 8 | `sectors` | `0` for ISO |
| 9 | `flags` | `1` = read-only |
| 10 | `tocDataLen` | `20` |

**`tocDataLen` is 20, but the 20 TOC bytes are never transmitted.** Dell's
client assembles a SCSI READ TOC response and then uses only its length. This
was tested directly: sending those bytes as a following message makes the
server answer status **22 `PRE_RD_HDR_IMAGE_TYPE_MISMATCH`** and hang up,
because it parses *every* message as a uint32 header. Declare 20, send nothing.

For a removable disk (`imageType = 2`, block size **512**) the geometry is real:
the client parses the image's MBR/BIOS Parameter Block to fill `sectors`
(offset `0x18`), `heads` (offset `0x1A`) and derives
`cylinders = totalNumBlocks / (sectors * heads)`.

### The first data chunk is mandatory

Immediately after the MAP, and **before the server asks for anything**, the
client must send blocks `0 .. min(32, totalNumBlocks) - 1` as a normal
read-data message (see below, with `msgType 1`, `startBlock 0`).

Both neighbouring behaviours were tested and both fail:

| What was sent after MAP | Result |
| --- | --- |
| 32-block chunk (Dell's behaviour) | **works** — status 70 `PARTITION_MOUNTED`, then block reads |
| nothing | status **17** `HEADER_DATA_RD_FAILED`, server closes |
| the whole 512-block image | server closes immediately, no status |

So the size matters, not just the presence: this is a fixed priming step, not
"send as much as you like up front".

## Serving block reads

The iDRAC sends `READ_REQUEST` (`0x1`) with `startBlock`, `reqNumBlocks` and
`blockSize`. Reply with a 9-word header and then the raw block data as a
separate binary message:

| Word | Field |
| --- | --- |
| 0 | `msgType` — echoed from the request |
| 1 | `imageType` — echoed |
| 2 | `msgLen` = `28` |
| 3 | `vmToken` — echoed |
| 4 | `startBlock` — echoed |
| 5 | `reqNumBlocks` — echoed |
| 6 | `endBlock` = `startBlock + reqNumBlocks` |
| 7 | `blockSize` — echoed |
| 8 | `dataLen` = `reqNumBlocks × blockSize` |

then `dataLen` bytes of file content read at `startBlock × blockSize`, sent as
its own WebSocket message. (Sending header and payload combined in one message
works identically — the server accepts both, so this is not a constraint.)

Observed request pattern for a freshly mounted ISO: 14–15 requests of 2 blocks
each, for blocks 32–37 and 64–67 — Linux probing filesystem superblock offsets
at 64 KB and 128 KB, having already got the ISO 9660 primary volume descriptor
from the priming chunk.

### The client must stay responsive for the whole mount

This is the failure mode that looks like a protocol bug and is not one. If the
client stops answering while media is mapped, the host reports:

```
sr 15:0:0:0: [sr0] tag#0 FAILED Result: hostbyte=DID_OK ... cmd_age=8s
sr 15:0:0:0: [sr0] tag#0 Sense Key : Medium Error [current]
sr 15:0:0:0: [sr0] tag#0 Add. Sense: Unrecovered read error
critical medium error, dev sr0, sector 128 op 0x0:(READ)
```

which reads as bad media or a malformed reply. It is neither — it is an
unanswered read timing out. During this work it was produced twice by a client
that crashed on an *idle* socket (a read timeout between bursts of requests is
normal and must not be treated as an error), and it disappeared entirely once
the client served continuously to a clean unmap. Budget for a long-lived
responsive loop, and never let an idle socket kill it.

## Unmapping and closing

All are bare 4-word headers, and the reference client leaves `vmToken` **zero**
in these:

```
unmap CD          [0x0008, 1, 0, 0]
unmap removable   [0x0008, 2, 0, 0]
USB reset         [0x0200, 0, 0, 0]
graceful close    [0x0400, 0, 0, 0]
```

When the *host* ejects the media the iDRAC sends `0x8`; the client answers with
the matching unmap for that `imageType`.

## Status codes

From the client's own table. The ones that actually turn up:

| Code | Name |
| --- | --- |
| 0 | `MSD_SUCCESS` |
| 1 | `MSD_FAILED` |
| 4 | `UNSUPPORTED_IMAGE_TYPE` |
| 12 | `DATA_READ_ERROR` |
| 23 | `VMEDIA_DISABLED` |
| 24 / 25 | `VMEDIA_EJECT_REQUEST_FAILED` / `_SUCCESS` |
| 26 / 27 | `VMEDIA_USB_RESET_FAILED` / `_SUCCESS` |
| 38 | `VMEDIA_MAPPED` |
| 39 | `LICENSE_ERR` |
| 40 | `VMEDIA_MODE_DETACHED` |
| 41 | `VMEDIA_MAX_SESSION_ZERO` |
| **42** | **`VMEDIA_MAX_SESSION_CNT`** — a previous session is still held |
| 70 | `VEMDIA_PARTITION_MOUNTED` |
| 83 | `AIM_SESSION_KILLED` |
| 84 | `LICENSE_DISABLED` |
| **89** | **`LOGIN_DENIED`** — wrong token (e.g. a console token) |
| 96 | `VMEDIA_JAVA_CLIENT_CONNECT` |
| 98 | `VMEDIA_USER_NOT_PRIVILIGED` |
| 100 | `VMEDIA_FLOPPY_EMULATION_ENABLED` |

Full list in `initVMediaStatus()` in the client bundle; codes 2–37 are internal
driver failures a client can only log.

## Operational constraints

**`VirtualMedia.1.MaxSessions` is 1.** There is no margin at all: one session
that is not closed with `0x400` blocks the *next* connection with status 42, and
it does not time out. Recovery is deleting the `SessionType: OEM` entry under
`/redfish/v1/SessionService/Sessions/`. This was hit and confirmed during this
work — and then confirmed fixed by two consecutive clean runs.

Relevant attributes:

| Attribute | Verified value | Note |
| --- | --- | --- |
| `VirtualMedia.1.Enable` | `Enabled` | `Disabled` yields status 23 |
| `VirtualMedia.1.Attached` | `AutoAttach` | `Detached` yields status 40 |
| `VirtualMedia.1.MaxSessions` | `1` | |
| `VirtualMedia.1.FloppyEmulation` | `Disabled` | affects removable presentation |
| `VirtualMedia.1.BootOnce` | `Disabled` | |

The user also needs privilege bit `0x40` (Access Virtual Media), or status 98.

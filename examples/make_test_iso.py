#!/usr/bin/env python3
"""Build a tiny, valid ISO 9660 image for virtual-media testing.

A purpose-built image beats a distro ISO here: the client has to serve every
block the host asks for, so a 4 GB image means millions of block reads. This
produces a ~1 MB image with a distinctive volume identifier, which is what makes
the mount verifiable from the host's console log.

Level 1 ISO 9660, one file in the root directory. No Joliet, no Rock Ridge, no
El Torito boot record -- nothing here is meant to be bootable.

Usage:
  make_test_iso.py out.iso [--label COQUITEST] [--size-kb 1024]
"""
from __future__ import annotations

import argparse
import struct

SECTOR = 2048


def both16(v: int) -> bytes:
    return struct.pack("<H", v) + struct.pack(">H", v)


def both32(v: int) -> bytes:
    return struct.pack("<I", v) + struct.pack(">I", v)


def pad(data: bytes, size: int) -> bytes:
    if len(data) > size:
        raise ValueError(f"field overflow: {len(data)} > {size}")
    return data + b"\x00" * (size - len(data))


def astr(text: str, size: int) -> bytes:
    """a-characters / d-characters: space padded, not NUL padded."""
    return text.encode("ascii")[:size].ljust(size, b" ")


def dec_datetime(stamp: str = "2026080200000000") -> bytes:
    """17-byte ISO 9660 decimal date: YYYYMMDDHHMMSSss + GMT offset byte."""
    return stamp.encode("ascii") + bytes([0])


def dir_datetime() -> bytes:
    """7-byte directory-record date: since-1900 year, m, d, H, M, S, tz."""
    return bytes([126, 8, 2, 0, 0, 0, 0])  # 2026-08-02 00:00:00 UTC


def dir_record(name: bytes, extent: int, length: int, is_dir: bool) -> bytes:
    rec = bytearray()
    rec += b"\x00"                      # length, filled in below
    rec += b"\x00"                      # extended attribute length
    rec += both32(extent)
    rec += both32(length)
    rec += dir_datetime()
    rec += bytes([0x02 if is_dir else 0x00])   # file flags
    rec += b"\x00"                      # file unit size
    rec += b"\x00"                      # interleave gap
    rec += both16(1)                    # volume sequence number
    rec += bytes([len(name)])
    rec += name
    if len(rec) % 2:                    # records are padded to even length
        rec += b"\x00"
    rec[0] = len(rec)
    return bytes(rec)


def build(label: str, total_kb: int, content: bytes, filename: str) -> bytes:
    total_sectors = max(32, (total_kb * 1024 + SECTOR - 1) // SECTOR)

    pvd_lba, term_lba = 16, 17
    path_l_lba, path_m_lba = 18, 19
    root_lba, file_lba = 20, 21

    file_sectors = (len(content) + SECTOR - 1) // SECTOR
    if file_lba + file_sectors > total_sectors:
        total_sectors = file_lba + file_sectors

    file_id = filename.encode("ascii")

    # --- root directory extent: '.', '..', then the file -------------------
    root_entries = (dir_record(b"\x00", root_lba, SECTOR, True)
                    + dir_record(b"\x01", root_lba, SECTOR, True)
                    + dir_record(file_id, file_lba, len(content), False))
    root_extent = pad(root_entries, SECTOR)

    # The root record embedded in the PVD must be exactly 34 bytes.
    root_in_pvd = dir_record(b"\x00", root_lba, SECTOR, True)
    assert len(root_in_pvd) == 34, len(root_in_pvd)

    # --- path tables ------------------------------------------------------
    # One entry, for the root directory itself.
    path_l = bytes([1, 0]) + struct.pack("<I", root_lba) + struct.pack("<H", 1) + b"\x00\x00"
    path_m = bytes([1, 0]) + struct.pack(">I", root_lba) + struct.pack(">H", 1) + b"\x00\x00"
    path_size = 10

    # --- primary volume descriptor ---------------------------------------
    pvd = bytearray()
    pvd += bytes([1]) + b"CD001" + bytes([1]) + b"\x00"
    pvd += astr("COQUI-IDRAC-CONSOLE", 32)     # system identifier
    pvd += astr(label, 32)                     # volume identifier
    pvd += b"\x00" * 8
    pvd += both32(total_sectors)
    pvd += b"\x00" * 32
    pvd += both16(1)                           # volume set size
    pvd += both16(1)                           # volume sequence number
    pvd += both16(SECTOR)                      # logical block size
    pvd += both32(path_size)
    pvd += struct.pack("<I", path_l_lba)
    pvd += struct.pack("<I", 0)
    pvd += struct.pack(">I", path_m_lba)
    pvd += struct.pack(">I", 0)
    pvd += root_in_pvd
    pvd += astr(label, 128)                    # volume set identifier
    pvd += astr("COQUI", 128)                  # publisher
    pvd += astr("COQUI", 128)                  # data preparer
    pvd += astr("MAKE_TEST_ISO", 128)          # application
    pvd += astr("", 37) + astr("", 37) + astr("", 37)
    pvd += dec_datetime() + dec_datetime()     # creation, modification
    pvd += b"\x00" * 17 + b"\x00" * 17         # expiration, effective
    pvd += bytes([1])                          # file structure version
    pvd = pad(bytes(pvd), SECTOR)

    term = pad(bytes([255]) + b"CD001" + bytes([1]), SECTOR)

    image = bytearray(b"\x00" * (total_sectors * SECTOR))

    def put(lba: int, data: bytes) -> None:
        image[lba * SECTOR:lba * SECTOR + len(data)] = data

    put(pvd_lba, pvd)
    put(term_lba, term)
    put(path_l_lba, pad(path_l, SECTOR))
    put(path_m_lba, pad(path_m, SECTOR))
    put(root_lba, root_extent)
    put(file_lba, content)
    return bytes(image)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("output")
    ap.add_argument("--label", default="COQUITEST", help="volume identifier (A-Z0-9_ )")
    ap.add_argument("--size-kb", type=int, default=1024)
    args = ap.parse_args()

    body = (b"coqui-idrac-console virtual media test image.\r\n"
            b"Mapped over the eHTML5 /vnc/vmedia channel to document the protocol.\r\n"
            b"Contains nothing executable and is not bootable.\r\n")
    iso = build(args.label.upper(), args.size_kb, body, "README.TXT;1")
    with open(args.output, "wb") as fh:
        fh.write(iso)

    print(f"wrote {args.output}: {len(iso)} bytes, {len(iso) // 2048} sectors of {2048} B")
    print(f"  volume identifier: {args.label.upper()}")
    print(f"  contains README.TXT ({len(body)} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

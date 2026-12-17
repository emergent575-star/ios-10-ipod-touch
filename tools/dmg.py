#!/usr/bin/env python3
"""
dmg.py - convert an Apple UDIF .dmg (as shipped in an IPSW rootfs) to a raw
disk image.  Handles the block types used by iOS rootfs dmgs: zero/raw/ignore
and zlib; bz2 if present.  LZFSE (type 0x80000007) is reported but not decoded
(iPhone5 10.3.4 is HFS+/zlib, so it does not occur here).

  dmg.py info  rootfs.dmg
  dmg.py raw   rootfs.dmg  rootfs.raw
  dmg.py wrap  rootfs.raw  rootfs.dmg     # raw -> uncompressed UDIF
"""
import bz2
import plistlib
import struct
import sys
import zlib

SECTOR = 512
KOLY = b"koly"
T_ZERO = 0x00000000
T_RAW = 0x00000001
T_IGNORE = 0x00000002
T_COMMENT = 0x7FFFFFFE
T_ZLIB = 0x80000005
T_BZ2 = 0x80000006
T_LZFSE = 0x80000007
T_TERM = 0xFFFFFFFF


def read_koly(f):
    f.seek(-512, 2)
    k = f.read(512)
    if k[:4] != KOLY:
        raise ValueError("not a UDIF dmg (no koly trailer)")
    # offsets per UDIF spec (big-endian)
    xml_off, xml_len = struct.unpack_from(">QQ", k, 0xD8)
    return xml_off, xml_len


def blkx_entries(f):
    xml_off, xml_len = read_koly(f)
    f.seek(xml_off)
    pl = plistlib.loads(f.read(xml_len))
    for blk in pl["resource-fork"]["blkx"]:
        yield blk["Name"], blk["Data"]


def parse_mish(data):
    """Yield (type, sector_start, sector_count, comp_off, comp_len)."""
    assert data[:4] == b"mish", "bad blkx chunk"
    data_start, = struct.unpack_from(">Q", data, 0x18)  # UDIFFirstSectorNumber base handled below
    first_sector, = struct.unpack_from(">Q", data, 8)
    nchunks, = struct.unpack_from(">I", data, 0xC8)
    off = 0xCC
    for _ in range(nchunks):
        etype, _comment, sec_start, sec_count, comp_off, comp_len = \
            struct.unpack_from(">IIQQQQ", data, off)
        off += 40
        yield etype, first_sector + sec_start, sec_count, comp_off, comp_len


def to_raw(path, out):
    f = open(path, "rb")
    of = open(out, "wb")
    total = 0
    for name, blob in blkx_entries(f):
        for etype, sec, cnt, coff, clen in parse_mish(blob):
            want = cnt * SECTOR
            of.seek(sec * SECTOR)
            if etype in (T_ZERO, T_IGNORE):
                if want:
                    of.seek(sec * SECTOR + want - 1)
                    of.write(b"\0")
                continue
            if etype in (T_COMMENT, T_TERM):
                continue
            f.seek(coff)
            raw = f.read(clen)
            if etype == T_RAW:
                out_bytes = raw
            elif etype == T_ZLIB:
                out_bytes = zlib.decompress(raw)
            elif etype == T_BZ2:
                out_bytes = bz2.decompress(raw)
            elif etype == T_LZFSE:
                raise NotImplementedError("LZFSE block (0x%x) - not supported" % etype)
            else:
                raise ValueError("unknown block type 0x%x" % etype)
            of.seek(sec * SECTOR)
            of.write(out_bytes)
            total += len(out_bytes)
    of.close()
    return total


def wrap(raw_path, out_path):
    """Wrap a raw disk image as an uncompressed UDIF .dmg (one RAW blkx).

    Produced structure is what dmg.py (and standard UDIF readers) expect:
    data fork = the raw bytes, then an XML plist with a single blkx whose one
    chunk is type RAW covering the whole image, then the 512-byte koly trailer.
    """
    import base64
    import os
    import plistlib

    raw_len = os.path.getsize(raw_path)
    if raw_len % SECTOR:
        raise ValueError("raw image is not sector aligned")
    total_sectors = raw_len // SECTOR

    # BLKXTable (mish): header + 2 chunks (RAW over the whole image, then TERM)
    mish = bytearray(0xCC)
    struct.pack_into(">4sIQQQII", mish, 0,
                     b"mish", 1,          # signature, version
                     0,                   # SectorNumber (output base)
                     total_sectors,       # SectorCount
                     0,                   # DataOffset (chunk coff is absolute)
                     0,                   # BuffersNeeded
                     0)                   # BlockDescriptors
    struct.pack_into(">I", mish, 0xC8, 2)                      # NumberOfChunks
    # chunk 0: RAW, all sectors, data at file offset 0
    mish += struct.pack(">IIQQQQ", T_RAW, 0, 0, total_sectors, 0, raw_len)
    # chunk 1: terminator
    mish += struct.pack(">IIQQQQ", T_TERM, 0, total_sectors, 0, raw_len, 0)

    pl = {"resource-fork": {"blkx": [{
        "Attributes": "0x0050",
        "CFName": "whole disk (RAW)",
        "Data": bytes(mish),
        "ID": "0",
        "Name": "whole disk (RAW)",
    }]}}
    xml = plistlib.dumps(pl, fmt=plistlib.FMT_XML)

    with open(raw_path, "rb") as src, open(out_path, "wb") as dst:
        # data fork
        while True:
            b = src.read(1 << 20)
            if not b:
                break
            dst.write(b)
        xml_off = dst.tell()
        dst.write(xml)
        xml_len = len(xml)

        koly = bytearray(512)
        struct.pack_into(">4sIII", koly, 0, KOLY, 4, 512, 1)       # magic,ver,hdr,flags
        struct.pack_into(">Q", koly, 0x18, 0)                      # DataForkOffset
        struct.pack_into(">Q", koly, 0x20, raw_len)                # DataForkLength
        struct.pack_into(">II", koly, 0x38, 1, 1)                  # Segment number/count
        koly[0x40:0x50] = os.urandom(16)                           # SegmentID
        struct.pack_into(">II", koly, 0x50, 0, 0)                  # data checksum type/size (none)
        struct.pack_into(">QQ", koly, 0xD8, xml_off, xml_len)
        struct.pack_into(">II", koly, 0x160, 0, 0)                 # master checksum (none)
        struct.pack_into(">I", koly, 0x1E8, 1)                     # ImageVariant
        struct.pack_into(">Q", koly, 0x1EC, total_sectors)
        dst.write(koly)
    return os.path.getsize(out_path)


def info(path):
    f = open(path, "rb")
    maxsec = 0
    types = {}
    for name, blob in blkx_entries(f):
        for etype, sec, cnt, coff, clen in parse_mish(blob):
            maxsec = max(maxsec, sec + cnt)
            types[etype] = types.get(etype, 0) + 1
    print("partitions/blkx chunks by type:")
    names = {T_ZERO: "zero", T_RAW: "raw", T_IGNORE: "ignore",
             T_ZLIB: "zlib", T_BZ2: "bz2", T_LZFSE: "lzfse",
             T_COMMENT: "comment", T_TERM: "term"}
    for t, n in sorted(types.items()):
        print("  %-8s %d" % (names.get(t, hex(t)), n))
    print("raw size: %d bytes (%.1f MB)" % (maxsec * SECTOR, maxsec * SECTOR / 1e6))


if __name__ == "__main__":
    if len(sys.argv) < 3 or sys.argv[1] not in ("info", "raw", "wrap"):
        print(__doc__)
        sys.exit(1)
    if sys.argv[1] == "info":
        info(sys.argv[2])
    elif sys.argv[1] == "raw":
        n = to_raw(sys.argv[2], sys.argv[3])
        print("wrote %s (%d bytes decompressed)" % (sys.argv[3], n))
    else:  # wrap
        n = wrap(sys.argv[2], sys.argv[3])
        print("wrote %s (%d bytes, uncompressed UDIF)" % (sys.argv[3], n))

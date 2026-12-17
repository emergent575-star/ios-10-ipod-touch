#!/usr/bin/env python3
"""
syscall_remap.py - rewrite iOS 10 BSD syscall numbers in userland stubs so
they reach the right handler on the patched iOS 9 kernel.

The iOS 9 (xnu-3248) syscall table has 500 entries; anything >= 500 and any
"nosys" slot makes the kernel send SIGSYS.  iOS 10 libsystem_kernel (and
dyld, which links its own copy of the stubs) use 500, 501, 502, 515-518,
520, 521 and 177.  tools/a6k_abi.json maps each to a slot the kernel patch
fills (or to an existing ENOSYS slot).

Recognised stub shapes (libsyscall SYS.h DO_SYSCALL and compiler output):
  ARM:    mov r12, #N                         ; svc #0x80
  ARM:    mov r12, #hi ; orr r12, r12, #lo    ; svc #0x80
  ARM:    movw r12, #N                        ; svc #0x80
  Thumb:  mov.w r12, #N  |  movw r12, #N      ; svc #0x80
Rewrites keep the instruction count (the 2nd ARM instruction becomes
"orr r12, r12, #0").  Indirect syscall(2) calls (r12 == 0, number in r0)
cannot be fixed statically and are only reported.

    syscall_remap.py --dry-run dyld_shared_cache_armv7s
    syscall_remap.py dyld_shared_cache_armv7s out/dyld_shared_cache_armv7s
    syscall_remap.py usr/lib/dyld out/dyld
"""
import argparse
import json
import mmap
import os
import shutil
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import native  # noqa: E402
from dyldcache import DyldCache, is_dyld_cache  # noqa: E402
from machoparse import CPU_TYPE_ARM, is_macho, thin_slices  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))


def arm_imm(field):
    rot = (field >> 8) & 0xF
    imm = field & 0xFF
    r = 2 * rot
    return ((imm >> r) | (imm << (32 - r))) & 0xFFFFFFFF if r else imm


def arm_imm_encode(v):
    for rot in range(16):
        r = 2 * rot
        x = ((v << r) | (v >> (32 - r))) & 0xFFFFFFFF if r else v
        if x < 256:
            return (rot << 8) | x
    return None


def thumb_expand_imm(i, imm3, imm8):
    imm12 = (i << 11) | (imm3 << 8) | imm8
    if (imm12 >> 10) == 0:
        t = (imm12 >> 8) & 3
        b = imm12 & 0xFF
        return [b, (b << 16) | b, (b << 24) | (b << 8), (b << 24) | (b << 16) | (b << 8) | b][t]
    unrot = 0x80 | (imm12 & 0x7F)
    r = (imm12 >> 7) & 0x1F
    return ((unrot >> r) | (unrot << (32 - r))) & 0xFFFFFFFF


def rd32(b, o):
    return struct.unpack_from("<I", b, o)[0]


def rd16(b, o):
    return struct.unpack_from("<H", b, o)[0]


def decode_site(buf, off, kind):
    """Return (number, [(offset, size, 'arm'|'thumb', role)]) or (None, reason)."""
    if kind == 0:                                     # ARM svc at off
        if off < 4:
            return None, "no room"
        p = rd32(buf, off - 4)
        cond = p & 0xF0000000
        if (p & 0x0FFFF000) == 0x03A0C000:            # mov r12, #imm
            return arm_imm(p & 0xFFF), [(off - 4, 4, "arm", "mov", cond)]
        if (p & 0x0FF0F000) == 0x0300C000:            # movw r12, #imm16
            return ((p >> 4) & 0xF000) | (p & 0xFFF), [(off - 4, 4, "arm", "movw", cond)]
        if (p & 0x0FFFF000) == 0x038CC000 and off >= 8:   # orr r12, r12, #lo
            q = rd32(buf, off - 8)
            if (q & 0x0FFFF000) == 0x03A0C000:
                n = arm_imm(q & 0xFFF) | arm_imm(p & 0xFFF)
                return n, [(off - 8, 4, "arm", "mov", q & 0xF0000000),
                           (off - 4, 4, "arm", "orr", cond)]
        if (p & 0x0FFFF000) == 0x03E0C000:            # mvn r12, #imm -> Mach trap
            return -1, "mach"
        if (p & 0x0FFFF000) == 0x01A0C000 or p == 0xE3A0C000:
            return 0, "indirect"
        return None, "unrecognised r12 setup %08x" % p
    # Thumb svc (0xDF80) at off; previous 32-bit instruction at off-4
    if off < 4:
        return None, "no room"
    h1, h2 = rd16(buf, off - 4), rd16(buf, off - 2)
    if (h2 & 0x8F00) == 0x0C00:
        i, imm3, imm8 = (h1 >> 10) & 1, (h2 >> 12) & 7, h2 & 0xFF
        if (h1 & 0xFBF0) == 0xF240:                   # movw r12, #imm16
            return ((h1 & 0xF) << 12) | (i << 11) | (imm3 << 8) | imm8, \
                [(off - 4, 4, "thumb", "movw", 0)]
        if (h1 & 0xFBFF) == 0xF04F:                   # mov.w r12, #const
            return thumb_expand_imm(i, imm3, imm8), [(off - 4, 4, "thumb", "mov.w", 0)]
        if (h1 & 0xFBFF) == 0xF06F:                   # mvn.w r12, #const -> Mach trap
            return -1, "mach"
    if (rd16(buf, off - 2) & 0xFF00) == 0x4600:       # 16-bit mov ip, rX: indirect
        return 0, "indirect"
    return None, "unrecognised thumb r12 setup %04x %04x" % (h1, h2)


def encode(new, sites):
    """Bytes for each site so that r12 == new."""
    out = []
    kind = sites[0][2]
    if kind == "arm":
        enc = arm_imm_encode(new)
        if enc is None:
            raise ValueError("slot %d not encodable as ARM immediate" % new)
        out.append(struct.pack("<I", sites[0][4] | 0x03A0C000 | enc))
        for s in sites[1:]:
            out.append(struct.pack("<I", s[4] | 0x038CC000))          # orr r12, r12, #0
    else:
        imm4, i, imm3, imm8 = (new >> 12) & 0xF, (new >> 11) & 1, (new >> 8) & 7, new & 0xFF
        h1 = 0xF240 | (i << 10) | imm4
        h2 = (imm3 << 12) | 0x0C00 | imm8
        out.append(struct.pack("<HH", h1, h2))
    return out


def process_image(buf, m, sect_base, label, table, stats, write):
    for sec in m.sections:
        if not sec.is_code or sec.size == 0 or sec.is_zerofill:
            continue
        base = sect_base + sec.offset
        code = bytes(buf[base:base + sec.size])
        hits, _n = native.scan_svc(code)
        for off, kind in hits:
            n, info = decode_site(code, off, kind)
            if n == -1:                       # mvn r12 -> Mach trap, never a BSD remap
                stats["mach"] = stats.get("mach", 0) + 1
                continue
            if n is None:
                stats["unrecognised"].append("%s+%#x: %s" % (label, sec.addr + off, info))
                continue
            if n == 0 or n > 0x2000:          # indirect, or r12 loaded for a non-syscall use
                stats["indirect"] += 1
                continue
            stats["seen"][n] = stats["seen"].get(n, 0) + 1
            if str(n) not in table:
                continue
            new = table[str(n)]["slot"]
            for (soff, size, _k, _role, _c), data in zip(info, encode(new, info)):
                assert len(data) == size
                if write:
                    buf[base + soff:base + soff + size] = data
            stats["patched"].append("%s+%#x: %d (%s) -> %d" % (
                label, sec.addr + off, n, table[str(n)]["name"], new))


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("input")
    ap.add_argument("output", nargs="?")
    ap.add_argument("--abi", default=os.path.join(HERE, "a6k_abi.json"))
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("-v", "--verbose", action="store_true")
    a = ap.parse_args()
    table = json.load(open(a.abi))["remap"]
    write = not a.dry_run
    if write and not a.output:
        ap.error("output path required unless --dry-run")

    if write:
        if os.path.abspath(a.output) != os.path.abspath(a.input):
            shutil.copyfile(a.input, a.output)
        f = open(a.output, "r+b")
        buf = mmap.mmap(f.fileno(), 0)
    else:
        f = open(a.input, "rb")
        buf = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_COPY)

    stats = {"seen": {}, "patched": [], "indirect": 0, "unrecognised": []}
    if is_dyld_cache(buf):
        cache = DyldCache(buf)
        for path, _addr, m in cache.images():
            if m.cputype == CPU_TYPE_ARM:
                process_image(buf, m, 0, os.path.basename(path), table, stats, write)
    elif is_macho(buf):
        for off, m in thin_slices(buf):
            if m.cputype == CPU_TYPE_ARM:
                process_image(buf, m, off, os.path.basename(a.input), table, stats, write)
    else:
        sys.exit("not a Mach-O or dyld cache: %s" % a.input)
    if write:
        buf.flush()

    print("syscall sites: %d direct, %d indirect (syscall(2), not fixable statically), "
          "%d Mach traps (left unchanged)"
          % (sum(stats["seen"].values()), stats["indirect"], stats.get("mach", 0)))
    print("%s %d sites" % ("patched" if write else "would patch", len(stats["patched"])))
    for line in stats["patched"] if a.verbose or a.dry_run else stats["patched"][:20]:
        print("  " + line)
    if stats["unrecognised"]:
        print("%d svc sites with unrecognised setup (check by hand):" % len(stats["unrecognised"]))
        for line in stats["unrecognised"][:20]:
            print("  " + line)
    high = sorted(n for n in stats["seen"] if n >= 500 and str(n) not in table)
    if high:
        print("WARNING: syscall numbers >= 500 without a mapping: %s" % high)


if __name__ == "__main__":
    main()

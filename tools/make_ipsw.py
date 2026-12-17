#!/usr/bin/env python3
"""
make_ipsw.py - assemble a custom iPod touch 5 IPSW carrying the iOS 10.3.4
armv7s userland on the patched iOS 9.3.5 kernel.

It never fabricates or redistributes Apple firmware: it reads the two IPSWs you
already have and writes a new IPSW on your disk. Pipeline:

  1. from the iPhone5 10.3.4 IPSW, take the rootfs dmg -> raw HFS+ image,
  2. in place (same-size, byte-exact) remap the iOS 10 syscalls in the
     dyld_shared_cache_armv7s so they reach the patched iOS 9 sysent
     (covers every system dylib, where all the syscall stubs live),
  3. re-wrap the patched raw image as an uncompressed UDIF dmg,
  4. take the iPod5 9.3.5 boot chain + device tree + our patched kernelcache,
  5. zip it all with a BuildManifest adapted for N78AP.

RESTORE NOTE: the kernelcache is unsigned, so this IPSW will NOT restore via
stock iTunes/Finder. It requires a tethered checkm8/pwned-DFU custom restore
(idevicerestore -e against a pwned iBSS/iBEC). See docs/PORTING_GUIDE.md.

  make_ipsw.py <iphone5.ipsw> <ipod5.ipsw> <kernelcache.patched> <out.ipsw> \
               [--work DIR] [--gpt-part N]
"""
import argparse
import json
import mmap
import os
import shutil
import sys
import zipfile

import dmg
import hfsplus
import syscall_remap
from dyldcache import DyldCache, is_dyld_cache

CACHE_PATH = "/System/Library/Caches/com.apple.dyld/dyld_shared_cache_armv7s"


def find_rootfs_dmg(ipsw):
    """Largest .dmg in the IPSW is the rootfs."""
    z = zipfile.ZipFile(ipsw)
    best = max((i for i in z.infolist() if i.filename.lower().endswith(".dmg")
                and not os.path.basename(i.filename).startswith("._")),
               key=lambda i: i.file_size)
    return z, best.filename


def gpt_hfs_offset(raw_path, forced=None):
    """Byte offset of the HFS+/HFSX partition in a GPT disk image."""
    import struct
    f = open(raw_path, "rb")
    f.seek(512)
    if f.read(8) != b"EFI PART":
        f.seek(1024)                       # bare volume, no partition map
        return 0
    f.seek(512)
    hdr = f.read(92)
    part_lba = struct.unpack_from("<Q", hdr, 72)[0]
    nparts = struct.unpack_from("<I", hdr, 80)[0]
    psize = struct.unpack_from("<I", hdr, 84)[0]
    f.seek(part_lba * 512)
    cands = []
    for i in range(nparts):
        e = f.read(psize)
        if e[:16] == b"\0" * 16:
            continue
        first = struct.unpack_from("<Q", e, 32)[0]
        off = first * 512
        f2 = open(raw_path, "rb")
        f2.seek(off + 1024)
        if f2.read(2) in (b"H+", b"HX"):
            cands.append(off)
    if forced is not None:
        return cands[forced]
    if not cands:
        sys.exit("no HFS+/HFSX partition found")
    return max(cands, key=lambda o: os.path.getsize(raw_path) - o)


def remap_cache_in_place(raw_path, part_off, abi):
    """Extract the shared cache, syscall-remap it, write it back into the raw
    whole-disk image at the file's own extents (same size)."""
    h = hfsplus.HFS(raw_path, part_off)
    ranges = h.raw_ranges(CACHE_PATH)                 # (disk_off, len) list
    total = sum(n for _, n in ranges)
    # pull the cache out (contiguous copy), remap, splice back
    tmp = raw_path + ".cache"
    with open(raw_path, "rb") as src, open(tmp, "wb") as dst:
        for off, n in ranges:
            src.seek(off)
            left = n
            while left:
                b = src.read(min(left, 1 << 20))
                dst.write(b)
                left -= len(b)
    table = json.load(open(abi))["remap"]
    f = open(tmp, "r+b")
    buf = mmap.mmap(f.fileno(), 0)
    stats = {"seen": {}, "patched": [], "indirect": 0, "unrecognised": [], "mach": 0}
    cache = DyldCache(buf)
    for p, _a, m in cache.images():
        if m.cputype == syscall_remap.CPU_TYPE_ARM:
            syscall_remap.process_image(buf, m, 0, os.path.basename(p),
                                        table, stats, True)
    buf.flush()
    buf.close()
    f.close()
    # splice back
    with open(tmp, "rb") as src, open(raw_path, "r+b") as dst:
        for off, n in ranges:
            dst.seek(off)
            left = n
            while left:
                b = src.read(min(left, 1 << 20))
                dst.write(b)
                left -= len(b)
    os.remove(tmp)
    return len(stats["patched"]), total


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("iphone5_ipsw")
    ap.add_argument("ipod5_ipsw")
    ap.add_argument("kernelcache_patched")
    ap.add_argument("out_ipsw")
    ap.add_argument("--work", default="ipsw_work")
    ap.add_argument("--gpt-part", type=int, default=None)
    ap.add_argument("--abi", default=os.path.join(os.path.dirname(__file__),
                                                  "a6k_abi.json"))
    a = ap.parse_args()
    os.makedirs(a.work, exist_ok=True)

    print("[1/5] extracting iPhone5 rootfs dmg ...")
    z, dmg_name = find_rootfs_dmg(a.iphone5_ipsw)
    dmg_in = os.path.join(a.work, "rootfs_in.dmg")
    with z.open(dmg_name) as s, open(dmg_in, "wb") as d:
        shutil.copyfileobj(s, d, 1 << 20)

    print("[2/5] decompressing dmg -> raw HFS+ image ...")
    raw = os.path.join(a.work, "rootfs.raw")
    dmg.to_raw(dmg_in, raw)
    part = gpt_hfs_offset(raw, a.gpt_part)
    print("      HFS+ partition at byte offset %d" % part)

    print("[3/5] remapping iOS 10 syscalls in the shared cache (in place) ...")
    nsites, csize = remap_cache_in_place(raw, part, a.abi)
    print("      remapped %d syscall sites in dyld_shared_cache_armv7s (%d MB)"
          % (nsites, csize // (1 << 20)))

    print("[4/5] re-wrapping raw image as UDIF dmg ...")
    dmg_out = os.path.join(a.work, "rootfs_out.dmg")
    dmg.wrap(raw, dmg_out)

    print("[5/5] assembling IPSW zip ...")
    # start from the iPod5 IPSW (correct N78 boot chain, device tree, manifest),
    # then swap in the 10.3.4 rootfs and our patched kernelcache.
    zin = zipfile.ZipFile(a.ipod5_ipsw)
    _zp, ipod_dmg = find_rootfs_dmg(a.ipod5_ipsw)
    kc_name = next((n for n in zin.namelist()
                    if os.path.basename(n).startswith("kernelcache")), None)
    with zipfile.ZipFile(a.out_ipsw, "w", zipfile.ZIP_DEFLATED) as zo:
        for item in zin.infolist():
            n = item.filename
            if n == ipod_dmg:
                zo.write(dmg_out, n)                       # 10.3.4 rootfs
            elif n == kc_name:
                zo.write(a.kernelcache_patched, n)         # patched kernelcache
            else:
                zo.writestr(item, zin.read(n))             # boot chain, DT, manifest
    print("\nwrote %s" % a.out_ipsw)
    print("Restore with a tethered pwned-DFU custom restore (idevicerestore -e);")
    print("a stock restore will reject the unsigned kernelcache. See the guide.")


if __name__ == "__main__":
    main()

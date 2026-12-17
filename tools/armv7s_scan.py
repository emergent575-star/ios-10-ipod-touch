#!/usr/bin/env python3
"""
armv7s_scan.py - find the instructions an Apple A5 (Cortex-A9) cannot execute
in iOS 10 (iPhone 5, armv7s) binaries: SDIV/UDIV and VFPv4/NEONv2 FMA.

Every hit will trap into the kernel shim's emulator at runtime, so the
report tells you how much emulation a library needs and where the hot spots
are (functions with divides inside loops are candidates for static
rewriting later).

Inputs: Mach-O files, directories (walked), or a dyld_shared_cache_armv7s.

    armv7s_scan.py rootfs/                       # summary per binary
    armv7s_scan.py dyld_shared_cache_armv7s --top 40 --json report.json

Method: linear Thumb-2 sweep of every code section, plus an ARM-mode sweep
of the functions the symbol table marks as ARM (no N_ARM_THUMB_DEF).
Linear sweep over data-in-code can produce a few false positives; they are
harmless for planning (the emulator only ever sees real instructions).
"""
import argparse
import bisect
import json
import mmap
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import native  # noqa: E402
from dyldcache import DyldCache, is_dyld_cache  # noqa: E402
from machoparse import CPU_TYPE_ARM, is_macho, thin_slices  # noqa: E402


def function_map(m, data):
    """Sorted [(addr, name, is_thumb)] from the symbol table (best effort)."""
    funcs = []
    try:
        for name, val, ntype, nsect in m.symbols():
            if nsect == 0 or (ntype & 0xE0) or not name:
                continue
            funcs.append((val & ~1, name, bool(val & 1)))
    except Exception:  # noqa: BLE001  (truncated symtab in odd files)
        pass
    funcs.sort()
    return funcs


def scan_image(m, data, sect_base, label):
    """Scan one armv7 Mach-O image. sect_base is added to section offsets
    (0 for dyld cache images and thin files, the slice offset for fat)."""
    res = {"image": label, "arch": m.arch_name, "div": 0, "vfp_fma": 0, "neon_fma": 0,
           "arm_mode": 0, "functions": {}}
    funcs = function_map(m, data)
    addrs = [f[0] for f in funcs]
    arm_ranges = []
    for i, (a, _n, thumb) in enumerate(funcs):
        if not thumb:
            end = funcs[i + 1][0] if i + 1 < len(funcs) else a + 0x1000
            arm_ranges.append((a, end))

    def owner(addr):
        i = bisect.bisect_right(addrs, addr) - 1
        return funcs[i][1] if i >= 0 else "?"

    for sec in m.sections:
        if not sec.is_code or sec.size == 0 or sec.is_zerofill:
            continue
        off = sect_base + sec.offset
        buf = data[off:off + sec.size]
        hits, _n = native.scan_thumb(buf)
        for o, c in hits:
            addr = sec.addr + o
            if any(a <= addr < e for a, e in arm_ranges):
                continue          # inside an ARM-mode function: handled below
            res[native.CLASS_NAMES[c]] += 1
            fn = owner(addr)
            res["functions"][fn] = res["functions"].get(fn, 0) + 1
        for a, e in arm_ranges:
            if e <= sec.addr or a >= sec.addr + sec.size:
                continue
            lo = max(a, sec.addr) - sec.addr
            hi = min(e, sec.addr + sec.size) - sec.addr
            ahits, _ = native.scan_arm(buf[lo:hi])
            for o, c in ahits:
                res[native.CLASS_NAMES[c]] += 1
                res["arm_mode"] += 1
                fn = owner(sec.addr + lo + o)
                res["functions"][fn] = res["functions"].get(fn, 0) + 1
    res["total"] = res["div"] + res["vfp_fma"] + res["neon_fma"]
    return res


def scan_path(path, results, quiet):
    with open(path, "rb") as f:
        try:
            data = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
        except ValueError:
            return
    if is_dyld_cache(data):
        cache = DyldCache(data)
        if not quiet:
            print("dyld cache %s (%s), %d images" % (path, cache.arch, cache.images_count),
                  file=sys.stderr)
        for ipath, _addr, m in cache.images():
            if m.cputype == CPU_TYPE_ARM:
                results.append(scan_image(m, data, 0, ipath))
        return
    if not is_macho(data):
        return
    for off, m in thin_slices(data):
        if m.cputype != CPU_TYPE_ARM:
            continue
        results.append(scan_image(m, data, off, "%s [%s]" % (path, m.arch_name)))


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("paths", nargs="+")
    ap.add_argument("--top", type=int, default=25, help="show N images / functions")
    ap.add_argument("--json", help="write full report here")
    ap.add_argument("-q", "--quiet", action="store_true")
    a = ap.parse_args()

    results = []
    for p in a.paths:
        if os.path.isdir(p):
            for root, _dirs, files in os.walk(p):
                for fn in files:
                    fp = os.path.join(root, fn)
                    if os.path.isfile(fp) and not os.path.islink(fp):
                        try:
                            scan_path(fp, results, a.quiet)
                        except (OSError, ValueError, IndexError) as e:
                            if not a.quiet:
                                print("skip %s: %s" % (fp, e), file=sys.stderr)
        else:
            scan_path(p, results, a.quiet)

    tot = {k: sum(r[k] for r in results) for k in ("div", "vfp_fma", "neon_fma", "total")}
    armv7s = sum(1 for r in results if r["arch"] == "armv7s")
    print("scanned %d armv7 images (%d armv7s): %d trapping instructions "
          "(div %d, vfp fma %d, neon fma %d)" % (len(results), armv7s, tot["total"],
                                                tot["div"], tot["vfp_fma"], tot["neon_fma"]))
    affected = sorted((r for r in results if r["total"]), key=lambda r: -r["total"])
    print("%d images contain armv7s-only instructions" % len(affected))
    for r in affected[:a.top]:
        print("  %6d  div=%-5d vfma=%-5d nfma=%-4d %s" % (r["total"], r["div"], r["vfp_fma"],
                                                       r["neon_fma"], r["image"]))
    funcs = []
    for r in results:
        for fn, n in r["functions"].items():
            funcs.append((n, fn, r["image"]))
    funcs.sort(reverse=True)
    if funcs:
        print("top functions by static count:")
        for n, fn, img in funcs[:a.top]:
            print("  %5d  %s  (%s)" % (n, fn, os.path.basename(img)))
    if a.json:
        with open(a.json, "w") as f:
            json.dump({"totals": tot, "images": results}, f, indent=1)


if __name__ == "__main__":
    main()

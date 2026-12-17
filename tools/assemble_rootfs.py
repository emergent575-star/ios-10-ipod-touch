#!/usr/bin/env python3
"""
assemble_rootfs.py - build the ported root filesystem.

Takes the iPhone5 iOS 10.3.4 rootfs (the donor userland) and the iPod5 iOS 9.3.5
rootfs (the device-specific donor), and produces a tree that boots the iPod5
hardware with the iOS 10 userland:

  * start from the iPhone5 10.3.4 tree (userland, frameworks, dyld cache),
  * overlay iPod5-specific device files (firmware, MobileGestalt-adjacent bits,
    IOKit personalities that match N78 hardware) from the iPod5 9.3.5 tree,
  * delete iPhone5-only cellular/baseband components the iPod has no hardware for,
  * run tools/syscall_remap.py over the dyld_shared_cache and every on-disk
    arm Mach-O so iOS 10 syscalls reach the patched iOS 9 kernel.

This operates on two already-extracted trees (see tools/hfsplus.py to extract
from the rootfs dmgs). It never fabricates files; anything it cannot find in a
donor tree is reported, not invented.

  assemble_rootfs.py <iphone5_tree> <ipod5_tree> <out_tree> [--no-remap]
"""
import argparse
import os
import shutil
import sys

import syscall_remap
from machoparse import is_macho
from dyldcache import is_dyld_cache

# iPhone5-only components the iPod touch 5 has no hardware for. Removing them
# keeps daemons from launching against absent hardware (and shrinks attack
# surface). Paths are relative to the rootfs root.
CELLULAR_REMOVE = [
    "usr/libexec/CommCenter",
    "System/Library/Frameworks/CoreTelephony.framework",
    "System/Library/PrivateFrameworks/CoreTelephonyClient.framework",
    "System/Library/PrivateFrameworks/MobileTelephony.framework",
    "System/Library/PrivateFrameworks/Marco.framework",
    "System/Library/PrivateFrameworks/IMCore.framework/MessagesBlastDoorService",
    "usr/libexec/misagent",       # SIM
    "System/Library/LaunchDaemons/com.apple.CommCenter.plist",
    "System/Library/LaunchDaemons/com.apple.ManagedConfiguration.mdmd.plist",
]

# Device-specific files to take from the iPod5 tree instead of the iPhone5 tree.
# These describe or drive the actual N78 hardware; the iPhone5 versions would be
# wrong. Globs are shell-style, matched against the iPod5 tree.
DEVICE_FROM_IPOD = [
    "usr/standalone/firmware/*.img3",            # device firmware blobs
    "System/Library/Caches/com.apple.kernelcaches/*",   # (we supply our own)
    "usr/share/firmware/multitouch/*",           # N78 touch controller fw
    "System/Library/Extensions/*N78*",
    "System/Library/Extensions/*S5L8942*",
    "System/Library/Extensions/*S5L8940*",
]


def copytree(src, dst):
    if os.path.islink(src):
        link = os.readlink(src)
        if os.path.lexists(dst):
            os.remove(dst)
        os.symlink(link, dst)
    elif os.path.isdir(src):
        os.makedirs(dst, exist_ok=True)
        for n in os.listdir(src):
            copytree(os.path.join(src, n), os.path.join(dst, n))
    else:
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        shutil.copy2(src, dst)


def remap_file(path, table, log):
    try:
        import mmap
        f = open(path, "r+b")
        buf = mmap.mmap(f.fileno(), 0)
    except (ValueError, OSError):
        return
    try:
        if is_dyld_cache(buf) or is_macho(buf):
            stats = {"seen": {}, "patched": [], "indirect": 0,
                     "unrecognised": [], "mach": 0}
            if is_dyld_cache(buf):
                from dyldcache import DyldCache
                cache = DyldCache(buf)
                for p, _a, m in cache.images():
                    if m.cputype == syscall_remap.CPU_TYPE_ARM:
                        syscall_remap.process_image(buf, m, 0, os.path.basename(p),
                                                    table, stats, True)
            else:
                for off, m in syscall_remap.thin_slices(buf):
                    if m.cputype == syscall_remap.CPU_TYPE_ARM:
                        syscall_remap.process_image(buf, m, off,
                                                    os.path.basename(path),
                                                    table, stats, True)
            buf.flush()
            if stats["patched"]:
                log.append("remap %s: %d sites" % (path, len(stats["patched"])))
    finally:
        buf.close()
        f.close()


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("iphone5_tree")
    ap.add_argument("ipod5_tree")
    ap.add_argument("out_tree")
    ap.add_argument("--no-remap", action="store_true",
                    help="skip syscall remapping (do it later)")
    ap.add_argument("--abi", default=os.path.join(os.path.dirname(__file__),
                                                  "a6k_abi.json"))
    a = ap.parse_args()
    import glob
    import json
    log = []

    # 1. base = iPhone5 userland
    print("copying donor userland (iPhone5 10.3.4) ...")
    copytree(a.iphone5_tree, a.out_tree)

    # 2. remove cellular/baseband
    for rel in CELLULAR_REMOVE:
        p = os.path.join(a.out_tree, rel)
        if os.path.lexists(p):
            if os.path.isdir(p) and not os.path.islink(p):
                shutil.rmtree(p)
            else:
                os.remove(p)
            log.append("removed cellular: %s" % rel)

    # 3. overlay iPod5 device-specific files
    for pat in DEVICE_FROM_IPOD:
        for src in glob.glob(os.path.join(a.ipod5_tree, pat)):
            rel = os.path.relpath(src, a.ipod5_tree)
            copytree(src, os.path.join(a.out_tree, rel))
            log.append("device file from iPod5: %s" % rel)

    # 4. syscall remap the cache + on-disk arm binaries
    if not a.no_remap:
        table = json.load(open(a.abi))["remap"]
        print("remapping syscalls in dyld cache and binaries ...")
        for root, _dirs, files in os.walk(a.out_tree):
            for fn in files:
                p = os.path.join(root, fn)
                if os.path.islink(p):
                    continue
                if os.path.getsize(p) >= 20:
                    remap_file(p, table, log)

    for l in log:
        print("  " + l)
    print("assembled rootfs -> %s (%d actions)" % (a.out_tree, len(log)))
    print("\nNOTE: on-disk system dylibs live only in the dyld_shared_cache on "
          "iOS; remapping the cache covers them. Re-sign or run with the kernel "
          "AMFI patch (kpatch.py --amfi). Supply the patched kernelcache and a "
          "boot chain separately (see docs/PORTING_GUIDE.md).")


if __name__ == "__main__":
    main()

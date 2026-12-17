# iOS 10.3.x (iPhone 5) → iPod touch 5

An unofficial, hobbyist port: run the **iPhone 5 iOS 10.3.4 armv7s userland** on
an **iPod touch 5** (iPod5,1 / N78AP, Apple A5 / Cortex-A9, **armv7**).

The A6 iOS 10 kernel can't drive A5 hardware, and the A5 can't run armv7s
binaries directly. So this keeps the **A5 iOS 9.3.5 kernel** and bends it to host
the **iOS 10 userland**: a kernel instruction-emulator supplies the armv7s
instructions the A5 lacks (integer divide, FMA), and a syscall bridge maps iOS
10's new syscalls onto the iOS 9 table.

See **[docs/PORTING_GUIDE.md](docs/PORTING_GUIDE.md)** for the full story and
**[docs/KERNEL_PATCHES.md](docs/KERNEL_PATCHES.md)** for the kernel patches.

> No device was involved in building this. The CPU and syscall bridges are
> implemented and validated **in emulation against the real firmware**; boot and
> on-device behaviour are unverified. Expect rough edges.

## Layout

```
emu/     armv7s→armv7 instruction emulator (SDIV/UDIV, VFMA/VFMS/VFNMA/VFNMS,
         NEON FMA) + a pure-integer, correctly-rounded soft-FMA
kernel/  a6kshim.*  in-kernel shim (undef hook + iOS 10 syscalls), build.sh,
         n78_9.3.5_offsets.json (verified patch anchors)
tools/   kpatch.py        patch the iOS 9.3.5 n78 kernel
         syscall_remap.py rewrite iOS 10 syscall stubs  (+ a6k_abi.json)
         armv7s_scan.py   census of trapping instructions
         assemble_rootfs.py  build the ported rootfs
         img3 / dmg / hfsplus / dyldcache / macho / prelink / devicetree readers
tests/   soft-FMA (10M cases), ulock host stress, Unicorn differential vs A15,
         compiled-blob Unicorn integration
docs/    PORTING_GUIDE.md, KERNEL_PATCHES.md, cache census
```

## What's verified

| Piece | Evidence |
|---|---|
| Instruction emulator | 0 mismatches vs native Cortex-A15 over 216 286 result words; soft-FMA 10M+ cases, 0 failures |
| ulock (os_unfair_lock) | 32-thread stress, 0 failures, TSan clean |
| Kernel patcher | 12/12 verify checks; `sleh_undef`/sysent/grade_binary confirmed by disassembly; GPR + VFP struct layouts matched against the live kernel |
| Syscall bridge | all 22 real stubs in the iOS 10.3.4 `dyld_shared_cache_armv7s` rewritten correctly; idempotent, byte-exact |

## Quick start

```bash
kernel/build.sh kernel/out                                   # build the shim
tools/kpatch.py patch  kernel.n78.macho kernel/out  kernel.patched
tools/kpatch.py verify kernel.patched  kernel/out
tools/assemble_rootfs.py  iphone5_tree  ipod5_tree  out_tree
```

Then repack the kernelcache as unsigned IMG3 and load it with an A5 boot chain
(checkm8 / kloader) — see the porting guide. This repo does not ship exploits.

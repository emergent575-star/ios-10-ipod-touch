# Porting iOS 10.3.x (iPhone 5) to the iPod touch 5 — guide

An unofficial, hobbyist bring-up. The goal is to run the **iPhone 5 iOS 10.3.4
armv7s userland** on an **iPod touch 5 (iPod5,1 / N78AP, Apple A5 / Cortex-A9,
armv7)**. This is not a product; expect rough edges.

## Why this shape of port

| | iPod touch 5 | iPhone 5 |
|---|---|---|
| SoC | A5 (S5L8942) | A6 (S5L8950) |
| Core | Cortex-A9, **armv7** | Swift, **armv7s** |
| Missing on A5 | SDIV/UDIV, VFPv4 FMA, NEON FMA | — |

The A6 iOS 10 **kernel** cannot drive A5 hardware (different PMGR, L2/PL310,
clocks). The A5 iOS 9.3.5 **kernel** can — and the only thing stopping it from
running the iOS 10 userland is a handful of armv7s instructions and a dozen new
syscalls. So we keep the **A5 iOS 9.3.5 kernel** and bend it to host the
**armv7s iOS 10 userland**. The pieces:

```
            iPhone5 10.3.4 userland (armv7s)         iPod5 9.3.5 kernel (patched)
          ┌──────────────────────────────┐        ┌───────────────────────────┐
  dyld ───│ dyld_shared_cache_armv7s      │        │ grade_binary: accept v7s  │
          │ /usr/lib/dyld (armv7s)        │ ─────► │ sleh_undef: emulate SDIV/ │
          │ launchd, SpringBoard, ...     │ svc    │   UDIV/VFMA/VFMS/NEON FMA  │
          │ libsystem_kernel syscalls     │ ─────► │ sysent: iOS10 syscalls    │
          └──────────────────────────────┘        └───────────────────────────┘
```

## Components in this repo

| Path | What |
|---|---|
| `emu/` | armv7s→armv7 instruction emulator (SDIV/UDIV, VFMA/VFMS/VFNMA/VFNMS, NEON FMA), pure-integer correctly-rounded soft-FMA |
| `kernel/a6kshim.*` | the in-kernel shim: undef hook + iOS 10 syscalls (ulock, getentropy, payload kills, renameatx_np) |
| `tools/kpatch.py` | kernel patchfinder/patcher (see `docs/KERNEL_PATCHES.md`) |
| `tools/syscall_remap.py` + `a6k_abi.json` | rewrite iOS 10 syscall stubs for the iOS 9 sysent |
| `tools/armv7s_scan.py` | census of trapping instructions |
| `tools/dmg.py`, `hfsplus.py`, `img3.py`, `dyldcache.py`, `machoparse.py`, `prelink.py`, `devicetree.py` | firmware/filesystem readers |
| `tools/assemble_rootfs.py` | build the ported root filesystem |

## Build & apply

```bash
# 1. build the emulator shim blob (position-independent, ~8.7 KB)
kernel/build.sh kernel/out

# 2. decrypt + decompress the iPod5 9.3.5 kernelcache (keys from the wiki)
tools/img3.py decrypt --iv <IV> --key <KEY> kernelcache.release.n78 kc.lzss
#   (kpatch expects the Mach-O; img3.py unwraps complzss automatically)

# 3. patch the kernel
tools/kpatch.py patch  kernel.n78.macho kernel/out  kernel.patched
tools/kpatch.py verify kernel.patched  kernel/out

# 4. extract both rootfs trees (from the IPSW dmgs) and assemble
tools/dmg.py raw  iPhone5_rootfs.dmg  iphone5.raw
#   find the HFSX partition offset in the GPT, then:
tools/hfsplus.py ... (extract the tree, or mount read-only)
tools/assemble_rootfs.py  iphone5_tree  ipod5_tree  out_tree

# 5. repack kernelcache as an unsigned IMG3 and build a boot chain (below)
tools/img3.py pack ...

# OR, instead of 4-5, build a custom IPSW from your own firmware in one step:
tools/make_ipsw.py  iPhone5_10.3.4.ipsw  iPod5_9.3.5.ipsw \
                    kernelcache.patched  iPod5_10.3.4_custom.ipsw
#   -> extracts the 10.3.4 rootfs, syscall-remaps the shared cache in place,
#      re-wraps it, and zips it with the N78 boot chain + patched kernelcache.
#      The IPSW is written on YOUR disk from firmware YOU supply; it is never
#      redistributed. It needs a tethered pwned-DFU custom restore (below).
```

## The emulation, and the one number that matters

armv7s adds instructions the A5 lacks. A census of the real iOS 10.3.4
`dyld_shared_cache_armv7s` (`tools/armv7s_scan.py`, saved in
`docs/cache_census_10.3.4_armv7s.json`):

```
1120 images, all armv7s
21 743 trapping instructions:  21 156 SDIV/UDIV,  315 VFP FMA,  272 NEON FMA
362 / 1120 images contain armv7s-only instructions
```

**Correctness** is solved: every trapping instruction is emulated in
`sleh_undef` and the emulator matches a native Cortex-A15 bit-for-bit over
216 286 result words (`tests/run_unicorn_diff.py`), including all IEEE rounding
and NaN cases for FMA (`tests/test_softfma.c`, 10M+ cases).

**Performance is the real risk.** The 21 156 divides are not spread evenly —
they cluster in hot media/graphics math: vImage, ImageIO, ModelIO,
CoreGraphics, `libAudioDSP`, `libGLProgrammability`, LAPACK. Each executed
divide becomes an undefined-instruction trap into the kernel (order ~10³
cycles) instead of one instruction. For a per-pixel or per-sample loop that is
a large slowdown. Expect:

* UI, launchd, daemons, most apps: fine (divide is occasional).
* Camera/JPEG decode, Core Graphics-heavy drawing, audio DSP, 3D: sluggish.

Mitigations, in order of effort:
1. Accept it (hobby port). It is functional, just slow in media paths.
2. Raise `sleh_undef` emulation to a fast path (skip the full exception
   build-out for the SDIV/UDIV case).
3. Static rewrite: the divide can't be replaced inline (one instruction, no
   room for a libcall), but the hottest compiler-emitted divide helpers could
   be detoured. Diminishing returns.

FMA (587 total) is rare and stays trap-emulated.

## Syscall bridge

iOS 10 added syscalls that iOS 9 dispatches to `_invalid` → **SIGSYS**.
`tools/syscall_remap.py` + `a6k_abi.json` rewrite the userland stubs; `kpatch.py`
installs the kernel handlers. Validated against the real cache: all 22 stubs
(5 with real handlers, 17 reserved/necp/kdebug → `nosys`/ENOSYS) are found and
rewritten, 54 Mach-trap stubs are correctly left alone, nothing is missed.

`ulock_wait`/`ulock_wake` are **mandatory** — `os_unfair_lock` aborts on ENOSYS.
`renameatx_np` chains to `rename`/`renameat` (flags 0) or returns ENOTSUP.

## Boot chain

The patched kernelcache is **unsigned**, so it needs a boot chain that will load
it on an A5:

* **A5 is checkm8-able** (`SecureROM` `0x8942` BootROM is vulnerable). The
  practical route is a **checkm8 + checkra1n-style** pwned boot: pwned iBSS/iBEC
  that disable image signature checks, then boot the patched kernelcache.
* Alternatively **kloader** (in-OS kexec) from a stock-booted iOS 9.3.5 to
  jump into the patched kernelcache — easiest to iterate, no re-flash.
* Device tree, iBSS, iBEC, ramdisk keys for 13G36 N78 are in the IMG3s; decrypt
  with `tools/img3.py`.

Sketch (kloader iteration loop):
1. jailbreak/boot stock 9.3.5 (Phoenix/p0sixspwn-class on 32-bit).
2. place `kernel.patched` + assembled rootfs; point `fstab` at it.
3. `kloader kernel.patched` → jump into the patched kernel.

This repo stops at producing the patched kernelcache and rootfs; it does not
ship exploits. Use an existing A5 jailbreak/boot tool to load them.

## Known risks / on-device validation (highest first)

1. **VFP write-back** after `sleh_undef` on real A5 — emulator + register
   layouts are proven against the kernel, but the hardware VFP restore is the
   one thing only a device confirms. See `docs/KERNEL_PATCHES.md` §6.
2. **Performance** of divide-heavy media code (above).
3. **IOKit user-client ABI drift** — iOS 10 daemons (backboardd, SpringBoard)
   talk to iOS 9 kernel drivers (IOMobileFramebuffer, IOSurface, GPU). Mismatched
   user-client selectors/struct sizes can hang or panic. This is the most likely
   place a boot stalls. Expect to shim or downgrade individual frameworks.
4. **Sandbox profiles** — iOS 10 `sandboxd`/profile format vs iOS 9 `AppleMatch`/
   `Sandbox.kext`. May need the iOS 9 sandbox kext with iOS 10 profiles disabled,
   or `cs_enforcement`/sandbox relaxation (`kpatch.py --amfi`).
5. **GPU/GL** — SGX543 driver (`IMGSGX543GLDriver`) is iOS-9-built; iOS 10
   OpenGLES/Metal-less stack may not bind. Graphics is high-risk.
6. `RENAME_SWAP`/`RENAME_EXCL` → ENOTSUP for callers that assume them.
7. New Mach traps (11, 43, 70, 72, 95) are `kern_invalid` on iOS 9 — they return
   an error (not a signal), so callers degrade rather than crash.

## Status

Correctness of the CPU bridge and syscall bridge is implemented and validated in
emulation against real firmware. Boot and on-device behaviour are unverified —
no device was involved in building this.

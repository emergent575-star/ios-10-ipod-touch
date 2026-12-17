# Kernel patches — iPod touch 5 (N78AP) iOS 9.3.5 → armv7s userland host

`tools/kpatch.py` turns the **decrypted** iPod5,1 iOS 9.3.5 (13G36) kernel into
a host that can execute the iPhone 5 iOS 10.3.x **armv7s** userland. Every
anchor is re-derived by a patchfinder at run time; `kernel/n78_9.3.5_offsets.json`
is only a cross-check and the tool aborts if a finder disagrees with it.

The iPod touch 5 is an Apple A5 (Cortex-A9, **armv7**, VFPv3-D32, no NEON-VFMA,
no integer divide). The iPhone 5 is an A6 (Swift, **armv7s**). The A6 iOS 10
kernel cannot drive A5 hardware, so we keep the **A5 iOS 9.3.5 kernel** and make
it run the **armv7s iOS 10 userland** — the one direction that is tractable,
because the only CPU gap is a handful of instructions we emulate.

## Address map (13G36 n78 kernelcache, decrypted + LZSS-expanded)

| Thing | VA | How found |
|---|---|---|
| `__TEXT` | `0x80001000` (sz `0x3e5000`) | load command |
| `sysent` | `0x803ea654`, 12-byte entries, 500 | early-syscall `narg` fingerprint |
| `grade_binary` tbb table | `0x80303410` | `tbb [pc,r0]` before cpusubtype `cmp` cluster {9,10,11,12} |
| `sleh_undef` | `0x800cc40c` | xref of `"undefined kernel instruction"` |
| `flushNonloadedKexts` | `0x80311f28` | xref of `"Flushing nonloaded kexts"` |
| cave `__text` (AppleEmbeddedCompass) | `0x8113eef0` (sz `0x3830`) | prelink info |
| cave state (`__common`) | `0x81144d00` (sz `0x98`) | prelink info |
| compass `kmod_info` | `0x81144c54` (start@+160, stop@+164) | prelink info |

`sysent` entry here is **12 bytes** — `{ void *sy_call; int32 sy_return_type;
int16 sy_narg; uint16 sy_arg_bytes }`. This build has no `sy_arg_munge32` field
(arm32, no U32 munging), confirmed by the fingerprint matching at stride 12 and
not 16.

## The patches

### 1–3. Code cave + symbol table + state
The 8.6 KB position-independent shim (`kernel/a6kshim.bin`, built by
`kernel/build.sh` as ELF/ROPI, no `.data`/`.bss`) is copied into the `__text`
of **`com.apple.driver.AppleEmbeddedCompass`**. That kext matches only
`compass,akm*` I²C devices; the N78 device tree has **no compass node**
(`tools/devicetree.py` on the decrypted DeviceTree confirms), so the driver
never matches hardware and its code is dead weight — ideal to repurpose.

The shim's `a6k_ksyms` table (25 pointer-sized fields, filled by the patcher) is
written in place: KPI function pointers from the kernel symbol table, the RW
`state` pointer into the compass `__common`, and the three `orig_rename*` chain
pointers read out of `sysent` **before** slot 488 is overwritten.
`disable_preemption`/`enable_preemption` are not exported by this kernel, so
they are left NULL; the shim treats NULL as "don't toggle preemption" (the
ulock copyin then runs with preemption enabled — harmless, it just means a
non-resident futex page faults in instead of returning EFAULT-and-retry).
`psignal` is likewise unexported, so the shim calls `proc_signal(pid, sig)`.

### 4. `sysent` — iOS 10 syscalls (`tools/a6k_abi.json`)
iOS 10 added syscalls that iOS 9 dispatches to `_invalid` (entry 63), which
raises **SIGSYS**. We install shim handlers in slots that are `_invalid` in
every build config of this kernel (old AppleTalk range):

| iOS10 # | name | iOS9 slot | handler |
|---|---|---|---|
| 515 | `ulock_wait` | 206 | `a6k_sys_ulock_wait` |
| 516 | `ulock_wake` | 207 | `a6k_sys_ulock_wake` |
| 500 | `getentropy` | 208 | `a6k_sys_getentropy` |
| 520 | `terminate_with_payload` | 209 | `a6k_sys_terminate_with_payload` |
| 521 | `abort_with_payload` | 210 | `a6k_sys_abort_with_payload` |
| 488 | `renameatx_np` | 488 (was `rename_ext`) | `a6k_sys_renameatx_np` |

`ulock` is **mandatory**: iOS 10 `os_unfair_lock` (libplatform) aborts the
process if `ulock_wait` returns `ENOSYS`. `renameatx_np` with `flags==0` chains
to the original `renameat`/`rename`; non-zero flags (`RENAME_SWAP`/`EXCL`)
return `ENOTSUP`.

`necp_open`(501), `necp_client_action`(502), `fclonefileat`(517),
`fs_snapshot`(518) and `kdebug_typefilter`(177) are **not** given kernel
handlers — `tools/syscall_remap.py` rewrites their libsystem stubs to call
`nosys` (slot 8), which returns `ENOSYS` (78) cleanly instead of raising SIGSYS.
Entry 8 is `movs r0,#0x4e; bx lr`; entry 63 psignals SIGSYS first — verified by
disassembly, which is why 8 (not 63) is the graceful target.

### 5. `grade_binary` — accept armv7s on an armv7 host
`grade_binary` reads the host cpusubtype, subtracts 5, and `tbb`-dispatches to a
per-host block that grades the binary's subtype. Host V7 (9, idx 4) and V7F (10,
idx 5 — the A5/Cortex-A9) reject binary subtype V7S (11). We set `tbb[4]` and
`tbb[5]` to the byte of the **V7S host block** (idx 6, `0x40`), so both grade
armv7s binaries as runnable. This is correct **because** the undef emulator
(below) supplies the armv7s-only instructions the A5 lacks.

dyld needs no cpusubtype patch: `/usr/lib/dyld` from the iPhone 5 is itself an
armv7s binary and selects the `dyld_shared_cache_armv7s` by its own compiled-in
arch. It only needs the kernel to *grade it runnable*, which this patch does.

### 6. `sleh_undef` — the armv7s instruction emulator hook
armv7s adds SDIV/UDIV, VFPv4 `VFMA/VFMS/VFNMA/VFNMS` and NEON `VFMA/VFMS`, none
present on Cortex-A9. Executing one traps to `sleh_undef(arm_saved_state *state,
arm_vfpsaved_state *vfp_ss)` (r0, r1). We displace the first **8 bytes** of
`sleh_undef` (`push {r4-r7,lr}; add r7,sp,#0xc; push.w {r8,sl,fp}` — all
position-independent) with `ldr.w pc,[pc,#0]; .long tramp|1`, and fill the shim's
trampoline:

```
a6k_undef_tramp:  push {r0-r3,r12,lr}      ; r0=state, r1=vfp_ss preserved
                  bl   a6k_undef_hook      ; emulate; 1 if handled
                  cmp  r0,#0
                  pop  {r0-r3,r12,lr}
                  it   ne
                  bxne lr                  ; handled -> return to fleh_undef
a6k_undef_displaced:  <original 8 bytes>   ; not handled -> run prologue ...
                  ldr.w pc,[pc,#0]
a6k_undef_resume: .long sleh_undef+8 | 1   ; ... and resume sleh_undef
```

Layout verified against the live kernel:
* `state` offsets: `pc` at `+0x3c` (`r[15]`), `cpsr` at `+0x40` — matches
  `a6emu_gpr_t { r[16]; cpsr }`.
* `vfp_ss` offsets: `s0..s63` at `+0x00` (256 B), `fpscr` at `+0x100` — matches
  `a6emu_vfp_t { s[64]; fpscr }`. Proven by `sleh_undef` computing
  `r2 = vfp_ss + 0x100` as the FPSCR pointer for its own `vfp_emulate`.

Because `sleh_undef`'s *own* VFP emulation writes results back into `vfp_ss` and
the kernel's return path honours them, our hook writing `vfp_ss` and returning
the same way is honoured identically — so emulated `VFMA` results reach the
user's registers. The emulator (`emu/`) is validated against a native
Cortex-A15 in Unicorn: 216 286 result words, 136 168 traps, **0 mismatches**.

### 7. Keeping the cave mapped
Prelinked kexts that never load are freed after boot by
`_OSKextConsiderUnloads → flushNonloadedKexts(true)` (`osdata_phys_free →
ml_static_mfree`). Compass never loads, so its `__text` (our cave) would be
reclaimed. We patch `flushNonloadedKexts` entry to `bx lr`, so no nonloaded
prelinked kext is ever flushed and the cave stays resident. Cost: a few MB of
unused kext text kept in RAM — acceptable. (The early `flushNonloadedKexts(false)`
call becomes a no-op too; it only prunes bookkeeping, lookups still work.)

### 8. Compass neutralization (defensive)
`kmod_info->start/stop` are repointed to the shim's `a6k_kmod_start/stop`
(return 0), and the kext's `__mod_init_func`/`__mod_term_func` are zeroed, so if
anything ever did load it, no overwritten C++ constructor would run.

### 9. (optional, `--amfi`) codesign relaxation
`cs_enforcement` → `movs r0,#0; bx lr`. Needed only if running unsigned or
re-signed userland binaries; a properly re-signed rootfs does not need it.

## On-device validation checklist (highest risk first)
1. **VFP write-back** on the real A5 — the emulator and layouts are proven, but
   the kernel's exact VFP restore after `sleh_undef` is the one thing only
   hardware can confirm. If `VFMA`-heavy code misbehaves, force a VFP reload in
   `a6k_undef_hook` before returning handled.
2. IOKit user-client ABI drift between iOS 9 kernel and iOS 10 userland daemons.
3. Sandbox profile format (iOS 10 profiles vs iOS 9 `sandboxd`).
4. GL/IOMobileFramebuffer driver vs iOS 10 `SpringBoard`/backboardd.
5. `RENAME_SWAP`/`RENAME_EXCL` returning `ENOTSUP` to apps that rely on them.

## Reproduce
```bash
kernel/build.sh kernel/out                       # build the shim blob
tools/kpatch.py patch  kernel.n78.macho kernel/out  kernel.patched
tools/kpatch.py verify kernel.patched  kernel/out
```

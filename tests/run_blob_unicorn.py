#!/usr/bin/env python3
"""
Integration test of the *compiled* kernel shim blob (kernel/out/a6kshim.bin)
on an emulated Cortex-A9:

  * the blob is loaded at an arbitrary address (it is position independent)
  * a6k_ksyms is filled like the patcher would, copyin() is a stub address
    intercepted from Python, a6k_state points at RW memory
  * a6k_undef_tramp is called exactly like sleh_undef(regs, vfp) would be:
      - for an armv7s instruction: must return to LR with the saved state
        updated (result register, PC + 4) -- emulated in "kernel" context
      - for any other undefined instruction: must fall through the displaced
        prologue slot and jump to a6k_undef_resume with r0/r1/lr intact
  * r9 is poisoned before the call and checked after (Apple ABI hygiene is
    the caller's job, but the blob must not depend on it either way)

usage: run_blob_unicorn.py <dir containing a6kshim.bin + a6kshim.json>
"""
import json
import os
import struct
import sys

from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM, UC_HOOK_CODE
from unicorn import arm_const as A

BLOB = 0x80123000          # odd-looking kernel address on purpose
STATE = 0x80800000
KSTACK = 0x80900000
SAVED = 0x80A00000         # struct arm_saved_state
VFPS = 0x80A01000          # struct arm_vfpsaved_state
USER_PC = 0x00040000       # "user" code with the faulting instruction
COPYIN_STUB = 0x80B00000
RET_SLEH = 0x80C00000      # where sleh_undef's caller would continue
RESUME = 0x80D00000        # "rest of original sleh_undef"


def main():
    d = sys.argv[1] if len(sys.argv) > 1 else "kernel/out"
    blob = open(os.path.join(d, "a6kshim.bin"), "rb").read()
    man = json.load(open(os.path.join(d, "a6kshim.json")))
    sym = man["symbols"]

    uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
    uc.ctl_set_cpu_model(A.UC_CPU_ARM_CORTEX_A9)
    for base in (BLOB & ~0xFFF, STATE, KSTACK - 0x10000, SAVED, USER_PC,
                 COPYIN_STUB, RET_SLEH, RESUME):
        uc.mem_map(base, 0x20000)
    img = bytearray(blob)

    # --- patcher's job: fill ksyms (field order from a6kshim.h)
    fields = ["magic", "state", "copyin", "copyout", "current_proc", "proc_pid",
              "proc_find", "proc_rele", "proc_signal", "kauth_getuid", "assert_wait",
              "assert_wait_timeout", "thread_block", "thread_wakeup_prim",
              "disable_preemption", "enable_preemption", "IOMalloc",
              "lck_grp_alloc_init", "lck_mtx_alloc_init", "lck_mtx_lock",
              "lck_mtx_unlock", "read_random", "orig_renameat", "orig_rename_ext",
              "orig_rename"]
    ks = sym["a6k_ksyms"]
    vals = {"magic": 0x59364B41, "state": STATE, "copyin": COPYIN_STUB | 1}
    for i, f in enumerate(fields):
        struct.pack_into("<I", img, ks + 4 * i, vals.get(f, 0xDEAD0000 + i))
    # resume slot (patcher writes sleh_undef + displaced length | 1)
    struct.pack_into("<I", img, sym["a6k_undef_resume"], RESUME | 1)
    uc.mem_write(BLOB, bytes(img))
    # copyin stub: Thumb "bx lr" (we intercept before it executes anyway)
    uc.mem_write(COPYIN_STUB, b"\x70\x47")

    def on_code(uc_, addr, size, _):
        if addr == COPYIN_STUB:
            uaddr, kaddr, n = (uc_.reg_read(A.UC_ARM_REG_R0), uc_.reg_read(A.UC_ARM_REG_R1),
                               uc_.reg_read(A.UC_ARM_REG_R2))
            try:
                uc_.mem_write(kaddr, bytes(uc_.mem_read(uaddr, n)))
                uc_.reg_write(A.UC_ARM_REG_R0, 0)
            except Exception:  # noqa: BLE001
                uc_.reg_write(A.UC_ARM_REG_R0, 14)   # EFAULT
            calls.append(uaddr)
    calls = []
    uc.hook_add(UC_HOOK_CODE, on_code, begin=COPYIN_STUB, end=COPYIN_STUB + 1)

    def call_tramp(user_insn_bytes, thumb, regs, cpsr_extra=0):
        uc.mem_write(USER_PC, user_insn_bytes)
        cpsr = 0x10 | (0x20 if thumb else 0) | cpsr_extra
        st = list(regs) + [0] * (13 - len(regs))
        st += [0x7FFF0000, 0x1234, USER_PC, cpsr, 0, 0, 0]
        uc.mem_write(SAVED, struct.pack("<20I", *st))
        uc.mem_write(VFPS, bytes(66 * 4))
        uc.reg_write(A.UC_ARM_REG_R0, SAVED)
        uc.reg_write(A.UC_ARM_REG_R1, VFPS)
        uc.reg_write(A.UC_ARM_REG_R9, 0x99999999)
        uc.reg_write(A.UC_ARM_REG_SP, KSTACK)
        uc.reg_write(A.UC_ARM_REG_LR, RET_SLEH)
        uc.reg_write(A.UC_ARM_REG_CPSR, 0x13 | 0x20)       # SVC, Thumb
        stop = []

        def stopper(uc_, addr, size, _):
            stop.append(addr)
            uc_.emu_stop()
        h1 = uc.hook_add(UC_HOOK_CODE, stopper, begin=RET_SLEH, end=RET_SLEH + 1)
        h2 = uc.hook_add(UC_HOOK_CODE, stopper, begin=RESUME, end=RESUME + 1)
        uc.emu_start(BLOB + sym["a6k_undef_tramp"] | 1, 0, count=200000)
        uc.hook_del(h1)
        uc.hook_del(h2)
        out = struct.unpack("<20I", uc.mem_read(SAVED, 80))
        return stop[0] if stop else None, out

    ok = True

    def expect(cond, msg):
        nonlocal ok
        print(("  ok   " if cond else "  FAIL ") + msg)
        ok &= bool(cond)

    print("[1] Thumb SDIV r0, r1, r2 (-100 / 7) from user mode")
    where, st = call_tramp(bytes([0x91, 0xfb, 0xf2, 0xf0]), True, [0, (-100) & 0xFFFFFFFF, 7])
    expect(where == RET_SLEH, "returned straight to sleh_undef's caller")
    expect(st[0] == (-14) & 0xFFFFFFFF, "r0 = %d" % struct.unpack("<i", struct.pack("<I", st[0]))[0])
    expect(st[15] == USER_PC + 4, "pc advanced to %#x" % st[15])
    expect(uc.reg_read(A.UC_ARM_REG_R0) == SAVED, "r0 (regs pointer) preserved for caller")
    expect(uc.reg_read(A.UC_ARM_REG_R9) == 0x99999999, "r9 untouched")
    expect(uc.reg_read(A.UC_ARM_REG_SP) == KSTACK, "stack balanced")

    print("[2] ARM UDIVNE r3, r4, r5 with Z set (condition fails)")
    where, st = call_tramp(struct.pack("<I", 0x1733F514), False, [0, 0, 0, 77, 100, 3],
                           cpsr_extra=1 << 30)
    expect(where == RET_SLEH and st[3] == 77 and st[15] == USER_PC + 4,
           "skipped, r3 kept, pc+4")

    print("[3] Thumb VFMA.F32 s0, s1, s2 : 1 + 2*3")
    uc.mem_write(USER_PC, bytes([0xa0, 0xee, 0x81, 0x0a]))
    vf = struct.pack("<3f", 1.0, 2.0, 3.0) + bytes(63 * 4 - 12 + 12)
    # call manually to preload VFP state
    cpsr = 0x30
    uc.mem_write(SAVED, struct.pack("<20I", *([0] * 13 + [0, 0, USER_PC, cpsr, 0, 0, 0])))
    uc.mem_write(VFPS, vf[:66 * 4].ljust(66 * 4, b"\0"))
    uc.reg_write(A.UC_ARM_REG_R0, SAVED)
    uc.reg_write(A.UC_ARM_REG_R1, VFPS)
    uc.reg_write(A.UC_ARM_REG_SP, KSTACK)
    uc.reg_write(A.UC_ARM_REG_LR, RET_SLEH)
    hits = []
    h = uc.hook_add(UC_HOOK_CODE, lambda u, a, s, _: (hits.append(a), u.emu_stop()),
                    begin=RET_SLEH, end=RET_SLEH + 1)
    uc.emu_start(BLOB + sym["a6k_undef_tramp"] | 1, 0, count=200000)
    uc.hook_del(h)
    s0 = struct.unpack("<f", uc.mem_read(VFPS, 4))[0]
    expect(hits and s0 == 7.0, "s0 = %r" % s0)

    print("[4] genuinely undefined instruction (UDF) -> falls through to original")
    where, st = call_tramp(bytes([0xf0, 0xf7, 0x00, 0xa0]), True, [5, 6, 7])
    expect(where == RESUME, "jumped to resume address %s" % (hex(where) if where else None))
    expect(uc.reg_read(A.UC_ARM_REG_R0) == SAVED and uc.reg_read(A.UC_ARM_REG_R1) == VFPS,
           "r0/r1 (sleh_undef args) intact for the original code")
    expect(uc.reg_read(A.UC_ARM_REG_LR) == RET_SLEH, "lr intact")
    expect(st[15] == USER_PC, "saved pc untouched")

    print("[5] kernel-mode fault is never emulated")
    uc.mem_write(USER_PC, bytes([0x91, 0xfb, 0xf2, 0xf0]))
    uc.mem_write(SAVED, struct.pack("<20I", *([0] * 13 + [0, 0, USER_PC, 0x33, 0, 0, 0])))
    uc.reg_write(A.UC_ARM_REG_R0, SAVED)
    uc.reg_write(A.UC_ARM_REG_R1, VFPS)
    uc.reg_write(A.UC_ARM_REG_SP, KSTACK)
    uc.reg_write(A.UC_ARM_REG_LR, RET_SLEH)
    hits = []
    h = uc.hook_add(UC_HOOK_CODE, lambda u, a, s, _: (hits.append(a), u.emu_stop()),
                    begin=RESUME, end=RESUME + 1)
    uc.emu_start(BLOB + sym["a6k_undef_tramp"] | 1, 0, count=200000)
    uc.hook_del(h)
    expect(hits == [RESUME], "SVC-mode trap handed to original handler")

    st_words = struct.unpack("<24I", uc.mem_read(STATE, 96))
    print("  state: emu_sdiv=%d emu_udiv=%d emu_vfp_fma=%d cond_skipped=%d declined=%d copyin calls=%d"
          % (st_words[6], st_words[7], st_words[8], st_words[10], st_words[11], len(calls)))
    print("PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())

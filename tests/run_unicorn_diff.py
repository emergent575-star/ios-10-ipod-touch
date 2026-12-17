#!/usr/bin/env python3
"""
Differential test of the a6emu instruction emulator.

The armv7s test payload (tests/arm/emutest.c) is executed twice in Unicorn:
  * Cortex-A15  - implements SDIV/UDIV and VFPv4/NEONv2 FMA natively (reference)
  * Cortex-A9   - same core family as the Apple A5: those instructions are
                  UNDEFINED; every trap is handed to the real C emulator
                  (emu/a6emu.c compiled as a shared library) through ctypes,
                  exactly like the kernel hook would do.
The two output buffers must be bit-identical.

usage: run_unicorn_diff.py <payload-dir>   (produced by tests/arm/build.sh)
"""
import ctypes
import os
import subprocess
import sys
import tempfile

from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM, UC_MODE_THUMB, UC_HOOK_INSN_INVALID
from unicorn import arm_const as A

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CODE_BASE = 0x10000
OUT_BASE = 0x200000
STACK_TOP = 0x400000
STOP_ADDR = 0x8000          # return address: an unmapped-free "halt" page


def build_lib():
    d = tempfile.mkdtemp()
    so = os.path.join(d, "liba6emu.so")
    subprocess.check_call(["gcc", "-O2", "-shared", "-fPIC", "-o", so,
                           os.path.join(ROOT, "emu/a6emu.c"),
                           os.path.join(ROOT, "emu/a6_softfma.c")])
    return ctypes.CDLL(so)


class GPR(ctypes.Structure):
    _fields_ = [("r", ctypes.c_uint32 * 16), ("cpsr", ctypes.c_uint32)]


class VFP(ctypes.Structure):
    _fields_ = [("s", ctypes.c_uint32 * 64), ("fpscr", ctypes.c_uint32)]


class Stats(ctypes.Structure):
    _fields_ = [(n, ctypes.c_uint32) for n in
                ("sdiv", "udiv", "vfp_fma", "neon_fma", "cond_skipped", "declined")]


FETCH = ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32,
                         ctypes.POINTER(ctypes.c_uint16))

GREGS = [getattr(A, "UC_ARM_REG_R%d" % i) for i in range(13)] + \
        [A.UC_ARM_REG_SP, A.UC_ARM_REG_LR, A.UC_ARM_REG_PC]
DREGS = [getattr(A, "UC_ARM_REG_D%d" % i) for i in range(32)]


def make_uc(cpu_model):
    uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
    uc.ctl_set_cpu_model(cpu_model)
    uc.mem_map(0, 0x1000000)
    # enable cp10/cp11 and the FPU
    uc.reg_write(A.UC_ARM_REG_C1_C0_2, uc.reg_read(A.UC_ARM_REG_C1_C0_2) | (0xF << 20))
    uc.reg_write(A.UC_ARM_REG_FPEXC, 0x40000000)
    return uc


def run(payload, thumb, cpu_model, lib=None):
    uc = make_uc(cpu_model)
    uc.mem_write(CODE_BASE, payload)
    # halt stub at STOP_ADDR: an infinite loop we stop on via `until`
    uc.reg_write(A.UC_ARM_REG_SP, STACK_TOP)
    uc.reg_write(A.UC_ARM_REG_R0, OUT_BASE + 4)
    uc.reg_write(A.UC_ARM_REG_LR, STOP_ADDR)
    traps = [0]

    if lib is not None:
        state = {}

        @FETCH
        def fetch(_ctx, addr, out):
            try:
                b = uc.mem_read(addr, 2)
            except Exception:
                return 1
            out[0] = b[0] | (b[1] << 8)
            return 0

        def on_invalid(uc_, _user):
            g = GPR()
            v = VFP()
            for i, r in enumerate(GREGS):
                g.r[i] = uc_.reg_read(r)
            g.cpsr = uc_.reg_read(A.UC_ARM_REG_CPSR)
            for i, r in enumerate(DREGS):
                val = uc_.reg_read(r)
                v.s[2 * i] = val & 0xFFFFFFFF
                v.s[2 * i + 1] = val >> 32
            v.fpscr = uc_.reg_read(A.UC_ARM_REG_FPSCR)
            res = lib.a6emu_step(ctypes.byref(g), ctypes.byref(v), fetch, None)
            if res != 1:
                print("  !! emulator declined insn at %#x (res=%d)" % (g.r[15], res))
                return False
            traps[0] += 1
            for i, r in enumerate(GREGS[:15]):
                uc_.reg_write(r, g.r[i])
            for i, r in enumerate(DREGS):
                uc_.reg_write(r, v.s[2 * i] | (v.s[2 * i + 1] << 32))
            uc_.reg_write(A.UC_ARM_REG_FPSCR, v.fpscr)
            uc_.reg_write(A.UC_ARM_REG_CPSR, g.cpsr)
            uc_.reg_write(A.UC_ARM_REG_PC, g.r[15] | (1 if g.cpsr & 0x20 else 0))
            return True

        state["fetch"] = fetch
        uc.hook_add(UC_HOOK_INSN_INVALID, on_invalid)

    entry = CODE_BASE | (1 if thumb else 0)
    uc.emu_start(entry, STOP_ADDR, timeout=0, count=0)
    n = int.from_bytes(uc.mem_read(OUT_BASE, 4), "little")
    out = bytes(uc.mem_read(OUT_BASE + 4, 4 * n))
    return out, traps[0]


def main():
    d = sys.argv[1] if len(sys.argv) > 1 else "."
    lib = build_lib()
    stats = Stats.in_dll(lib, "a6emu_stats")
    ok = True
    for mode in ("arm", "thumb"):
        payload = open(os.path.join(d, "emutest_%s.bin" % mode), "rb").read()
        ref, _ = run(payload, mode == "thumb", A.UC_CPU_ARM_CORTEX_A15)
        # sanity: an A9 without the emulator must fault
        try:
            run(payload, mode == "thumb", A.UC_CPU_ARM_CORTEX_A9)
            print("[%s] WARNING: Cortex-A9 ran payload without trapping?!" % mode)
        except Exception as e:  # noqa: BLE001
            print("[%s] Cortex-A9 without emulator: %s (expected)" % (mode, e))
        got, traps = run(payload, mode == "thumb", A.UC_CPU_ARM_CORTEX_A9, lib)
        words = len(ref) // 4
        diff = [i for i in range(words) if ref[4 * i:4 * i + 4] != got[4 * i:4 * i + 4]]
        print("[%s] %d result words, %d emulated traps, %d mismatches"
              % (mode, words, traps, len(diff)))
        for i in diff[:10]:
            print("   word %d: ref=%08x got=%08x" % (
                i, int.from_bytes(ref[4 * i:4 * i + 4], "little"),
                int.from_bytes(got[4 * i:4 * i + 4], "little")))
        ok &= (not diff) and len(ref) == len(got) and traps > 0
    print("emulator stats: sdiv=%d udiv=%d vfp_fma=%d neon_fma=%d cond_skipped=%d declined=%d"
          % (stats.sdiv, stats.udiv, stats.vfp_fma, stats.neon_fma,
             stats.cond_skipped, stats.declined))
    print("PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())

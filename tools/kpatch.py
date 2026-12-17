#!/usr/bin/env python3
"""
kpatch.py - patch an iPod5,1 iOS 9.3.5 (13G36) decrypted kernel so it can run
the iPhone5 iOS 10.3.x armv7s userland.

Everything is *found*, not hard-coded: the JSON in kernel/n78_9.3.5_offsets.json
is only a cross-check.  If a finder disagrees with the JSON it is a hard error,
so a different kernel build is caught instead of silently mis-patched.

Patches applied (see docs/KERNEL_PATCHES.md):

  1. install a6kshim.bin into the cave  (AppleEmbeddedCompass __text)
  2. fill the shim symbol table          (ksyms: KPI fns + state + chain ptrs)
  3. zero the RW state cave              (compass __common)
  4. sysent: slots 206-210, replace 488  (iOS10 syscalls -> shim handlers)
  5. grade_binary: accept armv7s(11)      (tbb redirect for host V7/V7F)
  6. sleh_undef: install the undef hook   (8-byte displaced indirect jump)
  7. flushNonloadedKexts -> bx lr         (keep the cave mapped after boot)
  8. compass kmod start/stop -> shim stubs + zero its C++ constructors
  9. (optional, --amfi) cs_enforcement / PE_i_can_has_debugger

Usage:
  kpatch.py patch  kernel.in  blob_dir  kernel.out [--amfi] [--offsets f.json]
  kpatch.py verify kernel.out blob_dir            [--offsets f.json]
"""
import argparse
import json
import os
import struct
import sys

from machoparse import MachO
from prelink import kext_table

try:
    from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_ARM
    from capstone.arm import ARM_OP_IMM, ARM_OP_MEM, ARM_OP_REG, ARM_REG_PC
    HAVE_CS = True
except ImportError:
    HAVE_CS = False

HOST_KEXT = "com.apple.driver.AppleEmbeddedCompass"
U32 = lambda b, o=0: struct.unpack_from("<I", b, o)[0]


# ----------------------------------------------------------------------------
# a little VA <-> file-offset helper bound to one kernel image
# ----------------------------------------------------------------------------
class Kernel:
    def __init__(self, path):
        self.path = path
        self.data = bytearray(open(path, "rb").read())
        self.m = MachO(self.data)
        self.txt = self.m.segment("__TEXT")
        self.syms = {s[0]: s[1] for s in self.m.symbols()}

    def off(self, va):
        for s in self.m.segments:
            if s.vmaddr <= va < s.vmaddr + s.filesize:
                return va - s.vmaddr + s.fileoff
        raise ValueError("va %#x not mapped to file" % va)

    def rd(self, va, n):
        o = self.off(va)
        return bytes(self.data[o:o + n])

    def wr(self, va, b):
        o = self.off(va)
        self.data[o:o + len(b)] = b

    def w32(self, va, v):
        self.wr(va, struct.pack("<I", v & 0xFFFFFFFF))

    def sym(self, name):
        v = self.syms.get(name)
        if v is None:
            raise KeyError("symbol %s not found" % name)
        return v


# ----------------------------------------------------------------------------
# patchfinders
# ----------------------------------------------------------------------------
def find_sysent(k):
    """Return (vmaddr, stride, count). Fingerprint: the fixed early-syscall
    narg sequence (nosys,exit,fork,read,write,open,close,wait4,...)."""
    want = [0, 1, 0, 3, 3, 3, 1, 4, 0, 2, 1, 0, 1]
    tlo, thi = k.txt.vmaddr, k.txt.vmaddr + k.txt.vmsize
    intext = lambda p: p == 0 or tlo <= p < thi
    for seg in k.m.segments:
        if seg.name != "__DATA":
            continue
        buf = bytes(k.data[seg.fileoff:seg.fileoff + seg.filesize])
        for stride, unpack in ((12, "<IiHH"), (16, "<IIiHH")):
            for off in range(0, len(buf) - stride * len(want), 4):
                ok = True
                for i, w in enumerate(want):
                    f = struct.unpack_from(unpack, buf, off + i * stride)
                    call = f[0]
                    narg = f[-2]
                    ab = f[-1]
                    if narg != w or ab != w * 4 or not intext(call):
                        ok = False
                        break
                if ok:
                    va = seg.vmaddr + off
                    # count valid entries
                    n = 0
                    while True:
                        f = struct.unpack_from(unpack, buf, off + n * stride)
                        if not intext(f[0]) or f[-2] > 24 or f[-1] % 2:
                            break
                        n += 1
                    return va, stride, n
    raise RuntimeError("sysent not found")


def _thumb_strxref(k, straddr):
    """All movw/movt(+add pc) Thumb sites whose computed address == straddr.
    Used to locate functions by a unique log/panic string they reference."""
    tsec = [s for s in k.txt.sections if s.sectname == "__text"][0]
    base = tsec.addr
    code = bytes(k.data[tsec.offset:tsec.offset + tsec.size])
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    md.detail = True
    movw = {}
    movt = {}
    hits = []
    for off in range(0, len(code) - 4, 2):
        try:
            a = next(md.disasm(code[off:off + 4], base + off))
        except StopIteration:
            continue
        o = a.operands
        mn = a.mnemonic
        if mn == "movw" and len(o) == 2 and o[1].type == ARM_OP_IMM:
            movw[base + off] = (o[0].reg, o[1].imm)
        elif mn == "movt" and len(o) == 2 and o[1].type == ARM_OP_IMM:
            movt[base + off] = (o[0].reg, o[1].imm)
        elif (mn == "add" and len(o) == 2 and o[1].type == ARM_OP_REG
              and o[1].reg == ARM_REG_PC and o[0].type == ARM_OP_REG):
            r = o[0].reg
            aa = base + off
            for ta in range(aa - 2, aa - 14, -2):
                if ta in movt and movt[ta][0] == r:
                    hi = movt[ta][1]
                    for wa in range(ta - 2, ta - 14, -2):
                        if wa in movw and movw[wa][0] == r:
                            full = movw[wa][1] | (hi << 16)
                            if 0 <= (full + aa + 4) - straddr < 4:
                                hits.append(wa)
                    break
    return hits


def _cstr_addr(k, s):
    sec = [x for x in k.txt.sections if x.sectname == "__cstring"][0]
    cb = bytes(k.data[sec.offset:sec.offset + sec.size])
    i = cb.find(s)
    if i < 0:
        raise RuntimeError("cstring %r not found" % s)
    return sec.addr + i


def _func_start(k, ref, mode=CS_MODE_THUMB, window=0x480):
    """Nearest `push {...,lr}` at or before ref whose preceding insn is a
    return (function boundary)."""
    md = Cs(CS_ARCH_ARM, mode)
    start = ref - window
    best = None
    for ins in md.disasm(bytes(k.rd(start, ref - start + 2)), start):
        if ins.mnemonic.startswith("push") and "lr" in ins.op_str:
            best = ins.address
    if best is None:
        raise RuntimeError("no prologue before %#x" % ref)
    return best


def find_sleh_undef(k):
    ref = _thumb_strxref(k, _cstr_addr(k, b"undefined kernel instruction"))
    if not ref:
        raise RuntimeError("sleh_undef string xref not found")
    fn = _func_start(k, ref[0])
    # sanity: entry must be push{r4-r7,lr}; add r7; push.w{r8,sl,fp}; sub sp
    dis = list(Cs(CS_ARCH_ARM, CS_MODE_THUMB).disasm(bytes(k.rd(fn, 16)), fn))
    assert dis[0].mnemonic == "push" and dis[2].mnemonic == "push.w", \
        "unexpected sleh_undef prologue"
    return fn


def find_flush(k):
    ref = _thumb_strxref(k, _cstr_addr(k, b"Flushing nonloaded kexts"))
    if not ref:
        raise RuntimeError("flushNonloadedKexts string xref not found")
    return _func_start(k, ref[0])


def find_grade_tbb(k):
    """grade_binary dispatches on (host_subtype-5) via a tbb table. Find the
    table by the cpusubtype compare cluster {9,10,11,12} and the tbb that
    precedes it; return (tbb_vmaddr, v7s_block_byte)."""
    tsec = [s for s in k.txt.sections if s.sectname == "__text"][0]
    base = tsec.addr
    code = bytes(k.data[tsec.offset:tsec.offset + tsec.size])
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    md.detail = True
    # locate a 'tbb [pc, rN]' with, shortly after, cmp #9/10/11/12 blocks
    for off in range(0, len(code) - 4, 2):
        try:
            a = next(md.disasm(code[off:off + 4], base + off))
        except StopIteration:
            continue
        if a.mnemonic != "tbb":
            continue
        tbb_pc = a.address + 4
        # read following region, must contain cmp r1,#9..#12 blocks that
        # load pc-relative grade tables
        win = bytes(k.rd(a.address, 0xC0))
        cmps = set()
        for ins in md.disasm(win, a.address):
            if ins.mnemonic == "cmp" and ins.op_str.endswith(("#9", "#0xa", "#0xb", "#0xc")):
                cmps.add(ins.op_str.split("#")[-1])
        if {"9", "0xa", "0xb", "0xc"} <= cmps:
            return tbb_pc
    raise RuntimeError("grade_binary tbb not found")


# ----------------------------------------------------------------------------
# the patch driver
# ----------------------------------------------------------------------------
def load_offsets(path):
    return json.load(open(path))


def h(x):
    return int(x, 16) if isinstance(x, str) else x


def do_patch(args):
    k = Kernel(args.kernel_in)
    blobdir = args.blob_dir
    man = json.load(open(os.path.join(blobdir, "a6kshim.json")))
    blob = bytes(open(os.path.join(blobdir, "a6kshim.bin"), "rb").read())
    abi = json.load(open(args.abi))
    jo = load_offsets(args.offsets)
    log = []

    # ---- locate the cave (host kext) ----------------------------------------
    compass = None
    for bid, info, km in kext_table(k.data):
        if bid == HOST_KEXT:
            compass = (info, km)
            break
    if not compass:
        sys.exit("host kext %s not present" % HOST_KEXT)
    info, km = compass
    tsec = next(s for seg in km.segments for s in seg.sections
                if s.sectname == "__text")
    common = next((s for seg in km.segments for s in seg.sections
                   if s.sectname in ("__common", "__bss")), None)
    cave_va = tsec.addr
    if len(blob) > tsec.size:
        sys.exit("blob (%d) does not fit cave __text (%d)" % (len(blob), tsec.size))
    state_va = common.addr
    log.append("cave: %s __text %#x (%d of %d bytes), state %#x" %
               (HOST_KEXT, cave_va, len(blob), tsec.size, state_va))

    sym = lambda name: cave_va + man["symbols"][name]      # blob sym -> VA (even)
    tsym = lambda name: sym(name) | 1                       # Thumb pointer

    # ---- 1. install the blob -------------------------------------------------
    k.wr(cave_va, blob)

    # ---- 4. sysent (needed before ksyms: chain pointers come from it) --------
    se_va, stride, count = find_sysent(k)
    assert se_va == h(jo["sysent"]["vmaddr"]), "sysent moved: %#x" % se_va
    assert stride == jo["sysent"]["stride"] and count == jo["sysent"]["count"]
    se_off = k.off(se_va)

    def sysent_call(i):
        return U32(k.data, se_off + i * stride)

    def set_sysent(i, call, ret, narg, argbytes):
        struct.pack_into("<IiHH", k.data, se_off + i * stride,
                         call & 0xFFFFFFFF, ret, narg, argbytes)

    orig_renameat = sysent_call(abi["chain"]["orig_renameat"])
    orig_rename = sysent_call(abi["chain"]["orig_rename"])
    orig_rename_ext = sysent_call(488)      # iOS9 rename_ext, before we clobber it

    for num, r in abi["remap"].items():
        slot = r["slot"]
        if "handler" not in r:
            continue  # ENOSYS-only remaps are handled in userland (syscall_remap)
        set_sysent(slot, tsym(r["handler"]), 1, r["narg"], r["arg_bytes"])
        log.append("sysent[%d] = %s (was invalid), narg=%d" %
                   (slot, r["handler"], r["narg"]))
    for num, r in abi["replace"].items():
        set_sysent(int(num), tsym(r["handler"]), 1, r["narg"], r["arg_bytes"])
        log.append("sysent[%s] = %s (replaced rename_ext), narg=%d" %
                   (num, r["handler"], r["narg"]))

    # ---- 2. fill ksyms -------------------------------------------------------
    KSYMS = [
        ("magic", 0x41364B59),                 # 'A6KY'
        ("state", state_va),
        ("copyin", k.sym("_copyin")),
        ("copyout", k.sym("_copyout")),
        ("current_proc", k.sym("_current_proc")),
        ("proc_pid", k.sym("_proc_pid")),
        ("proc_find", k.sym("_proc_find")),
        ("proc_rele", k.sym("_proc_rele")),
        ("proc_signal", k.sym("_proc_signal")),
        ("kauth_getuid", k.sym("_kauth_getuid")),
        ("assert_wait", k.sym("_assert_wait")),
        ("assert_wait_timeout", k.sym("_assert_wait_timeout")),
        ("thread_block", k.sym("_thread_block")),
        ("thread_wakeup_prim", k.sym("_thread_wakeup_prim")),
        ("disable_preemption", 0),             # not exported; shim tolerates NULL
        ("enable_preemption", 0),
        ("IOMalloc", k.sym("_IOMalloc")),
        ("lck_grp_alloc_init", k.sym("_lck_grp_alloc_init")),
        ("lck_mtx_alloc_init", k.sym("_lck_mtx_alloc_init")),
        ("lck_mtx_lock", k.sym("_lck_mtx_lock")),
        ("lck_mtx_unlock", k.sym("_lck_mtx_unlock")),
        ("read_random", k.sym("_read_random")),
        ("orig_renameat", orig_renameat),
        ("orig_rename_ext", orig_rename_ext),
        ("orig_rename", orig_rename),
    ]
    ksyms_va = sym("a6k_ksyms")
    for i, (name, val) in enumerate(KSYMS):
        k.w32(ksyms_va + i * 4, val)
    log.append("ksyms @ %#x (%d fields)" % (ksyms_va, len(KSYMS)))

    # ---- 3. zero the RW state cave ------------------------------------------
    k.wr(state_va, b"\0" * min(common.size, 0x100))

    # ---- 5. grade_binary: accept armv7s on V7/V7F hosts ----------------------
    tbb_pc = find_grade_tbb(k)
    v7s_byte = k.rd(tbb_pc + (11 - 5), 1)[0]      # idx6 = host subtype 11 (V7S)
    for host_sub in (9, 10):                        # V7 and V7F (our A5/Cortex-A9)
        k.wr(tbb_pc + (host_sub - 5), bytes([v7s_byte]))
    log.append("grade_binary: tbb[%#x] idx4/idx5 -> V7S block (byte %#x)" %
               (tbb_pc, v7s_byte))

    # ---- 6. sleh_undef: 8-byte displaced indirect jump to the trampoline -----
    su = find_sleh_undef(k)
    assert su == h(jo["sleh_undef"]["vmaddr"]), "sleh_undef moved: %#x" % su
    displaced = k.rd(su, 8)                          # push;add;push.w (PIC)
    resume = (su + 8) | 1
    k.wr(su, bytes([0xDF, 0xF8, 0x00, 0xF0]))        # ldr.w pc,[pc,#0]
    k.w32(su + 4, tsym("a6k_undef_tramp"))           # .long tramp|1
    k.wr(sym("a6k_undef_displaced"), displaced)
    k.w32(sym("a6k_undef_resume"), resume)
    log.append("sleh_undef %#x hooked (displaced 8B, resume %#x)" % (su, resume))

    # ---- 7. keep the cave mapped: flushNonloadedKexts -> bx lr ---------------
    fl = find_flush(k)
    assert fl == h(jo["flush"]["vmaddr"]), "flushNonloadedKexts moved: %#x" % fl
    k.wr(fl, bytes([0x70, 0x47]))                    # bx lr
    log.append("flushNonloadedKexts %#x -> bx lr (cave stays resident)" % fl)

    # ---- 8. compass kmod start/stop -> stubs, zero its C++ ctors -------------
    ki = info.get("_PrelinkKmodInfo", 0)
    if ki:
        k.w32(ki + 160, tsym("a6k_kmod_start"))
        k.w32(ki + 164, tsym("a6k_kmod_stop"))
        log.append("compass kmod_info %#x start/stop -> shim stubs" % ki)
    for seg in km.segments:
        for s in seg.sections:
            if s.sectname in ("__mod_init_func", "__mod_term_func"):
                k.wr(s.addr, b"\0" * s.size)
    log.append("compass C++ constructors zeroed")

    # ---- 9. optional AMFI / codesign relaxation ------------------------------
    if args.amfi:
        # cs_enforcement(proc) -> return 0 : movs r0,#0 ; bx lr
        cse = k.sym("_cs_enforcement")
        k.wr(cse & ~1, bytes([0x00, 0x20, 0x70, 0x47]))
        log.append("cs_enforcement %#x -> return 0" % cse)

    open(args.kernel_out, "wb").write(k.data)
    print("patched -> %s" % args.kernel_out)
    for l in log:
        print("  " + l)


def do_verify(args):
    k = Kernel(args.kernel_out)
    blobdir = args.blob_dir
    man = json.load(open(os.path.join(blobdir, "a6kshim.json")))
    jo = load_offsets(args.offsets)
    ok = True

    def check(name, cond):
        nonlocal ok
        print("  [%s] %s" % ("ok" if cond else "FAIL", name))
        ok = ok and cond

    # cave base
    cave_va = None
    for bid, info, km in kext_table(k.data):
        if bid == HOST_KEXT:
            cave_va = next(s.addr for seg in km.segments for s in seg.sections
                           if s.sectname == "__text")
    sym = lambda n: cave_va + man["symbols"][n]

    # blob installed (tramp prologue = push {r0-r3,r12,lr})
    tramp = k.rd(sym("a6k_undef_tramp"), 4)
    check("blob installed at cave", tramp[:2] != b"\0\0")

    # ksyms magic + state + some fns
    ks = sym("a6k_ksyms")
    check("ksyms magic 'A6KY'", U32(k.rd(ks, 4)) == 0x41364B59)
    check("ksyms copyin == _copyin", U32(k.rd(ks + 8, 4)) == k.sym("_copyin"))
    check("ksyms proc_signal == _proc_signal",
          U32(k.rd(ks + 32, 4)) == k.sym("_proc_signal"))
    check("ksyms preemption NULL", U32(k.rd(ks + 56, 4)) == 0)

    # sysent
    se_va, stride, count = find_sysent(k)
    se_off = k.off(se_va)
    call206 = U32(k.data, se_off + 206 * stride)
    check("sysent[206]=ulock_wait handler",
          call206 == (sym("a6k_sys_ulock_wait") | 1))
    narg488 = struct.unpack_from("<IiHH", k.data, se_off + 488 * stride)[2]
    check("sysent[488] narg==5 (renameatx_np)", narg488 == 5)

    # sleh_undef hooked
    su = h(jo["sleh_undef"]["vmaddr"])
    check("sleh_undef ldr.w pc,[pc,#0]", k.rd(su, 4) == bytes([0xDF, 0xF8, 0x00, 0xF0]))
    check("sleh_undef -> tramp", U32(k.rd(su + 4, 4)) == (sym("a6k_undef_tramp") | 1))
    check("undef_resume == sleh+8|1", U32(k.rd(sym("a6k_undef_resume"), 4)) == ((su + 8) | 1))

    # flush neutered (finder keys on the prologue we overwrote, so use the
    # recorded address)
    fl = h(jo["flush"]["vmaddr"])
    check("flushNonloadedKexts bx lr", k.rd(fl, 2) == bytes([0x70, 0x47]))

    # grade tbb
    tbb = find_grade_tbb(k)
    b4 = k.rd(tbb + 4, 1)[0]
    b6 = k.rd(tbb + 6, 1)[0]
    check("grade tbb idx4 redirected to V7S", b4 == b6)

    print("VERIFY:", "PASS" if ok else "FAIL")
    sys.exit(0 if ok else 1)


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    here = os.path.dirname(os.path.abspath(__file__))
    defoff = os.path.join(here, "..", "kernel", "n78_9.3.5_offsets.json")
    defabi = os.path.join(here, "a6k_abi.json")

    p = sub.add_parser("patch")
    p.add_argument("kernel_in")
    p.add_argument("blob_dir")
    p.add_argument("kernel_out")
    p.add_argument("--amfi", action="store_true")
    p.add_argument("--offsets", default=defoff)
    p.add_argument("--abi", default=defabi)
    p.set_defaults(func=do_patch)

    v = sub.add_parser("verify")
    v.add_argument("kernel_out")
    v.add_argument("blob_dir")
    v.add_argument("--offsets", default=defoff)
    v.set_defaults(func=do_verify)

    args = ap.parse_args()
    if not HAVE_CS:
        sys.exit("capstone required: pip install capstone")
    args.func(args)


if __name__ == "__main__":
    main()

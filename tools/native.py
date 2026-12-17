"""native.py - build (once) and load tools/a6scan.c through ctypes."""
import ctypes
import hashlib
import os
import subprocess

HERE = os.path.dirname(os.path.abspath(__file__))
SRCS = [os.path.join(HERE, "a6scan.c"),
        os.path.join(HERE, "..", "emu", "a6emu.c"),
        os.path.join(HERE, "..", "emu", "a6_softfma.c")]

_lib = None


def lib():
    global _lib
    if _lib is not None:
        return _lib
    h = hashlib.sha1()
    for s in SRCS:
        h.update(open(s, "rb").read())
    outdir = os.path.join(HERE, "build")
    os.makedirs(outdir, exist_ok=True)
    so = os.path.join(outdir, "a6scan-%s.so" % h.hexdigest()[:12])
    if not os.path.exists(so):
        cc = os.environ.get("CC", "cc")
        subprocess.check_call([cc, "-O2", "-shared", "-fPIC", "-o", so, SRCS[0]])
    L = ctypes.CDLL(so)
    for fn in ("a6scan_thumb", "a6scan_arm", "a6scan_svc"):
        f = getattr(L, fn)
        f.restype = ctypes.c_long
        f.argtypes = [ctypes.c_char_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_uint32),
                      ctypes.POINTER(ctypes.c_uint8), ctypes.c_long]
    L.a6emu_classify.restype = ctypes.c_int
    L.a6emu_classify.argtypes = [ctypes.c_uint32, ctypes.c_int]
    _lib = L
    return L


def _run(fn, buf, maxn=1 << 20):
    offs = (ctypes.c_uint32 * maxn)()
    cls = (ctypes.c_uint8 * maxn)()
    n = fn(bytes(buf), len(buf), offs, cls, maxn)
    m = min(n, maxn)
    return [(offs[i], cls[i]) for i in range(m)], n


def scan_thumb(buf):
    return _run(lib().a6scan_thumb, buf)


def scan_arm(buf):
    return _run(lib().a6scan_arm, buf)


def scan_svc(buf):
    return _run(lib().a6scan_svc, buf)


CLASS_NAMES = {1: "div", 2: "vfp_fma", 3: "neon_fma"}

#!/usr/bin/env python3
"""
macho_flat.py - turn the statically linked shim Mach-O into a flat,
position-independent image plus a JSON manifest of symbol offsets.

Refuses images that would need a writable data segment or that contain
absolute addresses (detected by relinking is the job of build.sh; here we
check that only __TEXT has content).

usage: macho_flat.py in.macho out.bin out.json
"""
import json
import sys

sys.path.insert(0, __import__("os").path.dirname(__file__))
from machoparse import MachO  # noqa: E402


def main():
    src, out_bin, out_json = sys.argv[1:4]
    data = open(src, "rb").read()
    m = MachO(data)
    text = m.segment("__TEXT")
    for seg in m.segments:
        if seg.name in ("__TEXT", "__PAGEZERO", "__LINKEDIT"):
            continue
        for sec in seg.sections:
            if sec.size:
                raise SystemExit("error: blob has non-empty %s,%s: writable globals are not "
                                 "allowed (kernel __TEXT is read-only; use struct a6k_state)"
                                 % (sec.segname, sec.sectname))
    # image = from the first section to the end of the last __TEXT section
    secs = [s for s in text.sections if s.size]
    start = min(s.addr for s in secs)
    end = max(s.addr + s.size for s in secs)
    img = bytearray(end - start)
    for s in secs:
        if not s.is_zerofill:
            img[s.addr - start:s.addr - start + s.size] = data[s.offset:s.offset + s.size]
    syms = {}
    for name, val, ntype, nsect in m.symbols():
        if nsect == 0 or (ntype & 0xE0):          # undefined or stab
            continue
        if name.startswith("_a6k_"):
            syms[name[1:]] = (val & ~1) - start + (val & 1)
    manifest = {
        "image_size": len(img),
        "link_base": start,
        "symbols": dict(sorted(syms.items(), key=lambda kv: kv[1])),
        "sections": {"%s,%s" % (s.segname, s.sectname): [s.addr - start, s.size] for s in secs},
    }
    open(out_bin, "wb").write(img)
    with open(out_json, "w") as f:
        json.dump(manifest, f, indent=2)
    print("%s: %d bytes, %d symbols" % (out_bin, len(img), len(syms)))


if __name__ == "__main__":
    main()

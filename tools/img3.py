#!/usr/bin/env python3
"""
img3.py - IMG3 container tool for 32-bit (A4/A5/A6) firmware files.

    img3.py info   file.img3
    img3.py decrypt file.img3 out.bin --iv HEX --key HEX   [--raw]
    img3.py pack   payload.bin template.img3 out.img3       (unsigned repack,
                   for use with a signature-check-disabled boot chain)

`decrypt` also strips the 'complzss' kernelcache wrapper unless --raw.
Keys are public per-build on The Apple Wiki (Keys:<codename> <build> (<device>)).
"""
import argparse
import struct
import sys

IMG3_MAGIC = 0x496D6733          # 'Img3' (stored little endian as "3gmI")


def tag4(v):
    return struct.pack(">I", v).decode("latin-1")


def parse(data):
    magic, full, size_no_pack, sig_area, ident = struct.unpack_from("<5I", data, 0)
    if magic != IMG3_MAGIC:
        raise ValueError("not an IMG3 file")
    tags = []
    off = 20
    end = 20 + size_no_pack if size_no_pack else len(data)
    while off + 12 <= min(end, len(data)):
        t, total, dlen = struct.unpack_from("<3I", data, off)
        if total < 12:
            break
        tags.append((tag4(t), off, total, dlen, data[off + 12:off + 12 + dlen]))
        off += total
    return {"ident": tag4(ident), "tags": tags}


def get_tag(img, name):
    for t in img["tags"]:
        if t[0] == name:
            return t
    return None


def aes_cbc_decrypt(buf, key, iv):
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    n = len(buf) & ~15                     # trailing partial block is stored in clear
    d = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
    return d.update(buf[:n]) + d.finalize() + buf[n:]


def lzss_decompress(src, out_size):
    """Apple's LZSS (as used in kernelcaches): N=4096, F=18, THRESHOLD=2."""
    N, F, TH = 4096, 18, 2
    text = bytearray(b" " * (N + F - 1))
    out = bytearray()
    r = N - F
    flags = 0
    i = 0
    n = len(src)
    while True:
        flags >>= 1
        if not flags & 0x100:
            if i >= n:
                break
            flags = src[i] | 0xFF00
            i += 1
        if flags & 1:
            if i >= n:
                break
            c = src[i]
            i += 1
            out.append(c)
            text[r] = c
            r = (r + 1) & (N - 1)
        else:
            if i + 1 >= n:
                break
            a, b = src[i], src[i + 1]
            i += 2
            pos = a | ((b & 0xF0) << 4)
            ln = (b & 0x0F) + TH
            for k in range(ln + 1):
                c = text[(pos + k) & (N - 1)]
                out.append(c)
                text[r] = c
                r = (r + 1) & (N - 1)
        if len(out) >= out_size:
            break
    return bytes(out[:out_size])


def unwrap_complzss(buf):
    if buf[:8] != b"complzss":
        return buf
    _adler, usize, csize = struct.unpack_from(">III", buf, 8)
    return lzss_decompress(buf[0x180:0x180 + csize], usize)


def cmd_info(a):
    img = parse(open(a.file, "rb").read())
    print("ident: %s" % img["ident"])
    for name, off, total, dlen, _d in img["tags"]:
        print("  %s @%#x total=%d data=%d" % (name, off, total, dlen))


def cmd_decrypt(a):
    data = open(a.file, "rb").read()
    img = parse(data)
    t = get_tag(img, "DATA")
    if not t:
        sys.exit("no DATA tag")
    payload = t[4]
    if a.key:
        payload = aes_cbc_decrypt(payload, bytes.fromhex(a.key), bytes.fromhex(a.iv))
    if not a.raw:
        payload = unwrap_complzss(payload)
    open(a.out, "wb").write(payload)
    print("%s: %d bytes%s" % (a.out, len(payload),
                              " (complzss unwrapped)" if payload[:4] in (b"\xce\xfa\xed\xfe",) else ""))


def cmd_pack(a):
    """Replace DATA, drop KBAG/SHSH/CERT: an unsigned, unencrypted IMG3."""
    tpl = parse(open(a.template, "rb").read())
    payload = open(a.payload, "rb").read()
    out = bytearray()
    for name, _off, total, dlen, d in tpl["tags"]:
        if name in ("KBAG", "SHSH", "CERT"):
            continue
        if name == "DATA":
            d = payload
            dlen = len(d)
        pad = (-(12 + dlen)) & 3
        out += struct.pack("<3I", struct.unpack(">I", name.encode())[0], 12 + dlen + pad, dlen)
        out += d + b"\0" * pad
    ident = struct.unpack(">I", tpl["ident"].encode())[0]
    hdr = struct.pack("<5I", IMG3_MAGIC, 20 + len(out), len(out), len(out), ident)
    open(a.out, "wb").write(hdr + out)
    print("%s: %d bytes (unsigned)" % (a.out, 20 + len(out)))


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sp = ap.add_subparsers(dest="cmd", required=True)
    p = sp.add_parser("info"); p.add_argument("file"); p.set_defaults(fn=cmd_info)
    p = sp.add_parser("decrypt"); p.add_argument("file"); p.add_argument("out")
    p.add_argument("--iv"); p.add_argument("--key"); p.add_argument("--raw", action="store_true")
    p.set_defaults(fn=cmd_decrypt)
    p = sp.add_parser("pack"); p.add_argument("payload"); p.add_argument("template")
    p.add_argument("out"); p.set_defaults(fn=cmd_pack)
    a = ap.parse_args()
    a.fn(a)


if __name__ == "__main__":
    main()

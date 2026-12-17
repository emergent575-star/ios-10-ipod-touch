#!/usr/bin/env python3
"""
devicetree.py - parse Apple's flattened DeviceTree (iBoot format).

Node:  u32 nprops, u32 nchildren, props..., children...
Prop:  char name[32], u32 len (bit31 = placeholder), data padded to 4.
"""
import struct
import sys


class Node:
    def __init__(self):
        self.props = {}
        self.children = []

    @property
    def name(self):
        return self.props.get("name", b"").rstrip(b"\0").decode("latin1")

    def str(self, k):
        v = self.props.get(k)
        if v is None:
            return None
        return [s.decode("latin1") for s in v.rstrip(b"\0").split(b"\0")]

    def walk(self, path=""):
        p = path + "/" + self.name
        yield p, self
        for c in self.children:
            yield from c.walk(p)


def parse(data, off=0):
    n = Node()
    nprops, nchild = struct.unpack_from("<II", data, off)
    off += 8
    for _ in range(nprops):
        name = data[off:off + 32].split(b"\0")[0].decode("latin1")
        ln, = struct.unpack_from("<I", data, off + 32)
        ln &= 0x7FFFFFFF
        off += 36
        n.props[name] = bytes(data[off:off + ln])
        off += (ln + 3) & ~3
    for _ in range(nchild):
        c, off = parse(data, off)
        n.children.append(c)
    return n, off


def load(path):
    return parse(open(path, "rb").read())[0]


if __name__ == "__main__":
    root = load(sys.argv[1])
    for p, n in root.walk():
        compat = n.str("compatible")
        print(p, "  compatible=" + ",".join(compat) if compat else "")

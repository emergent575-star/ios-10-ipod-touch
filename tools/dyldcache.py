"""
dyldcache.py - reader for 32-bit dyld shared caches ("dyld_v1  armv7s").

Exposes the mappings, the image list and a MachO object per image (whose
section offsets are absolute cache file offsets).
"""
import struct

from machoparse import MachO


class DyldCache:
    def __init__(self, data):
        self.data = data
        magic = bytes(data[:16]).rstrip(b"\0").decode("latin-1")
        if not magic.startswith("dyld_v1"):
            raise ValueError("not a dyld shared cache")
        self.magic = magic
        self.arch = magic.split()[-1]
        (self.mapping_off, self.mapping_count,
         self.images_off, self.images_count) = struct.unpack_from("<4I", data, 16)
        self.mappings = []
        for i in range(self.mapping_count):
            addr, size, foff, maxp, initp = struct.unpack_from("<QQQII", data, self.mapping_off + 32 * i)
            self.mappings.append((addr, size, foff, maxp, initp))

    def vm_to_off(self, addr):
        for a, s, f, _m, _i in self.mappings:
            if a <= addr < a + s:
                return f + (addr - a)
        return None

    def off_to_vm(self, off):
        for a, s, f, _m, _i in self.mappings:
            if f <= off < f + s:
                return a + (off - f)
        return None

    def images(self):
        """Yield (path, vmaddr, MachO)."""
        for i in range(self.images_count):
            addr, _mt, _ino, pathoff, _pad = struct.unpack_from("<QQQII", self.data,
                                                               self.images_off + 32 * i)
            path = bytes(self.data[pathoff:pathoff + 1024]).split(b"\0", 1)[0].decode()
            off = self.vm_to_off(addr)
            if off is None:
                continue
            try:
                m = MachO(self.data, off)
            except ValueError:
                continue
            m.in_cache = True
            yield path, addr, m

    def image(self, name):
        for path, addr, m in self.images():
            if path == name or path.endswith("/" + name):
                return path, addr, m
        return None


def is_dyld_cache(data):
    return bytes(data[:7]) == b"dyld_v1"

"""
machoparse.py - minimal dependency-free Mach-O reader (32/64-bit, fat).

Enough for: segments/sections, symbol table, LC_FUNCTION_STARTS, entry
points, address <-> file offset translation.  Used by the shim build,
the armv7s scanner, the syscall remapper and the kernel patcher.
"""
import struct

MH_MAGIC = 0xFEEDFACE
MH_MAGIC_64 = 0xFEEDFACF
FAT_MAGIC = 0xCAFEBABE
FAT_MAGIC_64 = 0xCAFEBABF

LC_SEGMENT = 0x1
LC_SYMTAB = 0x2
LC_DYSYMTAB = 0xB
LC_SEGMENT_64 = 0x19
LC_FUNCTION_STARTS = 0x26
LC_DYLD_INFO = 0x22
LC_DYLD_INFO_ONLY = 0x80000022
LC_ID_DYLIB = 0xD
LC_UUID = 0x1B

CPU_TYPE_ARM = 12
CPU_TYPE_ARM64 = 0x0100000C
CPU_SUBTYPE_ARM_V7 = 9
CPU_SUBTYPE_ARM_V7F = 10
CPU_SUBTYPE_ARM_V7S = 11
CPU_SUBTYPE_ARM_V7K = 12

SUBTYPE_NAMES = {5: "armv4t", 6: "armv6", 7: "armv5", 9: "armv7", 10: "armv7f",
                 11: "armv7s", 12: "armv7k", 13: "armv8", 0: "arm(all)"}

S_ATTR_PURE_INSTRUCTIONS = 0x80000000
S_ATTR_SOME_INSTRUCTIONS = 0x00000400
S_ZEROFILL = 0x1


class Section:
    def __init__(self, segname, sectname, addr, size, offset, flags):
        self.segname, self.sectname = segname, sectname
        self.addr, self.size, self.offset, self.flags = addr, size, offset, flags

    @property
    def is_code(self):
        return bool(self.flags & (S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS))

    @property
    def is_zerofill(self):
        return (self.flags & 0xFF) in (S_ZEROFILL, 0xC, 0x12)

    def __repr__(self):
        return "<%s,%s @%#x+%#x>" % (self.segname, self.sectname, self.addr, self.size)


class Segment:
    def __init__(self, name, vmaddr, vmsize, fileoff, filesize, maxprot, initprot):
        self.name, self.vmaddr, self.vmsize = name, vmaddr, vmsize
        self.fileoff, self.filesize = fileoff, filesize
        self.maxprot, self.initprot = maxprot, initprot
        self.sections = []

    def __repr__(self):
        return "<seg %s @%#x+%#x file %#x+%#x>" % (self.name, self.vmaddr, self.vmsize,
                                                  self.fileoff, self.filesize)


def _cstr(b):
    return b.split(b"\0", 1)[0].decode("latin-1")


class MachO:
    """A thin Mach-O image starting at `base` inside `data`."""

    def __init__(self, data, base=0):
        self.data = data
        self.base = base
        magic = struct.unpack_from("<I", data, base)[0]
        if magic == MH_MAGIC:
            self.is64 = False
            hdr = struct.unpack_from("<7I", data, base)
            hsize = 28
        elif magic == MH_MAGIC_64:
            self.is64 = True
            hdr = struct.unpack_from("<8I", data, base)
            hsize = 32
        else:
            raise ValueError("not a thin Mach-O (magic %#x)" % magic)
        (_, self.cputype, self.cpusubtype, self.filetype, self.ncmds,
         self.sizeofcmds, self.flags) = hdr[:7]
        self.cpusubtype &= 0x00FFFFFF
        self.header_size = hsize
        self.segments = []
        self.sections = []
        self.symtab = None
        self.function_starts_cmd = None
        self.dylib_id = None
        self.loadcmds = []
        off = base + hsize
        for _ in range(self.ncmds):
            cmd, cmdsize = struct.unpack_from("<II", data, off)
            self.loadcmds.append((cmd, off, cmdsize))
            if cmd == LC_SEGMENT:
                f = struct.unpack_from("<16s8I", data, off + 8)
                seg = Segment(_cstr(f[0]), f[1], f[2], f[3], f[4], f[5], f[6])
                nsects = f[7]
                so = off + 56
                for _i in range(nsects):
                    s = struct.unpack_from("<16s16s9I", data, so)
                    sec = Section(_cstr(s[1]), _cstr(s[0]), s[2], s[3], s[4], s[8])
                    seg.sections.append(sec)
                    self.sections.append(sec)
                    so += 68
                self.segments.append(seg)
            elif cmd == LC_SEGMENT_64:
                f = struct.unpack_from("<16s4Q4I", data, off + 8)
                seg = Segment(_cstr(f[0]), f[1], f[2], f[3], f[4], f[5], f[6])
                nsects = f[7]
                so = off + 72
                for _i in range(nsects):
                    s = struct.unpack_from("<16s16s2Q8I", data, so)
                    sec = Section(_cstr(s[1]), _cstr(s[0]), s[2], s[3], s[4], s[8])
                    seg.sections.append(sec)
                    self.sections.append(sec)
                    so += 80
                self.segments.append(seg)
            elif cmd == LC_SYMTAB:
                self.symtab = struct.unpack_from("<4I", data, off + 8)
            elif cmd == LC_FUNCTION_STARTS:
                self.function_starts_cmd = struct.unpack_from("<2I", data, off + 8)
            elif cmd == LC_ID_DYLIB:
                nameoff = struct.unpack_from("<I", data, off + 8)[0]
                self.dylib_id = _cstr(data[off + nameoff:off + cmdsize])
            off += cmdsize

    # ------------------------------------------------------------ helpers
    @property
    def arch_name(self):
        if self.cputype == CPU_TYPE_ARM:
            return SUBTYPE_NAMES.get(self.cpusubtype, "arm?%d" % self.cpusubtype)
        if self.cputype == CPU_TYPE_ARM64:
            return "arm64"
        return "cpu%#x" % self.cputype

    def segment(self, name):
        for s in self.segments:
            if s.name == name:
                return s
        return None

    def section(self, seg, sect):
        for s in self.sections:
            if s.segname == seg and s.sectname == sect:
                return s
        return None

    def vm_to_off(self, addr, file_base=None):
        """File offset (relative to the start of `data`) for a vmaddr."""
        fb = self.base if file_base is None else file_base
        for s in self.segments:
            if s.vmaddr <= addr < s.vmaddr + s.filesize:
                return fb + s.fileoff + (addr - s.vmaddr)
        return None

    def off_to_vm(self, off, file_base=None):
        fb = self.base if file_base is None else file_base
        rel = off - fb
        for s in self.segments:
            if s.fileoff <= rel < s.fileoff + s.filesize:
                return s.vmaddr + (rel - s.fileoff)
        return None

    def symbols(self, linkedit_data=None, linkedit_base=None):
        """Yield (name, value, type, sect). Offsets in symtab are relative to
        the file start (base) unless an alternate linkedit buffer is given."""
        if not self.symtab:
            return
        symoff, nsyms, stroff, strsize = self.symtab
        buf = self.data if linkedit_data is None else linkedit_data
        b = self.base if linkedit_base is None else linkedit_base
        esz = 16 if self.is64 else 12
        for i in range(nsyms):
            o = b + symoff + i * esz
            if self.is64:
                strx, ntype, nsect, ndesc, val = struct.unpack_from("<IBBHQ", buf, o)
            else:
                strx, ntype, nsect, ndesc, val = struct.unpack_from("<IBBhI", buf, o)
            name = _cstr(buf[b + stroff + strx:b + stroff + strx + 512]) if strx else ""
            # N_ARM_THUMB_DEF (0x0008) marks Thumb functions in 32-bit ARM
            if not self.is64 and (ndesc & 0x0008):
                val |= 1
            yield name, val, ntype, nsect

    def function_starts(self, linkedit_data=None, linkedit_base=None):
        """Addresses from LC_FUNCTION_STARTS (thumb bit as encoded)."""
        if not self.function_starts_cmd:
            return []
        off, size = self.function_starts_cmd
        buf = self.data if linkedit_data is None else linkedit_data
        b = self.base if linkedit_base is None else linkedit_base
        text = self.segment("__TEXT")
        addr = text.vmaddr if text else 0
        out = []
        p = b + off
        end = p + size
        while p < end:
            v = 0
            shift = 0
            while True:
                byte = buf[p]
                p += 1
                v |= (byte & 0x7F) << shift
                shift += 7
                if not byte & 0x80:
                    break
            if v == 0:
                break
            addr += v
            out.append(addr)
        return out


def thin_slices(data):
    """Yield (offset, MachO) for every slice of a thin or fat file."""
    magic = struct.unpack_from(">I", data, 0)[0]
    if magic in (FAT_MAGIC, FAT_MAGIC_64):
        n = struct.unpack_from(">I", data, 4)[0]
        for i in range(n):
            if magic == FAT_MAGIC:
                _ct, _cs, off, _size, _al = struct.unpack_from(">5I", data, 8 + i * 20)
            else:
                _ct, _cs, off, _size, _al, _r = struct.unpack_from(">IIQQII", data, 8 + i * 32)
            yield off, MachO(data, off)
    else:
        m = struct.unpack_from("<I", data, 0)[0]
        if m in (MH_MAGIC, MH_MAGIC_64):
            yield 0, MachO(data, 0)


def is_macho(data):
    if len(data) < 8:
        return False
    be = struct.unpack_from(">I", data, 0)[0]
    le = struct.unpack_from("<I", data, 0)[0]
    if be in (FAT_MAGIC, FAT_MAGIC_64):
        # Java class files share CAFEBABE; fat headers have a small count
        return struct.unpack_from(">I", data, 4)[0] < 32
    return le in (MH_MAGIC, MH_MAGIC_64)

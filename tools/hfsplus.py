#!/usr/bin/env python3
"""
hfsplus.py - read-only HFS+/HFSX reader, enough to list and extract files from
an iOS rootfs partition (catalog + extents-overflow B-trees, fork extents).

  hfsplus.py ls      disk.raw  part_byte_offset  /path
  hfsplus.py extract disk.raw  part_byte_offset  /path  out
  hfsplus.py find    disk.raw  part_byte_offset  substr
"""
import struct
import sys

BE = ">"


def u16(b, o): return struct.unpack_from(BE + "H", b, o)[0]
def u32(b, o): return struct.unpack_from(BE + "I", b, o)[0]
def u64(b, o): return struct.unpack_from(BE + "Q", b, o)[0]


class Fork:
    """HFSPlusForkData: logicalSize, clumpSize, totalBlocks, 8 extents."""
    def __init__(self, b, o):
        self.logical = u64(b, o)
        self.total_blocks = u32(b, o + 12)
        self.extents = [(u32(b, o + 16 + i * 8), u32(b, o + 20 + i * 8))
                        for i in range(8)]


class HFS:
    def __init__(self, path, part_off):
        self.f = open(path, "rb")
        self.base = part_off
        vh = self._read(1024, 512)
        sig = vh[:2]
        if sig not in (b"H+", b"HX"):
            raise ValueError("not HFS+/HFSX: %r" % sig)
        self.block_size = u32(vh, 40)
        self.extents_fork = Fork(vh, 192)
        self.catalog_fork = Fork(vh, 272)
        self.attributes_fork = Fork(vh, 352)
        self.case_sensitive = (sig == b"HX")
        # extents-overflow tree (needed for fragmented big files e.g. the cache)
        self._ext_extents = self._all_extents(self.extents_fork, cnid=3, ford=0)
        self._ext_node = self._bt_open(self._ext_extents)
        self._cat_extents = self._all_extents(self.catalog_fork, cnid=4, ford=0)
        self._cat_node = self._bt_open(self._cat_extents)
        self._attr_node = None
        if self.attributes_fork.total_blocks:
            ax = self._all_extents(self.attributes_fork, cnid=8, ford=0)
            self._attr_node = self._bt_open(ax)
        self._index()
        self._attr_index()

    def _index(self):
        """One pass over the catalog leaves: {parentID: {name: body}}."""
        self.by_parent = {}
        bt = self._cat_node
        for nid in range(bt["total"]):
            nd = self._bt_node(bt, nid)
            if nd is None or nd["kind"] != 0xFF:
                continue
            for key, body in nd["records"]:
                if len(key) < 8:
                    continue
                parent = u32(key, 2)
                nlen = u16(key, 6)
                name = key[8:8 + nlen * 2].decode("utf-16-be")
                rtype = u16(body, 0) if body else 0
                if rtype in (1, 2):   # folder or file (skip thread records 3/4)
                    self.by_parent.setdefault(parent, {})[name] = body

    def _attr_index(self):
        """Map fileID -> com.apple.decmpfs attribute data (inline records)."""
        self.decmpfs = {}
        if not self._attr_node:
            return
        bt = self._attr_node
        for nid in range(bt["total"]):
            nd = self._bt_node(bt, nid)
            if nd is None or nd["kind"] != 0xFF:
                continue
            for key, body in nd["records"]:
                # HFSPlusAttrKey: keyLength(2), pad(2), fileID(4), startBlock(4),
                #                 attrNameLen(2), attrName[](utf16-be)
                if len(key) < 14:
                    continue
                fid = u32(key, 4)
                nlen = u16(key, 12)
                aname = key[14:14 + nlen * 2].decode("utf-16-be", "replace")
                if aname != "com.apple.decmpfs":
                    continue
                # inline attr record: recordType(4)==0x10, reserved(8),
                #                      attrSize(4), attrData[]
                if u32(body, 0) != 0x10:
                    continue
                asize = u32(body, 12)
                self.decmpfs[fid] = body[16:16 + asize]

    # ---- low level -----------------------------------------------------------
    def _read(self, off, n):
        self.f.seek(self.base + off)
        return self.f.read(n)

    def _read_blocks(self, extents, length):
        out = bytearray()
        for start, cnt in extents:
            if cnt == 0:
                continue
            out += self._read(start * self.block_size, cnt * self.block_size)
            if len(out) >= length:
                break
        return bytes(out[:length])

    # ---- extents overflow ----------------------------------------------------
    def _all_extents(self, fork, cnid, ford):
        """Fork extents plus any continuation records from the overflow tree."""
        exts = [e for e in fork.extents if e[1]]
        got = sum(c for _, c in exts)
        if got >= fork.total_blocks or not hasattr(self, "_ext_node"):
            return exts
        # search extents overflow B-tree for (cnid, ford, startBlock) records
        more = self._ext_lookup(cnid, ford, got)
        return exts + more

    def _ext_lookup(self, cnid, ford, start_block):
        exts = []
        # linear leaf scan (the extents-overflow tree is small)
        for nid in range(self._ext_node["total"]):
            nd = self._bt_node(self._ext_node, nid)
            if nd is None or nd["kind"] != 0xFF:  # leaf
                continue
            for key, rec in nd["records"]:
                # extent key: keyLen(2), forkType(1), pad(1), fileID(4), startBlock(4)
                if len(key) < 10:
                    continue
                k_fork = key[2]
                k_cnid = u32(key, 4)
                k_start = u32(key, 8)
                if k_cnid == cnid and k_fork == ford:
                    for i in range(8):
                        sb = u32(rec, i * 8)
                        cb = u32(rec, i * 8 + 4)
                        if cb:
                            exts.append((sb, cb))
        return exts

    # ---- B-tree --------------------------------------------------------------
    def _bt_open(self, extents):
        node0 = self._read_blocks(extents, 512)
        # BTHeaderRec starts at offset 14 (after the 14-byte BTNodeDescriptor):
        #   rootNode@2, nodeSize@18, totalNodes@22
        nsize = u16(node0, 14 + 18)
        root = u32(node0, 14 + 2)
        total = u32(node0, 14 + 22)
        self._node_size = nsize
        full = self._read_blocks(extents, nsize * total)
        info = {"data": full, "nsize": nsize, "root": root, "total": total}
        self._ext_root = root
        self._ext_total = total
        return info

    def _bt_node(self, bt, nid):
        ns = bt["nsize"]
        off = nid * ns
        data = bt["data"][off:off + ns]
        if len(data) < 14:
            return None
        kind = data[8]
        nrec = u16(data, 10)
        # record offsets live at the end of the node (2 bytes each, reversed)
        offs = []
        for i in range(nrec + 1):
            offs.append(u16(data, ns - 2 * (i + 1)))
        recs = []
        for i in range(nrec):
            s, e = offs[i], offs[i + 1]
            rec = data[s:e]
            klen = u16(rec, 0)
            key = rec[0:2 + klen]
            body = rec[2 + klen:]
            if (2 + klen) % 2:
                body = rec[2 + klen + 1:]   # pad to even
            recs.append((key, body))
        return {"kind": kind, "records": recs}

    # ---- catalog -------------------------------------------------------------
    def _fold(self, s):
        return s if self.case_sensitive else s.lower()

    def _lookup(self, parent, name):
        kids = self.by_parent.get(parent)
        if not kids:
            return None
        if name in kids:
            return kids[name]
        if not self.case_sensitive:
            want = name.lower()
            for k, v in kids.items():
                if k.lower() == want:
                    return v
        return None

    def _leaf_children(self, parent):
        return [(nm, b) for nm, b in self.by_parent.get(parent, {}).items()]

    def resolve(self, path):
        """Return (cnid, record_body, is_dir) for an absolute path."""
        cnid = 2  # root folder CNID
        if path.strip("/") == "":
            return 2, None, True
        body = None
        for part in path.strip("/").split("/"):
            body = self._lookup(cnid, part)
            if body is None:
                return None
            rtype = u16(body, 0)
            if rtype == 1:      # folder
                cnid = u32(body, 8)  # folderID
            elif rtype == 2:    # file
                cnid = u32(body, 8)
            else:
                return None
        rtype = u16(body, 0)
        return cnid, body, rtype == 1

    def ls(self, path):
        r = self.resolve(path)
        if not r:
            return None
        cnid, body, is_dir = r
        if not is_dir:
            return [(path.rsplit("/", 1)[-1], False, Fork(body, 88).logical)]
        out = []
        for nm, b in self._leaf_children(cnid):
            rtype = u16(b, 0)
            if rtype == 1:
                out.append((nm, True, 0))
            elif rtype == 2:
                out.append((nm, False, Fork(b, 88).logical))
        return sorted(out)

    def raw_ranges(self, path):
        """Absolute (disk_byte_offset, length) ranges of an *uncompressed*
        file's data fork, for in-place patching of the whole-disk image.
        Raises if the file is decmpfs-compressed (no plain data fork)."""
        r = self.resolve(path)
        if not r or r[2]:
            raise FileNotFoundError(path)
        body, cnid = r[1], r[0]
        if (body[41] & 0x20) and cnid in self.decmpfs:
            raise ValueError("%s is decmpfs-compressed; no plain data fork" % path)
        dfork = Fork(body, 88)
        exts = self._all_extents(dfork, cnid=cnid, ford=0)
        out = []
        remaining = dfork.logical
        for start, cnt in exts:
            if cnt == 0 or remaining <= 0:
                continue
            nbytes = min(cnt * self.block_size, remaining)
            out.append((self.base + start * self.block_size, nbytes))
            remaining -= nbytes
        return out

    def read_file(self, path):
        r = self.resolve(path)
        if not r or r[2]:
            raise FileNotFoundError(path)
        body = r[1]
        cnid = r[0]
        own_flags = body[41]
        if (own_flags & 0x20) and cnid in self.decmpfs:   # UF_COMPRESSED
            return self._decmpfs(cnid, body)
        dfork = Fork(body, 88)   # file record: dataFork at +88
        exts = self._all_extents(dfork, cnid=cnid, ford=0)
        return self._read_blocks(exts, dfork.logical)

    def _decmpfs(self, cnid, body):
        import zlib
        attr = self.decmpfs[cnid]
        if attr[:4] != b"fpmc":
            raise ValueError("bad decmpfs magic for cnid %d" % cnid)
        ctype = u32le = struct.unpack_from("<I", attr, 4)[0]
        usize = struct.unpack_from("<Q", attr, 8)[0]
        payload = attr[16:]
        if ctype == 3:            # zlib, inline in the xattr
            if payload[:1] == b"\xff":
                return payload[1:1 + usize]
            return zlib.decompress(payload)[:usize]
        if ctype == 4:            # zlib, chunked in the resource fork
            rfork = Fork(body, 168)   # resource fork at +168
            exts = self._all_extents(rfork, cnid=cnid, ford=0xFF)
            rsrc = self._read_blocks(exts, rfork.logical)
            return self._decmpfs_rsrc(rsrc, usize)
        if ctype in (7, 8, 9, 10):
            raise NotImplementedError("decmpfs LZVN/LZFSE (type %d) cnid %d"
                                      % (ctype, cnid))
        raise ValueError("decmpfs type %d not handled" % ctype)

    def _decmpfs_rsrc(self, rsrc, usize):
        import zlib
        # Mac resource-fork header (big-endian): dataOffset, mapOffset, ...
        data_off = u32(rsrc, 0)
        # at data_off: BE total length, then the CMPFS block table whose entry
        # offsets are relative to (data_off + 4), little-endian.
        base = data_off + 4
        nblocks = struct.unpack_from("<I", rsrc, base)[0]
        out = bytearray()
        for i in range(nblocks):
            boff, blen = struct.unpack_from("<II", rsrc, base + 4 + i * 8)
            chunk = rsrc[base + boff:base + boff + blen]
            out += chunk[1:] if chunk[:1] == b"\xff" else zlib.decompress(chunk)
        return bytes(out[:usize])


def main():
    a = sys.argv
    if len(a) < 4:
        print(__doc__)
        sys.exit(1)
    cmd, disk, poff = a[1], a[2], int(a[3])
    h = HFS(disk, poff)
    if cmd == "ls":
        for nm, isdir, sz in (h.ls(a[4]) or []):
            print("%s%s" % (nm + "/" if isdir else nm,
                            "" if isdir else "  (%d)" % sz))
    elif cmd == "extract":
        data = h.read_file(a[4])
        open(a[5], "wb").write(data)
        print("wrote %s (%d bytes)" % (a[5], len(data)))
    elif cmd == "find":
        # breadth-first name search
        sub = a[4].lower()
        stack = [("/", 2)]
        seen = 0
        while stack and seen < 200000:
            p, cnid = stack.pop()
            for nm, b in h._leaf_children(cnid):
                seen += 1
                rtype = u16(b, 0)
                full = p.rstrip("/") + "/" + nm
                if sub in nm.lower():
                    print(full, "/" if rtype == 1 else "")
                if rtype == 1:
                    stack.append((full, u32(b, 8)))
    else:
        print(__doc__)


if __name__ == "__main__":
    main()

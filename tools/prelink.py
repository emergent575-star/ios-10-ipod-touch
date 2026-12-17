"""
prelink.py - read (and rewrite) the __PRELINK_INFO plist of a kernelcache.

Apple's prelink XML uses ID="n" / IDREF="n" attributes to share values, so
plain plistlib cannot read it.  parse_prelink() returns the list of kext
info dicts with IDREFs resolved; kext_table() pairs each with its Mach-O.
"""
import xml.etree.ElementTree as ET

from machoparse import MachO


def _val(el, ids):
    if "IDREF" in el.attrib:
        return ids[el.attrib["IDREF"]]
    t = el.tag
    if t == "dict":
        d = {}
        it = list(el)
        for k, v in zip(it[0::2], it[1::2]):
            d[k.text] = _val(v, ids)
        r = d
    elif t == "array":
        r = [_val(c, ids) for c in el]
    elif t == "integer":
        r = int(el.text.strip(), 0)
    elif t == "string":
        r = el.text or ""
    elif t == "true":
        r = True
    elif t == "false":
        r = False
    elif t == "data":
        import base64
        r = base64.b64decode(el.text or "")
    else:
        r = el.text
    if "ID" in el.attrib:
        ids[el.attrib["ID"]] = r
    return r


def parse_prelink(kernel_data, m=None):
    m = m or MachO(kernel_data)
    seg = m.segment("__PRELINK_INFO")
    raw = bytes(kernel_data[seg.fileoff:seg.fileoff + seg.filesize]).rstrip(b"\0")
    root = ET.fromstring(raw)
    top = _val(root[0] if root.tag == "plist" else root, {})
    return top


def kext_table(kernel_data, m=None):
    """[(bundle_id, info_dict, MachO or None)] for every prelinked kext."""
    m = m or MachO(kernel_data)
    top = parse_prelink(kernel_data, m)
    out = []
    for info in top.get("_PrelinkInfoDictionary", []):
        km = None
        la = info.get("_PrelinkExecutableLoadAddr")
        if la is not None:
            off = m.vm_to_off(la)
            if off is not None:
                try:
                    km = MachO(kernel_data, off)
                except ValueError:
                    km = None
        out.append((info.get("CFBundleIdentifier", "?"), info, km))
    return out

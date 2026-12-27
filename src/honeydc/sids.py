# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""SIDs and self-relative security descriptors (MS-DTYP)."""
import struct
import uuid

EVERYONE, ANONYMOUS, AUTH_USERS, SYSTEM, ENTERPRISE_DCS, SELF, CREATOR = (
    "S-1-1-0", "S-1-5-7", "S-1-5-11", "S-1-5-18", "S-1-5-9", "S-1-5-10", "S-1-3-0")
FULL, READ, GENERIC_READ_DS = 0xF01FF, 0x20094, 0x20094


def pack(sid):
    parts = [int(x) for x in sid.split("-")[1:]]
    subs = parts[2:]
    return bytes([parts[0], len(subs)]) + parts[1].to_bytes(6, "big") + b"".join(struct.pack("<I", x) for x in subs)


def unpack(raw):
    """Text form, or "" when raw is not a SID."""
    if len(raw) < 8 or len(raw) != 8 + 4 * raw[1]:
        return ""
    return "S-%d-%d" % (raw[0], int.from_bytes(raw[2:8], "big")) + "".join(
        "-%d" % x for x in struct.unpack_from("<%dI" % raw[1], raw, 8))


def ace(sid, mask, flags=0, guid=None):
    """Access-allowed entry; with guid an object entry for that property, class or extended right."""
    s = pack(sid)
    if guid:
        body = struct.pack("<II", mask, 1) + uuid.UUID(guid).bytes_le + s
        return struct.pack("<BBH", 5, flags, 4 + len(body)) + body
    return struct.pack("<BBH", 0, flags, 8 + len(s)) + struct.pack("<I", mask) + s


def descriptor(owner, group, aces, protected=False, parts=7):
    """parts: 1 owner, 2 group, 4 DACL, as in the SD flags control."""
    o, g = pack(owner) if parts & 1 else b"", pack(group) if parts & 2 else b""
    body = b"".join(aces)
    acl = struct.pack("<BBHHH", 4, 0, 8 + len(body), len(aces), 0) + body if parts & 4 else b""
    ctl = 0x8000 | (0x4 if parts & 4 else 0) | (0x1000 if protected and parts & 4 else 0x400 if parts & 4 else 0)
    pos = 20
    offs = []
    for blob in (o, g, acl):
        offs.append(pos if blob else 0)
        pos += len(blob)
    return struct.pack("<BBHIIII", 1, 0, ctl, offs[0], offs[1], 0, offs[2]) + o + g + acl

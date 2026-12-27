# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""The PAC (MS-PAC): name, groups and SID of the user, signed, inside every ticket. Windows reads rights from it."""
import struct
import time

from . import crypto, sids
from .ntlm import filetime
from .world import DAY, G_BUILTIN, G_DOMLOCAL, NO_EXPIRE, NO_PREAUTH, Computer

LOGON_INFO, SERVER_SUM, KDC_SUM, CLIENT_INFO, UPN_INFO, TICKET_SUM, ATTRIBUTES, REQUESTOR, FULL_SUM = 1, 6, 7, 10, 12, 16, 17, 18, 19
NEVER, SUM_USAGE = 0x7FFFFFFFFFFFFFFF, 17
KINDS = {crypto.RC4_HMAC: (0xFFFFFF76, 16), crypto.AES128: (15, 12), crypto.AES256: (16, 12)}         # checksum type, size


class Ndr:
    """Enough NDR for one structure: its fixed part, then everything its pointers point to, in the same order."""

    def __init__(self):
        self.fixed, self.later, self.ref = b"", b"", 0x20000

    def add(self, fmt, *values):
        self.fixed += struct.pack("<" + fmt, *values)

    def pointer(self, body):
        if body is None:
            return self.add("I", 0)
        self.ref += 4
        self.add("I", self.ref)
        self.later += body + bytes(-len(body) % 4)

    def string(self, s, spare=0):
        raw = s.encode("utf-16le")
        n = len(raw) // 2
        self.add("HH", 2 * n, 2 * (n + spare))
        self.pointer(struct.pack("<III", n + spare, 0, n) + raw)

    def done(self):
        body = struct.pack("<I", 0x20000) + self.fixed + self.later
        body += bytes(-len(body) % 8)
        return bytes.fromhex("01100800cccccccc") + struct.pack("<II", len(body), 0) + body


def _sid(text):
    raw = sids.pack(text)
    return struct.pack("<I", raw[1]) + raw


def _rids(rids):
    return struct.pack("<I", len(rids)) + b"".join(struct.pack("<II", r, 7) for r in rids) if rids else None


def logon_info(w, acc, now):
    machine = isinstance(acc, Computer)
    primary = (516 if acc.dc else 515) if machine else 513
    groups = [g for g in w.groups_of(acc.sam, nested=True) if g.kind != G_BUILTIN]
    own = [primary] + sorted({g.rid for g in groups if g.kind != G_DOMLOCAL} - {primary})
    local = sorted(g.rid for g in groups if g.kind == G_DOMLOCAL)
    if machine:
        changed, flags, full = acc.created, 0x100 if acc.dc else 0x80, ""
    else:
        changed, full = w.password_set(acc, now), " ".join(filter(None, (acc.first, acc.last)))
        flags = 0x10 | (0x200 if acc.uac & NO_EXPIRE else 0) | (0x10000 if acc.uac & NO_PREAUTH else 0)
    n = Ndr()
    n.add("6Q", filetime(now), NEVER, NEVER, filetime(changed), filetime(changed + DAY),
          NEVER if machine or flags & 0x200 else filetime(changed + w.password_expires))
    for s in (acc.sam, full, "", "", "", ""):                           # name, full name, script, profile, home, home drive
        n.string(s)
    n.add("HHIII", 0 if machine else min(acc.logons, 65535), 0, acc.rid, primary, len(own))
    n.pointer(_rids(own))
    n.add("I16s", 0x20 | (0x200 if local else 0), b"")
    n.string(w.host, 1)
    n.string(w.netbios, 1)
    n.pointer(_sid(w.sid))
    n.add("8xIIQQIII", flags, 0, 0, 0, 0, 0, 1)
    n.pointer(struct.pack("<III", 1, 0x30000, 7) + _sid("S-1-18-1"))    # identity asserted by the domain controller
    n.pointer(_sid(w.sid) if local else None)
    n.add("I", len(local))
    n.pointer(_rids(local))
    return n.done()


def client_info(acc, authtime):
    name = acc.sam.encode("utf-16le")
    return struct.pack("<QH", filetime(authtime), len(name)) + name


def upn_info(w, acc):
    made_up = isinstance(acc, Computer) or acc.rid <= 1000               # no userPrincipalName in the directory
    fields = [("%s@%s" % (acc.sam, w.dns)).encode("utf-16le"), w.realm.encode("utf-16le"), acc.sam.encode("utf-16le"),
              sids.pack(w.sid_of(acc))]
    body, at = b"", []
    for f in fields:
        at += [len(f), 24 + len(body)]
        body += f + bytes(-len(f) % 8)
    return struct.pack("<4HI4H4x", *at[:4], 2 | made_up, *at[4:]) + body


def _join(parts):
    head, body, at = struct.pack("<II", len(parts), 0), b"", 8 + 16 * len(parts)
    for kind, data in parts:
        head += struct.pack("<IIQ", kind, len(data), at + len(body))
        body += data + bytes(-len(data) % 8)
    return head + body


def _sign(etype, key, data):
    kind, size = KINDS[etype]
    if data is None:
        return struct.pack("<I", kind) + bytes(size)
    mac = crypto.hmac_md5_checksum if etype == crypto.RC4_HMAC else crypto.krb_checksum
    return struct.pack("<I", kind) + mac(key, SUM_USAGE, data)


def build(w, acc, authtime, service, kdc, ticket=None):
    """service and kdc: (encryption type, key). ticket: the ticket's bytes with a one-byte PAC, or None in a TGT."""
    parts = [(LOGON_INFO, logon_info(w, acc, int(time.time()))), (CLIENT_INFO, client_info(acc, authtime)), (UPN_INFO, upn_info(w, acc))]
    if ticket is None:
        parts += [(ATTRIBUTES, struct.pack("<II", 2, 1)), (REQUESTOR, sids.pack(w.sid_of(acc)))]
    sums = {SERVER_SUM: _sign(*service, None), KDC_SUM: _sign(*kdc, None)}
    if ticket is not None:
        sums[TICKET_SUM], sums[FULL_SUM] = _sign(*kdc, ticket), _sign(*kdc, None)
        sums[FULL_SUM] = _sign(*kdc, _join(parts + list(sums.items())))
    signed = _sign(*service, _join(parts + list(sums.items())))         # made while the first two are still zero
    sums[SERVER_SUM], sums[KDC_SUM] = signed, _sign(*kdc, signed[4:])
    return _join(parts + list(sums.items()))

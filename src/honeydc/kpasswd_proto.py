# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Kerberos password change and reset (RFC 3244), port 464. A change seems to work: the new password is then valid for
that source only. The honeytokens keep theirs, or they would no longer prove where a password was stolen."""
import re
import struct

from . import auth, ber, kerberos
from .kerberos import Refused, enc_data, fields, inner, names, tagged
from .world import DAY, Computer

SUCCESS, MALFORMED, HARD_ERROR, AUTH_ERROR, POLICY, ACCESS_DENIED, BAD_VERSION, NEEDS_INITIAL = range(8)
CODES = ("success", "malformed", "no-such-account", "auth-error", "policy", "access-denied", "bad-version", "needs-initial-ticket")
CHANGE, SET, INITIAL = 1, 0xFF80, 0x00400000
MIN_LENGTH, HISTORY = 7, 24                                             # the default domain policy


def weak(password, account):
    kinds = sum(bool(re.search(p, password)) for p in ("[a-z]", "[A-Z]", "[0-9]", "[^A-Za-z0-9]"))
    return len(password) < MIN_LENGTH or kinds < 3 or (len(account) > 2 and account.lower() in password.lower())


def _policy(w):
    """What a domain controller explains when a password is too weak."""
    return struct.pack(">HIIIQQ", 0, MIN_LENGTH, HISTORY, 1, w.password_expires * 10**7, DAY * 10**7)


def decide(c, me, target, password, stale=False):
    """The account `me` sets a password for `target`; stale: it did not log on just for that. -> (result code, explanation)."""
    w = c.ctx.world
    acc, state = c.ctx.auth.lookup(target)
    if state == auth.UNKNOWN:
        return HARD_ERROR, b""
    if acc is me:
        if stale:
            return NEEDS_INITIAL, b""
    elif not w.is_admin(me):
        return ACCESS_DENIED, b""
    if isinstance(acc, Computer) or state == auth.DISABLED or acc.token:
        return ACCESS_DENIED, b""
    if weak(password, acc.sam):
        return POLICY, _policy(w)
    c.ctx.auth.change(c.src, acc, password)
    return SUCCESS, b""


def _address(ip):
    parts = ip.split(".")
    if len(parts) != 4:
        parts = ["0"] * 4
    return ber.seq(tagged(0, ber.enc_int(2)), tagged(1, ber.octets(bytes(map(int, parts)))))


def answer(c, data):
    if len(data) < 6:
        raise ValueError("short password change request")
    total, version, n = struct.unpack_from(">HHH", data)
    if total != len(data) or 6 + n >= total:
        raise ValueError("wrong lengths in a password change request")
    try:
        return _answer(c, version, data[6:6 + n], data[6 + n:])
    except (KeyError, IndexError) as e:
        raise ValueError("malformed password change request") from e


def _answer(c, version, ap_req, priv):
    w = c.ctx.world
    pack = lambda ap, rest: struct.pack(">HHH", 6 + len(ap) + len(rest), 1, len(ap)) + ap + rest
    try:
        who = kerberos.Accepted(w, ap_req, 11, w.users["krbtgt"])
        if [x.lower() for x in who.service] != ["kadmin", "changepw"]:
            raise Refused("AP_ERR_MODIFIED")
        etype, key = who.subkey or (who.etype, who.key)
        plain = kerberos.decrypt(etype, key, 13, enc_data(fields(inner(ber.dec(priv)[1]))[3])[1])
        if plain is None:
            raise Refused("AP_ERR_BAD_INTEGRITY")
    except Refused as r:
        c.emit("kerberos.password_change", refused=r.name)
        return pack(b"", kerberos.error(w, r.name, sname=kerberos.principal(2, "kadmin", "changepw"),
                                        edata=struct.pack(">H", AUTH_ERROR)))
    sent = fields(inner(ber.dec(plain)[1]))
    body, target = inner(sent[0]), who.client
    if version == SET:
        f = fields(inner(body))
        body, target = inner(f[0]), "/".join(names(f[1])) if 1 in f else target
    password = body.decode("utf-8", "replace")
    code, why = BAD_VERSION, b""
    if version in (CHANGE, SET):
        code, why = decide(c, who.account, target, password, version == CHANGE and not who.flags & INITIAL)
    c.emit("kerberos.password_change", user=who.client, target=target[:256], new_password=password[:256], result=CODES[code])
    from .server import local_ip
    here = c.ctx.public_ip or (local_ip(c.src) if c.info.dest_ip in ("0.0.0.0", "::") else c.info.dest_ip)
    part = ber.enc(0x7C, ber.seq(tagged(0, ber.octets(struct.pack(">H", code) + why)), *(tagged(i, sent[i]) for i in (1, 2) if i in sent),
                                 tagged(3, ber.enc_int(who.seq)), tagged(4, _address(here))))
    reply = ber.enc(0x75, ber.seq(tagged(0, ber.enc_int(5)), tagged(1, ber.enc_int(21)),
                                  tagged(3, kerberos.sealed(etype, key, 13, part))))
    return pack(who.ap_rep(), reply)


def datagram(c, data):
    out = answer(c, data)
    return out if len(out) <= len(data) + 16 else None                   # nothing to gain for reflection


async def handle(c):
    while True:
        n = struct.unpack(">I", await c.exactly(4))[0]
        if n > 65535:
            raise ValueError("password change request too long")
        out = answer(c, await c.exactly(n))
        await c.send(struct.pack(">I", len(out)) + out)

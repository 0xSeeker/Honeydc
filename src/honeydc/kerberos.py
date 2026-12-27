# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Key distribution centre (RFC 4120): who exists, who logged on, and tickets. Two honeytokens are given away here on
purpose: an account that needs no pre-authentication (AS-REP roasting) and a service account (Kerberoasting). Their
passwords can be cracked offline; a logon with one proves it was."""
import calendar
import os
import struct
import time

from . import auth, ber, crypto, ntlm, pac
from .crypto import AES128, AES256, RC4_HMAC
from .world import NO_PREAUTH, Computer

ERR = {"C_PRINCIPAL_UNKNOWN": 6, "S_PRINCIPAL_UNKNOWN": 7, "NEVER_VALID": 11, "BADOPTION": 13, "ETYPE_NOSUPP": 14, "CLIENT_REVOKED": 18,
       "PREAUTH_FAILED": 24, "PREAUTH_REQUIRED": 25, "AP_ERR_BAD_INTEGRITY": 31, "AP_ERR_TKT_EXPIRED": 32,
       "AP_ERR_SKEW": 37, "AP_ERR_MODIFIED": 41, "RESPONSE_TOO_BIG": 52, "GENERIC": 60, "WRONG_REALM": 68}
PA_TGS_REQ, PA_ENC_TIMESTAMP, PA_ETYPE_INFO2, PA_PAC_REQUEST, PA_FOR_USER, PA_ENC_REP, PA_ENCTYPES = 1, 2, 19, 128, 129, 149, 165
TGT_FLAGS, SERVICE_FLAGS, NO_PREAUTH_FLAGS = 0x40E10000, 0x40A50000, 0x40C10000
HOST_SERVICES = {"cifs", "http", "rpcss", "wsman", "dns", "dnscache", "schedule", "time", "www", "termsrv", "netlogon"}
LIFE, RENEW, SKEW = 36000, 7 * 86400, 300
FORWARDABLE, RENEWABLE, CANONICALIZE = 0x40000000, 0x00800000, 0x00010000


class Refused(Exception):
    def __init__(self, name, edata=None):
        super().__init__(name)
        self.name, self.edata = name, edata


# ------------------------------------------------------------------------------------------- ASN.1

def fields(content):
    """[n] -> the encoded value inside, for a SEQUENCE's content."""
    return {t & 0x1F: v for t, v in ber.children(content) if t & 0xE0 == 0xA0}


def inner(encoded):
    return ber.dec(encoded)[1]


def tagged(n, *items):
    return ber.enc(0xA0 | n, b"".join(items))


def text(s):
    return ber.enc(0x1B, s.encode("utf-8"))


def when(t):
    return ber.enc(0x18, time.strftime("%Y%m%d%H%M%SZ", time.gmtime(t)).encode())


def read_time(encoded):
    return calendar.timegm(time.strptime(inner(encoded).decode("latin-1"), "%Y%m%d%H%M%SZ"))


def principal(kind, *names):
    return ber.seq(tagged(0, ber.enc_int(kind)), tagged(1, ber.seq(*map(text, names))))


def names(encoded):
    return [v.decode("utf-8", "replace") for _, v in ber.children(inner(fields(inner(encoded))[1]))]


def bits(value):
    return ber.enc(0x03, b"\x00" + struct.pack(">I", value))


def key_info(etype, key):
    return ber.seq(tagged(0, ber.enc_int(etype)), tagged(1, ber.octets(key)))


def sealed(etype, key, usage, plain, kvno=None):
    ct = crypto.krb_encrypt(etype, key, usage, plain, os.urandom(16))
    return ber.seq(tagged(0, ber.enc_int(etype)), tagged(1, ber.enc_int(kvno)) if kvno else b"", tagged(2, ber.octets(ct)))


def enc_data(encoded):
    """EncryptedData -> (etype, ciphertext)."""
    f = fields(inner(encoded))
    return ber.dec_int(inner(f[0])), inner(f[2])


def decrypt(etype, key, usage, data):
    if etype not in (RC4_HMAC, AES128, AES256):
        return None
    return crypto.krb_decrypt(etype, key, usage, data)


# ----------------------------------------------------------------------------------------- tickets

def service_owner(world, name):
    """Account behind a service name, as the KDC resolves it."""
    table = world.__dict__.get("_spns")
    if table is None:
        table = {s.lower(): a for a in (*world.users.values(), *world.computers.values()) for s in a.spns}
        world.__dict__["_spns"] = table
    low = "/".join(name).lower().split("@")[0]
    if len(name) == 1 and "/" not in low:                                    # by account name, as impacket asks
        return world.find(name[0])
    kind, _, rest = low.partition("/")
    if kind == "krbtgt":
        return world.users["krbtgt"] if rest in (world.dns, world.netbios.lower()) else None
    if low in table:
        return table[low]
    return table.get("host/" + rest.split(":")[0].split("/")[0]) if kind in HOST_SERVICES else None


def _auth_data(kind, data):
    return ber.seq(ber.seq(tagged(0, ber.enc_int(kind)), tagged(1, ber.octets(data))))


def _ticket(world, owner, etype, sname, account, flags, session, authtime, start, end, renew, with_pac=True):
    def part(pac_data):
        return ber.enc(0x63, ber.seq(
            tagged(0, bits(flags)), tagged(1, key_info(*session)), tagged(2, text(world.realm)),
            tagged(3, principal(1, account.sam)), tagged(4, ber.seq(tagged(0, ber.enc_int(0)), tagged(1, ber.octets(b"")))),
            tagged(5, when(authtime)), tagged(6, when(start)), tagged(7, when(end)), tagged(8, when(renew)) if renew else b"",
            tagged(10, _auth_data(1, _auth_data(128, pac_data))) if pac_data else b""))         # AD-IF-RELEVANT, the PAC

    krbtgt = world.users["krbtgt"]
    service, kdc = (etype, world.key(owner, etype)), (AES256, world.key(krbtgt, AES256))
    data = pac.build(world, account, authtime, service, kdc, None if owner is krbtgt else part(b"\x00")) if with_pac else None
    return ber.enc(0x61, ber.seq(tagged(0, ber.enc_int(5)), tagged(1, text(world.realm)), tagged(2, sname),
                                 tagged(3, sealed(*service, 2, part(data), 1 if owner is world.dc else 2))))


def _reply(world, kind, client, ticket, reply_key, usage, session, nonce, sname, flags, authtime, start, end, renew, padata=b"",
           sealed_padata=b""):
    part = ber.enc(0x79 if kind == 11 else 0x7A, ber.seq(
        tagged(0, key_info(*session)), tagged(1, ber.seq(ber.seq(tagged(0, ber.enc_int(0)), tagged(1, when(start))))),
        tagged(2, nonce), tagged(4, bits(flags)), tagged(5, when(authtime)), tagged(6, when(start)), tagged(7, when(end)),
        tagged(8, when(renew)) if renew else b"", tagged(9, text(world.realm)), tagged(10, sname), sealed_padata))
    return ber.enc(0x60 | kind, ber.seq(
        tagged(0, ber.enc_int(5)), tagged(1, ber.enc_int(kind)), padata, tagged(3, text(world.realm)),
        tagged(4, principal(1, client)), tagged(5, ticket), tagged(6, sealed(*reply_key, usage, part))))


class Accepted:
    """A checked AP-REQ: who came, and the keys agreed with them."""

    def __init__(self, world, raw, usage, owner=None):
        try:
            f = fields(inner(ber.dec(raw)[1]))
            t = fields(inner(inner(f[3])))
        except (ValueError, IndexError, KeyError) as e:
            raise Refused("GENERIC") from e
        self.service = names(t[2])
        acc = service_owner(world, self.service)
        etype, data = enc_data(t[3])
        plain = decrypt(etype, world.key(acc, etype), 2, data) if acc and etype in (RC4_HMAC, AES128, AES256) else None
        if plain is None or (owner is not None and acc is not owner):               # forged, or made for somebody else
            raise Refused("AP_ERR_MODIFIED")
        p = fields(inner(ber.dec(plain)[1]))
        k = fields(inner(p[1]))
        self.etype, self.key = ber.dec_int(inner(k[0])), inner(k[1])
        self.client, self.account = names(p[3])[0], world.find(names(p[3])[0])
        self.authtime, self.end, self.renew = (read_time(p[i]) if i in p else None for i in (5, 7, 8))
        self.has_pac = 10 in p
        self.flags = int.from_bytes(inner(p[0])[1:5], "big")
        if self.end < time.time():
            raise Refused("AP_ERR_TKT_EXPIRED")
        plain = decrypt(self.etype, self.key, usage, enc_data(f[4])[1])
        if plain is None:
            raise Refused("AP_ERR_BAD_INTEGRITY")
        a = self.auth = fields(inner(ber.dec(plain)[1]))
        self.options = int.from_bytes(inner(f[2])[1:5], "big")
        self.subkey, self.seq = None, ber.dec_int(inner(a[7])) & 0xFFFFFFFF if 7 in a else 0
        if 6 in a:
            k = fields(inner(a[6]))
            self.subkey = ber.dec_int(inner(k[0])), inner(k[1])

    def gss_flags(self):
        """Signing and sealing wishes sit in the authenticator's checksum (RFC 4121 4.1.1)."""
        if 3 not in self.auth:
            return 0
        raw = inner(fields(inner(self.auth[3]))[1])
        return struct.unpack_from("<I", raw, 20)[0] if len(raw) >= 24 else 0

    def ap_rep(self):
        part = ber.enc(0x7B, ber.seq(tagged(0, self.auth[5]), tagged(1, self.auth[4]),
                                     *([tagged(3, self.auth[7])] if 7 in self.auth else [])))
        return ber.enc(0x6F, ber.seq(tagged(0, ber.enc_int(5)), tagged(1, ber.enc_int(15)),
                                     tagged(2, sealed(self.etype, self.key, 12, part))))


class Wrapper:
    """GSS wrap tokens (RFC 4121 4.2.6.2), server side."""

    def __init__(self, etype, key, seal, seq=0):
        self.etype, self.key, self.confidential, self.seq = etype, key, seal, seq

    def wrap(self, data, rotate=0):
        """rotate moves that many bytes from the end to the front, as WinRM wants a sealed message."""
        head = lambda flags, ec, rrc=0: b"\x05\x04" + bytes([flags]) + b"\xff" + struct.pack(">HHQ", ec, rrc, self.seq)
        if self.confidential:
            body = crypto.krb_encrypt(self.etype, self.key, 22, data + head(3, 0), os.urandom(16))
            cut = len(body) - rotate
            out = head(3, 0, rotate) + body[cut:] + body[:cut]
        else:
            out = head(1, 12) + data + crypto.krb_checksum(self.key, 22, data + head(1, 0))
        self.seq += 1
        return out

    def unwrap(self, blob):
        """-> the message, or None when it is not authentic."""
        if len(blob) < 28 or blob[:2] != b"\x05\x04":
            return None
        ec, rrc = struct.unpack_from(">HH", blob, 4)
        body = blob[16:]
        rrc %= len(body)
        body = body[rrc:] + body[:rrc]
        if blob[2] & 2:
            plain = crypto.krb_decrypt(self.etype, self.key, 24, body)
            return plain[:len(plain) - 16 - ec] if plain is not None and len(plain) >= 16 + ec else None
        data, mac = body[:-12], body[-12:]
        good = crypto.krb_checksum(self.key, 24, data + blob[:4] + bytes(4) + blob[8:16])
        return data if good == mac else None


def gss_token(blob):
    """The Kerberos message inside a GSS header, if there is one: (message, framed?)."""
    if blob[:1] == b"\x60":
        body = ber.dec(blob)[1]
        return body[ber.dec(body)[2] + 2:], True
    return blob, False


def gss_frame(token):
    return ber.enc(0x60, ntlm.OID_KRB5 + b"\x02\x00" + token)


# ---------------------------------------------------------------------------------------- requests

def _etype_info(world, account, etypes):
    salted = [ber.seq(tagged(0, ber.enc_int(e)), tagged(1, text(world.salt(account)))) for e in (AES256, AES128) if e in etypes]
    plain = [ber.seq(tagged(0, ber.enc_int(RC4_HMAC)))] if RC4_HMAC in etypes else []
    return ber.seq(*salted, *plain)


def _pa(kind, value=b""):
    return ber.seq(tagged(1, ber.enc_int(kind)), tagged(2, ber.octets(value)))


def _pick(etypes, order=(AES256, AES128, RC4_HMAC)):
    e = next((e for e in order if e in etypes), None)
    if e is None:
        raise Refused("ETYPE_NOSUPP")
    return e


def _grant(body, flags, end, renew):
    """-> (flags, start, end, renewable until). A ticket never lasts longer, or allows more, than was asked for: MIT
    Kerberos refuses it otherwise."""
    now, asked = int(time.time()), {i: read_time(body[i]) for i in (5, 6) if i in body}
    end = min(end, asked.get(5) or end)
    if end <= now:
        raise Refused("NEVER_VALID")
    flags &= int.from_bytes(inner(body[0])[1:5], "big") | ~(FORWARDABLE | RENEWABLE)
    if not renew or not flags & RENEWABLE:
        return flags & ~RENEWABLE, now, end, None
    return flags, now, end, min(renew, asked.get(6) or renew)


def _served(c, account, location):
    if account.token and account.token.location == location:
        c.emit("honeytoken.served", user=account.sam, location=location)


def _signed_request(key, raw):
    """RFC 6806 section 11: proves to the client that nobody changed its question on the way."""
    kind, size = pac.KINDS[key[0]]
    mac = crypto.hmac_md5_checksum if key[0] == RC4_HMAC else crypto.krb_checksum
    kind -= (kind >> 31) << 32                                              # a negative number for RC4
    return ber.seq(tagged(0, ber.enc_int(kind)), tagged(1, ber.octets(mac(key[1], 56, raw))))


def as_req(c, req, body, log, raw):
    w = c.ctx.world
    etypes = [ber.dec_int(v) for _, v in ber.children(inner(body[8]))]
    log["etypes"] = etypes[:20]
    if 1 in body:
        log["user"] = "/".join(names(body[1]))[:256]
    if inner(body[2]).decode("latin-1").lower() not in (w.dns, w.netbios.lower()):
        raise Refused("WRONG_REALM")
    if 1 not in body:
        raise Refused("C_PRINCIPAL_UNKNOWN")
    name = log["user"]
    acc, state = c.ctx.auth.lookup(name)
    if state == auth.UNKNOWN:
        raise Refused("C_PRINCIPAL_UNKNOWN")
    if state == auth.DISABLED:
        raise Refused("CLIENT_REVOKED")
    sname = names(body[3]) if 3 in body else ["krbtgt", w.realm]
    if service_owner(w, sname) is not w.users["krbtgt"]:
        raise Refused("S_PRINCIPAL_UNKNOWN")
    etype = _pick(etypes)
    pas = {}
    if 3 in req:
        for _, v in ber.children(inner(req[3])):
            f = fields(v)
            pas[ber.dec_int(inner(f[1]))] = inner(f[2]) if 2 in f else b""
    password = c.ctx.auth.known_password(c.src, acc)
    flags = TGT_FLAGS
    if PA_ENC_TIMESTAMP in pas:
        kind, data = enc_data(pas[PA_ENC_TIMESTAMP])
        log["preauth"] = True
        if kind in (AES128, AES256):
            log["hashcat"] = "$krb5pa$%d$%s$%s$%s" % (kind, acc.sam, w.realm, data.hex()[:256])
        opened = []

        def check(pw):
            if kind in (RC4_HMAC, AES128, AES256):
                opened.append(decrypt(kind, crypto.string_to_key(kind, pw, w.salt(acc)), 1, data))
            return bool(opened and opened[0])

        res = c.ctx.auth.kerberos(c.src, acc, check)
        note_logon(c, name, res, "kerberos")
        if not res.ok:
            raise Refused("PREAUTH_FAILED", ber.seq(_pa(PA_ETYPE_INFO2, _etype_info(w, acc, etypes))))
        sent = read_time(fields(inner(opened[0]))[0])
        if abs(sent - time.time()) > SKEW:
            raise Refused("AP_ERR_SKEW")
        etype = kind
    elif isinstance(acc, Computer) or not acc.uac & NO_PREAUTH:
        raise Refused("PREAUTH_REQUIRED", ber.seq(_pa(PA_ETYPE_INFO2, _etype_info(w, acc, etypes)), _pa(PA_ENC_TIMESTAMP),
                                                  _pa(16), _pa(15)))
    else:
        flags = NO_PREAUTH_FLAGS
        _served(c, acc, "asrep")
    log["etype"] = etype
    now = int(time.time())
    flags, *times = _grant(body, flags, now + LIFE, now + RENEW)
    if PA_ENC_REP not in pas and not int.from_bytes(inner(body[0])[1:5], "big") & CANONICALIZE:
        flags &= ~CANONICALIZE
    se = _pick(etypes)
    session = se, os.urandom(32 if se == AES256 else 16)
    key = crypto.string_to_key(etype, password, w.salt(acc)) if password is not None else w.key(acc, etype)
    sn = body[3] if sname[0].lower() == "kadmin" else principal(2, "krbtgt", w.realm)
    wants_pac = PA_PAC_REQUEST not in pas or b"\x01\x01\x00" not in pas[PA_PAC_REQUEST]
    ticket = _ticket(w, w.users["krbtgt"], AES256, sn, acc, flags, session, now, *times, wants_pac)
    pa = tagged(2, ber.seq(_pa(PA_ETYPE_INFO2, _etype_info(w, acc, [etype])))) if etype != RC4_HMAC else b""
    more = [_pa(PA_ENCTYPES, struct.pack("<I", 0x1F))]
    if PA_ENC_REP in pas:
        more.insert(0, _pa(PA_ENC_REP, _signed_request((etype, key), raw)))
    return _reply(w, 11, acc.sam, ticket, (etype, key), 3, session, body[7], sn, flags, now, *times, pa, tagged(12, ber.seq(*more)))


def tgs_req(c, req, body, log, _):
    w = c.ctx.world
    pas = {}
    for _, v in ber.children(inner(req[3])) if 3 in req else ():
        f = fields(v)
        pas[ber.dec_int(inner(f[1]))] = inner(f[2])
    sname = names(body[3]) if 3 in body else []
    log["service"] = "/".join(sname)[:256]
    etypes = [ber.dec_int(v) for _, v in ber.children(inner(body[8]))]
    log["etypes"] = etypes[:20]
    if PA_TGS_REQ not in pas:
        raise Refused("GENERIC")
    who = Accepted(w, pas[PA_TGS_REQ], 7, w.users["krbtgt"])
    log["user"] = who.client
    owner = service_owner(w, sname) if sname else None
    if owner is None or (not getattr(owner, "spns", ()) and owner is not w.users["krbtgt"]):
        raise Refused("S_PRINCIPAL_UNKNOWN")
    if PA_FOR_USER in pas or int.from_bytes(inner(body[0])[1:5], "big") & 0x00020008:   # S4U and user-to-user: never allowed
        raise Refused("BADOPTION")
    log["service_account"] = owner.sam
    # As since the November 2022 updates: service accounts without a setting still get RC4 tickets, machines get AES
    etype = AES256 if isinstance(owner, Computer) or owner.sam == "krbtgt" else _pick(etypes, (RC4_HMAC, AES256, AES128))
    log["etype"] = etype
    _served(c, owner, "kerberoast") if not isinstance(owner, Computer) else None
    flags, *times = _grant(body, SERVICE_FLAGS, who.end, who.renew)
    se = _pick(etypes)
    session = se, os.urandom(32 if se == AES256 else 16)
    ticket = _ticket(w, owner, etype, body[3], who.account, flags, session, who.authtime, *times, who.has_pac)
    reply, usage = (who.subkey, 9) if who.subkey else ((who.etype, who.key), 8)
    return _reply(w, 13, who.client, ticket, reply, usage, session, body[7], body[3], flags, who.authtime, *times)


def error(world, name, realm=None, sname=None, edata=None):
    now = time.time()
    return ber.enc(0x7E, ber.seq(
        tagged(0, ber.enc_int(5)), tagged(1, ber.enc_int(30)), tagged(4, when(now)), tagged(5, ber.enc_int(int(now % 1 * 1e6))),
        tagged(6, ber.enc_int(ERR[name])), tagged(9, realm or text(world.realm)),
        tagged(10, sname or principal(2, "krbtgt", world.realm)), tagged(12, ber.octets(edata)) if edata else b""))


def _parse(data):
    tag, content, _ = ber.dec(data)
    if tag not in (0x6A, 0x6C):
        raise ValueError("not a Kerberos request")
    req = fields(inner(content))
    body = fields(inner(req[4]))
    if not {0, 2, 7, 8} <= set(body):
        raise ValueError("incomplete Kerberos request")
    return tag, req, body


def answer(c, data):
    try:
        tag, req, body = _parse(data)
    except (KeyError, IndexError) as e:
        raise ValueError("malformed Kerberos request") from e
    log = {"realm": inner(body[2]).decode("latin-1")[:256]}
    try:
        out = (as_req if tag == 0x6A else tgs_req)(c, req, body, log, data)
        log["result"] = "ok"
    except Refused as r:
        log["result"] = r.name
        out = error(c.ctx.world, r.name, body[2] if r.name == "WRONG_REALM" else None, body.get(3), r.edata)
    except (KeyError, IndexError) as e:
        raise ValueError("malformed Kerberos request") from e
    c.emit("kerberos.as_req" if tag == 0x6A else "kerberos.tgs_req", **log)
    return out


def datagram(c, data):
    """Over UDP only "ask again over TCP", never longer than the question: nothing to gain for reflection."""
    try:
        _, _, body = _parse(data)
    except (ValueError, KeyError, IndexError):
        return None
    out = error(c.ctx.world, "RESPONSE_TOO_BIG", sname=body.get(3))
    return out if len(out) <= len(data) + 16 else None


async def handle(c):
    while True:
        n = struct.unpack(">I", await c.exactly(4))[0]
        if n > 65535:
            raise ValueError("Kerberos message too long")
        out = answer(c, await c.exactly(n))
        await c.send(struct.pack(">I", len(out)) + out)


def note_logon(c, name, res, via):
    from .ldap_proto import note_logon as note
    note(c, name, res, via)

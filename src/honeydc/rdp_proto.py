# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Remote Desktop up to the logon: X.224 negotiation, TLS, then CredSSP with NTLM (MS-CSSP). A right password is
confirmed, the client hands over its credentials, and the logon ends with "not authorised for remote login": there
is no desktop behind it."""
import hashlib
import hmac
import struct

from . import auth, ber, ntlm, tls
from .ldap_proto import note_logon

NAMES = {1: "SSL", 2: "HYBRID", 4: "RDSTLS", 8: "HYBRID_EX", 0x10: "RDSAAD"}
LOGON_FAILURE, ACCOUNT_DISABLED = 0xC000006D, 0xC0000072
TO_SERVER, TO_CLIENT = (b"CredSSP %s Binding Hash\x00" % d for d in (b"Client-To-Server", b"Server-To-Client"))
AUTHZ_ACCESS_DENIED = struct.pack("<I", 5)


def confirm(kind, value):
    x224 = b"\x0e\xd0\x00\x00\x12\x34\x00" + struct.pack("<BBHI", kind, 0x1F if kind == 2 else 0, 8, value)
    return b"\x03\x00" + struct.pack(">H", 4 + len(x224)) + x224


def parse_request(pkt):
    """X.224 connection request -> (user name in the cookie, requested protocols or None)."""
    x = pkt[4:]
    if len(x) < 7 or x[1] & 0xF0 != 0xE0:
        raise ValueError("not an X.224 connection request")
    rest, user = x[7:], None
    if rest.startswith(b"Cookie: "):
        line, _, rest = rest.partition(b"\r\n")
        if line.startswith(b"Cookie: mstshash="):
            user = line[17:].decode("latin-1")
    return user, struct.unpack_from("<I", rest, 4)[0] if len(rest) >= 8 and rest[0] == 1 else None


def ts_request(version, token=None, pub_key=None, error=None):
    body = ber.enc(0xA0, ber.enc_int(version))
    if token:
        body += ber.enc(0xA1, ber.seq(ber.seq(ber.enc(0xA0, ber.octets(token)))))
    if pub_key:
        body += ber.enc(0xA3, ber.octets(pub_key))
    if error is not None:
        body += ber.enc(0xA4, ber.enc_int(error))
    return ber.seq(body)


def parse_ts(raw):
    """TSRequest -> {field number: bytes}; field 1 is the token itself."""
    out = {}
    for t, v in ber.children(ber.dec(raw)[1]):
        n, body = t & 0x1F, ber.dec(v)[1]
        out[n] = ber.dec(ber.children(ber.children(body)[0][1])[0][1])[1] if n == 1 else body
    return out


async def read_ts(c):
    await c.fill(2)
    while ber.total_len(c.buf) is None:
        await c.fill(len(c.buf) + 1)
    return parse_ts(await c.exactly(ber.total_len(c.buf)))


def credentials(plain):
    """TSCredentials -> {domain, user, password}, or {} for smart cards and the like."""
    f = {t & 0x1F: v for t, v in ber.children(ber.dec(plain)[1])}
    if ber.dec_int(ber.dec(f[0])[1]) != 1:
        return {}
    items = {t & 0x1F: ber.dec(v)[1].decode("utf-16le", "replace")[:256]
             for t, v in ber.children(ber.dec(ber.dec(f[1])[1])[1])}
    return {name: items.get(i) for i, name in enumerate(("domain", "user", "password"))}


async def handle(c):
    head = await c.exactly(4)
    n = struct.unpack(">H", head[2:])[0]
    if head[0] != 3 or not 11 <= n <= 4096:
        raise ValueError("not a TPKT header")
    user, req = parse_request(head + await c.exactly(n - 4))
    c.emit("rdp.connect", cookie_user=user, requested=[v for k, v in NAMES.items() if (req or 0) & k] or ["RDP"])
    if not (req or 0) & 0xA:
        await c.send(confirm(3, 5))                                     # HYBRID_REQUIRED_BY_SERVER, the Windows default
        return
    early_result = bool(req & 8)
    await c.start_tls(confirm(2, 8 if early_result else 2), c.ctx.rdp_tls)
    ts = await read_ts(c)
    first = ntlm.Spnego(ts.get(1, b""))
    if first.kind != "ntlm" or ntlm.msg_type(first.token) != 1:
        return
    chal, server_chal = ntlm.challenge(c.ctx.world, ntlm.client_flags(first.token))
    version = min(max(ber.dec_int(ts[0]), 2), 6)
    await c.send(ts_request(version, ntlm.spnego_resp(1, chal, ntlm.OID_NTLM) if first.wrapped else chal))
    ts = await read_ts(c)
    third = ntlm.Spnego(ts.get(1, b""))
    if third.kind != "ntlm" or ntlm.msg_type(third.token) != 3:
        return
    msg = ntlm.Auth3(third.token, server_chal)
    c.emit("rdp.auth", **msg.info())
    res = c.ctx.auth.ntlm(c.src, msg, need_key=True)
    note_logon(c, msg.user, res, "rdp")
    if not res.ok or not res.key:
        bad = ACCOUNT_DISABLED if res.status == auth.DISABLED else LOGON_FAILURE
        await c.send(ts_request(version, error=bad - (1 << 32)))
        return
    sealer = ntlm.Sealer(res.key, msg.flags)
    mic = sealer.mech_mic(first.mechs) if third.mic and first.mechs else None
    pub, nonce = c.ctx.rdp_public_key, ts.get(5)
    want = hashlib.sha256(TO_SERVER + nonce + pub).digest() if version >= 5 and nonce else pub
    got = sealer.unseal(ts.get(3, b""))
    if got is None or not hmac.compare_digest(got, want):              # somebody sits in the middle
        await c.send(ts_request(version, error=LOGON_FAILURE - (1 << 32)))
        return
    back = hashlib.sha256(TO_CLIENT + nonce + pub).digest() if version >= 5 and nonce else bytes([pub[0] + 1]) + pub[1:]
    await c.send(ts_request(version, ntlm.spnego_resp(0, mic=mic) if third.wrapped else None, sealer.seal(back)))
    plain = sealer.unseal((await read_ts(c)).get(2, b""))
    if plain is None:
        raise ValueError("credentials do not decrypt")
    c.emit("rdp.credentials", **credentials(plain))
    if early_result:
        await c.send(AUTHZ_ACCESS_DENIED)
    else:
        await c.fill(1)                                                 # the client's first RDP message; then hang up


def prepare(ctx, world, data_dir):
    """Certificate and TLS context, before the first connection arrives."""
    pem = tls.ensure(world, data_dir, "rdp")
    ctx.rdp_tls, ctx.rdp_public_key = tls.context(pem), tls.public_key(pem)

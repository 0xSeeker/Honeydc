# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""LDAPv3 as an Active Directory domain controller speaks it (389, 636, 3268, 3269 and CLDAP)."""
import secrets
import struct

from . import auth, ber, crypto, kerberos, ntlm
from .directory import filter_text

PAGED, SORT, SORT_RESP, SD_FLAGS, DOMAIN_SCOPE = (b"1.2.840.113556.1.4.319", b"1.2.840.113556.1.4.473",
                                                  b"1.2.840.113556.1.4.474", b"1.2.840.113556.1.4.801",
                                                  b"1.2.840.113556.1.4.1339")
STARTTLS, WHOAMI, DISCONNECT = b"1.3.6.1.4.1.1466.20037", b"1.3.6.1.4.1.4203.1.11.3", b"1.3.6.1.4.1.1466.20036"
WRITES = {0x66: (0x67, "modify"), 0x68: (0x69, "add"), 0x4A: (0x6B, "delete"), 0x6C: (0x6D, "rename")}
BAD_LOGON = b"80090308: LdapErr: DSID-0C090439, comment: AcceptSecurityContext error, data %s, v4f7c\x00"
MAX_PAGE = 1000


def result(code, matched=b"", diag=b""):
    return ber.enc(0x0A, bytes([code])) + ber.octets(matched) + ber.octets(diag)


def message(mid, op, controls=b""):
    return ber.ad(0x30, ber.enc_int(mid), op, controls)


class State:
    def __init__(self):
        self.user = None                # world account, None while anonymous
        self.challenge = None
        self.mechs = b""
        self.wrap = self.unwrap = None  # SASL signing or sealing
        self.gss = None                 # GSSAPI logon under way: [wrapper, account, offer already sent]
        self.pages = {}


async def _read(c, st):
    """One LDAP message, out of a SASL buffer when a security layer is on."""
    if st.unwrap:
        n = struct.unpack(">I", await c.exactly(4))[0]
        data = st.unwrap(await c.exactly(n))
        if data is None:
            raise EOFError
        return data
    await c.fill(2)
    need = ber.total_len(c.buf)
    while need is None:
        await c.fill(len(c.buf) + 1)
        need = ber.total_len(c.buf)
    return await c.exactly(need)


async def handle(c):
    st = State()
    while True:
        try:
            raw = await _read(c, st)
            tag, body, _ = ber.dec(raw)
            parts = ber.children(body)
            if tag != 0x30 or len(parts) < 2 or parts[0][0] != 0x02:
                raise ValueError("not an LDAP message")
            mid, (op_tag, op) = ber.dec_int(parts[0][1]), parts[1]
            controls = _controls(parts[2][1]) if len(parts) > 2 and parts[2][0] == 0xA0 else {}
            if op_tag == 0x42:                                                     # unbind
                return
            out, after = await _operation(c, st, mid, op_tag, op, controls)
        except (ValueError, IndexError):
            await c.send(message(0, ber.ad(0x78, result(2, diag=b"00000057: LdapErr: DSID-0C0C0056, comment: Error "
                                                        b"decoding ldap message, data 0, v4f7c\x00"),
                                         ber.enc(0x8A, DISCONNECT))))
            return
        if out:
            if st.wrap:
                out = st.wrap(out)
                out = struct.pack(">I", len(out)) + out
            if after == "tls":
                from . import tls
                await c.start_tls(out, tls.context(c.ctx.cert))
            else:
                await c.send(out)
        if callable(after):
            after()


def _controls(raw):
    out = {}
    for _, item in ber.children(raw):
        f = ber.children(item)
        out[f[0][1]] = next((v for t, v in f[1:] if t == 0x04), b"")
    return out


async def _operation(c, st, mid, tag, op, controls):
    """-> (bytes to send, what to do after sending)."""
    if tag == 0x60:
        body, after = bind(c, st, op)
        return message(mid, ber.ad(0x61, body)), after
    if tag == 0x63:
        return search(c, st, mid, op, controls), None
    if tag == 0x77:
        return _extended(c, st, mid, op)
    if tag in WRITES:
        resp, name = WRITES[tag]
        dn = op if tag == 0x4A else ber.children(op)[0][1]
        allowed = st.user is not None and c.ctx.world.is_admin(st.user)
        c.emit("ldap.write", operation=name, dn=dn.decode("utf-8", "replace")[:512], pretended=allowed,
               user=getattr(st.user, "sam", None))
        res = result(0) if allowed else result(
            50 if st.user else 1, diag=b"00002098: SecErr: DSID-031514A0, problem 4003 (INSUFF_ACCESS_RIGHTS), data 0\n\x00")
        return message(mid, ber.ad(resp, res)), None
    if tag == 0x6E:                                                                 # compare
        f = ber.children(op)
        a, v = (x[1] for x in ber.children(f[1][1])[:2])
        found, _ = c.ctx.directory.search(f[0][1].decode("utf-8", "replace"), 0, (0xA3, ber.octets(a) + ber.octets(v)))
        return message(mid, ber.ad(0x6F, result(32 if found is None else 6 if found else 5))), None
    if tag == 0x50:                                                                 # abandon: no answer
        return b"", None
    raise ValueError("unknown operation 0x%02x" % tag)


def _extended(c, st, mid, op):
    oid = ber.children(op)[0][1]
    if oid == STARTTLS and not c.tls and not st.wrap:
        return message(mid, ber.ad(0x78, result(0), ber.enc(0x8A, STARTTLS))), "tls"
    if oid == WHOAMI:
        who = b"u:%s\\%s" % (c.ctx.world.netbios.encode(), st.user.sam.encode()) if st.user else b""
        return message(mid, ber.ad(0x78, result(0), ber.enc(0x8B, who))), None
    return message(mid, ber.ad(0x78, result(2, diag=b"0000203D: LdapErr: DSID-0C091275, comment: Unknown extended request "
                                            b"OID, data 0, v4f7c\x00"))), None


# --------------------------------------------------------------------------------------------- bind

def _refused(res):
    return result(49, diag=BAD_LOGON % (b"533" if res.status == auth.DISABLED else b"52e"))


def bind(c, st, op):
    f = ber.children(op)
    dn, (kind, val) = f[1][1].decode("utf-8", "replace"), f[2]
    st.user, gss, st.gss = None, st.gss, None
    if kind == 0x80:                                                                # simple
        pw = val.decode("utf-8", "replace")
        c.emit("ldap.bind", mechanism="simple", user=dn or None, password=pw or None, anonymous=not dn or not pw)
        if not dn or not pw:
            return result(0), None
        res = c.ctx.auth.password(c.src, dn, pw)
        note_logon(c, dn, res, "ldap simple bind")
        if not res.ok:
            return _refused(res), None
        st.user = res.account
        return result(0), None
    if kind == 0x89:                                                                # sicily: package discovery
        return result(0, matched=b"NTLM"), None
    if kind == 0x8A:                                                                # sicily: NTLM negotiate
        chal, st.challenge = ntlm.challenge(c.ctx.world, ntlm.client_flags(val))
        return result(0, matched=chal), None
    if kind == 0x8B and st.challenge:                                               # sicily: NTLM authenticate
        res, _, _ = _ntlm(c, st, val, "sicily")
        return (result(0) if res.ok else _refused(res)), None
    if kind == 0xA3:
        sf = ber.children(val)
        blob = sf[1][1] if len(sf) > 1 else b""
        return _gssapi(c, st, gss, blob) if gss and sf[0][1] == b"GSSAPI" else _sasl(c, st, sf[0][1], blob)
    return result(7, diag=b"00002027: LdapErr: DSID-0C09050D, comment: Invalid Authentication method, data 0, v4f7c\x00"), None


def _ntlm(c, st, tok, mechanism):
    msg = ntlm.Auth3(tok, st.challenge)
    st.challenge = None
    c.emit("ldap.bind", mechanism=mechanism, **msg.info())
    res = c.ctx.auth.ntlm(c.src, msg, need_key=mechanism != "sicily" and not c.tls and
                          bool(msg.flags & (ntlm.SIGN | ntlm.SEAL)))
    note_logon(c, msg.user, res, "ldap ntlm bind")
    if res.ok:
        st.user = res.account
    return res, msg, tok


def _sasl(c, st, mech, blob):
    if mech not in (b"GSS-SPNEGO", b"GSSAPI"):
        c.emit("ldap.bind", mechanism="sasl-" + mech.decode("latin-1").lower()[:32])
        return result(49, diag=BAD_LOGON % b"57"), None
    sp = ntlm.Spnego(blob)
    if sp.kind == "krb5":
        return _kerberos(c, st, sp, mech == b"GSSAPI" and not sp.wrapped)
    t = ntlm.msg_type(sp.token) if sp.kind == "ntlm" else None
    if t == 1:
        st.mechs = sp.mechs
        chal, st.challenge = ntlm.challenge(c.ctx.world, ntlm.client_flags(sp.token))
        tok = ntlm.spnego_resp(1, chal, ntlm.OID_NTLM) if sp.wrapped else chal
        return result(14) + ber.enc(0x87, tok), None
    if t == 3 and st.challenge:
        res, msg, _ = _ntlm(c, st, sp.token, "sasl-ntlm")
        if not res.ok:
            return _refused(res), None
        after = mic = None
        if res.key:
            sealer = ntlm.Sealer(res.key, msg.flags)
            if sp.mic and st.mechs:
                mic = sealer.mech_mic(st.mechs)
            if msg.flags & (ntlm.SIGN | ntlm.SEAL) and not c.tls:
                def after():
                    if msg.flags & ntlm.SEAL:
                        st.wrap, st.unwrap = sealer.seal, sealer.unseal
                    else:
                        st.wrap, st.unwrap = lambda d: sealer.sign(d) + d, sealer.verify
        return result(0) + (ber.enc(0x87, ntlm.spnego_resp(0, mic=mic)) if sp.wrapped else b""), after
    return result(49, diag=BAD_LOGON % b"57"), None


def _kerberos(c, st, sp, negotiate_layer):
    try:
        raw, framed = kerberos.gss_token(sp.token)
        who = kerberos.Accepted(c.ctx.world, raw, 11, c.ctx.world.dc)
        flags = who.gss_flags()
    except (kerberos.Refused, ValueError, KeyError, IndexError) as e:
        c.emit("ldap.bind", mechanism="kerberos", refused=str(e))
        return result(49, diag=BAD_LOGON % b"52e"), None
    c.emit("ldap.bind", mechanism="kerberos", user=who.client, service="/".join(who.service)[:256])
    note_logon(c, who.client, auth.Result(auth.OK, who.account, key=who.key), "ldap kerberos bind")
    etype, key = who.subkey or (who.etype, who.key)
    protect = (flags & 0x30 and not c.tls) or negotiate_layer
    if protect and etype == crypto.RC4_HMAC:                          # its older wrap format is not implemented
        return result(49, diag=BAD_LOGON % b"57"), None
    rep = after = None
    if who.options & 0x20000000:
        rep = kerberos.gss_frame(who.ap_rep()) if framed else who.ap_rep()
    w = kerberos.Wrapper(etype, key, bool(flags & 0x10), who.seq)
    if negotiate_layer:
        st.gss = [w, who.account, False]
        return (result(14) + ber.enc(0x87, rep), None) if rep else _gssapi(c, st, st.gss, b"")
    st.user = who.account
    if protect:

        def after():
            st.wrap, st.unwrap = w.wrap, w.unwrap
    if sp.wrapped:
        rep = ntlm.spnego_resp(0, rep, sp.mech)
    return result(0) + (ber.enc(0x87, rep) if rep else b""), after


def _gssapi(c, st, gss, blob):
    """The rest of a GSSAPI logon (RFC 4752): we offer security layers, the client picks one."""
    w, account, offered = gss
    if not offered:
        w.confidential = False
        st.gss = [w, account, True]
        return result(14) + ber.enc(0x87, w.wrap(bytes([1 if c.tls else 7]) + b"\xa0\x00\x00")), None
    choice = w.unwrap(blob)
    if not choice or len(choice) < 4 or choice[0] not in ((1,) if c.tls else (1, 2, 4)):
        return result(49, diag=BAD_LOGON % b"57"), None
    st.user = account

    def after():
        w.confidential = choice[0] == 4
        st.wrap, st.unwrap = w.wrap, w.unwrap
    return result(0), after if choice[0] != 1 else None


def note_logon(c, name, res, via):
    """Log what a logon means: a honeytoken in use, or an intruder let in on purpose."""
    tok = getattr(res.account, "token", None)
    if tok:
        c.emit("honeytoken.used", user=tok.user, given_name=name, leaked_via=tok.location, service=via,
               password_match=res.ok)
    if not res.anonymous:
        c.emit("auth.result", user=name, service=via, status=res.status)
    if res.fake and not tok:
        c.emit("auth.fake_accept", user=getattr(res.account, "sam", name), service=via)


# --------------------------------------------------------------------------------------------- search

def _page(c, st, controls, items):
    """Paged results control: -> (entries of this page, response control)."""
    f = ber.children(ber.dec(controls[PAGED])[1])
    size, cookie = max(0, ber.dec_int(f[0][1])), f[1][1]
    if cookie:
        items = st.pages.pop(cookie, [])
    size = min(size, MAX_PAGE)
    page, rest, new = items[:size], items[size:], b""
    if rest and size:
        new = secrets.token_bytes(8)
        st.pages[new] = rest
        while len(st.pages) > 8:
            st.pages.pop(next(iter(st.pages)))
    ctl = ber.ad(0x30, ber.octets(PAGED), ber.octets(ber.ad(0x30, ber.enc_int(0), ber.octets(new))))
    return page, ctl


def search(c, st, mid, op, controls):
    f = ber.children(op)
    if len(f) < 7:
        raise ValueError("malformed SearchRequest")
    base, scope = f[0][1].decode("utf-8", "replace"), f[1][1][0] if f[1][1] else 2
    limit, types_only, flt = ber.dec_int(f[3][1]), f[5][1] not in (b"", b"\x00"), f[6]
    wanted = [a.decode("utf-8", "replace") for _, a in ber.children(f[7][1])] if len(f) > 7 else []
    d, gc = c.ctx.directory, c.info.protocol in ("gc", "gcs")
    text = filter_text(flt)
    if base == "" and scope == 0:
        attrs, _ = d.attributes(d.root_dse(gc), wanted, types_only)
        c.emit("ldap.search", base="", scope=0, filter=text[:1024], attributes=wanted[:50] or None, entries=1)
        return message(mid, _entry("", attrs)) + message(mid, ber.ad(0x65, result(0)))
    resuming = PAGED in controls and len(ber.children(ber.dec(controls[PAGED])[1])[1][1]) > 0
    if resuming:
        found, closest = [], None
    else:
        found, closest = d.search(base, scope, flt, all_ncs=gc)
    if found is None:
        c.emit("ldap.search", base=base[:512], scope=scope, filter=text[:1024], entries=0)
        near = closest.encode()
        diag = b"0000208D: NameErr: DSID-0310028D, problem 2001 (NO_OBJECT), data 0, best match of:\n\t'%s'\n\x00" % near
        return message(mid, ber.ad(0x65, result(32, near, diag)))
    ctl, code = b"", 0
    if PAGED in controls:
        page, ctl = _page(c, st, controls, found)
    else:
        page = found[:MAX_PAGE]
        code = 4 if len(found) > MAX_PAGE else 0
    if 0 < limit < len(page):
        page, code = page[:limit], 4
    if SORT in controls:
        ctl += ber.ad(0x30, ber.octets(SORT_RESP), ber.octets(ber.ad(0x30, ber.enc(0x0A, b"\x00"))))
    sd = None
    if SD_FLAGS in controls:
        sd = ber.dec_int(ber.children(ber.dec(controls[SD_FLAGS])[1])[0][1]) & 7 or 7
    out, leaked = [], []
    for e in page:
        attrs, toks = d.attributes(e, wanted, types_only, sd, scope)
        leaked += toks
        out.append(message(mid, _entry(e.dn, attrs)))
    w = c.ctx.world
    if scope == 2 and base.lower() == w.base.lower() and not gc and DOMAIN_SCOPE not in controls and not resuming:
        for host, dn in (("ForestDnsZones." + w.dns, d.ncs[4]), ("DomainDnsZones." + w.dns, d.ncs[3]), (w.dns, d.cfg)):
            out.append(message(mid, ber.ad(0x73, ber.octets(("ldap://%s/%s" % (host, dn)).encode()))))
    out.append(message(mid, ber.ad(0x65, result(code)), ber.ad(0xA0, ctl) if ctl else b""))
    c.emit("ldap.search", base=base[:512], scope=scope, filter=text[:1024], attributes=wanted[:50] or None,
           entries=len(page), user=getattr(st.user, "sam", None))
    if leaked:
        c.emit("honeytoken.served", user=leaked[0].user, location="ldap", filter=text[:256])
    return b"".join(out)


def _entry(dn, attrs):
    body = b""
    for name, vals in attrs:
        body += ber.ad(0x30, ber.octets(name.encode()),
                       ber.ad(0x31, *(ber.octets(v if isinstance(v, bytes) else v.encode()) for v in vals)))
    return ber.ad(0x64, ber.octets(dn.encode()), ber.ad(0x30, body))


# --------------------------------------------------------------------------------------------- CLDAP

def _labels(name):
    return b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\x00"


def datagram(c, data):
    """The "DC locator" ping. Only that: answering a full rootDSE over UDP would make an amplifier."""
    parts = ber.children(ber.dec(data)[1])
    if len(parts) < 2 or parts[1][0] != 0x63:
        return None
    mid, f = ber.dec_int(parts[0][1]), ber.children(parts[1][1])
    if len(f) < 8:
        raise ValueError("incomplete search request")
    wanted = [a.lower() for _, a in ber.children(f[7][1])]
    c.emit("ldap.ping", filter=filter_text(f[6])[:512])
    if wanted != [b"netlogon"]:
        return None
    w = c.ctx.world
    site = b"\x17Default-First-Site-Name\x00"
    blob = (struct.pack("<HHI", 23, 0, 0x0003F3FD) + w.guid("obj|" + w.base.lower()).bytes_le + _labels(w.dns) +
            _labels(w.dns) + _labels(w.fqdn) + _labels(w.netbios) + _labels(w.host) + b"\x00" + site + site +
            struct.pack("<IHH", 5, 0xFFFF, 0xFFFF))
    return message(mid, _entry("", [("netlogon", [blob])])) + message(mid, ber.ad(0x65, result(0)))

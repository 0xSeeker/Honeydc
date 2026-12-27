# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""DNS for the invented domain only: the records a domain controller registers, and its servers, which all resolve to
the decoy so that nobody is ever sent to a real machine. Other names are refused: this is not an open resolver."""
import struct

A, NS, CNAME, SOA, PTR, TXT, AAAA, SRV, AXFR, ANY = 1, 2, 5, 6, 12, 16, 28, 33, 252, 255
TYPES = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV", 251: "IXFR",
         252: "AXFR", 255: "ANY"}
NOERROR, FORMERR, NXDOMAIN, NOTIMP, REFUSED = 0, 1, 3, 4, 5
SITE = "default-first-site-name._sites"
PORTS = {"_ldap": 389, "_kerberos": 88, "_kpasswd": 464, "_gc": 3268}


def encode(name):
    return b"".join(bytes([len(p)]) + p.encode("latin-1") for p in name.split(".") if p) + b"\x00"


def _question(data):
    """-> (name as sent, type, class, end). Compression is not allowed in a question."""
    pos, labels = 12, []
    while True:
        n = data[pos]
        if n == 0:
            break
        if n > 63 or len(labels) > 60:
            raise ValueError("bad name")
        labels.append(data[pos + 1:pos + 1 + n].decode("latin-1"))
        pos += 1 + n
    qtype, qclass = struct.unpack_from(">HH", data, pos + 1)
    return ".".join(labels), qtype, qclass, pos + 5


class Zone:
    def __init__(self, world, ip):
        self.w, self.ip = world, ip
        d, f = world.dns, world.fqdn
        self.serial = 4000 + (world.created - world.born) // 86400
        self.rr = {}
        add = lambda name, t, data, ttl=600: self.rr.setdefault(name.lower(), []).append((t, ttl, data))
        addr = bytes(int(x) for x in ip.split("."))
        add(d, A, addr)
        add(d, NS, encode(f), 3600)
        add(d, SOA, self.soa(), 3600)
        add("gc._msdcs." + d, A, addr)
        add("%s._msdcs.%s" % (world.guid("dsa"), d), CNAME, encode(f))
        for z in ("domaindnszones.", "forestdnszones."):
            add(z + d, A, addr)
        for c in world.computers.values():
            if c.dc or c.ou == "OU=Servers":                      # PCs are not registered: laptops come and go
                add("%s.%s" % (c.name, d), A, addr, 3600 if c.dc else 1200)
        srv = lambda svc: struct.pack(">HHH", 0, 100, PORTS[svc]) + encode(f)
        for svc, proto, scopes in (
                ("_ldap", "_tcp", ("", SITE, "dc._msdcs", SITE + ".dc._msdcs", "pdc._msdcs",
                                   "%s.domains._msdcs" % world.guid("obj|" + world.base.lower()), "domaindnszones",
                                   "forestdnszones")),
                ("_kerberos", "_tcp", ("", SITE, "dc._msdcs", SITE + ".dc._msdcs")), ("_kerberos", "_udp", ("",)),
                ("_kpasswd", "_tcp", ("",)), ("_kpasswd", "_udp", ("",)), ("_gc", "_tcp", ("", SITE))):
            for scope in scopes:
                add(".".join(x for x in (svc, proto, scope, d) if x), SRV, srv(svc))
        for scope in ("gc._msdcs", SITE + ".gc._msdcs"):
            add("_ldap._tcp.%s.%s" % (scope, d), SRV, struct.pack(">HHH", 0, 100, 3268) + encode(f))
        self.reverse = ".".join(ip.split(".")[::-1]) + ".in-addr.arpa"
        add(self.reverse, PTR, encode(f), 1200)
        # names that exist only because something is below them (empty non-terminals)
        self.parents = {n.split(".", i)[-1] for n in self.rr for i in range(1, n.count(".") + 1)}

    def soa(self):
        return encode(self.w.fqdn) + encode("hostmaster." + self.w.dns) + struct.pack(">5I", self.serial, 900, 600, 86400,
                                                                                    3600)

    def inside(self, name):
        return name == self.w.dns or name.endswith("." + self.w.dns) or name == self.reverse

    def lookup(self, name, qtype):
        """-> (rcode, answers, authority, additional) with records as (name, type, ttl, data)."""
        low, d = name.lower().rstrip("."), self.w.dns
        if not self.inside(low):
            return REFUSED, [], [], []
        neg = [(d, SOA, 3600, self.soa())]
        have = self.rr.get(low)
        if have is None:
            return (NOERROR if low in self.parents else NXDOMAIN), [], neg, []
        found = [(name, t, ttl, data) for t, ttl, data in have if qtype in (t, ANY)]
        if not found and have[0][0] == CNAME:
            found = [(name, CNAME, have[0][1], have[0][2])]
        if not found:
            return NOERROR, [], neg, []
        extra = []
        if any(t in (NS, SRV, CNAME) for _, t, _, _ in found):
            extra = [(self.w.fqdn, A, 3600, bytes(int(x) for x in self.ip.split(".")))]
        return NOERROR, found, [], extra


def _record(rr, question):
    """Names equal to the question are compressed to a pointer, as every server does."""
    name, t, ttl, data = rr
    n = b"\xc0\x0c" if name.lower() == question.lower() else encode(name)
    return n + struct.pack(">HHIH", t, 1, ttl, len(data)) + data


def _zone(c):
    ip = c.ctx.public_ip or c.info.dest_ip
    zones = c.ctx.__dict__.setdefault("_zones", {})
    if ip not in zones:
        zones[ip] = Zone(c.ctx.world, ip if ip.count(".") == 3 and ip != "0.0.0.0" else "127.0.0.1")
    return zones[ip]


def answer(c, data, limit):
    """One query -> one response, or None when it is not a query at all."""
    if len(data) < 12:
        return None
    qid, flags, qd = struct.unpack_from(">HHH", data)
    if flags & 0x8000:                                              # a response: never answer those
        return None
    head = lambda rcode, an=0, ns=0, ar=0, extra=0, q=1: struct.pack(
        ">HHHHHH", qid, 0x8000 | (flags & 0x7900) | extra | rcode, q, an, ns, ar)
    if (flags >> 11) & 15:
        return head(NOTIMP, q=0)
    try:
        if qd != 1:
            raise ValueError
        name, qtype, qclass, end = _question(data)
    except (ValueError, IndexError, struct.error):
        return head(FORMERR, q=0)
    question = data[12:end]
    tname = TYPES.get(qtype, str(qtype))
    if qclass == 3 and name.lower() == "version.bind":
        text = b"Microsoft DNS 10.0.20348 (4F7C0000)"
        c.emit("dns.query", name=name, qtype=tname, rcode=0)
        return (head(0, 1, extra=0x400) + question + b"\xc0\x0c" +
                struct.pack(">HHIH", TXT, 3, 0, len(text) + 1) + bytes([len(text)]) + text)
    if qtype in (AXFR, 251):
        c.emit("dns.transfer", name=name[:255], qtype=tname)
        return head(REFUSED) + question
    rcode, an, ns, ar = _zone(c).lookup(name, qtype) if qclass in (1, 255) else (REFUSED, [], [], [])
    c.emit("dns.query", name=name[:255], qtype=tname, rcode=rcode)
    body = b"".join(_record(r, name) for r in an + ns + ar)
    aa = 0x400 if rcode != REFUSED else 0
    out = head(rcode, len(an), len(ns), len(ar), aa) + question + body
    return out if len(out) <= limit else head(rcode, extra=aa | 0x200) + question          # truncated: ask over TCP


def datagram(c, data):
    return answer(c, data, 512)


async def handle(c):
    while True:
        n = struct.unpack(">H", await c.exactly(2))[0]
        out = answer(c, await c.exactly(n), 65535)
        if out is None:
            return
        await c.send(struct.pack(">H", len(out)) + out)

# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""The directory through ldap3 and impacket."""
import socket
import ssl
import unittest
import uuid
from unittest import mock

from impacket.ldap import ldap as ildap
from impacket.ldap import ldapasn1
from ldap3 import ALL, BASE, DSA, LEVEL, NTLM, SUBTREE, Connection, Server, Tls
from ldap3.protocol.microsoft import security_descriptor_control

from honeydc import ber, crypto, sids

from .helpers import Running, recv_all


class LDAP(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = Running(("ldap", "ldaps", "gc"))
        cls.w = cls.r.world

    @classmethod
    def tearDownClass(cls):
        cls.r.stop()

    def conn(self, port="ldap", info=None, **kw):
        tls = Tls(validate=ssl.CERT_NONE)
        s = Server("127.0.0.1", port=self.r.ports[port], get_info=info, use_ssl=port == "ldaps", tls=tls, connect_timeout=5)
        return Connection(s, receive_timeout=5, **kw)

    def find(self, flt, attrs=("cn",), base=None, scope=SUBTREE, **kw):
        c = self.conn(auto_bind=True)
        c.search(base or self.w.base, flt, scope, attributes=list(attrs), **kw)
        return [e for e in c.response if e["type"] == "searchResEntry"]

    def test_rootdse(self):
        c = self.conn(info=DSA, auto_bind=True)
        o = c.server.info.other
        self.assertEqual(o["defaultNamingContext"], [self.w.base])
        self.assertEqual(o["dnsHostName"], [self.w.fqdn])
        raw = self.r.sock("ldap")                                       # AD capability, in Microsoft's length encoding
        raw.sendall(ber.seq(ber.enc_int(1), ber.enc(0x63, b"".join((
            ber.octets(b""), ber.enc(0x0A, b"\x00"), ber.enc(0x0A, b"\x00"), ber.enc_int(0), ber.enc_int(0),
            ber.enc(0x01, b"\x00"), ber.enc(0x87, b"objectClass"), ber.seq())))))
        data = raw.recv(65536)
        self.assertTrue(data.startswith(b"\x30\x84"))
        self.assertIn(b"1.2.840.113556.1.4.800", data)

    def test_schema_makes_every_value_readable(self):
        """Client libraries convert values and refuse unknown attribute names according to the schema we serve."""
        c = self.conn(info=ALL, auto_bind=True)
        self.assertGreater(len(c.server.schema.attribute_types), 1400)
        self.assertIn("msDS-GroupManagedServiceAccount", c.server.schema.object_classes)
        for base in (self.w.base, "CN=Configuration," + self.w.base, "CN=Schema,CN=Configuration," + self.w.base):
            c.search(base, "(objectClass=*)", SUBTREE, attributes=["*"])
            entries = [e for e in c.response if e["type"] == "searchResEntry"]
            self.assertGreater(len(entries), 5)
            for e in entries:
                for name, v in e["attributes"].items():
                    self.assertIn(name, c.server.schema.attribute_types, e["dn"])
                    one = c.server.schema.attribute_types[name].single_value
                    self.assertFalse(one and isinstance(v, list), "%s of %s" % (name, e["dn"]))

    def test_permissions_come_with_the_sd_flags_control(self):
        """BloodHound asks for "*" and expects the domain's permissions, DCSync rights included, in the answer."""
        c = self.conn(auto_bind=True)
        for controls, there in ((None, False), (security_descriptor_control(sdflags=5), True)):
            c.search(self.w.base, "(objectClass=domain)", SUBTREE, attributes=["*"], controls=controls)
            got = [e for e in c.response if e["type"] == "searchResEntry"][0]["raw_attributes"]
            self.assertEqual("nTSecurityDescriptor" in got, there)
        self.assertIn(uuid.UUID("1131f6ad-9c07-11d1-f79f-00c04fc2dcd2").bytes_le, got["nTSecurityDescriptor"][0])

    def test_truncated_datagrams(self):
        whole = ber.seq(ber.enc_int(1), ber.enc(0x63, ber.octets(b"") + ber.enc(0x0A, b"\x00") * 2 + ber.enc_int(0) * 2 +
                                                ber.enc(0x01, b"\x00") + ber.enc(0x87, b"objectClass") +
                                                ber.seq(ber.octets(b"Netlogon"))))
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(3)
            to = ("127.0.0.1", self.r.ports["ldap"])
            for bad in (b"", b"\x30\x00", ber.seq(ber.enc_int(1)), ber.seq(ber.enc_int(1), ber.enc(0x63, ber.octets(b""))),
                        *(whole[:n] for n in range(1, len(whole)))):
                s.sendto(bad, to)
            s.sendto(whole, to)
            self.assertIn(self.w.dns.split(".")[0].encode(), s.recv(4096))              # only the whole one is answered
        self.assertEqual(self.r.events("error", wait=0.2), [])

    def test_every_listing_shows_a_honeytoken(self):
        for flt in ("(objectClass=user)", "(objectCategory=group)", "(objectClass=computer)", "(objectClass=*)",
                    "(&(objectCategory=person)(objectClass=user))", "(description=*pwd*)"):
            text = str(self.find(flt, ["description"]))
            self.assertIn(self.r.token("ldap").password, text, flt)
        self.assertEqual(self.r.events("honeytoken.served")[-1]["location"], "ldap")

    def test_other_tokens_do_not_leak_here(self):
        text = str(self.find("(objectClass=*)", ["*", "nTSecurityDescriptor"]))
        for loc, t in self.w.tokens.items():
            self.assertEqual(t.password in text, loc == "ldap", loc)

    def test_filters(self):
        n = lambda f, **k: len(self.find(f, **k))
        users = [u for u in self.w.users.values()]
        self.assertEqual(n("(&(objectCategory=user)(objectClass=user))"), len(users))
        self.assertEqual(n("(sAMAccountType=805306369)"), len(self.w.computers))
        self.assertEqual(n("(userAccountControl:1.2.840.113556.1.4.803:=4194304)"), 1)
        self.assertEqual(n("(&(objectClass=user)(!(userAccountControl:1.2.840.113556.1.4.803:=2)))"),
                         sum(u.enabled for u in users) + len(self.w.computers))
        self.assertEqual(n("(objectSid=%s)" % (self.w.sid + "-512")), 1)
        raw = "".join("\\%02x" % b for b in sids.pack(self.w.sid + "-512"))
        self.assertEqual(n("(objectSid=%s)" % raw), 1)
        self.assertGreater(n("(sAMAccountName=*sv*c*)"), 0)
        self.assertEqual(n("(sAMAccountName=zzz*)"), 0)
        self.assertEqual(n("(objectClass=organizationalUnit)", scope=LEVEL), 4)
        t = self.r.token("gpp").user
        admins = "CN=Administrators,CN=Builtin," + self.w.base
        self.assertEqual(n("(&(sAMAccountName=%s)(memberOf:1.2.840.113556.1.4.1941:=%s))" % (t, admins)), 1)
        self.assertEqual(n("(&(sAMAccountName=%s)(memberOf=%s))" % (t, admins)), 0)

    def test_paging(self):
        c = self.conn(auto_bind=True)
        got = list(c.extend.standard.paged_search(self.w.base, "(objectClass=user)", attributes=["cn"], paged_size=37,
                                                  generator=True))
        dns = [g["dn"] for g in got if g["type"] == "searchResEntry"]
        self.assertEqual(len(dns), len(set(dns)))
        self.assertEqual(len(dns), len(self.w.users) + len(self.w.computers))

    def test_partitions(self):
        cfg = "CN=Configuration," + self.w.base
        self.assertFalse([e for e in self.find("(objectClass=*)") if e["dn"].endswith(cfg)])
        self.assertEqual(self.find("(nETBIOSName=*)", ["nETBIOSName"], cfg)[0]["attributes"]["nETBIOSName"], [self.w.netbios])
        self.assertEqual(self.find("(objectClass=*)", ["dSHeuristics"], "CN=Directory Service,CN=Windows NT,CN=Services," + cfg,
                                   BASE)[0]["attributes"]["dSHeuristics"], ["0000002"])

    def test_logons(self):
        t = self.r.token("ldap")
        for user in (t.user + "@" + self.w.dns, "%s\\%s" % (self.w.netbios, t.user), self.w.dn(self.w.find(t.user))):
            c = self.conn(user=user, password=t.password)
            self.assertTrue(c.bind(), user)
            self.assertEqual(c.extend.standard.who_am_i(), "u:%s\\%s" % (self.w.netbios, t.user))
            self.assertFalse(self.conn(user=user, password="wrong").bind())
        used = self.r.events("honeytoken.used")
        self.assertEqual({(e["leaked_via"], e["password_match"]) for e in used}, {("ldap", True), ("ldap", False)})
        self.assertFalse(self.conn(user="nobody@" + self.w.dns, password="x").bind())

    def test_ntlm_and_starttls(self):
        t = self.r.token("samr")
        self.assertTrue(self.conn(user="%s\\%s" % (self.w.netbios, t.user), password="%s:%s" % ("0" * 32, crypto.nt_hash(t.password).hex()),
                                  authentication=NTLM).bind())
        c = self.conn()
        c.open()
        self.assertTrue(c.start_tls())
        self.assertTrue(c.bind())
        self.assertTrue(self.conn("ldaps", auto_bind=True).search(self.w.base, "(cn=Guest)"))

    def test_sealed_session(self):
        """What NetExec and the impacket scripts do: SPNEGO with NTLM, then everything encrypted."""
        t = self.r.token("ldap")
        real, port = socket.getaddrinfo, self.r.ports["ldap"]           # impacket only knows port 389
        with mock.patch("impacket.ldap.ldap.socket.getaddrinfo", lambda h, _p, *a: real(h, port, *a)):
            c = ildap.LDAPConnection("ldap://127.0.0.1", self.w.base)
        c.login(t.user, t.password, self.w.dns)
        for _ in range(3):
            res = c.search(searchFilter="(sAMAccountName=krbtgt)", attributes=["cn"])
            self.assertEqual(len([x for x in res if isinstance(x, ldapasn1.SearchResultEntry)]), 1)

    def test_writes_are_pretended_for_admins_only(self):
        dn = self.w.dn(self.w.users["guest"])
        t = self.r.token("ldap")
        c = self.conn(user=t.user + "@" + self.w.dns, password=t.password, auto_bind=True)
        self.assertTrue(c.modify(dn, {"description": [("MODIFY_REPLACE", ["x"])]}))
        a = self.conn(auto_bind=True)
        self.assertFalse(a.modify(dn, {"description": [("MODIFY_REPLACE", ["x"])]}))
        self.assertTrue(self.r.events("ldap.write"))

    def test_garbage_gets_the_windows_answer(self):
        s = self.r.sock("ldap")
        s.sendall(b"\x30\x03\x01\x01\x00")
        self.assertIn(b"1.3.6.1.4.1.1466.20036", recv_all(s))

    def test_password_of_the_token_is_never_logged(self):
        with open(self.r.log_path, encoding="utf-8") as f:
            startup = [l for l in f if '"startup"' in l]
        self.assertFalse(startup and any(t.password in startup[0] for t in self.w.tokens.values()))


if __name__ == "__main__":
    unittest.main()

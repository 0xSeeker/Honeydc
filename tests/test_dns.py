# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""DNS through dnspython, and by hand where a client library would refuse to send."""
import socket
import struct
import unittest
import uuid

import dns.flags
import dns.message
import dns.query
import dns.rcode
from ldap3 import SUBTREE, Connection, Server

from .helpers import Running


class DNS(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = Running(("dns", "ldap"))
        cls.w = cls.r.world

    @classmethod
    def tearDownClass(cls):
        cls.r.stop()

    def ask(self, name, t="A", how=dns.query.udp, cls="IN"):
        return how(dns.message.make_query(name, t, cls), "127.0.0.1", port=self.r.ports["dns"], timeout=5)

    def raw(self, data):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(0.5)
            s.sendto(data, ("127.0.0.1", self.r.ports["dns"]))
            try:
                return s.recv(4096)
            except TimeoutError:
                return None

    def test_what_clients_ask_to_find_a_domain_controller(self):
        for svc, port in (("_ldap._tcp.dc._msdcs", 389), ("_ldap._tcp.pdc._msdcs", 389), ("_kerberos._tcp", 88),
                          ("_ldap._tcp.Default-First-Site-Name._sites.dc._msdcs", 389), ("_gc._tcp", 3268)):
            for how in (dns.query.udp, dns.query.tcp):
                m = self.ask("%s.%s" % (svc, self.w.dns), "SRV", how)
                rr = m.answer[0][0]
                self.assertEqual((rr.port, str(rr.target)), (port, self.w.fqdn + "."), svc)
                self.assertTrue(m.flags & dns.flags.AA)
                self.assertEqual(str(m.additional[0][0]), "192.0.2.10")              # HDC_PUBLIC_IP

    def test_every_server_name_is_the_decoy(self):
        names = [c.name for c in self.w.computers.values() if c.dc or c.ou == "OU=Servers"]
        self.assertGreater(len(names), 1)
        for n in names:
            self.assertEqual([str(x) for x in self.ask("%s.%s" % (n, self.w.dns)).answer[0]], ["192.0.2.10"])
        self.assertEqual(str(self.ask("10.2.0.192.in-addr.arpa", "PTR").answer[0][0]), self.w.fqdn + ".")

    def test_guids_match_the_directory(self):
        c = Connection(Server("127.0.0.1", port=self.r.ports["ldap"], get_info=None), auto_bind=True)

        def guid(base, flt):
            c.search(base, flt, SUBTREE, attributes=["objectGUID"])
            entry = [e for e in c.response if e["type"] == "searchResEntry"][0]
            return uuid.UUID(bytes_le=entry["raw_attributes"]["objectGUID"][0])

        dom = guid(self.w.base, "(objectClass=domain)")
        self.assertEqual(self.ask("_ldap._tcp.%s.domains._msdcs.%s" % (dom, self.w.dns), "SRV").rcode(), dns.rcode.NOERROR)
        dsa = guid("CN=Configuration," + self.w.base, "(objectClass=nTDSDSA)")
        self.assertEqual(str(self.ask("%s._msdcs.%s" % (dsa, self.w.dns), "CNAME").answer[0][0]), self.w.fqdn + ".")

    def test_not_an_open_resolver(self):
        for name in ("example.com", "x" + self.w.dns, "."):
            m = self.ask(name)
            self.assertEqual((m.rcode(), m.answer, m.authority), (dns.rcode.REFUSED, [], []), name)
            self.assertFalse(m.flags & dns.flags.RA)

    def test_unknown_names_and_types(self):
        m = self.ask("nothing-here." + self.w.dns)
        self.assertEqual((m.rcode(), m.authority[0].rdtype.name), (dns.rcode.NXDOMAIN, "SOA"))
        self.assertEqual(self.ask(self.w.fqdn, "AAAA").rcode(), dns.rcode.NOERROR)
        self.assertEqual(self.ask("_msdcs." + self.w.dns).rcode(), dns.rcode.NOERROR)         # empty, but it exists

    def test_zone_transfer_is_refused_and_named(self):
        m = self.ask(self.w.dns, "AXFR", dns.query.tcp)
        self.assertEqual(m.rcode(), dns.rcode.REFUSED)
        self.assertEqual(self.r.events("attack.dns-zone-transfer")[0]["technique"], "T1590.002")

    def test_hostile_packets(self):
        q = dns.message.make_query(self.w.dns, "A").to_wire()
        self.assertIsNone(self.raw(b"\x00" * 5))
        self.assertIsNone(self.raw(q[:2] + b"\x80" + q[3:]))                       # a response gets no answer: no loops
        self.assertEqual(self.raw(q[:12] + b"\xc0\x0c\x00\x01\x00\x01")[3] & 15, 1)        # compression loop
        self.assertEqual(self.raw(q[:12] + b"\x3f" + b"a" * 9)[3] & 15, 1)                 # cut short
        self.assertEqual(self.raw(q[:2] + struct.pack(">H", 0x2800) + q[4:])[3] & 15, 4)   # dynamic update
        self.assertEqual(self.r.events("error", wait=0.2), [])

    def test_small_answers_and_a_budget_per_source(self):
        q = dns.message.make_query(self.w.dns, "ANY").to_wire()
        r = Running(("dns",))
        self.addCleanup(r.stop)
        got = 0
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(0.3)
            for _ in range(400):
                s.sendto(q, ("127.0.0.1", r.ports["dns"]))
                try:
                    data = s.recv(4096)
                except TimeoutError:
                    break
                self.assertLessEqual(len(data), 512)
                got += len(data)
        self.assertGreater(got, 0)
        self.assertLess(got, 20000)

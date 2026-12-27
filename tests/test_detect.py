# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Attack names: what triggers them, what does not, and that they do not repeat."""
import unittest

from ldap3 import SUBTREE, Connection, Server
from ldap3.core.exceptions import LDAPBindError

from honeydc.detect import MAX_SOURCES, QUIET, WINDOW, Detector

from .helpers import Running


class FakeLogger:
    def __init__(self):
        self.out = []

    def emit(self, event, conn=None, **f):
        self.out.append((event, f))


class Rules(unittest.TestCase):
    def setUp(self):
        self.now, self.log = 1000.0, FakeLogger()
        self.d = Detector(self.log, clock=lambda: self.now)

    def feed(self, event, src="198.51.100.7", **f):
        self.d.feed({"event": event, "src_ip": src, "dest_port": 389, **f}, conn=object())

    def names(self):
        return [e for e, _ in self.log.out]

    def fail(self, *accounts, status="bad-password", **kw):
        for a in accounts:
            self.feed("auth.result", user=a, status=status, **kw)

    def test_spraying_needs_several_accounts(self):
        self.fail("a", "b", "c", "d")
        self.assertEqual(self.names(), [])
        self.fail("e")
        self.assertEqual(self.names(), ["attack.password-spraying"])
        self.assertEqual(self.log.out[0][1]["technique"], "T1110.003")

    def test_guessing_one_account(self):
        self.fail(*["admin"] * 5)
        self.assertEqual(self.names(), ["attack.password-guessing"])

    def test_account_guessing(self):
        self.fail("a", "b", "c", "d", "e", status="unknown-user")
        self.assertIn("attack.account-guessing", self.names())

    def test_slow_or_spread_failures_are_not_one_attack(self):
        for a in "abcdefgh":
            self.fail(a)
            self.now += WINDOW / 4
        for i in range(8):
            self.fail("x%d" % i, src="198.51.100.%d" % (20 + i))
        self.assertEqual(self.names(), [])

    def test_success_is_not_a_failure(self):
        self.fail(*["svc"] * 9, status="ok")
        self.assertEqual(self.names(), [])

    def test_one_alert_an_hour_per_source(self):
        for _ in range(50):
            self.feed("dns.transfer", name="x")
        self.assertEqual(len(self.log.out), 1)
        self.feed("dns.transfer", src="198.51.100.8", name="x")
        self.assertEqual(len(self.log.out), 2)
        self.now += QUIET
        self.feed("dns.transfer", name="x")
        self.assertEqual(len(self.log.out), 3)

    def test_port_scan(self):
        for p in (53, 389, 636):
            self.feed("connect", dest_port=p)
        self.assertEqual(self.names(), [])
        self.feed("connect", dest_port=3268)
        self.assertEqual(self.names(), ["attack.port-scan"])

    def test_ldap_filters(self):
        for flt, attrs, name in (
                ("(&(samAccountType=805306368)(servicePrincipalName=*))", None, "kerberoasting-search"),
                ("(userAccountControl:1.2.840.113556.1.4.803:=4194304)", None, "asrep-roasting-search"),
                ("(userAccountControl:1.2.840.113556.1.4.803:=524288)", None, "delegation-search"),
                ("(description=*pass*)", None, "password-in-description-search"),
                ("(objectClass=computer)", ["ms-Mcs-AdmPwd"], "laps-password-search"),
                ("(objectClass=pKIEnrollmentService)", None, "certificate-services-search"),
                ("(objectClass=trustedDomain)", None, "trust-search"),
                ("(objectClass=user)", ["nTSecurityDescriptor"], "bloodhound-collection")):
            self.log.out.clear()
            self.feed("ldap.search", base="DC=x", filter=flt, attributes=attrs, entries=1, src=name)
            self.assertIn("attack." + name, self.names(), flt)
        self.log.out.clear()
        self.feed("ldap.search", base="DC=x", filter="(sAMAccountName=jdoe)", attributes=["mail"], entries=1)
        self.assertEqual(self.names(), [])

    def test_memory_is_bounded(self):
        for i in range(MAX_SOURCES + 50):
            self.feed("connect", src=str(i))
        self.assertEqual(len(self.d.sources), MAX_SOURCES)


class Live(unittest.TestCase):
    def test_from_the_wire_to_the_log(self):
        r = Running(("ldap",))
        self.addCleanup(r.stop)
        srv = Server("127.0.0.1", port=r.ports["ldap"], get_info=None)
        c = Connection(srv, auto_bind=True)
        c.search(r.world.base, "(objectClass=user)", SUBTREE, attributes=["description"])
        users = [u for u in r.world.users.values() if u.sam not in {t.user for t in r.world.tokens.values()}][3:9]
        for u in users:
            with self.assertRaises(LDAPBindError):
                Connection(srv, "%s@%s" % (u.sam, r.world.dns), "Not-The-Password-1", auto_bind=True)
        tok = r.token("ldap")
        self.assertTrue(Connection(srv, "%s@%s" % (tok.user, r.world.dns), tok.password, auto_bind=True).bound)
        self.assertTrue(r.events("attack.password-spraying"))
        self.assertTrue(r.events("attack.unsecured-credential-read"))
        used = r.events("attack.stolen-credential-use")[0]
        self.assertEqual((used["severity"], used["account"], used["leaked_via"]), ("critical", tok.user, "ldap"))
        c.search(r.world.base, "(description=*%s*)" % tok.password, SUBTREE)
        self.assertIn("<honeytoken password: ldap>", str(r.events("ldap.search")[-1]))
        with open(r.log_path, encoding="utf-8") as f:
            self.assertNotIn(tok.password, f.read())

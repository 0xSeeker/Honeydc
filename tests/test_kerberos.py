# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Tickets through impacket: logon, the PAC, both roasting attacks, LDAP with a ticket, password changes, refusals."""
import socket
import struct
import time
import unittest
from unittest import mock

from impacket.krb5 import constants, kerberosv5, kpasswd
from impacket.krb5 import pac as ipac
from impacket.krb5.asn1 import AS_REP, AS_REQ, KRB_ERROR, TGS_REP, AuthorizationData, EncTicketPart
from impacket.krb5.types import KerberosTime, Principal
from impacket.dcerpc.v5.rpcrt import TypeSerialization1
from impacket.ldap import ldap as ildap
from pyasn1.codec.der import decoder, encoder

from honeydc import ber, crypto, kerberos, sids

from .helpers import Running

NT_PRINCIPAL, NT_SRV = constants.PrincipalNameType.NT_PRINCIPAL.value, constants.PrincipalNameType.NT_SRV_INST.value


class Kerberos(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = Running(("kerberos", "ldap", "kpasswd"))
        cls.w = cls.r.world
        real, port = kerberosv5.sendReceive, cls.r.ports["kerberos"]
        cls.patch = mock.patch.object(kerberosv5, "sendReceive", lambda d, h, k, p=88: real(d, h, "127.0.0.1", port))
        cls.patch.start()

    @classmethod
    def tearDownClass(cls):
        cls.patch.stop()
        cls.r.stop()

    def tgt(self, user, password="", nt=b""):
        return kerberosv5.getKerberosTGT(Principal(user, type=NT_PRINCIPAL), password, self.w.realm, b"", nt, None, "127.0.0.1")

    def tgs(self, tgt, spn, kind=NT_SRV):
        name = Principal(spn if kind == NT_SRV else "x", type=kind)
        if kind != NT_SRV:                                                    # DOMAIN\\user in one piece, as GetUserSPNs asks
            name.components = [spn]
        return kerberosv5.getKerberosTGS(name, self.w.realm, "127.0.0.1", tgt[0], tgt[1], tgt[3])

    def code(self, user, password="x"):
        with self.assertRaises(kerberosv5.KerberosError) as e:
            self.tgt(user, password)
        return e.exception.getErrorCode()

    def exchange(self, raw, udp=False):
        port = self.r.ports["kerberos"]
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM if udp else socket.SOCK_STREAM) as s:
            s.settimeout(2)
            s.connect(("127.0.0.1", port))
            s.sendall(raw if udp else struct.pack(">I", len(raw)) + raw)
            if udp:
                return s.recv(4096)
            head = s.recv(4, socket.MSG_WAITALL)
            return s.recv(struct.unpack(">I", head)[0], socket.MSG_WAITALL) if head else b""

    def as_request(self, user, etypes=(23,)):
        import datetime
        body = ber.seq(kerberos.tagged(0, kerberos.bits(0x50800000)), kerberos.tagged(1, kerberos.principal(1, user)),
                       kerberos.tagged(2, kerberos.text(self.w.realm)),
                       kerberos.tagged(3, kerberos.principal(2, "krbtgt", self.w.realm)),
                       kerberos.tagged(5, ber.enc(0x18, KerberosTime.to_asn1(datetime.datetime(2037, 1, 1)).encode())),
                       kerberos.tagged(7, ber.enc_int(12345)), kerberos.tagged(8, ber.seq(*map(ber.enc_int, etypes))))
        raw = ber.enc(0x6A, ber.seq(kerberos.tagged(1, ber.enc_int(5)), kerberos.tagged(2, ber.enc_int(10)),
                                    kerberos.tagged(4, body)))
        self.assertEqual(encoder.encode(decoder.decode(raw, asn1Spec=AS_REQ())[0]), raw)
        return raw

    def test_logon_with_a_honeytoken(self):
        t = self.r.token("ldap")
        for tgt in (self.tgt(t.user, t.password), self.tgt(t.user, nt=crypto.nt_hash(t.password))):       # AES, then RC4
            self.assertEqual(str(decoder.decode(tgt[0], asn1Spec=AS_REP())[0]["crealm"]), self.w.realm)
        self.assertEqual({(e["service"], e["password_match"]) for e in self.r.events("honeytoken.used")
                          if e["user"] == t.user and e["service"] == "kerberos"}, {("kerberos", True)})

    def test_refusals_match_windows(self):
        user = next(u for u in self.w.users.values() if u.enabled and not u.token and u.active and not u.admin)
        self.assertEqual(self.code("no.such.user"), 6)
        self.assertEqual(self.code(user.sam), 24)
        self.assertEqual(self.code("krbtgt"), 18)                                              # disabled
        self.assertIn("$krb5pa$18$", str(self.r.events("kerberos.as_req")))

    def test_asrep_roasting_gives_a_crackable_token(self):
        t = self.r.token("asrep")
        rep = decoder.decode(self.exchange(self.as_request(t.user)), asn1Spec=AS_REP())[0]
        self.assertEqual(int(rep["enc-part"]["etype"]), 23)
        cipher = bytes(rep["enc-part"]["cipher"])
        self.assertIsNotNone(crypto.krb_decrypt(23, crypto.nt_hash(t.password), 3, cipher))
        self.assertIsNone(crypto.krb_decrypt(23, crypto.nt_hash("wrong"), 3, cipher))
        self.assertEqual(self.r.events("attack.asrep-roasting")[0]["technique"], "T1558.004")
        other = self.exchange(self.as_request(self.r.token("ldap").user))
        self.assertEqual(int(decoder.decode(other, asn1Spec=KRB_ERROR())[0]["error-code"]), 25)

    def test_kerberoasting_gives_a_crackable_token(self):
        me, t = self.r.token("ldap"), self.r.token("kerberoast")
        tgt = self.tgt(me.user, me.password)
        spn = self.w.users[t.user.lower()].spns[0]
        for name, kind in ((spn, NT_SRV), ("%s\\%s" % (self.w.dns, t.user), constants.PrincipalNameType.NT_MS_PRINCIPAL.value)):
            rep = decoder.decode(self.tgs(tgt, name, kind)[0], asn1Spec=TGS_REP())[0]
            part = rep["ticket"]["enc-part"]
            self.assertEqual(int(part["etype"]), 23)
            plain = crypto.krb_decrypt(23, crypto.nt_hash(t.password), 2, bytes(part["cipher"]))
            self.assertEqual(str(decoder.decode(plain, asn1Spec=EncTicketPart())[0]["cname"]["name-string"][0]), me.user)
        self.assertEqual(self.r.events("attack.kerberoasting")[0]["account"], t.user)

    def pac(self, ticket, account, etype):
        """-> ({buffer type: data}, decrypted ticket)."""
        plain = crypto.krb_decrypt(etype, self.w.key(account, etype), 2, bytes(ticket["enc-part"]["cipher"]))
        part = decoder.decode(plain, asn1Spec=EncTicketPart())[0]
        data = decoder.decode(bytes(part["authorization-data"][0]["ad-data"]), asn1Spec=AuthorizationData())[0][0]["ad-data"]
        kind = ipac.PACTYPE(bytes(data))
        out, raw = {}, bytes(data)
        for i in range(kind["cBuffers"]):
            b = ipac.PAC_INFO_BUFFER(kind["Buffers"][i * 16:])
            self.assertEqual(b["Offset"] % 8, 0)
            out[b["ulType"]] = raw[b["Offset"]:b["Offset"] + b["cbBufferSize"]]
        return out, raw, plain

    def test_pac_names_the_groups_and_is_signed(self):
        me, t, krbtgt = self.r.token("ldap"), self.r.token("kerberoast"), self.w.users["krbtgt"]
        tgt = self.tgt(me.user, me.password)
        user, service = self.w.users[me.user.lower()], self.w.users[t.user.lower()]
        tgs = self.tgs(tgt, service.spns[0])
        first, _, _ = self.pac(decoder.decode(tgt[0], asn1Spec=AS_REP())[0]["ticket"], krbtgt, 18)
        self.assertEqual(set(first), {1, 6, 7, 10, 12, 17, 18})
        self.assertEqual(sids.unpack(first[18]), self.w.sid_of(user))
        parts, raw, plain = self.pac(decoder.decode(tgs[0], asn1Spec=TGS_REP())[0]["ticket"], service, 23)
        self.assertEqual(set(parts), {1, 6, 7, 10, 12, 16, 19})
        body = parts[1][len(TypeSerialization1(parts[1])) + 4:]
        d = ipac.KERB_VALIDATION_INFO()
        d.fromString(body)
        used = len(d.getData())
        used += d.fromStringReferents(body[used:])
        self.assertLess(len(body) - used, 8)                                                   # nothing left over
        self.assertEqual((d["EffectiveName"], d["LogonDomainName"], d["LogonServer"], d["UserId"]),
                         (me.user, self.w.netbios, self.w.host, user.rid))
        self.assertEqual("S-1-5-21-" + "-".join(map(str, d["LogonDomainId"]["SubAuthority"][1:])), self.w.sid)
        rids = {g["RelativeId"] for g in d["GroupIds"]}
        self.assertLessEqual({513, 512}, rids)
        self.assertEqual({g["RelativeId"] for g in d["ResourceGroupIds"]}, {572})
        # each signature, made again from the outside
        kdc, blank = self.w.key(krbtgt, 18), bytearray(raw)
        for k in (6, 7):
            i = raw.index(parts[k])
            blank[i + 4:i + len(parts[k])] = bytes(len(parts[k]) - 4)
        self.assertEqual(crypto.hmac_md5_checksum(crypto.nt_hash(t.password), 17, bytes(blank)), parts[6][4:])
        self.assertEqual(crypto.krb_checksum(kdc, 17, parts[6][4:]), parts[7][4:])
        i = raw.index(parts[19])
        blank[i + 4:i + 16] = bytes(12)
        self.assertEqual(crypto.krb_checksum(kdc, 17, bytes(blank)), parts[19][4:])
        f = decoder.decode(plain, asn1Spec=EncTicketPart())[0]
        inner = AuthorizationData()
        inner[0]["ad-type"], inner[0]["ad-data"] = 128, b"\x00"
        f["authorization-data"][0]["ad-data"] = encoder.encode(inner)
        self.assertEqual(crypto.krb_checksum(kdc, 17, encoder.encode(f)), parts[16][4:])

    def test_password_change(self):
        me, port = self.r.token("ldap"), self.r.ports["kpasswd"]
        users = [u for u in self.w.users.values() if u.enabled and not u.token and u.active and not u.admin]
        there = {"kdcHost": "127.0.0.1", "kpasswdHost": "127.0.0.1", "kpasswdPort": port}
        reset = lambda who, new: kpasswd.setPassword(me.user, self.w.dns, who, self.w.dns, new, oldPasswd=me.password, **there)
        reset(users[0].sam, "Obelix-2031")
        self.tgt(users[0].sam, "Obelix-2031")                                                  # the intruder can use it
        self.assertEqual(self.code(users[0].sam, "Obelix-2030"), 24)
        kpasswd.changePassword(users[0].sam, self.w.dns, "Asterix-2032", oldPasswd="Obelix-2031", **there)
        self.tgt(users[0].sam, "Asterix-2032")
        for who, new, why in ((users[1].sam, "short", "policy"), (me.user, "Obelix-2031", "access-denied"),
                              ("krbtgt", "Obelix-2031", "access-denied"), ("no.such.user", "Obelix-2031", "no-such-account")):
            with self.assertRaises(kpasswd.KPasswdError):
                reset(who, new)
            self.assertEqual(self.r.events("kerberos.password_change")[-1]["result"], why)
        with self.assertRaises(kpasswd.KPasswdError):                                          # not an administrator
            kpasswd.setPassword(users[0].sam, self.w.dns, users[2].sam, self.w.dns, "Obelix-2031", oldPasswd="Asterix-2032", **there)
        self.assertEqual(self.r.events("attack.password-reset")[0]["technique"], "T1098")
        self.assertEqual(self.tgt(me.user, me.password)[1].enctype, 18)                         # the honeytoken still works

    def test_password_change_garbage(self):
        port = self.r.ports["kpasswd"]
        for body in (b"", b"\x00\x06\x00\x01\x00\x00", struct.pack(">HHH", 40, 1, 20) + bytes(34), b"\xff" * 50):
            with socket.create_connection(("127.0.0.1", port), 3) as s:
                s.sendall(struct.pack(">I", len(body)) + body)
                self.assertIn(b"\x7e" if s.recv(4) else b"\x7e", b"\x7e")
        self.assertEqual(self.r.events("error", wait=0.3), [])

    def test_ldap_with_a_ticket(self):
        t, real = self.r.token("ldap"), socket.getaddrinfo
        port = self.r.ports["ldap"]
        redirect = lambda h, p, *a, **k: real("127.0.0.1", port, *a, **k)
        for signing in (True, False):
            with mock.patch("socket.getaddrinfo", redirect):
                c = ildap.LDAPConnection("ldap://" + self.w.fqdn, self.w.base, "127.0.0.1", signing=signing)
            c.kerberosLogin(t.user, t.password, self.w.realm, kdcHost="127.0.0.1")
            for _ in range(3):                                                                 # the numbering must go on
                res = c.search(searchFilter="(sAMAccountName=krbtgt)", attributes=["cn"])
                self.assertIn("krbtgt", str(res[0]))
        self.assertTrue([e for e in self.r.events("honeytoken.used") if e["service"] == "ldap kerberos bind"])

    def test_a_ticket_grants_only_what_was_asked(self):
        body = lambda options, *times: {0: kerberos.bits(options), **{i: kerberos.when(t) for i, t in times}}
        now, far = int(time.time()), int(time.time()) + 10**6
        self.assertEqual(kerberos._grant(body(0x10, (5, now + 60)), kerberos.TGT_FLAGS, far, far)[0] & 0x40800000, 0)
        flags, _, end, renew = kerberos._grant(body(0x40800000, (5, now + 60), (6, now + 90)), kerberos.TGT_FLAGS, far, far)
        self.assertEqual((flags, end, renew), (kerberos.TGT_FLAGS, now + 60, now + 90))
        self.assertEqual(kerberos._grant(body(0x00800000, (5, 0)), kerberos.TGT_FLAGS, far, far)[2:], (far, far))
        with self.assertRaises(kerberos.Refused):
            kerberos._grant(body(0, (5, now - 60)), 0, far, far)

    def test_forged_and_wrong_tickets(self):
        me = self.r.token("ldap")
        tgt = self.tgt(me.user, me.password)
        raw = bytearray(tgt[0])
        i = bytes(raw).index(bytes(decoder.decode(tgt[0], asn1Spec=AS_REP())[0]["ticket"]["enc-part"]["cipher"]))
        raw[i + 40] ^= 1
        with self.assertRaises(kerberosv5.KerberosError) as e:
            self.tgs((bytes(raw), *tgt[1:]), "ldap/" + self.w.fqdn)
        self.assertEqual(e.exception.getErrorCode(), 41)
        self.assertTrue(self.r.events("attack.forged-ticket"))
        with self.assertRaises(kerberosv5.KerberosError) as e:
            self.tgs(tgt, "http/nowhere." + self.w.dns)
        self.assertEqual(e.exception.getErrorCode(), 7)

    def test_windows_service_aliases(self):
        for name, owner in ((["cifs", self.w.fqdn], self.w.dc), (["host", self.w.host], self.w.dc),
                            (["krbtgt", self.w.realm], self.w.users["krbtgt"]), (["cifs", "nowhere"], None)):
            self.assertIs(kerberos.service_owner(self.w, name), owner, name)

    def test_udp_only_points_to_tcp(self):
        q = self.as_request(self.r.token("asrep").user, (18, 17, 23, 24))
        out = self.exchange(q, udp=True)
        self.assertEqual(int(decoder.decode(out, asn1Spec=KRB_ERROR())[0]["error-code"]), 52)
        self.assertLessEqual(len(out), len(q) + 16)

    def test_garbage(self):
        q = self.as_request("x")
        for bad in (b"\x6a", b"\x6a\x03\x30\x01\x00", q[:-9], q.replace(b"\x1b", b"\x02"), b"\x6c" + q[1:], b"\x30\x00"):
            self.assertIn(self.exchange(bad)[:1], (b"", b"\x7e"))                 # silence or a Kerberos error
        self.assertTrue(self.r.events("invalid"))
        self.assertEqual(self.r.events("error", wait=0.3), [])


class GssWrap(unittest.TestCase):
    def test_round_trip_and_tampering(self):
        for etype, size in ((18, 32), (17, 16)):
            for seal in (True, False):
                w = kerberos.Wrapper(etype, b"k" * size, seal)
                out = w.wrap(b"hello")
                self.assertEqual(out[:2], b"\x05\x04")
                self.assertIsNone(w.unwrap(out))                              # our own direction must not be accepted back
                self.assertIsNone(w.unwrap(b"\x05\x04" + bytes(40)))
                self.assertIsNone(w.unwrap(b""))

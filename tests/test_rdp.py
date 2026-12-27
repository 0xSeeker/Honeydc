# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Remote Desktop logon with a CredSSP client built on impacket's NTLM."""
import hashlib
import os
import ssl
import struct
import unittest

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from impacket import ntlm as intlm

from honeydc import ber, rdp_proto

from .helpers import Running, recv_all

TPKT = b"\x03\x00\x00\x13\x0e\xe0\x00\x00\x00\x00\x00\x01\x00\x08\x00"


class RDP(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = Running(("rdp",))

    @classmethod
    def tearDownClass(cls):
        cls.r.stop()

    def negotiate(self, wanted):
        s = self.r.sock("rdp")
        self.addCleanup(s.close)
        s.sendall(TPKT + struct.pack("<I", wanted))
        return s, s.recv(19)

    def logon(self, user, password, version=6, wanted=11, spoil=False):
        """-> what the server says at the end: ('error', code) or ('result', last bytes)."""
        s, answer = self.negotiate(wanted)
        self.assertEqual(answer[11], 2)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
        t = ctx.wrap_socket(s, server_hostname="x")
        self.addCleanup(t.close)
        cert = x509.load_der_x509_certificate(t.getpeercert(True))
        self.assertEqual(cert.subject, cert.issuer)                                        # self-signed, as Windows does
        pub, nonce = cert.public_key().public_bytes(Encoding.DER, PublicFormat.PKCS1), os.urandom(32)
        t1 = intlm.getNTLMSSPType1("", "", True, use_ntlmv2=True)
        t1["flags"] |= intlm.NTLMSSP_NEGOTIATE_SEAL
        t.sendall(rdp_proto.ts_request(version, t1.getData()))
        t2 = rdp_proto.parse_ts(t.recv(8192))[1]
        t3, key = intlm.getNTLMSSPType3(t1, t2, user, password, self.r.world.netbios, use_ntlmv2=True)
        f = t3["flags"]
        sign = lambda d: intlm.SIGNKEY(f, key, d)
        rc4 = {d: intlm.ARC4.new(intlm.SEALKEY(f, key, d)) for d in ("Client", "Server")}
        seq = [0]

        def seal(plain):
            data, sig = intlm.SEAL(f, sign("Client"), None, plain, plain, seq[0], rc4["Client"].encrypt)
            seq[0] += 1
            return sig.getData() + data

        proof = hashlib.sha256(rdp_proto.TO_SERVER + nonce + pub).digest() if version >= 5 else pub
        body = rdp_proto.ts_request(version, t3.getData(), seal(b"x" * len(proof) if spoil else proof))
        t.sendall(ber.seq(ber.dec(body)[1], ber.enc(0xA5, ber.octets(nonce)) if version >= 5 else b""))
        ts = rdp_proto.parse_ts(t.recv(8192))
        if 4 in ts:
            return "error", ber.dec_int(ts[4]) & 0xFFFFFFFF
        want = hashlib.sha256(rdp_proto.TO_CLIENT + nonce + pub).digest() if version >= 5 else bytes([pub[0] + 1]) + pub[1:]
        self.assertEqual(rc4["Server"].decrypt(ts[3][16:]), want)
        u = lambda x: ber.octets(x.encode("utf-16le"))
        creds = ber.seq(ber.enc(0xA0, u("DOM")), ber.enc(0xA1, u(user)), ber.enc(0xA2, u(password)))
        plain = ber.seq(ber.enc(0xA0, ber.enc_int(1)), ber.enc(0xA1, ber.octets(creds)))
        t.sendall(ber.seq(ber.enc(0xA0, ber.enc_int(version)), ber.enc(0xA2, ber.octets(seal(plain)))))
        t.sendall(b"\x03\x00\x00\x04") if not wanted & 8 else None
        return "result", recv_all(t)

    def test_nla_is_required(self):
        for wanted in (0, 1):
            _, answer = self.negotiate(wanted)
            self.assertEqual((answer[11], answer[15]), (3, 5))

    def test_honeytoken_gets_in_and_is_told_no(self):
        t = self.r.token("ldap")
        self.assertEqual(self.logon(t.user, t.password), ("result", rdp_proto.AUTHZ_ACCESS_DENIED))
        self.assertEqual(self.logon(t.user, t.password, wanted=3), ("result", b""))
        self.assertEqual(self.logon(t.user, t.password, version=2, wanted=3), ("result", b""))
        self.assertEqual(self.r.events("rdp.credentials")[0]["password"], "<honeytoken password: ldap>")
        self.assertEqual(self.r.events("honeytoken.used")[0]["service"], "rdp")

    def test_wrong_password_and_unknown_user(self):
        t = self.r.token("ldap")
        self.assertEqual(self.logon(t.user, "nope"), ("error", 0xC000006D))
        self.assertEqual(self.logon("no.such.user", "nope"), ("error", 0xC000006D))
        self.assertIn("hashcat", self.r.events("rdp.auth")[0])

    def test_man_in_the_middle_is_noticed(self):
        t = self.r.token("ldap")
        self.assertEqual(self.logon(t.user, t.password, spoil=True)[0], "error")

    def test_garbage(self):
        for bad in (b"GET / HTTP/1.1\r\n\r\n", b"\x03\x00\xff\xff" + b"a" * 90, b"\x03\x00\x00\x0b" + bytes(7), TPKT[:9]):
            with self.r.sock("rdp") as s:
                s.sendall(bad)
                s.shutdown(1)
                self.assertEqual(recv_all(s), b"")
        self.assertTrue(self.r.events("invalid"))
        self.assertEqual(self.r.events("error", wait=0.3), [])

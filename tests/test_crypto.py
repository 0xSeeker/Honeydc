# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Published vectors, and impacket as an independent implementation where it is installed."""
import os
import unittest

from honeydc import crypto
from honeydc.prng import Rng

try:
    from impacket.krb5 import crypto as ik
except ImportError:
    ik = None


class Crypto(unittest.TestCase):
    def test_md4_and_nt_hash(self):
        self.assertEqual(crypto.md4(b"").hex(), "31d6cfe0d16ae931b73c59d7e0c089c0")
        self.assertEqual(crypto.md4(b"message digest").hex(), "d9130a8164549fe818874806e1c7014b")
        self.assertEqual(crypto.nt_hash("Password1").hex(), "64f12cddaa88057e06a81b54e73b949b")

    def test_rc4_vector_and_streaming(self):
        self.assertEqual(crypto.rc4(b"Key", b"Plaintext").hex(), "bbf316e8d940af0ad3")
        c = crypto.RC4(b"Key")
        self.assertEqual((c.update(b"Plain") + c.update(b"text")).hex(), "bbf316e8d940af0ad3")

    def test_cts_round_trip_all_lengths(self):
        k = bytes(range(32))
        for n in range(16, 70):
            d = os.urandom(n)
            self.assertEqual(crypto.aes_cts_decrypt(k, crypto.aes_cts_encrypt(k, d)), d, n)

    def test_wrong_key_is_none(self):
        for et, n in ((23, 16), (18, 32), (17, 16)):
            ct = crypto.krb_encrypt(et, b"k" * n, 3, b"hello", os.urandom(16))
            self.assertEqual(crypto.krb_decrypt(et, b"k" * n, 3, ct), b"hello")
            self.assertIsNone(crypto.krb_decrypt(et, b"x" * n, 3, ct))

    @unittest.skipUnless(ik, "impacket not installed")
    def test_same_as_impacket(self):
        for et in (17, 18, 23):
            key = crypto.string_to_key(et, "Pässw0rd!", "CORP.LOCALbob")
            theirs = ik.string_to_key(et, "Pässw0rd!", "CORP.LOCALbob")
            self.assertEqual(key, theirs.contents)
            for usage in (1, 2, 3, 7, 8, 9, 11, 12):
                msg = os.urandom(5 + usage * 7)
                self.assertEqual(ik.decrypt(theirs, usage, crypto.krb_encrypt(et, key, usage, msg, os.urandom(16))), msg)
                self.assertEqual(crypto.krb_decrypt(et, key, usage, ik.encrypt(theirs, usage, msg, os.urandom(8 if et == 23 else 16))), msg)

    def test_rng_is_fixed_forever(self):
        """These values are part of the format: changing them would change every deployed decoy."""
        r = Rng("seed", "label")
        self.assertEqual([r.below(1000) for _ in range(4)], RNG_VECTOR)


RNG_VECTOR = [808, 6, 641, 884]

if __name__ == "__main__":
    unittest.main()

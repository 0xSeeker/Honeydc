# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""The algorithms NTLM and Kerberos are defined with. MD4, MD5 and RC4 are broken and used on purpose: clients accept
nothing else there, and only the decoy's own fake accounts are protected by them."""
import hashlib
import hmac
import struct

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

RC4_HMAC, AES128, AES256 = 23, 17, 18


def _rotl(x, n):
    x &= 0xFFFFFFFF
    return ((x << n) | (x >> (32 - n))) & 0xFFFFFFFF


def md4(data):
    """RFC 1320 (hashlib's md4 is missing with OpenSSL 3)."""
    msg = bytes(data) + b"\x80" + b"\x00" * ((55 - len(data)) % 64) + struct.pack("<Q", (len(data) * 8) & (2**64 - 1))
    a, b, c, d = 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476
    order = (0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15)
    for off in range(0, len(msg), 64):
        x = struct.unpack("<16I", msg[off:off + 64])
        aa, bb, cc, dd = a, b, c, d
        for i in range(48):
            r, j = divmod(i, 16)
            if r == 0:
                t, k, s = ((b & c) | (~b & d)), j, (3, 7, 11, 19)[j % 4]
            elif r == 1:
                t, k, s = ((b & c) | (b & d) | (c & d)) + 0x5A827999, (j % 4) * 4 + j // 4, (3, 5, 9, 13)[j % 4]
            else:
                t, k, s = (b ^ c ^ d) + 0x6ED9EBA1, order[j], (3, 9, 11, 15)[j % 4]
            a, b, c, d = d, _rotl(a + t + x[k], s), b, c
        a, b, c, d = (a + aa) & 0xFFFFFFFF, (b + bb) & 0xFFFFFFFF, (c + cc) & 0xFFFFFFFF, (d + dd) & 0xFFFFFFFF
    return struct.pack("<4I", a, b, c, d)


def nt_hash(password):
    return md4(password.encode("utf-16le"))


def hmac_md5(key, data):
    return hmac.new(key, data, hashlib.md5).digest()


class RC4:
    """Stateful, as NTLM sealing needs."""

    def __init__(self, key):
        s, j = list(range(256)), 0
        for i in range(256):
            j = (j + s[i] + key[i % len(key)]) & 255
            s[i], s[j] = s[j], s[i]
        self.s, self.i, self.j = s, 0, 0

    def update(self, data):
        s, i, j, out = self.s, self.i, self.j, bytearray(len(data))
        for n, ch in enumerate(data):
            i = (i + 1) & 255
            t = s[i]
            j = (j + t) & 255
            u = s[j]
            s[i], s[j] = u, t
            out[n] = ch ^ s[(t + u) & 255]
        self.i, self.j = i, j
        return bytes(out)


def rc4(key, data):
    return RC4(key).update(data)


# ------------------------------------------------------------------------------------- AES helpers

def _cbc(key, iv, data, decrypt=False):
    c = Cipher(algorithms.AES(key), modes.CBC(iv))
    op = c.decryptor() if decrypt else c.encryptor()
    return op.update(data) + op.finalize()


def _ecb(key, block, decrypt=False):
    c = Cipher(algorithms.AES(key), modes.ECB())  # noqa: S305 - single blocks inside CTS
    op = c.decryptor() if decrypt else c.encryptor()
    # codeql[py/weak-cryptographic-algorithm] - one block at a time, a step of AES-CTS for Kerberos (RFC 3962)
    return op.update(block) + op.finalize()


def aes_cts_encrypt(key, data):
    """AES-CBC with ciphertext stealing, zero IV (RFC 3962). data >= 16 bytes."""
    pad = -len(data) % 16
    ct = _cbc(key, bytes(16), data + bytes(pad))
    if len(data) <= 16:
        return ct
    last = 16 - pad
    return ct[:-32] + ct[-16:] + ct[-32:-32 + last]


def aes_cts_decrypt(key, data):
    if len(data) < 16:
        raise ValueError("ciphertext too short")
    if len(data) == 16:
        return _ecb(key, data, True)
    last = len(data) % 16 or 16
    head, cn1, cn = data[:-16 - last], data[-16 - last:-last], data[-last:]
    d = _ecb(key, cn1, True)
    full = cn + d[last:]
    prev = head[-16:] if head else bytes(16)
    plain = _cbc(key, bytes(16), head, True) if head else b""
    p1 = bytes(x ^ y for x, y in zip(_ecb(key, full, True), prev, strict=True))
    return plain + p1 + bytes(x ^ y for x, y in zip(d[:last], cn, strict=True))


# ------------------------------------------------------------------------------- Kerberos (RFC 3961/3962/4757)

def _nfold(data, n):
    bits = len(data) * 8

    def rot13(buf, k):
        v = int.from_bytes(buf, "big")
        r = (13 * k) % bits
        return ((v >> r) | (v << (bits - r)) & ((1 << bits) - 1)).to_bytes(len(buf), "big")

    a, b = n, len(data)
    while b:
        a, b = b, a % b
    lcm = n * len(data) // a
    big = b"".join(rot13(data, i) for i in range(lcm // len(data)))
    total = sum(int.from_bytes(big[p:p + n], "big") for p in range(0, lcm, n))
    mask = (1 << (n * 8)) - 1
    while total >> (n * 8):
        total = (total & mask) + (total >> (n * 8))
    return total.to_bytes(n, "big")


def _dk(key, const):
    block = _nfold(const, 16) if len(const) != 16 else const
    out = b""
    while len(out) < len(key):
        block = _ecb(key, block)
        out += block
    return out[:len(key)]


def string_to_key(etype, password, salt):
    if etype == RC4_HMAC:
        return nt_hash(password)
    size = 32 if etype == AES256 else 16
    return _dk(hashlib.pbkdf2_hmac("sha1", password.encode(), salt.encode(), 4096, size), b"kerberos")


def _usage_rc4(usage):
    return struct.pack("<I", {3: 8, 23: 13}.get(usage, usage))    # RFC 4757 with its errata (9 stays 9)


def krb_encrypt(etype, key, usage, plain, confounder):
    if etype == RC4_HMAC:
        conf = confounder[:8]
        ki = hmac_md5(key, _usage_rc4(usage))
        chk = hmac_md5(ki, conf + plain)
        return chk + rc4(hmac_md5(ki, chk), conf + plain)
    u = struct.pack(">I", usage)
    data = confounder[:16] + plain
    mac = hmac.new(_dk(key, u + b"\x55"), data, hashlib.sha1).digest()[:12]
    return aes_cts_encrypt(_dk(key, u + b"\xaa"), data) + mac


def krb_decrypt(etype, key, usage, data):
    """-> plaintext, or None when the key is wrong."""
    if etype == RC4_HMAC:
        if len(data) < 24:
            return None
        ki = hmac_md5(key, _usage_rc4(usage))
        plain = rc4(hmac_md5(ki, data[:16]), data[16:])
        return plain[8:] if hmac.compare_digest(hmac_md5(ki, plain), data[:16]) else None
    if len(data) < 28:
        return None
    u = struct.pack(">I", usage)
    plain = aes_cts_decrypt(_dk(key, u + b"\xaa"), data[:-12])
    mac = hmac.new(_dk(key, u + b"\x55"), plain, hashlib.sha1).digest()[:12]
    return plain[16:] if hmac.compare_digest(mac, data[-12:]) else None


def hmac_md5_checksum(key, usage, data):
    """RFC 4757 section 4."""
    return hmac_md5(hmac_md5(key, b"signaturekey\x00"), hashlib.md5(struct.pack("<I", usage) + data).digest())  # noqa: S324 - the protocol asks for MD5


def krb_checksum(key, usage, data):
    """hmac-sha1-96-aes, as used in GSS tokens and in the PAC."""
    return hmac.new(_dk(key, struct.pack(">I", usage) + b"\x99"), data, hashlib.sha1).digest()[:12]

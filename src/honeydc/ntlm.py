# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Server side of NTLM (MS-NLMP): CHALLENGE, AUTHENTICATE parsing, session keys, signing and sealing, SPNEGO."""
import hashlib
import hmac
import os
import struct
import time

from . import ber, crypto

SIGNATURE = b"NTLMSSP\x00"
# UNICODE|REQUEST_TARGET|NTLM|ALWAYS_SIGN|TARGET_TYPE_DOMAIN|EXTENDED_SESSIONSECURITY|TARGET_INFO|VERSION|128|56
BASE_FLAGS = 0x1 | 0x4 | 0x200 | 0x8000 | 0x10000 | 0x80000 | 0x800000 | 0x2000000 | 0x20000000 | 0x80000000
SIGN, SEAL, KEY_EXCH = 0x10, 0x20, 0x40000000
VERSION = bytes([10, 0]) + struct.pack("<H", 20348) + b"\x00\x00\x00\x0f"            # Windows Server 2022
OID_SPNEGO = bytes.fromhex("06062b0601050502")
OID_NTLM = bytes.fromhex("060a2b06010401823702020a")
OID_KRB5 = bytes.fromhex("06092a864886f712010202")


def filetime(t=None):
    return int(((time.time() if t is None else t) + 11644473600) * 10_000_000)


def find(buf):
    """Locate an NTLMSSP message inside a raw, SPNEGO or CredSSP buffer."""
    i = buf.find(SIGNATURE)
    return None if i < 0 else buf[i:]


def msg_type(msg):
    return struct.unpack_from("<I", msg, 8)[0] if msg and len(msg) >= 12 else None


def client_flags(msg):
    return struct.unpack_from("<I", msg, 12)[0] if msg and len(msg) >= 16 else 0


def challenge(world, flags=0):
    """-> (CHALLENGE message, server challenge)."""
    srv = os.urandom(8)
    u = lambda s: s.encode("utf-16le")
    av = b""
    for aid, val in ((2, u(world.netbios)), (1, u(world.host)), (4, u(world.dns)), (3, u(world.fqdn)),
                     (5, u(world.dns)), (7, struct.pack("<Q", filetime()))):
        av += struct.pack("<HH", aid, len(val)) + val
    av += bytes(4)
    target = u(world.netbios)
    msg = (SIGNATURE + struct.pack("<I", 2) + struct.pack("<HHI", len(target), len(target), 56) +
           struct.pack("<I", BASE_FLAGS | (flags & (SIGN | SEAL | KEY_EXCH))) + srv + bytes(8) +
           struct.pack("<HHI", len(av), len(av), 56 + len(target)) + VERSION + target + av)
    return msg, srv


def _field(msg, at):
    ln, _, off = struct.unpack_from("<HHI", msg, at)
    if off + ln > len(msg):
        raise ValueError("field outside message")
    return msg[off:off + ln]


class Auth3:
    """A parsed AUTHENTICATE message."""

    def __init__(self, msg, server_challenge):
        if len(msg) < 64 or msg_type(msg) != 3:
            raise ValueError("not an NTLM AUTHENTICATE")
        self.challenge = server_challenge
        self.lm, self.nt = _field(msg, 12), _field(msg, 20)
        self.flags = struct.unpack_from("<I", msg, 60)[0]
        dec = (lambda b: b.decode("utf-16le", "replace")) if self.flags & 1 else (lambda b: b.decode("latin-1"))
        self.domain, self.user, self.workstation = dec(_field(msg, 28)), dec(_field(msg, 36)), dec(_field(msg, 44))
        self.enc_key = _field(msg, 52)
        self.anonymous = not self.user and len(self.nt) == 0

    def info(self):
        out = {"user": self.user, "domain": self.domain, "workstation": self.workstation, "anonymous": self.anonymous}
        ch = self.challenge.hex()
        if len(self.nt) > 24:
            out["ntlm_version"] = "NTLMv2"
            out["hashcat"] = "%s::%s:%s:%s:%s" % (self.user, self.domain, ch, self.nt[:16].hex(), self.nt[16:].hex())
        elif len(self.nt) == 24:
            out["ntlm_version"] = "NTLMv1"
            out["hashcat"] = "%s::%s:%s:%s:%s" % (self.user, self.domain, self.lm.hex(), self.nt.hex(), ch)
        return out

    def verify(self, nt_hash):
        """Exported session key when the NTLMv2 response was made with this password hash, else None."""
        if len(self.nt) <= 24:
            return None
        key = crypto.hmac_md5(nt_hash, (self.user.upper() + self.domain).encode("utf-16le"))
        proof = crypto.hmac_md5(key, self.challenge + self.nt[16:])
        if not hmac.compare_digest(proof, self.nt[:16]):
            return None
        base = crypto.hmac_md5(key, proof)
        if self.flags & KEY_EXCH and len(self.enc_key) == 16:
            return crypto.rc4(base, self.enc_key)
        return base


class Sealer:
    """NTLM message security with extended session security (MS-NLMP 3.4)."""

    def __init__(self, session_key, flags):
        self.key_exch = bool(flags & KEY_EXCH)
        n = 16 if flags & 0x20000000 else 7 if flags & 0x80000000 else 5
        # codeql[py/weak-sensitive-data-hashing] - NTLM is defined with MD5 (MS-NLMP 3.4.5)
        k = lambda src, text: hashlib.md5(src + text + b"\x00").digest()  # noqa: S324 - the protocol asks for MD5
        c2s, s2c = b"session key to client-to-server ", b"session key to server-to-client "
        self.sign_out = k(session_key, s2c + b"signing key magic constant")
        self.sign_in = k(session_key, c2s + b"signing key magic constant")
        self.seal_out = k(session_key[:n], s2c + b"sealing key magic constant")
        self.seal_in = k(session_key[:n], c2s + b"sealing key magic constant")
        self.seq_out = self.seq_in = 0
        self._reset()

    def _reset(self):
        self.out, self.inp = crypto.RC4(self.seal_out), crypto.RC4(self.seal_in)

    def mech_mic(self, mechs):
        """Answer to a client's SPNEGO mechListMIC. It uses sequence number 0 on both sides; afterwards the RC4
        streams start again (MS-SPNG 3.3.5.1) while the numbers go on."""
        out = self.sign(mechs)
        self.seq_in = 1
        self._reset()
        return out

    def _mac(self, key, seq, data, stream):
        n = struct.pack("<I", seq)
        chk = crypto.hmac_md5(key, n + data)[:8]
        return b"\x01\x00\x00\x00" + (stream.update(chk) if self.key_exch else chk) + n

    def sign(self, data):
        self.seq_out += 1
        return self._mac(self.sign_out, self.seq_out - 1, data, self.out)

    def seal(self, data):
        ct = self.out.update(data)
        return self.sign(data) + ct

    def unseal(self, blob):
        data = self.inp.update(blob[16:])
        return data if self._check(data, blob[:16]) else None

    def verify(self, blob):
        return blob[16:] if self._check(blob[16:], blob[:16]) else None

    def _check(self, data, sig):
        self.seq_in += 1
        return hmac.compare_digest(self._mac(self.sign_in, self.seq_in - 1, data, self.inp), sig)


# ------------------------------------------------------------------------------------------- SPNEGO

def spnego_resp(state, token=None, mech=None, mic=None):
    """NegTokenResp: state 0 accept-completed, 1 accept-incomplete, 2 reject, 3 request-mic."""
    body = ber.enc(0xA0, ber.enc(0x0A, bytes([state])))
    if mech:
        body += ber.enc(0xA1, mech)
    if token:
        body += ber.enc(0xA2, ber.octets(token))
    if mic:
        body += ber.enc(0xA3, ber.octets(mic))
    return ber.enc(0xA1, ber.seq(body))


class Spnego:
    """What a client security buffer holds: kind ('ntlm', 'krb5', None), token, mech list and its checksum."""

    def __init__(self, blob):
        self.wrapped, self.token, self.mechs, self.mic, self.mech = False, None, b"", None, None
        try:
            self._parse(blob)
        except (ValueError, IndexError):
            pass
        t = self.token if self.wrapped else blob
        self.token = t
        if t and t.startswith(SIGNATURE):
            self.kind = "ntlm"
        elif t and (t[:1] == b"\x6e" or OID_KRB5 in t[:20]):
            self.kind = "krb5"
        else:
            self.kind = None

    def _parse(self, blob):
        if not blob or blob[0] not in (0x60, 0xA0, 0xA1):
            return
        tag, body, _ = ber.dec(blob)
        if tag == 0x60:
            items = ber.children(body)
            if ber.enc(*items[0]) != OID_SPNEGO:
                return
            tag, body = items[1]
        self.wrapped = True
        for t, v in ber.children(ber.dec(body)[1]):
            if tag == 0xA0 and t == 0xA0:
                self.mechs = v                                     # the SEQUENCE OF, signed by mechListMIC
                first = ber.children(ber.dec(v)[1])
                self.mech = ber.enc(*first[0]) if first else None
            elif t == 0xA2:
                self.token = ber.dec(v)[1]
            elif t == 0xA3 and v[:1] == b"\x04":
                self.mic = ber.dec(v)[1]

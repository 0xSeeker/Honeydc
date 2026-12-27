#!/usr/bin/env python3
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Sends random and malformed input to every port for a while, then checks that each still answers. ci/check_log.py
looks at the log afterwards: a parser bug shows there as an "error" event. Standard library only.
   ci/fuzz.py <host> [--seconds 45] [--seed N]"""
import argparse
import base64
import random
import socket
import ssl
import struct
import sys
import threading
import time

TCP, UDP, TLS = (53, 80, 88, 389, 464, 636, 3268, 3269, 3389, 5985, 9389), (53, 88, 389, 464), (636, 3269)


def client_tls():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    return ctx


tls = client_tls()


def der(tag, *items):
    body = b"".join(items)
    n = len(body)
    return bytes([tag]) + (bytes([n]) if n < 128 else b"\x82" + struct.pack(">H", n)) + body


num = lambda v: der(2, bytes([v & 0x7F]))
SEARCH = der(0x30, num(1), der(0x63, der(4), der(10, b"\2"), der(10, b"\0"), num(0), num(0), der(1, b"\0"),
                               der(0x87, b"objectClass"), der(0x30, der(4, b"cn"))))
BIND = der(0x30, num(2), der(0x60, num(3), der(4, b"a@b"), der(0x80, b"x")))
SASL = der(0x30, num(3), der(0x60, num(3), der(4), der(0xA3, der(4, b"GSS-SPNEGO"), der(4, b"NTLMSSP\0\1\0\0\0" + bytes(28)))))
KRB = der(0x6A, der(0x30, der(0xA1, num(5)), der(0xA2, num(10)), der(0xA4, der(
    0x30, der(0xA0, der(3, bytes(5))), der(0xA1, der(0x30, der(0xA0, num(1)), der(0xA1, der(0x30, der(0x1B, b"admin"))))),
    der(0xA2, der(0x1B, b"X")), der(0xA7, num(1)), der(0xA8, der(0x30, num(23)))))))
DNS = struct.pack(">HHHHHH", 7, 256, 1, 0, 0, 0) + b"\5_ldap\4_tcp\1x\0" + struct.pack(">HH", 33, 1)
X224 = b"\3\0\0\x13\x0e\xe0\0\0\0\0\0\1\0\x08\0\x0b\0\0\0"
HTTP = b"GET / HTTP/1.1\r\nHost: x\r\nContent-Length: 3\r\n\r\nabc"
KPW = struct.pack(">HHH", 6 + 2 * len(KRB), 1, len(KRB)) + KRB + KRB
WSMAN = [b"POST /wsman HTTP/1.1\r\nHost: x\r\nAuthorization: Negotiate " + base64.b64encode(m) + b"\r\nContent-Length: 0\r\n\r\n" for m in (
    b"NTLMSSP\0\1\0\0\0" + bytes(28), b"NTLMSSP\0\3\0\0\0" + bytes(80), der(0x60, der(6, bytes.fromhex("2a864886f712010202")), KRB))]
NMF = b"\0\1\0\1\2\2\x3dnet.tcp://dc:9389/ActiveDirectoryWebServices/Windows/Resource\3\x08\x09\x15application/negotiate"
ADWS = [NMF + struct.pack(">BBBH", 0x16, 1, 0, len(m)) + m for m in (b"NTLMSSP\0\1\0\0\0" + bytes(28), der(0x60, der(6, bytes.fromhex(
    "2a864886f712010202")), KRB))]
SAMPLES = {9389: ADWS, 464: [struct.pack(">I", len(KPW)) + KPW], 5985: WSMAN + [HTTP], 53: [struct.pack(">H", len(DNS)) + DNS], 80: [HTTP], 88: [struct.pack(">I", len(KRB)) + KRB], 3389: [X224]}
LDAP = [SEARCH, BIND, SASL, SEARCH + BIND + SASL]


def damage(rnd, data):
    b = bytearray(data)
    for _ in range(rnd.choice((0, 1, 1, 2, 5))):
        how, i = rnd.randrange(5), rnd.randrange(len(b)) if b else 0
        if how == 0 and b:
            b[i] = rnd.randrange(256)
        elif how == 1:
            del b[i:i + rnd.randint(1, 8)]
        elif how == 2:
            b[i:i] = rnd.randbytes(rnd.randint(1, 20))
        elif how == 3 and b:
            b[i] ^= 1 << rnd.randrange(8)
        else:
            b += b[i:i + 200]
    return bytes(b)


def worker(host, rnd, end, stats):
    while time.time() < end:
        port = rnd.choice(TCP)
        data = rnd.randbytes(rnd.randint(1, 3000)) if rnd.random() < 0.2 else damage(rnd, rnd.choice(SAMPLES.get(port, LDAP)))
        try:
            if port in UDP and rnd.random() < 0.3:
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                    s.sendto(data[2:] if port == 53 else data[4:] if port == 88 else data, (host, port))
                stats[1] += 1
                continue
            with socket.create_connection((host, port), timeout=3) as s:
                if port in TLS and rnd.random() < 0.7:
                    s = tls.wrap_socket(s)
                s.settimeout(rnd.choice((0.05, 0.3)))
                s.sendall(data)
                if rnd.random() < 0.2:                                          # vanish without a word
                    s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                else:
                    s.recv(65536)
                s.close()
            stats[0] += 1
        except OSError:
            stats[0] += 1


def alive(host):
    for port in TCP:
        sample = SAMPLES.get(port, LDAP)[0]
        try:
            with socket.create_connection((host, port), timeout=10) as s:
                s = tls.wrap_socket(s) if port in TLS else s
                s.sendall(sample)
                got = part = s.recv(100)
                while part and len(got) <= 4:                                   # .NET framing starts with a single byte
                    part = s.recv(100)
                    got += part
                ok = len(got) > 4
                s.close()
        except OSError as e:
            ok = False
            print("     ", e)
        yield port, ok


p = argparse.ArgumentParser()
p.add_argument("host")
p.add_argument("--seconds", type=float, default=45)
p.add_argument("--seed", type=int, default=int(time.time()))
a = p.parse_args()
print("seed", a.seed)
stats, end = [[0, 0] for _ in range(12)], time.time() + a.seconds
threads = [threading.Thread(target=worker, args=(a.host, random.Random(a.seed + i), end, s)) for i, s in enumerate(stats)]
for t in threads:
    t.start()
for t in threads:
    t.join()
tcp, udp = (sum(s[i] for s in stats) for i in (0, 1))
print("%d connections, %d datagrams" % (tcp, udp))
time.sleep(1)
bad = tcp < 100
for port, ok in alive(a.host):
    print("%s  port %d answers afterwards" % ("ok  " if ok else "FAIL", port))
    bad |= not ok
sys.exit(bad)

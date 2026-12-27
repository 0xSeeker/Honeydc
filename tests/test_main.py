# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Configuration, start-up as a program, limits, log rotation and the webhook. Standard library only."""
import http.server
import json
import os
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest

from honeydc import config, events

from .helpers import Running, recv_all


def env(**kw):
    return {"HDC_DATA_DIR": tempfile.mkdtemp(prefix="hdc-test-"), "HDC_STDOUT": "0", **kw}


class Config(unittest.TestCase):
    def test_defaults(self):
        ctx, ports, warnings = config.build(env())
        self.assertEqual([p[0] for p in ports], ["dns", "http", "kerberos", "ldap", "kpasswd", "ldaps", "gc", "gcs", "rdp", "winrm", "adws"])
        self.assertIn("HDC_PUBLIC_IP", warnings[0])
        self.assertEqual(len(ctx.world.tokens), 8)

    def test_domain_and_name(self):
        ctx, _, warnings = config.build(env(HDC_DOMAIN="Corp.Example", HDC_HOSTNAME="HQ-DC1", HDC_PUBLIC_IP="192.0.2.1"))
        self.assertEqual((ctx.world.dns, ctx.world.host, warnings), ("corp.example", "HQ-DC1", []))

    def test_mistakes_are_explained(self):
        for k, v in (("HDC_DOMAIN", "nodots"), ("HDC_HOSTNAME", "a name"), ("HDC_PUBLIC_IP", "example"), ("HDC_PORTS", "smb:445"),
                     ("HDC_PORTS", "ldap:x"), ("HDC_MAX_CONNECTIONS", "many"), ("HDC_IDLE_TIMEOUT", "0")):
            with self.assertRaises(ValueError) as e:
                config.build(env(**{k: v}))
            self.assertIn(k, str(e.exception))


class Program(unittest.TestCase):
    def run_it(self, e, port):
        p = subprocess.Popen([sys.executable, "-m", "honeydc"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                             env={**os.environ, **e, "HDC_STDOUT": "1", "HDC_LISTEN": "127.0.0.1",
                                  "HDC_PORTS": "ldap:%d=389" % port})
        self.addCleanup(p.stdout.close)
        self.addCleanup(p.stderr.close)
        self.addCleanup(p.wait)
        self.addCleanup(p.kill)
        return p

    def test_start_stop_and_same_company_after_restart(self):
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        e, seen = env(), []
        for _ in range(2):
            p = self.run_it(e, port)
            rec = json.loads(p.stdout.readline())
            seen.append((rec["event"], rec["domain"], rec["hostname"], rec["honeytokens"]))
            with socket.create_connection(("127.0.0.1", port), timeout=5):
                self.assertEqual(json.loads(p.stdout.readline())["dest_port"], 389)
            p.send_signal(signal.SIGTERM)
            self.assertEqual(p.wait(10), 0)
        self.assertEqual(seen[0], seen[1])
        self.assertEqual(os.stat(os.path.join(e["HDC_DATA_DIR"], "state.json")).st_mode & 0o777, 0o600)

    def test_port_in_use_is_one_clear_line(self):
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            s.listen()
            p = self.run_it(env(), s.getsockname()[1])
            self.assertEqual(p.wait(20), 1)
            self.assertRegex(p.stderr.read(), r"^honeydc: cannot listen on port \d+ \(ldap\): .+\n$")


class Limits(unittest.TestCase):
    def test_connections_per_source(self):
        r = Running(("ldap",), HDC_MAX_PER_SOURCE="3")
        self.addCleanup(r.stop)
        held = [r.sock("ldap") for _ in range(3)]
        time.sleep(0.2)
        with r.sock("ldap", 2) as s:
            self.assertEqual(recv_all(s), b"")                                   # closed at once
        for s in held:
            s.close()
        time.sleep(0.2)
        with r.sock("ldap", 0.5) as s, self.assertRaises(TimeoutError):
            s.recv(1)                                                            # served again: silent and open

    def test_idle_connections_end(self):
        r = Running(("ldap", "dns"), HDC_IDLE_TIMEOUT="1")
        self.addCleanup(r.stop)
        for p in ("ldap", "dns"):
            with r.sock(p) as s:
                self.assertEqual(recv_all(s), b"")


class Log(unittest.TestCase):
    def test_rotation(self):
        path = os.path.join(tempfile.mkdtemp(), "l.json")
        log = events.Logger(path, stdout=False, max_bytes=2000, backups=2)
        for i in range(60):
            log.emit("x", n=i)
        self.assertEqual(sorted(os.listdir(os.path.dirname(path))), ["l.json", "l.json.1", "l.json.2"])
        with open(path, encoding="utf-8") as f:
            self.assertEqual(json.loads(f.readlines()[-1])["n"], 59)
        self.assertLessEqual(os.path.getsize(path), 2000)

    def test_nothing_an_intruder_sends_can_break_a_line_or_a_terminal(self):
        path = os.path.join(tempfile.mkdtemp(), "l.json")
        events.Logger(path, stdout=False).emit("x", user="a\x1b[2J\x85\u2028\n{}\x9b")
        with open(path, "rb") as f:
            raw = f.read()
        self.assertTrue(raw.isascii() and raw.count(b"\n") == 1 and b"\x1b" not in raw)

    def test_webhook_gets_only_what_matters(self):
        got = []

        class H(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                got.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
                self.send_response(204)
                self.end_headers()

            def log_message(self, *a):
                pass

        srv = http.server.HTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        log = events.Logger(None, webhook="http://127.0.0.1:%d/" % srv.server_port, stdout=False)
        log.emit("connect")
        log.emit("attack.port-scan")
        log.emit("honeytoken.used")
        for _ in range(50):
            if len(got) == 2:
                break
            time.sleep(0.05)
        self.assertEqual([g["event"] for g in got], ["attack.port-scan", "honeytoken.used"])

    def test_a_broken_detector_does_not_stop_logging(self):
        log = events.Logger(None, stdout=False, listener=lambda *a: 1 / 0)
        self.assertEqual(log.emit("connect")["event"], "connect")

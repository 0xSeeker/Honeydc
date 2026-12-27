# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""The default web page. Standard library only."""
import base64
import http.client
import unittest

from .helpers import Running, recv_all


class HTTP(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = Running(("http",))

    @classmethod
    def tearDownClass(cls):
        cls.r.stop()

    def ask(self, *requests):
        c = http.client.HTTPConnection("127.0.0.1", self.r.ports["http"], timeout=5)
        out = []
        for method, path, kw in requests:                                             # all on one connection
            c.request(method, path, **kw)
            res = c.getresponse()
            out.append((res.status, dict(res.getheaders()), res.read()))
        c.close()
        return out

    def test_default_site(self):
        page, picture, missing, head, options, put = self.ask(
            ("GET", "/", {}), ("GET", "/iisstart.png", {}), ("GET", "/admin?x=1", {}), ("HEAD", "/", {}), ("OPTIONS", "/", {}),
            ("PUT", "/shell.aspx", {"body": b"x"}))
        self.assertEqual((page[0], page[1]["Server"]), (200, "Microsoft-IIS/10.0"))
        self.assertIn(b"<title>IIS Windows Server</title>", page[2])
        self.assertTrue(picture[2].startswith(b"\x89PNG"))
        self.assertEqual([missing[0], head[0], head[2], options[0], put[0]], [404, 200, b"", 200, 405])
        self.assertEqual(head[1]["Content-Length"], str(len(page[2])))
        self.assertIn("/admin?x=1", [e.get("path") for e in self.r.events("http.request")])

    def test_stolen_credentials_are_noticed_here_too(self):
        t = self.r.token("ldap")
        auth = {"Authorization": "Basic " + base64.b64encode(("%s:%s" % (t.user, t.password)).encode()).decode()}
        self.assertEqual(self.ask(("GET", "/", {"headers": auth}))[0][0], 200)
        self.assertEqual(self.r.events("honeytoken.used")[0]["service"], "http basic")
        self.assertEqual(self.ask(("GET", "/", {"headers": {"Authorization": "Basic %%%"}}))[0][0], 200)

    def test_malformed(self):
        for bad in (b"GET / HTTP/1.1\r\n\r\n", b"nonsense\r\n\r\n", b"A" * 20000, b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: -1\r\n\r\n",
                    b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 99999999\r\n\r\n",
                    b"POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"):
            with self.r.sock("http") as s:
                s.sendall(bad)
                self.assertTrue(recv_all(s).startswith(b"HTTP/1.1 400 "), bad[:40])
        self.assertEqual(self.r.events("error", wait=0.2), [])

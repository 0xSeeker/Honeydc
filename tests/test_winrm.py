# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""WinRM through pypsrp, the library NetExec uses, plus what it does not send."""
import socket
import unittest

from pypsrp.client import Client
from pypsrp.exceptions import AuthenticationError, WinRMError, WSManFaultError

from honeydc import console, winrm_proto

from .helpers import Running


class WinRM(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = Running(("winrm",))
        cls.w = cls.r.world

    @classmethod
    def tearDownClass(cls):
        cls.r.stop()

    def client(self, user, password):
        return Client("127.0.0.1", port=self.r.ports["winrm"], auth="ntlm", ssl=False, username="%s\\%s" % (self.w.netbios, user),
                      password=password, connection_timeout=5, reconnection_retries=0)

    def raw(self, text):
        with socket.create_connection(("127.0.0.1", self.r.ports["winrm"]), 5) as s:
            s.sendall(text.replace("\n", "\r\n").encode())
            s.settimeout(3)
            out = b""
            while b"\r\n\r\n" not in out:
                part = s.recv(65536)
                if not part:
                    break
                out += part
            return out.decode()

    def test_commands_of_an_administrator(self):
        t = self.r.token("ldap")
        c = self.client(t.user, t.password)
        out, err, code = c.execute_cmd("whoami")
        self.assertEqual((out, err, code), ("%s\\%s\r\n" % (self.w.netbios.lower(), t.user.lower()), "", 0))
        out, _, _ = c.execute_cmd('net group "Domain Admins" /domain')
        self.assertIn(t.user, out)
        _, err, code = c.execute_cmd("powershell -enc AAAA")
        self.assertIn("blocked by group policy", err)
        self.assertEqual(code, 1)
        used = [e for e in self.r.events("honeytoken.used") if e["service"] == "winrm"]
        self.assertTrue(used[0]["password_match"])
        self.assertEqual(self.r.events("attack.remote-command")[0]["technique"], "T1021.006")
        self.assertIn("powershell -enc AAAA", [e["command"] for e in self.r.events("winrm.command")])

    def test_powershell_session_fails_on_the_server_side(self):
        t = self.r.token("ldap")
        with self.assertRaises(WinRMError) as e:
            self.client(t.user, t.password).execute_ps("hostname")
        self.assertIn("host process", str(e.exception))

    def test_ordinary_user_is_logged_on_but_denied(self):
        user = next(u for u in self.w.users.values() if u.enabled and not u.token and u.active and not u.admin)
        self.r.ctx.auth.change("127.0.0.1", user, "Obelix-2031")
        with self.assertRaises(WSManFaultError) as e:
            self.client(user.sam, "Obelix-2031").execute_cmd("whoami")
        self.assertEqual(e.exception.code, 5)

    def test_wrong_password(self):
        with self.assertRaises(AuthenticationError):
            self.client(self.r.token("ldap").user, "wrong").execute_cmd("whoami")

    def test_looks_like_windows_from_outside(self):
        out = self.raw("POST /wsman HTTP/1.1\nHost: x\nContent-Length: 0\n\n")
        self.assertTrue(out.startswith("HTTP/1.1 401 "))
        self.assertIn("WWW-Authenticate: Negotiate\r\n", out)
        self.assertIn("Server: Microsoft-HTTPAPI/2.0\r\n", out)
        self.assertIn("404", self.raw("GET / HTTP/1.1\nHost: x\n\n"))
        out = self.raw("POST /wsman HTTP/1.1\nHost: x\nWSMANIDENTIFY: unauthenticated\nContent-Length: 0\n\n")
        self.assertTrue(out.startswith("HTTP/1.1 200 "))
        for bad in ("Negotiate !!!", "Negotiate TlRMTVNTUAADAAAA", "Basic YTpi", "Kerberos YIIB", "Negotiate"):
            self.assertIn("401", self.raw("POST /wsman HTTP/1.1\nHost: x\nAuthorization: %s\nContent-Length: 0\n\n" % bad))
        self.assertEqual(self.r.events("error", wait=0.3), [])

    def test_no_document_type(self):
        for bad in (b"<!DOCTYPE a><a/>", "<!DOCTYPE a><a/>".encode("utf-16"), b"<a>", b"\xff\xff"):
            with self.assertRaises(ValueError):
                winrm_proto.parse(bad)


class Console(unittest.TestCase):
    def test_answers(self):
        r = Running(())
        self.addCleanup(r.stop)
        w, me = r.world, r.world.users["administrator"]
        run = lambda line: console.run(w, me, line, "192.0.2.10")
        self.assertEqual(run("cmd.exe /c hostname")[0], w.host + "\r\n")
        self.assertEqual(run('cmd /c "whoami /priv"')[2], 0)
        self.assertIn(w.sid, run("whoami /all")[0])
        self.assertIn("192.0.2.10", run("ipconfig /all")[0])
        self.assertIn("Administrator", run("net user")[0])
        self.assertIn("could not be found", run("net user nobody.here")[1])
        self.assertIn("denied", run("net user evil P@ss /add")[1])
        self.assertIn(w.company, run("systeminfo")[0])
        self.assertIn("not recognized", run("ls")[1])
        for line in ("", '"', "cmd", "cmd /c", "net", "echo", "dir c:\\", "type x", 'net group "', "C:\\x\\y.exe"):
            self.assertEqual(len(run(line)), 3, line)


if __name__ == "__main__":
    unittest.main()

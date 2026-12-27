# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""The half that Samba plays: the company it is given, what SYSVOL holds, and what HoneyDC makes of Samba's log."""
import base64
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
import xml.etree.ElementTree as ET

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from honeydc import config, samba_export, samba_log, sysvol

from .helpers import Running

ME, YOU = "ipv4:192.0.2.10", "ipv4:198.51.100.7"


def env(**kw):
    return {"HDC_DATA_DIR": tempfile.mkdtemp(prefix="hdc-test-"), "HDC_STDOUT": "0", **kw}


class Export(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.env = env()
        cls.w = samba_export.load(cls.env)
        cls.out = samba_export.export(cls.w)

    def run_module(self, *args, **more):
        return subprocess.run([sys.executable, "-m", "honeydc.samba_export", *args], env={**os.environ, **self.env, **more}, capture_output=True,
                              text=True, check=True).stdout

    def test_file_is_private_and_the_decoys_own(self):
        path = os.path.join(tempfile.mkdtemp(), "world", "world.json")
        self.assertEqual(self.run_module(path), "written: %s\n" % path)
        self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)
        with open(path, encoding="utf-8") as f:
            given = json.load(f)
        w = config.build(self.env)[0].world                                 # the decoy starts afterwards, on the same folder
        self.assertEqual((given["sid"], given["host"], given["machine_password"]), (w.sid, w.host, w.machine_password))
        self.assertEqual({u["sam"]: u["rid"] for u in given["users"]}, {u.sam: u.rid for u in w.users.values()})
        self.assertEqual({u["sam"]: u["password"] for u in given["users"] if u["password"]}, {t.user: t.password for t in w.tokens.values()})

    def test_names_for_dotenv(self):
        self.assertEqual(self.run_module("--names"), "HDC_DOMAIN=%s\nHDC_HOSTNAME=%s\n" % (self.w.dns, self.w.host))
        self.assertEqual(self.run_module("--names", HDC_DOMAIN="a.b", HDC_HOSTNAME="X1"), "HDC_DOMAIN=a.b\nHDC_HOSTNAME=X1\n")

    def test_each_half_leaks_its_own_password(self):
        text, t = json.dumps({k: v for k, v in self.out.items() if k != "users"}), self.w.tokens
        self.assertNotIn(t["ldap"].password, text)
        desc = {u["sam"]: u["attrs"].get("description", "") for u in self.out["users"]}
        self.assertIn(t["samr"].password, desc[t["samr"].user])
        self.assertNotIn(t["ldap"].password, desc[t["ldap"].user])
        self.assertIn(t["share"].password, self.out["share_remark"])
        self.assertNotIn(t["samr"].password, self.w.find(t["samr"].user).desc)


class Sysvol(unittest.TestCase):
    def setUp(self):
        self.w = samba_export.load(env())
        self.files = {p: d for p, d, _ in sysvol.files(self.w)}

    def test_policy_password_opens_with_the_published_key(self):
        path = next(p for p in self.files if p.endswith("ScheduledTasks.xml"))
        prop = ET.fromstring(self.files[path]).find("Task/Properties")
        raw = base64.b64decode(prop.get("cpassword") + "=" * (-len(prop.get("cpassword")) % 4))
        d = Cipher(algorithms.AES(sysvol.GPP_KEY), modes.CBC(bytes(16))).decryptor()
        plain = d.update(raw) + d.finalize()
        t = self.w.tokens["gpp"]
        self.assertEqual(plain[:-plain[-1]].decode("utf-16-le"), t.password)
        self.assertEqual(prop.get("runAs"), "%s\\%s" % (self.w.netbios, t.user))

    def test_every_policy_of_the_directory_has_its_folder(self):
        for g in self.w.gpos:
            self.assertIn(b"Version=%d\r\n" % g.version, self.files["Policies/%s/GPT.INI" % g.guid])
        self.assertEqual(sum(p.endswith("Registry.pol") for p in self.files), 4)
        self.assertIn(self.w.tokens["script"].password.encode(), self.files["scripts/map_drives.bat"])


class Log(unittest.TestCase):
    def setUp(self):
        self.d = Running(())
        self.now = 1000.0
        self.feed = samba_log.Feed(self.d.ctx, clock=lambda: self.now)
        self.t = self.d.world.tokens

    def tearDown(self):
        self.d.stop()

    def logon(self, name, status="NT_STATUS_OK", **kw):
        self.feed.line("  " + json.dumps({"timestamp": "x", "type": "Authentication", "Authentication": {
            "status": status, "localAddress": ME + ":445", "remoteAddress": YOU + ":5000", "clientAccount": name, **kw}}))

    def names(self):
        return [e["event"] for e in self.d.events(wait=0.1)]

    def test_connection_and_logons(self):
        self.feed.line("HDC-SMB %s:5000|%s:445" % (YOU, ME))
        self.logon(self.t["gpp"].user)
        self.logon("nobody", "NT_STATUS_NO_SUCH_USER")
        self.logon(self.t["samr"].user, "NT_STATUS_WRONG_PASSWORD")
        self.logon("")
        c, = self.d.events("connect")
        self.assertEqual((c["src_ip"], c["dest_ip"], c["dest_port"], c["protocol"]), ("198.51.100.7", "192.0.2.10", 445, "smb"))
        self.assertEqual([(e["leaked_via"], e["password_match"]) for e in self.d.events("honeytoken.used")], [("gpp", True), ("samr", False)])
        self.assertEqual([e["status"] for e in self.d.events("auth.result")], ["ok", "unknown-user", "bad-password"])

    def test_kerberos_logon(self):
        r = {"timestamp": "x", "type": "Authorization", "Authorization": {"localAddress": ME + ":445", "remoteAddress": YOU + ":5000",
             "serviceDescription": "SMB2", "authType": "krb5", "account": self.t["script"].user}}
        self.feed.line(json.dumps(r))
        r["Authorization"]["authType"] = "ntlmssp"                          # already seen as an Authentication
        self.feed.line(json.dumps(r))
        e, = self.d.events("honeytoken.used")
        self.assertEqual((e["leaked_via"], e["service"]), ("script", "smb-kerberos"))

    def test_rpc_calls_are_named_and_not_repeated(self):
        for _ in range(3):
            for interface, op in (("samr", 13), ("samr", 48), ("srvsvc", 15), ("drsuapi", 3), ("svcctl", 12), ("lsarpc", 57), ("samr", 99)):
                self.feed.line("HDC-RPC %s:5001|someone|%s|%d" % (YOU, interface, op))
        self.assertEqual([e["call"] for e in self.d.events("rpc.call")],
                         ["EnumDomainUsers", "QueryDisplayInfo2", "NetShareEnumAll", "DsGetNCChanges", "CreateServiceW", "LookupSids2", 99])
        self.assertEqual([e["location"] for e in self.d.events("honeytoken.served")], ["samr", "share"])
        got = {e["event"]: e["technique"] for e in self.d.events() if e["event"].startswith("attack.")}
        self.assertEqual(got["attack.dcsync"], "T1003.006")
        self.assertLessEqual({"attack.user-listing", "attack.share-listing", "attack.remote-service", "attack.sid-lookup"}, set(got))

    def test_zerologon(self):
        for _ in range(25):
            self.feed.line("HDC-RPC %s:5001|ANONYMOUS LOGON|netlogon|26" % YOU)
        self.assertEqual(self.names().count("attack.zerologon"), 1)

    def test_files(self):
        w = self.d.world
        gpo = next(g for g in w.gpos if g.kind == "gpp").guid
        # full_audit writes the admin shares with _ for $; the feed must turn them back
        for line in ("me|IPC_|connect|ok|IPC_", "me|C_|connect|fail (Permission denied)|C_",
                     "me|netlogon|openat|ok|r|/var/lib/samba/sysvol/%s/scripts/map_drives.bat" % w.dns,
                     "me|sysvol|openat|ok|r|%s/Policies/%s/%s" % (w.dns, gpo, sysvol.TASK), "me|sysvol|openat|ok|r|%s/Policies" % w.dns):
            self.feed.line("HDC-FILE 198.51.100.7|" + line)
        self.assertEqual([e["location"] for e in self.d.events("honeytoken.served")], ["script", "gpp"])
        self.assertIn("attack.policy-password-read", self.names())
        a, = self.d.events("attack.admin-share")
        self.assertEqual((a["share"], a["granted"]), ("C$", False))

    def test_hostile_lines(self):
        for bad in ("HDC-RPC x", "HDC-RPC a:b|c|d|e", "HDC-SMB ipv4:1:2", '{"timestamp": 1, "type": "Authentication", "Authentication": 5}',
                    '{"timestamp": 1}', '{"timestamp"', "HDC-FILE ", '{"timestamp": [' + "[" * 9000):
            with self.assertRaises((ValueError, IndexError), msg=bad[:40]):
                self.feed.line(bad)
        self.feed.line("Copyright Andrew Tridgell")

    def test_flood_is_cut_but_never_a_honeytoken(self):
        for i in range(1000):
            self.feed.line("HDC-SMB %s:%d|%s:445" % (YOU, i, ME))
        self.logon(self.t["gpp"].user)
        names = self.names()
        self.assertLess(names.count("connect"), 301)
        self.assertEqual((names.count("events.suppressed"), names.count("honeytoken.used")), (1, 1))

    def test_follows_the_file_when_samba_replaces_it(self):
        import asyncio
        path = os.path.join(tempfile.mkdtemp(), "samba.log")

        def write(port, mode="a"):
            with open(path, mode, encoding="utf-8") as f:
                f.write("HDC-SMB %s:%d|%s:445\n" % (YOU, port, ME))
        write(1)
        task = asyncio.run_coroutine_threadsafe(samba_log.follow(self.d.ctx, path, 0.02), self.d.loop)
        time.sleep(0.2)
        write(2)
        time.sleep(0.2)
        os.replace(path, path + ".old")
        write(3)
        time.sleep(0.3)
        write(4)
        time.sleep(0.2)
        task.cancel()
        self.assertEqual([e["src_port"] for e in self.d.events("connect")], [2, 3, 4])


if __name__ == "__main__":
    unittest.main()

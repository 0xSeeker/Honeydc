# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""AD web services: own small client over the real framing and a real NTLM logon. The lab adds SoaPy, somebody else's."""
import base64
import random
import socket
import struct
import types
import unittest
import uuid

import spnego

from honeydc import adws_proto, nbfx, sids
from honeydc.adws_soap import NS, spaces
from honeydc.directory import filter_text, parse_filter
from honeydc.nbfx import node

from .helpers import Running, recv_all

ADDRESS = "net.tcp://dc:9389/ActiveDirectoryWebServices/Windows/"
CA = NS["ca"]


def preamble(address, version=b"\x00\x01\x00", mode=b"\x01\x02", encoding=b"\x03\x08"):
    return version + mode + b"\x02" + nbfx.number(len(address)) + address.encode() + encoding


class Client:
    def __init__(self, port, user, password, endpoint="Enumeration"):
        self.s = socket.create_connection(("127.0.0.1", port), 5)
        self.s.sendall(preamble(ADDRESS + endpoint) + b"\x09\x15application/negotiate")
        self.refused, self.reader = None, nbfx.Reader()
        if self.exactly(1) != b"\x0a":
            raise ConnectionError("no upgrade")
        self.ctx = spnego.client(user, password, hostname="dc", service="host", protocol="negotiate", options=spnego.NegotiateOptions.use_ntlm)
        token = self.ctx.step()
        while token:
            self.s.sendall(struct.pack(">BBBH", 0x16, 1, 0, len(token)) + token)
            kind, _, _, size = struct.unpack(">BBBH", self.exactly(5))
            answer = self.exactly(size)
            if kind == 0x15:
                self.refused = struct.unpack(">Q", answer)[0]
                return
            token = self.ctx.step(answer) if answer else None
        self.send(b"\x0c")
        if self.read() != b"\x0b":
            raise ConnectionError("no session")

    def exactly(self, n):
        out = b""
        while len(out) < n:
            part = self.s.recv(n - len(out))
            if not part:
                raise EOFError
            out += part
        return out

    def send(self, data, step=30000):
        for i in range(0, len(data), step):
            frame = self.ctx.wrap(data[i:i + step]).data
            self.s.sendall(struct.pack("<I", len(frame)) + frame)

    def read(self):
        return self.ctx.unwrap(self.exactly(struct.unpack("<I", self.exactly(4))[0])).data

    def ask(self, action, *body, headers=(), step=30000):
        """-> root element of the answer."""
        self.id = "urn:uuid:%s" % uuid.uuid4()
        data = nbfx.message(node("s:Envelope", node("s:Header", node("a:Action", action, more={"s:mustUnderstand": "1"}), node("a:MessageID", self.id),
                                                    node("ad:instance", "ldap:389"), *headers), node("s:Body", *body),
                                 xmlns=spaces("s", "a", "ad", "addata", "wsen", "adlq", "da", "xsi", "xsd")))
        self.send(b"\x06" + nbfx.number(len(data)) + data, step)
        got = self.read()
        while True:
            n, i = got[1] & 0x7F, 2
            while got[i - 1] & 0x80:
                n |= (got[i] & 0x7F) << 7 * (i - 1)
                i += 1
            if len(got) >= n + i:
                break
            got += self.read()
        root = self.reader.message(got[i:])
        assert root.findtext("s:Header/a:RelatesTo", None, NS) == self.id
        return root

    def get(self, ref, *body):
        return self.ask(NS["wxf"] + "/Get", *body, headers=[node("ad:objectReferenceProperty", ref)])

    def start(self, flt, base, scope="Subtree", names=()):
        pick = [node("ad:Selection", *(node("ad:SelectionProperty", n) for n in names))] if names else []
        root = self.ask(NS["wsen"] + "/Enumerate", node("wsen:Enumerate", node("wsen:Filter", node("adlq:LdapQuery", node("adlq:Filter", flt), node(
            "adlq:BaseObject", base), node("adlq:Scope", scope))), *pick))
        return root.findtext(".//wsen:EnumerationContext", None, NS) or root

    def pull(self, context, n=100, *more):
        return self.ask(NS["wsen"] + "/Pull", node("wsen:Pull", node("wsen:EnumerationContext", context), node("wsen:MaxElements", str(n)), *more))

    def custom(self, name, *body, **strings):
        group = "TopologyManagement/" if name.startswith(("GetV", "GetADDom", "GetADFor", "Move", "ChangeOpt")) else "AccountManagement/"
        return self.ask(CA + "/" + group + name, node(name + "Request", *body, *(node(k, v) for k, v in strings.items()), xmlns={"": CA}))


def values(e, name):
    return [v.text for v in e.findall("%s/ad:value" % name, NS)]


def problem(root):
    return root.findtext(".//s:Subcode/s:Value", "", NS)


class WebServices(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = Running(("adws",))
        cls.w = cls.r.world
        cls.t = cls.r.token("ldap")

    @classmethod
    def tearDownClass(cls):
        cls.r.stop()

    def client(self, endpoint="Enumeration", user=None, password=None):
        c = Client(self.r.ports["adws"], "%s\\%s" % (self.w.netbios, user or self.t.user), password or self.t.password, endpoint)
        self.addCleanup(c.s.close)
        return c

    def ordinary(self):
        user = next(u for u in self.w.users.values() if u.enabled and not u.token and u.active and not u.admin)
        self.r.ctx.auth.change("127.0.0.1", user, "Obelix-2031")
        return user

    def test_search_in_pages(self):
        c = self.client()
        key = c.start("(objectClass=user)", self.w.base, names=["addata:sAMAccountName", "addata:objectSid", "ad:container-hierarchy-parent"])
        found, answers = [], 0
        while True:
            root = c.pull(key, 100)
            answers += 1
            found += root.findall(".//wsen:Items/*", NS)
            if root.find(".//wsen:EndOfSequence", NS) is not None:
                break
        self.assertGreater(answers, 1)
        self.assertEqual(len(found), len(self.w.users) + len(self.w.computers))
        me = next(e for e in found if values(e, "addata:sAMAccountName") == [self.t.user])
        self.assertEqual(me.tag, "{%s}user" % NS["addata"])
        sid = me.find("addata:objectSid", NS)
        self.assertEqual(sid.get("LdapSyntax"), "SidString")
        self.assertEqual(sid[0].get("{%s}type" % NS["xsi"]), "xsd:base64Binary")
        self.assertEqual(sids.unpack(base64.b64decode(sid[0].text)), self.w.sid_of(self.w.users[self.t.user.lower()]))
        self.assertEqual(len({values(e, "ad:objectReferenceProperty")[0] for e in found}), len(found))
        self.assertEqual(problem(c.pull(key)).split(":")[-1], "InvalidEnumerationContext")

    def test_honeytoken_leaks_and_is_noticed(self):
        c = self.client()
        root = c.pull(c.start("(sAMAccountName=%s)" % self.t.user, self.w.base))
        self.assertTrue(any(self.t.password in v for v in values(root.find(".//addata:user", NS), "addata:description")))
        self.assertEqual(self.r.events("honeytoken.served")[0]["user"], self.t.user)
        self.assertEqual({e["protocol"] for e in self.r.events("ldap.search")}, {"adws"})
        used = self.r.events("honeytoken.used")[0]
        self.assertEqual((used["service"], used["password_match"]), ("adws", True))
        self.assertIn("attack.unsecured-credential-read", {e["event"] for e in self.r.events()})
        with open(self.r.log_path, encoding="utf-8") as f:
            self.assertNotIn(self.t.password, f.read())

    def test_root_dse_and_single_objects(self):
        c = self.client("Resource")
        root = c.get("11111111-1111-1111-1111-111111111111")
        self.assertEqual(root.findtext("s:Header/a:Action", None, NS), NS["wxf"] + "/GetResponse")
        self.assertEqual(values(root.find("s:Body/addata:top", NS), "addata:defaultNamingContext"), [self.w.base])
        dn = self.w.dn(self.w.groups["Domain Admins"])
        group = c.get(dn).find("s:Body/addata:group", NS)
        guid = values(group, "ad:objectReferenceProperty")[0]
        self.assertEqual(values(c.get(guid).find("s:Body/addata:group", NS), "addata:distinguishedName"), [dn])
        ask = node("da:BaseObjectSearchRequest", *(node("da:AttributeType", n) for n in ("addata:cn", "addata:telephoneNumber", "ad:distinguishedName")))
        parts = c.get(guid, ask).findall("s:Body/da:BaseObjectSearchResponse/da:PartialAttribute", NS)
        self.assertEqual([len(p) for p in parts], [1, 0, 1])
        self.assertEqual(values(parts[0], "addata:cn"), ["Domain Admins"])
        gone = c.get("CN=Nobody,CN=Users," + self.w.base)
        self.assertEqual(problem(gone), "wsa2004:DestinationUnreachable")
        self.assertEqual(gone.findtext(".//ad:MatchedDN", None, NS), "CN=Users," + self.w.base)

    def test_range_of_values_and_security_descriptor(self):
        c = self.client()
        pick = node("ad:Selection", node("ad:SelectionProperty", "addata:member", RangeLow="1", RangeHigh="2"),
                    node("ad:SelectionProperty", "addata:nTSecurityDescriptor"))
        root = c.ask(NS["wsen"] + "/Enumerate", node("wsen:Enumerate", node("wsen:Filter", node("adlq:LdapQuery", node(
            "adlq:Filter", "(cn=GG_IT)"))), pick))
        flags = node("ad:controls", node("ad:control", node("ad:controlValue", "MIQAAAADAgEH"), type="1.2.840.113556.1.4.801"))
        e = c.pull(root.findtext(".//wsen:EnumerationContext", None, NS), 5, flags).find(".//addata:group", NS)
        self.assertEqual((e.find("addata:member", NS).get("RangeLow"), len(values(e, "addata:member"))), ("1", 2))
        self.assertEqual(e.find("addata:nTSecurityDescriptor", NS).get("LdapSyntax"), "NTSecurityDescriptor")

    def test_changes_are_pretended_for_administrators_only(self):
        imda, ref = node("da:IdentityManagementOperation"), node("ad:objectReferenceProperty", self.w.dn(self.w.groups["GG_IT"]))
        change = node("da:ModifyRequest", node("da:Change", node("da:AttributeType", "addata:member"), Operation="add"))
        put = lambda c: c.ask(NS["wxf"] + "/Put", change, headers=[imda, ref])
        c = self.client("Resource")
        self.assertEqual(put(c).findtext("s:Header/a:Action", None, NS), NS["wxf"] + "/PutResponse")
        self.assertEqual(problem(c.ask(NS["wxf"] + "/Put", change, headers=[ref])), "a:ActionNotSupported")
        kind = lambda n, v: node("da:AttributeTypeAndValue", node("da:AttributeType", n), node("da:AttributeValue", node("ad:value", v)))
        made = c.ask(NS["wxf"] + "/Create", node("da:AddRequest", kind("ad:relativeDistinguishedName", "CN=evil"), kind(
            "ad:container-hierarchy-parent", "CN=Users," + self.w.base)), headers=[imda])
        self.assertIsNotNone(made.find("s:Body/wxf:ResourceCreated", NS))
        user = self.ordinary()
        self.assertEqual(problem(put(self.client("Resource", user.sam, "Obelix-2031"))), "wsman:AccessDenied")
        seen = {(e["operation"], e["pretended"]) for e in self.r.events("ldap.write")}
        self.assertTrue({("modify", True), ("modify", False), ("add", True)} <= seen)

    def test_calls_of_the_powershell_module(self):
        c, w = self.client("TopologyManagement"), self.w
        find = lambda root, name: root.find(".//{%s}%s" % (CA, name))
        self.assertEqual(find(c.custom("GetVersion"), "VersionString").text, "Active Directory Web Services v1.1")
        root = c.custom("GetADDomain")
        self.assertEqual((find(root, "NetBIOSName").text, find(root, "PDCEmulator").text), (w.netbios, w.fqdn))
        self.assertEqual(find(c.custom("GetADForest"), "RootDomain").text, w.dns)
        self.assertEqual(find(c.custom("GetADDomainController"), "HostName").text, w.fqdn)
        group = lambda name, recursive="false": [e.text for e in c.custom(
            "GetADGroupMember", GroupDN=w.dn(w.groups[name]), PartitionDN=w.base, Recursive=recursive).iter("{%s}SamAccountName" % CA)]
        self.assertIn(self.t.user, group("Domain Admins", "true"))
        self.assertGreater(len(group("Domain Users")), len(w.users) - 5)
        me = w.dn(w.users[self.t.user.lower()])
        names = [e.text for e in c.custom("GetADPrincipalGroupMembership", PrincipalDN=me).iter("{%s}SamAccountName" % CA)]
        self.assertEqual(names[0], "Domain Users")
        every = [e.text for e in c.custom("GetADPrincipalAuthorizationGroup", PrincipalDN=me).iter("{%s}SamAccountName" % CA)]
        self.assertTrue(set(names) < set(every))
        user = self.ordinary()
        self.assertEqual(problem(c.custom("SetPassword", AccountDN=w.dn(user), NewPassword="abc")), "ca:SetPasswordFault")
        self.assertEqual(problem(c.custom("SetPassword", AccountDN=w.dn(user), NewPassword="Panoramix-1")), "")
        self.assertIsNone(self.client(user=user.sam, password="Panoramix-1").refused)
        self.assertEqual(problem(c.custom("ChangePassword", AccountDN=w.dn(user), OldPassword="no", NewPassword="Panoramix-2")), "ca:ChangePasswordFault")
        self.assertEqual(problem(c.custom("ChangePassword", AccountDN=w.dn(user), OldPassword="Panoramix-1", NewPassword="Panoramix-2")), "")
        self.assertEqual(self.r.events("attack.password-reset")[0]["technique"], "T1098")
        self.assertEqual(problem(c.custom("TranslateName")), "a:ActionNotSupported")

    def test_mistakes(self):
        c = self.client()
        self.assertEqual(problem(c.start("(((", self.w.base)), "wsen:CannotProcessFilter")
        self.assertEqual(problem(c.pull(c.start("(cn=*)", "OU=no," + self.w.base))), "wsa2004:DestinationUnreachable")
        key = c.start("(cn=*)", self.w.base)
        self.assertEqual(problem(c.pull(key, 5, node("wsen:MaxCharacters", "9"))), "ad:MaxCharsNotSupported")
        for _ in range(4):
            c.start("(cn=*)", self.w.base)
        self.assertEqual(problem(c.start("(cn=*)", self.w.base)), "ad:EnumerationContextLimitExceeded")
        self.assertEqual(problem(c.ask(NS["wsen"] + "/Release", node("wsen:Release", node("wsen:EnumerationContext", key)))), "")
        self.assertIsInstance(c.start("(cn=*)", self.w.base), str)
        self.assertEqual(problem(c.ask("urn:nothing")), "a:ActionNotSupported")
        self.assertEqual(problem(self.client().ask("x" * 5000, step=7)), "a:ActionNotSupported")            # many tiny frames

    def test_damaged_messages_behind_the_logon(self):
        """Nobody outside can reach this part with junk, but a logged-on intruder can."""
        sent, rnd = [], random.Random(7)
        stub = types.SimpleNamespace(ctx=self.r.ctx, src="192.0.2.9", emit=lambda *a, **k: None)
        header = lambda action, *more: node("s:Header", node("a:Action", action), node("a:MessageID", "x"), *more)
        ref, ns = node("ad:objectReferenceProperty", self.w.base), spaces("s", "a", "ad", "wsen", "adlq", "da")
        for action, body in ((NS["wxf"] + "/Get", node("da:BaseObjectSearchRequest", node("da:AttributeType", "addata:cn", RangeLow="0"))),
                             (NS["wsen"] + "/Enumerate", node("wsen:Enumerate", node("wsen:Filter", node("adlq:LdapQuery", node("adlq:Filter", "(cn=a*)"))))),
                             (NS["wsen"] + "/Pull", node("wsen:Pull", node("wsen:EnumerationContext", "k"), node("wsen:MaxElements", "2"))),
                             (NS["wxf"] + "/Create", node("da:AddRequest", node("da:AttributeTypeAndValue", node("da:AttributeType", "ad:x")))),
                             (CA + "/AccountManagement/GetADGroupMember", node("R", node("GroupDN", self.w.dn(self.w.groups["GG_IT"])), xmlns={"": CA})),
                             (CA + "/AccountManagement/SetPassword", node("R", node("AccountDN", self.w.dn(self.w.users["guest"])), xmlns={"": CA}))):
            sent.append(nbfx.message(node("s:Envelope", header(action, ref, node("da:IdentityManagementOperation")), node("s:Body", body), xmlns=ns)))
        answered = 0
        for i in range(6000):
            data = bytearray(sent[i % len(sent)])
            for _ in range(rnd.choice((0, 1, 1, 2, 4))):
                at = rnd.randrange(len(data))
                if rnd.random() < 0.6:
                    data[at] = rnd.randrange(256)
                else:
                    data[at:at + rnd.randrange(4)] = rnd.randbytes(rnd.randrange(4))
            session = adws_proto.Session(stub, self.w.users["administrator"])
            session.contexts["k"] = [session.d.entries[:5], "", adws_proto.Selection([]), "(cn=*)", 2]
            try:
                nbfx.message(session.answer(nbfx.Reader().message(bytes(data))))
                answered += 1
            except ValueError:
                pass                                                 # the connection ends there, as intended
        self.assertGreater(answered, 1000)

    def test_wrong_password(self):
        self.assertEqual(self.client(password="wrong").refused, 0x8009030C)

    def test_turned_away_like_windows(self):
        fault = lambda data: self.raw(data).removeprefix(b"\x08").rpartition(b"/")[2].decode()
        self.assertTrue(self.raw(b"\r\n\r\n").startswith(b"\x08Ihttp://schemas.microsoft.com/ws/2006/05/framing/faults/UnsupportedVersion"))
        good = ADDRESS + "Resource"
        self.assertEqual(fault(preamble(good, mode=b"\x01\x01")), "UnsupportedMode")
        self.assertEqual(fault(preamble(good, encoding=b"\x03\x07")), "ContentTypeInvalid")
        self.assertEqual(fault(preamble("net.tcp://dc:9389/other")), "EndpointNotFound")
        self.assertEqual(fault(preamble("x" * 3000)), "ViaTooLong")
        self.assertEqual(fault(preamble(good) + b"\x09\x03abc"), "UpgradeInvalid")
        for junk in (b"\x16\x01\x00\x00\x02ab", b"\x16\x01\x00\xff\xff", b"\x15\x01\x00\x00\x00", b"\x00" * 9):
            self.raw(preamble(good) + b"\x09\x15application/negotiate" + junk)
        self.assertEqual(self.r.events("error", wait=0.3), [])

    def raw(self, data):
        with self.r.sock("adws") as s:
            s.sendall(data)
            s.shutdown(socket.SHUT_WR)
            return recv_all(s)


class BinaryXml(unittest.TestCase):
    def test_every_record_type(self):
        text = lambda *kinds: b"\x00\x40\x01e" + b"".join(kinds) + b"\x01"
        read = lambda data: nbfx.Reader().message(data).text
        for data, want in ((b"\x80\x82\x84\x86", "01falsetrue"), (b"\x88\xff\x8a\x00\x01", "-1256"), (b"\x9e\x02ab", "YWI="),
                           (b"\x9a\x02\x00ab", "ab"), (b"\xb6\x04a\x00b\x00", "ab"), (b"\xaa\x02", "Envelope"), (b"\xa4\x80\x82\xa6", "0 1"),
                           (b"\xbc\x18\x00", "y:mustUnderstand"), (b"\xb4\x01", "true"), (b"\x96" + bytes(8), "0001-01-01T00:00:00Z"),
                           (b"\xb0" + uuid.UUID(int=5).bytes_le, str(uuid.UUID(int=5)))):
            self.assertEqual(read(text(data)), want)
        own = nbfx.Reader()
        self.assertEqual(own.message(b"\x03\x02hi\x42\x01\x01").tag, "hi")                         # a word sent once is known later
        self.assertEqual(own.message(b"\x00\x42\x01\x01").tag, "hi")

    def test_written_bytes(self):
        for n, want in ((node("zz", xmlns={"": "u:x"}), b"\x00\x40\x02zz\x08\x03u:x\x01"), (node("zz", xmlns={"p": "u:x"}), b"\x00\x40\x02zz\x09\x01p\x03u:x\x01"),
                        (node("s:Envelope", "1", xmlns={"": NS["s"], "s": NS["s"]}), b"\x00\x56\x02\x0a\x04\x0b\x01s\x04\x99\x011"),
                        (node("ad:x", more={"xml:lang": "", "zz": "v"}), b"\x00\x41\x02ad\x01x\x05\x03xml\x04lang\xa8\x04\x02zz\x98\x01v\x01")):
            self.assertEqual(nbfx.message(n), want)

    def test_damaged_input(self):
        deep = b"\x00" + b"\x40\x01a" * 70 + b"\x01" * 70
        for bad in (b"", b"\x05", b"\x00", b"\x00\x01", b"\x00\x40\x01a", b"\x00\x42\x7f\x01", b"\x00\x44\x02\x01", b"\x00\x40\x01a\x03", deep,
                    b"\x00\x40\x01a\x9c\xff\xff\xff\xff", b"\x00\x40\x01a\x01\x40\x01a\x01", b"\xff\xff\xff\xff\xff\xff", b"\x00\x40\x01a\xff\x01",
                    b"\x00\x40\x01a\x04\x01b\x01", b"\x00\x40\x01a\x96" + b"\xff" * 8 + b"\x01"):
            with self.assertRaises(ValueError, msg=repr(bad)):
                nbfx.Reader().message(bad)

    def test_long_texts(self):
        for n in (0, 255, 256, 65535, 65536):
            self.assertEqual(nbfx.Reader().message(nbfx.message(node("a", "x" * n))).text or "", "x" * n)


class Filters(unittest.TestCase):
    def test_text_to_filter_and_back(self):
        for f in ("(objectClass=*)", "(&(objectCategory=person)(!(adminCount=1)))", "(cn=a*b*c)", "(cn=*b*)", "(cn=a*)", "(|(a>=1)(b<=2)(c~=x))",
                  "(userAccountControl:1.2.840.113556.1.4.803:=2)", "(description=a b = c)"):
            self.assertEqual(filter_text(parse_filter(f)), f)
        self.assertEqual(parse_filter(r"(cn=\2a\28x)"), (0xA3, b"\x04\x02cn\x04\x03*(x"))

    def test_wrong_filters(self):
        for f in ("", "x", "(", "()", "(a)", "(=b)", "(&)", "(!(a=b)(c=d))", "(a=b", "(a=b))", "(a:=b)(c=d)", "(a:1.2=b)", "(" * 90):
            with self.assertRaises(ValueError, msg=f):
                parse_filter(f)


if __name__ == "__main__":
    unittest.main()

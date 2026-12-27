# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Active Directory Web Services on port 9389, what the PowerShell module and SoaPy use instead of LDAP: .NET message
framing ([MC-NMF]), a Windows logon inside it ([MS-NNS]), then SOAP in binary XML ([MS-ADDM], [MS-WSDS], [MS-WSTIM])."""
import base64
import binascii
import datetime
import re
import struct
import uuid

from . import adws_custom, ber, nbfx, negotiate, schema
from .adws_soap import DENIED, MS, NOT_SUPPORTED, NS, Fault, envelope, fault_body, missing, spaces, text
from .directory import parse_filter
from .nbfx import node

FAULTS = b"http://schemas.microsoft.com/ws/2006/05/framing/faults/"
ENDPOINTS = ("resource", "resourcefactory", "enumeration", "accountmanagement", "topologymanagement")
MAX_REQUEST, MAX_FRAME, MAX_ITEMS, MAX_CONTEXTS = 1 << 18, 63 * 1024, 256, 5
LOGON_DENIED = 0x8009030C
ROOT_DSE = "11111111-1111-1111-1111-111111111111"
SD_FLAGS = "1.2.840.113556.1.4.801"
SYNTHETIC = ("objectReferenceProperty", "container-hierarchy-parent", "distinguishedName", "relativeDistinguishedName")
SYNTAX = {"1.3.6.1.4.1.1466.115.121.1." + k: v for k, v in (
    ("15", "UnicodeString"), ("27", "Integer"), ("40", "OctetString"), ("12", "DSDNString"), ("7", "Boolean"), ("26", "IA5String"),
    ("38", "ObjectIdentifier"), ("24", "GeneralizedTimeString"), ("44", "PrintableString"), ("53", "UTCTimeString"),
    ("36", "NumericString"), ("43", "PresentationAddress"))}
SYNTAX.update({"1.2.840.113556.1.4." + k: v for k, v in (("906", "LargeInteger"), ("903", "DNBinary"), ("904", "DNString"),
                                                         ("905", "TeletexString"), ("907", "NTSecurityDescriptor"))})
ROOT_SYNTAX = {"currenttime": "GeneralizedTimeString", "highestcommittedusn": "LargeInteger", "isglobalcatalogready": "Boolean",
               "issynchronized": "Boolean", "supportedcapabilities": "ObjectIdentifier", "supportedcontrol": "ObjectIdentifier",
               "supportedldapversion": "Integer", "domaincontrollerfunctionality": "Integer", "domainfunctionality": "Integer",
               "forestfunctionality": "Integer", "dnshostname": "UnicodeString", "ldapservicename": "UnicodeString",
               "supportedldappolicies": "UnicodeString", "supportedsaslmechanisms": "UnicodeString"}


# ----------------------------------------------------------------------------------------- transport

class Link:
    """The bytes of the connection, encrypted from the moment `neg` is set."""

    def __init__(self, c):
        self.c, self.neg, self.buf = c, None, b""

    async def read(self, n):
        if not self.neg:
            return await self.c.exactly(n)
        while len(self.buf) < n:
            size = struct.unpack("<I", await self.c.exactly(4))[0]
            if size > 0x10000:
                raise ValueError("encrypted frame too large")
            data = self.neg.unseal(await self.c.exactly(size))
            if data is None:
                raise EOFError
            self.buf += data
        out, self.buf = self.buf[:n], self.buf[n:]
        return out

    async def number(self):
        n = 0
        for shift in range(0, 35, 7):
            b = (await self.read(1))[0]
            n |= (b & 0x7F) << shift
            if b < 0x80:
                return n
        raise ValueError("length too long")

    async def send(self, data):
        if self.neg:
            frames = (b"".join(self.neg.seal(data[i:i + MAX_FRAME])) for i in range(0, len(data), MAX_FRAME))
            data = b"".join(struct.pack("<I", len(f)) + f for f in frames)
        await self.c.send(data)

    async def refuse(self, fault):
        text = FAULTS + fault
        await self.send(b"\x08" + nbfx.number(len(text)) + text)


async def preamble(c, link):
    """Everything up to the logon. -> address the client wants, or None when it was turned away."""
    if await link.read(1) != b"\x00" or (await link.read(2))[0] != 1:
        return await link.refuse(b"UnsupportedVersion")
    if await link.read(2) != b"\x01\x02":                                    # only duplex sessions
        return await link.refuse(b"UnsupportedMode")
    if await link.read(1) != b"\x02":
        raise ValueError("no address in the preamble")
    size = await link.number()
    if size > 2048:
        return await link.refuse(b"ViaTooLong")
    via = (await link.read(size)).decode("utf-8", "replace")
    if await link.read(2) != b"\x03\x08":                                    # binary SOAP with an in-band word table
        return await link.refuse(b"ContentTypeInvalid")
    m = re.fullmatch(r"net\.tcp://[^/]*/activedirectorywebservices/windows/(\w+)/?", via.lower())
    c.emit("adws.connect", address=via[:300])
    if not m or m[1] not in ENDPOINTS:
        return await link.refuse(b"EndpointNotFound")
    if await link.read(1) != b"\x09" or await link.read(await link.number()) != b"application/negotiate":
        return await link.refuse(b"UpgradeInvalid")
    await link.send(b"\x0a")
    return m[1]


async def logon(c, link):
    """.NET NegotiateStream: the logon in small frames, afterwards every byte is encrypted."""
    neg = negotiate.Negotiation(c, "adws")
    while True:
        kind, _, _, size = struct.unpack(">BBBH", await c.exactly(5))
        if kind not in (0x14, 0x16):
            return False
        state, token = neg.step(await c.exactly(size))
        if state == negotiate.REFUSED:
            await c.send(struct.pack(">BBBHII", 0x15, 1, 0, 8, 0, LOGON_DENIED))
            return False
        token = token or b""
        await c.send(struct.pack(">BBBH", 0x14 if state == negotiate.DONE else 0x16, 1, 0, len(token)) + token)
        if state == negotiate.DONE:
            link.neg = neg
            return True


async def handle(c):
    link = Link(c)
    if await preamble(c, link) is None or not await logon(c, link):
        return
    if await link.read(1) != b"\x0c":
        raise ValueError("preamble not finished")
    await link.send(b"\x0b")
    session, reader = Session(c, link.neg.account), nbfx.Reader()
    while True:
        kind = (await link.read(1))[0]
        if kind == 0x07:
            await link.send(b"\x07")
            return
        if kind != 0x06:
            raise ValueError("unexpected record 0x%02x" % kind)
        size = await link.number()
        if size > MAX_REQUEST:
            await link.refuse(b"MaxMessageSizeExceededFault")
            return
        out = nbfx.message(session.answer(reader.message(await link.read(size))))
        await link.send(b"\x06" + nbfx.number(len(out)) + out)


# --------------------------------------------------------------------------------------------- SOAP

BAD_CONTEXT = Fault(NS["wsen"] + "/fault", "wsen:InvalidEnumerationContext", "Invalid enumeration context specified in the request.",
                    error="The enumeration context is invalid or has expired.")
BAD_FILTER = Fault(NS["wsen"] + "/fault", "wsen:CannotProcessFilter", "Invalid query language expression.",
                   ldap=(87, 8254, "The search filter is invalid.", "", ""))
TOO_MANY = Fault(MS + "/Data/fault", "ad:EnumerationContextLimitExceeded", "Too many enumeration contexts open.")
NO_MAX_CHARS = Fault(MS + "/Data/fault", "ad:MaxCharsNotSupported", "MaxChars specified in the request.")


class Selection:
    """Which attributes a client asked for, from the elements that name them."""

    def __init__(self, elements):
        self.all, self.synthetic, self.names, self.order = not elements, set(SYNTHETIC if not elements else SYNTHETIC[:1]), [], []
        self.ranges = {}
        for e in elements[:500]:
            step = (e.text or "").strip().split("[")[0].rsplit("/", 1)[-1]
            prefix, _, name = step.rpartition(":")
            self.order.append(name.lower())
            if name == "all" and prefix != "addata":
                self.all = True
            elif name in SYNTHETIC and (name != "distinguishedName" or prefix == "ad"):
                self.synthetic.add(name)
            elif name:
                self.names.append(name)
                if e.get("RangeLow") or e.get("RangeHigh"):
                    self.ranges[name.lower()] = e.get("RangeLow") or "0", e.get("RangeHigh") or "*"


class Session:
    """One logged-on connection: who it is and its searches in progress."""

    def __init__(self, c, account):
        self.c, self.user, self.d, self.w = c, account, c.ctx.directory, c.ctx.world
        self.contexts = {}                                 # id -> [entries left (None: base not found), closest DN, selection, filter, scope]

    def answer(self, root):
        action, relates = text(root, "s:Header/a:Action"), text(root, "s:Header/a:MessageID")[:200]
        name = action.rsplit("/", 1)[-1][:64]
        if root.find("s:Body", NS) is None:
            raise ValueError("not a SOAP message")
        self.gc = text(root, "s:Header/ad:instance") == "ldap:3268"
        self.c.emit("adws.request", action=name, user=self.user.sam)
        run = {NS["wxf"]: self.TRANSFER, NS["wsen"]: self.ENUMERATION}.get(action.rpartition("/")[0], {}).get(name)
        custom = adws_custom.ACTIONS.get(action)
        try:
            if run:
                body = run(self, root)
            elif custom:
                body = custom(self, root.find("s:Body", NS))
            else:
                raise NOT_SUPPORTED
        except Fault as f:
            if f is NOT_SUPPORTED:
                f = Fault(f.action, f.subcode, f.reason % action[:300])
            return envelope(f.action, relates, fault_body(f))
        return envelope(action + "Response", relates, *body)

    # -------------------------------------------------------------------------------------- objects
    @staticmethod
    def base(ref):
        """An object reference, GUID or DN -> base DN for a search."""
        try:
            return "<GUID=%s>" % uuid.UUID(ref) if re.fullmatch(r"[0-9A-Fa-f-]{36}", ref) else ref
        except ValueError:
            return ref

    def object(self, ref):
        found, closest = self.d.search(self.base(ref), 0, (0x87, b"objectClass"), all_ncs=self.gc)
        if not found:
            raise missing(closest or "")
        return found[0]

    def view(self, e, sel, sd=None, scope=2):
        """-> ([XML elements of one directory object], honeytokens shown). e is an Entry or the rootDSE dict."""
        out, entry = [], not isinstance(e, dict)
        value = lambda v: node("ad:value", v, more={"xsi:type": "xsd:string"})
        parent = self.d.by_dn.get(e.low.split(",", 1)[-1]) if entry and e.dn != e.nc else None
        ref = lambda x: str(uuid.UUID(bytes_le=x.get("objectGUID")[0]))
        for name, v in (("objectReferenceProperty", ref(e) if entry else ROOT_DSE), ("container-hierarchy-parent", ref(parent) if parent else None),
                        ("relativeDistinguishedName", e.dn.split(",")[0] if entry else None), ("distinguishedName", e.dn if entry else None)):
            if v and name in sel.synthetic:
                out.append(node("ad:" + name, value(v)))
        wanted = (["*"] if sel.all else []) + sel.names
        attrs, leaked = self.d.attributes(e, wanted or ["1.1"], False, sd, scope)
        for name, values in attrs:
            low, more = name.lower(), {}
            kind = SYNTAX.get(schema.types().get(low, ""), "UnicodeString") if entry else ROOT_SYNTAX.get(low, "DSDNString")
            if low in sel.ranges:
                a, b = sel.ranges[low]
                first, last = int(a) if a.isdecimal() else 0, int(b) + 1 if b.isdecimal() else len(values)
                more = {"RangeLow": str(first), "RangeHigh": b if last < len(values) else "*"}
                values = values[first:last]
            if low in ("objectsid", "sidhistory", "tokengroups"):
                kind = "SidString"
            out.append(node("addata:" + name, *(
                node("ad:value", base64.b64encode(v).decode(), more={"xsi:type": "xsd:base64Binary"}) if isinstance(v, bytes) else value(v)
                for v in values), LdapSyntax=kind, more=more))
        return out, leaked

    @staticmethod
    def kind(e):
        return "addata:" + ("top" if isinstance(e, dict) else e.get("objectClass")[-1])

    def served(self, leaked, flt):
        if leaked:
            self.c.emit("honeytoken.served", user=leaked[0].user, location="ldap", filter=flt[:256])

    @staticmethod
    def sd_parts(root):
        """What the "security descriptor" control asks for, or None without it."""
        for e in root.iter("{%s}control" % MS):
            if e.get("type") == SD_FLAGS:
                try:
                    raw = base64.b64decode(text(e, "ad:controlValue"))
                    return ber.dec_int(ber.children(ber.dec(raw)[1])[0][1]) & 7 or 7
                except (binascii.Error, ValueError, IndexError):
                    return 7
        return None

    # ----------------------------------------------------------------------------- one object: transfer
    def get(self, root):
        ref = text(root, "s:Header/ad:objectReferenceProperty")
        e = self.d.root_dse(self.gc) if ref == ROOT_DSE else self.object(ref)
        request = root.find("s:Body/da:BaseObjectSearchRequest", NS)
        asked = request.findall("da:AttributeType", NS) if request is not None else []
        sel = Selection(asked)
        shown, leaked = self.view(e, sel, self.sd_parts(root), 0)
        self.c.emit("ldap.search", base="" if isinstance(e, dict) else e.dn, scope=0, filter="(objectClass=*)", entries=1,
                    attributes=sel.names[:50] or None, user=self.user.sam)
        self.served(leaked, "(objectClass=*)")
        names = spaces("addata", "ad", "xsi", "xsd")
        if request is None:
            return [node(self.kind(e), *shown, xmlns=names)]
        if asked and not sel.all:                          # one answer per question, in the same order, empty if there is nothing
            by_name = {x[0].partition(":")[2].lower(): x for x in shown}
            parts = [node("da:PartialAttribute", *([by_name[n]] if n in by_name else [])) for n in sel.order]
        else:
            parts = [node("da:PartialAttribute", node(self.kind(e), *shown))]
        return [node("da:BaseObjectSearchResponse", *parts, xmlns={**names, **spaces("da")})]

    def change(self, operation, dn, attributes=None):
        """Changes are pretended for administrators, as over LDAP."""
        allowed = self.w.is_admin(self.user)
        self.c.emit("ldap.write", operation=operation, dn=dn[:512], pretended=allowed, user=self.user.sam, attributes=attributes)
        if not allowed:
            raise DENIED

    @staticmethod
    def extended(root):
        if root.find("s:Header/da:IdentityManagementOperation", NS) is None:
            raise NOT_SUPPORTED

    def put(self, root):
        self.extended(root)
        ref = text(root, "s:Header/ad:objectReferenceProperty")
        kinds = ["%s %s" % (e.get("Operation", "")[:10], text(e, "da:AttributeType")[:100]) for e in root.iterfind(
            "s:Body/da:ModifyRequest/da:Change", NS)][:50]
        self.change("modify", self.object(ref).dn, kinds)
        return []

    def create(self, root):
        self.extended(root)
        values = {text(e, "da:AttributeType").rpartition(":")[2]: text(e, "da:AttributeValue/ad:value") for e in root.iterfind(
            "s:Body/da:AddRequest/da:AttributeTypeAndValue", NS)}
        parent = self.object(values.get("container-hierarchy-parent", ""))
        dn = "%s,%s" % (values.get("relativeDistinguishedName") or "CN=?", parent.dn)
        self.change("add", dn, sorted(values)[:50])
        return [node("wxf:ResourceCreated", node("a:Address", "net.tcp://%s:9389/ActiveDirectoryWebServices/Windows/Resource" % self.w.fqdn),
                     node("a:ReferenceParameters", node("ad:objectReferenceProperty", str(self.w.guid("obj|" + dn.lower()))),
                          node("ad:instance", "ldap:3268" if self.gc else "ldap:389")), xmlns=spaces("wxf", "ad"))]

    def delete(self, root):
        self.change("delete", self.object(text(root, "s:Header/ad:objectReferenceProperty")).dn)
        return []

    # ----------------------------------------------------------------------------- many: enumeration
    @staticmethod
    def expires():
        return node("wsen:Expires", (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(minutes=30)).strftime("%Y-%m-%dT%H:%M:%S.%f0Z"))

    def enumerate(self, root):
        if len(self.contexts) >= MAX_CONTEXTS:
            raise TOO_MANY
        q = "s:Body/wsen:Enumerate/wsen:Filter/adlq:LdapQuery/adlq:"
        flt = text(root, q + "Filter", "(objectClass=*)")
        base, scope = text(root, q + "BaseObject", self.w.base), {"base": 0, "onelevel": 1}.get(text(root, q + "Scope").lower(), 2)
        sel = Selection(root.findall("s:Body/wsen:Enumerate/ad:Selection/ad:SelectionProperty", NS))
        try:
            found, closest = self.d.search(self.base(base), scope, parse_filter(flt), all_ncs=self.gc)
        except ValueError:
            self.c.emit("ldap.search", base=base[:512], scope=scope, filter=flt[:1024], entries=0, user=self.user.sam, refused="filter")
            raise BAD_FILTER from None
        self.c.emit("ldap.search", base=base[:512], scope=scope, filter=flt[:1024], attributes=sel.names[:50] or None,
                    entries=len(found or ()), user=self.user.sam)
        key = str(uuid.uuid4())
        self.contexts[key] = [found, closest or "", sel, flt, scope]
        return [node("wsen:EnumerateResponse", self.expires(), node("wsen:EnumerationContext", key), xmlns=spaces("wsen", "xsi", "xsd"))]

    def context(self, root, what):
        key = text(root, "s:Body/wsen:%s/wsen:EnumerationContext" % what).lower()
        if key not in self.contexts:
            raise BAD_CONTEXT
        return key

    def pull(self, root):
        key = self.context(root, "Pull")
        found, closest, sel, flt, scope = self.contexts[key]
        if root.find("s:Body/wsen:Pull/wsen:MaxCharacters", NS) is not None:
            raise NO_MAX_CHARS
        if found is None:
            del self.contexts[key]
            raise missing(closest)
        most = text(root, "s:Body/wsen:Pull/wsen:MaxElements", "1")
        n = min(MAX_ITEMS, max(1, int(most) if most.isdecimal() else 1))
        page, self.contexts[key][0] = found[:n], found[n:]
        items, leaks, sd = [], [], self.sd_parts(root)
        for e in page:
            shown, leaked = self.view(e, sel, sd, scope)
            leaks += leaked
            items.append(node(self.kind(e), *shown))
        self.served(leaks, flt)
        parts = [node("wsen:Items", *items)] if items else []
        if len(found) <= n:
            del self.contexts[key]
            parts.append(node("wsen:EndOfSequence"))
        return [node("wsen:PullResponse", node("wsen:EnumerationContext", key), *parts, xmlns=spaces("wsen", "xsi", "xsd", "ad", "addata"))]

    def renew(self, root):
        key = self.context(root, "Renew")
        return [node("wsen:RenewResponse", self.expires(), node("wsen:EnumerationContext", key), xmlns=spaces("wsen"))]

    def status(self, root):
        self.context(root, "GetStatus")
        return [node("wsen:GetStatusResponse", self.expires(), xmlns=spaces("wsen"))]

    def release(self, root):
        del self.contexts[self.context(root, "Release")]
        return []

    TRANSFER = {"Get": get, "Put": put, "Create": create, "Delete": delete}
    ENUMERATION = {"Enumerate": enumerate, "Pull": pull, "Renew": renew, "GetStatus": status, "Release": release}

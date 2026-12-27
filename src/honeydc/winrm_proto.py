# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Windows Remote Management (MS-WSMV) on port 5985: real NTLM and Kerberos logons with encrypted messages, and for an
administrator a command prompt that runs nothing (console.py). PowerShell remoting ends in a server-side failure."""
import base64
import binascii
import re
import struct
import uuid
import xml.etree.ElementTree as ET
from xml.sax.saxutils import escape

from . import console, http_proto, negotiate

SHELL = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell"
NS = {"s": "http://www.w3.org/2003/05/soap-envelope", "a": "http://schemas.xmlsoap.org/ws/2004/08/addressing",
      "w": "http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd", "p": "http://schemas.microsoft.com/wbem/wsman/1/wsman.xsd",
      "x": "http://schemas.xmlsoap.org/ws/2004/09/transfer", "n": "http://schemas.xmlsoap.org/ws/2004/09/enumeration", "rsp": SHELL}
IDENTITY = "http://schemas.dmtf.org/wbem/wsman/identity/1/wsmanidentity.xsd"
DENIED = (5, "s:Sender", "w:AccessDenied", "Access is denied. ")
NO_HOST = (2150859194, "s:Receiver", "w:InternalError", "The WSMan service could not launch a host process to process the given "
           "request.  Make sure the WSMan provider host server and proxy are properly registered. ")
NO_SHELL = (2150858843, "s:Sender", "w:InvalidSelectors", "The request for the Windows Remote Shell with ShellId %s failed because "
            "the shell was not found on the server. Possible causes are: the specified ShellId is incorrect or the shell no longer "
            "exists on the server. Provide the correct ShellId or create a new shell and retry the operation. ")
UNKNOWN = (2150858817, "s:Sender", "a:ActionNotSupported", "The WS-Management service cannot process the request because the request "
           "contained invalid action. ")
MAX_SHELLS = 5
SOAP_TYPE = "application/soap+xml;charset=UTF-8"
OFFERS = [("WWW-Authenticate", "Negotiate"), ("WWW-Authenticate", "Kerberos")]


def _reply(code, reason, body=b"", kind=None, more=(), close=False):
    return http_proto.response(code, reason, body, server="Microsoft-HTTPAPI/2.0", close=close,
                               more=([("Content-Type", kind)] if kind else []) + list(more))


def _error(code, reason, text, close=True, more=()):
    body = ('<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01//EN""http://www.w3.org/TR/html4/strict.dtd">\r\n<HTML><HEAD><TITLE>%s</TITLE>\r\n'
            '<META HTTP-EQUIV="Content-Type" Content="text/html; charset=us-ascii"></HEAD>\r\n<BODY><h2>%s</h2>\r\n<hr><p>HTTP Error %d. '
            "%s</p>\r\n</BODY></HTML>\r\n" % (reason, reason, code, text)).encode()
    return _reply(code, reason, body, "text/html; charset=us-ascii", more, close)


# ------------------------------------------------------------------------------------------- logon

def _refuse(token=None):
    offers = [("WWW-Authenticate", "Negotiate " + base64.b64encode(token).decode())] if token else OFFERS
    return _reply(401, "", more=offers)


def logon(c, se, value):
    """-> (answer to send now, or None when the logon is complete; token to add to the next answer)."""
    scheme, _, data = value.partition(" ")
    if scheme.lower() == "basic":
        http_proto.basic(c, value)                                       # checked and logged, but never allowed in clear
        return _refuse(), None
    try:
        state, token = se.step(base64.b64decode(data, validate=True))
    except binascii.Error:
        return _refuse(), None
    return (None, token) if state == negotiate.DONE else (_refuse(token), None)


# --------------------------------------------------------------------------------- encrypted messages

def unpack(se, kind, body):
    """The message inside a multipart/encrypted body, or None when it is not authentic."""
    m = re.search(rb"application/octet-stream\r\n(.*?)--Encrypted Boundary(--)?\r\n$", body, re.S)
    if not m or len(m[1]) < 4:
        return None
    n = struct.unpack_from("<I", m[1])[0]
    return se.unseal(m[1][4:]) if n < len(m[1]) else None


def pack(se, kind, body):
    protocol = re.search(r'protocol="([^"]{1,100})"', kind)
    protocol = protocol[1] if protocol else "application/HTTP-SPNEGO-session-encrypted"
    head, data = se.seal(body)
    out = ("--Encrypted Boundary\r\n\tContent-Type: %s\r\n\tOriginalContent: type=%s;Length=%d\r\n--Encrypted Boundary\r\n"
           "\tContent-Type: application/octet-stream\r\n" % (protocol, SOAP_TYPE, len(body))).encode()
    out += struct.pack("<I", len(head)) + head + data + b"--Encrypted Boundary--\r\n"
    return out, 'multipart/encrypted;protocol="%s";boundary="Encrypted Boundary"' % protocol


# -------------------------------------------------------------------------------------------- SOAP

def parse(body):
    text = body.decode("utf-16" if body[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8-sig")
    if "<!" in text:                                                     # no DTD, so no entity tricks
        raise ValueError("DTD in a SOAP message")
    try:
        return ET.fromstring(text)  # noqa: S314 - DTDs are refused above
    except (ET.ParseError, RecursionError) as e:
        raise ValueError("not XML: %s" % e) from e


def _text(root, path, default=""):
    return (root.findtext(path, None, NS) or default).strip()


def envelope(action, body, relates=""):
    spaces = " ".join('xmlns:%s="%s"' % x for x in NS.items())
    return ('<s:Envelope xml:lang="en-US" %s><s:Header><a:Action>%s</a:Action><a:MessageID>uuid:%s</a:MessageID><a:To>'
            "http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</a:To><a:RelatesTo>%s</a:RelatesTo></s:Header>"
            "<s:Body>%s</s:Body></s:Envelope>" % (spaces, action, str(uuid.uuid4()).upper(), escape(relates), body)).encode()


def fault(w, error, relates, detail=()):
    code, who, sub, text = error
    text = escape(text % detail if detail else text)
    body = ('<s:Fault><s:Code><s:Value>%s</s:Value><s:Subcode><s:Value>%s</s:Value></s:Subcode></s:Code><s:Reason><s:Text xml:lang="en-US">'
            '%s</s:Text></s:Reason><s:Detail><f:WSManFault xmlns:f="http://schemas.microsoft.com/wbem/wsman/1/wsmanfault" Code="%d" '
            'Machine="%s"><f:Message>%s</f:Message></f:WSManFault></s:Detail></s:Fault>' % (who, sub, text, code, w.fqdn, text))
    return 500, envelope("http://schemas.dmtf.org/wbem/wsman/1/wsman/fault", body, relates)


def identify(known):
    return ('<s:Envelope xml:lang="en-US" xmlns:s="%s"><s:Header/><s:Body><wsmid:IdentifyResponse xmlns:wsmid="%s">'
            "<wsmid:ProtocolVersion>%s</wsmid:ProtocolVersion><wsmid:ProductVendor>Microsoft Corporation</wsmid:ProductVendor>"
            "<wsmid:ProductVersion>OS: %s SP: 0.0 Stack: 3.0</wsmid:ProductVersion></wsmid:IdentifyResponse></s:Body></s:Envelope>" % (
                NS["s"], IDENTITY, NS["w"], "10.0.20348" if known else "0.0.0")).encode()


def _output(shell, command, result):
    out, err, code = result
    streams = "".join('<rsp:Stream Name="%s" CommandId="%s">%s</rsp:Stream>' % (n, command, base64.b64encode(x.encode("utf-8")).decode())
                      for n, x in (("stdout", out), ("stderr", err)) if x)
    ends = "".join('<rsp:Stream Name="%s" CommandId="%s" End="true"></rsp:Stream>' % (n, command) for n in ("stdout", "stderr"))
    return ('<rsp:ReceiveResponse>%s%s<rsp:CommandState CommandId="%s" State="%s/CommandState/Done"><rsp:ExitCode>%d</rsp:ExitCode>'
            "</rsp:CommandState></rsp:ReceiveResponse>" % (streams, ends, command, SHELL, code))


def serve(c, se, root):
    """One request of a logged-on user -> (HTTP status, answer)."""
    w, user = c.ctx.world, se.account
    action, uri = _text(root, "s:Header/a:Action"), _text(root, "s:Header/w:ResourceURI")
    relates = _text(root, "s:Header/a:MessageID")[:200]
    name = action.rsplit("/", 1)[-1][:64]
    if root.find("s:Body/{%s}Identify" % IDENTITY, NS) is not None:
        c.emit("winrm.request", action="Identify", user=user.sam)
        return 200, identify(True)
    c.emit("winrm.request", action=name, resource=uri.rsplit("/", 1)[-1][:200], user=user.sam)
    if not w.is_admin(user):
        return fault(w, DENIED, relates)
    ok = lambda what, body="": (200, envelope(what + "Response", body, relates))
    if name in ("Enumerate", "Pull"):
        return ok(action, "<n:EnumerateResponse><n:EnumerationContext/><w:Items/><w:EndOfSequence/></n:EnumerateResponse>")
    if "powershell" in uri.lower():
        return fault(w, NO_HOST, relates)
    if not uri.lower().startswith(SHELL):
        return fault(w, DENIED, relates)
    if name == "Create":
        if len(se.shells) >= MAX_SHELLS:
            se.shells.pop(next(iter(se.shells)))
        sid = str(uuid.uuid4()).upper()
        se.shells[sid] = {}
        return ok(action, '<x:ResourceCreated><a:Address>http://%s:5985/wsman</a:Address><a:ReferenceParameters><w:ResourceURI>%s</w:ResourceURI>'
                          '<w:SelectorSet><w:Selector Name="ShellId">%s</w:Selector></w:SelectorSet></a:ReferenceParameters></x:ResourceCreated>'
                          "<rsp:Shell><rsp:ShellId>%s</rsp:ShellId><rsp:ResourceUri>%s</rsp:ResourceUri><rsp:Owner>%s\\%s</rsp:Owner>"
                          "<rsp:ClientIP>%s</rsp:ClientIP><rsp:IdleTimeOut>PT7200.000S</rsp:IdleTimeOut><rsp:InputStreams>stdin</rsp:InputStreams>"
                          "<rsp:OutputStreams>stdout stderr</rsp:OutputStreams></rsp:Shell>" % (
                              w.fqdn, SHELL + "/cmd", sid, sid, SHELL + "/cmd", w.netbios, user.sam, escape(c.src)))
    sid = next((e.text or "" for e in root.iterfind("s:Header/w:SelectorSet/w:Selector", NS) if e.get("Name") == "ShellId"), "").upper()
    shell = se.shells.get(sid)
    if shell is None:
        return fault(w, NO_SHELL, relates, (sid[:64],))
    if name == "Delete":
        del se.shells[sid]
        return ok(action)
    if name == "Command":
        line = " ".join([_text(root, "s:Body/rsp:CommandLine/rsp:Command")] +
                        [(e.text or "") for e in root.iterfind("s:Body/rsp:CommandLine/rsp:Arguments", NS)]).strip()
        cid = root.find("s:Body/rsp:CommandLine", NS)
        cid = (cid.get("CommandId") if cid is not None else None) or str(uuid.uuid4()).upper()
        if not re.fullmatch(r"[0-9A-Fa-f-]{36}", cid):
            return fault(w, UNKNOWN, relates)
        shell.clear()                                                    # one command at a time is enough
        shell[cid] = console.run(w, user, line, c.ctx.public_ip or c.info.dest_ip)
        c.emit("winrm.command", user=user.sam, command=line[:2048], exit_code=shell[cid][2])
        return ok(action, "<rsp:CommandResponse><rsp:CommandId>%s</rsp:CommandId></rsp:CommandResponse>" % cid)
    if name == "Receive":
        cid = next(iter(shell), None)
        return ok(action, _output(sid, cid, shell[cid])) if cid else fault(w, UNKNOWN, relates)
    if name == "Send":
        sent = b"".join(_unbase(e.text) for e in root.iterfind("s:Body/rsp:Send/rsp:Stream", NS))
        c.emit("winrm.input", user=user.sam, input=sent[:2048].decode("utf-8", "replace"))
        return ok(action, "<rsp:SendResponse/>")
    if name == "Signal":
        return ok(action, "<rsp:SignalResponse/>")
    return fault(w, UNKNOWN, relates)


def _unbase(text):
    try:
        return base64.b64decode(text or "")
    except binascii.Error:
        return b""


# -------------------------------------------------------------------------------------------- HTTP

async def handle(c):
    se = negotiate.Negotiation(c, "winrm")
    se.shells = {}                             # shell id -> {command id: (stdout, stderr, exit code)}
    while True:
        try:
            req = await http_proto.read(c)
        except http_proto.BadRequest:
            await c.send(http_proto.BAD)
            return
        where = req.path.split("?")[0].lower().rstrip("/")
        value, kind = req.headers.get("authorization"), req.headers.get("content-type", "")
        if where != "/wsman" or req.method != "POST" or not value and not se.account:
            http_proto.note(c, req)
        if where != "/wsman":
            await c.send(_error(404, "Not Found", "The requested resource is not found."))
            return
        if req.method != "POST":
            await c.send(_error(405, "", "The HTTP verb used is not allowed.", more=[("Allow", "POST")]))
            return
        extra = None
        if value:
            out, extra = logon(c, se, value)
            if out:
                await c.send(out)
                continue
        elif not se.account:
            known = req.headers.get("wsmanidentify", "").lower() == "unauthenticated"
            await c.send(_reply(200, "", identify(False), SOAP_TYPE) if known else _refuse())
            continue
        more = [("WWW-Authenticate", "%s %s" % (value.partition(" ")[0], base64.b64encode(extra).decode()))] if extra else []
        if not req.body:                                                 # the client only wanted to log on
            await c.send(_reply(200, "", b"", SOAP_TYPE, more))
            continue
        plain = unpack(se, kind, req.body) if kind.lower().startswith("multipart/encrypted") else None
        if plain is None:                                                # in clear, or not from this session
            await c.send(_refuse())
            return
        code, answer = serve(c, se, parse(plain))
        body, kind = pack(se, kind, answer)
        await c.send(_reply(code, "", body, kind, more))

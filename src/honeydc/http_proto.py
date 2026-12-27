# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""The page of a web server nobody configured: IIS 10 with its default site."""
import base64
import binascii
import dataclasses
import struct
import time
import zlib

from .ldap_proto import note_logon

MAX_HEAD, MAX_BODY = 16384, 1 << 20
PAGE = """<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Strict//EN" "http://www.w3.org/TR/xhtml1/DTD/xhtml1-strict.dtd">
<html xmlns="http://www.w3.org/1999/xhtml">
<head>
<meta http-equiv="Content-Type" content="text/html; charset=iso-8859-1" />
<title>IIS Windows Server</title>
<style type="text/css">body { color:#000000; background-color:#0072C6; margin:0; } a img { border:none; }</style>
</head>
<body>
<div><a href="http://go.microsoft.com/fwlink/?linkid=66138&amp;clcid=0x409"><img src="iisstart.png" alt="IIS" \
width="960" height="600" /></a></div>
</body>
</html>""".replace("\n", "\r\n").encode()
NOT_FOUND = """<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Strict//EN" "http://www.w3.org/TR/xhtml1/DTD/xhtml1-strict.dtd">
<html xmlns="http://www.w3.org/1999/xhtml">
<head><title>404 - File or directory not found.</title></head>
<body><h1>Server Error</h1><h2>404 - File or directory not found.</h2>
<h3>The resource you are looking for might have been removed, had its name changed, or is temporarily unavailable.</h3>
</body>
</html>""".replace("\n", "\r\n").encode()
BAD_REQUEST = (b'<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01//EN""http://www.w3.org/TR/html4/strict.dtd">\r\n'
               b"<HTML><HEAD><TITLE>Bad Request</TITLE></HEAD>\r\n<BODY><h2>Bad Request - Invalid Hostname</h2>\r\n"
               b"<hr><p>HTTP Error 400. The request hostname is invalid.</p>\r\n</BODY></HTML>\r\n")


def _png(w=960, h=600, rgb=(0, 114, 198)):
    chunk = lambda kind, d: struct.pack(">I", len(d)) + kind + d + struct.pack(">I", zlib.crc32(kind + d))
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)) +
            chunk(b"IDAT", zlib.compress((b"\x00" + bytes(rgb) * w) * h, 9)) + chunk(b"IEND", b""))


PICTURE = _png()
_day = lambda t: time.strftime("%a, %d %b %Y %H:%M:%S GMT", time.gmtime(t))


def response(code, reason, body, head_only=False, server="Microsoft-IIS/10.0", close=False, more=()):
    lines = ["HTTP/1.1 %d %s" % (code, reason)] + ["%s: %s" % x for x in more]
    lines += ["Server: " + server] + (["X-Powered-By: ASP.NET"] if server.startswith("Microsoft-IIS") else [])
    lines += ["Date: " + _day(time.time())] + (["Connection: close"] if close else []) + ["Content-Length: %d" % len(body)]
    return "\r\n".join(lines).encode("latin-1") + b"\r\n\r\n" + (b"" if head_only else body)


BAD = response(400, "Bad Request", BAD_REQUEST, server="Microsoft-HTTPAPI/2.0", close=True,
               more=[("Content-Type", "text/html; charset=us-ascii")])


class BadRequest(Exception):
    """Answer with BAD and hang up."""


@dataclasses.dataclass
class Request:
    method: str
    path: str
    version: str
    headers: dict
    body: bytes = b""


async def read(c):
    while b"\r\n\r\n" not in c.buf:
        if len(c.buf) > MAX_HEAD:
            raise BadRequest
        await c.fill(len(c.buf) + 1)
    head, _, c.buf = c.buf.partition(b"\r\n\r\n")
    lines = head.decode("latin-1").split("\r\n")
    parts = lines[0].split(" ")
    headers = {k.strip().lower(): v.strip() for k, _, v in (x.partition(":") for x in lines[1:])}
    if len(parts) != 3 or not parts[2].startswith("HTTP/1.") or (parts[2] != "HTTP/1.0" and not headers.get("host")):
        c.emit("http.request", malformed=lines[0][:512])
        raise BadRequest
    req, size = Request(*parts, headers), headers.get("content-length", "0")
    if not size.isdecimal() or int(size) > MAX_BODY or "transfer-encoding" in headers:
        c.emit("http.request", method=req.method[:32], path=req.path[:2048], refused="body")
        raise BadRequest
    req.body = await c.exactly(int(size))
    return req


def note(c, req):
    c.emit("http.request", method=req.method[:32], path=req.path[:2048], host=req.headers.get("host", "")[:256] or None,
           user_agent=req.headers.get("user-agent", "")[:512] or None, body=req.body[:512].decode("latin-1") or None)


def basic(c, value):
    """Credentials somebody sent although nobody asked: worth checking, they may be stolen ones."""
    try:
        user, _, pw = base64.b64decode(value.split(None, 1)[1], validate=True).decode("utf-8", "replace").partition(":")
    except (IndexError, binascii.Error):
        return
    c.emit("http.auth", user=user[:256], password=pw[:256])
    note_logon(c, user[:256], c.ctx.auth.password(c.src, user, pw), "http basic")


async def handle(c):
    while True:
        try:
            req = await read(c)
        except BadRequest:
            await c.send(BAD)
            return
        note(c, req)
        method, headers = req.method, req.headers
        if headers.get("authorization", "").lower().startswith("basic "):
            basic(c, headers["authorization"])
        close = req.version == "HTTP/1.0" or headers.get("connection", "").lower() == "close"
        where, born = req.path.split("?")[0].lower(), c.ctx.world.born
        files = {"/": (PAGE, "text/html"), "/iisstart.htm": (PAGE, "text/html"), "/iisstart.png": (PICTURE, "image/png")}
        head_only = method == "HEAD"
        if method == "OPTIONS":
            out = response(200, "OK", b"", close=close, more=[("Allow", "OPTIONS, TRACE, GET, HEAD, POST"),
                                                              ("Public", "OPTIONS, TRACE, GET, HEAD, POST")])
        elif where in files and method in ("GET", "HEAD"):
            data, kind = files[where]
            out = response(200, "OK", data, head_only, close=close, more=[
                ("Content-Type", kind), ("Last-Modified", _day(born)), ("Accept-Ranges", "bytes"),
                ("ETag", '"%x:0"' % ((born + 11644473600) * 10_000_000 & 0xFFFFFFFFFFFFFF))])
        elif where in files or method not in ("GET", "HEAD", "POST"):
            out = response(405, "Method Not Allowed", NOT_FOUND.replace(
                b"404 - File or directory not found.", b"405 - HTTP verb used to access this page is not allowed."), head_only,
                close=close, more=[("Allow", "GET, HEAD, OPTIONS, TRACE"), ("Content-Type", "text/html")])
        else:
            out = response(404, "Not Found", NOT_FOUND, head_only, close=close, more=[("Content-Type", "text/html")])
        await c.send(out)
        if close:
            return

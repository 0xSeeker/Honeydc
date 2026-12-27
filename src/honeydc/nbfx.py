# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Binary XML as .NET services send it: records of [MC-NBFX], the word list of [MC-NBFS], the word table that travels
inside each message of [MC-NBFSE]. Reads into ElementTree elements, writes from node() tuples."""
import base64
import datetime
import functools
import pathlib
import struct
import uuid
import xml.etree.ElementTree as ET

MAX_DEPTH, MAX_WORDS = 64, 2048
XML = "http://www.w3.org/XML/1998/namespace"
FIXED = {0x88: "<b", 0x8A: "<h", 0x8C: "<i", 0x8E: "<q", 0x90: "<f", 0x92: "<d", 0xB2: "<Q"}
CONSTANT = {0x80: "0", 0x82: "1", 0x84: "false", 0x86: "true", 0xA8: ""}


@functools.lru_cache(1)
def words():
    """-> (list: number / 2 -> word, dict: word -> number)."""
    listed = pathlib.Path(__file__).with_name("nbfs.txt").read_text(encoding="utf-8").split("\n")[2:-1]
    return listed, {w: 2 * i for i, w in enumerate(listed)}


def number(n):
    """MultiByteInt31: seven bits per byte, lowest first."""
    out = b""
    while n > 0x7F:
        out += bytes([n & 0x7F | 0x80])
        n >>= 7
    return out + bytes([n])


class Reader:
    """Decodes the messages of one session; the words a client defined stay valid until it leaves."""

    def __init__(self):
        self.own = []
        self.data, self.pos = b"", 0

    # ---------------------------------------------------------------------------------- basic types
    def take(self, n):
        if n < 0 or self.pos + n > len(self.data):
            raise ValueError("binary XML ends too early")
        self.pos += n
        return self.data[self.pos - n:self.pos]

    def byte(self):
        return self.take(1)[0]

    def number(self):
        n = 0
        for shift in range(0, 35, 7):
            b = self.byte()
            n |= (b & 0x7F) << shift
            if b < 0x80:
                return n
        raise ValueError("number too long")

    def string(self):
        return self.take(self.number()).decode("utf-8")

    def word(self):
        n = self.number()
        table = self.own if n & 1 else words()[0]
        if n >> 1 >= len(table):
            raise ValueError("unknown word number %d" % n)
        return table[n >> 1]

    def text(self, kind):
        """The value of a text record; kind is its even number."""
        if kind in CONSTANT:
            return CONSTANT[kind]
        if kind in FIXED:
            return str(struct.unpack(FIXED[kind], self.take(struct.calcsize(FIXED[kind])))[0])
        if kind in (0x98, 0x9A, 0x9C, 0x9E, 0xA0, 0xA2, 0xB6, 0xB8, 0xBA):
            size = (kind - (0x98 if kind < 0x9E else 0x9E if kind < 0xB6 else 0xB6)) // 2
            raw = self.take(int.from_bytes(self.take(1 << size), "little"))
            return raw.decode("utf-8") if kind < 0x9E else raw.decode("utf-16le") if kind > 0xA2 else base64.b64encode(raw).decode()
        if kind == 0xAA:
            return self.word()
        if kind in (0xAC, 0xB0):
            return ("urn:uuid:" if kind == 0xAC else "") + str(uuid.UUID(bytes_le=self.take(16)))
        if kind == 0xB4:
            return "true" if self.byte() else "false"
        if kind == 0xBC:
            return "%s:%s" % (self.letter(self.byte()), self.word())
        if kind == 0x96:
            ticks = struct.unpack("<Q", self.take(8))[0] & (1 << 62) - 1
            try:
                return (datetime.datetime(1, 1, 1) + datetime.timedelta(microseconds=ticks // 10)).isoformat() + "Z"
            except OverflowError as e:
                raise ValueError("no such date") from e
        if kind == 0xAE:
            return "PT%.7fS" % (struct.unpack("<q", self.take(8))[0] / 1e7)
        if kind == 0x94:
            return base64.b64encode(self.take(16)).decode()                # decimal: nothing here ever needs one
        if kind == 0xA4:
            out = []
            while (k := self.byte()) != 0xA6:
                if k == 0xA4 or k & 1:
                    raise ValueError("bad list")
                out.append(self.text(k))
            return " ".join(out)
        raise ValueError("unknown record 0x%02x" % kind)

    @staticmethod
    def letter(n):
        if n > 25:
            raise ValueError("bad prefix")
        return chr(97 + n)

    # ----------------------------------------------------------------------------------- structure
    def attributes(self, scope):
        """Attribute records up to the next other record -> (attributes, namespaces in scope)."""
        found, scope = [], dict(scope)
        while self.pos < len(self.data) and 0x04 <= self.data[self.pos] <= 0x3F:
            t = self.byte()
            if 0x08 <= t <= 0x0B:
                prefix = self.string() if t & 1 else ""
                scope[prefix] = self.string() if t < 0x0A else self.word()
                continue
            if t < 0x08:
                prefix = self.string() if t & 1 else ""
            else:
                prefix = self.letter((t - 0x0C) % 26)
            name = self.word() if t in (0x06, 0x07) or 0x0C <= t <= 0x25 else self.string()
            kind = self.byte()
            if kind & 1 or kind < 0x80:
                raise ValueError("bad attribute value")
            found.append((prefix, name, self.text(kind)))
        return {self.qualified(p, n, scope) if p else n: v for p, n, v in found}, scope

    @staticmethod
    def qualified(prefix, name, scope):
        if prefix not in scope:
            raise ValueError("undeclared prefix")
        return "{%s}%s" % (scope[prefix], name) if scope[prefix] else name

    def message(self, data):
        """One message -> its root element."""
        self.data, self.pos = data, 0
        end = self.number()
        end += self.pos
        while self.pos < end:
            self.own.append(self.string())
            if len(self.own) > MAX_WORDS:
                raise ValueError("too many words")
        if self.pos != end:
            raise ValueError("bad word table")
        root, stack = None, []                                      # stack of (element, namespaces in scope)
        while self.pos < len(data):
            t = self.byte()
            close = False
            if 0x40 <= t <= 0x77:
                prefix = "" if t in (0x40, 0x42) else self.string() if t < 0x44 else self.letter((t - 0x44) % 26)
                name = self.word() if t in (0x42, 0x43) or 0x44 <= t <= 0x5D else self.string()
                attrs, scope = self.attributes(stack[-1][1] if stack else {"": "", "xml": XML})
                e = ET.Element(self.qualified(prefix, name, scope), attrs)
                if stack:
                    stack[-1][0].append(e)
                elif root is None:
                    root = e
                else:
                    raise ValueError("more than one root element")
                stack.append((e, scope))
                if len(stack) > MAX_DEPTH:
                    raise ValueError("elements nested too deep")
            elif t == 0x01:
                close = True
            elif t == 0x02:
                self.string()                                       # a comment
            elif t >= 0x80 and stack:
                value, e = self.text(t & 0xFE), stack[-1][0]
                if len(e):
                    e[-1].tail = (e[-1].tail or "") + value
                else:
                    e.text = (e.text or "") + value
                close = bool(t & 1)
            else:                                                   # arrays of numbers (0x03) have no use in this service
                raise ValueError("unexpected record 0x%02x" % t)
            if close:
                if not stack:
                    raise ValueError("nothing to close")
                stack.pop()
        if root is None or stack:
            raise ValueError("incomplete XML")
        return root


# --------------------------------------------------------------------------------------------- write

def node(name, *children, **attrs):
    """An element. Children are nodes or strings; `xmlns` is a dict, attributes with a prefix go in `more`."""
    return name, attrs.pop("xmlns", {}), {**attrs.pop("more", {}), **attrs}, children


def _string(s):
    b = s.encode("utf-8", "replace")
    return number(len(b)) + b


def _named(name, numbers, short, dictionary, plain):
    """Record type and name of an element or attribute; the four arguments are the first types of its four forms."""
    prefix, _, local = name.rpartition(":")
    known = numbers.get(local)
    word = _string(local) if known is None else number(known)
    if not prefix:
        return bytes([short if known is None else short + 2]) + word
    if len(prefix) == 1:
        return bytes([(plain if known is None else dictionary) + ord(prefix) - 97]) + word
    return bytes([short + 1 if known is None else short + 3]) + _string(prefix) + word


def _text(s, numbers, last=0):
    """A text record; last=1 also closes the element."""
    if s == "":
        return bytes([0xA8 + last])
    if s in numbers:
        return bytes([0xAA + last]) + number(numbers[s])
    b = s.encode("utf-8", "replace")
    size = 0 if len(b) < 0x100 else 1 if len(b) < 0x10000 else 2
    return bytes([0x98 + 2 * size + last]) + len(b).to_bytes(1 << size, "little") + b


def _write(n, numbers, out):
    name, spaces, attrs, children = n
    out.append(_named(name, numbers, 0x40, 0x44, 0x5E))
    for k, v in attrs.items():
        out.append(_named(k, numbers, 0x04, 0x0C, 0x26) + _text(v, numbers))
    for prefix, uri in spaces.items():
        known = numbers.get(uri)
        kind = (0x08 if known is None else 0x0A) + bool(prefix)              # without a prefix: the default namespace
        out.append(bytes([kind]) + (_string(prefix) if prefix else b"") + (_string(uri) if known is None else number(known)))
    for i, child in enumerate(children):
        if not isinstance(child, str):
            _write(child, numbers, out)
        elif i == len(children) - 1:
            out.append(_text(child, numbers, 1))
            return
        else:
            out.append(_text(child, numbers))
    out.append(b"\x01")


def message(root):
    """A whole message, without own words."""
    out = [b"\x00"]
    _write(root, words()[1], out)
    return b"".join(out)

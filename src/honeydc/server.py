# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Listeners. As on a real domain controller, each port speaks its own protocol and nothing else."""
import asyncio
import collections
import dataclasses
import functools
import importlib
import socket
import time
import traceback

MAX_MSG = 1 << 21
MAX_EVENTS_PER_CONN = 200          # one hostile connection must not flood the log
HANDLERS = {"ldap": "ldap_proto", "ldaps": "ldap_proto", "gc": "ldap_proto", "gcs": "ldap_proto", "dns": "dns_proto",
            "kerberos": "kerberos", "kpasswd": "kpasswd_proto", "rdp": "rdp_proto", "http": "http_proto", "winrm": "winrm_proto",
            "adws": "adws_proto"}
UDP = ("dns", "kerberos", "kpasswd", "ldap")
TLS = ("ldaps", "gcs")
ALWAYS_LOGGED = ("honeytoken.", "events.")


@dataclasses.dataclass
class Context:
    world: object
    directory: object
    auth: object
    logger: object = None
    cert: str = None                 # PEM file for LDAPS and StartTLS
    rdp_tls: object = None           # set by rdp_proto.prepare
    rdp_public_key: bytes = None
    public_ip: str = None            # what DNS answers for the decoy's own names
    samba_log: str = None            # log of the Samba container, if there is one: samba_log.py
    idle_timeout: float = 120.0
    max_conns: int = 400
    max_per_source: int = 60
    counts: collections.Counter = dataclasses.field(default_factory=collections.Counter)
    udp_budget: dict = dataclasses.field(default_factory=dict)

    def admit(self, src):
        if sum(self.counts.values()) >= self.max_conns or self.counts[src] >= self.max_per_source:
            return False
        self.counts[src] += 1
        return True

    def leave(self, src):
        self.counts[src] -= 1
        if self.counts[src] <= 0:
            del self.counts[src]

    def udp_ok(self, src, n=0):
        """At most 20 kB of UDP answers per source and 10 seconds: useless for reflection. n=0 only asks."""
        now = int(time.monotonic() // 10)
        if len(self.udp_budget) > 5000:
            self.udp_budget.clear()
        slot, used = self.udp_budget.get(src, (now, 0))
        used = n if slot != now else used + n
        self.udp_budget[src] = (now, used)
        return used < 20000


@dataclasses.dataclass
class ConnInfo:
    src_ip: str
    src_port: int
    dest_ip: str
    dest_port: int
    protocol: str

    def as_dict(self):
        return dataclasses.asdict(self)


class Conn:
    """Buffered connection handed to protocol handlers."""

    def __init__(self, reader, writer, ctx, info):
        self.reader, self.writer, self.ctx, self.info = reader, writer, ctx, info
        self.buf = b""
        self.n_events = 0
        self.tls = False

    @property
    def src(self):
        return self.info.src_ip

    def emit(self, event, **fields):
        if not self.ctx.logger:
            return
        if not event.startswith(ALWAYS_LOGGED):
            self.n_events += 1
            if self.n_events == MAX_EVENTS_PER_CONN:
                self.ctx.logger.emit("events.suppressed", self.info, after=MAX_EVENTS_PER_CONN, last_event=event)
            if self.n_events >= MAX_EVENTS_PER_CONN:
                return
        self.ctx.logger.emit(event, self.info, **fields)

    async def fill(self, n, timeout=None):
        """Ensure at least n bytes are buffered. Raises EOFError or TimeoutError."""
        if n > MAX_MSG:
            raise ValueError("message too large")
        while len(self.buf) < n:
            chunk = await asyncio.wait_for(self.reader.read(65536), timeout or self.ctx.idle_timeout)
            if not chunk:
                raise EOFError
            self.buf += chunk

    async def exactly(self, n, timeout=None):
        await self.fill(n, timeout)
        out, self.buf = self.buf[:n], self.buf[n:]
        return out

    async def send(self, data):
        self.writer.write(data)
        await asyncio.wait_for(self.writer.drain(), self.ctx.idle_timeout)

    async def start_tls(self, before, sctx):
        """Send `before` in clear, then switch. No await in between may read: on Python <= 3.12 bytes that reach the
        plain reader first never get to TLS."""
        self.writer.write(before)
        await self.writer.start_tls(sctx)
        self.tls = True


async def _handle(reader, writer, ctx, protocol, public_port):
    peer = writer.get_extra_info("peername") or ("?", 0)
    local = writer.get_extra_info("sockname") or ("?", 0)
    src = peer[0]
    if not ctx.admit(src):
        writer.transport.abort()
        return
    c = Conn(reader, writer, ctx, ConnInfo(src, peer[1], local[0], public_port or local[1], protocol))
    c.tls = protocol in TLS
    c.emit("connect")
    try:
        await importlib.import_module("." + HANDLERS[protocol], __package__).handle(c)
    except (EOFError, OSError, asyncio.TimeoutError, asyncio.IncompleteReadError):
        pass
    except ValueError as e:                           # what every parser here raises for input that makes no sense
        c.emit("invalid", reason=str(e)[:200])
    except Exception as e:                            # a bug: hostile input must still never take the decoy down
        c.emit("error", error="%s: %s" % (type(e).__name__, e), trace=traceback.format_exc(limit=-4)[-900:])
    finally:
        ctx.leave(src)
        try:
            writer.close()
            await asyncio.wait_for(writer.wait_closed(), 2)
        except Exception:
            writer.transport.abort()


@functools.lru_cache(1024)
def local_ip(peer):
    """Our own address towards `peer`: a UDP socket on 0.0.0.0 does not say which address a packet arrived on.
    Connecting a UDP socket only asks the routing table; nothing is sent."""
    with socket.socket(socket.AF_INET6 if ":" in peer else socket.AF_INET, socket.SOCK_DGRAM) as s:
        try:
            s.connect((peer, 9))
            return s.getsockname()[0]
        except OSError:
            return "0.0.0.0"


class _Datagrams(asyncio.DatagramProtocol):
    def __init__(self, ctx, protocol, public_port):
        self.ctx, self.protocol, self.port = ctx, protocol, public_port
        self.fn = importlib.import_module("." + HANDLERS[protocol], __package__).datagram

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        if not self.ctx.udp_ok(addr[0]):                            # over budget: no answer and no log line either
            return
        local = self.transport.get_extra_info("sockname") or ("0.0.0.0", 0)
        ip = local_ip(addr[0]) if local[0] in ("0.0.0.0", "::") else local[0]
        c = Conn(None, None, self.ctx, ConnInfo(addr[0], addr[1], ip, self.port or local[1], self.protocol + "-udp"))
        try:
            out = self.fn(c, data)
            if out and self.ctx.udp_ok(addr[0], len(out) + 100):          # every answer costs something
                self.transport.sendto(out, addr)
        except ValueError as e:
            c.emit("invalid", reason=str(e)[:200])
        except Exception as e:
            c.emit("error", error="%s: %s" % (type(e).__name__, e), trace=traceback.format_exc(limit=-4)[-900:])


async def start(ctx, host, port, protocol, public_port=None):
    """Listen on host:port. public_port is what the log shows (the port published to the network)."""
    sctx = None
    if protocol in TLS:
        from . import tls
        sctx = tls.context(ctx.cert)
    srv = await asyncio.start_server(lambda r, w: _handle(r, w, ctx, protocol, public_port), host, port, ssl=sctx,
                                     backlog=256)
    if protocol in UDP:
        real = srv.sockets[0].getsockname()[1]
        srv.udp, _ = await asyncio.get_running_loop().create_datagram_endpoint(
            lambda: _Datagrams(ctx, protocol, public_port), local_addr=(host, real))
    return srv

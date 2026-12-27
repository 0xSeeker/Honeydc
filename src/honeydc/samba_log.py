# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Follows the log of the Samba container (file shares and RPC) and turns it into HoneyDC events, so that a stolen password
or a scan is recognised no matter which half of the domain controller it touched. The lines come from a program an intruder
may have broken into: they are only ever read as text."""
import asyncio
import collections
import json
import os
import re

from . import auth, sysvol
from .ldap_proto import note_logon
from .server import ConnInfo

MAX_LINE, MAX_PER_MINUTE, REPEAT = 1 << 14, 300, 600
STATUS = {"NT_STATUS_OK": auth.OK, "NT_STATUS_NO_SUCH_USER": auth.UNKNOWN, "NT_STATUS_ACCOUNT_DISABLED": auth.DISABLED}
CALLS = {                      # interface: {operation: name}; the others are logged by number
    "samr": {5: "LookupDomain", 6: "EnumDomains", 7: "OpenDomain", 8: "QueryDomainInfo", 11: "EnumDomainGroups", 12: "CreateUser", 13: "EnumDomainUsers",
             15: "EnumDomainAliases", 17: "LookupNames", 18: "LookupRids", 25: "QueryGroupMember", 33: "GetMembersInAlias", 36: "QueryUserInfo",
             37: "SetUserInfo", 38: "ChangePasswordUser", 39: "GetGroupsForUser", 40: "QueryDisplayInfo", 46: "QueryDomainInfo2", 47: "QueryUserInfo2",
             48: "QueryDisplayInfo2", 50: "CreateUser2", 51: "QueryDisplayInfo3", 55: "ChangePasswordUser2", 58: "SetUserInfo2", 63: "ChangePasswordUser3"},
    "lsarpc": {13: "EnumTrustDom", 14: "LookupNames", 15: "LookupSids", 50: "EnumTrustedDomainsEx", 57: "LookupSids2", 58: "LookupNames2", 76: "LookupSids3"},
    "drsuapi": {3: "DsGetNCChanges", 5: "DsReplicaUpdateRefs", 12: "DsCrackNames", 16: "DsGetDomainControllerInfo", 17: "DsAddEntry"},
    "srvsvc": {12: "NetSessEnum", 15: "NetShareEnumAll", 16: "NetShareGetInfo", 21: "NetSrvGetInfo", 36: "NetShareEnum"},
    "wkssvc": {0: "NetWkstaGetInfo", 2: "NetWkstaEnumUsers"},
    "svcctl": {12: "CreateServiceW", 15: "OpenSCManagerW", 16: "OpenServiceW", 19: "StartServiceW", 24: "CreateServiceA", 27: "OpenSCManagerA"},
    "netlogon": {4: "ServerReqChallenge", 15: "ServerAuthenticate2", 26: "ServerAuthenticate3", 30: "ServerPasswordSet2", 34: "DsRGetDCNameEx2"},
    "spoolss": {62: "RemoteFindFirstPrinterChangeNotifyEx", 65: "RemoteFindFirstPrinterChangeNotifyEx"},
    "epmapper": {2: "Lookup", 3: "Map"},
}
READS_DESCRIPTIONS = (36, 40, 47, 48, 51)
SHARES = {"C_": "C$", "ADMIN_": "ADMIN$", "IPC_": "IPC$"}        # Samba's full_audit replaces the $ of the admin shares
LINE = re.compile(r"HDC-(SMB|RPC|FILE) (.*)")


def address(text):
    """'ipv4:192.0.2.1:445' -> (ip, port)"""
    ip, _, port = text.partition(":")[2].rpartition(":")
    return ip.removeprefix("::ffff:"), int(port)


class Feed:
    def __init__(self, ctx, clock=None):
        self.ctx, self.clock = ctx, clock or asyncio.get_running_loop().time
        self.budget = {}
        self.calls = collections.OrderedDict()                  # (source, what) -> [first seen, how often]
        self.where = {}                                         # source -> last connection, for file events, which have no port
        dns = ctx.world.dns
        self.secrets = {dns + "/scripts/" + sysvol.SCRIPT.lower(): "script", sysvol.SCRIPT.lower(): "script"}
        self.secrets.update({("%s/Policies/%s/%s" % (dns, g.guid, sysvol.TASK)).lower(): "gpp" for g in ctx.world.gpos if g.kind == "gpp"})

    # these three make the feed look like a connection to note_logon()
    info = None

    @property
    def src(self):
        return self.info.src_ip

    def emit(self, event, **fields):
        # The rare, high-value events (a stolen token, an RPC call, a share connect, a logon) are always kept and do not
        # count: detection needs them, and they are already sparse. Only the chatty ones (connect, smb.file) are capped.
        if event.startswith(("honeytoken.", "rpc.", "auth.")) or event == "smb.share":
            self.ctx.logger.emit(event, self.info, **fields)
            return
        minute = int(self.clock() // 60)
        if len(self.budget) > 5000:
            self.budget.clear()
        slot, n = self.budget.get(self.src, (minute, 0))
        n = n + 1 if slot == minute else 1
        self.budget[self.src] = (minute, n)
        if n == MAX_PER_MINUTE:
            self.ctx.logger.emit("events.suppressed", self.info, after=MAX_PER_MINUTE, last_event=event)
        elif n < MAX_PER_MINUTE:
            self.ctx.logger.emit(event, self.info, **fields)

    def _seen(self, *what):
        """How often this source did this in the last ten minutes, this time included."""
        key, now = (self.src, *what), self.clock()
        first, n = self.calls.pop(key, (now, 0))
        if now - first > REPEAT:
            first, n = now, 0
        self.calls[key] = (first, n + 1)
        while len(self.calls) > 20000:
            self.calls.popitem(last=False)
        return n + 1

    def served(self, location, **how):
        if self._seen("served", location) == 1:
            self.emit("honeytoken.served", user=self.ctx.world.tokens[location].user, location=location, **how)

    def line(self, text):
        """One line of Samba's log. Lines that are not for us are ignored; ValueError if one of ours makes no sense."""
        text = text[:MAX_LINE]
        m = LINE.search(text)
        if m:
            {"SMB": self._smb, "RPC": self._rpc, "FILE": self._file}[m[1]](m[2].split("|"))
        elif '{"timestamp"' in text:
            try:
                rec = json.loads(text[text.index("{"):])
                kind = rec["type"]
                self._auth(kind, rec[kind])
            except (KeyError, TypeError, AttributeError, RecursionError) as e:
                raise ValueError("unexpected record: %s" % e) from None

    def _from(self, remote, local):
        ip, port = address(remote)
        self.info = ConnInfo(ip, port, *address(local), "smb")
        if self.info.dest_port not in (139, 445):
            self.info.protocol = "msrpc"

    def _smb(self, f):
        self._from(f[0], f[1])
        self.where[self.src] = self.info
        if len(self.where) > 5000:
            self.where.pop(next(iter(self.where)))
        self.emit("connect")

    def _auth(self, kind, r):
        self._from(r["remoteAddress"], r["localAddress"])
        via = self.info.protocol
        if kind == "Authentication":
            name = r["clientAccount"] or ""
            if name and name.upper() != "ANONYMOUS LOGON":
                status = STATUS.get(r["status"], auth.BAD_PASSWORD)
                note_logon(self, name, auth.Result(status, self.ctx.world.find(name)), via)
        elif kind == "Authorization" and r["authType"] == "krb5" and r["serviceDescription"].startswith("SMB"):
            note_logon(self, r["account"], auth.Result(auth.OK, self.ctx.world.find(r["account"])), via + "-kerberos")

    def _rpc(self, f):
        remote, account, interface, op = f[0], f[1], f[2], int(f[3])
        ip, port = address(remote)
        self.info = ConnInfo(ip, port, self.where[ip].dest_ip if ip in self.where else "", 445 if ip in self.where else 135, "msrpc")
        n = self._seen(interface, op)
        if n in (1, 20):
            self.emit("rpc.call", interface=interface, operation=op, call=CALLS.get(interface, {}).get(op, op), user=account, calls=n)
        if interface == "samr" and op in READS_DESCRIPTIONS:
            self.served("samr", via="account list over RPC")
        if interface == "srvsvc" and op in (15, 36):
            self.served("share", via="share list")

    def _file(self, f):
        ip, user, share, op, result = f[:5]
        share = SHARES.get(share, share)                    # full_audit writes C$ as C_; show the Windows name
        path = f[-1].strip().removeprefix("./")
        self.info = self.where.get(ip) or ConnInfo(ip, 0, "", 445, "smb")
        ok = result.startswith("ok")
        if op == "connect":
            self.emit("smb.share", share=share, user=user, ok=ok)
        elif ok and path not in ("", ".") and self._seen("file", share, path) == 1:
            self.emit("smb.file", share=share, path=path[:300], user=user, operation="open" if op == "openat" else op)
        location = self.secrets.get(path.lower().removeprefix("/var/lib/samba/sysvol/"))
        if ok and location and op == "openat" and len(f) > 6 and f[5].strip().startswith("r"):
            self.served(location, via="\\\\%s\\%s" % (share, path.replace("/", "\\")))


async def follow(ctx, path, pause=0.5):
    """Reads new lines for ever. The file may not exist yet, and Samba replaces it when it is full."""
    feed, src, rest, first = Feed(ctx), None, b"", True
    while True:
        if src is None:
            try:
                src = open(path, "rb")                          # noqa: SIM115  (closed below, when the file is replaced)
                if first:                                       # what was written before this start is already in our log
                    src.seek(0, os.SEEK_END)
            except OSError:
                pass
            first = False
        data = src.read(1 << 16) if src else b""
        if data:
            *lines, rest = (rest + data).split(b"\n")
            rest = rest[-MAX_LINE:]
            for line in lines:
                try:
                    feed.line(line.decode("utf-8", "replace"))
                except (ValueError, IndexError) as e:
                    ctx.logger.emit("samba.unreadable", reason=str(e)[:200])
            await asyncio.sleep(0)
            continue
        if src:
            try:
                now = os.stat(path)
                if now.st_ino != os.fstat(src.fileno()).st_ino or now.st_size < src.tell():
                    src.close()
                    src, rest = None, b""
                    continue
            except OSError:
                pass
        await asyncio.sleep(pause)

# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Names attacks. Reads every event the decoy logs and adds an `attack.<name>` event when a source's behaviour matches
a known technique, with its MITRE ATT&CK number. One alert per source and attack every hour, not one per packet."""
import collections
import re
import time

WINDOW, QUIET, MAX_SOURCES = 600, 3600, 5000
# name, ATT&CK technique, pattern in the LDAP filter or the attribute list (lower case)
LDAP_SIGNS = (
    ("asrep-roasting-search", "T1558.004", re.compile(r"useraccountcontrol:1\.2\.840\.113556\.1\.4\.803:=4194304")),
    ("kerberoasting-search", "T1558.003", re.compile(r"\(serviceprincipalname=\*\)")),
    ("delegation-search", "T1558", re.compile(r":=(524288|16777216)\)|msds-allowedto(delegateto|actonbehalf)")),
    ("password-in-description-search", "T1552", re.compile(r"\((description|info|comment)=[^)]*(pass|pwd|mdp|cred)")),
    ("laps-password-search", "T1555", re.compile(r"ms-mcs-admpwd|mslaps-")),
    ("certificate-services-search", "T1649", re.compile(r"pkienrollmentservice|pkicertificatetemplate")),
    ("admin-search", "T1069.002", re.compile(r"\(admincount=1\)|-512\)|=domain admins")),
    ("trust-search", "T1482", re.compile(r"trusteddomain")),
    ("password-policy-search", "T1201", re.compile(r"minpwdlength|lockoutthreshold|msds-passwordsettings")),
    ("bloodhound-collection", "T1087.002", re.compile(r"ntsecuritydescriptor|schemaidguid")),
)
# RPC interface, operations (None: any), attack, technique
RPC_SIGNS = (
    ("samr", (13, 40, 48, 51), "user-listing", "T1087.002"), ("samr", (11, 15, 25, 33), "group-listing", "T1069.002"),
    ("samr", (8, 46), "password-policy-search", "T1201"), ("samr", (12, 50), "account-creation", "T1136.002"),
    ("samr", (37, 38, 55, 58, 63), "password-reset", "T1098"), ("lsarpc", (15, 57, 76), "sid-lookup", "T1087.002"),
    ("lsarpc", (13, 50), "trust-search", "T1482"), ("drsuapi", (3,), "dcsync", "T1003.006"), ("drsuapi", (5, 17), "dcshadow", "T1207"),
    ("srvsvc", (15, 36), "share-listing", "T1135"), ("srvsvc", (12,), "session-listing", "T1049"), ("wkssvc", (2,), "session-listing", "T1049"),
    ("svcctl", (12, 15, 19, 24, 27), "remote-service", "T1569.002"), ("winreg", None, "remote-registry", "T1012"),
    ("spoolss", (62, 65), "forced-authentication", "T1187"), ("netdfs", (12, 13), "forced-authentication", "T1187"),
    ("netlogon", (30,), "zerologon", "T1210"),
)


class Source:
    def __init__(self):
        self.failed = collections.deque(maxlen=200)          # (time, account)
        self.unknown = collections.deque(maxlen=200)
        self.ports = collections.deque(maxlen=200)
        self.alerted = {}


class Detector:
    def __init__(self, logger, clock=time.time):
        self.logger, self.clock = logger, clock
        self.sources = collections.OrderedDict()

    def feed(self, rec, conn):
        event = rec["event"]
        if conn is None or event.startswith("attack."):
            return
        src = rec["src_ip"]
        s = self.sources.get(src)
        if s is None:
            s = self.sources[src] = Source()
            if len(self.sources) > MAX_SOURCES:
                self.sources.popitem(last=False)
        self.sources.move_to_end(src)
        now = self.clock()
        for name, technique, detail in self._judge(rec, event, s, now):
            if now - s.alerted.get(name, -QUIET) >= QUIET:
                s.alerted[name] = now
                self.logger.emit("attack." + name, conn, technique=technique, because=event, **detail)

    def _judge(self, rec, event, s, now):
        if event == "connect":
            s.ports.append((now, rec["dest_port"]))
            ports = {p for t, p in s.ports if now - t < 60}
            if len(ports) >= 4:
                yield "port-scan", "T1046", {"ports": sorted(ports)}
        elif event == "ldap.search":
            text = "%s %s" % (rec.get("filter", ""), " ".join(rec.get("attributes") or []))
            for name, technique, pattern in LDAP_SIGNS:
                if rec.get("base") and pattern.search(text.lower()):
                    yield name, technique, {"filter": rec.get("filter")}
            if rec.get("entries", 0) >= 100:
                yield "directory-dump", "T1087.002", {"entries": rec["entries"], "filter": rec.get("filter")}
        elif event == "auth.result":
            yield from self._logon(rec, s, now)
        elif event == "honeytoken.served":
            name, technique = {"asrep": ("asrep-roasting", "T1558.004"), "kerberoast": ("kerberoasting", "T1558.003"),
                                "gpp": ("policy-password-read", "T1552.006")}.get(
                rec.get("location"), ("unsecured-credential-read", "T1552"))
            yield name, technique, {"account": rec.get("user"), "location": rec.get("location")}
        elif event == "kerberos.as_req" and rec.get("result") == "C_PRINCIPAL_UNKNOWN":
            yield from self._unknown(str(rec.get("user") or "").lower(), s, now)
        elif event == "kerberos.tgs_req" and rec.get("result") == "AP_ERR_MODIFIED":
            yield "forged-ticket", "T1558.001", {"service": rec.get("service")}
        elif event == "honeytoken.used":
            yield "stolen-credential-use", "T1078.002", {"account": rec.get("user"), "leaked_via": rec.get("leaked_via"),
                                                         "password_match": rec.get("password_match")}
        elif event == "winrm.command":
            yield "remote-command", "T1021.006", {"account": rec.get("user"), "command": rec.get("command")}
        elif event.endswith(".password_change") and rec.get("target"):
            yield "password-reset", "T1098", {"account": rec.get("target"), "result": rec.get("result")}
        elif event == "rpc.call":
            for interface, calls, name, technique in RPC_SIGNS:
                if rec["interface"] == interface and (calls is None or rec["operation"] in calls):
                    yield name, technique, {"account": rec.get("user"), "call": rec.get("call")}
            if rec["interface"] == "netlogon" and rec["calls"] >= 20:                 # nobody else tries so often
                yield "zerologon", "T1210", {"calls": rec["calls"]}
        elif event == "smb.share" and rec["share"] in ("C$", "ADMIN$"):
            yield "admin-share", "T1021.002", {"account": rec.get("user"), "share": rec["share"], "granted": rec.get("ok")}
        elif event == "ldap.write":
            yield "directory-change", "T1098", {"operation": rec.get("operation"), "dn": rec.get("dn")}
        elif event == "dns.transfer":
            yield "dns-zone-transfer", "T1590.002", {"zone": rec.get("name")}

    def _unknown(self, name, s, now):
        s.unknown.append((now, name))
        names = {n for t, n in s.unknown if now - t < WINDOW}
        if len(names) >= 5:
            yield "account-guessing", "T1087.002", {"accounts": len(names)}

    def _logon(self, rec, s, now):
        name = str(rec.get("user") or "").lower()
        if rec["status"] == "unknown-user":
            yield from self._unknown(name, s, now)
        if rec["status"] != "ok":
            s.failed.append((now, name))
            recent = [n for t, n in s.failed if now - t < WINDOW]
            if len(set(recent)) >= 5:
                yield "password-spraying", "T1110.003", {"accounts": len(set(recent))}
            if recent.count(name) >= 5:
                yield "password-guessing", "T1110.001", {"account": rec.get("user"), "attempts": recent.count(name)}

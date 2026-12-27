# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Makes this Samba the same domain controller as HoneyDC: same names, SIDs, accounts and honeytoken passwords, from the
file that honeydc.samba_export wrote. Runs at every start, into memory: whatever an intruder changes is gone with a restart."""
import base64
import json
import os
import secrets
import subprocess
import sys

import ldb
from samba.auth import system_session
from samba.dcerpc import security
from samba.ndr import ndr_pack
from samba.param import LoadParm
from samba.samdb import SamDB

LIB, CONF = "/var/lib/samba", "/etc/samba/smb.conf"
RELAX = ["relax:0", "local_oid:1.3.6.1.4.1.7165.4.3.20:0"]           # the second allows setting the age of a password
FOLDERS = ("Windows/System32/drivers/etc", "Windows/SysWOW64", "Windows/Temp", "Windows/NTDS", "Windows/SYSVOL", "Windows/debug", "Program Files/Windows NT",
           "Program Files/Common Files", "Program Files (x86)", "ProgramData", "PerfLogs", "Users/Public", "Users/Administrator/Desktop",
           "Users/Administrator/Documents", "inetpub/wwwroot")
SMB_CONF = """[global]
	realm = {realm}
	workgroup = {netbios}
	netbios name = {host}
	server role = active directory domain controller
	server services = s3fs, rpc, winbindd
	ad dc functional level = 2016
	idmap_ldb:use rfc2307 = yes
	posix:eadb = {lib}/private/eadb.tdb
	server string =
	honeydc:server guid = {server_guid}
	server min protocol = SMB2_02
	smb ports = 445 139
	rpc server dynamic port range = 49664-49670
	disable netbios = no
	multicast dns register = no
	load printers = no
	printcap name = /dev/null
	max smbd processes = 60
	deadtime = 5
	read only = yes
	vfs objects = dfs_samba4 acl_xattr full_audit
	full_audit:syslog = no
	full_audit:priority = NOTICE
	full_audit:prefix = HDC-FILE %I|%u|%S
	full_audit:success = connect openat create_file mkdirat unlinkat renameat
	full_audit:failure = connect
	logging = file
	log file = /log/samba.log
	max log size = 20000
	log level = 0 auth_json_audit:4 full_audit:1
	debug timestamp = no

[SYSVOL]
	path = {lib}/sysvol
	comment = Logon server share

[NETLOGON]
	path = {lib}/sysvol/{dns}/scripts
	comment = Logon server share

[C$]
	path = /srv/c
	comment = Default share
	valid users = @"{netbios}\\Domain Admins"

[ADMIN$]
	path = /srv/c/Windows
	comment = Remote Admin
	valid users = @"{netbios}\\Domain Admins"

[Install]
	path = /share
	comment = {share_remark}
"""


def domain(f):
    done = subprocess.run(["samba-tool", "domain", "provision", "--realm=" + f["dns"], "--domain=" + f["netbios"], "--host-name=" + f["host"],
                           "--domain-sid=" + f["sid"], "--domain-guid=" + f["domain_guid"], "--server-role=dc", "--dns-backend=NONE", "--host-ip=127.0.0.1",
                           "--function-level=2016", "--option=ad dc functional level = 2016", "--option=posix:eadb = %s/private/eadb.tdb" % LIB,
                           "--machinepass=" + f["machine_password"], "--adminpass=aA1!" + secrets.token_urlsafe(30)], capture_output=True, text=True)
    if done.returncode:
        sys.exit("provision failed:\n" + (done.stdout + done.stderr)[-3000:])


class Filler:
    def __init__(self, f):
        self.f = f
        lp = LoadParm()
        lp.load(CONF)
        self.db = SamDB(url=LIB + "/private/sam.ldb", session_info=system_session(), lp=lp)
        self.base = str(self.db.domain_dn())

    def find(self, sid):
        r = self.db.search(self.base, ldb.SCOPE_SUBTREE, "(objectSid=%s)" % sid, ["cn"])
        return str(r[0].dn) if r else None

    def sid(self, o):
        return o.get("sid") or "%s-%d" % (self.f["sid"], o["rid"])

    def put(self, dn, attrs, controls=RELAX):
        m = ldb.Message(ldb.Dn(self.db, dn))
        for k, v in attrs.items():
            m[k] = ldb.MessageElement(v, ldb.FLAG_MOD_REPLACE, k)
        self.db.modify(m, controls)

    def place(self, o, cls, name, attrs):
        """Create the object with its fixed SID, or adapt the one that a new domain already has. -> DN"""
        dn = self.find(self.sid(o))
        if dn is None:
            dn = "CN=%s,%s,%s" % (name, o["ou"], self.base)
            self.db.add({"dn": dn, "objectClass": cls, "objectSid": ndr_pack(security.dom_sid(self.sid(o))), **attrs}, RELAX)
        elif attrs.get("description"):
            self.put(dn, {"description": attrs["description"]})
        return dn

    def run(self):
        f, db, dns, ticks = self.f, self.db, {}, lambda t: str(int((t + 11644473600) * 10**7)) if t else "0"
        for r in db.search(self.base, ldb.SCOPE_SUBTREE, "(|(objectClass=user)(objectClass=group))", ["objectSid", "objectGUID"]):
            sid = db.schema_format_value("objectSid", r["objectSid"][0]).decode()
            if sid.startswith(f["sid"]) and int(sid.rsplit("-", 1)[1]) > 1000:       # Samba's own additions; 1000 is the DC
                db.delete(r.dn, ["relax:0"])
                # the deleted object still holds its number, which our company needs: delete that as well
                db.delete("<GUID=%s>" % db.schema_format_value("objectGUID", r["objectGUID"][0]).decode(), ["show_deleted:1", "relax:0"])
        for ou in sorted({",".join(o.split(",")[i:]) for o in f["ous"] for i in range(o.count(",") + 1)}, key=lambda o: o.count(",")):
            if not db.search(self.base, ldb.SCOPE_SUBTREE, "(distinguishedName=%s,%s)" % (ou, self.base), ["ou"]):
                db.create_ou("%s,%s" % (ou, self.base))
        for u in f["users"]:
            uac = u["uac"]
            new = {"sAMAccountName": u["sam"], "userPrincipalName": "%s@%s" % (u["sam"], f["dns"]), "userAccountControl": str(uac | 0x20), **u["attrs"]}
            if u["spns"] and u["sam"] != "krbtgt":
                new["servicePrincipalName"] = u["spns"]
            dn = dns[u["sam"]] = self.place(u, "user", u["cn"], new)
            if u["sam"] != "Guest":
                word = u["password"] or "aA1!" + secrets.token_urlsafe(24)
                self.put(dn, {"unicodePwd": ('"%s"' % word).encode("utf-16-le"), "pwdLastSet": ticks(u["set"])})
            if u["sam"] not in ("krbtgt", "Guest"):
                self.put(dn, {"userAccountControl": str(uac)})
            self.put(dn, {"lastLogon": ticks(u["last"]), "logonCount": str(u["logons"])})
        for c in f["computers"]:
            dns[c["name"] + "$"] = dn = self.place(c, "computer", c["name"], {
                "sAMAccountName": c["name"] + "$", "userAccountControl": "4096", "operatingSystem": c["os"], "operatingSystemVersion": c["version"],
                "dNSHostName": "%s.%s" % (c["name"].lower(), f["dns"]), **({"description": c["desc"]} if c["desc"] else {})})
        for g in f["groups"]:
            dns[g["name"]] = self.place(g, "group", g["name"], {"sAMAccountName": g["name"], "groupType": str(g["kind"]), "description": g["desc"]})
        for g in f["groups"]:
            have = {str(m).lower() for m in db.search(dns[g["name"]], ldb.SCOPE_BASE, attrs=["member"])[0].get("member", [])}
            add = [dns[m] for m in g["members"] if m in dns and dns[m].lower() not in have]
            if add:
                m = ldb.Message(ldb.Dn(db, dns[g["name"]]))
                m["member"] = ldb.MessageElement(add, ldb.FLAG_MOD_ADD, "member")
                db.modify(m)
        top = max(o["rid"] for kind in ("users", "computers", "groups") for o in f[kind] if o["rid"] < 100000)
        for r in db.search(self.base, ldb.SCOPE_SUBTREE, "(objectClass=rIDSet)", ["rIDNextRID"]):
            self.put(str(r.dn), {"rIDNextRID": str(top)})


def files(f):
    top = "%s/sysvol/%s/" % (LIB, f["dns"])
    seen = []
    for path, data, at in f["sysvol"]:
        full = top + path
        os.makedirs(full if data is None else os.path.dirname(full), exist_ok=True)
        if data is not None:
            with open(full, "wb") as out:
                out.write(base64.b64decode(data))
        while len(full) > len(top):                                            # the folders get the date of the policy, too
            seen.append((full, at))
            full = os.path.dirname(full)
    for full, at in seen:
        os.utime(full, (at, at))
    for path in FOLDERS:
        os.makedirs("/srv/c/" + path, exist_ok=True)
    for full, _, _ in os.walk("/srv/c"):
        os.utime(full, (f["born"], f["born"]))


def main():
    with open(sys.argv[1], encoding="utf-8") as src:
        f = json.load(src)
    if os.path.exists(CONF):
        os.unlink(CONF)
    domain(f)
    filler = Filler(f)
    filler.db.transaction_start()
    filler.run()
    filler.db.transaction_commit()
    files(f)
    with open(CONF, "w", encoding="utf-8") as out:
        out.write(SMB_CONF.format(realm=f["dns"].upper(), lib=LIB, **{k: v for k, v in f.items() if isinstance(v, str)}))


if __name__ == "__main__":
    main()

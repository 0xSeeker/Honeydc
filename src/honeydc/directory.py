# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""The company as Active Directory entries, and the search engine over them."""
import re
import time
import uuid

from . import ber, schema, sids
from .world import DAY, G_BUILTIN, NO_EXPIRE, Computer, Group, User

EPOCH = 11644473600
SCHEMA_GUIDS = {          # class or attribute -> (LDAP display name, schemaIDGUID); what collectors look up
    "User": ("user", "bf967aba-0de6-11d0-a285-00aa003049e2"),
    "Computer": ("computer", "bf967a86-0de6-11d0-a285-00aa003049e2"),
    "Group": ("group", "bf967a9c-0de6-11d0-a285-00aa003049e2"),
    "Domain-DNS": ("domainDNS", "19195a5b-6da0-11d0-afd3-00c04fd930c9"),
    "Organizational-Unit": ("organizationalUnit", "bf967aa5-0de6-11d0-a285-00aa003049e2"),
    "Group-Policy-Container": ("groupPolicyContainer", "f30e3bc2-9ff0-11d1-b603-0000f80367c1"),
    "Container": ("container", "bf967a8b-0de6-11d0-a285-00aa003049e2"),
    "Person": ("person", "bf967aa7-0de6-11d0-a285-00aa003049e2"),
    "ms-DS-Group-Managed-Service-Account": ("msDS-GroupManagedServiceAccount", "7b8b558a-93a5-4af7-adca-c017e67f1057"),
}
SCHEMA_ATTRS = {
    "Member": ("member", "bf9679c0-0de6-11d0-a285-00aa003049e2"),
    "Service-Principal-Name": ("servicePrincipalName", "f3a64788-5306-11d1-a9c5-0000f80367c1"),
    "GP-Link": ("gPLink", "f30e3bbe-9ff0-11d1-b603-0000f80367c1"),
    "Description": ("description", "bf967950-0de6-11d0-a285-00aa003049e2"),
    "ms-DS-Allowed-To-Act-On-Behalf-Of-Other-Identity": ("msDS-AllowedToActOnBehalfOfOtherIdentity",
                                                          "3f78c3e5-f79a-46bd-a0b8-9d18116ddc79"),
    "ms-DS-Key-Credential-Link": ("msDS-KeyCredentialLink", "5b47d60f-6090-40b2-9f37-2a4de88f3063"),
    "User-Account-Control": ("userAccountControl", "bf967a68-0de6-11d0-a285-00aa003049e2"),
}
FILTER_ITEM = re.compile(r"\s*([\w.;=-]*?)(:dn)?(?::([\w.-]+))?(:=|>=|<=|~=|=)([^()]*)\)")
CATEGORY_ALIAS = {"user": "person", "domain": "domain-dns", "domaindns": "domain-dns", "organizationalunit":
                  "organizational-unit", "grouppolicycontainer": "group-policy-container",
                  "trusteddomain": "trusted-domain"}
BIT_AND, BIT_OR, IN_CHAIN = "1.2.840.113556.1.4.803", "1.2.840.113556.1.4.804", "1.2.840.113556.1.4.1941"
ON_REQUEST = {"ntsecuritydescriptor", "tokengroups", "msds-principalname", "canonicalname", "parentguid",
              "msds-user-account-control-computed", "msds-replattributemetadata", "attributetypes", "objectclasses"}
GET_CHANGES, GET_CHANGES_ALL = "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2", "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2"


def stamp(t):
    return time.strftime("%Y%m%d%H%M%S.0Z", time.gmtime(t))


def ticks(t):
    return str((int(t) + EPOCH) * 10_000_000) if t else "0"


class Entry:
    __slots__ = ("dn", "low", "nc", "attrs", "names", "obj", "leaks", "acl")

    def __init__(self, dn, nc, attrs, obj=None, acl=None):
        self.dn, self.low, self.nc, self.obj, self.acl = dn, dn.lower(), nc, obj, acl
        self.attrs = attrs
        self.names = {k.lower(): k for k in attrs}
        self.leaks = {}                                         # attribute -> honeytoken shown in it

    def get(self, attr):
        k = self.names.get(attr.lower())
        return self.attrs[k] if k else None


class Directory:
    def __init__(self, world):
        self.w = world
        self.day = None
        self.entries = []
        self.refresh()

    def refresh(self, now=None):
        """Logon dates move once a day; everything else is fixed."""
        now = time.time() if now is None else now
        if int(now // DAY) != self.day:
            self.day = int(now // DAY)
            self.entries = self._build(self.day * DAY)
            self.by_dn = {e.low: e for e in self.entries}

    # --------------------------------------------------------------------------------------- content
    def _build(self, now):
        w, b = self.w, self.w.base
        self.cfg, self.schema = "CN=Configuration," + b, "CN=Schema,CN=Configuration," + b
        self.ncs = [b, self.cfg, self.schema, "DC=DomainDnsZones," + b, "DC=ForestDnsZones," + b]
        out, usn = [], [12000]
        adm, da, ea = "S-1-5-32-544", w.sid + "-512", w.sid + "-519"
        base_acl = [sids.ace(da, sids.FULL), sids.ace(sids.SYSTEM, sids.FULL), sids.ace(ea, sids.FULL, 0x12),
                    sids.ace(adm, 0xF01BD, 0x12), sids.ace(sids.AUTH_USERS, sids.READ),
                    sids.ace("S-1-5-32-554", sids.READ, 0x12)]

        def add(rdn, nc, classes, category, when, attrs=None, obj=None, acl=None, critical=False):
            dn = rdn if rdn.endswith(b) else "%s,%s" % (rdn, nc)
            name = dn.split(",")[0].split("=", 1)
            usn[0] += 17
            guid = w.guid("obj|" + dn.lower())
            a = {"objectClass": classes, name[0].lower() if name[0] != "CN" else "cn": [name[1]],
                 "distinguishedName": [dn], "instanceType": ["4"], "whenCreated": [stamp(when)],
                 "whenChanged": [stamp(min(now, when + (usn[0] % 90) * DAY))], "uSNCreated": [str(usn[0])],
                 "uSNChanged": [str(usn[0] * 7)], "name": [name[1]], "objectGUID": [guid.bytes_le],
                 "objectCategory": ["CN=%s,%s" % (category, self.schema)],
                 "dSCorePropagationData": [stamp(when), "16010101000000.0Z"]}
            if critical:
                a["isCriticalSystemObject"] = ["TRUE"]
                a["systemFlags"] = ["-1946157056"]
            a.update({k: v for k, v in (attrs or {}).items() if v})
            e = Entry(dn, nc, a, obj, base_acl + (acl or []))
            out.append(e)
            return e

        self._domain(add, now)
        self._accounts(add, now)
        self._policies(add)
        self._configuration(add)
        return out

    def _domain(self, add, now):
        w, b = self.w, self.w.base
        link = lambda ou: "".join("[LDAP://cn=%s,cn=policies,cn=system,%s;0]" % (g.guid, b) for g in w.gpos
                                  if g.link == ou)
        ntds = "CN=NTDS Settings,CN=%s,CN=Servers,CN=Default-First-Site-Name,CN=Sites,%s" % (w.host, self.cfg)
        add(b, b, ["top", "domain", "domainDNS"], "Domain-DNS", w.born, {
            "subRefs": ["DC=ForestDnsZones," + b, "DC=DomainDnsZones," + b, self.cfg], "instanceType": ["5"],
            "objectSid": [sids.pack(w.sid)], "auditingPolicy": [b"\x00\x01"], "creationTime": [ticks(now)],
            "forceLogoff": ["-9223372036854775808"], "lockoutDuration": ["-18000000000"],
            "lockOutObservationWindow": ["-18000000000"], "lockoutThreshold": ["0"], "maxPwdAge": ["-36288000000000"],
            "minPwdAge": ["-864000000000"], "minPwdLength": ["7"], "modifiedCountAtLastProm": ["0"],
            "nextRid": ["1000"], "pwdProperties": ["1"], "pwdHistoryLength": ["24"], "serverState": ["1"],
            "uASCompat": ["1"], "modifiedCount": ["1"], "nTMixedDomain": ["0"], "rIDManagerReference": [
                "CN=RID Manager$,CN=System," + b], "fSMORoleOwner": [ntds], "systemFlags": ["-1946157056"],
            "isCriticalSystemObject": ["TRUE"], "gPLink": [link("")], "masteredBy": [ntds],
            "ms-DS-MachineAccountQuota": ["10"], "msDS-Behavior-Version": ["7"], "msDS-PerUserTrustQuota": ["1"],
            "msDS-AllUsersTrustQuota": ["1000"], "msDS-PerUserTrustTombstonesQuota": ["10"], "msDs-masteredBy": [ntds],
            "msDS-IsDomainFor": [ntds], "msDS-NcType": ["0"]},
            acl=[sids.ace(s, 0x100, 0, g) for s in ("S-1-5-32-544", sids.ENTERPRISE_DCS)
                 for g in (GET_CHANGES, GET_CHANGES_ALL)])
        con = lambda rdn, desc="", cls="container", cat="Container", **kw: add(
            rdn + "," + b, b, ["top", cls], cat, w.born, dict({"description": [desc] if desc else None,
                                                               "showInAdvancedViewOnly": ["TRUE"]}, **kw), critical=True)
        con("CN=Users", "Default container for upgraded user accounts")
        con("CN=Computers", "Default container for upgraded computer accounts")
        con("CN=Builtin", "", "builtinDomain", "Builtin-Domain", objectSid=[sids.pack("S-1-5-32")])
        con("CN=ForeignSecurityPrincipals", "Default container for security identifiers (SIDs) associated with objects "
                                            "from external, trusted domains")
        con("CN=Managed Service Accounts", "Default container for managed service accounts")
        con("CN=Keys", "Default container for key credential objects")
        con("CN=LostAndFound", "Default container for orphaned objects", "lostAndFound", "Lost-And-Found")
        con("CN=NTDS Quotas", "Quota specifications container", "msDS-QuotaContainer", "ms-DS-Quota-Container")
        con("CN=Program Data", "Default location for storage of application data.")
        con("CN=Microsoft,CN=Program Data", "Default location for storage of Microsoft application data.")
        con("CN=TPM Devices", "", "msTPM-InformationObjectsContainer", "ms-TPM-Information-Objects-Container")
        con("CN=Infrastructure", "", "infrastructureUpdate", "Infrastructure-Update", fSMORoleOwner=[ntds])
        con("CN=System", "Builtin system settings")
        for n in ("AdminSDHolder", "Policies", "WMIPolicy", "Password Settings Container", "Meetings", "MicrosoftDNS",
                  "IP Security", "DFSR-GlobalSettings", "RpcServices", "WinsockServices", "File Replication Service"):
            con("CN=%s,CN=System" % n)
        con("CN=RID Manager$,CN=System", "", "rIDManager", "RID-Manager", fSMORoleOwner=[ntds],
            rIDAvailablePool=["4611686014132422209"])
        for s in (sids.EVERYONE, sids.ANONYMOUS, sids.AUTH_USERS, "S-1-5-4", sids.ENTERPRISE_DCS, "S-1-5-17"):
            groups = {sids.EVERYONE: ("Pre-Windows 2000 Compatible Access",),
                      sids.ANONYMOUS: ("Pre-Windows 2000 Compatible Access",),
                      sids.AUTH_USERS: ("Pre-Windows 2000 Compatible Access", "Users"), "S-1-5-4": ("Users",),
                      sids.ENTERPRISE_DCS: ("Windows Authorization Access Group",), "S-1-5-17": ("IIS_IUSRS",)}[s]
            add("CN=%s,CN=ForeignSecurityPrincipals,%s" % (s, b), b, ["top", "foreignSecurityPrincipal"],
                "Foreign-Security-Principal", w.born, {"objectSid": [sids.pack(s)], "memberOf": [
                    w.dn(w.groups[g]) for g in groups]})
        self.fsp = {}
        for s, names in ((sids.EVERYONE, 1), (sids.ANONYMOUS, 1), (sids.AUTH_USERS, 3), ("S-1-5-4", 2)):
            dn = "CN=%s,CN=ForeignSecurityPrincipals,%s" % (s, b)
            if names & 1:
                self.fsp.setdefault("Pre-Windows 2000 Compatible Access", []).append(dn)
            if names & 2:
                self.fsp.setdefault("Users", []).append(dn)
        ous = {"OU=Domain Controllers": "Default container for domain controllers", "OU=Servers": "Member servers",
               "OU=Workstations": "PCs and laptops", "OU=" + w.company: ""}
        for o in [u.ou for u in w.users.values()] + [g.ou for g in w.groups.values()]:
            parts = o.split(",")
            for i in range(len(parts)):
                if parts[i].startswith("OU="):
                    ous.setdefault(",".join(parts[i:]), "")
        for o in sorted(ous, key=lambda x: x.count(",")):
            add(o + "," + b, b, ["top", "organizationalUnit"], "Organizational-Unit", w.born + DAY,
                {"description": [ous[o]] if ous[o] else None, "gPLink": [link(o)] if link(o) else None})

    def _accounts(self, add, now):
        w, b = self.w, self.w.base
        dns = {}
        for d in (w.users, w.computers):
            for o in d.values():
                dns[o.sam] = w.dn(o)
        for g in w.groups.values():
            dns[g.name] = w.dn(g)
        of = {}
        for g in w.groups.values():
            for m in g.members:
                of.setdefault(m, []).append(w.dn(g))
        t = w.tokens["ldap"]
        helpdesk = w.sid + "-%d" % w.groups["GG_IT"].rid
        for u in w.users.values():
            last, secret = w.last_logon(u, now), u.uac & NO_EXPIRE
            a = {"givenName": [u.first], "sn": [u.last], "displayName": [u.cn] if u.first else None,
                 "initials": None, "description": [u.desc], "title": [u.title], "department": [u.dept],
                 "company": [w.company] if u.dept else None, "l": [u.city], "telephoneNumber": [u.phone],
                 "physicalDeliveryOfficeName": [u.city],
                 "mail": ["%s@%s" % (u.sam, w.dns)] if u.dept else None,
                 "manager": [dns[u.manager]] if u.manager else None, "sAMAccountName": [u.sam],
                 "sAMAccountType": ["805306368"], "userPrincipalName": ["%s@%s" % (u.sam, w.dns)] if u.rid > 1000 else None,
                 "objectSid": [sids.pack(w.sid_of(u))], "userAccountControl": [str(u.uac)],
                 "primaryGroupID": ["514" if u.rid == 501 else "513"], "badPwdCount": ["0"], "codePage": ["0"],
                 "countryCode": ["0"], "badPasswordTime": ["0"], "lastLogoff": ["0"], "lastLogon": [ticks(last)],
                 "lastLogonTimestamp": [ticks(last)] if last else None, "logonCount": [str(u.logons)],
                 "pwdLastSet": [ticks(w.password_set(u, now))] if u.rid != 501 else ["0"],
                 "accountExpires": ["9223372036854775807" if secret else "0"], "memberOf": of.get(u.sam),
                 "servicePrincipalName": list(u.spns), "adminCount": ["1"] if u.admin else None}
            a = {k: v for k, v in a.items() if v and v != [""]}
            e = add(w.dn(u), b, ["top", "person", "organizationalPerson", "user"], "Person", u.created, a, u,
                    [sids.ace(helpdesk, 0x100, 0, "00299570-246d-11d0-a768-00aa006e0529")] if u.dept else None,
                    critical=u.rid < 1000)
            if u.token is t:
                e.leaks["description"] = t
        for c in w.computers.values():
            last = w.last_logon(c, now)
            e = add(w.dn(c), b, ["top", "person", "organizationalPerson", "user", "computer"], "Computer", c.created, {
                "description": [c.desc] if c.desc else None, "sAMAccountName": [c.sam], "sAMAccountType": ["805306369"],
                "objectSid": [sids.pack(w.sid_of(c))], "userAccountControl": ["532480" if c.dc else "4096"],
                "primaryGroupID": ["516" if c.dc else "515"], "dNSHostName": ["%s.%s" % (c.name.lower(), w.dns)],
                "operatingSystem": [c.os], "operatingSystemVersion": [c.version], "badPwdCount": ["0"], "codePage": ["0"],
                "countryCode": ["0"], "lastLogon": [ticks(last)], "lastLogonTimestamp": [ticks(last)],
                "logonCount": [str(c.rid * 37 % 900 + 60)], "pwdLastSet": [ticks(max(c.created, last - 9 * DAY))],
                "accountExpires": ["9223372036854775807"], "localPolicyFlags": ["0"],
                "msDS-SupportedEncryptionTypes": ["28"], "servicePrincipalName": list(c.spns), "memberOf": of.get(c.sam),
                "serverReferenceBL": ["CN=%s,CN=Servers,CN=Default-First-Site-Name,CN=Sites,%s" % (c.name, self.cfg)]
                if c.dc else None}, c, critical=c.dc)
            if t.password in c.desc:
                e.leaks["description"] = t
        for g in w.groups.values():
            sid, kind = w.sid_of(g), "268435456" if g.kind in (-2147483646, -2147483640) else "536870912"
            e = add(w.dn(g), b, ["top", "group"], "Group", g.created, {
                "description": [g.desc], "member": [dns[m] for m in g.members] + self.fsp.get(g.name, []),
                "memberOf": of.get(g.name), "sAMAccountName": [g.name], "sAMAccountType": [kind],
                "objectSid": [sids.pack(sid)], "groupType": [str(g.kind)], "adminCount": ["1"] if g.admin else None}, g,
                critical=g.rid < 1000)
            if t.password in g.desc:
                e.leaks["description"] = t

    def _policies(self, add):
        w, b = self.w, self.w.base
        for g in w.gpos:
            dn = "CN=%s,CN=Policies,CN=System,%s" % (g.guid, b)
            add(dn, b, ["top", "container", "groupPolicyContainer"], "Group-Policy-Container", g.created, {
                "displayName": [g.name], "flags": ["0"], "versionNumber": [str(g.version)],
                "gPCFunctionalityVersion": ["2"], "showInAdvancedViewOnly": ["TRUE"],
                "gPCFileSysPath": ["\\\\%s\\sysvol\\%s\\Policies\\%s" % (w.dns, w.dns, g.guid)],
                "gPCMachineExtensionNames": ["[{17D89FEC-5C44-4972-B12D-241CAEF74509}{79F92669-4224-476C-9C5C-6EFB4D87DF4A}]"
                                             if g.kind == "gpp" else
                                             "[{35378EAC-683F-11D2-A89A-00C04FBBCFA2}{53D6AB1B-2488-11D1-A28C-00C04FB94F17}]"]},
                critical=g.kind.startswith("default"))
            for side in ("Machine", "User"):
                add("CN=%s,%s" % (side, dn), b, ["top", "container"], "Container", g.created,
                    {"showInAdvancedViewOnly": ["TRUE"]})

    def _configuration(self, add):
        w, b, cfg = self.w, self.w.base, self.cfg
        ntds = "CN=NTDS Settings,CN=%s,CN=Servers,CN=Default-First-Site-Name,CN=Sites,%s" % (w.host, cfg)
        c = lambda dn, cls, cat, **a: add(dn, cfg, ["top"] + cls, cat, w.born, a)
        c(cfg, ["configuration"], "Configuration", instanceType=["13"], subRefs=[self.schema])
        c("CN=Sites," + cfg, ["sitesContainer"], "Sites-Container")
        c("CN=Default-First-Site-Name,CN=Sites," + cfg, ["site"], "Site")
        c("CN=Servers,CN=Default-First-Site-Name,CN=Sites," + cfg, ["serversContainer"], "Servers-Container")
        c("CN=%s,CN=Servers,CN=Default-First-Site-Name,CN=Sites,%s" % (w.host, cfg), ["server"], "Server",
          dNSHostName=[w.fqdn], serverReference=[w.dn(w.computers[w.host])])
        c(ntds, ["applicationSettings", "nTDSDSA"], "NTDS-DSA", options=["1"], **{
            "msDS-Behavior-Version": ["7"], "invocationId": [w.guid("invocation").bytes_le], "hasMasterNCs": self.ncs[:3],
            "dMDLocation": [self.schema], "objectGUID": [w.guid("dsa").bytes_le]})
        c("CN=Subnets,CN=Sites," + cfg, ["subnetContainer"], "Subnet-Container")
        c("CN=Services," + cfg, ["container"], "Container")
        c("CN=Windows NT,CN=Services," + cfg, ["container"], "Container")
        c("CN=Directory Service,CN=Windows NT,CN=Services," + cfg, ["nTDSService"], "NTDS-Service",
          dSHeuristics=["0000002"], tombstoneLifetime=["180"], sPNMappings=["host=alerter,appmgmt,cisvc,clipsrv,browser,"
          "dhcp,dnscache,replicator,eventlog,eventsystem,policyagent,oakley,dmserver,dns,mcsvc,fax,msiserver,ias,"
          "messenger,netlogon,netman,netdde,netddedsm,nmagent,plugplay,protectedstorage,rasman,rpclocator,rpc,rpcss,"
          "remoteaccess,rsvp,samss,scardsvr,scesrv,seclogon,scm,dcom,cifs,spooler,snmp,schedule,tapisrv,trksvr,trkwks,"
          "ups,time,wins,www,http,w3svc,iisadmin,msdtc"])
        parts = "CN=Partitions," + cfg
        c(parts, ["crossRefContainer"], "Cross-Ref-Container", fSMORoleOwner=[ntds], **{"msDS-Behavior-Version": ["7"]})
        for cn, nc, extra in ((w.netbios, b, {"nETBIOSName": [w.netbios], "dnsRoot": [w.dns], "systemFlags": ["3"],
                                              "msDS-Behavior-Version": ["7"]}),
                              ("Enterprise Configuration", cfg, {"dnsRoot": [w.dns], "systemFlags": ["1"]}),
                              ("Enterprise Schema", self.schema, {"dnsRoot": [w.dns], "systemFlags": ["1"]}),
                              (str(w.guid("dz")), self.ncs[3], {"dnsRoot": ["DomainDnsZones." + w.dns],
                                                                "systemFlags": ["5"]}),
                              (str(w.guid("fz")), self.ncs[4], {"dnsRoot": ["ForestDnsZones." + w.dns],
                                                                "systemFlags": ["5"]})):
            c("CN=%s,%s" % (cn, parts), ["crossRef"], "Cross-Ref", nCName=[nc], **extra)
        c("CN=Extended-Rights," + cfg, ["container"], "Container")
        for cn, name, guid in (("DS-Replication-Get-Changes", "Replicating Directory Changes", GET_CHANGES),
                               ("DS-Replication-Get-Changes-All", "Replicating Directory Changes All", GET_CHANGES_ALL),
                               ("User-Force-Change-Password", "Reset Password", "00299570-246d-11d0-a768-00aa006e0529")):
            c("CN=%s,CN=Extended-Rights,%s" % (cn, cfg), ["controlAccessRight"], "Control-Access-Right",
              displayName=[name], rightsGuid=[guid], validAccesses=["256"])
        add(self.schema, self.schema, ["top", "dMD"], "DMD", w.born, {"objectVersion": ["88"], "fSMORoleOwner": [ntds],
                                                                    "instanceType": ["13"]})
        add("CN=Aggregate", self.schema, ["top", "subSchema"], "SubSchema", w.born, {"systemFlags": ["134217744"]})
        for table, cls, cat in ((SCHEMA_GUIDS, "classSchema", "Class-Schema"), (SCHEMA_ATTRS, "attributeSchema",
                                                                               "Attribute-Schema")):
            for cn, (ldap, guid) in table.items():
                add("CN=%s,%s" % (cn, self.schema), self.schema, ["top", cls], cat, w.born, {
                    "lDAPDisplayName": [ldap], "adminDisplayName": [cn], "schemaIDGUID": [uuid.UUID(guid).bytes_le]})

    def root_dse(self, gc=False):
        w, b = self.w, self.w.base
        srv = "CN=%s,CN=Servers,CN=Default-First-Site-Name,CN=Sites,%s" % (w.host, self.cfg)
        usn = str(204871 + int(time.time() - w.created) // 37)
        return {
            "domainFunctionality": ["7"], "forestFunctionality": ["7"], "domainControllerFunctionality": ["7"],
            "rootDomainNamingContext": [b], "ldapServiceName": ["%s:%s$@%s" % (w.dns, w.host.lower(), w.realm)],
            "isGlobalCatalogReady": ["TRUE"], "supportedSASLMechanisms": ["GSSAPI", "GSS-SPNEGO", "EXTERNAL",
                                                                          "DIGEST-MD5"],
            "supportedLDAPVersion": ["3", "2"], "supportedLDAPPolicies": [
                "MaxPoolThreads", "MaxPercentDirSyncRequests", "MaxDatagramRecv", "MaxReceiveBuffer", "InitRecvTimeout",
                "MaxConnections", "MaxConnIdleTime", "MaxPageSize", "MaxBatchReturnMessages", "MaxQueryDuration",
                "MaxDirSyncDuration", "MaxTempTableSize", "MaxResultSetSize", "MinResultSets", "MaxResultSetsPerConn",
                "MaxNotificationPerConn", "MaxValRange", "MaxValRangeTransitive", "ThreadMemoryLimit",
                "SystemMemoryLimitPercent"],
            "supportedControl": ["1.2.840.113556.1.4.%d" % n for n in (
                319, 801, 473, 528, 417, 619, 841, 529, 805, 521, 970, 1338, 474, 1339, 1340, 1413)] + [
                "2.16.840.1.113730.3.4.9", "2.16.840.1.113730.3.4.10"] + ["1.2.840.113556.1.4.%d" % n for n in (
                    1504, 1852, 802, 1907, 1948, 1974, 1341, 2026, 2064, 2065, 2066, 2090, 2205, 2204, 2206, 2211, 2239,
                    2255, 2256, 2309, 2330, 2354)],
            "supportedCapabilities": ["1.2.840.113556.1.4.%d" % n for n in (800, 1670, 1791, 1935, 2080, 2237)],
            "subschemaSubentry": ["CN=Aggregate," + self.schema], "serverName": [srv],
            "schemaNamingContext": [self.schema], "namingContexts": self.ncs, "isSynchronized": ["TRUE"],
            "highestCommittedUSN": [usn], "dsServiceName": ["CN=NTDS Settings," + srv], "dnsHostName": [w.fqdn],
            "defaultNamingContext": [b], "currentTime": [stamp(time.time())], "configurationNamingContext": [self.cfg]}

    # --------------------------------------------------------------------------------------- search
    def nc_of(self, low):
        best = ""
        for nc in self.ncs:
            n = nc.lower()
            if (low == n or low.endswith("," + n)) and len(n) > len(best):
                best = n
        return best

    def search(self, base, scope, flt, all_ncs=False):
        """-> (entries, None) or (None, closest existing DN) when base does not exist."""
        self.refresh()
        low = ",".join(p.strip() for p in base.lower().split(","))
        if low.startswith("<sid=") or low.startswith("<guid="):
            low = self._special(low)
        top = self.by_dn.get(low)
        if top is None and not (all_ncs and not low):
            if low in (n.lower() for n in self.ncs):                 # DNS partitions exist but show nothing
                return [], None
            while "," in low and low not in self.by_dn:
                low = low.split(",", 1)[1]
            return None, self.by_dn[low].dn if low in self.by_dn else ""
        if scope == 0:
            pool = [top] if top else []
        else:
            suffix = "," + low if low else ""
            nc = self.nc_of(low)
            pool = [e for e in self.entries if (all_ncs or e.nc.lower() == nc) and (
                (e.low.split(",", 1)[-1] == low and e.low != low) if scope == 1 else
                (e.low == low or e.low.endswith(suffix)))]
        return [e for e in pool if self.match(flt, e)], None

    def _special(self, low):
        kind, val = low[1:-1].split("=", 1)
        if kind == "guid" and "-" in val:                               # as text, not as the bytes in hexadecimal
            try:
                val = uuid.UUID(val).bytes_le.hex()
            except ValueError:
                return low
        for e in self.entries:
            if kind == "sid" and e.get("objectSid"):
                raw = e.get("objectSid")[0]
                if sids.unpack(raw).lower() == val or raw.hex() == val:
                    return e.low
            elif kind == "guid" and e.get("objectGUID")[0].hex() == val:
                return e.low
        return low

    def texts(self, e, attr):
        a = attr.split(";")[0].lower()
        out = []
        for x in e.get(a) or []:
            if isinstance(x, bytes):
                x = sids.unpack(x) if a == "objectsid" else x.decode("latin-1")
            out.append(x.lower())
        if a == "objectcategory":
            out += [x.split(",")[0][3:] for x in out]
        return out

    def match(self, f, e, depth=0):
        tag, val = f
        if depth > 50:
            raise ValueError("filter too deep")
        if tag == 0xA0:
            return all(self.match(x, e, depth + 1) for x in ber.children(val))
        if tag == 0xA1:
            return any(self.match(x, e, depth + 1) for x in ber.children(val))
        if tag == 0xA2:
            return not self.match(ber.children(val)[0], e, depth + 1)
        if tag == 0x87:
            return e.get(val.decode("utf-8", "replace")) is not None
        if tag in (0xA3, 0xA5, 0xA6, 0xA8):
            (_, a), (_, raw) = ber.children(val)[:2]
            a, v = a.decode("utf-8", "replace").lower(), raw.decode("utf-8", "replace").lower()
            if a == "anr":
                return any(t.startswith(v.lstrip("=")) for n in ("samaccountname", "displayname", "givenname", "sn", "name",
                                                                 "mail") for t in self.texts(e, n))
            if a in ("objectsid", "objectguid") and not v.startswith("s-1-"):
                return raw in (e.get(a) or [])
            vals = self.texts(e, a)
            if a == "objectcategory":
                v = CATEGORY_ALIAS.get(v, v)
            if tag in (0xA5, 0xA6):
                try:
                    vals, v = [int(x) for x in vals], int(v)
                except ValueError:
                    pass
                return any(x >= v if tag == 0xA5 else x <= v for x in vals)
            return v in vals
        if tag == 0xA4:
            parts = ber.children(val)
            subs = [(t, s.decode("utf-8", "replace").lower()) for t, s in ber.children(parts[1][1])]
            return any(_substrings(x, subs) for x in self.texts(e, parts[0][1].decode("utf-8", "replace")))
        if tag == 0xA9:
            return self._extensible(val, e)
        return False

    def _extensible(self, val, e):
        parts = {t: v.decode("utf-8", "replace") for t, v in ber.children(val)}
        rule, attr, value = parts.get(0x81), parts.get(0x82, "").lower(), parts.get(0x83, "")
        if rule in (BIT_AND, BIT_OR):
            try:
                want, nums = int(value), [int(x) for x in self.texts(e, attr)]
            except ValueError:
                return False
            return any((n & want) == want if rule == BIT_AND else bool(n & want) for n in nums)
        if rule == IN_CHAIN and attr == "memberof" and isinstance(e.obj, (User, Computer, Group)):
            name = getattr(e.obj, "sam", None) or e.obj.name
            return value.lower() in (self.w.dn(g).lower() for g in self.w.groups_of(name, nested=True))
        return value.lower() in self.texts(e, attr)

    # --------------------------------------------------------------------------------------- output
    def attributes(self, e, wanted, types_only=False, sd_parts=None, scope=2):
        """[(name as the client should see it, values)] and the honeytokens shown."""
        w = e.names if isinstance(e, Entry) else {k.lower(): k for k in e}
        src = e.attrs if isinstance(e, Entry) else e
        asked = {}
        for a in wanted:
            asked[a.split(";")[0].lower()] = a
        out, leaked = [], []
        everything = not wanted or "*" in asked
        for low, name in w.items():
            if not everything and low not in asked:
                continue
            shown = name
            if ";range=" in asked.get(low, "").lower():
                shown = name + ";range=0-*"
            out.append((shown, [] if types_only else src[name]))
            if not types_only and isinstance(e, Entry) and low in e.leaks:
                leaked.append(e.leaks[low])
        if isinstance(e, Entry):
            if everything and sd_parts is not None:                 # "*" includes it when the SD flags control is sent
                asked.setdefault("ntsecuritydescriptor", "nTSecurityDescriptor")
            for low in ON_REQUEST & set(asked):
                v = self._computed(low, e, 7 if sd_parts is None else sd_parts, scope)
                if v:
                    out.append((asked[low], v))
        return out, leaked

    def _computed(self, low, e, sd_parts, scope):
        w = self.w
        if low == "ntsecuritydescriptor":
            return [sids.descriptor(w.sid + "-512", w.sid + "-512", e.acl, isinstance(e.obj, User) and e.obj.admin,
                                    sd_parts)]
        if low == "tokengroups" and scope == 0 and isinstance(e.obj, User):
            return [sids.pack(w.sid_of(g)) for g in w.groups_of(e.obj.sam, nested=True)] + [sids.pack(w.sid + "-513")]
        if low == "msds-principalname" and e.get("sAMAccountName"):
            return ["%s\\%s" % ("BUILTIN" if isinstance(e.obj, Group) and e.obj.kind == G_BUILTIN else w.netbios,
                                e.get("sAMAccountName")[0])]
        if low == "canonicalname":
            path = [p.split("=", 1)[1] for p in e.dn[:-len(w.base)].rstrip(",").split(",") if p]
            return ["/".join([w.dns] + path[::-1])]
        if low in ("attributetypes", "objectclasses") and e.low.startswith("cn=aggregate,cn=schema,"):
            return schema.load()[low == "objectclasses"]
        if low == "msds-user-account-control-computed":
            return ["0"]
        return None


def _substrings(x, subs):
    pos = 0
    for t, s in subs:
        if t == 0x80:
            if not x.startswith(s):
                return False
            pos = len(s)
        elif t == 0x81:
            i = x.find(s, pos)
            if i < 0:
                return False
            pos = i + len(s)
        elif not x[pos:].endswith(s):
            return False
    return True


def parse_filter(text):
    """A filter as typed (RFC 4515) -> (tag, content), as it travels in LDAP. The opposite of filter_text()."""
    f, pos = _parse_filter(text.strip(), 0, 0)
    if text.strip()[pos:]:
        raise ValueError("text after the filter")
    return f


def _parse_filter(s, i, depth):
    if depth > 40:
        raise ValueError("filter too deep")
    if s[i:i + 1] != "(":
        raise ValueError("filter: ( expected")
    i += 1
    if s[i:i + 1] in ("&", "|", "!"):
        tag, parts, i = {"&": 0xA0, "|": 0xA1, "!": 0xA2}[s[i]], [], i + 1
        while s[i:i + 1] == "(":
            f, i = _parse_filter(s, i, depth + 1)
            parts.append(ber.enc(*f))
        if s[i:i + 1] != ")" or not parts or tag == 0xA2 and len(parts) != 1:
            raise ValueError("filter: ) expected")
        return (tag, b"".join(parts)), i + 1
    m = FILTER_ITEM.match(s, i)
    if not m:
        raise ValueError("filter: not a comparison")
    attr, dn, rule, op, value = m.groups()
    a, v = ber.octets(attr.encode()), [_unescape(x) for x in value.split("*")]
    if op == ":=":
        parts = [(0x81, rule), (0x82, attr)]
        body = b"".join(ber.enc(t, x.encode()) for t, x in parts if x) + ber.enc(0x83, b"*".join(v))
        f = 0xA9, body + (ber.enc(0x84, b"\xff") if dn else b"")
    elif dn or rule or not attr:
        raise ValueError("filter: rule without :=")
    elif op != "=" or len(v) == 1:
        f = {"=": 0xA3, ">=": 0xA5, "<=": 0xA6, "~=": 0xA8}[op], a + ber.octets(b"*".join(v))
    elif value == "*":
        f = 0x87, attr.encode()
    else:
        kinds = [0x80] + [0x81] * (len(v) - 2) + [0x82]
        f = 0xA4, a + ber.seq(*(ber.enc(k, x) for k, x in zip(kinds, v, strict=True) if x))
    return f, m.end()


def _unescape(text):
    return re.sub(rb"\\([0-9A-Fa-f]{2})", lambda m: bytes([int(m[1], 16)]), text.encode("utf-8", "replace"))


def filter_text(f, depth=0):
    """The filter as typed, for the log."""
    tag, val = f
    if depth > 20:
        return "..."
    d = lambda b: b.decode("utf-8", "backslashreplace")
    try:
        if tag in (0xA0, 0xA1):
            return "(%s%s)" % ("&" if tag == 0xA0 else "|", "".join(filter_text(x, depth + 1) for x in ber.children(val)))
        if tag == 0xA2:
            return "(!%s)" % filter_text(ber.children(val)[0], depth + 1)
        if tag == 0x87:
            return "(%s=*)" % d(val)
        k = ber.children(val)
        op = {0xA3: "=", 0xA5: ">=", 0xA6: "<=", 0xA8: "~="}.get(tag)
        if op:
            return "(%s%s%s)" % (d(k[0][1]), op, d(k[1][1]))
        if tag == 0xA9:
            p = {t: d(v) for t, v in k}
            return "(%s%s:=%s)" % (p.get(0x82, ""), ":" + p[0x81] if 0x81 in p else "", p.get(0x83, ""))
        if tag == 0xA4:
            subs = ber.children(k[1][1])
            text = "*".join(d(s) for _, s in subs)
            return "(%s=%s%s%s)" % (d(k[0][1]), "" if subs[0][0] == 0x80 else "*", text, "" if subs[-1][0] == 0x82 else "*")
    except (ValueError, IndexError):
        pass
    return "(?0x%02x)" % tag

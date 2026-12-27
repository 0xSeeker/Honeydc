# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""The calls of AD web services that only Microsoft's PowerShell module makes ([MS-ADCAP]): Get-ADDomain, Get-ADForest,
Get-ADDomainController, Get-ADGroupMember, Get-ADPrincipalGroupMembership, Set-ADAccountPassword and a few more. Each
function takes the session and the SOAP body and returns the body of the answer."""
import base64
import uuid

from . import kpasswd_proto, sids
from .adws_soap import DENIED, MS, NS, Fault, spaces
from .nbfx import node

NIL = {"xsi:nil": "true"}
ROLES = ("SchemaMaster", "DomainNamingMaster", "PDCEmulator", "RIDMaster", "InfrastructureMaster")
SCOPES = {2: "Global", 4: "DomainLocal", 8: "Universal"}


def _reply(name, *children):
    return [node(name + "Response", *children, xmlns={"": NS["ca"]})]


def _tag(name, value):
    return node(name, more=NIL) if value is None else node(name, str(value))


def _tags(pairs):
    return [v if isinstance(v, tuple) else _tag(k, v) for k, v in pairs]


def _strings(name, values):
    """An array of strings; empty ones are sent as nil."""
    return node(name, *(node("sera:string", v) for v in values), xmlns=spaces("sera"), more={} if values else NIL)


def _param(body, name):
    return (body.findtext(".//{%s}%s" % (NS["ca"], name)) or "").strip()


def _guid(e, attr="objectGUID"):
    return str(uuid.UUID(bytes_le=e.get(attr)[0]))


def _wrong(call, reason, ldap=None):
    return Fault(MS + "/Data/fault", "ca:%sFault" % call, reason, True, ldap, detail=call + "Fault", space=NS["ca"])


def _principal(s, kind, e):
    sid, extra = e.get("objectSid"), []
    if kind == "ActiveDirectoryGroup":
        extra = [("GroupScope", SCOPES.get(int(e.get("groupType")[0]) & 14, "Global")), ("GroupType", "Security")]
    return node(kind, *_tags([
        ("DistinguishedName", e.dn), ("Name", e.get("name")[0]), ("ObjectClass", e.get("objectClass")[-1]), ("ObjectGuid", _guid(e)),
        ("", _strings("ObjectTypes", e.get("objectClass"))), ("ReferenceServer", s.w.dns),
        ("SID", base64.b64encode(sid[0]).decode() if sid else None), ("SamAccountName", (e.get("sAMAccountName") or [None])[0]), *extra]))


# ------------------------------------------------------------------------------------ topology

def get_version(s, body):
    return _reply("GetVersion", node("VersionMajor", "1"), node("VersionMinor", "1"),
                  node("VersionString", "Active Directory Web Services v1.1"))


def get_domain(s, body):
    w, b, e = s.w, s.w.base, s.object(s.w.base)
    seen = [x.split(";")[0][7:].split("]")[0] for x in "".join(e.get("gPLink") or []).split("[") if x]
    return _reply("GetADDomain", node("Domain", *_tags([
        ("DistinguishedName", b), ("Name", e.get("name")[0]), ("ObjectClass", "domainDNS"), ("ObjectGuid", _guid(e)),
        ("", _strings("ObjectTypes", e.get("objectClass"))), ("ReferenceServer", w.dns), ("DNSRoot", w.dns),
        ("DeletedObjectsContainer", "CN=Deleted Objects," + b), ("LostAndFoundContainer", "CN=LostAndFound," + b),
        ("QuotasContainer", "CN=NTDS Quotas," + b), ("", _strings("ReadOnlyReplicaDirectoryServer", [])),
        ("", _strings("ReplicaDirectoryServer", [w.fqdn])), ("", _strings("SubordinateReferences", e.get("subRefs"))),
        ("", _strings("AllowedDNSSuffixes", [])), ("", _strings("AppliedGroupPolicies", seen)), ("", _strings("ChildDomains", [])),
        ("ComputersContainer", "CN=Computers," + b), ("DomainControllersContainer", "OU=Domain Controllers," + b), ("DomainMode", 7),
        ("DomainSID", base64.b64encode(sids.pack(w.sid)).decode()), ("ForeignSecurityPrincipalsContainer", "CN=ForeignSecurityPrincipals," + b),
        ("Forest", w.dns), ("InfrastructureMaster", w.fqdn), ("LastLogonReplicationInterval", None), ("ManagedBy", None),
        ("NetBIOSName", w.netbios), ("PDCEmulator", w.fqdn), ("ParentDomain", None), ("RIDMaster", w.fqdn),
        ("SystemsContainer", "CN=System," + b), ("UsersContainer", "CN=Users," + b)]), xmlns=spaces("xsi")))


def get_forest(s, body):
    w = s.w
    return _reply("GetADForest", node("Forest", *_tags([
        ("", _strings("ApplicationPartitions", s.d.ncs[:2:-1])), ("", _strings("CrossForestReferences", [])), ("DomainNamingMaster", w.fqdn),
        ("", _strings("Domains", [w.dns])), ("ForestMode", 7), ("", _strings("GlobalCatalogs", [w.fqdn])), ("Name", w.dns),
        ("RootDomain", w.dns), ("", _strings("SPNSuffixes", [])), ("SchemaMaster", w.fqdn),
        ("", _strings("Sites", ["Default-First-Site-Name"])), ("", _strings("UPNSuffixes", []))]), xmlns=spaces("xsi")))


def get_controller(s, body):
    w, asked = s.w, [x.text or "" for x in body.iter("{%s}string" % NS["sera"])]
    server = "CN=%s,CN=Servers,CN=Default-First-Site-Name,CN=Sites,CN=Configuration,%s" % (w.host, w.base)
    e, dsa = s.object(server), s.object("CN=NTDS Settings," + server)
    if asked and dsa.low not in (x.strip().lower() for x in asked):
        return _reply("GetADDomainController", node("DomainControllers", xmlns=spaces("xsi")))
    return _reply("GetADDomainController", node("DomainControllers", node("ActiveDirectoryDomainController", *_tags([
        ("DefaultPartition", w.base), ("HostName", w.fqdn), ("InvocationId", _guid(dsa, "invocationId")), ("LdapPort", 389),
        ("NTDSSettingsObjectDN", dsa.dn), ("Name", w.host),
        ("", node("OperationMasterRole", *(node("ActiveDirectoryOperationMasterRole", r) for r in ROLES))),
        ("", _strings("Partitions", s.d.ncs[::-1])), ("ServerObjectDN", server), ("ServerObjectGuid", _guid(e)),
        ("Site", "Default-First-Site-Name"), ("SslPort", 636), ("ComputerDN", w.dn(w.dc)), ("Domain", w.dns), ("Enabled", "true"),
        ("Forest", w.dns), ("IsGlobalCatalog", "true"), ("IsReadOnly", "false"), ("OSHotFix", None), ("OSName", w.dc.os),
        ("OSServicepack", None), ("OSVersion", w.dc.version)])), xmlns=spaces("xsi")))


def move_role(s, body):
    s.change("move-role", _param(body, "OperationMasterRole"))
    return _reply("MoveADOperationMasterRole", node("WasSeized", "true" if _param(body, "Seize") == "true" else "false"))


def optional_feature(s, body):
    s.change("optional-feature", _param(body, "DistinguishedName"))
    return _reply("ChangeOptionalFeature")


# ------------------------------------------------------------------------------------ accounts

def group_members(s, body):
    e = s.object(_param(body, "GroupDN"))
    if e.get("objectClass")[-1] != "group":
        raise _wrong("GetADGroupMember", "The operation failed because of a bad parameter.",
                     (32, 8240, "The object does not exist.", "", ""))
    out, todo, seen = [], [e], {e.low}
    while todo:
        g = todo.pop(0)
        rid = str(sids.unpack(g.get("objectSid")[0])).rsplit("-", 1)[-1]
        found = [s.d.by_dn[m.lower()] for m in g.get("member") or [] if m.lower() in s.d.by_dn]
        for m in found + [x for x in s.d.entries if x.get("primaryGroupID") == [rid]]:
            if m.low in seen:
                continue
            seen.add(m.low)
            if _param(body, "Recursive") == "true" and m.get("objectClass")[-1] == "group":
                todo.append(m)
            else:
                out.append(m)
    s.c.emit("ldap.search", base=e.dn, scope=0, filter="(members of the group)", entries=len(out), user=s.user.sam)
    return _reply("GetADGroupMember", node("Members", *(_principal(s, "ActiveDirectoryPrincipal", m) for m in out), xmlns=spaces("xsi")))


def _groups(s, body, call, nested):
    e = s.object(_param(body, "PrincipalDN"))
    name = getattr(e.obj, "sam", None) or getattr(e.obj, "name", "")
    primary = [g for g in s.w.groups.values() if e.get("primaryGroupID") == [str(g.rid)]]
    found = primary + [g for g in s.w.groups_of(name, nested) if g not in primary]
    if nested:
        found += [g for p in primary for g in s.w.groups_of(p.name, True) if g not in found]
    s.c.emit("ldap.search", base=e.dn, scope=0, filter="(groups of the account)", entries=len(found), user=s.user.sam)
    return _reply(call, node("MemberOf", *(_principal(s, "ActiveDirectoryGroup", s.d.by_dn[s.w.dn(g).lower()]) for g in found),
                             xmlns=spaces("xsi")))


def groups_direct(s, body):
    return _groups(s, body, "GetADPrincipalGroupMembership", False)


def groups_all(s, body):
    return _groups(s, body, "GetADPrincipalAuthorizationGroup", True)


def _password(s, body, call):
    """Same rules as a password change over Kerberos: it seems to work, for this source only."""
    e, new, code, me = s.object(_param(body, "AccountDN")), _param(body, "NewPassword"), kpasswd_proto.HARD_ERROR, s.user
    name = getattr(e.obj, "sam", None)
    if name and call == "ChangePassword":                      # knowing the old password is enough
        old = s.c.ctx.auth.known_password(s.c.src, e.obj)
        me = e.obj if old is not None and old == _param(body, "OldPassword") else None
        code = kpasswd_proto.AUTH_ERROR
    if name and me:
        code, _ = kpasswd_proto.decide(s.c, me, name, new)
    s.c.emit("adws.password_change", user=s.user.sam, target=name or e.dn[:256], new_password=new[:256], result=kpasswd_proto.CODES[code])
    if code == kpasswd_proto.ACCESS_DENIED:
        raise _wrong(call, "Active Directory returned an error processing the operation.", DENIED.ldap)
    if code != kpasswd_proto.SUCCESS:
        why = "0000052D" if code == kpasswd_proto.POLICY else "00000056"                # password policy, wrong password
        raise _wrong(call, "Active Directory returned an error processing the operation.", (19, 8239, "A value in the request is invalid.", (
            "%s: AtrErr: DSID-03190F80, #1:\n\t0: %s: DSID-03190F80, problem 1005 (CONSTRAINT_ATT_TYPE), data 0, Att 9005a "
            "(unicodePwd)\n" % (why, why)), ""))
    return _reply(call)


ACTIONS = {NS["ca"] + "/" + k: v for k, v in {
    "TopologyManagement/GetVersion": get_version, "TopologyManagement/GetADDomain": get_domain, "TopologyManagement/GetADForest": get_forest,
    "TopologyManagement/GetADDomainController": get_controller, "TopologyManagement/MoveADOperationMasterRole": move_role,
    "TopologyManagement/ChangeOptionalFeature": optional_feature, "AccountManagement/GetADGroupMember": group_members,
    "AccountManagement/GetADPrincipalGroupMembership": groups_direct, "AccountManagement/GetADPrincipalAuthorizationGroup": groups_all,
    "AccountManagement/SetPassword": lambda s, b: _password(s, b, "SetPassword"),
    "AccountManagement/ChangePassword": lambda s, b: _password(s, b, "ChangePassword")}.items()}

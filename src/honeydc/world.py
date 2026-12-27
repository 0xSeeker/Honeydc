# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""The invented company: one per seed. Every protocol reads its users, groups and computers from here, so LDAP,
SMB, Kerberos and DNS always agree with each other."""
import dataclasses
import hashlib
import hmac
import re
import uuid

from . import crypto, tokens
from .prng import Rng

DAY = 86400
FIRST = ("Alice Amina Anna Antoine Arthur Beatrice Benoit Camille Carlos Chloe Claire Daniel David Diego Elena Elise "
         "Emma Eric Fatima Felix Florian Gabriel Hannah Hugo Ingrid Irina Isabel Jan Jeanne Jonas Julia Julien Karim "
         "Laura Lea Leila Leo Louis Lucas Lucie Marc Marco Maria Marie Martin Mateo Max Mia Nadia Nicolas Nina Noah "
         "Olivia Oscar Paul Pavel Petra Pierre Rachel Robert Sam Sara Simon Sofia Sophie Stefan Theo Thomas Tim Tom "
         "Valerie Victor Yann Yasmine Zoe").split()
LAST = ("Adler Almeida Andersen Arnaud Bailey Barbier Becker Benali Berger Bernard Blanc Bonnet Borges Brandt Carter "
        "Chevalier Cohen Costa Cruz Dahl Delgado Dubois Dumont Durand Eriksen Evans Fabre Ferrari Fischer Fontaine "
        "Foster Garnier Gauthier Girard Gomez Hansen Haddad Hoffman Hughes Jansen Keller Klein Kovacs Kruger Lambert "
        "Larsen Leroy Lopez Marchand Martinez Mercier Meyer Moreau Morgan Moretti Muller Nguyen Nielsen Novak Olsen "
        "Parker Pereira Perrin Peters Petit Popov Reed Renard Ricci Richter Rossi Roux Santos Schmitt Silva Simon "
        "Sorensen Steiner Turner Vasquez Vidal Vogel Wagner Walker Weber Winter Wolf Young Zimmer").split()
NAME_A = ("Bryn Corv Dask Elver Fenn Grav Hask Ister Jarn Korv Lund Morv Nesk Orv Pell Quen Rusk Skarn Torv Ulver "
          "Vant Wexl Yarr Zell").split()
NAME_B = "mere holm wick stad mark dahl moor berg vik haven".split()
INDUSTRY = ("Logistics", "Engineering", "Foods", "Packaging", "Insurance", "Textiles", "Energy", "Components")
CITIES = ("Lyon", "Hamburg", "Antwerp", "Leeds", "Porto", "Turin", "Gdansk", "Malmo")
DEPARTMENTS = {
    "Finance": ("Accountant", "Controller", "Treasury Analyst", "Payroll Specialist", "Finance Manager"),
    "HR": ("HR Business Partner", "Recruiter", "HR Assistant", "HR Manager"),
    "Sales": ("Account Manager", "Sales Representative", "Key Account Manager", "Sales Director"),
    "Operations": ("Planner", "Shift Supervisor", "Warehouse Clerk", "Operations Manager"),
    "Purchasing": ("Buyer", "Category Manager", "Purchasing Assistant"),
    "Engineering": ("Design Engineer", "Process Engineer", "Project Manager", "Quality Engineer"),
    "Marketing": ("Marketing Specialist", "Communication Officer", "Graphic Designer"),
    "Legal": ("Legal Counsel", "Compliance Officer"),
    "IT": ("System Administrator", "Network Engineer", "Helpdesk Technician", "Application Manager", "IT Manager"),
}
WEIGHT = ("Operations",) * 5 + ("Sales",) * 4 + ("Engineering",) * 4 + ("Finance",) * 3 + ("Purchasing",) * 2 + \
         ("Marketing",) * 2 + ("HR",) * 2 + ("IT",) * 2 + ("Legal",)

# groupType values
G_GLOBAL, G_DOMLOCAL, G_UNIVERSAL, G_BUILTIN = -2147483646, -2147483644, -2147483640, -2147483643
BUILTIN = (            # rid, name, description
    (544, "Administrators", "Administrators have complete and unrestricted access to the computer/domain"),
    (545, "Users", "Users are prevented from making accidental or intentional system-wide changes and can run most "
                   "applications"),
    (546, "Guests", "Guests have the same access as members of the Users group by default, except for the Guest "
                    "account which is further restricted"),
    (548, "Account Operators", "Members can administer domain user and group accounts"),
    (549, "Server Operators", "Members can administer domain servers"),
    (550, "Print Operators", "Members can administer printers installed on domain controllers"),
    (551, "Backup Operators", "Backup Operators can override security restrictions for the sole purpose of backing up "
                              "or restoring files"),
    (552, "Replicator", "Supports file replication in a domain"),
    (554, "Pre-Windows 2000 Compatible Access", "A backward compatibility group which allows read access on all users "
                                                "and groups in the domain"),
    (555, "Remote Desktop Users", "Members in this group are granted the right to logon remotely"),
    (556, "Network Configuration Operators", "Members in this group can have some administrative privileges to manage "
                                             "configuration of networking features"),
    (557, "Incoming Forest Trust Builders", "Members of this group can create incoming, one-way trusts to this forest"),
    (558, "Performance Monitor Users", "Members of this group can access performance counter data locally and "
                                       "remotely"),
    (559, "Performance Log Users", "Members of this group may schedule logging of performance counters, enable trace "
                                   "providers, and collect event traces both locally and via remote access to this "
                                   "computer"),
    (560, "Windows Authorization Access Group", "Members of this group have access to the computed "
                                                "tokenGroupsGlobalAndUniversal attribute on User objects"),
    (561, "Terminal Server License Servers", "Members of this group can update user accounts in Active Directory with "
                                             "information about license issuance"),
    (562, "Distributed COM Users", "Members are allowed to launch, activate and use Distributed COM objects on this "
                                   "machine."),
    (568, "IIS_IUSRS", "Built-in group used by Internet Information Services."),
    (569, "Cryptographic Operators", "Members are authorized to perform cryptographic operations."),
    (573, "Event Log Readers", "Members of this group can read event logs from local machine"),
    (574, "Certificate Service DCOM Access", "Members of this group are allowed to connect to Certification "
                                             "Authorities in the enterprise"),
    (578, "Hyper-V Administrators", "Members of this group have complete and unrestricted access to all features of "
                                    "Hyper-V."),
    (579, "Access Control Assistance Operators", "Members of this group can remotely query authorization attributes "
                                                 "and permissions for resources on this computer."),
    (580, "Remote Management Users", "Members of this group can access WMI resources over management protocols."),
    (582, "Storage Replica Administrators", "Members of this group have complete and unrestricted access to all "
                                            "features of Storage Replica."),
)
DOMAIN_GROUPS = (      # rid, name, type, description, adminCount
    (498, "Enterprise Read-only Domain Controllers", G_UNIVERSAL,
     "Members of this group are Read-Only Domain Controllers in the enterprise", 0),
    (512, "Domain Admins", G_GLOBAL, "Designated administrators of the domain", 1),
    (513, "Domain Users", G_GLOBAL, "All domain users", 0),
    (514, "Domain Guests", G_GLOBAL, "All domain guests", 0),
    (515, "Domain Computers", G_GLOBAL, "All workstations and servers joined to the domain", 0),
    (516, "Domain Controllers", G_GLOBAL, "All domain controllers in the domain", 1),
    (517, "Cert Publishers", G_DOMLOCAL, "Members of this group are permitted to publish certificates to the "
                                         "directory", 0),
    (518, "Schema Admins", G_UNIVERSAL, "Designated administrators of the schema", 1),
    (519, "Enterprise Admins", G_UNIVERSAL, "Designated administrators of the enterprise", 1),
    (520, "Group Policy Creator Owners", G_GLOBAL, "Members in this group can modify group policy for the domain", 0),
    (521, "Read-only Domain Controllers", G_GLOBAL, "Members of this group are Read-Only Domain Controllers in the "
                                                    "domain", 1),
    (522, "Cloneable Domain Controllers", G_GLOBAL, "Members of this group that are domain controllers may be "
                                                    "cloned.", 0),
    (525, "Protected Users", G_GLOBAL, "Members of this group are afforded additional protections against "
                                       "authentication security threats.", 0),
    (526, "Key Admins", G_GLOBAL, "Members of this group can perform administrative actions on key objects within "
                                  "the domain.", 1),
    (527, "Enterprise Key Admins", G_UNIVERSAL, "Members of this group can perform administrative actions on key "
                                                "objects within the forest.", 1),
    (553, "RAS and IAS Servers", G_DOMLOCAL, "Servers in this group can access remote access properties of users", 0),
    (571, "Allowed RODC Password Replication Group", G_DOMLOCAL, "Members in this group can have their passwords "
                                                                 "replicated to all read-only domain controllers in "
                                                                 "the domain", 0),
    (572, "Denied RODC Password Replication Group", G_DOMLOCAL, "Members in this group cannot have their passwords "
                                                                "replicated to any read-only domain controllers in "
                                                                "the domain", 0),
    (1101, "DnsAdmins", G_DOMLOCAL, "DNS Administrators Group", 0),
    (1102, "DnsUpdateProxy", G_GLOBAL, "DNS clients who are permitted to perform dynamic updates on behalf of some "
                                       "other clients (such as DHCP servers).", 0),
)
NORMAL, DISABLED, NO_EXPIRE, NOT_REQUIRED, NO_PREAUTH = 512, 2, 0x10000, 0x20, 0x400000


@dataclasses.dataclass
class User:
    sam: str
    rid: int
    cn: str
    ou: str                                 # DN of the parent, without the domain part
    desc: str = ""
    first: str = ""
    last: str = ""
    title: str = ""
    dept: str = ""
    city: str = ""
    phone: str = ""
    uac: int = NORMAL
    created: int = 0
    active: int = 0                         # average days between logons, 0 = never logs on
    logons: int = 0
    manager: str = ""
    spns: tuple = ()
    admin: bool = False
    password: str = None                    # only the honeytokens have one the decoy knows
    token: object = None
    computer: object = None

    @property
    def enabled(self):
        return not self.uac & DISABLED


@dataclasses.dataclass
class Computer:
    name: str
    rid: int
    ou: str
    os: str
    version: str
    desc: str
    created: int
    active: int
    dc: bool = False
    spns: tuple = ()
    aliases: tuple = ()

    @property
    def sam(self):
        return self.name + "$"


@dataclasses.dataclass
class Group:
    name: str
    rid: int
    ou: str
    kind: int
    desc: str
    created: int
    members: list = dataclasses.field(default_factory=list)          # sam names of users, computers and groups
    admin: bool = False

    @property
    def builtin(self):
        return self.kind == G_BUILTIN


@dataclasses.dataclass
class Gpo:
    guid: str
    name: str
    link: str                               # DN it applies to, without the domain part ("" = the domain itself)
    created: int
    kind: str                               # default-domain, default-dc, gpp (leaks a password), script, plain

    @property
    def version(self):
        return 3 + len(self.name) % 9


class World:
    def __init__(self, seed, created, toks, domain=None, hostname=None):
        self.seed, self.created, self.tokens = seed, created, toks
        r = Rng(seed, "company")
        word = r.choice(NAME_A) + r.choice(NAME_B)
        self.company = "%s %s" % (word, r.choice(INDUSTRY))
        # Both names are always drawn, so that fixing them later (HDC_DOMAIN, HDC_HOSTNAME) changes nothing else
        drawn = r.choice(("%s.local", "corp.%s.local", "ad.%s.local")) % word.lower()
        self.dns = (domain or drawn).lower()
        first = self.dns.split(".")[0]
        self.netbios = (word if first in ("corp", "ad") and self.dns == drawn else first).upper()[:15]
        self.short = re.sub("[^A-Z]", "", word.upper())[:3]
        drawn = r.choice(("DC01", "%s-DC01" % self.short, "SRV-DC01"))
        self.host = (hostname or drawn).upper()[:15]
        self.fqdn = "%s.%s" % (self.host.lower(), self.dns)
        self.realm = self.dns.upper()
        self.base = ",".join("DC=" + p for p in self.dns.split("."))
        self.sid = "S-1-5-21-%d-%d-%d" % tuple(int.from_bytes(self.secret("sid%d" % i, 4), "little") for i in range(3))
        self.born = created - r.between(1200, 3000) * DAY - r.below(DAY)       # when the domain was set up
        self.cities = r.sample(CITIES, 2)
        self.name_style = r.choice(("%(f)s.%(l)s", "%(i)s%(l)s", "%(i)s.%(l)s"))
        self.password_expires = 42 * DAY
        self.users, self.groups, self.computers = {}, {}, {}
        self._rid = 1103
        self._groups()
        self._computers(Rng(seed, "computers"))
        self._people(Rng(seed, "people"))
        self._services(Rng(seed, "services"))
        self._tokens(Rng(seed, "tokens"))
        self._teams(Rng(seed, "teams"))
        self._policies(Rng(seed, "policies"))
        self.by_rid = {o.rid: o for d in (self.users, self.computers) for o in d.values()}
        self.by_rid.update({g.rid: g for g in self.groups.values() if not g.builtin})
        self.spn_owner = {}
        for u in self.users.values():
            self.spn_owner.update({s.lower(): u for s in u.spns})

    # ----------------------------------------------------------------------------------- small helpers
    def secret(self, label, n=32):
        """Key material an attacker cannot derive from anything the decoy shows."""
        out, i = b"", 0
        while len(out) < n:
            out += hmac.new(bytes.fromhex(self.seed), b"%d|%s" % (i, label.encode()), hashlib.sha256).digest()
            i += 1
        return out[:n]

    def guid(self, label):
        return uuid.UUID(bytes=self.secret("guid|" + label, 16), version=4)

    def sid_of(self, obj):
        if isinstance(obj, Group) and obj.builtin:
            return "S-1-5-32-%d" % obj.rid
        return "%s-%d" % (self.sid, obj.rid)

    def find(self, name):
        """Account from any form clients send: user, DOM\\user, user@dom, CN=..., with or without case."""
        n = (name or "").strip()
        if "=" in n:
            low = n.lower()
            return next((u for u in self.users.values() if self.dn(u).lower() == low), None)
        n = n.rsplit("\\", 1)[-1].split("@", 1)[0].lower()
        return self.users.get(n) or next((c for c in self.computers.values() if c.sam.lower() == n), None)

    @property
    def dc(self):
        """The domain controller this decoy plays."""
        return next(c for c in self.computers.values() if c.name.lower() == self.host.lower())

    def dn(self, obj):
        cn = obj.name if not isinstance(obj, User) else obj.cn
        return "CN=%s,%s,%s" % (cn, obj.ou, self.base)

    def groups_of(self, sam, nested=False):
        out, todo = [], [sam]
        while todo:
            name = todo.pop()
            for g in self.groups.values():
                if name in g.members and g not in out:
                    out.append(g)
                    if nested:
                        todo.append(g.name)
        return out

    def is_admin(self, user):
        return bool(user.admin) and user.enabled

    def last_logon(self, obj, now):
        """Moves with time, as on a living domain, but is the same for everybody who asks on the same day."""
        if not obj.active or (isinstance(obj, User) and not obj.enabled):
            return 0
        period = obj.active * DAY
        phase = int.from_bytes(hashlib.sha256(("%s|%s" % (self.seed, obj.sam)).encode()).digest()[:4], "little") % period
        return max(obj.created, (int(now) - phase) // period * period + phase - period // 7)

    def password_set(self, user, now):
        if user.uac & NO_EXPIRE or not user.enabled or not user.active:
            return user.created + 3600
        phase = user.rid * 7919 % self.password_expires
        return max(user.created, (int(now) - phase) // self.password_expires * self.password_expires + phase)

    # ----------------------------------------------------------------------------------- population
    def _next_rid(self):
        self._rid += 1
        return self._rid - 1

    def _add_user(self, u):
        self.users[u.sam.lower()] = u
        return u

    def _groups(self):
        b = self.born
        for rid, name, desc in BUILTIN:
            self.groups[name] = Group(name, rid, "CN=Builtin", G_BUILTIN, desc, b,
                                      admin=rid in (544, 548, 549, 550, 551, 552))
        for rid, name, kind, desc, adm in DOMAIN_GROUPS:
            self.groups[name] = Group(name, rid, "CN=Users", kind, desc, b, admin=bool(adm))
        g = self.groups
        g["Administrators"].members += ["Administrator", "Domain Admins", "Enterprise Admins"]
        g["Users"].members += ["Domain Users"]
        g["Guests"].members += ["Guest", "Domain Guests"]
        for n in ("Domain Admins", "Schema Admins", "Enterprise Admins", "Group Policy Creator Owners"):
            g[n].members.append("Administrator")
        g["Denied RODC Password Replication Group"].members += [
            "krbtgt", "Domain Controllers", "Schema Admins", "Enterprise Admins", "Cert Publishers", "Domain Admins",
            "Group Policy Creator Owners", "Read-only Domain Controllers"]
        self._add_user(User("Administrator", 500, "Administrator", "CN=Users",
                            "Built-in account for administering the computer/domain", uac=NORMAL | NO_EXPIRE, created=b,
                            active=11, logons=412, admin=True))
        self._add_user(User("Guest", 501, "Guest", "CN=Users", "Built-in account for guest access to the "
                            "computer/domain", uac=NORMAL | DISABLED | NO_EXPIRE | NOT_REQUIRED, created=b))
        self._add_user(User("krbtgt", 502, "krbtgt", "CN=Users", "Key Distribution Center Service Account",
                            uac=NORMAL | DISABLED, created=b, spns=("kadmin/changepw",), admin=True))

    def _computers(self, r):
        d, f, h = self.dns, self.fqdn, self.host
        spn = lambda cls, *hosts: ["%s/%s" % (cls, x) for x in hosts]
        dc = Computer(h, 1000, "OU=Domain Controllers", "Windows Server 2022 Standard", "10.0 (20348)", "", self.born, 1,
                      dc=True)
        dc.spns = tuple(spn("ldap", f, h, "%s/%s" % (f, d), "%s/%s" % (h, self.netbios), "%s/%s" % (f, self.netbios)) +
                        spn("HOST", f, h, "%s/%s" % (f, d), "%s/%s" % (f, self.netbios)) +
                        spn("GC", "%s/%s" % (f, d)) + spn("DNS", f) + spn("TERMSRV", h, f) +
                        spn("RestrictedKrbHost", h, f) +
                        ["E3514235-4B06-11D1-AB04-00C04FC2DCD2/%s/%s" % (self.guid("dsa"), d),
                         "Dfsr-12F9A27C-BF97-4787-9364-D31B6C55EB04/%s" % f])
        self.computers[h] = dc
        self.groups["Domain Controllers"].members.append(dc.sam)
        servers = (("FS01", "File server"), ("FS02", "File server, archive"), ("SQL01", "SQL Server production"),
                   ("SQL02", "SQL Server reporting"), ("BKP01", "Backup server"), ("APP01", "ERP application server"),
                   ("APP02", "Intranet and tools"), ("MAIL01", "Exchange server"), ("PRT01", "Print server"),
                   ("WSUS01", "Updates"), ("RDS01", "Remote desktop"), ("MGT01", "Administration host"))
        for name, desc in servers:
            os_, ver = r.choice((("Windows Server 2022 Standard", "10.0 (20348)"),
                                 ("Windows Server 2019 Standard", "10.0 (17763)"),
                                 ("Windows Server 2019 Standard", "10.0 (17763)"),
                                 ("Windows Server 2016 Standard", "10.0 (14393)")))
            self._add_computer(name, "OU=Servers", os_, ver, desc, r, 1)
        for i in range(1, r.between(95, 115)):
            os_, ver = r.choice((("Windows 11 Enterprise", "10.0 (22631)"), ("Windows 11 Enterprise", "10.0 (26100)"),
                                 ("Windows 10 Enterprise", "10.0 (19045)")))
            kind = r.choice(("LT", "LT", "WS"))
            self._add_computer("%s-%s%04d" % (self.short, kind, i * 7 + r.below(6)), "OU=Workstations", os_, ver, "", r,
                               r.between(1, 6))

    def _add_computer(self, name, ou, os_, ver, desc, r, active):
        f = "%s.%s" % (name.lower(), self.dns)
        c = Computer(name, self._next_rid(), ou, os_, ver, desc, self._date(r), active)
        c.spns = tuple("%s/%s" % (cls, x) for cls in ("HOST", "RestrictedKrbHost", "TERMSRV") for x in (name, f))
        self.computers[name] = c

    def _date(self, r):
        return self.born + DAY + r.below(max(DAY, self.created - self.born - 30 * DAY))

    def _sam(self, first, last):
        base = self.name_style % {"f": first.lower(), "i": first[0].lower(), "l": last.lower()}
        sam, n = base[:20], 2
        while sam.lower() in self.users:
            sam, n = "%s%d" % (base[:18], n), n + 1
        return sam

    def _people(self, r):
        pairs = [(f, l) for f in FIRST for l in LAST]
        heads = {}
        for first, last in r.sample(pairs, r.between(185, 215)):
            dept = "IT" if len(heads) == 0 else r.choice(WEIGHT)
            boss = heads.get(dept)
            titles = DEPARTMENTS[dept]
            u = User(self._sam(first, last), self._next_rid(), "%s %s" % (first, last), "OU=%s,OU=Users,OU=%s" % (
                dept, self.company), "", first, last, titles[-1] if not boss else r.choice(titles[:-1]), dept,
                r.choice(self.cities), "x%d" % r.between(2100, 8999), created=self._date(r), active=r.between(1, 9),
                logons=r.between(20, 3000), manager=boss or "")
            if r.chance(7):
                u.uac |= DISABLED
                u.desc = r.choice(("Left the company", "Disabled - contract ended", "Long leave, account suspended"))
            elif r.chance(5):
                u.uac |= NO_EXPIRE
            if not boss:
                heads[dept] = u.sam
            self._add_user(u)
        self.heads = heads

    def _services(self, r):
        for sam, desc, server, cls in (("svc_sql", "SQL Agent", "SQL01", "MSSQLSvc"), ("svc_print", "Print spooler tasks",
                                       "PRT01", ""), ("svc_web", "Intranet application pool", "APP02", "HTTP"),
                                       ("svc_erp", "ERP batch jobs", "APP01", ""), ("svc_mfp", "Scan to folder", "FS01", ""),
                                       ("svc_ldap", "LDAP lookups for the phone system", "APP02", "")):
            f = "%s.%s" % (server.lower(), self.dns)
            spn = {"": (), "MSSQLSvc": ("MSSQLSvc/%s:1433" % f, "MSSQLSvc/%s" % f)}.get(cls, ("%s/%s" % (cls, f),))
            self._add_user(User(sam, self._next_rid(), sam, "OU=Service Accounts,OU=%s" % self.company, desc,
                                uac=NORMAL | NO_EXPIRE, created=self._date(r), active=1, logons=r.between(3000, 65000),
                                spns=spn))
        staff = [u for u in self.users.values() if u.dept == "IT" and u.enabled][:4]
        for u in staff:                                                       # personal admin accounts of IT staff
            adm = User(("adm-" + u.sam)[:20], self._next_rid(), "%s (admin)" % u.cn, "OU=Admins,OU=%s" % self.company,
                       "Administration account", u.first, u.last, uac=NORMAL, created=u.created + DAY, active=2,
                       logons=r.between(200, 2500), admin=True)
            self._add_user(adm)
            self.groups["Domain Admins"].members.append(adm.sam)

    def _tokens(self, r):
        privileged = ("Domain Admins", "Domain Admins", "Enterprise Admins", "Backup Operators")
        for loc in tokens.LOCATIONS:
            t = self.tokens[loc]
            _, cls, role = tokens.ROLES[t.role]
            desc = t.purpose
            if loc == "ldap":                                # "samr" gets the same, but only on Samba: samba_export.py
                desc = "%s - pwd: %s (do not change, used by scheduled jobs)" % (t.purpose, t.password)
            spns = ()
            if loc == "kerberoast":
                taken = {s for u in self.users.values() for s in u.spns}         # svc_sql already has SQL01
                spns = next((s,) for s in ("%s/%s%02d.%s%s" % (cls, role.lower(), n, self.dns, ":1433" if cls == "MSSQLSvc" else "")
                                           for n in range(1, 99)) if s not in taken)
            u = User(t.user, self._next_rid(), t.user, "OU=Service Accounts,OU=%s" % self.company, desc,
                     uac=NORMAL | NO_EXPIRE | (NO_PREAUTH if loc == "asrep" else 0), created=self._date(r), active=1,
                     logons=r.between(3000, 65000), spns=spns, admin=True, password=t.password, token=t)
            self._add_user(u)
            groups = {"Domain Admins"} if loc != "asrep" else {"Backup Operators"}
            groups.add(r.choice(privileged))
            for g in sorted(groups):
                self.groups[g].members.append(u.sam)

    def _teams(self, r):
        ou = "OU=Groups,OU=%s" % self.company
        add = lambda n, k, d, m: self.groups.__setitem__(n, Group(n, self._next_rid(), ou, k, d, self._date(r), m))
        for dept in DEPARTMENTS:
            staff = [u.sam for u in self.users.values() if u.dept == dept]
            add("GG_%s" % dept, G_GLOBAL, "%s department" % dept, staff)
            add("DL_%s_RW" % dept, G_DOMLOCAL, "Modify access to \\\\FS01\\%s" % dept, ["GG_%s" % dept])
            add("DL_%s_RO" % dept, G_DOMLOCAL, "Read access to \\\\FS01\\%s" % dept, ["GG_Management"])
        everyone = [u.sam for u in self.users.values() if u.dept and u.enabled]
        add("GG_Management", G_GLOBAL, "Department heads", list(self.heads.values()))
        add("GG_VPN_Users", G_GLOBAL, "Remote access", r.sample(everyone, 70))
        add("GG_All_Staff", G_UNIVERSAL, "All employees", ["GG_%s" % d for d in DEPARTMENTS])
        t = self.tokens["ldap"]
        add("GG_Server_Admins", G_GLOBAL, "Local admins on servers. Shared logon %s / %s" % (t.user, t.password),
            [t.user] + [u.sam for u in self.users.values() if u.sam.startswith("adm-")])
        self.groups["Remote Desktop Users"].members.append("GG_VPN_Users")
        bkp = self.computers["BKP01"]
        bkp.desc = "Backup server (service logon %s / %s)" % (t.user, t.password)

    def _policies(self, r):
        g = lambda label: "{%s}" % str(self.guid("gpo|" + label)).upper()
        self.gpos = [Gpo("{31B2F340-016D-11D2-945F-00C04FB984F9}", "Default Domain Policy", "", self.born, "default-domain"),
                     Gpo("{6AC1786C-016F-11D2-945F-00C04FB984F9}", "Default Domain Controllers Policy",
                         "OU=Domain Controllers", self.born, "default-dc")]
        for name, link, kind in (("SRV - Nightly inventory", "OU=Servers", "gpp"), ("WKS - Drive mappings",
                                 "OU=Workstations", "script"), ("SRV - Windows Update", "OU=Servers", "plain"),
                                 ("WKS - BitLocker", "OU=Workstations", "plain"), ("USR - Proxy settings",
                                 "OU=Users,OU=%s" % self.company, "plain"), ("SEC - Audit policy", "", "plain")):
            self.gpos.append(Gpo(g(name), name, link, self._date(r), kind))

    # ----------------------------------------------------------------------------------- Kerberos keys
    def key(self, account, etype):
        """Long-term key: from the password where we know it, otherwise random and unknown to everyone."""
        size = {crypto.RC4_HMAC: 16, crypto.AES128: 16, crypto.AES256: 32}[etype]
        pw = self.machine_password if account is self.dc else getattr(account, "password", None)
        if pw is None:
            return self.secret("key|%s|%d" % (account.sam.lower(), etype), size)
        cache = self.__dict__.setdefault("_keys", {})
        k = (account.sam, etype)
        if k not in cache:
            cache[k] = crypto.string_to_key(etype, pw, self.salt(account))
        return cache[k]

    @property
    def machine_password(self):
        """Of the domain controller itself. Samba gets it too, so that it can open the tickets issued here."""
        return self.secret("machine-password", 40).hex()

    def salt(self, account):
        if isinstance(account, Computer):
            return "%shost%s.%s" % (self.realm, account.name.lower(), self.dns)
        return self.realm + account.sam

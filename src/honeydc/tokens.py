# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Honeytokens: fake privileged accounts whose passwords the decoy leaks on purpose, one per leak location, so
that a logon tells where the credential was stolen. Random per installation, saved in <data_dir>/state.json
(mode 0600), then served unchanged for ever."""
import dataclasses
import json
import os
import secrets
import time

FILE = "state.json"
LOCATIONS = ("ldap", "samr", "gpp", "script", "document", "share", "kerberoast", "asrep")
# account stem -> (what it is for, SPN class, server role)
ROLES = {
    "veeam": ("Veeam Backup & Replication service", "VeeamBackupSvc", "BKP"),
    "backup": ("Backup Exec service account", "BackupExec", "BKP"),
    "sqladmin": ("SQL Server service, all instances", "MSSQLSvc", "SQL"),
    "sccm": ("SCCM network access account", "SMS", "APP"),
    "deploy": ("MDT deployment account", "HTTP", "APP"),
    "adsync": ("Azure AD Connect sync account", "HTTP", "APP"),
    "exchange": ("Exchange administration service", "exchangeMDB", "MAIL"),
    "vcenter": ("vCenter SSO service account", "HTTP", "APP"),
    "wsus": ("WSUS patching service", "HTTP", "APP"),
    "scom": ("SCOM action account", "MSOMSdkSvc", "APP"),
    "monitor": ("Monitoring agent service", "HTTP", "APP"),
    "scan": ("Vulnerability scanner account", "HTTP", "APP"),
}
PREFIXES = ("svc_", "svc-", "sa_", "srv_", "adm_")
WORDS = ("Harbor", "Granite", "Falcon", "Cobalt", "Saturn", "Maple", "Orbit", "Copper", "Raven", "Summit",
         "Glacier", "Ember", "Vertex", "Willow", "Thunder", "Marble")
HUMAN = ("Spring", "Summer", "Autumn", "Winter", "Welcome", "Monday", "Dragon", "Football", "Sunshine", "Password")
SYMBOLS = "!#$%@*?+="                       # nothing that breaks a remark, LDIF, XML or a command line
LETTERS = "abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ"
CRACKABLE = ("kerberoast", "asrep")        # stolen as a hash: the password follows a human pattern


@dataclasses.dataclass(frozen=True)
class Token:
    location: str
    user: str
    password: str
    role: str

    @property
    def purpose(self):
        return ROLES[self.role][0]


def _password(location):
    if location in CRACKABLE:
        return "%s%d%s" % (secrets.choice(HUMAN), 2018 + secrets.randbelow(9), secrets.choice("!@#1"))
    return "%s%s%04d%s" % (secrets.choice(WORDS), secrets.choice(SYMBOLS), secrets.randbelow(10000),
                           "".join(secrets.choice(LETTERS) for _ in range(3)))


def generate():
    roles = sorted(ROLES)
    secrets.SystemRandom().shuffle(roles)
    out = []
    for loc, role in zip(LOCATIONS, roles, strict=False):
        user = secrets.choice(PREFIXES) + role + secrets.choice(("", "01", "02", "%02d" % secrets.randbelow(100)))
        out.append(Token(loc, user[:20], _password(loc), role))
    return out


def new_state():
    return {"version": 1, "seed": secrets.token_hex(32), "created": int(time.time()),
            "tokens": [dataclasses.asdict(t) for t in generate()]}


def _valid(d):
    toks = [Token(t["location"], t["user"], t["password"], t["role"]) for t in d["tokens"]]
    if sorted(t.location for t in toks) != sorted(LOCATIONS) or any(t.role not in ROLES for t in toks):
        raise ValueError("incomplete honeytokens")
    bytes.fromhex(d["seed"])
    return d["seed"], int(d["created"]), {t.location: t for t in toks}


def load_or_create(data_dir):
    """-> (seed, created, {location: Token}, problems)."""
    path, problems = os.path.join(data_dir, FILE), []
    try:
        with open(path, encoding="utf-8") as f:
            return (*_valid(json.load(f)), problems)
    except FileNotFoundError:
        pass
    except (ValueError, KeyError, TypeError) as e:
        problems.append("%s was damaged (%s): kept as %s.bad, new identity created" % (path, e, FILE))
        try:
            os.replace(path, path + ".bad")
        except OSError:
            pass
    except OSError as e:
        problems.append("cannot read %s: %s" % (path, e))
    state = new_state()
    try:
        os.makedirs(data_dir, exist_ok=True)
        fd = os.open(path + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(state, f, indent=1)
        os.replace(path + ".tmp", path)
    except OSError as e:
        problems.append("cannot save %s (%s): the domain and honeytokens will change at the next start" % (path, e))
    return (*_valid(state), problems)

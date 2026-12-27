# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Writes the invented company to a file, for the Samba container that serves the file shares and RPC (samba/provision.py):
    python3 -m honeydc.samba_export <file>
    python3 -m honeydc.samba_export --names      prints the domain and computer name this decoy uses, as lines for .env
The file holds the honeytoken passwords, like state.json."""
import base64
import json
import os
import sys
import time

from . import config, sysvol, tokens, world


def load(env):
    dom, host = config.names(env)
    seed, created, toks, problems = tokens.load_or_create(env.get("HDC_DATA_DIR") or "/data/honeydc")
    if problems:                                       # an identity that is not saved would differ from the decoy's
        raise OSError("; ".join(problems))
    return world.World(seed, created, toks, dom, host)


def user(w, u, now):
    desc, t = u.desc, u.token
    if t and t.location in ("ldap", "samr"):           # each half leaks its own password, so that an alert tells which was read
        desc = "%s - pwd: %s (do not change)" % (t.purpose, t.password) if t.location == "samr" else t.purpose
    attrs = {"description": desc, "givenName": u.first, "sn": u.last, "title": u.title, "department": u.dept, "l": u.city,
             "telephoneNumber": u.phone, "displayName": u.cn if u.dept else ""}
    return {"sam": u.sam, "rid": u.rid, "cn": u.cn, "ou": u.ou, "uac": u.uac, "password": u.password, "logons": u.logons,
            "set": int(w.password_set(u, now)), "last": int(w.last_logon(u, now)), "spns": list(u.spns),
            "attrs": {k: v for k, v in attrs.items() if v}}


def export(w, now=None):
    now = now or time.time()
    share, ldap, samr = (w.tokens[x] for x in ("share", "ldap", "samr"))
    ours = lambda text: text.replace(ldap.user, samr.user).replace(ldap.password, samr.password)
    return {"dns": w.dns, "netbios": w.netbios, "host": w.host, "sid": w.sid, "domain_guid": str(w.guid("obj|" + w.base.lower())),
            "server_guid": str(w.guid("smb-server")), "machine_password": w.machine_password, "born": w.born,
            "ous": sorted({o.ou for d in (w.users, w.computers, w.groups) for o in d.values() if o.ou.startswith("OU=")}),
            "users": [user(w, u, now) for u in w.users.values()],
            "computers": [{"name": c.name, "rid": c.rid, "ou": c.ou, "os": c.os, "version": c.version, "desc": ours(c.desc),
                           "set": int(now - c.rid * 7919 % (30 * world.DAY))} for c in w.computers.values() if not c.dc],
            "groups": [{"name": g.name, "rid": g.rid, "sid": w.sid_of(g), "ou": g.ou, "kind": g.kind, "desc": ours(g.desc), "members": g.members}
                       for g in w.groups.values()],
            "share_remark": "Software packages (%s / %s)" % (share.user, share.password),
            "sysvol": [[path, None if data is None else base64.b64encode(data).decode(), at] for path, data, at in sysvol.files(w)]}


def main(argv, env):
    w = load(env)
    if argv == ["--names"]:
        return "HDC_DOMAIN=%s\nHDC_HOSTNAME=%s" % (w.dns, w.host)
    path, = argv
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with os.fdopen(os.open(path + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w", encoding="utf-8") as f:
        json.dump(export(w), f)
    os.replace(path + ".tmp", path)
    return "written: " + path


if __name__ == "__main__":
    try:
        print(main(sys.argv[1:], os.environ))
    except (OSError, ValueError) as e:
        sys.exit("honeydc.samba_export: %s" % (e if isinstance(e, OSError) else "give one file name, or --names (%s)" % e))

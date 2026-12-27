# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""What the decoy logged while ci/lab.sh attacked it: no internal error, no honeytoken password, and after the real
clients every attack by its name.   check_log.py clients|fuzz <log> <lab.env>"""
import collections
import json
import shlex
import sys

EXPECTED = {"attack.port-scan", "attack.stolen-credential-use", "attack.unsecured-credential-read", "attack.asrep-roasting",
            "attack.kerberoasting", "attack.bloodhound-collection", "attack.password-spraying", "attack.dns-zone-transfer",
            "attack.dcsync", "attack.policy-password-read", "attack.user-listing", "attack.share-listing", "attack.sid-lookup",
            "attack.admin-share", "smb.share", "smb.file", "rpc.call", "attack.remote-command", "attack.password-reset", "rdp.credentials", "http.request", "kerberos.as_req"}
what, log, env = sys.argv[1:4]
with open(log, encoding="utf-8") as f:
    text = f.read()
events, strange = [], []
for line in text.splitlines():
    try:
        events.append(json.loads(line))
    except ValueError:
        strange.append(line)
seen = collections.Counter(e["event"] for e in events)
with open(env, encoding="utf-8") as f:
    passwords = [shlex.split(line.split("=", 1)[1])[0] for line in f if line.split("=")[0].endswith("_p")]
errors = collections.Counter((e.get("error"), (e.get("trace") or "")[-300:]) for e in events if e["event"] == "error")
checks = [("no internal error", not errors), ("only JSON lines", not strange), ("log not empty", bool(events)),
          ("honeytoken passwords never logged", len(passwords) == 8 and not any(p in text for p in passwords))]
if what == "clients":
    checks += [("logged: " + name, name in seen) for name in sorted(EXPECTED)]
for name, ok in checks:
    print("%s  %s" % ("ok  " if ok else "FAIL", name))
for (err, trace), n in errors.most_common(5):
    print("%d x %s\n%s" % (n, err, trace))
print("\n".join(strange[:5]))
print("events:", dict(seen.most_common(12)))
sys.exit(not all(ok for _, ok in checks))

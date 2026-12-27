# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""A command prompt that runs nothing: it knows what a few commands would print on this invented domain controller.
Every other program is "blocked by group policy", every other word "not recognized"."""
import time

from .world import G_BUILTIN, User

VERSION = "Microsoft Windows [Version 10.0.20348.2966]"
PRIVILEGES = (("SeMachineAccountPrivilege", "Add workstations to domain"), ("SeSecurityPrivilege", "Manage auditing and security log"),
              ("SeBackupPrivilege", "Back up files and directories"), ("SeRestorePrivilege", "Restore files and directories"),
              ("SeShutdownPrivilege", "Shut down the system"), ("SeDebugPrivilege", "Debug programs"),
              ("SeChangeNotifyPrivilege", "Bypass traverse checking"), ("SeRemoteShutdownPrivilege", "Force shutdown from a remote system"))
PROGRAMS = set("powershell pwsh certutil bitsadmin cscript wscript mshta rundll32 regsvr32 reg wmic nltest dsquery ntdsutil vssadmin "
               "schtasks sc tasklist taskkill net1 netsh curl ftp python msbuild installutil diskshadow wevtutil route arp netstat "
               "nslookup ping tracert at cmdkey runas quser query setspn klist gpresult procdump mimikatz".split())
DONE = "The command completed successfully.\r\n\r\n"
FOLDERS = ("inetpub", "PerfLogs", "Program Files", "Program Files (x86)", "Users", "Windows")


def _columns(names):
    rows = [names[i:i + 3] for i in range(0, len(names), 3)]
    return "".join("".join(n.ljust(25) for n in r) + "\r\n" for r in rows)


def _day(t):
    return time.strftime("%-m/%-d/%Y %-I:%M:%S %p", time.gmtime(t))


def whoami(w, user, args):
    name = "%s\\%s" % (w.netbios.lower(), user.sam.lower())
    if not args:
        return name + "\r\n"
    out = ""
    if args[0].lower() in ("/user", "/all"):
        out += "\r\nUSER INFORMATION\r\n----------------\r\n\r\nUser Name  SID\r\n%s %s\r\n" % (name, w.sid_of(user))
    if args[0].lower() in ("/groups", "/all"):
        out += "\r\nGROUP INFORMATION\r\n-----------------\r\n\r\n"
        for g in w.groups_of(user.sam, nested=True):
            prefix = "BUILTIN" if g.kind == G_BUILTIN else w.netbios
            out += "%-50s Group %-46s Mandatory group, Enabled by default, Enabled group\r\n" % ("%s\\%s" % (prefix, g.name), w.sid_of(g))
    if args[0].lower() in ("/priv", "/all"):
        out += "\r\nPRIVILEGES INFORMATION\r\n----------------------\r\n\r\n"
        out += "".join("%-29s %-41s Enabled\r\n" % p for p in PRIVILEGES)
    return out or None


def net(w, args):
    """-> (output, error)."""
    words = [a for a in args if not a.startswith("/")]
    kind, name = (words[0].lower() if words else ""), words[1] if len(words) > 1 else None
    if any(a.lower() in ("/add", "/delete", "/del") for a in args) or len(words) > 2:
        return "", "System error 5 has occurred.\r\n\r\nAccess is denied.\r\n\r\n"
    if kind in ("user", "users"):
        if not name:
            return "\r\nUser accounts for \\\\%s\r\n\r\n%s\r\n%s%s" % (
                w.host, "-" * 79, _columns(sorted((u.sam for u in w.users.values()), key=str.lower)), DONE), ""
        u = w.find(name)
        if not isinstance(u, User):
            return "", "The user name could not be found.\r\n\r\nMore help is available by typing NET HELPMSG 2221.\r\n\r\n"
        groups = [g.name for g in w.groups_of(u.sam)]
        rows = (("User name", u.sam), ("Full Name", ("%s %s" % (u.first, u.last)).strip()), ("Comment", u.desc),
                ("Account active", "Yes" if u.enabled else "No"), ("Password last set", _day(w.password_set(u, time.time()))),
                ("Last logon", _day(w.last_logon(u, time.time())) if u.active and u.enabled else "Never"),
                ("Global Group memberships", " ".join("*" + g for g in ["Domain Users"] + groups)))
        return "".join("%-28s %s\r\n" % r for r in rows) + DONE, ""
    if kind in ("group", "localgroup"):
        local = [g for g in w.groups.values() if (g.kind == G_BUILTIN) == (kind == "localgroup")]
        if not name:
            head = "\r\n%s for \\\\%s\r\n\r\n%s\r\n" % ("Aliases" if kind == "localgroup" else "Group Accounts", w.host, "-" * 79)
            return head + "".join("*%s\r\n" % g.name for g in sorted(local, key=lambda g: g.name)) + DONE, ""
        g = next((g for g in local if g.name.lower() == name.lower()), None)
        if g is None:
            return "", "The group name could not be found.\r\n\r\nMore help is available by typing NET HELPMSG 2220.\r\n\r\n"
        return "Group name     %s\r\nComment        %s\r\n\r\nMembers\r\n\r\n%s\r\n%s%s" % (
            g.name, g.desc, "-" * 79, _columns(g.members), DONE), ""
    if kind == "accounts":
        rows = (("Force user logoff how long after time expires?:", "Never"), ("Minimum password age (days):", "1"),
                ("Maximum password age (days):", "42"), ("Minimum password length:", "7"),
                ("Length of password history maintained:", "24"), ("Lockout threshold:", "Never"), ("Computer role:", "PRIMARY"))
        return "".join("%-53s %s\r\n" % r for r in rows) + DONE, ""
    return "", "System error 5 has occurred.\r\n\r\nAccess is denied.\r\n\r\n"


def split(line):
    """Words of a command line; double quotes group, as in cmd."""
    out, word, quoted, any_ = [], "", False, False
    for ch in line:
        if ch == '"':
            quoted, any_ = not quoted, True
        elif ch.isspace() and not quoted:
            if word or any_:
                out.append(word)
            word, any_ = "", False
        else:
            word += ch
    return out + ([word] if word or any_ else [])


def run(w, user, line, ip=None):
    """-> (standard output, standard error, exit code)."""
    words = split(line.strip())
    while words and words[0].lower().removesuffix(".exe") == "cmd":        # cmd /c whoami
        words = words[2:] if len(words) > 1 and words[1].lower() in ("/c", "/k", "/r") else words[1:]
        if len(words) == 1 and " " in words[0]:
            words = split(words[0])
    if not words:
        return "", "", 0
    cmd, args = words[0].lower().rsplit("\\", 1)[-1].removesuffix(".exe"), words[1:]
    if cmd == "whoami":
        out = whoami(w, user, args)
        return (out, "", 0) if out else ("", "ERROR: Invalid argument/option - '%s'.\r\nType \"WHOAMI /?\" for usage.\r\n" % args[0][:80], 1)
    if cmd == "hostname":
        return w.host + "\r\n", "", 0
    if cmd == "ver":
        return "\r\n%s\r\n" % VERSION, "", 0
    if cmd in ("cd", "chdir") and not args:
        return "C:\\Users\\%s\r\n" % user.sam, "", 0
    if cmd in ("cd", "chdir", "rem", "cls", "exit", "title"):
        return "", "", 0
    if cmd == "echo":
        return " ".join(args)[:4096] + "\r\n", "", 0
    if cmd == "net":
        out, err = net(w, args)
        return out, err, 2 if err else 0
    if cmd == "ipconfig":
        return ("\r\nWindows IP Configuration\r\n\r\n\r\nEthernet adapter Ethernet0:\r\n\r\n   Connection-specific DNS Suffix  . : %s\r\n"
                "   IPv4 Address. . . . . . . . . . . : %s\r\n   Subnet Mask . . . . . . . . . . . : 255.255.255.0\r\n"
                "   Default Gateway . . . . . . . . . : %s\r\n" % (w.dns, ip or "", (ip or "0.0.0.0").rsplit(".", 1)[0] + ".1")), "", 0
    if cmd == "systeminfo":
        rows = (("Host Name", w.host), ("OS Name", "Microsoft Windows Server 2022 Standard"), ("OS Version", "10.0.20348 N/A Build 20348"),
                ("OS Manufacturer", "Microsoft Corporation"), ("OS Configuration", "Primary Domain Controller"),
                ("Registered Organization", w.company), ("Original Install Date", _day(w.born)), ("System Type", "x64-based PC"),
                ("Domain", w.dns), ("Logon Server", "\\\\" + w.host))
        return "\r\n" + "".join("%-26s %s\r\n" % (k + ":", v) for k, v in rows), "", 0
    if cmd == "dir":
        if args and args[0].rstrip("\\").lower() not in ("c:", "/b"):
            return " Volume in drive C has no label.\r\n\r\n", "File Not Found\r\n", 1
        rows = "".join("%s    <DIR>          %s\r\n" % (time.strftime("%m/%d/%Y  %I:%M %p", time.gmtime(w.born + 977 * i)), f)
                       for i, f in enumerate(FOLDERS))
        return " Volume in drive C has no label.\r\n\r\n Directory of C:\\\r\n\r\n%s               0 File(s)              0 bytes\r\n" % rows, "", 0
    if cmd in ("type", "copy", "move", "del", "more", "attrib", "mkdir", "md", "rd", "rmdir", "ren", "icacls", "xcopy", "robocopy"):
        return "", "Access is denied.\r\n", 1
    if cmd in PROGRAMS or "\\" in words[0]:
        return "", "This program is blocked by group policy. For more information, contact your system administrator.\r\n", 1
    return "", "'%s' is not recognized as an internal or external command,\r\noperable program or batch file.\r\n" % words[0][:200], 1

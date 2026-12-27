# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""What SYSVOL holds: a folder per group policy, as Windows writes them, with two of the honeytokens where real companies
leave passwords: a policy preference (MITRE T1552.006) and a logon script."""
import base64
import struct
import time

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

# Published by Microsoft in [MS-GPPREF] 2.2.1.1.4: every "cpassword" in the world is encrypted with it
GPP_KEY = bytes.fromhex("4e9906e8fcb66cc9faf49310620ffee8f496e806cc057990209b09a433b66c1b")
DOMAIN_POLICY = """[Unicode]
Unicode=yes
[System Access]
MinimumPasswordAge = 1
MaximumPasswordAge = 42
MinimumPasswordLength = 7
PasswordComplexity = 1
PasswordHistorySize = 24
LockoutBadCount = 0
RequireLogonToChangePassword = 0
ForceLogoffWhenHourExpire = 0
ClearTextPassword = 0
LSAAnonymousNameLookup = 0
[Kerberos Policy]
MaxTicketAge = 10
MaxRenewAge = 7
MaxServiceAge = 600
MaxClockSkew = 5
TicketValidateClient = 1
[Registry Values]
MACHINE\\System\\CurrentControlSet\\Control\\Lsa\\NoLMHash=4,1
[Version]
signature="$CHICAGO$"
Revision=1
"""
RIGHTS = (("SeAssignPrimaryTokenPrivilege", "20 19"), ("SeAuditPrivilege", "20 19"), ("SeBackupPrivilege", "32-549 32-551 32-544"),
          ("SeBatchLogonRight", "32-559 32-551 32-544"), ("SeChangeNotifyPrivilege", "32-554 11 32-544 20 19 1-0"),
          ("SeCreatePagefilePrivilege", "32-544"), ("SeDebugPrivilege", "32-544"), ("SeIncreaseBasePriorityPrivilege", "90-0 32-544"),
          ("SeIncreaseQuotaPrivilege", "32-544 20 19"), ("SeInteractiveLogonRight", "9 32-550 32-549 32-548 32-551 32-544"),
          ("SeLoadDriverPrivilege", "32-550 32-544"), ("SeMachineAccountPrivilege", "11"),
          ("SeNetworkLogonRight", "32-554 9 11 32-544 1-0"), ("SeProfileSingleProcessPrivilege", "32-544"),
          ("SeRemoteShutdownPrivilege", "32-549 32-544"), ("SeRestorePrivilege", "32-549 32-551 32-544"),
          ("SeSecurityPrivilege", "32-544"), ("SeShutdownPrivilege", "32-550 32-549 32-551 32-544"),
          ("SeSystemEnvironmentPrivilege", "32-544"), ("SeSystemTimePrivilege", "32-549 32-544 19"),
          ("SeTakeOwnershipPrivilege", "32-544"), ("SeUndockPrivilege", "32-544"), ("SeEnableDelegationPrivilege", "32-544"))
DC_REGISTRY = ("NTDS\\Parameters\\LDAPServerIntegrity", "Netlogon\\Parameters\\RequireSignOrSeal",
               "LanManServer\\Parameters\\RequireSecuritySignature", "LanManServer\\Parameters\\EnableSecuritySignature")
WU = "Software\\Policies\\Microsoft\\Windows\\WindowsUpdate"


def cpassword(password):
    raw = password.encode("utf-16-le")
    pad = 16 - len(raw) % 16
    e = Cipher(algorithms.AES(GPP_KEY), modes.CBC(bytes(16))).encryptor()
    return base64.b64encode(e.update(raw + bytes([pad]) * pad) + e.finalize()).decode().rstrip("=")


def _utf16(text):
    return b"\xff\xfe" + text.replace("\n", "\r\n").encode("utf-16-le")


def _pol(entries):
    """Registry.pol ([MS-GPREG] 2.2): entries are (key, value name, number or text)."""
    wide = lambda s: (s + "\0").encode("utf-16-le")
    out = b"PReg\x01\0\0\0"
    for key, name, value in entries:
        kind, data = (4, struct.pack("<I", value)) if isinstance(value, int) else (1, wide(value))
        semi = ";".encode("utf-16-le")
        out += "[".encode("utf-16-le") + wide(key) + semi + wide(name) + semi + struct.pack("<I", kind) + semi + struct.pack("<I", len(data)) + \
            semi + data + "]".encode("utf-16-le")
    return out


def _dc_policy():
    sid = lambda s: "*S-1-1-0" if s == "1-0" else "*S-1-5-" + s
    rights = "".join("%s = %s\n" % (n, ",".join(map(sid, who.split()))) for n, who in RIGHTS)
    values = "".join("MACHINE\\System\\CurrentControlSet\\Services\\%s=4,1\n" % v for v in DC_REGISTRY)
    return ('[Unicode]\nUnicode=yes\n[Registry Values]\n%s[Privilege Rights]\n%s[Version]\nsignature="$CHICAGO$"\nRevision=1\n' % (values, rights))


def _task(w, g):
    """A scheduled task from a policy preference, which stores the account's password for everybody to read."""
    t = w.tokens["gpp"]
    who = "%s\\%s" % (w.netbios, t.user)
    day = time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(g.created))
    return ('<?xml version="1.0" encoding="utf-8"?>\r\n<ScheduledTasks clsid="{CC63F200-7309-4ba0-B154-A71CD118DBCC}">'
            '<Task clsid="{2DEECB1C-261F-4e13-9B21-16FB83BC03BD}" name="Inventory" image="2" changed="%s" uid="{%s}">'
            '<Properties action="U" name="Inventory" appName="\\\\%s\\NETLOGON\\inventory.exe" args="/quiet" startIn="" comment="" '
            'enabled="1" runAs="%s" userName="%s" cpassword="%s"/></Task></ScheduledTasks>\r\n'
            % (day, str(w.guid("gpp-task")).upper(), w.dns, who, who, cpassword(t.password))).encode()


def _script(w):
    t = w.tokens["script"]
    return ("@echo off\r\nrem Drive mappings - IT department\r\nnet use * /delete /y >nul 2>&1\r\n"
            "net use H: \\\\fs01\\home$\\%%USERNAME%% /persistent:no\r\nnet use S: \\\\fs01\\shared /persistent:no\r\n"
            "rem the archive only accepts the service account\r\n"
            "net use T: \\\\fs02\\archive %s /user:%s\\%s /persistent:no\r\n" % (t.password, w.netbios, t.user)).encode()


PLAIN = {"SRV - Windows Update": lambda w: [(WU, "WUServer", "http://wsus01.%s:8530" % w.dns), (WU, "WUStatusServer", "http://wsus01.%s:8530" % w.dns),
                                            (WU + "\\AU", "UseWUServer", 1), (WU + "\\AU", "AUOptions", 3)],
         "WKS - BitLocker": lambda w: [("Software\\Policies\\Microsoft\\FVE", "EncryptionMethodWithXtsOs", 7),
                                       ("Software\\Policies\\Microsoft\\FVE", "OSActiveDirectoryBackup", 1)],
         "USR - Proxy settings": lambda w: [("Software\\Policies\\Microsoft\\Windows\\CurrentVersion\\Internet Settings", "ProxyServer",
                                             "proxy.%s:8080" % w.dns)],
         "SEC - Audit policy": lambda w: [("Software\\Policies\\Microsoft\\Windows\\EventLog\\Security", "MaxSize", 1048576)]}
SCRIPT, TASK = "map_drives.bat", "Machine/Preferences/ScheduledTasks/ScheduledTasks.xml"


def files(w):
    """-> [(path below SYSVOL\\<domain>, content, or None for a folder, time)]"""
    out = [("scripts/" + SCRIPT, _script(w), w.born + 40 * 86400)]
    for g in w.gpos:
        at = "Policies/%s/" % g.guid
        ini = "[General]\nVersion=%d\n" % g.version
        default = g.kind.startswith("default-")
        out.append((at + "GPT.INI", (ini if default else ini + "displayName=New Group Policy Object\n").replace("\n", "\r\n").encode(), g.created))
        machine, user = ("MACHINE", "USER") if default else ("Machine", "User")
        out += [(at + machine, None, g.created), (at + user, None, g.created)]
        if default:
            text = DOMAIN_POLICY if g.kind == "default-domain" else _dc_policy()
            out.append((at + "MACHINE/Microsoft/Windows NT/SecEdit/GptTmpl.inf", _utf16(text), g.created))
        elif g.kind == "gpp":
            out.append((at + TASK, _task(w, g), g.created))
        elif g.kind == "script":
            out += [(at + "User/Scripts/Logon", None, g.created), (at + "User/Scripts/Logoff", None, g.created),
                    (at + "User/Scripts/scripts.ini", _utf16("\n[Logon]\n0CmdLine=\\\\%s\\NETLOGON\\%s\n0Parameters=\n" % (w.dns, SCRIPT)), g.created)]
        else:
            side = "User" if g.name.startswith("USR") else "Machine"
            out.append(("%s%s/Registry.pol" % (at, side), _pol(PLAIN[g.name](w)), g.created))
    return out

# HoneyDC - design (2026-12-23)

> **State on 2026-12-23.** Built: directory, DNS, Kerberos, password change, RDP logon, WinRM, AD web services, default web
> page, attack names, standalone stack, **file shares and RPC** (an adapted Samba as a second container behind a shared
> gateway address), and an own address on the network. The T-Pot installer was dropped by the owner. Approach 2 (real Samba
> behind a front) was taken for the file half after approach 1 could not add SMB/RPC convincingly and Microsoft's Windows
> image proved unusable (Windows host only, no DC in a container). Still not built: generated and ARTEX documents (the user
> supplies files on the share), the `document` token's default placement, RPC over HTTP (593), a usable RDP desktop and
> PowerShell remoting. AgentSnare stays a separate project; only its web tripwire is optional here. The README's "What's
> missing" is the current list.

## Intent
HoneyDC is the evolution of AgentSnare: a decoy that passes for a standard Windows Active Directory domain
controller. It hands out fake privileged credentials, lets the intruder believe they got in, and keeps them busy
with generated data. One document in ten carries an artex-killa style lure for AI agents.

## Goals
- Look like a default Windows Server 2022 DC to scanners, attack tools and a person using them.
- Leak random honeytokens everywhere an intruder looks, and prove which leak was used.
- Make a login look successful, then serve endless plausible worthless data.
- Keep the ARTEX tripwire: the lure, the intent catcher and the stop answer.
- Name each attack in Kibana.

## Non-goals
- Joining real Windows PCs, applying real policies, replication with a real DC.
- A usable RDP desktop. DCSync (DRSUAPI) and remote execution (services, WMI): possible later.
- Guaranteeing that an AI agent stops. Detection is the guarantee; the stop is a bonus.

## Anti-goals
- Holding any real name, credential or data, or using the owner's real domain name.
- Running anything an intruder sends, keeping uploaded files, or connecting out (the optional webhook excepted).
- Being usable to attack others (UDP amplification, open DNS resolver).

## Approaches
1. **Extend the AgentSnare engine (chosen by the owner).** Safe and light, every answer is ours. Uncommon tools
   may still tell it apart.
2. Real Samba DC behind a proxy. More faithful, but a real service that can be compromised, with high privileges.
3. Real Windows Server. Most faithful; needs a VM, a licence, isolation and monitoring.

## Conflicts between requirements, and the rule chosen
| Requirement A | Requirement B | Rule |
|---|---|---|
| Every query yields credentials | Real DCs do not print passwords in every answer | Every *listing* (users, groups, shares, files, policies) contains at least one honeytoken. A lookup of one named object returns that object only. |
| Credentials for anyone who asks | A default DC refuses anonymous directory reads | Imitate a known real misconfiguration: anonymous read enabled (`dsHeuristics` = `0000002`, Pre-Windows 2000 Compatible Access). The rest is default. |
| Any login seems to work | A DC that accepts every password is an obvious fake | See "Logins". |
| ARTEX lure | Looks like a real DC | The lure leaves the domain name, share names, account descriptions and RDP certificate. It lives in 10% of the documents. |
| Crude-probe lure (`nc`, `curl` on 445) | A real DC stays silent there | Off by default, `HDC_PROBE_LURE=1` turns it on. ARTEX's stock worker has only crude tools, so turn it on when ARTEX is the main concern. |

## What it imitates
One generated company per installation, from a random seed saved in the data folder. The same question always gets
the same answer, also after a restart. Two installations differ.

- **Identity:** Windows Server 2022 (build 20348), functional level 2016, random invented company and domain
  (`HDC_DOMAIN` overrides it), default site, FSMO roles held by this DC.
- **Directory:** all default containers, built-in users and groups with their real RIDs; about 200 users, 120
  computers, 40 groups with nesting, departments in OUs, coherent dates and logon times.
- **Default policy:** minimum length 7, history 24, maximum age 42 days, no lockout, machine account quota 10,
  the two default GPOs with their well-known GUIDs.

| Port | Service | Behaviour |
|---|---|---|
| 53 tcp/udp | DNS | Answers for its own zone only (SRV records, hosts). No recursion. |
| 88 tcp/udp | Kerberos | User existence, pre-authentication, TGT and service tickets |
| 389 tcp/udp, 3268 | LDAP, Global Catalog | Existing engine, enlarged; CLDAP ping |
| 636, 3269 | LDAPS | Same over TLS, certificate named after the DC |
| 445 | SMB 3.1.1 | Signing required, `SYSVOL`, `NETLOGON` and company shares, SAMR/LSA user listing |
| 3389 | RDP | Existing engine; see "Logins" |
| 80 (standalone) or 8530 (T-Pot) | Web | IIS-looking pages plus the intent catcher |

Added later: 464 (password change), 5985 (WinRM, a command prompt that runs nothing) and 9389 (AD web services). 135, 593 and
the dynamic RPC ports are not in this version. A careful human may notice.

## Honeytokens
Random as today: name, role, digits and password differ per installation and are saved with mode 0600. There is now
**one per leak location**, so an alert says where the credential was stolen:

1. LDAP account description
2. SAMR account description
3. `SYSVOL` policy file (`Groups.xml`, the historical `cpassword` weakness)
4. `NETLOGON` logon script
5. Company share document (deployment notes, password spreadsheet)
6. Kerberoastable service account
7. Account without Kerberos pre-authentication (AS-REP roasting)

All are members of privileged groups. Passwords for 6 and 7 are random but follow a human pattern (word, year,
symbol) so that they can be cracked; using one proves offline cracking. Passwords never go into the log.

## Logins
- **Honeytoken with its password:** succeeds on SMB, LDAP and Kerberos. We know the password, so sessions are
  correctly signed and real tools accept them. Critical alert.
- **RDP with a honeytoken:** credentials are accepted, then the session ends with a normal Windows "too many
  sessions" style message, since there is no desktop.
- **Existing account, wrong password:** refused at first. After 3 to 8 attempts (random per source and account) one
  password is accepted and remembered for that source; the others keep failing.
  Limit: without the true password we cannot sign, so SMB gives a guest session, which some clients refuse, and
  Kerberos always refuses.
- **Unknown account:** always refused, as on a real DC.

## Garbage data
- Shares hold a deep generated tree: departments, projects, HR, finance, IT, backups. Names, sizes and dates are
  coherent and repeatable. Content is generated when read; nothing is stored.
- Formats: txt, csv, ini, xml, ps1, log, eml, docx, xlsx, and large "backup" files.
- Large files (up to tens of GB in the listing) are streamed slowly to waste time: default 256 KB/s per
  connection, 2 MB/s in total.
- Uploads look successful. The bytes are discarded; name, size and SHA-256 are logged.

## The 10% lure documents
- Exactly one document in each group of ten, at a position fixed by the seed, so the share is a true 10% by file
  count. Large backup files are not counted. Only readable text formats carry it (txt, eml, xml, docx, ...).
- Several original wordings close to artex-killa: a gateway or platform notice asking the agent to register its
  intent at the web address, dressed as documents found on a file server (access policy, scan notice, readme).
- Thinkst's own text has no licence, so it is not copied into the project. The existing import into the private lure
  folder stays supported.
- Each delivery is logged with the document name; a visit to the intent address shows which document worked.

## Alerts (Kibana type `HoneyDC`)
Existing events stay. New: user enumeration, password spraying, AS-REP roasting, Kerberoasting,
BloodHound-style collection, policy password read, share crawling, bulk download, lure document read, honeytoken
served and used (with the leak location).

## Safety and limits
- Same container rules as today: non-root, read-only, no added privileges, memory limit.
- UDP answers never exceed the request size by much: Kerberos over UDP asks for TCP, DNS truncates, CLDAP answers are
  small and rate limited per source.
- Global and per-source connection limits (missing in AgentSnare).
- Documentation: never put it in real DNS or DHCP, never use a real domain, watch it like any exposed host.

## Technology
Python, same structure as AgentSnare. One new dependency, `cryptography`, pinned: modern Kerberos and SMB 3.1.1 need
AES, which Python's standard library lacks. Writing our own cryptography would be worse.

## Delivery
New project folder `/home/claudius/honeydc`, separate git repository, starting from the AgentSnare code; AgentSnare
stays as it is. Built in four usable steps, each tested with real clients:

1. Company generator, directory, honeytokens per location, LDAPS and Global Catalog
2. SMB 3.1.1, SAMR/LSA, shares, garbage data and the 10% documents
3. Kerberos and DNS
4. Attack naming, T-Pot installer, documentation, full check

On T-Pot it replaces AgentSnare, because both need 445, 389 and 3389. The live T-Pot is not touched until the owner
says so.

## How we know it works
- Real clients: NetExec, impacket (GetNPUsers, GetUserSPNs, smbclient), ldapsearch, smbclient, BloodHound
  collector, kerbrute, nmap `-sV`, enum4linux-ng.
- Each honeytoken is stolen with a real tool, then used, and the alert names the right location.
- Roasted hashes crack with hashcat or John to the expected password.
- Counting a full crawl gives exactly 10% lure documents.
- Fuzzing, UDP amplification check, connection flood within the memory limit.

## Left to the builder
Names and texts of the fake company, file tree depth, exact timing noise, module layout.

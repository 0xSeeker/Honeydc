# Changelog

## 0.1.0 - 2026-12-27

First version. It began as AgentSnare and became a project of its own.

One address, three containers: a gateway that owns the address and lets nothing out, a Python decoy, and an adapted Samba.

- Invented company from a random seed: directory over LDAP, LDAPS and Global Catalog, with permissions and schema
- DNS, Kerberos with both roasting attacks, Remote Desktop logon, default IIS page
- Password change (464), WinRM with a command prompt that runs nothing (5985), AD web services (9389)
- File shares `SYSVOL`, `NETLOGON`, `C$`, `ADMIN$` and `Install` on SMB (445, 139), and RPC (135, 49664-49670): account
  and share listings, SID lookup, password policy, DCSync of the invented accounts. Nothing can be written
- Samba is built from Debian's source plus `samba/windows.patch`, so it names itself as Windows Server 2022 and logs
  for HoneyDC. It runs from nothing and restarts once a day, so nothing an intruder changes stays
- Eight honeytokens, one per place (`ldap`, `samr`, `gpp`, `script`, `share`, `kerberoast`, `asrep`, `document`), so an
  alert says where a password was stolen
- Attack names with MITRE ATT&CK numbers, for both halves of the server
- Your own files on the `Install` share (`data/share`); each read is logged
- Standalone stack laid out like T-Pot, with a Kibana dashboard
- CI checks the code's security: CodeQL, Ruff's security rules, zizmor for the workflows, Trivy for Dockerfiles and
  images, gitleaks, pip-audit. GitHub actions are pinned to a commit
- An optional own address on your network (`docker-compose.lan.yml`), to run next to T-Pot
- Optional Portainer to manage the containers from a browser, on 127.0.0.1 only
- `tools/join_agentsnare.sh` adds AgentSnare's web tripwire for AI agents, on the same address

Not included yet: see "What's missing" in the README.

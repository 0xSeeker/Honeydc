# HoneyDC implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: superpowers:executing-plans. Steps use checkboxes.

**Goal:** a decoy that passes for a default Windows Server 2022 domain controller, leaks tracked honeytokens, keeps
intruders busy with generated data, and carries artex-killa style lures in 10% of its documents.

**Architecture:** one asyncio Python process. `world` generates a company from a saved seed; `directory` turns it into
LDAP entries; `vfs` turns it into file shares. Protocol modules only translate between the wire and those three.
`auth` decides every logon, `detect` names attacks from the event stream.

**Tech stack:** Python >= 3.11, `cryptography` (the only runtime dependency), Docker (amd64, arm64).

**Spec:** `docs/design.md`

## Global constraints
- Settings are `HDC_*` environment variables. Log type is `HoneyDC`. Data lives in `HDC_DATA_DIR` (`/data/honeydc`).
- Same seed gives the same answers after a restart and on any Python version (own generator, not `random`).
- Passwords are never written to the log, except those an intruder typed.
- No outgoing connections except the optional webhook. Uploaded bytes are never stored.
- No Thinkst text in the repository. Every source file has the SPDX header.
- Container: uid 2000, read-only, no capabilities, 256 MB.

## Review focus
1. Same installation restarted: same domain, SIDs, tokens and file sizes -> `test_world.test_restart_is_identical`
2. A file's listed size differs from the bytes served -> no files yet
3. Truncated or hostile packets on each port -> `test_garbage` and `test_hostile_packets` per protocol, `ci/fuzz.py`
4. Read-only or full data folder -> `test_world.test_unwritable_data_dir_still_starts`
5. Many slow connections -> `test_main.Limits`

## Status

Written on 2026-12-23. The owner dropped the T-Pot installer: HoneyDC runs on its own, with a log stack laid out like T-Pot's.

**Revised the same day.** The file half (task 3) was not written by hand. Microsoft's Windows Server image cannot be a
domain controller in a container and runs on a Windows host only, so it was ruled out. Instead HoneyDC gained a second
container, an adapted Samba, as its file and RPC half; the Python decoy and Samba share one address behind a gateway and
show the same invented company. AgentSnare stays a separate project; only its web tripwire is optional here. Generated and
ARTEX documents are still not written by HoneyDC: the user puts their own files on the share.

## Tasks
- [x] **1 Foundation** `prng.py` (`Rng(seed, *labels)`: `below, choice, sample, chance, bytes`), `crypto.py` (MD4, RC4,
  AES-CTS, Kerberos keys, SMB key derivation, CMAC), `events.py`, `config.py`, `world.py` (`World`, `User`, `Computer`,
  `Group`), `tokens.py` (one token per leak location, `state.json` mode 0600), `auth.py` (`Auth.ntlm`, `Auth.password`)
- [x] **2 Directory** `directory.py` (`Directory.search(base, scope, filter)`), `ldap_proto.py` (paging, referrals, SASL
  signing and sealing, StartTLS, CLDAP), `tls.py`. Checked with ldapsearch, NetExec, bloodhound-ce, nmap
- [x] **3 Files and RPC (Samba, not hand-written code)** `samba/` (Dockerfile building Samba from Debian source + `windows.patch`,
  `provision.py`, `run.sh`), `gateway/` (the one address, no way out), `src/honeydc/samba_export.py`, `sysvol.py`,
  `samba_log.py` (Samba's log -> HoneyDC events). Shares, SAMR/LSA, srvsvc, DCSync. Checked with smbclient, impacket,
  NetExec, SoaPy. Generated/ARTEX documents are not written: the user supplies files (`data/share`)
- [x] **4 Kerberos, DNS (SMB logons depend on 3)** `kerberos.py`, `dns_proto.py`; Kerberos logons on SMB and LDAP. Checked with GetNPUsers,
  GetUserSPNs, getTGT, NetExec `-k`
- [x] **5 RDP, web, detection** `rdp_proto.py`, `http_proto.py`, `detect.py`. Checked with FreeRDP, curl
- [x] **6 Delivery** Dockerfile, compose, `pyproject.toml`, `ci/`, `.github/`, `elk/`, README and other documents. Every CI
  script is run locally before the commit
- [x] **7 Remaining ports** `kpasswd_proto.py`, `winrm_proto.py` with `console.py`, `adws_proto.py` with `nbfx.py`, the PAC in
  Kerberos tickets, `GSSAPI` logon on LDAP. Checked with kpasswd, impacket, NetExec, SoaPy, `ldapsearch -Y GSSAPI`
- [x] **8 AgentSnare added (optional)** `tools/join_agentsnare.sh`, `honeydc.samba_export --names`,
  `docker-compose.agentsnare.yml`; adds only AgentSnare's web tripwire (port 8530), on the same address. Checked with
  `ci/join.sh`

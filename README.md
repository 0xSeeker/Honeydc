# HoneyDC

A decoy that passes for a default **Windows Server 2022 domain controller**. It invents a company (about 200 users, 120
computers, 40 groups), leaks the passwords of fake administrators on purpose, and tells you when somebody uses one.
It runs on its own with Docker, with a log stack laid out like [T-Pot](https://github.com/telekom-security/tpotce):
decoy → Logstash → Elasticsearch → Kibana.

It started from AgentSnare and is now a project of its own; [AgentSnare](https://github.com/0xSeeker/AgentSnare) stays a
separate one and can be [added to it](#adding-agentsnare). **Read [What's missing](#whats-missing) before you rely on it.**

An intruder sees one machine with one address. Behind it are three containers:

| Container | Role |
|---|---|
| `honeydc-gateway` | Owns the address and the ports. Blocks every connection that starts from inside |
| `honeydc` | Directory, Kerberos, DNS, Remote Desktop, WinRM, web. Written for this purpose: it only pretends |
| `honeydc-samba` | File shares and RPC. This is real software, [Samba](https://www.samba.org/), adapted to look like Windows and filled with the same company |

## Start

You need Linux with Docker Compose 2.24 or later, about 4 GB of free memory (500 MB for the fake server alone), 5 GB of disk,
and a machine that holds nothing else of value. The first start compiles Samba, which takes 10 minutes or more.

```sh
cp .env.example .env                  # set HDC_PUBLIC_IP to this machine's IP
docker compose up -d                  # fake server, Elasticsearch, Logstash, Kibana
docker compose up -d honeydc samba    # or the fake server alone
```

Port 445 or another one already taken, for example by T-Pot? Give it [its own address](#its-own-address-on-your-network).

- **Events:** `data/honeydc/log/honeydc.json`, one JSON object per line.
- **Dashboard:** <http://127.0.0.1:64296/kibana/app/dashboards#/view/honeydc>. The first start takes a few minutes. Kibana
  has no password, so it only listens on the machine itself. From elsewhere: `ssh -L 64296:127.0.0.1:64296 you@machine`.
- **Your fake company and its honeytokens:** `data/honeydc/state.json` (keep it private).

### Managing the containers with Portainer (optional)

[Portainer](https://docs.portainer.io/) shows the containers in a browser: state, logs, memory, start, stop and restart.

```sh
docker compose -f docker-compose.portainer.yml up -d
docker logs honeydc-portainer 2>&1 | grep setup_token= | tail -1    # the code for the first login
```

Open <https://127.0.0.1:64300>, accept the self-signed certificate, paste the code and choose a password. Do it within 5
minutes, or run `docker restart honeydc-portainer` and take the new code. From elsewhere:
`ssh -L 64300:127.0.0.1:64300 you@machine`.

- **Keep it on 127.0.0.1.** Whoever logs in to Portainer controls Docker, and so the whole machine. The decoy cannot reach it.
- Portainer sees every container on the machine, T-Pot's too if it is there.
- Portainer marks the `honeydc` stack as "limited", because it was not started from Portainer. Starting, stopping and reading
  the logs of its containers work; for a change in `.env` or an update, use `docker compose up -d` in this folder.
- To remove it with its settings: `docker compose -f docker-compose.portainer.yml down -v`.

Without Docker (Python 3.11 or later, no file shares and no RPC): `pip install .`, then
`HDC_DATA_DIR=./data HDC_PORTS=ldap:10389 honeydc`.

Never give the decoy a real domain name of yours, and never put it in your real DNS or DHCP: no honest computer has a
reason to talk to it, so every connection is worth a look.

## What it does

| Port | Service | Behaviour |
|---|---|---|
| 53 | DNS | The invented domain only. Every server name leads to the decoy. Not an open resolver. |
| 80 | Web | The default IIS page |
| 135, 49664-49670 | RPC | Account and share listings, SID lookup, password policy, DCSync of the invented accounts |
| 139, 445 | File shares | `SYSVOL`, `NETLOGON`, `C$`, `ADMIN$` and `Install`. Nothing can be written. Signing required, no SMB1, as on Windows |
| 88 | Kerberos | Tells which accounts exist, checks passwords, issues tickets (AS-REP roasting and Kerberoasting work) |
| 389, 636, 3268, 3269 | LDAP, LDAPS, Global Catalog | The whole directory: users, groups, computers, policies, permissions, schema |
| 464 | Password change | Seems to work: the new password is then valid, for that source only |
| 3389 | Remote Desktop | Real logon (NLA); a right password gets "access denied" at the end, since there is no desktop |
| 5985 | WinRM | Real logon; a fake administrator gets a command prompt with invented answers. Nothing is ever run |
| 9389 | AD web services | The same directory, for the PowerShell module and SoaPy |
| 8530 | Web tripwire for AI agents | From AgentSnare, once [added](#adding-agentsnare) |

**Honeytokens.** Eight fake privileged accounts with random passwords, different in every installation and the same for
ever after. Each belongs to one place, so an alert says *where* the password was stolen:

| Place | How it is stolen |
|---|---|
| `ldap` | Written in an account's description |
| `samr` | The same, but only in the account list over RPC |
| `share` | Remark of the share `Install` |
| `gpp` | Password in a group policy file in `SYSVOL`, "encrypted" with the key Microsoft published |
| `script` | Logon script in `NETLOGON` |
| `kerberoast` | Service ticket, cracked offline |
| `asrep` | Account without pre-authentication, cracked offline |
| `document` | Nowhere by default; for [a file of your own](#your-own-files-on-the-share) |

**Wrong passwords.** An existing account refuses 3 to 8 guesses, then lets one in on purpose, so that guessing seems to
pay off. Unknown accounts are always refused, as on a real server. On the file shares only real passwords count.

**Attack names.** On top of raw events the log holds `attack.*` events with their MITRE ATT&CK number: password spraying
and guessing, account guessing, AS-REP roasting, Kerberoasting, forged tickets, BloodHound-style collection, searches for
administrators, delegation, LAPS, certificates and trusts, directory dumps, account and share listings, DCSync, reading policy
passwords, admin shares, port scans, use of a stolen password. One alert per source and attack every hour. `HDC_WEBHOOK` sends the important ones to an address of yours.

Honeytoken passwords never appear in the log. Everything an intruder types does, so protect the `data` folder.

## Your own files on the share

Put files in `data/share`. They appear on the share `Install`, read-only, and each time somebody opens one the log says so.
HoneyDC writes no documents itself. Use nothing real.

To know that a document was read *and used*, put the `document` honeytoken in it. Its name and password are in
`data/honeydc/state.json`, in the entry with `"location": "document"`.

## Adding AgentSnare

[AgentSnare](https://github.com/0xSeeker/AgentSnare) works on its own. It can also bring its web tripwire for AI agents
(ARTEX) to HoneyDC, on the same address and with the same server name:

```sh
tools/join_agentsnare.sh --ip 192.168.1.20      # HoneyDC's address
```

It uses AgentSnare from `../AgentSnare` (or `--agentsnare FOLDER`), fetches it from GitHub if it is not there, and starts
everything. From then on `docker compose` in this folder handles both, and their events are in the same dashboard.
AgentSnare's folder is not changed. Only its tripwire (port 8530) is used here; HoneyDC has its own LDAP, RDP and shares.

- `--no-start` only prepares `.env`. `honeydc samba agentsnare` at the end starts them without Kibana.
- To separate them again: `docker compose down`, delete the line `COMPOSE_FILE=` in `.env`, `docker compose up -d`.

### Using the artex-killa texts

The warning texts that stop an ARTEX agent come from Thinkst's
[artex-killa](https://github.com/thinkst/artex-killa) script. They have no licence, so neither project contains them;
AgentSnare starts with its own wording, and has a tool that takes the originals out of the script for you:

```sh
sudo python3 ../AgentSnare/tools/fetch_thinkst_lures.py --out data/agentsnare/lures
docker compose restart agentsnare
docker logs honeydc-agentsnare 2>&1 | grep '"startup"' | tail -1      # must say "page": "custom", "stop": "custom"
```

- The tool downloads one fixed version of the script, checks it, and reads it without running it. If you have the file
  already, add `--from-file artex-killa.py`.
- It writes `page.txt` and `stop.txt`. You can edit them or write your own; AgentSnare's README lists the rules.
- They are shown on the web tripwire only. Keep them private: `data` is ignored by git.

## What's missing

| Missing | What an intruder notices |
|---|---|
| Documents on the share, and one in ten about ARTEX | `Install` is empty until you [put files there](#your-own-files-on-the-share) |
| A desktop over RDP | Right password, then "access denied" |
| PowerShell remoting (`Enter-PSSession`, evil-winrm) | Logs on, then ends in an error. The command prompt (`cmd`) works |
| Starting services, tasks or programs over RPC (`psexec`, `wmiexec`) | Refused, although the account is an administrator |
| RPC over HTTP (port 593) | Closed |

Smaller gaps:

- The two halves only share their starting point. A password changed over Kerberos is not known on the file shares, and the
  other way round.
- A guessed password is let in only where it can be checked: Kerberos and the file shares always refuse it, and RDP, WinRM,
  AD web services and signed LDAP only accept common passwords.
- Samba restarts once a day (`HDC_RESET_HOURS`), to throw away whatever an intruder changed. Ports 445 and 135 are closed for
  about half a minute then.
- AD web services were tested with SoaPy and against Microsoft's documentation, not with the real PowerShell module. Name
  translation, the metadata page and logon with a plain user name and password are not there.
- The schema lists all attributes and classes but only the most used ones exist as objects.
- No IPv6 answers from DNS.
- Tested on Linux, amd64, with attack tools for Linux. Not tested with a real Windows client. arm64 is built by CI only.
- A careful human who compares it with a real server will find differences. It is a tripwire, not a perfect copy.

**Why not Microsoft's Windows Server image?** It only runs on a Windows host, and Microsoft does not support a domain
controller in a container. A real Windows would also be a real machine for an intruder to take over.

## Its own address on your network

By default HoneyDC uses this machine's address and ports. With `docker-compose.lan.yml` it gets an address of its own, like a
separate machine. That is the better choice next to T-Pot, or when a port is taken. In `.env`:

```sh
HDC_PUBLIC_IP=192.168.1.50            # a free address, outside the range that your DHCP hands out
HDC_LAN_SUBNET=192.168.1.0/24         # your network
HDC_LAN_GATEWAY=192.168.1.1           # your router
HDC_LAN_PARENT=eth0                   # this machine's network card (see: ip route)
COMPOSE_FILE=docker-compose.yml:docker-compose.lan.yml
```

- Test it from another computer: this machine itself cannot reach that address.
- On a virtual machine, the hypervisor must allow several MAC addresses on its network card ("promiscuous mode" or "MAC
  spoofing"). Where that is impossible, for example on Wi-Fi, add `HDC_LAN_DRIVER=ipvlan`.
- Kibana's port 64296 is also T-Pot's: set `HDC_KIBANA_PORT` to another one.

Without an own address: if port 53 is taken by `systemd-resolved`, set `HDC_PUBLIC_IP`, and the ports are opened on that address
only. To change ports, write a `docker-compose.override.yml` with `ports: !override` for the service `gateway`. If Docker says
that all its address pools are used (T-Pot has many networks), add `default-address-pools` to `/etc/docker/daemon.json`.

## Settings

All in `.env`; [.env.example](.env.example) explains each one. To start again with a new company, stop the decoy and delete
`data/honeydc/state.json` and `data/honeydc/cert`.

## Safety

Nothing inside can start a connection, except to your webhook. All containers have a read-only file system, no-new-privileges
and memory and process limits.

- `honeydc` runs without root and without any Linux capability, never runs what an intruder sends, and takes at most 400
  connections (60 per source). UDP answers are small and limited per source, so it is useless for amplification attacks.
- `honeydc-samba` is real software and needs root with six capabilities inside its container. Somebody could break into it one
  day. Then they are in a container that holds only invented data, cannot connect anywhere, and starts from nothing every day.
  Update it now and then: `docker compose build --pull --no-cache samba && docker compose up -d`.
- Elasticsearch is not reachable from the decoy or the network.

See [SECURITY.md](SECURITY.md). Use it only on networks you own or are allowed to defend.

## Development

See [CONTRIBUTING.md](CONTRIBUTING.md) and the [design](docs/design.md).

## Licence

[PolyForm Noncommercial 1.0.0](LICENSE.md): free for personal, research and other non-commercial use.
The changes to Samba in `samba/windows.patch` are under
Samba's licence, GPL-3.0-or-later. [NOTICE.md](NOTICE.md) lists third-party material.

# Security policy

HoneyDC is a **decoy**: every user, computer, password and certificate it shows is invented, and it lets intruders "in" in
order to record them. Run it only on networks you own or are allowed to defend, on a machine with nothing else of value.

## Its data is sensitive

- `data/honeydc/state.json` holds the honeytoken passwords. Somebody who reads it can avoid them.
- `data/honeydc/log/` holds what intruders typed: user names, passwords, password hashes, addresses. People also mistype
  their real password.
- Elasticsearch and Kibana have no password. Elasticsearch is not published; Kibana listens on 127.0.0.1 only. Keep it so,
  or put a proxy with a login in front.
- Portainer, if you add it, controls Docker and so the whole machine. It also listens on 127.0.0.1 only: keep it so, and
  give it a long password.

Events are deleted from Elasticsearch after 30 days (`HDC_RETENTION_DAYS`). The log file keeps at most 600 MB.

## Broken cryptography on purpose

The decoy speaks MD4, MD5, RC4 and TLS 1.0, because Windows does. They protect nothing real here.

## Reporting a problem

If you can crash the decoy, make it contact another machine, read or write outside its data folder, or make it leak anything
real, please use "Report a vulnerability" (Security → Advisories) on GitHub instead of a public issue, with the input that
triggers it.

# Notices

HoneyDC is licensed under the **PolyForm Noncommercial License 1.0.0** (see [LICENSE.md](LICENSE.md)). In plain words (the
licence text decides): free for personal use, research, teaching, charities and public institutions; no commercial use; pass
on the licence and the `Required Notice:` line; no warranty. This is a source-available licence, not an open-source one.

## Third-party material not covered by this licence

| Material | Where | Owner and terms |
|---|---|---|
| Active Directory schema: names, identifiers and types | `src/honeydc/schema.txt` | Facts published by Microsoft ([MS-ADA1] to [MS-ADSC]), read from the copy in [ldap3](https://github.com/cannatag/ldap3) by `tools/make_schema.py`. No ldap3 code is included. |
| Word list of .NET binary SOAP | `src/honeydc/nbfs.txt` | Facts published by Microsoft ([MC-NBFS]), read from its Word file by `tools/make_nbfs.py` |
| Elasticsearch, Logstash and Kibana images | used by `docker-compose.yml`, not included | Built by [T-Pot](https://github.com/telekom-security/tpotce) (GPL-3.0); the programs are Elastic's, under the Elastic License 2.0. The layout follows T-Pot; the files here are HoneyDC's own. |
| Portainer CE image | optional, used by `docker-compose.portainer.yml`, not included | Portainer.io, under the zlib licence |
| GeoLite2 data | inside the Logstash image, not included | MaxMind |
| `cryptography` | installed in the image | Apache-2.0 or BSD-3-Clause |
| Samba | compiled into the `honeydc-samba` image from Debian's source package | The Samba Team, GPL-3.0-or-later. The changes in `samba/windows.patch` are under the same licence. The image is built locally and is not published |
| AgentSnare | optional, not included | Same author and licence as HoneyDC |

Windows, Active Directory and IIS are Microsoft trademarks. HoneyDC is not affiliated with Microsoft, Samba, Elastic or
Deutsche Telekom.

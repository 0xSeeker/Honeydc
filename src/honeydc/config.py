# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""HDC_* environment variables -> a ready Context. Everything has a working default."""
import ipaddress
import os
import re

from . import auth, detect, directory, events, rdp_proto, server, tls, tokens, world

DEFAULT_PORTS = "dns:53,http:80,kerberos:88,ldap:389,kpasswd:464,ldaps:636,gc:3268,gcs:3269,rdp:3389,winrm:5985,adws:9389"
DOMAIN_RE = re.compile(r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+")


def parse_ports(spec):
    """'proto:listen[=public],...' -> [(proto, listen, public)]."""
    out = []
    for item in filter(None, (x.strip() for x in spec.split(","))):
        proto, _, ports = item.partition(":")
        if proto not in server.HANDLERS:
            raise ValueError("HDC_PORTS: unknown protocol %r (use %s)" % (proto, ", ".join(server.HANDLERS)))
        listen, _, public = ports.partition("=")
        if not listen.isdigit() or not (public or "0").isdigit():
            raise ValueError("HDC_PORTS: %r is not proto:port or proto:port=public" % item)
        out.append((proto, int(listen), int(public or listen)))
    return out


def number(env, name, default, low, high):
    try:
        v = float(env.get(name) or default)
    except ValueError:
        raise ValueError("%s=%r is not a number" % (name, env[name])) from None
    if not low <= v <= high:
        raise ValueError("%s=%s must be between %s and %s" % (name, env.get(name), low, high))
    return v


def names(env):
    """-> (domain, computer name), None where the random one is to be used."""
    dom = (env.get("HDC_DOMAIN") or "").strip().lower() or None
    if dom and not DOMAIN_RE.fullmatch(dom):
        raise ValueError("HDC_DOMAIN=%r is not a domain name such as corp.local" % dom)
    host = (env.get("HDC_HOSTNAME") or "").strip() or None
    if host and not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9-]{0,14}", host):
        raise ValueError("HDC_HOSTNAME=%r is not a Windows computer name (15 letters, digits or -)" % host)
    return dom, host


def build(env):
    """-> (Context, ports, warnings)."""
    data = env.get("HDC_DATA_DIR") or "/data/honeydc"
    dom, host = names(env)
    ip = (env.get("HDC_PUBLIC_IP") or "").strip() or None
    if ip:
        try:
            ipaddress.IPv4Address(ip)
        except ValueError:
            raise ValueError("HDC_PUBLIC_IP=%r is not an IPv4 address" % ip) from None
    ports = parse_ports(env.get("HDC_PORTS") or DEFAULT_PORTS)
    logger = events.Logger(env.get("HDC_LOG_FILE") or os.path.join(data, "log", "honeydc.json"),
                           webhook=env.get("HDC_WEBHOOK") or None, webhook_min=env.get("HDC_WEBHOOK_MIN") or "high",
                           sensor=env.get("HDC_SENSOR") or None, stdout=env.get("HDC_STDOUT", "1") != "0",
                           max_bytes=int(number(env, "HDC_LOG_MAX_MB", 100, 1, 100000) * (1 << 20)),
                           backups=int(number(env, "HDC_LOG_BACKUPS", 5, 1, 100)))
    seed, created, toks, problems = tokens.load_or_create(data)
    w = world.World(seed, created, toks, dom, host)
    ctx = server.Context(world=w, directory=directory.Directory(w), auth=auth.Auth(w), logger=logger,
                         public_ip=ip,
                         idle_timeout=number(env, "HDC_IDLE_TIMEOUT", 120, 1, 3600),
                         max_conns=int(number(env, "HDC_MAX_CONNECTIONS", 400, 1, 100000)),
                         max_per_source=int(number(env, "HDC_MAX_PER_SOURCE", 60, 1, 100000)),
                         cert=tls.ensure(w, data), samba_log=env.get("HDC_SAMBA_LOG") or None)
    rdp_proto.prepare(ctx, w, data)
    logger.masks = {t.password: "<honeytoken password: %s>" % loc for loc, t in toks.items()}
    logger.listener = detect.Detector(logger).feed
    warnings = list(problems)
    if not ip and any(p == "dns" for p, _, _ in ports):
        warnings.append("HDC_PUBLIC_IP is not set: DNS answers with the address each query arrives on, which behind Docker "
                        "is the container's own address. Set it to this machine's IP.")
    return ctx, ports, warnings

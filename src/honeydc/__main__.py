# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""python3 -m honeydc, configured with HDC_* environment variables (see README)."""
import asyncio
import os
import signal
import sys

from . import __version__, config, samba_log, server


async def run(env):
    ctx, ports, warnings = config.build(env)
    servers = []
    for proto, listen, public in ports:
        try:
            servers.append(await server.start(ctx, env.get("HDC_LISTEN") or "0.0.0.0", listen, proto, public))
        except OSError as e:
            raise OSError("cannot listen on port %d (%s): %s" % (listen, proto, e.strerror or e)) from None
    w = ctx.world
    ctx.logger.emit("startup", version=__version__, domain=w.dns, netbios=w.netbios, hostname=w.host, company=w.company,
                    listeners=["%s:%d->%d" % p for p in ports], public_ip=ctx.public_ip,
                    honeytokens={loc: t.user for loc, t in w.tokens.items()},         # names only, never passwords
                    warnings=warnings or None)
    stop = asyncio.Event()
    for s in (signal.SIGINT, signal.SIGTERM):
        try:
            asyncio.get_running_loop().add_signal_handler(s, stop.set)
        except NotImplementedError:                                                  # Windows: Ctrl+C still works
            pass
    reader = asyncio.create_task(samba_log.follow(ctx, ctx.samba_log)) if ctx.samba_log else None
    await stop.wait()
    if reader:
        reader.cancel()
    for s in servers:
        s.close()


def main():
    try:
        asyncio.run(run(os.environ))
    except KeyboardInterrupt:
        pass
    except (OSError, ValueError) as e:
        print("honeydc: %s" % e, file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()

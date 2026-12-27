# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Runs the decoy's listeners on free localhost ports in a background thread."""
import asyncio
import json
import os
import socket
import tempfile
import threading
import time

from honeydc import config, server

ALL = ("ldap", "ldaps", "gc", "gcs", "dns", "kerberos", "kpasswd", "rdp", "http", "winrm", "adws")


class Running:
    def __init__(self, protocols=ALL, **env):
        self.tmp = env.pop("HDC_DATA_DIR", None) or tempfile.mkdtemp(prefix="hdc-test-")
        base = {"HDC_DATA_DIR": self.tmp, "HDC_STDOUT": "0", "HDC_PORTS": "", "HDC_PUBLIC_IP": "192.0.2.10",
                "HDC_IDLE_TIMEOUT": "10"}
        self.ctx, _, self.warnings = config.build({**base, **env})
        self.world, self.log_path = self.ctx.world, os.path.join(self.tmp, "log", "honeydc.json")
        self.loop, self.ports, ready = asyncio.new_event_loop(), {}, threading.Event()

        async def boot():
            for p in protocols:
                srv = await server.start(self.ctx, "127.0.0.1", 0, p)
                self.ports[p] = srv.sockets[0].getsockname()[1]
            ready.set()

        def run():
            asyncio.set_event_loop(self.loop)
            self.loop.create_task(boot())
            self.loop.run_forever()

        threading.Thread(target=run, daemon=True).start()
        if not ready.wait(20):
            raise RuntimeError("listeners did not start")

    def token(self, location):
        return self.world.tokens[location]

    def events(self, name=None, wait=2.0):
        deadline = time.time() + wait
        while True:
            out = []
            if os.path.exists(self.log_path):
                with open(self.log_path, encoding="utf-8") as f:
                    out = [json.loads(l) for l in f if l.strip()]
            if name:
                out = [e for e in out if e["event"] == name]
            if out or time.time() > deadline:
                return out
            time.sleep(0.05)

    def sock(self, protocol, timeout=5):
        return socket.create_connection(("127.0.0.1", self.ports[protocol]), timeout=timeout)

    def stop(self):
        async def end():
            others = [t for t in asyncio.all_tasks() if t is not asyncio.current_task()]
            for t in others:
                t.cancel()
            await asyncio.gather(*others, return_exceptions=True)
            self.loop.stop()

        asyncio.run_coroutine_threadsafe(end(), self.loop)
        time.sleep(0.05)


def recv_all(s, limit=1 << 20):
    data = b""
    try:
        while len(data) < limit:
            chunk = s.recv(65536)
            if not chunk:
                break
            data += chunk
    except OSError:
        pass
    return data

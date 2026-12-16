#!/usr/bin/env python3
"""Temporary echo receiver for session-load-pc.py; no system configuration changes.

Explicitly run on an owned/authorized server. The token restricts the experiment;
it is a disposable plaintext nonce, never reuse a credential. Listener expires,
caps accepted connections, and writes aggregate counts only to its state file.
"""
import argparse
import asyncio
import contextlib
import json
import os
from pathlib import Path
import signal
import time


class Peer:
    def __init__(self, token, cap=4096, attempts=6000):
        self.token, self.cap, self.attempts = token, cap, attempts
        self.tasks = set()
        self.writers = set()
        self.accepted = self.active = self.peak = self.rejected = self.echoes = 0

    async def handle(self, reader, writer):
        task = asyncio.current_task()
        self.tasks.add(task)
        self.accepted += 1
        registered = False
        try:
            if len(self.writers) >= self.cap or self.accepted > self.attempts:
                self.rejected += 1
                return
            self.writers.add(writer)
            line = await asyncio.wait_for(reader.readline(), 5)
            if line != b"DEVMON-SESSION/1 " + self.token + b"\n":
                self.rejected += 1
                return
            self.active += 1
            registered = True
            self.peak = max(self.peak, self.active)
            writer.write(b"DEVMON-READY/1\n")
            await asyncio.wait_for(writer.drain(), 5)
            while True:
                line = await asyncio.wait_for(reader.readline(), 30)
                if not line:
                    return
                if line != b"P\n":
                    return
                self.echoes += 1
                writer.write(line)
                await asyncio.wait_for(writer.drain(), 5)
        except (ConnectionError, asyncio.TimeoutError, ValueError):
            pass
        finally:
            if registered:
                self.active -= 1
            self.writers.discard(writer)
            writer.close()
            try:
                await asyncio.wait_for(writer.wait_closed(), 1)
            except (Exception, asyncio.CancelledError):
                writer.transport.abort()
            self.tasks.discard(task)

    async def close(self):
        tasks = list(self.tasks)
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)

    def state(self, port, state):
        return {"state": state, "pid": os.getpid(), "port": port,
                "accepted": self.accepted, "active": self.active, "peak": self.peak,
                "rejected": self.rejected, "echoes": self.echoes,
                "epoch": time.time()}


async def run(args):
    token = Path(args.token_file).read_bytes().strip()
    if not 16 <= len(token) <= 128 or any(c not in b"0123456789abcdefABCDEF" for c in token):
        raise ValueError("token must be 16..128 hex characters")
    peer = Peer(token, args.max_connections, args.max_attempts)
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        with contextlib.suppress(NotImplementedError):
            loop.add_signal_handler(sig, stop.set)
    server = await asyncio.start_server(peer.handle, args.bind, args.port, limit=256, backlog=128)
    port = server.sockets[0].getsockname()[1]
    def publish(state):
        payload = peer.state(port, state)
        tmp = args.state + ".tmp"
        Path(tmp).write_text(json.dumps(payload) + "\n", encoding="utf-8")
        os.replace(tmp, args.state)
        return payload
    print(json.dumps(publish("listening")), flush=True)
    deadline = time.monotonic() + args.duration
    try:
        while time.monotonic() < deadline and not stop.is_set():
            publish("listening")
            with contextlib.suppress(asyncio.TimeoutError):
                await asyncio.wait_for(stop.wait(), min(5, max(0.001, deadline - time.monotonic())))
    finally:
        server.close()
        await server.wait_closed()
        await peer.close()
        print(json.dumps(publish("stopped")), flush=True)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--bind", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=0)
    ap.add_argument("--token-file", required=True)
    ap.add_argument("--state", required=True, help="state JSON path in /tmp on a real server")
    ap.add_argument("--duration", type=int, default=900)
    ap.add_argument("--max-connections", type=int, default=4096)
    ap.add_argument("--max-attempts", type=int, default=6000)
    args = ap.parse_args()
    if not (0 <= args.port <= 65535 and 1 <= args.duration <= 1800 and
            1 <= args.max_connections <= 5200 and 1 <= args.max_attempts <= 10000):
        ap.error("invalid port, duration or connection cap")
    asyncio.run(run(args))


if __name__ == "__main__":
    main()

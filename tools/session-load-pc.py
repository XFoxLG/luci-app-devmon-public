#!/usr/bin/env python3
"""Bounded TCP session experiment against an explicitly authorized echo peer.

Use session-load-peer.py on a server you control. No public target defaults.
A successful run only describes this endpoint, protocol and observation window;
local conntrack totals are NOT the upstream network's session counter.
--dry-run validates arguments and prints the plan without network or file writes.
"""
import argparse
import asyncio
import contextlib
import ipaddress
import json
import math
import os
from pathlib import Path
import sys
import tempfile
import time

HELLO = b"DEVMON-SESSION/1 "
READY = b"DEVMON-READY/1\n"
MAX_LIVE = 5000


def positive(value):
    number = float(value)
    if not math.isfinite(number) or number <= 0:
        raise argparse.ArgumentTypeError("must be finite and positive")
    return number


def parser():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--target", "--targets", required=True, help="authorized IPv4:port, exactly one")
    ap.add_argument("--allow-remote", action="store_true", help="confirm permission to load this receiver")
    ap.add_argument("--token-file", help="same temporary token file as the controlled receiver")
    ap.add_argument("--steps", default="100,500,1000,1500,2000,2500,3000")
    ap.add_argument("--rate", type=positive, default=20, help="connection attempts per second, at most 50")
    ap.add_argument("--pending", type=int, default=20, help="maximum concurrent connection attempts")
    ap.add_argument("--hold", type=positive, default=45)
    ap.add_argument("--baseline", type=positive, default=30)
    ap.add_argument("--poll", type=positive, default=5)
    ap.add_argument("--heartbeat", type=positive, default=10)
    ap.add_argument("--timeout", type=positive, default=5)
    ap.add_argument("--max-seconds", type=positive, default=900)
    ap.add_argument("--max-attempts", type=int, default=4000)
    ap.add_argument("--recovery", type=float, default=20)
    ap.add_argument("--router-host")
    ap.add_argument("--router-port", type=int, default=22)
    ap.add_argument("--router-key")
    ap.add_argument("--no-router", action="store_true", help="loopback tests ONLY")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--out", default=os.path.join(tempfile.gettempdir(), "devmon-session-%s.jsonl" % time.time_ns()))
    return ap


def validate(args):
    try:
        host, port = args.target.rsplit(":", 1)
        address = ipaddress.IPv4Address(host)
        args.port = int(port)
        args.host = str(address)
        args.step_values = [int(x) for x in args.steps.split(",")]
    except (ValueError, AttributeError):
        raise ValueError("target must be one numeric IPv4:port; steps must be comma-separated integers")
    if address.is_unspecified or address.is_multicast or str(address) == "255.255.255.255":
        raise ValueError("invalid receiver address")
    if not 1 <= args.port <= 65535 or not 1 <= args.router_port <= 65535:
        raise ValueError("port outside 1..65535")
    if not args.step_values or any(n < 1 or n > MAX_LIVE for n in args.step_values):
        raise ValueError("steps must be in 1..5000")
    if args.step_values != sorted(set(args.step_values)):
        raise ValueError("steps must be strictly increasing")
    if not args.step_values[-1] <= args.max_attempts <= 5000:
        raise ValueError("attempt budget must cover the top step and be at most 5000")
    if not 1 <= args.pending <= 50 or not 0 < args.rate <= 50:
        raise ValueError("pending/rate exceeds the safety bounds")
    if not 0 < args.timeout <= 10 or not 0 < args.heartbeat <= 15:
        raise ValueError("timeout must be <=10s and heartbeat <=15s")
    if not 0 < args.poll <= 10 or not 0 < args.hold <= 180 or not 0 < args.baseline <= 120:
        raise ValueError("poll/hold/baseline outside supported bounds")
    if not 0 < args.max_seconds <= 1800 or not math.isfinite(args.recovery) or not 0 <= args.recovery <= 120:
        raise ValueError("duration/recovery outside supported bounds")
    if not address.is_loopback:
        if not args.allow_remote:
            raise ValueError("remote load requires --allow-remote and an authorized receiver")
        if args.no_router:
            raise ValueError("--no-router is only allowed for loopback self-tests")
        if args.baseline < 20 or args.poll < 2 or args.heartbeat < 5 or args.rate < 1:
            raise ValueError("remote baseline>=20s, poll>=2s, heartbeat>=5s, rate>=1/s required")
    if not args.token_file:
        raise ValueError("--token-file is required; use the controlled peer, not a public website")
    if not args.no_router and not args.dry_run and (
            not args.router_host or not args.router_host.strip()
            or not args.router_key or not args.router_key.strip()):
        raise ValueError("router mode requires --router-host and --router-key")
    return args


async def close_writer(writer):
    if writer is None:
        return
    writer.close()
    try:
        await asyncio.wait_for(writer.wait_closed(), 1)
    except (Exception, asyncio.CancelledError):
        writer.transport.abort()


class RouterWatch:
    def __init__(self, args):
        self.args = args
        self.client = None

    def connect(self):
        if not self.args.router_host or not self.args.router_host.strip():
            raise ValueError("router mode requires --router-host and --router-key")
        if not self.args.router_key or not self.args.router_key.strip():
            raise ValueError("router mode requires --router-host and --router-key")
        import paramiko
        self.client = paramiko.SSHClient()
        self.client.load_system_host_keys()
        known = Path.home() / ".ssh" / "known_hosts"
        if known.is_file():
            self.client.load_host_keys(str(known))
        # Unknown/mismatched keys stop the experiment rather than trusting a new host.
        self.client.set_missing_host_key_policy(paramiko.RejectPolicy())
        self.client.connect(self.args.router_host, port=self.args.router_port, username="root",
                            key_filename=self.args.router_key, timeout=5, auth_timeout=5,
                            banner_timeout=5, allow_agent=False, look_for_keys=False)

    def poll(self):
        if self.client is None:
            self.connect()
        command = "cat /tmp/devmon/watch/status.json /proc/sys/net/netfilter/nf_conntrack_count /proc/uptime"
        _, out, err = self.client.exec_command(command, timeout=5)
        raw = out.read(32768).decode("utf-8", errors="replace")
        if out.channel.recv_exit_status() != 0:
            raise ValueError("router observation unavailable")
        # status.json has a newline in supported releases, but tolerate its absence.
        status, end = json.JSONDecoder().raw_decode(raw)
        rest = raw[end:].split()
        return {"watch": status, "ct_count": int(rest[0]), "uptime": float(rest[1])}

    def close(self):
        if self.client is not None:
            self.client.close()


def health_problem(obs):
    """Missing/stale is an observation failure, never a healthy network verdict."""
    try:
        st = obs["watch"]
        age = float(obs["uptime"]) - float(st["mono"])
        if not math.isfinite(age) or age < -2 or age > 20:
            return "observer-stale"
        if st["state"] != "normal":
            return "watch-state-" + str(st["state"])
        wan = st["wan"]
        if wan["up"] != 1 or wan["route"] != 1:
            return "wan-unavailable"
        dns, http = st["dns"], st["http"]
        for component in (dns, http):
            sample_age = float(component["age"]) + max(0, age)
            if not math.isfinite(sample_age) or sample_age < 0 or sample_age > 60:
                return "business-probe-stale"
        if dns["upstream"] != 0 or dns["local"] != 0 or http["total"] < 1 or http["ok"] < 1:
            return "dns-or-http-unhealthy"
        # An ICMP-only failure with fresh working DNS/HTTP is not an upstream network outage.
        count = obs["ct_count"]
        limit = st["sys"]["ct_max"]
        if not isinstance(count, int) or not isinstance(limit, int) or count < 0 or limit <= 0:
            return "observer-invalid-counter"
        if count >= limit * 0.70 or st["sys"]["mem_avail"] < 8192:
            return "local-resource-guard"
        return None
    except (KeyError, ValueError, TypeError, IndexError):
        return "observer-invalid"


class SessionLoad:
    def __init__(self, args, token):
        self.args, self.token = args, token
        self.active = {}
        self.pending = set()
        self.readers = set()
        self.attempts = self.established = self.failed = self.closed_by_peer = self.peak = 0
        self.stop = asyncio.Event()
        self.reason = None
        self.closing = False
        self.next_attempt = 0

    def halt(self, reason):
        if self.reason is None:
            self.reason = reason
        self.stop.set()

    async def open_peer(self):
        writer = None
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(self.args.host, self.args.port, limit=256), self.args.timeout)
            writer.write(HELLO + self.token + b"\n")
            await asyncio.wait_for(writer.drain(), self.args.timeout)
            response = await asyncio.wait_for(reader.readline(), self.args.timeout)
            if response != READY:
                raise ValueError("receiver-protocol-mismatch")
            return reader, writer
        except BaseException:
            await close_writer(writer)
            raise

    async def control(self):
        """One newly established, application-acknowledged control connection."""
        start = time.monotonic()
        _, writer = await self.open_peer()
        await close_writer(writer)
        return round((time.monotonic() - start) * 1000, 1)

    async def track(self, ident, reader, writer):
        try:
            # Reading continuously notices a FIN immediately, not at the next heartbeat.
            while not self.closing:
                reply = asyncio.create_task(reader.readline())
                try:
                    done, _ = await asyncio.wait([reply], timeout=self.args.heartbeat)
                    if done:
                        raise ConnectionError("peer-closed-or-unsolicited-data")
                    writer.write(b"P\n")
                    await asyncio.wait_for(writer.drain(), self.args.timeout)
                    if await asyncio.wait_for(reply, self.args.timeout) != b"P\n":
                        raise ConnectionError("peer-closed-or-invalid-echo")
                finally:
                    if not reply.done():
                        reply.cancel()
                    await asyncio.gather(reply, return_exceptions=True)
        except asyncio.CancelledError:
            raise
        except Exception:
            if not self.closing:
                self.closed_by_peer += 1
                self.halt("held-session-lost (peer or path; cause undetermined)")
        finally:
            self.active.pop(ident, None)
            await close_writer(writer)

    async def one(self):
        writer = None
        try:
            reader, writer = await self.open_peer()
            if self.closing or self.stop.is_set():
                await close_writer(writer)
                return
            self.established += 1
            ident = self.established
            self.active[ident] = writer
            self.peak = max(self.peak, len(self.active))
            task = asyncio.create_task(self.track(ident, reader, writer))
            self.readers.add(task)
            task.add_done_callback(self.readers.discard)
        except asyncio.CancelledError:
            await close_writer(writer)
            raise
        except Exception as exc:
            self.failed += 1
            self.halt("connection-failed:" + type(exc).__name__)

    async def wait(self, seconds):
        try:
            await asyncio.wait_for(self.stop.wait(), seconds)
        except asyncio.TimeoutError:
            pass

    async def grow_to(self, target):
        # Every attempt counts, even when it fails. Failed sockets are never retried.
        remaining = target - len(self.active)
        for _ in range(remaining):
            if self.stop.is_set():
                break
            if self.attempts >= self.args.max_attempts:
                self.halt("attempt-budget")
                break
            while len(self.pending) >= self.args.pending and not self.stop.is_set():
                await asyncio.wait(self.pending, return_when=asyncio.FIRST_COMPLETED, timeout=0.1)
            await self.wait(max(0.001, self.next_attempt - time.monotonic()))
            if self.stop.is_set():
                break
            self.attempts += 1
            task = asyncio.create_task(self.one())
            self.pending.add(task)
            task.add_done_callback(self.pending.discard)
            self.next_attempt = time.monotonic() + 1 / self.args.rate
        if self.pending:
            pending = list(self.pending)
            joined = asyncio.gather(*pending, return_exceptions=True)
            stopped = asyncio.create_task(self.stop.wait())
            try:
                await asyncio.wait([joined, stopped], return_when=asyncio.FIRST_COMPLETED)
                if self.stop.is_set():
                    for task in pending:
                        task.cancel()
                await joined
            finally:
                stopped.cancel()
                await asyncio.gather(stopped, return_exceptions=True)
        if len(self.active) != target and not self.stop.is_set():
            self.halt("stage-not-reached")

    async def close_all(self):
        self.closing = True
        tasks = list(self.pending | self.readers)
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        for writer in list(self.active.values()):
            writer.transport.abort()
        self.active.clear()
        self.pending.clear()
        self.readers.clear()


class Experiment:
    def __init__(self, args, token, observer=None):
        self.args = args
        self.load = SessionLoad(args, token)
        self.observer = observer
        self.phase = "baseline"
        self.last_obs = {}
        self.fresh_samples = 0
        self.last_generation = None
        self.stages = []
        self.monitor_done = False
        self.started = time.monotonic()
        self.fh = None

    def log(self, kind, **values):
        row = {"kind": kind, "utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
               "elapsed_s": round(time.monotonic() - self.started, 3), "phase": self.phase,
               "live": len(self.load.active), "attempts": self.load.attempts, **values}
        if self.fh:
            self.fh.write(json.dumps(row, ensure_ascii=False) + "\n")
            self.fh.flush()
        return row

    async def sample(self):
        try:
            if self.observer:
                obs = await asyncio.wait_for(asyncio.to_thread(self.observer.poll), 7)
                problem = health_problem(obs)
                generation = (obs.get("watch", {}).get("boot"), obs.get("watch", {}).get("mono"))
            else:
                obs, problem = {"local_self_test": True}, None
                generation = time.monotonic()
            if problem:
                self.load.halt(problem)
            else:
                obs["new_session_ms"] = await self.load.control()
                if generation != self.last_generation:
                    self.fresh_samples += 1
                    self.last_generation = generation
            self.last_obs = obs
            self.log("sample", observation=obs, problem=problem)
            st = obs.get("watch", {})
            print("%s live=%d local_ct=%s state=%s problem=%s" % (
                self.phase, len(self.load.active), obs.get("ct_count"), st.get("state"), problem), flush=True)
            return problem is None
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            self.load.halt("observation-or-control-failed:" + type(exc).__name__)
            self.log("observation_failure", error=type(exc).__name__)
            return False

    async def monitor(self):
        try:
            while not self.monitor_done:
                await self.sample()
                await asyncio.sleep(self.args.poll)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            self.load.halt("monitor-failed:" + type(exc).__name__)

    async def deadline(self):
        await asyncio.sleep(self.args.max_seconds)
        self.load.halt("experiment-deadline")

    async def execute(self):
        self.fh = open(self.args.out, "x", encoding="utf-8")
        self.log("plan", target=self.args.target, steps=self.args.step_values, rate=self.args.rate,
                 max_seconds=self.args.max_seconds, max_attempts=self.args.max_attempts,
                 scope="loopback self-test" if self.args.no_router else "single authorized endpoint, TCP, current window")
        monitor = asyncio.create_task(self.monitor())
        deadline = asyncio.create_task(self.deadline())
        completed = False
        try:
            await self.load.wait(self.args.baseline)
            required = 1 if self.args.no_router else 3
            if self.fresh_samples < required and not self.load.stop.is_set():
                self.load.halt("baseline-not-fresh-enough")
            for target in self.args.step_values:
                if self.load.stop.is_set():
                    break
                self.phase = "ramp-%d" % target
                await self.load.grow_to(target)
                if self.load.stop.is_set():
                    break
                self.phase = "hold-%d" % target
                before = time.monotonic()
                self.log("stage_reached", target=target)
                await self.load.wait(self.args.hold)
                if self.load.stop.is_set() or len(self.load.active) != target:
                    break
                self.stages.append({"live": target, "held_s": round(time.monotonic() - before, 2)})
                self.log("stage_completed", target=target)
            completed = len(self.stages) == len(self.args.step_values) and not self.load.stop.is_set()
        finally:
            self.monitor_done = True
            monitor.cancel()
            deadline.cancel()
            await asyncio.gather(monitor, deadline, return_exceptions=True)
            self.phase = "release"
            await self.load.close_all()
            self.log("released")
            recovery_ok = None
            try:
                if self.args.recovery > 0 and not self.args.no_router:
                    self.phase = "recovery"
                    until = time.monotonic() + self.args.recovery
                    while time.monotonic() < until:
                        recovery_ok = await self.sample()
                        if recovery_ok:
                            break
                        await asyncio.sleep(min(self.args.poll, max(0, until - time.monotonic())))
            finally:
                result = self.log("result", outcome="completed" if completed else "inconclusive",
                                  reason=self.load.reason, peak_live=self.load.peak,
                                  established=self.load.established, failed=self.load.failed,
                                  lost=self.load.closed_by_peer, stages=self.stages,
                                  post_release_healthy=recovery_ok,
                                  upstream_limit="not measured; local conntrack is not the upstream counter")
                self.fh.close()
                if self.observer:
                    self.observer.close()
        print(json.dumps(result, ensure_ascii=False), flush=True)
        return 0 if completed else 2


def main(argv=None):
    ap = parser()
    args = ap.parse_args(argv)
    try:
        validate(args)
    except ValueError as exc:
        ap.error(str(exc))
    if args.dry_run:
        print(json.dumps({"dry_run": True, "target": args.target, "steps": args.step_values,
                          "rate": args.rate, "max_seconds": args.max_seconds,
                          "network_operations": 0}, ensure_ascii=False))
        return 0
    token = Path(args.token_file).read_bytes().strip()
    if not 16 <= len(token) <= 128 or any(c not in b"0123456789abcdefABCDEF" for c in token):
        ap.error("temporary token must be 16..128 hexadecimal characters")
    try:
        observer = None if args.no_router else RouterWatch(args)
        return asyncio.run(Experiment(args, token, observer).execute())
    except KeyboardInterrupt:
        print("interrupted; test sockets released", flush=True)
        return 130
    except Exception as exc:
        print("inconclusive: " + str(exc), file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())

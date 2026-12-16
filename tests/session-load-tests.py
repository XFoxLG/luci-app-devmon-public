"""Loopback-only regression proof for bounded session testing (no router needed)."""
import asyncio
import contextlib
import importlib.util
import io
import json
from pathlib import Path
import socket
import tempfile
import time
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]


def module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    obj = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(obj)
    return obj


pc = module("devmon_session_pc", ROOT / "tools/session-load-pc.py")
peer_module = module("devmon_session_peer", ROOT / "tools/session-load-peer.py")
TOKEN = b"1234567890abcdef1234567890abcdef"


def observation():
    now = time.monotonic()
    return {"ct_count": 1200, "uptime": now,
            "watch": {"mono": now, "boot": "test", "state": "normal",
                      "wan": {"up": 1, "route": 1}, "pub": {"ok": 3},
                      "dns": {"local": 0, "upstream": 0, "age": 0},
                      "http": {"ok": 2, "total": 2, "age": 0},
                      "sys": {"ct_max": 16384, "mem_avail": 20000}}}


class ValidationTests(unittest.TestCase):
    def test_invalid_limits_and_unapproved_remote(self):
        for extras in (["--steps", "0"], ["--steps", "5001"], ["--steps", "12,5"],
                       ["--rate", "51"], ["--pending", "0"], ["--max-attempts", "1"],
                       ["--max-seconds", "1801"], ["--recovery", "nan"]):
            args = pc.parser().parse_args(["--target", "127.0.0.1:1234", "--token-file", "unused"] + extras)
            with self.assertRaises(ValueError):
                pc.validate(args)
        args = pc.parser().parse_args(["--target", "203.0.113.1:1234", "--token-file", "unused"])
        with self.assertRaises(ValueError):
            pc.validate(args)
        args.allow_remote = True
        args.no_router = True
        with self.assertRaises(ValueError):
            pc.validate(args)

    def test_session_caps_accept_5000_and_reject_more(self):
        base = ["--target", "203.0.113.1:1234", "--allow-remote",
                "--token-file", "unused", "--max-attempts", "5000",
                "--router-host", "203.0.113.2", "--router-key", "synthetickey"]
        args = pc.parser().parse_args(base + ["--steps", "3000,5000"])
        pc.validate(args)
        self.assertEqual(args.step_values[-1], 5000)
        with self.assertRaises(ValueError):
            pc.validate(pc.parser().parse_args(base + ["--steps", "5001"]))

    def test_peer_max_connections_accepts_5200_rejects_more(self):
        def drain(coro):
            coro.close()
            return 0

        base = ["session-load-peer.py", "--token-file", "unused", "--state", "/tmp/probe-state.json"]
        with patch.object(peer_module.asyncio, "run", side_effect=drain):
            with patch("sys.argv", base + ["--max-connections", "5200"]):
                peer_module.main()
        with patch("sys.argv", base + ["--max-connections", "5201"]):
            with self.assertRaises(SystemExit):
                peer_module.main()

    def test_dry_run_opens_nothing(self):
        with patch.object(socket, "socket", side_effect=AssertionError("network")), \
             patch.object(pc.RouterWatch, "connect", side_effect=AssertionError("SSH")), \
             patch.object(Path, "read_bytes", side_effect=AssertionError("read token")), \
             contextlib.redirect_stdout(io.StringIO()) as out:
            result = pc.main(["--target", "203.0.113.1:1234", "--allow-remote",
                              "--token-file", "nonexistent", "--dry-run"])
        self.assertEqual(result, 0)
        self.assertEqual(json.loads(out.getvalue())["network_operations"], 0)

    def test_missing_and_stale_observations_fail_closed(self):
        self.assertEqual(pc.health_problem({}), "observer-invalid")
        obs = observation()
        obs["watch"]["mono"] -= 21
        self.assertEqual(pc.health_problem(obs), "observer-stale")
        obs = observation()
        obs["watch"]["http"]["age"] = 61
        self.assertEqual(pc.health_problem(obs), "business-probe-stale")

    def test_icmp_only_loss_is_not_outage(self):
        obs = observation()
        obs["watch"]["pub"]["ok"] = 0
        self.assertIsNone(pc.health_problem(obs))
        obs["watch"]["dns"]["upstream"] = 1
        self.assertEqual(pc.health_problem(obs), "dns-or-http-unhealthy")


class SocketTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.peer = peer_module.Peer(TOKEN)
        self.server = await asyncio.start_server(self.peer.handle, "127.0.0.1", 0, limit=256)
        self.port = self.server.sockets[0].getsockname()[1]

    async def asyncTearDown(self):
        self.server.close()
        await self.server.wait_closed()
        await self.peer.close()
        self.temp.cleanup()

    def args(self, **changes):
        args = pc.parser().parse_args(["--target", "127.0.0.1:%d" % self.port,
                                      "--token-file", "unused", "--steps", "5,12", "--no-router"])
        for key, value in {"rate": 50, "pending": 4, "hold": 0.12, "baseline": 0.12,
                           "poll": 0.04, "heartbeat": 0.05, "timeout": 0.5,
                           # This is a loopback correctness test, not a
                           # latency benchmark. A heavily loaded developer host
                           # once delayed this short run to the four-second
                           # deadline, while twelve standalone repeats passed.
                           # Keep ample scheduling headroom; the dedicated
                           # deadline tests below still pin abort behaviour.
                           "max_seconds": 8, "max_attempts": 12, "recovery": 0,
                           "out": str(Path(self.temp.name) / "log.jsonl"), **changes}.items():
            setattr(args, key, value)
        return pc.validate(args)

    async def test_real_sessions_reached_and_released(self):
        exp = pc.Experiment(self.args(), TOKEN)
        with contextlib.redirect_stdout(io.StringIO()):
            rc = await exp.execute()
        await asyncio.sleep(0.04)
        self.assertEqual(rc, 0, "loopback run stopped: %s" % exp.load.reason)
        self.assertEqual(exp.load.attempts, 12)
        self.assertEqual([s["live"] for s in exp.stages], [5, 12])
        self.assertGreater(self.peer.echoes, 0)
        self.assertEqual(self.peer.active, 0)
        self.assertFalse(exp.load.active)
        records = [json.loads(row) for row in Path(exp.args.out).read_text().splitlines()]
        self.assertEqual(records[-1]["outcome"], "completed")
        self.assertEqual(records[-1]["live"], 0)

    async def test_refused_connections_stop_without_retry_loop(self):
        self.server.close()
        await self.server.wait_closed()
        load = pc.SessionLoad(self.args(), TOKEN)
        try:
            await asyncio.wait_for(load.grow_to(12), 1)
            self.assertTrue(load.stop.is_set())
            self.assertGreater(load.failed, 0)
            self.assertLess(load.attempts, 12)
        finally:
            await load.close_all()

    async def test_peer_fin_is_not_counted_live(self):
        load = pc.SessionLoad(self.args(), TOKEN)
        try:
            await load.grow_to(5)
            self.assertEqual(len(load.active), 5)
            await self.peer.close()
            await asyncio.wait_for(load.stop.wait(), 1)
            await asyncio.sleep(0.04)
            self.assertEqual(len(load.active), 0)
            self.assertGreater(load.closed_by_peer, 0)
        finally:
            await load.close_all()

    async def test_missing_monitor_aborts_during_ramp(self):
        class Observer:
            # The observer goes missing only once the ramp has actually
            # started. Failing after a fixed number of polls raced the 0.12 s
            # baseline window: on the windows CI runner the first poll alone
            # took ~0.7 s, so the run aborted with "baseline-not-fresh-enough"
            # and never reached the monitor path this test exists to pin. The
            # 1.5 s baseline below keeps a factor of two over that measured
            # first-poll cost.
            def __init__(self):
                self.load = None
                self.calls = 0
            def poll(self):
                self.calls += 1
                if self.load is not None and self.load.attempts > 0:
                    raise OSError("SSH unavailable")
                return observation()
            def close(self):
                pass
        observer = Observer()
        exp = pc.Experiment(self.args(rate=10, baseline=1.5, poll=0.05), TOKEN, observer)
        observer.load = exp.load
        with contextlib.redirect_stdout(io.StringIO()):
            rc = await exp.execute()
        await asyncio.sleep(0.04)
        self.assertEqual(rc, 2)
        self.assertLess(exp.load.attempts, 12)
        self.assertEqual(self.peer.active, 0)
        self.assertIn("observation-or-control-failed", exp.load.reason)
        self.assertGreater(observer.calls, 1)

    async def test_deadline_cancels_pending_handshakes(self):
        closed = asyncio.Event()
        async def silent(reader, writer):
            try:
                await reader.read()
                closed.set()
            finally:
                await pc.close_writer(writer)
        silent_server = await asyncio.start_server(silent, "127.0.0.1", 0)
        args = self.args(timeout=5)
        args.port = silent_server.sockets[0].getsockname()[1]
        load = pc.SessionLoad(args, TOKEN)
        start = time.monotonic()
        try:
            ramp = asyncio.create_task(load.grow_to(3))
            await asyncio.sleep(0.1)
            self.assertTrue(load.pending)
            load.halt("experiment-deadline")
            await asyncio.wait_for(ramp, 0.5)
            await load.close_all()
            await asyncio.wait_for(closed.wait(), 0.5)
            self.assertLess(time.monotonic() - start, 1)
            self.assertFalse(load.pending)
        finally:
            silent_server.close()
            await silent_server.wait_closed()
            await load.close_all()

    async def test_attempt_budget_even_if_target_changes_internally(self):
        load = pc.SessionLoad(self.args(steps="5", max_attempts=5), TOKEN)
        try:
            await load.grow_to(12)
            self.assertEqual(load.attempts, 5)
            self.assertEqual(load.reason, "attempt-budget")
        finally:
            await load.close_all()


if __name__ == "__main__":
    unittest.main(verbosity=2)

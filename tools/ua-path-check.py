#!/usr/bin/env python3
"""Observe HTTP User-Agent rewriting without changing router configuration.

Run ``serve`` only on an owned server. Run ``probe`` on a LAN client; source-ip
pins the test to a local interface. This tool never stops UA2F, changes TTL,
uses a proxy, follows a redirect, or deliberately splits HTTP headers. Python
is needed only on the PC/server, not on a router. Logs contain UA hashes and
classification, not raw browser headers, cookies, account IDs or nonce values.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import http.client
import ipaddress
import json
import os
from pathlib import Path
import secrets
import socket
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

FORMAT = "devmon-ua-path-v1"
AGENT = "devmon-health/0.9"  # Same application identity as existing devmon probes.
MAX_BODY = 8192


def read_nonce(path):
    nonce = Path(path).read_text(encoding="ascii").strip()
    if not 24 <= len(nonce) <= 128 or any(c not in "0123456789abcdef" for c in nonce):
        raise ValueError("nonce-file must contain 24..128 lowercase hex characters")
    return nonce


def classify(values):
    values = values or []
    parsed = values[0] if len(values) == 1 else ""
    tail = parsed[len(parsed.rstrip(" \t")):]
    ua = values[0].strip() if len(values) == 1 else ""
    return {"ua_count": len(values), "ua_length": len(ua),
            "ua_sha256": hashlib.sha256(ua.encode("utf-8", errors="replace")).hexdigest() if ua else "",
            "rewritten_f": bool(ua) and all(c == "F" for c in ua),
            "probe_original_visible": ua == AGENT,
            "measurement_layer": "python-http-parsed-field",
            "parsed_length": len(parsed),
            "parsed_sha256": hashlib.sha256(parsed.encode("utf-8", errors="replace")).hexdigest() if parsed else "",
            "trailing_sp": tail.count(" "), "trailing_htab": tail.count("\t")}


def validate_agent(value):
    if not 1 <= len(value) <= 512 or any(ord(c) < 32 or ord(c) > 126 for c in value):
        raise ValueError("user-agent must be 1..512 printable ASCII characters")
    return value


class Receiver(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, address, nonce, log, duration, max_requests, source=None):
        self.nonce = nonce
        self.run_id = hashlib.sha256(nonce.encode("ascii")).hexdigest()[:16]
        self.log = Path(log)
        self.log.parent.mkdir(parents=True, exist_ok=True)
        self.deadline = time.monotonic() + duration
        self.max_requests = max_requests
        self.source = source
        self.count = 0
        self.lock = threading.Lock()
        super().__init__(address, Handler)


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "devmon-ua-peer"
    sys_version = ""

    def setup(self):
        super().setup()
        self.connection.settimeout(8)
        self.connection_id = secrets.token_hex(4)
        self.request_no = 0

    def log_message(self, *_):
        pass

    def do_GET(self):
        srv = self.server
        self.request_no += 1
        permitted = hmac.compare_digest(self.path, "/check/" + srv.nonce)
        permitted = permitted and (not srv.source or self.client_address[0] == srv.source)
        self.close_connection = self.close_connection or not permitted
        with srv.lock:
            if not permitted:
                code, record = 404, {"error": "not-found"}
            elif time.monotonic() > srv.deadline or srv.count >= srv.max_requests:
                code, record = 410, {"error": "experiment-expired"}
                self.close_connection = True
            elif self.headers.get("Content-Length", "0") != "0" or self.headers.get("Transfer-Encoding"):
                code, record = 400, {"error": "GET-body-not-allowed"}
                self.close_connection = True
            else:
                srv.count += 1
                code = 200
                record = {"format": FORMAT, "run_id": srv.run_id,
                          "epoch": time.time(), "sequence": srv.count,
                          "connection": self.connection_id, "request_on_connection": self.request_no,
                          **classify(self.headers.get_all("User-Agent"))}
                # No request URL, nonce, source IP or other HTTP headers enter the log.
                with srv.log.open("a", encoding="utf-8") as fh:
                    fh.write(json.dumps(record, separators=(",", ":")) + "\n")
        payload = json.dumps(record, separators=(",", ":")).encode("ascii")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(payload)))
        if self.close_connection:
            self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(payload)


def exchange(connection, nonce, user_agent=AGENT):
    connection.request("GET", "/check/" + nonce, headers={"User-Agent": validate_agent(user_agent)})
    response = connection.getresponse()
    body = response.read(MAX_BODY + 1)
    if len(body) > MAX_BODY:
        raise ValueError("response-too-large")
    if response.status != 200:
        raise ValueError("unexpected-http-%d (redirects are not followed)" % response.status)
    try:
        record = json.loads(body)
    except ValueError as exc:
        raise ValueError("not-the-owned-receiver-json") from exc
    expected = hashlib.sha256(nonce.encode("ascii")).hexdigest()[:16]
    if record.get("format") != FORMAT or record.get("run_id") != expected:
        raise ValueError("receiver-identity-mismatch")
    return record


def probe(host, port, nonce, source=None, reconnects=2, keepalive=3, delay=1, user_agent=AGENT):
    rows = []
    plans = [("new-connection", 1)] * reconnects + [("keepalive", keepalive)]
    for mode, count in plans:
        connection = http.client.HTTPConnection(host, port, timeout=8,
                                                source_address=(source, 0) if source else None)
        try:
            connection.connect()
            local_source = connection.sock.getsockname()[0]
            for _ in range(count):
                started = time.monotonic()
                record = exchange(connection, nonce, user_agent)
                rows.append({"mode": mode, "elapsed_ms": round((time.monotonic() - started) * 1000),
                             "source_ip": local_source, **record})
                if delay:
                    time.sleep(delay)
        finally:
            connection.close()
    return rows


def self_test():
    """Loopback only: real HTTP framing, keepalive, limits and privacy checks."""
    assert classify(["FFFFFFFF  "])["rewritten_f"]
    assert not classify(["Firefox"])["rewritten_f"]
    assert not classify([])["rewritten_f"]
    assert not classify(["F", "F"])["rewritten_f"]
    with tempfile.TemporaryDirectory(prefix="devmon-ua-check-") as tmp:
        nonce = secrets.token_hex(16)
        log = Path(tmp) / "receiver.jsonl"
        srv = Receiver(("127.0.0.1", 0), nonce, log, 30, 6)
        thread = threading.Thread(target=srv.serve_forever, daemon=True)
        thread.start()
        try:
            host, port = srv.server_address
            rows = probe(host, port, nonce, "127.0.0.1", delay=0)
            assert len(rows) == 5
            assert all(r["probe_original_visible"] and not r["rewritten_f"] for r in rows)
            assert len({r["connection"] for r in rows[-3:]}) == 1
            assert [r["request_on_connection"] for r in rows[-3:]] == [1, 2, 3]
            assert len({r["connection"] for r in rows[:2]}) == 2
            conn = http.client.HTTPConnection(host, port, timeout=2)
            try:
                tail = exchange(conn, nonce, "FFFFFFFF  ")
                assert tail["ua_length"] == 8 and tail["parsed_length"] == 10
                assert tail["trailing_sp"] == 2 and tail["trailing_htab"] == 0
                assert tail["rewritten_f"] and tail["measurement_layer"] == "python-http-parsed-field"
                assert tail["parsed_sha256"] != tail["ua_sha256"]
            finally:
                conn.close()
            for invalid in ("a\r\nb", "\tF", "", "x" * 513, "\u4e2d"):
                try:
                    validate_agent(invalid)
                    raise AssertionError("invalid agent accepted")
                except ValueError:
                    pass
            for attempt_nonce in ("0" * 32, nonce):
                conn = http.client.HTTPConnection(host, port, timeout=2)
                try:
                    exchange(conn, attempt_nonce)
                    raise AssertionError("receiver should reject wrong nonce or exhausted quota")
                except ValueError as exc:
                    expected = "404" if attempt_nonce != nonce else "410"
                    assert expected in str(exc)
                finally:
                    conn.close()
            payload = log.read_text(encoding="utf-8")
            assert len(payload.splitlines()) == 6
            assert nonce not in payload and AGENT not in payload and "User-Agent" not in payload
        finally:
            srv.shutdown()
            thread.join(3)
            srv.server_close()
    print("UA path loopback self-test PASSED (no public network or router changes)")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("self-test")
    serve = commands.add_parser("serve")
    serve.add_argument("--bind", default="127.0.0.1")
    serve.add_argument("--port", type=int, required=True)
    serve.add_argument("--nonce-file", required=True)
    serve.add_argument("--log", required=True)
    serve.add_argument("--duration", type=int, default=900)
    serve.add_argument("--max-requests", type=int, default=64)
    serve.add_argument("--source-ip", help="optional permitted IPv4 source at the receiver")
    client = commands.add_parser("probe")
    client.add_argument("--host", required=True, help="owned receiver's literal IPv4 address")
    client.add_argument("--port", type=int, required=True)
    client.add_argument("--source-ip", help="client's local IPv4 address (e.g. its LAN interface)")
    client.add_argument("--nonce-file", required=True)
    client.add_argument("--out", required=True)
    client.add_argument("--user-agent", default=AGENT, help="explicit ordinary ASCII UA for this probe")
    args = parser.parse_args()
    if args.command == "self-test":
        self_test()
        return 0
    if not 1 <= args.port <= 65535:
        parser.error("port must be 1..65535")
    if args.source_ip:
        ipaddress.IPv4Address(args.source_ip)
    nonce = read_nonce(args.nonce_file)
    if args.command == "serve":
        ipaddress.IPv4Address(args.bind)
        if not 1 <= args.duration <= 1800 or not 1 <= args.max_requests <= 128:
            parser.error("duration must be 1..1800 seconds; max-requests 1..128")
        srv = Receiver((args.bind, args.port), nonce, args.log, args.duration, args.max_requests, args.source_ip)
        # Bound lifetime survives loss of SSH/Agent connectivity.
        timer = threading.Timer(args.duration, srv.shutdown)
        timer.daemon = True
        timer.start()
        print(json.dumps({"format": FORMAT, "state": "listening", "port": srv.server_port,
                          "pid": os.getpid(), "duration": args.duration, "run_id": srv.run_id}), flush=True)
        try:
            srv.serve_forever()
        finally:
            timer.cancel()
            srv.server_close()
        return 0
    ipaddress.IPv4Address(args.host)
    rows = probe(args.host, args.port, nonce, args.source_ip, user_agent=validate_agent(args.user_agent))
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text("".join(json.dumps(r, separators=(",", ":")) + "\n" for r in rows), encoding="utf-8")
    print(json.dumps({"requests": len(rows), "rewritten_f": sum(r["rewritten_f"] for r in rows),
                      "probe_original_visible": sum(r["probe_original_visible"] for r in rows),
                      "keepalive_connections": len({r["connection"] for r in rows if r["mode"] == "keepalive"}),
                      "source_ip": sorted({r["source_ip"] for r in rows}), "out": str(out)}))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError, http.client.HTTPException) as exc:
        print(json.dumps({"error": type(exc).__name__, "detail": str(exc)}))
        raise SystemExit(1)

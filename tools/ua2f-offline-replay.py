#!/usr/bin/env python3
"""Compile unchanged UA2F 4.5 handler/util against boundary doubles, offline.

Requires an existing C compiler on the PC or an owned build host. No network,
router configuration, packet sockets, root access, or dependency installation.
Supply upstream source files explicitly; private evidence is never embedded.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import tempfile

PINS = {
    "handler.c": "b6acb2fb64c2f70d4c648fab78f05200d22656f195e2b45f44a4cd4e9e37d4e2",
    "util.c": "89be8943fed2310ce051aac38055d288bddc3804beee7af023225219f79d414f",
}
EXPECTED_CASES = {
    "default-f-preserves-length", "custom-long-truncates", "custom-short-space-pads",
    "custom-equal-length", "case-insensitive-no-space", "duplicate-headers",
    "three-complete-requests-http-mark44", "split-header-name-leaks",
    "split-header-value-leaks", "split-before-cr-leaks", "missing-conntrack-still-rewrites",
    "mark33-target-cache-skips-next-connection",
}


def prepare(directory, handler, util):
    directory.mkdir(parents=True, exist_ok=True)
    hashes = {}
    for name, src in (("handler.c", handler), ("util.c", util)):
        data = src.read_bytes()
        digest = hashlib.sha256(data).hexdigest()
        if not PINS[name] or digest != PINS[name]:
            raise ValueError(f"{name}: source does not match pinned UA2F v4.5.0 bytes")
        (directory / name).write_bytes(data)
        hashes[name] = digest
    fixtures = Path(__file__).resolve().parents[1] / "tests" / "ua2f-offline"
    for name in ("replay.c", "replay_stubs.h"):
        shutil.copyfile(fixtures / name, directory / name)
    headers = ["handler.h", "cache.h", "util.h", "statistics.h", "custom.h", "config.h",
               "libnetfilter_queue/pktbuff.h", "libnetfilter_queue/libnetfilter_queue_tcp.h",
               "libnetfilter_queue/libnetfilter_queue_ipv4.h", "libnetfilter_queue/libnetfilter_queue_ipv6.h"]
    for name in headers:
        path = directory / name
        path.parent.mkdir(exist_ok=True)
        path.write_text('#include "replay_stubs.h"\n', encoding="ascii")
    return hashes


def run(directory, cc, sanitize):
    binary = directory / "replay"
    cmd = [cc, "-std=gnu11", "-O1", "-g", "-DUA2F_ENABLE_UCI", "-I", str(directory),
           str(directory / "replay.c"), str(directory / "util.c"), "-o", str(binary)]
    if sanitize:
        cmd[1:1] = ["-fsanitize=address,undefined", "-fno-omit-frame-pointer"]
    build = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
    if build.returncode:
        raise RuntimeError("C compilation failed:\n" + build.stdout + build.stderr)
    execution = subprocess.run([str(binary)], capture_output=True, text=True, timeout=15)
    if execution.returncode:
        raise RuntimeError("C replay failed:\n" + execution.stdout + execution.stderr)
    rows = [json.loads(line) for line in execution.stdout.splitlines() if line.strip()]
    if len(rows) != len(EXPECTED_CASES) or {r.get("case") for r in rows} != EXPECTED_CASES:
        raise RuntimeError("incomplete C case output")
    if not all(r.get("passed") is True for r in rows):
        raise RuntimeError("C case failed")
    version = subprocess.run([cc, "--version"], capture_output=True, text=True, timeout=5)
    return rows, version.stdout.splitlines()[0], build.stderr


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--handler", type=Path, required=True)
    p.add_argument("--util", type=Path, required=True)
    p.add_argument("--cc", default="cc")
    p.add_argument("--sanitize", action="store_true")
    p.add_argument("--prepare-only", type=Path, help="prepare source/headers only; does not claim tests passed")
    p.add_argument("--out", type=Path)
    args = p.parse_args()
    report = {"format": "devmon-ua2f-offline-v1", "upstream": "Zxilly/UA2F v4.5.0",
              "boundaries": ["Full handler.c and util.c supplied unchanged; synthetic IPv4/TCP payloads",
                             "NFQUEUE/netlink, cache storage, packet library, statistics and logging are doubles",
                             "No live kernel, TCP retransmission/reassembly, checksum, HNAT, performance or upstream network policy proof",
                             "Custom-UA syslog variadic data is not dereferenced; production memory safety is not proven"]}
    if args.prepare_only:
        report["source_sha256"] = prepare(args.prepare_only, args.handler, args.util)
        report["state"] = "prepared-not-executed"
    else:
        with tempfile.TemporaryDirectory(prefix="devmon-ua-replay-") as tmp:
            directory = Path(tmp)
            report["source_sha256"] = prepare(directory, args.handler, args.util)
            report["cases"], report["compiler"], report["compiler_warnings"] = run(directory, args.cc, args.sanitize)
        report.update(state="passed", cases_passed=len(report["cases"]), sanitize=args.sanitize)
    payload = json.dumps(report, ensure_ascii=True, indent=2)
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(payload + "\n", encoding="utf-8")
    print(payload)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, RuntimeError, subprocess.TimeoutExpired) as exc:
        raise SystemExit(str(exc))

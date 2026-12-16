#!/usr/bin/env python3
"""Dump one archived devmon event JSON: meta, sample arrays, first/last rows.

Used to check that event duration and sample spacing agree with the configured
probe_interval / confirm_fail / recover_ok (a mismatch means the recorder is
mislabelling windows, which would corrupt every "how long was the outage"
answer derived from the evidence).
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path


def fmt(ts: int) -> str:
    return (datetime.fromtimestamp(ts, tz=timezone.utc) + timedelta(hours=8)).strftime(
        "%H:%M:%S"
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("event", help="path to one event JSON")
    parser.add_argument("--rows", type=int, default=8, help="rows to show per array")
    args = parser.parse_args()

    path = Path(args.event)
    with path.open(encoding="utf-8") as fh:
        data = json.load(fh)

    meta = data.get("meta", {})
    print("meta:")
    for key in sorted(meta):
        print(f"  {key} = {meta[key]}")

    print("top-level keys:")
    for key, value in data.items():
        if key == "meta":
            continue
        if isinstance(value, list):
            print(f"  {key}: list[{len(value)}]")
        else:
            print(f"  {key}: {type(value).__name__}")

    for key, value in data.items():
        if not isinstance(value, list) or not value:
            continue
        print(f"--- {key} ({len(value)} rows)")
        sample = value[0]
        if isinstance(sample, list) and len(sample) > 3:
            print(f"    width={len(sample)}")
            ts_index = 1
            for label, row in (("first", value[: args.rows]), ("last", value[-args.rows :])):
                print(f"    {label}:")
                for item in row:
                    if isinstance(item, list) and len(item) > ts_index:
                        try:
                            ts = int(float(item[ts_index]))
                        except (TypeError, ValueError):
                            ts = None
                        stamp = fmt(ts) if ts else "?"
                        print(f"      {stamp}  {item}")
                if label == "last":
                    break
        else:
            print(f"    {value[: args.rows]}")
            print(f"    ... {value[-args.rows:]}")

    start = meta.get("started_utc", "")
    closed = meta.get("closed_utc", "")
    if start and closed:
        fmt_str = "%Y-%m-%dT%H:%M:%SZ"
        d0 = datetime.strptime(start, fmt_str)
        d1 = datetime.strptime(closed, fmt_str)
        print(f"duration = {(d1 - d0).total_seconds():.0f}s")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

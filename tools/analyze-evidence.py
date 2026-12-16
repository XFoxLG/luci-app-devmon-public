"""Summarize devmon evidence packages (saved event JSONs) for triage.

Usage:
    python tools/analyze-evidence.py --dump <file.json>
        Print the JSON structure (truncated values) to learn the schema.
    python tools/analyze-evidence.py <file.json> [more.json ...]
        Print a compact per-event summary: boot, window, end state, probe
        failures, load/memory extremes, and any degrade markers.
"""
import io
import json
import sys
import time


def load_json(path):
    with io.open(path, encoding="utf-8") as handle:
        return json.load(handle)


def fmt_ts(value):
    try:
        return time.strftime("%m-%d %H:%M:%S", time.localtime(float(value)))
    except (TypeError, ValueError):
        return str(value)


def dump_structure(data, prefix="", depth=0):
    indent = "  " * depth
    if isinstance(data, dict):
        for key, value in data.items():
            child = prefix + "/" + key
            if isinstance(value, dict):
                print("%s%s/ (%d keys)" % (indent, child, len(value)))
                dump_structure(value, child, depth + 1)
            elif isinstance(value, list):
                sample = str(value[0])[:160] if value else "(empty)"
                print("%s%s[] len=%d sample=%s" % (indent, child, len(value), sample))
            else:
                print("%s%s = %s" % (indent, child, str(value)[:160]))
    else:
        print("%s%s = %s" % (indent, prefix, str(data)[:200]))


def dns_rc_failed(value):
    """dns_local/dns_upstream are nslookup exit codes: 0 = success, 3 = waiting."""
    try:
        code = int(value)
    except (TypeError, ValueError):
        return False
    return code not in (0, 3)


def phase_stats(samples):
    """Compact stats for one evidence phase (pre/during/recover)."""
    if not samples:
        return None
    loads = [s.get("load") for s in samples if isinstance(s.get("load"), (int, float))]
    mems = [s.get("mem_avail") for s in samples if isinstance(s.get("mem_avail"), (int, float))]
    pubs = [s for s in samples if s.get("pub_total")]
    https = [s for s in samples if s.get("http_total")]
    dnss = [s for s in samples if s.get("dns_local") is not None]
    gws = [s.get("gw_ping") for s in samples if s.get("gw_ping") in (0, 1)]
    http_hrcs = []
    for sample in samples:
        for token in str(sample.get("http_codes") or "").split(","):
            if "." in token:
                try:
                    http_hrcs.append(int(token.rsplit(".", 1)[1]))
                except ValueError:
                    pass
    return {
        "n": len(samples),
        "start": samples[0].get("ts"),
        "end": samples[-1].get("ts"),
        "wan_up_min": min((s.get("wan_up") for s in samples), default=None),
        "wan_route_min": min((s.get("wan_route") for s in samples if s.get("wan_route") is not None), default=None),
        "pub_fail_n": sum(1 for s in pubs if s.get("pub_ok", 0) < s.get("pub_total", 1)),
        "pub_n": len(pubs),
        "http_fail_n": sum(1 for s in https if s.get("http_ok", 0) < s.get("http_total", 1)),
        "http_n": len(https),
        "dns_fail_n": sum(1 for s in dnss if dns_rc_failed(s.get("dns_upstream"))),
        "dns_n": len(dnss),
        "gw_ok_n": sum(1 for v in gws if v == 1),
        "gw_n": len(gws),
        "http_codes_last": str(samples[-1].get("http_codes") or "")[:80],
        "http_timeout_n": sum(1 for v in http_hrcs if v == 28),
        "http_connect_fail_n": sum(1 for v in http_hrcs if v == 7),
        "load_max": max(loads) if loads else None,
        "mem_min_kb": min(mems) if mems else None,
        "ct_insert_fail_max": max((s.get("ct_insert_failed") or 0) for s in samples),
        "dns_ms_max": max((s.get("dns_ms") or 0) for s in samples),
        "http_ms_max": max((s.get("http_ms") or 0) for s in samples),
    }


def classify(data):
    """Narrow an event to the layer that survived, without overclaiming a cause."""
    during = data.get("during") or []
    if not during:
        return "no-during-samples"
    if any(s.get("wan_up") == 0 for s in during):
        return "wan-interface-down"
    gw = [s.get("gw_ping") for s in during if s.get("gw_ping") in (0, 1)]
    if not gw:
        return "upstream-or-local-unclassified (gateway field absent)"
    if any(v == 0 for v in gw):
        return "gateway-or-last-mile-possible (gateway ping failed)"
    return "beyond-gateway-possible (wan up, gateway ping succeeded)"


def main():
    args = sys.argv[1:]
    if not args:
        sys.exit(__doc__)
    if args[0] == "--dump":
        data = load_json(args[1])
        dump_structure(data)
        return
    for path in args:
        data = load_json(path)
        meta = data["meta"]
        print("=" * 78)
        print("%s  %s -> %s  end=%s layers=%s boot=%s" % (
            meta.get("id"), meta.get("started_utc"), meta.get("closed_utc"),
            meta.get("end_state"), meta.get("layers"),
            str(meta.get("boot"))[:8]))
        for phase in ("pre", "during", "recover"):
            stats = phase_stats(data.get(phase) or [])
            if not stats:
                print("  %-8s (empty)" % phase)
                continue
            window = "%s ~ %s" % (fmt_ts(stats["start"]), fmt_ts(stats["end"]))
            print("  %-8s n=%-3d %s wan_up_min=%s wan_route_min=%s pub_fail=%d/%d http_fail=%d/%d "
                  "dns_fail=%d/%d gw_ok=%d/%d load_max=%s mem_min=%sKB ctIF=%d dns_ms_max=%d http_ms_max=%d "
                  "http_timeout=%d http_connect_fail=%d http_codes_last=%s"
                  % (phase, stats["n"], window, stats["wan_up_min"],
                     stats["wan_route_min"],
                     stats["pub_fail_n"], stats["pub_n"],
                     stats["http_fail_n"], stats["http_n"],
                     stats["dns_fail_n"], stats["dns_n"],
                     stats["gw_ok_n"], stats["gw_n"],
                     stats["load_max"], stats["mem_min_kb"],
                     stats["ct_insert_fail_max"], stats["dns_ms_max"], stats["http_ms_max"],
                     stats["http_timeout_n"], stats["http_connect_fail_n"],
                     stats["http_codes_last"] or "-"))
        print("  classify: %s" % classify(data))


if __name__ == "__main__":
    main()

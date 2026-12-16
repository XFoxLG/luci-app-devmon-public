#!/bin/sh
set -eu
ROOT="$(cd "$(dirname "$0")" && pwd)"
WATCH="$ROOT/../ipk/data/usr/bin/devmon-watch.sh"
WORK="$(mktemp -d)"
cleanup() {
    rm -f "$WORK/functions.sh" "$WORK/cache.tsv" "$WORK/raw-output.txt"
    rmdir "$WORK"
}
trap cleanup EXIT HUP INT TERM

awk '/^bounded_run\(\)/ { copying=1 }
    /^fingerprint_read_uci\(\)/ { copying=0 }
    /^fingerprint_bounded_run\(\)/ { copying=1 }
    /^fingerprint_refresh\(\)/ { copying=0 }
    copying { print }' "$WATCH" > "$WORK/functions.sh"
. "$WORK/functions.sh"

FINGERPRINT_CACHE="$WORK/cache.tsv"
HTTP_UA_STATE=configured
printf '1000\t1\tunknown\tunknown\tFF\ttrue\tunknown\tunknown\t0\t0\tunknown\tunknown\tunknown\tunknown\n' \
    > "$FINGERPRINT_CACHE"
fingerprint_cache_load
[ "$fingerprint_loaded" = 1 ]
[ "$fingerprint_process_count" = unknown ]
[ "$fingerprint_ttl_value" = unknown ]
[ "$fingerprint_summary" = unknown ]
echo "unknown fingerprint cache reload PASSED"

# An upgrade/restart that omits UA must not reuse a cached positive comparison
# from the released FF version, even while its 60-second TTL is still fresh.
HTTP_UA_STATE=omitted
if fingerprint_cache_load; then
    echo "FAIL: omitted probe reused the old configured-UA cache" >&2
    exit 1
fi
printf '1000\t1\t1\tpresent\tChangedClient/1.0\tomitted\tactive\t128\t0\t0\tpresent\tprobe-ua-omitted\tlower-bound\tlower-bound\n' \
    > "$FINGERPRINT_CACHE"
fingerprint_cache_load
[ "$fingerprint_ua_match" = omitted ]
[ "$fingerprint_summary" = probe-ua-omitted ]
HTTP_UA_STATE=configured
if fingerprint_cache_load; then
    echo "FAIL: configured probe reused an omitted-UA cache" >&2
    exit 1
fi
echo "configured/omitted fingerprint cache transition PASSED"

(
    umask 022
    fingerprint_bounded_run 2 "$WORK/raw-output.txt" printf 'synthetic command output\n'
)
grep -q '^synthetic command output$' "$WORK/raw-output.txt"
case "$(uname -s)" in
    Linux*)
        mode="$(stat -c '%a' "$WORK/raw-output.txt")"
        [ "$mode" = 600 ] || {
            echo "FAIL: raw fingerprint output mode is $mode, expected 600" >&2
            exit 1
        }
        echo "raw fingerprint output creation mode 0600 PASSED"
        ;;
    *) echo "SKIP: Linux file mode check is unavailable on this host" ;;
esac
echo "fingerprint capture tests PASSED"

#!/bin/sh
# State-machine tests for devmon-watch.sh.
#
# The watch script is an infinite loop, so each scenario runs it in the
# background with fake commands and pre-seeded worker results, lets it tick a
# few times, then asserts on the published status.json and on the event spool.
# No external `timeout` applet is required (busybox on the target lacks it).
#
# Scenarios:
#   1. pub all-fail + HTTP healthy, with DNS healthy or a direct-DNS timeout
#      -> stays normal, degraded has pub-only-loss, NO event
#   2. pub all-fail + HTTP/DNS/IP failing -> suspect/outage, event opened
#   3. recovery: real break then healthy rounds -> normal, event closed
#   4. memory pressure label is cleared once MemAvailable recovers
#   5. fractional ping RTTs: pub.rtt_max_ms stays an integer in status.json and
#      the http worker stamps a growing seq (BusyBox printf "%d" used to abort
#      with "invalid number" on a float / on a missing argument)
#   6. upstream-node evidence: bounded healthy baseline refresh, stale baseline
#      exclusion, event start/recheck, and no probe in pub-only loss
#   7. an ICMP-only failure inside the recovery tail must not bounce the
#      state back to outage (only business-layer consensus may re-open it)
#   8. IP still reachable during DNS/domain failure; all-path loss; IP recovery
#   9. pending/stale IP results are not outage or recovery observations
#  10. missing curl uses the explicit reduced-evidence ICMP+DNS fallback
#  11. an event captures two bounded LAN-side snapshots and degrades cleanly
#      when bridge/iw are absent; normal state captures none
set -u

ROOT="$(cd "$(dirname "$0")" && pwd)"
WORK="$(mktemp -d)"
BIN="$WORK/bin"
mkdir -p "$BIN"
JSON_PYTHON="$(command -v python3 2>/dev/null || command -v python 2>/dev/null)"

WATCH="$ROOT/../ipk/data/usr/bin/devmon-watch.sh"
[ -f "$WATCH" ] || { echo "watch not found: $WATCH"; exit 1; }
LAST_WATCH_ERR_FILE=""
MONO_FILE="$WORK/uptime"
BOOT_FILE="$WORK/boot_id"
printf '1000.00 500.00\n' > "$MONO_FILE"
printf 'busybox-watch-test-boot\n' > "$BOOT_FILE"
CLOCK_TMP="$WORK/.uptime.tmp"
(
    while :; do
        sleep 1
        awk '{ printf "%.2f 500.00\n", $1 + 1 }' \
            "$MONO_FILE" > "$CLOCK_TMP" 2>/dev/null \
            && mv "$CLOCK_TMP" "$MONO_FILE" 2>/dev/null
    done
) &
CLOCK_PID=$!
cleanup_watch_tests() {
    trap - EXIT HUP INT TERM
    kill "$CLOCK_PID" 2>/dev/null
    wait "$CLOCK_PID" 2>/dev/null
    # Windows may release redirected status/log files a moment after a killed
    # compatibility process has exited. Retry only the temporary-directory
    # cleanup; this does not relax any product assertion.
    for cleanup_wait in 1 2 4; do
        rm -rf "$WORK" 2>/dev/null && break
        sleep "$cleanup_wait"
    done
}
trap cleanup_watch_tests EXIT HUP INT TERM

# fake ubus: WAN interface is up with an address, unless a fixture requests one
# initial down sample to open an event without making later path checks fail.
cat > "$BIN/ubus" <<'STUB'
#!/bin/sh
if [ -n "${DEVMON_TEST_UBUS_STATE_FILE:-}" ] \
    && [ "$(cat "$DEVMON_TEST_UBUS_STATE_FILE" 2>/dev/null)" = "down-once" ]; then
    printf 'up\n' > "$DEVMON_TEST_UBUS_STATE_FILE"
    echo '{"up": false, "address": []}'
    exit 0
fi
if [ -n "${DEVMON_TEST_UBUS_STATE_FILE:-}" ] \
    && [ "$(cat "$DEVMON_TEST_UBUS_STATE_FILE" 2>/dev/null)" = "command-failed" ]; then
    echo 'temporary ubus failure'
    exit 1
fi
if [ -n "${DEVMON_TEST_UBUS_STATE_FILE:-}" ] \
    && [ "$(cat "$DEVMON_TEST_UBUS_STATE_FILE" 2>/dev/null)" = "invalid-response" ]; then
    echo '{"up": maybe}'
    exit 0
fi
if [ -n "${DEVMON_TEST_UBUS_STATE_FILE:-}" ] \
    && [ "$(cat "$DEVMON_TEST_UBUS_STATE_FILE" 2>/dev/null)" = "malformed-down" ]; then
    echo '{"up": false broken}'
    exit 0
fi
if [ -n "${DEVMON_TEST_UBUS_STATE_FILE:-}" ] \
    && [ "$(cat "$DEVMON_TEST_UBUS_STATE_FILE" 2>/dev/null)" = "nested-down" ]; then
    echo '{"nested": {"up": false}}'
    exit 0
fi
if [ -n "${DEVMON_TEST_UBUS_STATE_FILE:-}" ] \
    && [ "$(cat "$DEVMON_TEST_UBUS_STATE_FILE" 2>/dev/null)" = "down" ]; then
    echo '{"up": false, "address": []}'
    exit 0
fi
echo '{"up": true, "ipv4-address": [{"address": "192.0.2.10"}]}'
STUB

cat > "$BIN/jsonfilter" <<'STUB'
#!/bin/sh
script_dir=${0%/*}
exec "$JSON_PYTHON" "$script_dir/jsonfilter.py" "$@"
STUB

cat > "$BIN/jsonfilter.py" <<'PY'
import json
import sys

arguments = sys.argv[1:]
operations = []
while arguments:
    option = arguments.pop(0)
    if option not in ("-e", "-t") or not arguments:
        raise SystemExit(2)
    operations.append((option, arguments.pop(0)))

try:
    document = json.load(sys.stdin)
except (ValueError, UnicodeDecodeError):
    raise SystemExit(1)

missing = object()
for option, expression in operations:
    if expression == "@":
        value = document
    elif expression == "@.up":
        value = document.get("up", missing) if isinstance(document, dict) else missing
    elif expression == '@["ipv4-address"][0].address':
        addresses = document.get("ipv4-address", []) \
            if isinstance(document, dict) else []
        value = addresses[0].get("address", missing) \
            if addresses and isinstance(addresses[0], dict) else missing
    else:
        raise SystemExit(2)
    if value is missing:
        raise SystemExit(1)
    if option == "-t":
        if isinstance(value, bool):
            print("boolean")
        elif isinstance(value, dict):
            print("object")
        elif isinstance(value, list):
            print("array")
        elif isinstance(value, str):
            print("string")
        elif isinstance(value, (int, float)):
            print("int")
        else:
            print("null")
    elif isinstance(value, bool):
        # OpenWrt jsonfilter prints JSON booleans as numeric 1/0.
        print("1" if value else "0")
    elif isinstance(value, (dict, list)):
        print(json.dumps(value, separators=(",", ":")))
    else:
        print(value)
PY

# fake ip: a default route exists, gateway 192.0.2.1
cat > "$BIN/ip" <<'STUB'
#!/bin/sh
if [ -n "${DEVMON_TEST_IP_STATE_FILE:-}" ] \
    && [ "$(cat "$DEVMON_TEST_IP_STATE_FILE" 2>/dev/null)" = "command-failed" ]; then
    exit 1
fi
if [ -n "${DEVMON_TEST_IP_STATE_FILE:-}" ] \
    && [ "$(cat "$DEVMON_TEST_IP_STATE_FILE" 2>/dev/null)" = "no-route" ]; then
    exit 0
fi
if [ -n "${DEVMON_TEST_IP_STATE_FILE:-}" ] \
    && [ "$(cat "$DEVMON_TEST_IP_STATE_FILE" 2>/dev/null)" = "no-gateway-route" ]; then
    echo "default dev eth1"
    exit 0
fi
if [ -n "${DEVMON_TEST_IP_STATE_FILE:-}" ] \
    && [ "$(cat "$DEVMON_TEST_IP_STATE_FILE" 2>/dev/null)" = "invalid-response" ]; then
    echo 'not a route response'
    exit 0
fi
echo "default via 192.0.2.1 dev eth1"
STUB

# fake ping: PING_MODE decides by default. When PING_STATE_FILE is set, the
# file's content wins ("ok" answers, anything else drops) so a scenario can
# flip the mode while one watch process is still running. The RTTs are
# deliberately fractional (41.382/88.756/29.619 ms): BusyBox printf "%d"
# aborts with "invalid number" on a non-integer, which is how the peak RTT
# silently became 0 in the target runtime.
cat > "$BIN/ping" <<'STUB'
#!/bin/sh
mode="$PING_MODE"
if [ -n "${PING_STATE_FILE:-}" ] && [ -f "$PING_STATE_FILE" ]; then
    mode=$(cat "$PING_STATE_FILE" 2>/dev/null)
fi
target=""
for arg in "$@"; do target="$arg"; done
case "$mode" in
    ok) : ;;
    partial) [ "$target" != "203.0.113.54" ] || exit 1 ;;
    *) exit 1 ;;
esac
case "$target" in
    203.0.113.53)    rtt=41.382 ;;
    198.51.100.53) rtt=88.756 ;;
    203.0.113.54) rtt=29.619 ;;
    192.0.2.2) rtt=3.2 ;;
    192.0.2.3) rtt=6.1 ;;
    *)            rtt=40.0 ;;
esac
[ -n "${PING_LOG:-}" ] && printf '%s\n' "$target" >> "$PING_LOG"
echo "64 bytes from $target: icmp_seq=1 ttl=52 time=$rtt ms"
exit 0
STUB

# fake uci: fast state machine (confirm_fail=1, recover_ok=1, tail=0)
cat > "$BIN/uci" <<'STUB'
#!/bin/sh
if [ "${2:-}" = show ] && [ "${3:-}" = dhcp ]; then
    printf "dhcp.@dnsmasq[0].dhcpscript='/usr/bin/devmon-identity.sh'\n"
    exit 0
fi
key="$3"
fingerprint_file=""
case "$key" in
    ua2f.enabled.enabled) fingerprint_file=ua2f.enabled ;;
    ua2f.main.custom_ua) fingerprint_file=ua2f.custom_ua ;;
    autoua2f.config.Custom_UA) fingerprint_file=autoua2f.custom_ua ;;
    firewall.@defaults\[0\].flow_offloading) fingerprint_file=flow_offloading ;;
    firewall.@defaults\[0\].flow_offloading_hw) fingerprint_file=flow_offloading_hw ;;
esac
if [ -n "$fingerprint_file" ] && [ -n "${DEVMON_TEST_FP_UCI_DIR:-}" ]; then
    printf '%s\n' "$key" >> "${DEVMON_TEST_FP_UCI_LOG:-/dev/null}"
    if [ -f "$DEVMON_TEST_FP_UCI_DIR/$fingerprint_file" ]; then
        fingerprint_value=$(cat "$DEVMON_TEST_FP_UCI_DIR/$fingerprint_file" 2>/dev/null)
        [ "$fingerprint_value" != __FAIL__ ] || exit 1
        printf '%s\n' "$fingerprint_value"
        exit 0
    fi
    exit 1
fi
case "$key" in
    devmon.main.watch_enable) echo 1 ;;
    devmon.main.probe_interval) echo 1 ;;
    devmon.main.http_interval) echo 5 ;;
    devmon.main.confirm_fail) echo 1 ;;
    devmon.main.recover_ok) echo 1 ;;
    devmon.main.tail_seconds) echo "${WATCH_TEST_TAIL_SECONDS:-0}" ;;
    devmon.main.http_timeout) echo 2 ;;
    devmon.main.http_target) echo 'https://example.invalid/health' ;;
    devmon.main.ping_timeout) echo 1 ;;
    devmon.main.dns_timeout) echo 2 ;;
    devmon.main.dns_host) echo 'example.invalid' ;;
    devmon.main.dns_server) echo '192.0.2.53' ;;
    devmon.main.portal_probe_url) echo 'http://portal.example.invalid/probe' ;;
    devmon.main.portal_success_url) echo 'http://portal.example.invalid/success' ;;
    devmon.main.pub_target) echo '203.0.113.53 198.51.100.53 203.0.113.54' ;;
    devmon.main.ip_target) echo 'http://203.0.113.54/health' ;;
    devmon.main.ip_probe_interval) echo 5 ;;
    devmon.main.upstream_target) echo '192.0.2.2 192.0.2.3' ;;
    devmon.main.upstream_probe_timeout) echo 1 ;;
    devmon.main.event_max_count) echo 48 ;;
    devmon.main.evidence_dir) echo "$DEVMON_TEST_EVDIR" ;;
    devmon.main.http_user_agent) printf '%s' "${WATCH_TEST_HTTP_UA-}" ;;
    *) exit 1 ;;
esac
STUB

cat > "$BIN/fingerprint-ps" <<'STUB'
#!/bin/sh
printf 'ps\n' >> "${WATCH_FP_COMMAND_LOG:-/dev/null}"
[ "${WATCH_FP_PS_FAIL:-0}" = 1 ] && exit 1
cat "${WATCH_FP_PS_FILE:-/dev/null}"
STUB

cat > "$BIN/fingerprint-iptables-save" <<'STUB'
#!/bin/sh
printf 'iptables-save\n' >> "${WATCH_FP_COMMAND_LOG:-/dev/null}"
[ "${WATCH_FP_SAVE_FAIL:-0}" = 1 ] && {
    cat "${WATCH_FP_RULES_FILE:-/dev/null}" >&2
    exit 1
}
cat "${WATCH_FP_RULES_FILE:-/dev/null}"
STUB

cat > "$BIN/fingerprint-lsmod" <<'STUB'
#!/bin/sh
printf 'lsmod\n' >> "${WATCH_FP_COMMAND_LOG:-/dev/null}"
[ "${WATCH_FP_LSMOD_FAIL:-0}" = 1 ] && exit 1
cat "${WATCH_FP_LSMOD_FILE:-/dev/null}"
STUB

chmod +x "$BIN/ubus" "$BIN/jsonfilter" "$BIN/ip" "$BIN/ping" "$BIN/uci" \
    "$BIN/fingerprint-ps" "$BIN/fingerprint-iptables-save" \
    "$BIN/fingerprint-lsmod"

# Capture starts only after the portal result exists, with both public and
# upstream targets. This stub does not start a packet capture in local tests.
cat > "$BIN/wan-capture" <<'STUB'
#!/bin/sh
[ -s "$1/../portal.tsv" ] || exit 1
printf '%s\t%s\t%s\n' "$2" "$3" "$4" >> "$DEVMON_WATCH_DIR/capture.calls"
printf 'wan-capture\tstate=fixture\n' > "$1/00-wan-capture.txt"
STUB

failures=0
checkpoint=0
fail() {
    echo "  FAIL: $1"
    echo "  -- dir contents: $(ls -la "${CUR_DIR:-?}" 2>/dev/null | tr '\n' ' ')"
    if [ -n "${CUR_DIR:-}" ]; then
        echo "  -- status: $(cat "$CUR_DIR/status.json" 2>/dev/null | head -c 300)"
    fi
    if [ -n "${LAST_WATCH_ERR_FILE:-}" ] && [ -s "$LAST_WATCH_ERR_FILE" ]; then
        echo "  -- watcher stderr:"
        cat "$LAST_WATCH_ERR_FILE"
    fi
    failures=$((failures + 1))
}
begin() { echo "=== $1 ==="; checkpoint=$failures; }
finish() {
    if [ "$failures" -eq "$checkpoint" ]; then
        echo "  ok: $1"
    else
        echo "  section failed: $1"
    fi
    echo
}

# seed_results <dir> <http_ok> <dns_upstream_rc> [ip_ok]
# The watcher clears prior-generation DNS results at startup. start_watch
# reseeds this fixture after the first status snapshot, so the results remain
# authoritative for the scenario that follows.
seed_results() {
    dir="$1"; http_ok="$2"; dns_up="$3"; seed_ip_ok="${4:-0}"
    mkdir -p "$dir" "$WORK/evidence"
    mono=$(cut -d' ' -f1 "${WATCH_UPTIME_FILE:-$MONO_FILE}" 2>/dev/null || echo 0)
    epoch=$("${WATCH_CLOCK_DATE_CMD:-date}" +%s 2>/dev/null || date +%s)
    printf '{"ts":%s,"mono":%s,"elapsed_ms":10,"ok":%s,"total":2,"codes":"204.0,204.0","seq":1}\n' \
        "$epoch" "$mono" "$http_ok" > "$dir/http.result"
    printf '{"ts":%s,"mono":%s,"elapsed_ms":10,"local_rc":0,"upstream_rc":%s,"seq":1}\n' \
        "$epoch" "$mono" "$dns_up" > "$dir/dns.result"
    if [ "$seed_ip_ok" != "pending" ]; then
        printf '{"ts":%s,"mono":%s,"elapsed_ms":10,"ok":%s,"total":2,"codes":"404.0,000.28","seq":1}\n' \
            "$epoch" "$mono" "$seed_ip_ok" > "$dir/ip.result"
    fi
}

seed_l2() {
    dir="$1"
    mkdir -p "$dir/wireless"
    cat > "$dir/netdev" <<'EOF'
Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
  br-lan: 1000 10 0 0 0 0 0 2 2000 20 0 0 0 0 0 0
    eth1: 5000 50 0 0 0 0 0 0 6000 60 0 0 0 0 0 0
EOF
    cat > "$dir/arp" <<'EOF'
IP address       HW type     Flags       HW address            Mask     Device
192.0.2.10     0x1         0x2         02:00:00:10:00:20     *        br-lan
192.0.2.11     0x1         0x2         02:00:00:10:00:21     *        br-lan
broken
EOF
    printf '00000001 00000000 00000000 00000000 00000000 00000000 00000000 00000000 00000000 00000000 00000000 00000000 00000000\n' \
        > "$dir/softnet"
    printf '0000000a 00000000 00000000 00000000 00000000 00000000 00000000 00000000 00000000 00000000 00000000 00000000 00000000\n' \
        >> "$dir/softnet"
    cat > "$dir/activity-devices.tsv" <<'EOF'
sample	1	1000.00	1700000000	1	3	3	0
device	1	192.0.2.10	02:11:22:33:44:55	syntheticclient	1	none	1	2	1
device	1	192.0.2.11	02:11:22:33:44:56	anotherclient	1	stale	0	0	1
device	1	192.0.2.12	-	(unknown)	0	none	1	1	1
EOF
}

# write_results <dir> <http_ok> <dns_upstream_rc> <seq>
# Re-seed the worker results while a watch process is running (the workers
# themselves are disabled in these scenarios, so the files stay authoritative).
write_results() {
    dir="$1"; http_ok="$2"; dns_up="$3"; seq="$4"
    if [ "$http_ok" -gt 0 ]; then codes="204.0,204.0"; else codes="000.28,000.28"; fi
    mono=$(cut -d' ' -f1 "${WATCH_UPTIME_FILE:-$MONO_FILE}" 2>/dev/null || echo 0)
    epoch=$("${WATCH_CLOCK_DATE_CMD:-date}" +%s 2>/dev/null || date +%s)
    printf '{"ts":%s,"mono":%s,"elapsed_ms":10,"ok":%s,"total":2,"codes":"%s","seq":%s}\n' \
        "$epoch" "$mono" "$http_ok" "$codes" "$seq" > "$dir/http.result"
    printf '{"ts":%s,"mono":%s,"elapsed_ms":10,"local_rc":0,"upstream_rc":%s,"seq":%s}\n' \
        "$epoch" "$mono" "$dns_up" "$seq" > "$dir/dns.result"
    write_ip_ok="${5:-0}"
    printf '{"ts":%s,"mono":%s,"elapsed_ms":10,"ok":%s,"total":2,"codes":"404.0,000.28","seq":%s}\n' \
        "$epoch" "$mono" "$write_ip_ok" "$seq" > "$dir/ip.result"
}

# start_watch <dir> <ping_mode> <http_ok> <dns_upstream_rc>
#             [uci_cmd] [ip_ok] [bridge_cmd] [iw_cmd] [wireless_root]
#             [brctl_cmd] [iwconfig_cmd]
# Leaves watch running in the background; WATCH_PID is set. PING_STATE_FILE
# may be written later to switch the ping mode without restarting. Each
# scenario gets its own directory so a lingering process from a previous
# scenario can never clobber another scenario's status.json.
start_watch() {
    dir="$1"; ping_mode="$2"; http_ok="$3"; dns_up="$4"
    uci_cmd="${5:-$BIN/uci}"
    bridge_cmd="${7:-$BIN/no-bridge}"
    iw_cmd="${8:-$BIN/no-iw}"
    wireless_root="${9:-$dir/wireless}"
    brctl_cmd="${10:-$BIN/no-brctl}"
    iwconfig_cmd="${11:-$BIN/no-iwconfig}"
    if [ "${WATCH_PRESERVE_DIR:-0}" != 1 ]; then
        rm -rf "$dir" "$WORK/evidence"
    fi
    rm -f "$dir/ping.state"
    mkdir -p "$dir"
    : > "$dir/nfqueue"
    : > "$dir/nf_conntrack_stat"
    printf '100\n' > "$dir/ct_count"
    printf '16384\n' > "$dir/ct_max"
    seed_results "$dir" "$http_ok" "$dns_up" "${6:-0}"
    [ "${WATCH_SKIP_SEEDED_RESULTS:-0}" = 1 ] && \
        rm -f "$dir/http.result" "$dir/dns.result" "$dir/ip.result"
    [ "${WATCH_SKIP_SEEDED_DNS:-0}" = 1 ] && rm -f "$dir/dns.result"
    seed_l2 "$dir"
    uptime_file="${WATCH_UPTIME_FILE:-$MONO_FILE}"
    activity_mono=$(cut -d' ' -f1 "$uptime_file" 2>/dev/null || echo 1000.00)
    printf '%s\t1\t4\t3\t2\t1\t5\n' "$activity_mono" > "$dir/activity.tsv"
    WATCH_ACTIVITY_FILE="$dir/activity.tsv"
    clock_date_cmd="${WATCH_CLOCK_DATE_CMD:-date}"
    clock_recover_rounds="${WATCH_CLOCK_RECOVER_ROUNDS:-10}"
    PING_LOG="$dir/ping.log"
    WATCH_ERR_FILE="$dir/watch.stderr"
    LAST_WATCH_ERR_FILE="$WATCH_ERR_FILE"
    : > "$PING_LOG"
    : > "$WATCH_ERR_FILE"
    env DEVMON_WATCH_DIR="$dir" \
        DEVMON_TEST_UBUS_STATE_FILE="${WATCH_TEST_UBUS_STATE_FILE:-}" \
        DEVMON_TEST_IP_STATE_FILE="${WATCH_TEST_IP_STATE_FILE:-}" \
        WATCH_TEST_TAIL_SECONDS="${WATCH_TAIL_SECONDS:-0}" \
        DEVMON_SERVICE_LOCK="$WORK/devmon-service.lock" \
        DEVMON_UPTIME="$uptime_file" DEVMON_BOOT_FILE="$BOOT_FILE" \
        DEVMON_ACTIVITY_HISTORY_PATH="$WATCH_ACTIVITY_FILE" \
        DEVMON_ACTIVITY_DEVICE_HISTORY_PATH="$dir/activity-devices.tsv" \
        DEVMON_UCI_CMD="$uci_cmd" DEVMON_UBUS_CMD="$BIN/ubus" \
        DEVMON_JSONFILTER_CMD="$BIN/jsonfilter" JSON_PYTHON="$JSON_PYTHON" \
        DEVMON_IP_CMD="$BIN/ip" DEVMON_PING_CMD="$BIN/ping" \
        DEVMON_NETDEV="$dir/netdev" DEVMON_ARP="$dir/arp" \
        DEVMON_SOFTNET="$dir/softnet" \
        DEVMON_NFQUEUE="$dir/nfqueue" \
        DEVMON_CONNTRACK_STAT="$dir/nf_conntrack_stat" \
        DEVMON_CT_COUNT_FILE="$dir/ct_count" \
        DEVMON_CT_MAX_FILE="$dir/ct_max" \
        DEVMON_CLOCK_DATE_CMD="$clock_date_cmd" \
        DEVMON_CLOCK_RECOVER_ROUNDS="$clock_recover_rounds" \
        DEVMON_BRIDGE_CMD="$bridge_cmd" DEVMON_IW_CMD="$iw_cmd" \
        DEVMON_BRCTL_CMD="$brctl_cmd" DEVMON_IWCONFIG_CMD="$iwconfig_cmd" \
        DEVMON_WIRELESS_ROOT="$wireless_root" \
        DEVMON_TEST_IW_STATE_FILE="${WATCH_IW_STATE_FILE:-}" \
        DEVMON_WAN_CAPTURE_SCRIPT="$BIN/wan-capture" \
        DEVMON_NSLOOKUP_CMD="$BIN/no-nslookup" \
        DEVMON_CURL_CMD="$BIN/no-curl" \
        DEVMON_LUA_BIN="$BIN/no-lua" \
        DEVMON_LOGREAD_CMD="$BIN/no-logread" \
        DEVMON_TEST_EVDIR="$WORK/evidence" \
        DEVMON_PS_CMD="$BIN/fingerprint-ps" \
        DEVMON_IPTABLES_SAVE_CMD="$BIN/fingerprint-iptables-save" \
        DEVMON_LSMOD_CMD="$BIN/fingerprint-lsmod" \
        DEVMON_HNAT_PATH="${WATCH_FP_HNAT_PATH:-$dir/hnat/hnat_entry}" \
        DEVMON_FINGERPRINT_CACHE_SECONDS="${WATCH_FP_CACHE_SECONDS:-60}" \
        WATCH_TEST_HTTP_UA="${WATCH_HTTP_UA-}" \
        DEVMON_TEST_FP_UCI_DIR="${WATCH_FP_UCI_DIR:-}" \
        DEVMON_TEST_FP_UCI_LOG="${WATCH_FP_UCI_LOG:-/dev/null}" \
        WATCH_FP_PS_FILE="${WATCH_FP_PS_FILE:-/dev/null}" \
        WATCH_FP_RULES_FILE="${WATCH_FP_RULES_FILE:-/dev/null}" \
        WATCH_FP_LSMOD_FILE="${WATCH_FP_LSMOD_FILE:-/dev/null}" \
        WATCH_FP_COMMAND_LOG="${WATCH_FP_COMMAND_LOG:-/dev/null}" \
        WATCH_FP_SAVE_FAIL="${WATCH_FP_SAVE_FAIL:-0}" \
        WATCH_FP_PS_FAIL="${WATCH_FP_PS_FAIL:-0}" \
        WATCH_FP_LSMOD_FAIL="${WATCH_FP_LSMOD_FAIL:-0}" \
        DEVMON_WATCH_SWEEP=0 \
        PING_MODE="$ping_mode" PING_STATE_FILE="$dir/ping.state" PING_LOG="$PING_LOG" \
        sh "$WATCH" >/dev/null 2>"${WATCH_ERR_FILE:-/dev/null}" &
    WATCH_PID=$!
    wait_status "$dir" 40 || return 0
    if [ "${WATCH_SKIP_SEEDED_RESULTS:-0}" != 1 ]; then
        seed_results "$dir" "$http_ok" "$dns_up" "${6:-0}"
        [ "${WATCH_SKIP_SEEDED_DNS:-0}" != 1 ] || rm -f "$dir/dns.result"
    fi
}

stop_watch() {
    # Give TERM enough time to reap workers and persist any active evidence.
    stop_pids="$WATCH_PID"
    if [ -n "${CUR_DIR:-}" ] && [ -f "$CUR_DIR/watch.pid" ]; then
        recorded_pid=$(cat "$CUR_DIR/watch.pid" 2>/dev/null)
        case "$recorded_pid" in
            ''|*[!0-9]*) : ;;
            "$WATCH_PID") : ;;
            *) stop_pids="$stop_pids $recorded_pid" ;;
        esac
    fi
    for stop_pid in $stop_pids; do
        kill -TERM "$stop_pid" 2>/dev/null
    done
    stop_wait=0
    stop_running=1
    while [ "$stop_wait" -lt 35 ]; do
        stop_running=0
        for stop_pid in $stop_pids; do
            kill -0 "$stop_pid" 2>/dev/null || continue
            if [ -r "/proc/$stop_pid/stat" ]; then
                read -r stop_stat < "/proc/$stop_pid/stat" || continue
                stop_stat=${stop_stat##*) }
                case "$stop_stat" in Z\ *) continue ;; esac
            fi
            stop_running=1
        done
        [ "$stop_running" = 1 ] || break
        sleep 1
        stop_wait=$((stop_wait + 1))
    done
    if [ "$stop_running" = 1 ]; then
        fail "watcher TERM shutdown timed out after 35s"
        for stop_pid in $stop_pids; do
            kill -9 "$stop_pid" 2>/dev/null
        done
    fi
    wait "$WATCH_PID" 2>/dev/null
    stop_rc=$?
    [ "$stop_rc" = 0 ] || fail "watcher TERM shutdown exited with $stop_rc"
    [ "$stop_running" = 0 ] && [ "$stop_rc" = 0 ]
}

# wait_status <dir> <max_seconds>
# The target runtime is often under load, so a fixed sleep is not enough: poll until
# status.json exists (the first heartbeat) or give up.
wait_status() {
    dir="$1"; limit="$2"
    waited=0
    while [ "$waited" -lt "$limit" ]; do
        [ -f "$dir/status.json" ] && return 0
        sleep 1
        waited=$((waited + 1))
    done
    return 1
}

wait_path() {
    path="$1"; limit="$2"
    waited=0
    while [ "$waited" -lt "$limit" ]; do
        [ -e "$path" ] && return 0
        sleep 1
        waited=$((waited + 1))
    done
    return 1
}

state_of() {
    grep -o '"state":"[a-z-]*"' "$1/status.json" 2>/dev/null | head -n1 | cut -d'"' -f4
}

# Keep seeded worker observations fresh while a slow host waits for a state
# transition. The values (ok/local_rc/upstream_rc/codes) are intentionally left
# unchanged; only their mono timestamp moves. Worker fixtures refresh these
# files themselves, while the stale-result scenario below still writes an old
# mono explicitly and does not call this helper.
refresh_result_mono() {
    dir=$1
    mono=$(cut -d' ' -f1 "${WATCH_UPTIME_FILE:-$MONO_FILE}" 2>/dev/null || echo 0)
    epoch=$("${WATCH_CLOCK_DATE_CMD:-date}" +%s 2>/dev/null || date +%s)
    for result_name in http.result dns.result ip.result; do
        result_file="$dir/$result_name"
        [ -f "$result_file" ] || continue
        result_tmp="$result_file.tmp"
        awk -v m="$mono" -v t="$epoch" \
            '{ sub(/"mono":[^,}]*/, "\"mono\":" m); sub(/"ts":[^,}]*/, "\"ts\":" t); print }' \
            "$result_file" > "$result_tmp" 2>/dev/null || continue
        mv "$result_tmp" "$result_file" 2>/dev/null
    done
}

# wait_state <dir> <expected-state> <max_seconds>
# A busy router (and any CI runner under load) can stretch a tick well past
# probe_interval, so recovery must be polled for rather than assumed after a
# fixed sleep. Scenario 3 previously slept 10s and failed on slow machines.
wait_state() {
    dir="$1"; want="$2"; limit="$3"
    waited=0
    while [ "$waited" -lt "$limit" ]; do
        refresh_result_mono "$dir"
        [ "$(state_of "$dir")" = "$want" ] && return 0
        sleep 1
        waited=$((waited + 1))
    done
    return 1
}

degraded_of() {
    grep -o '"degraded":\[[^]]*\]' "$1/status.json" 2>/dev/null | sed 's/"degraded":\[//; s/\]//'
}
# event_traces: an event exists while open (spool/event.meta directory) or
# closed (overflow dir, since CAP_LUA=0 moves the spool there on close).
event_traces() {
    { [ -f "$1/spool/event.meta" ] || \
      ls -1 "$1/overflow" 2>/dev/null | grep -q .; } && echo yes || echo no
}
closed_event_dir() {
    for closed_dir in "$1"/overflow/*; do
        [ -d "$closed_dir" ] || continue
        printf '%s\n' "$closed_dir"
        return 0
    done
    return 1
}
assert_event_rows_ordered_once() {
    event_rows_file="$1"
    awk -F '\t' '
        NF < 2 || $1 !~ /^[0-9]+([.][0-9]+)?$/ || $2 !~ /^[0-9]+$/ {
            invalid = 1
        }
        NR > 1 && (($1 + 0) <= (previous_mono + 0) || ($2 + 0) < (previous_epoch + 0)) {
            invalid = 1
        }
        { previous_mono = $1
          previous_epoch = $2
          count++ }
        END {
            if (invalid || count == 0) exit 1
            print count
        }
    ' "$event_rows_file"
}

begin "pub-only loss stays normal and records degraded, no event"
WD_S1="$WORK/watch.s1"
CUR_DIR="$WD_S1"
start_watch "$WD_S1" fail 2 0
wait_status "$WD_S1" 40 || fail "no status.json within 40s"
sleep 4
stop_watch
st=$(state_of "$WD_S1")
[ "$st" = "normal" ] || fail "expected normal, got '$st'"
degraded_of "$WD_S1" | grep -q 'pub-only-loss' || fail "degraded missing pub-only-loss: $(degraded_of "$WD_S1")"
[ "$(event_traces "$WD_S1")" = "no" ] || fail "pub-only loss created an event"
[ ! -e "$WD_S1/spool/portal.tsv" ] || fail "healthy/no-event state contacted the portal"
[ ! -e "$WD_S1/spool/snapshots" ] || fail "healthy/no-event state captured LAN-side evidence"
[ ! -e "$WD_S1/capture.calls" ] || fail "healthy/no-event state started WAN capture"
[ ! -s "$WD_S1/upstream.baseline.tsv" ] || \
    fail "pub-only ICMP loss must not be recorded as a healthy upstream baseline"
finish "pub-only loss did not escalate"

begin "manual marks preserve immediate close without a passive-window wait"
WD_MAN="$WORK/watch.manual"
CUR_DIR="$WD_MAN"
start_watch "$WD_MAN" ok 2 0  "${BIN}/uci" 1
wait_status "$WD_MAN" 40 || fail "manual fixture has no status"
mkdir -p "$WD_MAN/marks"
: > "$WD_MAN/marks/test.req"
wait_path "$WD_MAN/marks/test.req.done" 40 || fail "manual mark did not complete"
stop_watch
[ ! -e "$WD_MAN/capture.calls" ] || fail "manual mark launched a blocking capture"
grep -q 'state=manual-no-window' "$WD_MAN"/overflow/*/snapshots/00-wan-capture.txt 2>/dev/null || fail "manual capture omission is not explicit"
finish "manual marks do not wait for passive traffic"

begin "a false-alarm degraded closing tick is recorded once in during.tsv"
WD_CLOSE_DEGRADED="$WORK/watch.close-degraded"
CUR_DIR="$WD_CLOSE_DEGRADED"
WATCH_TEST_UBUS_STATE_FILE="$WORK/close-degraded-ubus.state"
printf 'down-once\n' > "$WATCH_TEST_UBUS_STATE_FILE"
start_watch "$WD_CLOSE_DEGRADED" fail 0 1
wait_status "$WD_CLOSE_DEGRADED" 40 || { stop_watch; fail "no status.json"; }
wait_state "$WD_CLOSE_DEGRADED" suspect 30 || \
    { stop_watch; fail "WAN-down sample did not enter suspect"; }
CLOSE_DEGRADED_ROWS_BEFORE=$(wc -l < "$WD_CLOSE_DEGRADED/spool/during.tsv")
printf 'partial\n' > "$WD_CLOSE_DEGRADED/ping.state"
write_results "$WD_CLOSE_DEGRADED" 2 0 2 1
wait_state "$WD_CLOSE_DEGRADED" normal 40 || \
    { stop_watch; fail "false alarm did not close (state $(state_of "$WD_CLOSE_DEGRADED"))"; }
stop_watch
CLOSE_DEGRADED_EVENT=$(closed_event_dir "$WD_CLOSE_DEGRADED") || \
    fail "false-alarm event was not preserved in overflow"
CLOSE_DEGRADED_ROWS="$CLOSE_DEGRADED_EVENT/during.tsv"
[ -s "$CLOSE_DEGRADED_ROWS" ] || fail "degraded false-alarm has no during rows"
CLOSE_DEGRADED_COUNT=$(assert_event_rows_ordered_once "$CLOSE_DEGRADED_ROWS") || \
    fail "during rows are unordered, duplicated, or invalid"
[ "$CLOSE_DEGRADED_COUNT" -ge "$CLOSE_DEGRADED_ROWS_BEFORE" ] || \
    fail "false-alarm close lost previously sampled during rows"
awk -F '\t' '$5 == 2 && $6 == 3 && $9 == 2 { matching++ }
    END { if (matching != 1) exit 1 }' "$CLOSE_DEGRADED_ROWS" || \
    fail "false-alarm closing tick was missing or recorded more than once"
grep -q '^end_state=degraded$' "$CLOSE_DEGRADED_EVENT/event.meta" || \
    fail "degraded closing tick changed the event end state"
WATCH_TEST_UBUS_STATE_FILE=
finish "degraded false-alarm closing tick is preserved once"

begin "healthy HTTP overrides a direct-DNS timeout"
WD_S1B="$WORK/watch.s1b"
CUR_DIR="$WD_S1B"
start_watch "$WD_S1B" fail 2 124
wait_status "$WD_S1B" 40 || fail "no status.json within 40s"
sleep 4
stop_watch
st=$(state_of "$WD_S1B")
[ "$st" = "normal" ] || fail "expected normal, got '$st'"
degraded_of "$WD_S1B" | grep -q 'pub-only-loss' || \
    fail "degraded missing pub-only-loss: $(degraded_of "$WD_S1B")"
[ "$(event_traces "$WD_S1B")" = "no" ] || \
    fail "healthy HTTP plus a DNS-only failure created an event"
finish "DNS-only failure did not escalate while HTTP remained healthy"

begin "real break (pub + HTTP + DNS all failing) triggers suspect/outage"
WD_S2="$WORK/watch.s2"
CUR_DIR="$WD_S2"
start_watch "$WD_S2" fail 0 1
wait_status "$WD_S2" 40 || fail "no status.json within 40s"
wait_path "$WD_S2/spool/snapshots/l2_001.txt" 40 || fail "event start produced no LAN-side snapshot"
cat > "$WD_S2/netdev" <<'EOF'
Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
  br-lan: 1120 13 0 0 0 0 0 5 2300 23 0 0 0 0 0 0
    eth1: 5100 53 0 0 0 0 0 0 6100 63 0 0 0 0 0 0
EOF
printf '00000009 00000001 00000002 00000000 00000000 00000000 00000000 00000000 00000000 00000000 00000000 00000000 00000000\n' \
    > "$WD_S2/softnet"
printf '0000001e 00000002 00000000 00000000 00000000 00000000 00000000 00000000 00000000 00000000 00000000 00000000 00000000\n' \
    >> "$WD_S2/softnet"
wait_path "$WD_S2/spool/snapshots/l2_002.txt" 40 || fail "event's second heartbeat produced no LAN-side snapshot"
# The event is still active. A third heartbeat must not create a third scan.
sleep 2
l2_count=$(ls -1 "$WD_S2"/spool/snapshots/l2_*.txt 2>/dev/null | wc -l)
[ "$l2_count" -eq 2 ] || fail "event captured more than two LAN-side snapshots ($l2_count)"
stop_watch
st=$(state_of "$WD_S2")
[ "$st" = "suspect" ] || [ "$st" = "outage" ] || fail "expected suspect/outage, got '$st'"
[ "$(event_traces "$WD_S2")" = "yes" ] || fail "real break created no event"
S2_EVENT_DIR=$(closed_event_dir "$WD_S2") || fail "stopped outage was not preserved in overflow"
[ -f "$S2_EVENT_DIR/portal.tsv" ] || fail "real break did not create portal evidence"
grep -q '^-' "$S2_EVENT_DIR/activity.tsv" || \
    fail "event omitted its aggregate pre-event activity sample"
grep -q 'pre' "$S2_EVENT_DIR/activity.tsv" || \
    fail "event omitted the available pre-event aggregate sample"
grep -Eq '192\.0\.2\.|02:00:00|syntheticclient|br-lan|eth1' \
    "$S2_EVENT_DIR/activity.tsv" && \
    fail "aggregate activity evidence retained a device or interface identity"
grep -q '192.0.2.10' "$S2_EVENT_DIR/activity-devices.tsv" || \
    fail "event omitted the observed LAN device address"
grep -q '02:11:22:33:44:55' "$S2_EVENT_DIR/activity-devices.tsv" || \
    fail "event omitted the observed LAN device MAC address"
grep -q 'syntheticclient' "$S2_EVENT_DIR/activity-devices.tsv" || \
    fail "event omitted the observed DHCP hostname"
[ "$(wc -l < "$WD_S2/capture.calls" 2>/dev/null)" = 1 ] || fail "event did not capture exactly once after portal completion"
grep -q 'eth1.*192.0.2.10.*192.0.2.1 192.0.2.2 192.0.2.3 203.0.113.53' "$WD_S2/capture.calls" || fail "capture lacks WAN identity or upstream/public target set"
grep -q 'unavailable' "$S2_EVENT_DIR/portal.tsv" 2>/dev/null || \
    fail "no-curl portal evidence must say unavailable"
awk -F '\t' '$1 == "meta" && $2 == "l2-snapshot" && $3 == 1 { found=1 }
    END { exit !found }' "$S2_EVENT_DIR/snapshots/l2_001.txt" 2>/dev/null || \
    fail "first LAN-side snapshot lacks bounded metadata"
awk -F '\t' '$1 == "net" && $2 == "br-lan" && $3 == 1000 && $4 == 10 { found=1 }
    END { exit !found }' "$S2_EVENT_DIR/snapshots/l2_001.txt" 2>/dev/null || \
    fail "first LAN-side snapshot lacks interface counters"
awk -F '\t' '$1 == "arp" && $2 == "br-lan" && $3 == "0x2" && $4 == 2 { found=1 }
    END { exit !found }' "$S2_EVENT_DIR/snapshots/l2_001.txt" 2>/dev/null || \
    fail "ARP evidence was not aggregated without addresses"
awk -F '\t' '$1 == "fdb" && $2 == "unavailable" { found=1 }
    END { exit !found }' "$S2_EVENT_DIR/snapshots/l2_001.txt" 2>/dev/null || \
    fail "missing bridge command did not degrade cleanly"
awk -F '\t' '$1 == "wifi" && $2 == "-" && $3 == "no-wireless" { found=1 }
    END { exit !found }' "$S2_EVENT_DIR/snapshots/l2_001.txt" 2>/dev/null || \
    fail "missing wireless devices did not degrade cleanly"
awk -F '\t' '$1 == "delta" && $2 == "net" && $3 == "br-lan" &&
    $4 == "RX_bytes" && $5 == 120 { found=1 } END { exit !found }' \
    "$S2_EVENT_DIR/snapshots/l2_002.txt" 2>/dev/null || \
    fail "second LAN-side snapshot did not compute the interface delta"
awk -F '\t' '$1 == "delta" && $2 == "softnet" && $3 == 0 &&
    $4 == "dropped" && $5 == 1 { found=1 } END { exit !found }' \
    "$S2_EVENT_DIR/snapshots/l2_002.txt" 2>/dev/null || \
    fail "second LAN-side snapshot did not compute the softnet delta"
awk -F '\t' '$1 == "delta" && $2 == "softnet" && $3 == 1 &&
    $4 == "processed" && $5 == 20 { found=1 } END { exit !found }' \
    "$S2_EVENT_DIR/snapshots/l2_002.txt" 2>/dev/null || \
    fail "softnet hexadecimal counters were not decoded"
grep -qF 'aa:bb:cc' "$S2_EVENT_DIR/snapshots/l2_001.txt" 2>/dev/null && \
    fail "LAN-side evidence retained raw MAC addresses"
grep -qF '192.0.2.10' "$S2_EVENT_DIR/snapshots/l2_001.txt" 2>/dev/null && \
    fail "LAN-side evidence retained a raw IP address"
[ "$(wc -c < "$S2_EVENT_DIR/snapshots/l2_001.txt" 2>/dev/null || echo 999999)" -lt 16384 ] || \
    fail "LAN-side snapshot exceeded its bounded size"
finish "real break escalated to an event"

begin "TERM closes an active event as interrupted without losing evidence"
WD_INTERRUPT="$WORK/watch.interrupted"
CUR_DIR="$WD_INTERRUPT"
WATCH_TAIL_SECONDS=60
start_watch "$WD_INTERRUPT" fail 0 1
WATCH_TAIL_SECONDS=
wait_status "$WD_INTERRUPT" 40 || { stop_watch; fail "no status.json for interrupted-event fixture"; }
wait_state "$WD_INTERRUPT" outage 40 || \
    { stop_watch; fail "interrupted-event fixture did not reach outage"; }
wait_path "$WD_INTERRUPT/spool/snapshots/l2_002.txt" 40 || \
    { stop_watch; fail "interrupted-event fixture has no second LAN snapshot"; }
printf 'ok\n' > "$WD_INTERRUPT/ping.state"
write_results "$WD_INTERRUPT" 2 0 2 1
wait_state "$WD_INTERRUPT" recovering 40 || \
    { stop_watch; fail "interrupted-event fixture did not reach its recovery tail"; }
cp -R "$WD_INTERRUPT/spool" "$WORK/interrupted-before"
stop_watch
INTERRUPTED_EVENT_DIR=$(closed_event_dir "$WD_INTERRUPT") || \
    fail "TERM moved no active event into overflow"
grep -q '^end_state=interrupted$' "$INTERRUPTED_EVENT_DIR/event.meta" || \
    fail "TERM-closed event did not record end_state=interrupted"
[ "$(grep -c '^end_state=' "$INTERRUPTED_EVENT_DIR/event.meta")" = 1 ] || \
    fail "TERM-closed event recorded more than one end state"
[ "$(grep -c '^closed_utc=' "$INTERRUPTED_EVENT_DIR/event.meta")" = 1 ] || \
    fail "TERM-closed event recorded more than one closure"
[ -s "$INTERRUPTED_EVENT_DIR/during.tsv" ] || \
    fail "interrupted event lost during samples"
[ -s "$INTERRUPTED_EVENT_DIR/recover.tsv" ] || \
    fail "interrupted event lost recovery samples"
[ -s "$INTERRUPTED_EVENT_DIR/portal.tsv" ] || \
    fail "interrupted event lost portal evidence"
[ -s "$INTERRUPTED_EVENT_DIR/upstream.tsv" ] || \
    fail "interrupted event lost upstream evidence"
[ -s "$INTERRUPTED_EVENT_DIR/snapshots/l2_001.txt" ] || \
    fail "interrupted event lost its first LAN snapshot"
[ -s "$INTERRUPTED_EVENT_DIR/snapshots/l2_002.txt" ] || \
    fail "interrupted event lost its second LAN snapshot"
for interrupted_evidence in during.tsv recover.tsv portal.tsv upstream.tsv; do
    interrupted_bytes=$(wc -c < "$WORK/interrupted-before/$interrupted_evidence")
    head -c "$interrupted_bytes" "$INTERRUPTED_EVENT_DIR/$interrupted_evidence" \
        > "$WORK/interrupted-prefix.tsv"
    cmp "$WORK/interrupted-before/$interrupted_evidence" "$WORK/interrupted-prefix.tsv" || \
        fail "TERM shutdown changed existing $interrupted_evidence"
done
for interrupted_snapshot in l2_001.txt l2_002.txt; do
    cmp "$WORK/interrupted-before/snapshots/$interrupted_snapshot" \
        "$INTERRUPTED_EVENT_DIR/snapshots/$interrupted_snapshot" || \
        fail "TERM shutdown changed existing $interrupted_snapshot"
done
WATCH_EXPORT_LUA="${DEVMON_TEST_LUA:-lua5.1}"
if command -v "$WATCH_EXPORT_LUA" >/dev/null 2>&1; then
    "$WATCH_EXPORT_LUA" "$ROOT/../ipk/data/usr/lib/lua/devmon/diagnostics.lua" \
        export-event "$INTERRUPTED_EVENT_DIR" 262144 > "$WD_INTERRUPT/export.json" || \
        fail "interrupted overflow event could not be exported"
    "$JSON_PYTHON" - "$WD_INTERRUPT/export.json" <<'PY' || fail "interrupted event export lost its evidence or end state"
import json, sys
event = json.load(open(sys.argv[1]))
assert event["meta"]["end_state"] == "interrupted", event["meta"]
assert event["during"], event
assert event["recover"], event
assert event["portal"], event
assert event["upstream"], event
assert len(event["snapshots"]) >= 2, event
PY
else
    echo "  SKIP: interrupted event Lua export ($WATCH_EXPORT_LUA missing)"
fi
finish "TERM preserves active event evidence with an interrupted end state"

begin "restart persists an unclosed event before replacing the spool"
WD_RESTART="$WORK/watch.restart"
CUR_DIR="$WD_RESTART"
rm -rf "$WD_RESTART" "$WORK/evidence"
mkdir -p "$WD_RESTART/spool/snapshots" "$WD_RESTART/overflow"
cat > "$WD_RESTART/spool/event.meta" <<'EOF'
id=E20261221T000000-001
started_utc=2026-12-21T00:00:00Z
started_mono=1000.00
layers=pub+wan
probe_interval=1
confirm_fail=1
recover_ok=1
tail_seconds=0
EOF
printf '1000.00\t1797801600\t0\t-\t0\t3\n' > "$WD_RESTART/spool/during.tsv"
printf '1001.00\t1797801601\t1\t192.0.2.10\t3\t3\n' > "$WD_RESTART/spool/recover.tsv"
printf 'portal\tstart\t0\t-1\t0\tunavailable\tno-curl\t-\n' > "$WD_RESTART/spool/portal.tsv"
printf 'start\t192.0.2.1\t0\tok\t1\t3\n' > "$WD_RESTART/spool/upstream.tsv"
printf 'snapshot-before-restart\n' > "$WD_RESTART/spool/snapshots/l2_001.txt"
cp -R "$WD_RESTART/spool" "$WORK/restart-before"
WATCH_PRESERVE_DIR=1
start_watch "$WD_RESTART" ok 2 0
wait_status "$WD_RESTART" 40 || { stop_watch; fail "no status.json for restart-recovery fixture"; }
wait_path "$WD_RESTART/overflow/E20261221T000000-001/event.meta" 40 || \
    { stop_watch; fail "restart did not persist the unclosed event"; }
grep -q '^end_state=interrupted$' \
    "$WD_RESTART/overflow/E20261221T000000-001/event.meta" || \
    fail "restart recovery did not mark the event interrupted"
for restart_evidence in during.tsv recover.tsv portal.tsv upstream.tsv snapshots/l2_001.txt; do
    cmp "$WORK/restart-before/$restart_evidence" \
        "$WD_RESTART/overflow/E20261221T000000-001/$restart_evidence" || \
        fail "restart recovery changed recorded $restart_evidence"
done
stop_watch
WATCH_PRESERVE_DIR=
finish "restart closes an unclosed event before initializing a new spool"

begin "failed restart persistence retains the spool for a successful retry"
WD_RETRY="$WORK/watch.restart-retry"
CUR_DIR="$WD_RETRY"
rm -rf "$WD_RETRY" "$WORK/evidence"
mkdir -p "$WD_RETRY/overflow"
cp -R "$WORK/restart-before" "$WD_RETRY/spool"
printf 'occupied\n' > "$WD_RETRY/overflow/E20261221T000000-001"
WATCH_PRESERVE_DIR=1
start_watch "$WD_RETRY" ok 2 0
RETRY_WAIT=0
RETRY_RUNNING=1
while [ "$RETRY_WAIT" -lt 40 ]; do
    if ! kill -0 "$WATCH_PID" 2>/dev/null; then
        RETRY_RUNNING=0
        break
    fi
    if [ -r "/proc/$WATCH_PID/stat" ]; then
        read -r RETRY_STAT < "/proc/$WATCH_PID/stat"
        RETRY_STAT=${RETRY_STAT##*) }
        case "$RETRY_STAT" in Z\ *) RETRY_RUNNING=0; break ;; esac
    fi
    sleep 1
    RETRY_WAIT=$((RETRY_WAIT + 1))
done
if [ "$RETRY_RUNNING" = 1 ]; then
    fail "failed restart persistence did not exit within 40s"
    stop_watch
fi
wait "$WATCH_PID" 2>/dev/null
RETRY_EXIT=$?
[ "$RETRY_EXIT" = 1 ] || fail "failed restart persistence exited with $RETRY_EXIT"
grep -q '^end_state=interrupted$' "$WD_RETRY/spool/event.meta" || \
    fail "failed restart persistence omitted its interrupted end state"
cmp "$WORK/restart-before/during.tsv" "$WD_RETRY/spool/during.tsv" || \
    fail "failed restart persistence replaced the recorded window"
[ ! -e "$WD_RETRY/status.json" ] || fail "failed persistence started a new watcher window"
rm -f "$WD_RETRY/overflow/E20261221T000000-001"
start_watch "$WD_RETRY" ok 2 0
wait_status "$WD_RETRY" 40 || { stop_watch; fail "retry did not start after preserving the event"; }
stop_watch
[ "$(grep -c '^end_state=' "$WD_RETRY/overflow/E20261221T000000-001/event.meta")" = 1 ] || \
    fail "retry recorded a duplicate end state"
[ "$(grep -c '^closed_utc=' "$WD_RETRY/overflow/E20261221T000000-001/event.meta")" = 1 ] || \
    fail "retry recorded a duplicate closure"
cmp "$WORK/restart-before/during.tsv" "$WD_RETRY/overflow/E20261221T000000-001/during.tsv" || \
    fail "retry changed the recorded window"
WATCH_PRESERVE_DIR=
finish "failed restart persistence is explicit and retryable"

begin "restart leaves an already exported event closed once"
WD_CLOSED_RESTART="$WORK/watch.closed-restart"
CUR_DIR="$WD_CLOSED_RESTART"
rm -rf "$WD_CLOSED_RESTART" "$WORK/evidence"
mkdir -p "$WD_CLOSED_RESTART/spool" "$WORK/evidence"
cat > "$WD_CLOSED_RESTART/spool/event.meta" <<'EOF'
id=E20261221T000000-002
started_utc=2026-12-21T00:00:00Z
started_mono=1000.00
layers=pub
closed_utc=2026-12-21T00:01:00Z
end_state=recovered
marks=
EOF
printf '{"meta":{"id":"E20261221T000000-002","end_state":"recovered"}}\n' \
    > "$WORK/evidence/E20261221T000000-002.json"
cp "$WORK/evidence/E20261221T000000-002.json" "$WORK/closed-restart-before.json"
WATCH_PRESERVE_DIR=1
start_watch "$WD_CLOSED_RESTART" ok 2 0
wait_status "$WD_CLOSED_RESTART" 40 || { stop_watch; fail "no status.json for already-closed restart fixture"; }
grep -q '"event":null' "$WD_CLOSED_RESTART/status.json" || \
    fail "restart reopened an already exported event"
stop_watch
cmp "$WORK/closed-restart-before.json" "$WORK/evidence/E20261221T000000-002.json" || \
    fail "restart replaced an already exported event"
[ "$(grep -c '^end_state=' "$WD_CLOSED_RESTART/spool/event.meta")" = 1 ] || \
    fail "restart closed an already exported event again"
[ ! -e "$WD_CLOSED_RESTART/overflow/E20261221T000000-002" ] || \
    fail "restart duplicated an already exported event in overflow"
WATCH_PRESERVE_DIR=
finish "restart preserves an already exported event without duplicate closure"

begin "LAN-side parsers aggregate bridge and Wi-Fi counters without identifiers"
WD_S2B="$WORK/watch.s2b"
CUR_DIR="$WD_S2B"
cat > "$BIN/bridge-l2" <<'STUB'
#!/bin/sh
cat <<'EOF'
02:00:00:10:00:20 dev lan1 vlan 1 master br-lan state reachable
02:00:00:10:00:21 dev lan1 vlan 1 master br-lan state reachable
02:00:00:10:00:22 dev lan2 vlan 1 self state permanent
EOF
STUB
cat > "$BIN/iw-l2" <<'STUB'
#!/bin/sh
cat <<'EOF'
Station 02:00:00:10:00:23 (on rai0)
	inactive time:	5 ms
	signal:  	-50 dBm
	signal avg:	-48 dBm
	rx bytes:	100
	tx bytes:	200
	tx retries:	4
	tx failed:	1
Station 02:00:00:10:00:24 (on rai0)
	inactive time:	12 ms
	signal:  	-40 dBm
	signal avg:	-38 dBm
	rx bytes:	200
	tx bytes:	200
	tx retries:	3
	tx failed:	0
EOF
STUB
chmod +x "$BIN/bridge-l2" "$BIN/iw-l2"
mkdir -p "$WORK/l2-wireless/rai0/wireless"
start_watch "$WD_S2B" fail 0 1 "$BIN/uci" 0 \
    "$BIN/bridge-l2" "$BIN/iw-l2" "$WORK/l2-wireless"
wait_status "$WD_S2B" 40 || fail "no status.json for parser fixture"
wait_path "$WD_S2B/spool/snapshots/l2_001.txt" 40 || \
    fail "parser fixture produced no LAN-side snapshot"
stop_watch
L2_EVENT_DIR=$(closed_event_dir "$WD_S2B") || fail "stopped parser fixture was not preserved in overflow"
L2_FIX="$L2_EVENT_DIR/snapshots/l2_001.txt"
awk -F '\t' '$1 == "fdb" && $2 == "master" && $3 == "lan1" &&
    $4 == "reachable" && $5 == 2 { found=1 } END { exit !found }' "$L2_FIX" || \
    fail "bridge FDB parser did not aggregate by scope/port/state"
awk -F '\t' '$1 == "fdb" && $2 == "self" && $3 == "lan2" &&
    $4 == "permanent" && $5 == 1 { found=1 } END { exit !found }' "$L2_FIX" || \
    fail "bridge self-entry parser lost its state count"
awk -F '\t' '$1 == "wifi" && $2 == "rai0" && $3 == 2 &&
    $4 == 7 && $5 == 1 && $6 == 300 && $7 == 400 &&
    $8 == -45 && $9 == -50 && $10 == 12 && NF == 11 &&
    $11 == "complete" { found=1 }
    END { exit !found }' "$L2_FIX" || \
    fail "Wi-Fi station parser did not aggregate counters"
[ "$(awk -F '\t' '$1 == "wifistation" && NF == 5 {n++} END{print n+0}' "$L2_FIX")" = 2 ] || \
    fail "Wi-Fi snapshot did not preserve per-station counters"
grep -qF '02:00:00:10:00:23' "$L2_FIX" 2>/dev/null || \
    fail "Wi-Fi snapshot did not preserve the first station MAC"
grep -qF '02:00:00:10:00:24' "$L2_FIX" 2>/dev/null || \
    fail "Wi-Fi snapshot did not preserve the second station MAC"
finish "bridge and Wi-Fi evidence preserves station identity"

begin "Wi-Fi set changes are not mistaken for counter increments"
DELTA_FN="$WORK/network-snapshot-delta.sh"
sed -n '/^network_snapshot_delta()/,/^}/p' "$WATCH" > "$DELTA_FN"
[ -s "$DELTA_FN" ] || fail "could not extract network_snapshot_delta"
. "$DELTA_FN"
cat > "$WORK/l2-old.txt" <<'EOF'
wifi	rai0	2	10	1	1000	2000	-50	-60	5	complete
wifistation	rai0	02:11:22:33:44:55	5	-50
wifistation	rai0	02:11:22:33:44:56	10	-60
EOF
cat > "$WORK/l2-same.txt" <<'EOF'
wifi	rai0	2	11	1	1200	2300	-49	-58	5	complete
wifistation	rai0	02:11:22:33:44:55	8	-49
wifistation	rai0	02:11:22:33:44:56	15	-58
EOF
cat > "$WORK/l2-changed.txt" <<'EOF'
wifi	rai0	2	20	2	2500	3000	-45	-55	2	complete
wifistation	rai0	02:11:22:33:44:56	20	-55
wifistation	rai0	02:11:22:33:44:57	2	-45
EOF
cat > "$WORK/l2-unavailable.txt" <<'EOF'
wifi	rai0	unavailable
EOF
same_delta=$(network_snapshot_delta "$WORK/l2-old.txt" "$WORK/l2-same.txt")
printf '%s\n' "$same_delta" | grep -q '^delta	wifi	rai0	tx_retries	1$' || \
    fail "same station set did not preserve aggregate retry delta"
printf '%s\n' "$same_delta" | grep -q '^station-delta	rai0	02:11:22:33:44:55	inactive	3$' || \
    fail "same station set did not preserve per-station inactive delta"
unreadable_delta=$(network_snapshot_delta "$WORK/l2-old.txt" "$WORK/l2-unavailable.txt")
printf '%s\n' "$unreadable_delta" | grep -q 'station-leave' && \
    fail "an unreadable station list was treated as an empty set"
changed_delta=$(network_snapshot_delta "$WORK/l2-old.txt" "$WORK/l2-changed.txt")
printf '%s\n' "$changed_delta" | grep -q '^wifi-set	rai0	2	2$' || \
    fail "station-set change was not labelled"
printf '%s\n' "$changed_delta" | grep -q '^station-join	rai0	02:11:22:33:44:57$' || \
    fail "station join was not reported"
printf '%s\n' "$changed_delta" | grep -q '^station-leave	rai0	02:11:22:33:44:55$' || \
    fail "station leave was not reported"
printf '%s\n' "$changed_delta" | grep -q '^delta	wifi	' && \
    fail "station-set change produced a misleading aggregate delta"
printf '%s\n' "$changed_delta" | grep -q '^station-delta	rai0	02:11:22:33:44:56	' && \
    fail "station-set change produced a per-station delta"
finish "Wi-Fi counter deltas stay scoped to an unchanged station set"

begin "production Wi-Fi snapshots detect equal-count station replacement"
WD_S2B_REPLACE="$WORK/watch.s2b-replace"
CUR_DIR="$WD_S2B_REPLACE"
cat > "$BIN/iw-l2-replace" <<'STUB'
#!/bin/sh
state=$(cat "$DEVMON_TEST_IW_STATE_FILE" 2>/dev/null)
case "$state" in
    initial)
        cat <<'EOF'
Station 02:11:22:33:44:55 (on rai0)
	inactive time:	5 ms
	signal:  	-50 dBm
	rx bytes:	1000
	tx bytes:	1000
	tx retries:	10
	tx failed:	1
Station 02:11:22:33:44:56 (on rai0)
	inactive time:	10 ms
	signal:  	-60 dBm
	rx bytes:	0
	tx bytes:	1000
	tx retries:	0
	tx failed:	0
EOF
        ;;
    replacement)
        cat <<'EOF'
Station 02:11:22:33:44:56 (on rai0)
	inactive time:	20 ms
	signal:  	-55 dBm
	rx bytes:	1500
	tx bytes:	1500
	tx retries:	20
	tx failed:	2
Station 02:11:22:33:44:57 (on rai0)
	inactive time:	2 ms
	signal:  	-45 dBm
	rx bytes:	1000
	tx bytes:	0
	tx retries:	0
	tx failed:	0
EOF
        ;;
    *) exit 1 ;;
esac
STUB
chmod +x "$BIN/iw-l2-replace"
mkdir -p "$WORK/l2-replace-wireless/rai0/wireless"
printf 'initial\n' > "$WORK/l2-replace-state"
WATCH_IW_STATE_FILE="$WORK/l2-replace-state"
start_watch "$WD_S2B_REPLACE" fail 0 1 "$BIN/uci" 0 \
    "$BIN/no-bridge" "$BIN/iw-l2-replace" "$WORK/l2-replace-wireless"
wait_status "$WD_S2B_REPLACE" 40 || \
    { stop_watch; WATCH_IW_STATE_FILE=; fail "no status.json for Wi-Fi replacement fixture"; }
wait_path "$WD_S2B_REPLACE/spool/snapshots/l2_001.txt" 40 || \
    { stop_watch; WATCH_IW_STATE_FILE=; fail "first production Wi-Fi snapshot is missing"; }
printf 'replacement\n' > "$WORK/l2-replace-state"
wait_path "$WD_S2B_REPLACE/spool/snapshots/l2_002.txt" 40 || \
    { stop_watch; WATCH_IW_STATE_FILE=; fail "second production Wi-Fi snapshot is missing"; }
stop_watch
WATCH_IW_STATE_FILE=
L2_REPLACE_EVENT_DIR=$(closed_event_dir "$WD_S2B_REPLACE") || \
    fail "production Wi-Fi replacement event was not preserved"
L2_REPLACE="$L2_REPLACE_EVENT_DIR/snapshots/l2_002.txt"
awk -F '\t' '$1 == "wifi" && $2 == "rai0" && $3 == 2 && $4 == 20 &&
    $5 == 2 && $6 == 2500 && $7 == 1500 && $11 == "complete" { found=1 }
    END { exit !found }' "$L2_REPLACE" || \
    fail "production snapshot parser did not collect replacement station totals"
grep -q '^wifi-set	rai0	2	2$' "$L2_REPLACE" || \
    fail "equal-count station replacement was not labelled"
grep -q '^station-join	rai0	02:11:22:33:44:57$' "$L2_REPLACE" || \
    fail "replacement station was not reported as a join"
grep -q '^station-leave	rai0	02:11:22:33:44:55$' "$L2_REPLACE" || \
    fail "replaced station was not reported as a leave"
grep -q '^delta	wifi	' "$L2_REPLACE" && \
    fail "station replacement produced a misleading aggregate counter delta"
grep -q '^station-delta	rai0	02:11:22:33:44:56	' "$L2_REPLACE" && \
    fail "station replacement produced a per-station delta across changed sets"
finish "production Wi-Fi snapshots detect equal-count station replacement"

begin "phy80211 and brctl-only firmware still yield Wi-Fi and FDB evidence"
WD_S2C="$WORK/watch.s2c"
CUR_DIR="$WD_S2C"
cat > "$BIN/brctl-l2" <<'STUB'
#!/bin/sh
cat <<'EOF'
port no	mac addr		is local?	ageing timer
  2	02:00:00:10:00:1f	no		   0.97
  3	02:00:00:10:00:41	no		   9.50
  1	01:02:03:04:05:42	yes		   0.00
EOF
STUB
cat > "$BIN/iw-l2b" <<'STUB'
#!/bin/sh
cat <<'EOF'
Station 02:00:00:10:00:25 (on phy1-ap0)
	inactive time:	300 ms
	signal:  	-61 dBm
	rx bytes:	900
	tx bytes:	1200
	tx retries:	2
	tx failed:	0
EOF
STUB
chmod +x "$BIN/brctl-l2" "$BIN/iw-l2b"
mkdir -p "$WORK/l2-phy/phy1-ap0"
: > "$WORK/l2-phy/phy1-ap0/phy80211"
start_watch "$WD_S2C" fail 0 1 "$BIN/uci" 0 \
    "$BIN/no-bridge" "$BIN/iw-l2b" "$WORK/l2-phy" "$BIN/brctl-l2"
wait_status "$WD_S2C" 40 || fail "no status.json for phy80211 fixture"
wait_path "$WD_S2C/spool/snapshots/l2_001.txt" 40 || \
    fail "phy80211 fixture produced no LAN-side snapshot"
stop_watch
L2_PHY_EVENT_DIR=$(closed_event_dir "$WD_S2C") || fail "stopped phy80211 fixture was not preserved in overflow"
L2_PHY="$L2_PHY_EVENT_DIR/snapshots/l2_001.txt"
awk -F '\t' '$1 == "wifi" && $2 == "phy1-ap0" && $3 == 1 &&
    $4 == 2 && $5 == 0 && $6 == 900 && $7 == 1200 &&
    $11 == "complete" { found=1 }
    END { exit !found }' "$L2_PHY" 2>/dev/null || \
    fail "phy80211 symlink was not recognised as a wireless interface"
awk -F '\t' '$1 == "fdb" && $2 == "brctl" && $3 == "port2" &&
    $4 == "dynamic" && $5 == 1 { found=1 } END { exit !found }' "$L2_PHY" 2>/dev/null || \
    fail "brctl fallback did not aggregate FDB entries by port"
awk -F '\t' '$1 == "fdb" && $2 == "brctl" && $3 == "port2" &&
    $4 == "fresh" && $5 == 1 { found=1 } END { exit !found }' "$L2_PHY" 2>/dev/null || \
    fail "brctl fallback did not count freshly learned entries"
grep -qF '16:d5:93' "$L2_PHY" 2>/dev/null && \
    fail "brctl fallback retained a raw MAC address"
finish "phy80211 and brctl-only firmware produce usable, private evidence"

begin "recovery returns to normal after healthy rounds"
# One watch process: break first, then flip ping to ok and let it recover.
WD_S3="$WORK/watch.s3"
CUR_DIR="$WD_S3"
start_watch "$WD_S3" fail 0 1
wait_status "$WD_S3" 40 || fail "no status.json within 40s"
sleep 3
printf 'ok\n' > "$WD_S3/ping.state"
wait_state "$WD_S3" normal 40 || fail "did not return to normal within 40s (got '$(state_of "$WD_S3")')"
stop_watch
st=$(state_of "$WD_S3")
[ "$st" = "normal" ] || fail "expected normal after recovery, got '$st'"
degraded_of "$WD_S3" | grep -q 'pub-only-loss' && fail "pub-only-loss must not appear for a real break"
S3_EVENT_DIR=$(closed_event_dir "$WD_S3") || fail "recovered event was not preserved in overflow"
S3_RECOVER="$S3_EVENT_DIR/recover.tsv"
[ -s "$S3_RECOVER" ] || fail "recovered event is missing its closing recover tick"
S3_RECOVER_COUNT=$(assert_event_rows_ordered_once "$S3_RECOVER") || \
    fail "recovered event rows are unordered, duplicated, or invalid"
[ "$S3_RECOVER_COUNT" -eq 2 ] || \
    fail "expected recovery transition and closing rows once each, got $S3_RECOVER_COUNT"
S3_RECOVER_FINAL=$(tail -n 1 "$S3_RECOVER" | cut -f1)
S3_RECOVER_BEFORE=$(tail -n 2 "$S3_RECOVER" | head -n1 | cut -f1)
awk -v before="$S3_RECOVER_BEFORE" -v final="$S3_RECOVER_FINAL" \
    'BEGIN { exit !(final + 0 > before + 0) }' || \
    fail "recovered closing tick monotonic time did not advance"
S3_PHASE_HISTORY="$S3_EVENT_DIR/activity-phases.tsv"
[ -s "$S3_PHASE_HISTORY" ] || fail "recovered event omitted phase boundary history"
S3_PHASE_COUNT=$(wc -l < "$S3_PHASE_HISTORY")
[ "$S3_PHASE_COUNT" -ge 2 ] || fail "recovery boundary was not persisted"
awk -F '\t' '
    NR == 1 && $2 != "during" { bad = 1 }
    NR == 2 && $2 != "recovering" { bad = 1 }
    NR > 2 && $2 != "during" && $2 != "recovering" { exit 1 }
    END { if (NR < 2 || bad) exit 1 }
' "$S3_PHASE_HISTORY" || fail "phase history contains invalid transition rows"
grep -q '^end_state=recovered$' "$S3_EVENT_DIR/event.meta" || \
    fail "event closing tick changed the recovered end state"
finish "recovery path works"

begin "memory-pressure label clears when memory recovers"
WD_S4="$WORK/watch.s4"
CUR_DIR="$WD_S4"
MEMINFO="$WD_S4/meminfo"
rm -rf "$WD_S4" "$WORK/evidence"
mkdir -p "$WD_S4"
printf 'MemAvailable:        2048 kB\n' > "$MEMINFO"
seed_results "$WD_S4" 2 0
env DEVMON_WATCH_DIR="$WD_S4" DEVMON_MEMINFO="$MEMINFO" \
    DEVMON_UCI_CMD="$BIN/uci" DEVMON_UBUS_CMD="$BIN/ubus" \
    DEVMON_IP_CMD="$BIN/ip" DEVMON_PING_CMD="$BIN/ping" \
    DEVMON_NSLOOKUP_CMD="$BIN/no-nslookup" \
    DEVMON_CURL_CMD="$BIN/no-curl" \
    DEVMON_LUA_BIN="$BIN/no-lua" \
    DEVMON_LOGREAD_CMD="$BIN/no-logread" \
    DEVMON_TEST_EVDIR="$WORK/evidence" \
    DEVMON_WATCH_SWEEP=0 \
    PING_MODE="ok" \
    sh "$WATCH" >/dev/null 2>&1 &
WATCH_PID=$!
wait_status "$WD_S4" 40 || { stop_watch; fail "no status.json within 40s"; }
sleep 2
degraded_of "$WD_S4" | grep -q 'memory-pressure' || { stop_watch; fail "low memory did not add memory-pressure: $(degraded_of "$WD_S4")"; }
printf 'MemAvailable:       16384 kB\n' > "$MEMINFO"
waited=0
while [ "$waited" -lt 60 ]; do
    degraded_of "$WD_S4" | grep -q 'memory-pressure' || break
    sleep 1
    waited=$((waited + 1))
done
stop_watch
degraded_of "$WD_S4" | grep -q 'memory-pressure' && fail "memory-pressure remained after recovery: $(degraded_of "$WD_S4")"
finish "memory-pressure tracks current availability"

begin "fractional ping RTT: rtt_max_ms stays integral, http seq advances"
# Two BusyBox printf "%d" traps lived here (both found in the target runtime, both
# invisible to CI because the old stub emitted an integral "time=40.0 ms"):
#   - pub_probe picked the peak with `awk print`, which preserves the string
#     "88.756", so "${pub_rtt_max_ms}" reached printf "%d" as a float ->
#     "sh: invalid number '88.756'" and the published peak became 0 (the UI
#     shows "峰 Xms" only when rtt_max_ms > 0, so the field never appeared).
#   - the http worker's publish_result passed six arguments to a seven-specifier
#     format (seq missing) -> "sh: invalid number ''" and http.result always
#     reported "seq":0.
WD_S5="$WORK/watch.s5"
CUR_DIR="$WD_S5"
WATCH_ERR_FILE="$WORK/watch.s5.err"
: > "$WATCH_ERR_FILE"
start_watch "$WD_S5" ok 2 0
wait_status "$WD_S5" 40 || { stop_watch; fail "no status.json within 40s"; }
sleep 4
stop_watch
max=$(grep -o '"rtt_max_ms":[0-9]*' "$WD_S5/status.json" 2>/dev/null | tail -n1 | cut -d: -f2)
avg=$(grep -o '"rtt_ms":[0-9]*' "$WD_S5/status.json" 2>/dev/null | tail -n1 | cut -d: -f2)
# max(41.382, 88.756, 29.619) -> 88 ; (41.4+88.756+29.619)/3 -> 53
[ "$max" = "88" ] || fail "rtt_max_ms expected 88, got '${max:-<empty>}'"
[ "$avg" = "53" ] || fail "rtt_ms expected 53, got '${avg:-<empty>}'"
# A float or empty %d argument is not just wrong data: BusyBox also writes an
# error line, so pin the noise down as well.
grep -q 'invalid number' "$WATCH_ERR_FILE" && \
    fail "watch stderr reports invalid number: $(grep -m1 'invalid number' "$WATCH_ERR_FILE")"
seq_n=$(sed -n 's/.*"seq":\([0-9][0-9]*\).*/\1/p' "$WD_S5/http.result" 2>/dev/null)
[ -n "$seq_n" ] || fail "http.result missing or has no seq: $(cat "$WD_S5/http.result" 2>/dev/null)"
[ "$seq_n" -ge 1 ] || fail "http.result seq must advance past 0, got '$seq_n'"
finish "fractional RTT and http seq handled"

begin "upstream evidence: one normal baseline, event rounds, no recovery blind spot"
WD_S6="$WORK/watch.s6"
CUR_DIR="$WD_S6"
WATCH_ERR_FILE="$WORK/watch.s6.err"
: > "$WATCH_ERR_FILE"
WD_S6_UPTIME="$WORK/watch.s6.uptime"
printf '1000.00 500.00\n' > "$WD_S6_UPTIME"
cat > "$BIN/watch-s6-date" <<'STUB'
#!/bin/sh
case "$1" in
    +%s)
        mono=$(cut -d' ' -f1 "$WATCH_TEST_UPTIME_FILE" 2>/dev/null || echo 0)
        mono=${mono%%.*}
        awk -v mono="$mono" 'BEGIN { printf "%d\n", 1700000000 + mono }'
        ;;
    *) exec date "$@" ;;
esac
STUB
chmod +x "$BIN/watch-s6-date"
WATCH_UPTIME_FILE="$WD_S6_UPTIME"
WATCH_CLOCK_DATE_CMD="$BIN/watch-s6-date"
WATCH_TEST_UPTIME_FILE="$WD_S6_UPTIME"
export WATCH_UPTIME_FILE WATCH_CLOCK_DATE_CMD WATCH_TEST_UPTIME_FILE
start_watch "$WD_S6" ok 2 0
wait_status "$WD_S6" 40 || { stop_watch; fail "no status.json within 40s"; }
sleep 2
waited=0
while [ "$waited" -lt 30 ]; do
    [ -f "$WD_S6/upstream.baseline.tsv" ] && break
    sleep 1
    waited=$((waited + 1))
done
[ -f "$WD_S6/upstream.baseline.tsv" ] || { stop_watch; fail "normal state produced no upstream baseline"; }
base_rows=$(awk -F '\t' 'NR > 1 && NF == 7 { n++ } END { print n + 0 }' \
    "$WD_S6/upstream.baseline.tsv" 2>/dev/null)
[ "$base_rows" -eq 3 ] || { stop_watch; fail "baseline expected 3 targets, got '$base_rows'"; }
grep -q 'baseline' "$WD_S6/upstream.baseline.tsv" || { stop_watch; fail "baseline stage missing"; }
baseline_metadata=$(sed -n '1p' "$WD_S6/upstream.baseline.tsv")
printf '%s\n' "$baseline_metadata" | awk -F '\t' \
    '$1 == "meta" && $2 == "" && $3 ~ /^[0-9]+$/ && $4 == 3 { ok=1 } END { exit !ok }' \
    || { stop_watch; fail "baseline metadata does not identify its monotonic sample and three expected targets"; }
baseline_target_rows=$(awk -F '\t' 'NR > 1 { print $3 }' \
    "$WD_S6/upstream.baseline.tsv" | sort | tr '\n' ' ')
[ "$baseline_target_rows" = "192.0.2.1 192.0.2.2 192.0.2.3 " ] || \
    fail "baseline target set is incomplete or unexpected: '$baseline_target_rows'"
status_waited=0
while [ "$status_waited" -lt 10 ]; do
    grep -q '"baseline":1}' "$WD_S6/status.json" 2>/dev/null && break
    sleep 1
    status_waited=$((status_waited + 1))
done
grep -q '"upstream":{"ok":0,"total":0,"state":"unknown","detail":"","elapsed_ms":0,"age":-1,"baseline":1}' \
    "$WD_S6/status.json" 2>/dev/null || \
    fail "baseline refresh leaked its probe result into watcher status"
[ "$(state_of "$WD_S6")" = "normal" ] || \
    fail "healthy baseline capture changed the watcher state"
# The RTT column must survive BusyBox printf: ping reports "time=3.2 ms", and
# handing that float to %d used to publish 0 in the target runtime while every local
# (gawk) run stayed green.
baseline_rtts=$(awk -F'\t' '$6 == "ok" && $7 + 0 > 0 { n++ } END { print n + 0 }' \
    "$WD_S6/upstream.baseline.tsv" 2>/dev/null)
baseline_ok_rows=$(awk -F '\t' 'NR > 1 && $6 == "ok" { n++ } END { print n + 0 }' \
    "$WD_S6/upstream.baseline.tsv" 2>/dev/null)
[ "${baseline_rtts:-0}" -eq "$baseline_ok_rows" ] || \
    fail "baseline RTT collapsed to 0 (rounded=$baseline_rtts)"
baseline_probes=$(grep -c '192.0.2.2' "$PING_LOG" 2>/dev/null || echo 0)
[ "$baseline_probes" -ge 1 ] || fail "baseline did not probe the fixed upstream target"
baseline_saved_mono=$(printf '%s\n' "$baseline_metadata" | awk -F '\t' '{ print $3 }')
baseline_row_ts=$(awk -F '\t' 'NR == 2 { print $1; exit }' \
    "$WD_S6/upstream.baseline.tsv")
baseline_epoch_delta=$((baseline_row_ts - 1700000000 - baseline_saved_mono))
[ "$baseline_epoch_delta" -ge -2 ] && [ "$baseline_epoch_delta" -le 0 ] || \
    fail "baseline wall clock did not follow the fake uptime within probe completion: delta $baseline_epoch_delta"
printf '1100.00 500.00\n' > "$WD_S6_UPTIME"
refresh_result_mono "$WD_S6"
sleep 3
after_baseline=$(grep -c '192.0.2.2' "$PING_LOG" 2>/dev/null || echo 0)
[ "$after_baseline" -eq "$baseline_probes" ] || \
    fail "normal steady state repeated the upstream baseline ($baseline_probes -> $after_baseline)"
# A real break requires HTTP/DNS failing too; pub-only loss stays normal.
# Replace the worker results and flip ping, since these workers are disabled.
stale_event_mono=$((baseline_saved_mono + 301))
printf '%s.00 500.00\n' "$stale_event_mono" > "$WD_S6_UPTIME"
refresh_result_mono "$WD_S6"
stale_epoch=$("$WATCH_CLOCK_DATE_CMD" +%s)
cat > "$WD_S6/http.result" <<EOF
{"ts":$stale_epoch,"mono":$stale_event_mono,"elapsed_ms":10,"ok":0,"total":2,"codes":"000.28,000.28","seq":2}
EOF
cat > "$WD_S6/dns.result" <<EOF
{"ts":$stale_epoch,"mono":$stale_event_mono,"elapsed_ms":10,"local_rc":0,"upstream_rc":1,"seq":2}
EOF
cat > "$WD_S6/ip.result" <<EOF
{"ts":$stale_epoch,"mono":$stale_event_mono,"elapsed_ms":10,"ok":0,"total":2,"codes":"000.28,000.28","seq":2}
EOF
printf 'fail\n' > "$WD_S6/ping.state"
# Wait for the confirmed outage, not just suspect: a suspect window can close
# as a false alarm before the recovering stage (and its probe) ever runs.
wait_state "$WD_S6" outage 40 || fail "did not reach confirmed outage within 40s (got '$(state_of "$WD_S6")')"
waited=0
while [ "$waited" -lt 30 ]; do
    if [ -s "$WD_S6/spool/upstream.tsv" ]; then break; fi
    for ov in "$WD_S6"/overflow/*; do
        if [ -s "$ov/upstream.tsv" ]; then
            UPSTREAM_TSV="$ov/upstream.tsv"
            break 2
        fi
    done
    sleep 1
    waited=$((waited + 1))
done
if [ -z "${UPSTREAM_TSV:-}" ] || [ ! -s "$UPSTREAM_TSV" ]; then
    UPSTREAM_TSV="$WD_S6/spool/upstream.tsv"
fi
if [ ! -s "$UPSTREAM_TSV" ]; then
    UPSTREAM_TSV=$(ls -1 "$WD_S6"/overflow/*/upstream.tsv 2>/dev/null | head -n1)
fi
[ -n "$UPSTREAM_TSV" ] && [ -s "$UPSTREAM_TSV" ] || fail "event produced no upstream rows"
baseline_event_rows=$(awk -F '\t' '$2 == "baseline" { n++ } END { print n + 0 }' \
    "$UPSTREAM_TSV" 2>/dev/null)
[ "${baseline_event_rows:-0}" -eq 0 ] || \
    fail "stale healthy upstream baseline was copied into the event"
[ "$(awk -F '\t' '$1 == "meta" { n++ } END { print n + 0 }' \
    "$UPSTREAM_TSV" 2>/dev/null)" -eq 0 ] || \
    fail "stale healthy baseline metadata was copied into the event"
grep -q 'start' "$UPSTREAM_TSV" 2>/dev/null || fail "event start stage missing"
grep -q '192.0.2.1' "$UPSTREAM_TSV" 2>/dev/null || fail "event did not probe the live gateway"
grep -q '192.0.2.2' "$UPSTREAM_TSV" 2>/dev/null || fail "event did not probe the fixed upstream target"
ok_rows=$(grep -c 'ok' "$UPSTREAM_TSV" 2>/dev/null)
positive_rtts=$(awk -F'\t' '$6 == "ok" && $7 + 0 > 0 { n++ } END { print n + 0 }' \
    "$UPSTREAM_TSV" 2>/dev/null)
[ "${positive_rtts:-0}" -eq "${ok_rows:-0}" ] || \
    fail "event RTT collapsed to 0 (rounded=$positive_rtts of $ok_rows)"
probes_before_refresh=$(grep -c '192.0.2.2' "$PING_LOG" 2>/dev/null || echo 0)
printf 'ok\n' > "$WD_S6/ping.state"
write_results "$WD_S6" 2 0 3 1
recovery_mono=$((stale_event_mono + 10))
printf '%s.00 500.00\n' "$recovery_mono" > "$WD_S6_UPTIME"
recovery_epoch=$("$WATCH_CLOCK_DATE_CMD" +%s)
printf '{"ts":%s,"mono":%s,"elapsed_ms":10,"ok":2,"total":2,"codes":"204.0,204.0","seq":3}\n' \
    "$recovery_epoch" \
    "$recovery_mono" > "$WD_S6/http.result"
printf '{"ts":%s,"mono":%s,"elapsed_ms":10,"local_rc":0,"upstream_rc":0,"seq":3}\n' \
    "$recovery_epoch" \
    "$recovery_mono" > "$WD_S6/dns.result"
printf '{"ts":%s,"mono":%s,"elapsed_ms":10,"ok":1,"total":2,"codes":"404.0,000.28","seq":3}\n' \
    "$recovery_epoch" \
    "$recovery_mono" > "$WD_S6/ip.result"
wait_state "$WD_S6" normal 40 || fail "did not return to normal within 40s (got '$(state_of "$WD_S6")')"
waited=0
while [ "$waited" -lt 30 ]; do
    refreshed_mono=$(awk -F '\t' 'NR == 1 && $1 == "meta" { print $3; exit }' \
        "$WD_S6/upstream.baseline.tsv" 2>/dev/null)
    [ "${refreshed_mono:-0}" -gt "$stale_event_mono" ] && break
    sleep 1
    waited=$((waited + 1))
done
[ "${refreshed_mono:-0}" -gt "$stale_event_mono" ] || \
    fail "healthy state did not refresh the stale upstream baseline"
refreshed_rows=$(awk -F '\t' 'NR > 1 && NF == 7 { n++ } END { print n + 0 }' \
    "$WD_S6/upstream.baseline.tsv" 2>/dev/null)
[ "$refreshed_rows" -eq 3 ] || \
    fail "refreshed upstream baseline expected 3 targets, got '${refreshed_rows:-<empty>}'"
refreshed_targets=$(awk -F '\t' 'NR > 1 { print $3 }' \
    "$WD_S6/upstream.baseline.tsv" | sort | tr '\n' ' ')
[ "$refreshed_targets" = "192.0.2.1 192.0.2.2 192.0.2.3 " ] || \
    fail "refreshed baseline target set is incomplete: '$refreshed_targets'"
refreshed_metadata=$(sed -n '1p' "$WD_S6/upstream.baseline.tsv")
printf '%s\n' "$refreshed_metadata" | awk -F '\t' \
    '$1 == "meta" && $2 == "" && $3 ~ /^[0-9]+$/ && $4 == 3 { ok=1 } END { exit !ok }' \
    || fail "refreshed baseline metadata is not atomic with its complete target set"
refreshed_probes=$(grep -c '192.0.2.2' "$PING_LOG" 2>/dev/null || echo 0)
[ "$refreshed_probes" -gt "$probes_before_refresh" ] || \
    fail "healthy stale-baseline refresh did not probe the configured target"
stop_watch
# event_close moves the whole spool into overflow when there is no Lua
# exporter; resolve the path again instead of grepping the moved-away file.
if [ ! -s "$UPSTREAM_TSV" ]; then
    UPSTREAM_TSV=$(ls -1 "$WD_S6"/overflow/*/upstream.tsv 2>/dev/null | head -n1)
fi
grep -q 'recovering' "$UPSTREAM_TSV" 2>/dev/null || \
    fail "recovery did not record an upstream round before closing"
UPSTREAM_EVENT_DIR=$(dirname "$UPSTREAM_TSV")
grep -q '^end_state=recovered$' "$UPSTREAM_EVENT_DIR/event.meta" 2>/dev/null || \
    fail "closed event was not found in overflow with its recovered end state"

WD_S6_NO_GATEWAY="$WORK/watch.s6-no-gateway"
CUR_DIR="$WD_S6_NO_GATEWAY"
S6_NO_GATEWAY_UPTIME="$WORK/uptime.s6-no-gateway"
printf '2000.00 500.00\n' > "$S6_NO_GATEWAY_UPTIME"
WATCH_UPTIME_FILE="$S6_NO_GATEWAY_UPTIME"
WATCH_TEST_UPTIME_FILE="$S6_NO_GATEWAY_UPTIME"
WATCH_CLOCK_DATE_CMD=date
export WATCH_UPTIME_FILE WATCH_TEST_UPTIME_FILE WATCH_CLOCK_DATE_CMD
WATCH_TEST_IP_STATE_FILE="$WORK/ip.s6-no-gateway"
printf 'no-gateway-route\n' > "$WATCH_TEST_IP_STATE_FILE"
start_watch "$WD_S6_NO_GATEWAY" ok 2 0
waited=0
while [ "$waited" -lt 30 ]; do
    [ -s "$WD_S6_NO_GATEWAY/upstream.baseline.tsv" ] && break
    sleep 1
    waited=$((waited + 1))
done
[ -s "$WD_S6_NO_GATEWAY/upstream.baseline.tsv" ] || {
    stop_watch
    fail "no-via default route did not produce a complete fixed-target baseline"
}
S6_NO_GATEWAY_BASELINE="$WD_S6_NO_GATEWAY/upstream.baseline.tsv"
awk -F '\t' '
    NR == 1 && NF == 4 && $1 == "meta" && $2 == "" && $4 == 2 { meta=1; next }
    NR > 1 && NF == 7 && $2 == "baseline" && $6 == "ok" \
        && ($3 == "192.0.2.2" || $3 == "192.0.2.3") { targets[$3]=1; rows++ }
    END { exit !(meta && rows == 2 && targets["192.0.2.2"] && targets["192.0.2.3"]) }
' "$S6_NO_GATEWAY_BASELINE" || {
    stop_watch
    fail "no-via baseline included a synthetic row or omitted a configured target"
}
! grep -q 'baseline.*no-gateway' "$S6_NO_GATEWAY_BASELINE" || {
    stop_watch
    fail "synthetic no-gateway evidence was counted as a baseline target"
}
stop_watch
WATCH_TEST_IP_STATE_FILE=
unset WATCH_UPTIME_FILE WATCH_TEST_UPTIME_FILE WATCH_CLOCK_DATE_CMD
finish "upstream baseline freshness is bounded and event-scoped"

begin "recovering must not bounce back to outage on an ICMP-only failure"
# The old `recovering` branch bounced back on `pub_fails >= 1`, so an
# ICMP-only blip inside the recovery tail re-opened the outage even while
# both HTTPS checks were healthy. The shared uci stub uses tail=0, where
# `recovering` never sits long enough to be observed, so this scenario runs
# its own stub with a visible tail.
WD_S7="$WORK/watch.s7"
CUR_DIR="$WD_S7"
cat > "$BIN/uci-s7" <<'STUB'
#!/bin/sh
key="$3"
case "$key" in
    devmon.main.watch_enable) echo 1 ;;
    devmon.main.probe_interval) echo 1 ;;
    devmon.main.http_interval) echo 5 ;;
    devmon.main.confirm_fail) echo 1 ;;
    devmon.main.recover_ok) echo 1 ;;
    devmon.main.tail_seconds) echo 8 ;;
    devmon.main.http_timeout) echo 2 ;;
    devmon.main.http_target) echo 'https://example.invalid/health' ;;
    devmon.main.ping_timeout) echo 1 ;;
    devmon.main.dns_timeout) echo 2 ;;
    devmon.main.dns_host) echo 'example.invalid' ;;
    devmon.main.dns_server) echo '192.0.2.53' ;;
    devmon.main.portal_probe_url) echo 'http://portal.example.invalid/probe' ;;
    devmon.main.portal_success_url) echo 'http://portal.example.invalid/success' ;;
    devmon.main.pub_target) echo '203.0.113.53 198.51.100.53 203.0.113.54' ;;
    devmon.main.ip_target) echo 'http://203.0.113.54/health' ;;
    devmon.main.ip_probe_interval) echo 5 ;;
    devmon.main.upstream_target) echo '192.0.2.2 192.0.2.3' ;;
    devmon.main.upstream_probe_timeout) echo 1 ;;
    devmon.main.event_max_count) echo 48 ;;
    devmon.main.evidence_dir) echo "$DEVMON_TEST_EVDIR" ;;
    *) exit 1 ;;
esac
STUB
chmod +x "$BIN/uci-s7"
start_watch "$WD_S7" fail 0 1 "$BIN/uci-s7"
wait_status "$WD_S7" 40 || { stop_watch; fail "no status.json within 40s"; }
wait_state "$WD_S7" outage 40 || \
    { stop_watch; fail "did not reach outage within 40s (got '$(state_of "$WD_S7")')"; }
# Bridge to recovery: healthy probes bring it into the recovery tail...
printf 'ok\n' > "$WD_S7/ping.state"
write_results "$WD_S7" 2 0 3
wait_state "$WD_S7" recovering 30 || \
    { stop_watch; fail "did not reach recovering within 30s (got '$(state_of "$WD_S7")')"; }
# ...then an ICMP-only failure inside the tail. HTTP/DNS stay healthy, so
# this must not bounce back to outage; it must close into normal instead.
printf 'fail\n' > "$WD_S7/ping.state"
saw_outage=0
saw_normal=0
i=0
# tail_seconds is 8; on a loaded machine the wait_state hand-off can consume
# seconds before this loop starts, which once flaked a full-suite run. Allow
# 20s so the tail always has room to close even when the tick loop is slow.
while [ "$i" -lt 20 ]; do
    s=$(state_of "$WD_S7")
    [ "$s" = "outage" ] && saw_outage=1
    if [ "$s" = "normal" ]; then saw_normal=1; break; fi
    sleep 1
    i=$((i + 1))
done
[ "$saw_outage" -eq 0 ] || fail "ICMP-only failure bounced recovering back to outage"
[ "$saw_normal" -eq 1 ] || \
    fail "recovery tail never closed into normal (last state '$(state_of "$WD_S7")')"
# The tick that closes the event publishes state=normal before the normal
# branch runs again, so the pub-only-loss label appears one tick later.
waited=0
while [ "$waited" -lt 5 ]; do
    degraded_of "$WD_S7" | grep -q 'pub-only-loss' && break
    sleep 1
    waited=$((waited + 1))
done
stop_watch
degraded_of "$WD_S7" | grep -q 'pub-only-loss' || \
    fail "ICMP-only tail failure should surface as pub-only-loss degraded"
S7_EVENT_DIR=$(closed_event_dir "$WD_S7") || fail "recovered event was not preserved in overflow"
S7_RECOVER="$S7_EVENT_DIR/recover.tsv"
[ -s "$S7_RECOVER" ] || fail "ICMP-only recovery event is missing its closing recover tick"
S7_RECOVER_COUNT=$(assert_event_rows_ordered_once "$S7_RECOVER") || \
    fail "ICMP-only recovery event rows are unordered, duplicated, or invalid"
[ "$S7_RECOVER_COUNT" -ge 2 ] || \
    fail "ICMP-only recovery event lost its closing row"
grep -q '^end_state=recovered$' "$S7_EVENT_DIR/event.meta" || \
    fail "ICMP-only recovery changed the recovered end state"
finish "recovering ignores ICMP-only failures"

begin "DNS and domain HTTP failing with an IP response stay degraded; TCP recovery closes outage"
WD_S8="$WORK/watch.s8"
CUR_DIR="$WD_S8"
start_watch "$WD_S8" fail 0 124 "$BIN/uci" 1
wait_status "$WD_S8" 40 || fail "no status.json"
sleep 3
[ "$(state_of "$WD_S8")" = "normal" ] || fail "IP response must prevent total-outage claim"
[ "$(event_traces "$WD_S8")" = "no" ] || fail "DNS outage with IP response opened an event"
degraded_of "$WD_S8" | grep -q 'dns-degraded' || fail "DNS failure not surfaced"
grep -q '"ip":{"ok":1,"total":2' "$WD_S8/status.json" || fail "IP counts missing"
awk -F'\t' 'NF >= 27 && $26 == 1 && $27 == 2 { found=1 } END { exit !found }' "$WD_S8/ram.tsv" || fail "IP counts not preserved in evidence"
write_results "$WD_S8" 0 124 2 0
wait_state "$WD_S8" outage 40 || fail "all independent paths failed but no outage"
write_results "$WD_S8" 0 124 3 1
wait_state "$WD_S8" normal 40 || fail "IP-only recovery could not close outage while ICMP/DNS stayed down"
stop_watch
finish "IP evidence separates DNS failure and allows recovery"

begin "missing and expired IP results cannot confirm an outage"
WD_S9="$WORK/watch.s9"
CUR_DIR="$WD_S9"
start_watch "$WD_S9" fail 0 124 "$BIN/uci" pending
wait_status "$WD_S9" 40 || fail "no status.json"
sleep 3
[ "$(event_traces "$WD_S9")" = "no" ] || fail "pending IP result counted as a failed probe"
printf '{"mono":1,"ok":0,"total":2,"elapsed_ms":10,"codes":"000.28,000.28"}\n' > "$WD_S9/ip.result"
waited=0
while [ "$waited" -lt 20 ]; do
    grep -q '"state":"stale"' "$WD_S9/status.json" && break
    sleep 1
    waited=$((waited + 1))
done
[ "$(event_traces "$WD_S9")" = "no" ] || fail "expired IP failure opened event"
grep -q '"state":"stale"' "$WD_S9/status.json" || fail "expired IP result not marked stale"
printf '{"mono":1,"ok":2,"total":2,"elapsed_ms":10,"codes":"404.0,404.0"}\n' > "$WD_S9/ip.result"
sleep 4
grep -q '"ip":{"ok":0,"total":0' "$WD_S9/status.json" || fail "expired IP success was treated as usable"
stop_watch
finish "unmeasured and stale results are honest"

begin "pending DNS and expired HTTP values stay unobserved in event evidence"
WD_S9B="$WORK/watch.s9b"
CUR_DIR="$WD_S9B"
WATCH_TEST_UBUS_STATE_FILE="$WORK/ubus.s9b"
printf 'down-once\n' > "$WATCH_TEST_UBUS_STATE_FILE"
WATCH_SKIP_SEEDED_DNS=1
start_watch "$WD_S9B" fail 0 124 "$BIN/uci" 0
wait_status "$WD_S9B" 40 || { stop_watch; fail "no status.json for pending-probe fixture"; }
wait_state "$WD_S9B" suspect 20 || { stop_watch; fail "WAN failure did not open the evidence window"; }
sleep 2
stop_watch
S9B_EVENT=$(closed_event_dir "$WD_S9B") || fail "pending-probe event was not preserved"
awk -F '\t' '$7 == 3 && $8 == 3 && $9 == 0 && $10 == 2 { found=1 }
    END { exit !found }' "$S9B_EVENT/during.tsv" || \
    fail "pending DNS or HTTP values were exported as measured failures"
WATCH_SKIP_SEEDED_DNS=

WD_S9C="$WORK/watch.s9c"
CUR_DIR="$WD_S9C"
S9C_UPTIME="$WORK/uptime.s9c"
printf '1000.00 500.00\n' > "$S9C_UPTIME"
WATCH_TEST_UBUS_STATE_FILE="$WORK/ubus.s9c"
printf 'down-once\n' > "$WATCH_TEST_UBUS_STATE_FILE"
WATCH_UPTIME_FILE="$S9C_UPTIME"
WATCH_CLOCK_DATE_CMD=date
WATCH_TEST_UPTIME_FILE="$S9C_UPTIME"
export WATCH_UPTIME_FILE WATCH_CLOCK_DATE_CMD WATCH_TEST_UPTIME_FILE
WATCH_SKIP_SEEDED_RESULTS=1
start_watch "$WD_S9C" fail 0 124 "$BIN/uci" pending
wait_status "$WD_S9C" 40 || { stop_watch; fail "no status.json for expired-probe fixture"; }
wait_state "$WD_S9C" suspect 20 || { stop_watch; fail "WAN failure did not open the expired-probe window"; }
printf '1400.00 500.00\n' > "$S9C_UPTIME"
printf '{"ts":1700001000,"mono":1000,"elapsed_ms":10,"ok":0,"total":2,"codes":"000.28,000.28","seq":2}\n' > "$WD_S9C/http.result"
printf '{"ts":1700001000,"mono":1000,"elapsed_ms":10,"local_rc":0,"upstream_rc":1,"seq":2}\n' > "$WD_S9C/dns.result"
sleep 2
stop_watch
S9C_EVENT=$(closed_event_dir "$WD_S9C") || fail "expired-probe event was not preserved"
awk -F '\t' '$7 == 3 && $8 == 3 && $9 == 0 && $10 == 0 && $25 == "pending" { found=1 }
    END { exit !found }' "$S9C_EVENT/during.tsv" || \
    fail "expired DNS or HTTP values were exported as measured failures"
WATCH_SKIP_SEEDED_RESULTS=
unset WATCH_TEST_UBUS_STATE_FILE
unset WATCH_UPTIME_FILE WATCH_CLOCK_DATE_CMD WATCH_TEST_UPTIME_FILE
finish "pending and stale probe evidence stays unobserved"

begin "WAN command failures remain unknown and do not open outage events"
WD_WAN_UNKNOWN="$WORK/watch.wan-unknown"
CUR_DIR="$WD_WAN_UNKNOWN"
WATCH_TEST_UBUS_STATE_FILE="$WORK/ubus.wan-unknown"
WATCH_TEST_IP_STATE_FILE="$WORK/ip.wan-unknown"
printf 'command-failed\n' > "$WATCH_TEST_UBUS_STATE_FILE"
printf 'command-failed\n' > "$WATCH_TEST_IP_STATE_FILE"
start_watch "$WD_WAN_UNKNOWN" fail 2 0
wait_status "$WD_WAN_UNKNOWN" 40 || {
    WATCH_TEST_UBUS_STATE_FILE= WATCH_TEST_IP_STATE_FILE=
    stop_watch
    fail "no status.json for unavailable WAN command fixture"
}
sleep 3
stop_watch
grep -q '"wan":{"up":-1,"ip":"-","route":-1,' "$WD_WAN_UNKNOWN/status.json" \
    || fail "failed ubus/ip commands were presented as confirmed WAN state"
[ "$(state_of "$WD_WAN_UNKNOWN")" = "normal" ] \
    || fail "unavailable WAN commands opened an outage"
[ "$(event_traces "$WD_WAN_UNKNOWN")" = "no" ] \
    || fail "unavailable WAN commands created false event evidence"
WATCH_TEST_UBUS_STATE_FILE= WATCH_TEST_IP_STATE_FILE=
finish "WAN command failures stay unknown"

begin "invalid WAN responses and explicit route loss are distinguished"
WATCH_TEST_UBUS_STATE_FILE="$WORK/ubus.invalid-response"
WATCH_TEST_IP_STATE_FILE=
printf 'invalid-response\n' > "$WATCH_TEST_UBUS_STATE_FILE"
WD_WAN_INVALID="$WORK/watch.wan-invalid"
CUR_DIR="$WD_WAN_INVALID"
start_watch "$WD_WAN_INVALID" ok 0 0
wait_status "$WD_WAN_INVALID" 40 || { stop_watch; fail "no status.json for invalid ubus fixture"; }
sleep 2
stop_watch
grep -q '"wan":{"up":-1,"ip":"-","route":1,' "$WD_WAN_INVALID/status.json" \
    || fail "invalid ubus response was treated as WAN down"
[ "$(event_traces "$WD_WAN_INVALID")" = "no" ] \
    || fail "invalid ubus response created false event evidence"

WATCH_TEST_UBUS_STATE_FILE="$WORK/ubus.malformed-down"
printf 'malformed-down\n' > "$WATCH_TEST_UBUS_STATE_FILE"
WD_WAN_MALFORMED_DOWN="$WORK/watch.wan-malformed-down"
CUR_DIR="$WD_WAN_MALFORMED_DOWN"
start_watch "$WD_WAN_MALFORMED_DOWN" ok 0 0
wait_status "$WD_WAN_MALFORMED_DOWN" 40 || {
    WATCH_TEST_UBUS_STATE_FILE=
    stop_watch
    fail "no status.json for malformed WAN-down fixture"
}
sleep 2
stop_watch
grep -q '"wan":{"up":-1,"ip":"-","route":1,' "$WD_WAN_MALFORMED_DOWN/status.json" \
    || fail "malformed JSON containing up=false was treated as confirmed WAN-down"
[ "$(event_traces "$WD_WAN_MALFORMED_DOWN")" = "no" ] \
    || fail "malformed WAN-down JSON created false event evidence"

WATCH_TEST_UBUS_STATE_FILE="$WORK/ubus.nested-down"
printf 'nested-down\n' > "$WATCH_TEST_UBUS_STATE_FILE"
WD_WAN_NESTED_DOWN="$WORK/watch.wan-nested-down"
CUR_DIR="$WD_WAN_NESTED_DOWN"
start_watch "$WD_WAN_NESTED_DOWN" ok 0 0
wait_status "$WD_WAN_NESTED_DOWN" 40 || {
    WATCH_TEST_UBUS_STATE_FILE=
    stop_watch
    fail "no status.json for nested WAN-state fixture"
}
sleep 2
stop_watch
grep -q '"wan":{"up":-1,"ip":"-","route":1,' "$WD_WAN_NESTED_DOWN/status.json" \
    || fail "nested up=false property was treated as WAN state"
[ "$(event_traces "$WD_WAN_NESTED_DOWN")" = "no" ] \
    || fail "nested WAN property created false event evidence"

WATCH_TEST_UBUS_STATE_FILE=
WATCH_TEST_IP_STATE_FILE="$WORK/ip.invalid-response"
printf 'invalid-response\n' > "$WATCH_TEST_IP_STATE_FILE"
WD_WAN_ROUTE_INVALID="$WORK/watch.route-invalid"
CUR_DIR="$WD_WAN_ROUTE_INVALID"
start_watch "$WD_WAN_ROUTE_INVALID" ok 0 0
wait_status "$WD_WAN_ROUTE_INVALID" 40 || { stop_watch; fail "no status.json for invalid route fixture"; }
sleep 2
stop_watch
grep -q '"wan":{"up":1,"ip":"192.0.2.10","route":-1,' "$WD_WAN_ROUTE_INVALID/status.json" \
    || fail "invalid route response was treated as route loss"

WATCH_TEST_UBUS_STATE_FILE="$WORK/ubus.down-route-unknown"
WATCH_TEST_IP_STATE_FILE="$WORK/ip.route-failed"
printf 'down\n' > "$WATCH_TEST_UBUS_STATE_FILE"
printf 'command-failed\n' > "$WATCH_TEST_IP_STATE_FILE"
WD_WAN_DOWN_ROUTE_UNKNOWN="$WORK/watch.down-route-unknown"
CUR_DIR="$WD_WAN_DOWN_ROUTE_UNKNOWN"
start_watch "$WD_WAN_DOWN_ROUTE_UNKNOWN" fail 2 0
wait_state "$WD_WAN_DOWN_ROUTE_UNKNOWN" outage 40 || {
    stop_watch
    fail "explicit WAN-down state was erased by an unknown route query"
}
awk -F '\t' '$3 == 0 && $22 == -1 { found=1 } END { exit !found }' \
    "$WD_WAN_DOWN_ROUTE_UNKNOWN/spool/during.tsv" \
    || fail "explicit WAN-down and unknown route were not preserved together"
stop_watch

WATCH_TEST_IP_STATE_FILE="$WORK/ip.no-route"
printf 'no-route\n' > "$WATCH_TEST_IP_STATE_FILE"
WD_WAN_NO_ROUTE="$WORK/watch.no-route"
CUR_DIR="$WD_WAN_NO_ROUTE"
start_watch "$WD_WAN_NO_ROUTE" fail 2 0
wait_state "$WD_WAN_NO_ROUTE" outage 40 || {
    stop_watch
    fail "a successful empty route query did not confirm route loss"
}
awk -F '\t' '$22 == 0 { found=1 } END { exit !found }' "$WD_WAN_NO_ROUTE/spool/during.tsv" \
    || fail "confirmed no-route observation was not kept in event evidence"
stop_watch
WATCH_TEST_UBUS_STATE_FILE= WATCH_TEST_IP_STATE_FILE=
finish "invalid WAN responses and explicit route loss are distinguished"

begin "without curl, ICMP plus DNS failures retain reduced-evidence fallback"
WD_S10="$WORK/watch.s10"
CUR_DIR="$WD_S10"
start_watch "$WD_S10" fail 0 124 "$BIN/uci" pending
printf '{"mono":1,"ok":0,"total":0,"elapsed_ms":0,"codes":"nocurl"}\n' > "$WD_S10/http.result"
wait_state "$WD_S10" outage 40 || fail "no-curl fallback failed to open event"
stop_watch
degraded_of "$WD_S10" | grep -q 'no-curl' || fail "reduced capability not surfaced"
finish "no-curl fallback keeps its explicit limitation"

begin "conntrack hex and both NFQUEUE loss counters are published with window deltas"
WD_S11="$WORK/watch.s11"
CUR_DIR="$WD_S11"
start_watch "$WD_S11" ok 2 0
wait_status "$WD_S11" 40 || { stop_watch; fail "no status.json for counter fixture"; }
cat > "$WD_S11/nf_conntrack_stat" <<'EOF'
entries  clash_res  found  drop  early_drop  insert_failed
0000001a 00000000 00000000 00000010 0000000a 00000002
0000001a 00000000 00000000 00000005 00000003 00000001
EOF
printf '0 12345 1 2 65535 7 9 0\n' > "$WD_S11/nfqueue"
waited=0
while [ "$waited" -lt 12 ]; do
    grep -q '"ct_entries":26' "$WD_S11/status.json" 2>/dev/null && break
    sleep 1
    waited=$((waited + 1))
done
stop_watch
grep -q '"ct_entries":26' "$WD_S11/status.json" || fail "hex conntrack entries were not decoded (1a => 26)"
grep -q '"ct_drop":21' "$WD_S11/status.json" || fail "hex conntrack drop sum was not decoded"
grep -q '"ct_early_drop":13' "$WD_S11/status.json" || fail "hex conntrack early_drop sum was not decoded"
grep -q '"ct_insert_failed":3' "$WD_S11/status.json" || fail "hex conntrack insert_failed sum was not decoded"
grep -q '"nfq_queue_full":7' "$WD_S11/status.json" || fail "NFQUEUE queue-full column was not counted"
grep -q '"nfq_delivery_failed":9' "$WD_S11/status.json" || fail "NFQUEUE delivery-failure column was not counted"
grep -q '"nfq_drop":16' "$WD_S11/status.json" || fail "compatibility NFQUEUE sum is wrong"
grep -q '"window":{"ct_drop":21,"ct_early_drop":13,"ct_insert_failed":3,"softnet_drop":0,"nfq_queue_full":7,"nfq_delivery_failed":9}' \
    "$WD_S11/status.json" || fail "counter window deltas were not published"
awk -F '\t' 'NF == 46 && $29 == 7 && $30 == 9 && $31 == 21 && $35 == 7 && $36 == 9 && $40 == 1 && $41 == 0 && $42 == 0 && $43 == 0 && $44 == 0 && $45 == 0 && $46 == 0 {ok=1}
    END{exit !ok}' "$WD_S11/ram.tsv" || fail "loss windows missing from durable event source rows"
finish "diagnostic counters are decoded and separated"

begin "sampling-gap clears after a healthy heartbeat"
WD_S12="$WORK/watch.s12"
CUR_DIR="$WD_S12"
GAP_UPTIME="$WORK/uptime.gap"
printf '1000.00 500.00\n' > "$GAP_UPTIME"
WATCH_UPTIME_FILE="$GAP_UPTIME" start_watch "$WD_S12" ok 2 0
wait_status "$WD_S12" 40 || { WATCH_UPTIME_FILE=; stop_watch; fail "no status.json for gap fixture"; }
printf '1100.00 500.00\n' > "$GAP_UPTIME"
waited=0
while [ "$waited" -lt 12 ]; do
    degraded_of "$WD_S12" | grep -q 'sampling-gap' && break
    sleep 1
    waited=$((waited + 1))
done
degraded_of "$WD_S12" | grep -q 'sampling-gap' || fail "large monotonic jump did not add sampling-gap"
printf '1101.00 500.00\n' > "$GAP_UPTIME"
waited=0
while [ "$waited" -lt 12 ]; do
    degraded_of "$WD_S12" | grep -q 'sampling-gap' || break
    sleep 1
    waited=$((waited + 1))
done
WATCH_UPTIME_FILE=
stop_watch
degraded_of "$WD_S12" | grep -q 'sampling-gap' && fail "sampling-gap stayed after a healthy heartbeat"
finish "sampling-gap tracks the current condition"

begin "clock-jump clears after the configured healthy recovery rounds"
WD_S13="$WORK/watch.s13"
CUR_DIR="$WD_S13"
JUMP_UPTIME="$WORK/uptime.clock"
JUMP_CLOCK="$WORK/clock.epoch"
JUMP_CLOCK_CMD="$WORK/clock-date"
printf '2000.00 500.00\n' > "$JUMP_UPTIME"
printf '20000\n' > "$JUMP_CLOCK"
cat > "$JUMP_CLOCK_CMD" <<EOF
#!/bin/sh
cat "$JUMP_CLOCK"
EOF
chmod +x "$JUMP_CLOCK_CMD"
WATCH_UPTIME_FILE="$JUMP_UPTIME" \
WATCH_CLOCK_DATE_CMD="$JUMP_CLOCK_CMD" \
WATCH_CLOCK_RECOVER_ROUNDS=2 \
    start_watch "$WD_S13" ok 2 0
wait_status "$WD_S13" 40 || {
    WATCH_UPTIME_FILE= WATCH_CLOCK_DATE_CMD= WATCH_CLOCK_RECOVER_ROUNDS=
    stop_watch
    fail "no status.json for clock fixture"
}
printf '20500\n' > "$JUMP_CLOCK"
waited=0
while [ "$waited" -lt 12 ]; do
    degraded_of "$WD_S13" | grep -q 'clock-jump' && break
    sleep 1
    waited=$((waited + 1))
done
degraded_of "$WD_S13" | grep -q 'clock-jump' || fail "wall clock jump did not add clock-jump"
printf '20501\n' > "$JUMP_CLOCK"
waited=0
while [ "$waited" -lt 12 ]; do
    degraded_of "$WD_S13" | grep -q 'clock-jump' || break
    sleep 1
    waited=$((waited + 1))
done
WATCH_UPTIME_FILE= WATCH_CLOCK_DATE_CMD= WATCH_CLOCK_RECOVER_ROUNDS=
stop_watch
degraded_of "$WD_S13" | grep -q 'clock-jump' && fail "clock-jump stayed after recovery rounds"
finish "clock-jump has a defined recovery"

begin "fingerprint coverage is bounded, honest and refreshed from cache"
FP_FIX="$WORK/fingerprint-fixture"
mkdir -p "$FP_FIX/uci" "$FP_FIX/hnat"
printf '1\n' > "$FP_FIX/uci/ua2f.enabled"
printf 'FF\n' > "$FP_FIX/uci/ua2f.custom_ua"
printf 'FF\n' > "$FP_FIX/uci/autoua2f.custom_ua"
printf '0\n' > "$FP_FIX/uci/flow_offloading"
printf '0\n' > "$FP_FIX/uci/flow_offloading_hw"
printf 'PID USER COMMAND\n100 root /usr/bin/ua2f\n' > "$FP_FIX/ps"
cat > "$FP_FIX/rules" <<'EOF'
*mangle
:PREROUTING ACCEPT [0:0]
:POSTROUTING ACCEPT [0:0]
-A PREROUTING -j NFQUEUE --queue-num 10010
-A POSTROUTING -j TTL --ttl-set 128
-A POSTROUTING -m comment --comment "sensitive-fixture_field=not-for-status" -j ACCEPT
COMMIT
EOF
: > "$FP_FIX/lsmod"
: > "$FP_FIX/hnat/hnat_entry"
printf '5000.00 2500.00\n' > "$FP_FIX/uptime"
: > "$FP_FIX/commands.log"
: > "$FP_FIX/uci.log"
WD_FP="$WORK/watch.fingerprint"
CUR_DIR="$WD_FP"
WATCH_UPTIME_FILE="$FP_FIX/uptime"
WATCH_FP_UCI_DIR="$FP_FIX/uci"
WATCH_FP_UCI_LOG="$FP_FIX/uci.log"
WATCH_FP_PS_FILE="$FP_FIX/ps"
WATCH_FP_RULES_FILE="$FP_FIX/rules"
WATCH_FP_LSMOD_FILE="$FP_FIX/lsmod"
WATCH_FP_COMMAND_LOG="$FP_FIX/commands.log"
WATCH_FP_HNAT_PATH="$FP_FIX/hnat/hnat_entry"
WATCH_FP_CACHE_SECONDS=4
WATCH_HTTP_UA=FF
start_watch "$WD_FP" fail 0 1
wait_status "$WD_FP" 40 || { stop_watch; fail "no status.json for fingerprint fixture"; }
"$JSON_PYTHON" - "$WD_FP/status.json" <<'PY' || fail "aligned fingerprint status was invalid or incomplete"
import json, sys
fp = json.load(open(sys.argv[1]))["fingerprint"]
assert fp["summary"] == "aligned", fp
assert fp["http_ua_state"] == "configured", fp
assert fp["refresh_s"] == 4, fp
assert fp["ua2f"]["enabled"] == "1", fp
assert fp["ua2f"]["process_count"] == "1", fp
assert fp["ua2f"]["nfqueue"] == "present", fp
assert fp["ua2f"]["custom_ua"] == "FF", fp
assert fp["ua2f"]["http_ua_match"] is True, fp
assert fp["ttl"] == {"active": True, "value": "128"}, fp
assert fp["flow_offloading"] == "0" and fp["flow_offloading_hw"] == "0", fp
assert fp["hnat"] == "present", fp
assert fp["hint"] == "lower-bound" and fp["coverage"] == "lower-bound", fp
PY
initial_command_count=$(wc -l < "$FP_FIX/commands.log" 2>/dev/null)
initial_uci_count=$(wc -l < "$FP_FIX/uci.log" 2>/dev/null)
sleep 2
printf 'ChangedBrowser/1.0\n' > "$FP_FIX/uci/ua2f.custom_ua"
printf 'ChangedBrowser/1.0\n' > "$FP_FIX/uci/autoua2f.custom_ua"
printf '1\n' > "$FP_FIX/uci/flow_offloading"
printf '1\n' > "$FP_FIX/uci/flow_offloading_hw"
cat > "$FP_FIX/rules" <<'EOF'
*mangle
:PREROUTING ACCEPT [0:0]
:POSTROUTING ACCEPT [0:0]
-A PREROUTING -j NFQUEUE --queue-num 10010
-A POSTROUTING -j TTL --ttl-set 127
COMMIT
EOF
sleep 1
cached_summary=$(sed -n 's/.*"fingerprint":{"summary":"\([^"]*\)".*/\1/p' "$WD_FP/status.json")
[ "$cached_summary" = aligned ] || \
    fail "fingerprint refreshed before its cache interval ($cached_summary)"
[ "$(wc -l < "$FP_FIX/commands.log" 2>/dev/null)" -eq "$initial_command_count" ] || \
    fail "fingerprint commands ran again before cache expiry"
[ "$(wc -l < "$FP_FIX/uci.log" 2>/dev/null)" -eq "$initial_uci_count" ] || \
    fail "fingerprint UCI reads ran again before cache expiry"
printf '5004.00 2502.00\n' > "$FP_FIX/uptime"
waited=0
while [ "$waited" -lt 12 ]; do
    grep -q '"summary":"ua-mismatch"' "$WD_FP/status.json" 2>/dev/null \
        && break
    sleep 1
    waited=$((waited + 1))
done
stop_watch
grep -q '"summary":"ua-mismatch"' "$WD_FP/status.json" 2>/dev/null || \
    fail "fingerprint cache did not refresh changed UA/config/rules"
grep -q '"http_ua_match":false' "$WD_FP/status.json" 2>/dev/null || \
    fail "refreshed fingerprint did not report UA mismatch"
[ "$(grep -c '^iptables-save$' "$FP_FIX/commands.log" 2>/dev/null)" -ge 2 ] || \
    fail "iptables-save was not rerun after fingerprint cache expiry"
fingerprint_snapshot=$(find "$WD_FP" -name fingerprint_001.txt -print -quit 2>/dev/null)
if grep -Eiq 'sensitive|fixture_field|not-for-status' "$WD_FP/status.json" \
    "$WD_FP/fingerprint.cache" "$fingerprint_snapshot" 2>/dev/null; then
    fail "fingerprint status/cache/evidence leaked raw command output"
fi
grep -q 'fingerprint-summary' "$fingerprint_snapshot" 2>/dev/null || \
    fail "event did not capture a fingerprint summary"
finish "UA matching, HNAT lower-bound hint, bounded caching and event snapshot"

begin "omitted probe UA is explicit, not a false match or mismatch"
unset WATCH_HTTP_UA
WATCH_FP_CACHE_SECONDS=60
WD_FP_OMITTED="$WORK/watch.fingerprint-omitted"
CUR_DIR="$WD_FP_OMITTED"
start_watch "$WD_FP_OMITTED" fail 0 1
wait_status "$WD_FP_OMITTED" 40 || { stop_watch; fail "no status.json for omitted-UA fixture"; }
sleep 2
stop_watch
"$JSON_PYTHON" - "$WD_FP_OMITTED/status.json" <<'PY' || fail "omitted probe UA was misrepresented"
import json, sys
fp = json.load(open(sys.argv[1]))["fingerprint"]
assert fp["http_ua_state"] == "omitted", fp
assert fp["summary"] == "probe-ua-omitted", fp
assert fp["ua2f"]["custom_ua"] == "ChangedBrowser/1.0", fp
assert fp["ua2f"]["http_ua_match"] is None, fp
assert fp["coverage"] == "lower-bound", fp
PY
omitted_snapshot=$(find "$WD_FP_OMITTED" -name fingerprint_001.txt -print -quit 2>/dev/null)
grep -q 'http_ua_match=omitted' "$omitted_snapshot" 2>/dev/null || \
    fail "omitted UA was missing from event fingerprint evidence"
grep -q 'ua_state=omitted' "$omitted_snapshot" 2>/dev/null || \
    fail "event did not record the probe UA state"
finish "changed UA2F configuration is preserved and omitted probe identity is visible"

begin "missing UA2F and TTL rules are distinguished from unreadable commands"
FP_FIX="$WORK/fingerprint-unavailable"
mkdir -p "$FP_FIX/uci"
printf '1\n' > "$FP_FIX/uci/ua2f.enabled"
printf 'FF\n' > "$FP_FIX/uci/ua2f.custom_ua"
printf 'FF\n' > "$FP_FIX/uci/autoua2f.custom_ua"
printf '0\n' > "$FP_FIX/uci/flow_offloading"
printf '0\n' > "$FP_FIX/uci/flow_offloading_hw"
printf 'PID USER COMMAND\n101 root /etc/init.d/autoua2f start\n102 root sh /etc/init.d/ua2f start\n' > "$FP_FIX/ps"
cat > "$FP_FIX/rules" <<'EOF'
*mangle
:PREROUTING ACCEPT [0:0]
:POSTROUTING ACCEPT [0:0]
-A PREROUTING -j NFQUEUE --queue-num 4242
-A PREROUTING -m comment --comment "misleading -j NFQUEUE --queue-num 10010 and -j TTL --ttl-set 128 text" -j ACCEPT
COMMIT
EOF
: > "$FP_FIX/lsmod"
printf '6000.00 3000.00\n' > "$FP_FIX/uptime"
WD_FP_ABSENT="$WORK/watch.fingerprint-absent"
CUR_DIR="$WD_FP_ABSENT"
WATCH_UPTIME_FILE="$FP_FIX/uptime"
WATCH_FP_UCI_DIR="$FP_FIX/uci"
WATCH_FP_UCI_LOG=
WATCH_FP_PS_FILE="$FP_FIX/ps"
WATCH_FP_RULES_FILE="$FP_FIX/rules"
WATCH_FP_LSMOD_FILE="$FP_FIX/lsmod"
WATCH_FP_COMMAND_LOG=/dev/null
WATCH_FP_HNAT_PATH="$FP_FIX/no-hnat"
WATCH_FP_CACHE_SECONDS=60
start_watch "$WD_FP_ABSENT" ok 2 0
wait_status "$WD_FP_ABSENT" 40 || { stop_watch; fail "no status.json for absent-UA2F fixture"; }
sleep 2
stop_watch
"$JSON_PYTHON" - "$WD_FP_ABSENT/status.json" <<'PY' || fail "UA2F absence status invalid"
import json, sys
fp = json.load(open(sys.argv[1]))["fingerprint"]
assert fp["summary"] == "ua2f-unavailable", fp
assert fp["ua2f"]["process_count"] == "0", fp
assert fp["ua2f"]["nfqueue"] == "absent", fp
assert fp["ttl"] == {"active": False, "value": "unknown"}, fp
PY

FP_FIX="$WORK/fingerprint-no-ttl"
mkdir -p "$FP_FIX/uci"
printf '1\n' > "$FP_FIX/uci/ua2f.enabled"
printf 'FF\n' > "$FP_FIX/uci/ua2f.custom_ua"
printf 'FF\n' > "$FP_FIX/uci/autoua2f.custom_ua"
printf '0\n' > "$FP_FIX/uci/flow_offloading"
printf '0\n' > "$FP_FIX/uci/flow_offloading_hw"
printf 'PID USER COMMAND\n100 root /usr/bin/ua2f\n' > "$FP_FIX/ps"
cat > "$FP_FIX/rules" <<'EOF'
*mangle
:PREROUTING ACCEPT [0:0]
:POSTROUTING ACCEPT [0:0]
-A PREROUTING -j NFQUEUE --queue-num 10010
COMMIT
EOF
: > "$FP_FIX/lsmod"
printf '7000.00 3500.00\n' > "$FP_FIX/uptime"
WD_FP_TTL="$WORK/watch.fingerprint-no-ttl"
CUR_DIR="$WD_FP_TTL"
WATCH_UPTIME_FILE="$FP_FIX/uptime"
WATCH_FP_UCI_DIR="$FP_FIX/uci"
WATCH_FP_UCI_LOG=
WATCH_FP_PS_FILE="$FP_FIX/ps"
WATCH_FP_RULES_FILE="$FP_FIX/rules"
WATCH_FP_LSMOD_FILE="$FP_FIX/lsmod"
WATCH_FP_COMMAND_LOG=/dev/null
WATCH_FP_HNAT_PATH="$FP_FIX/no-hnat"
start_watch "$WD_FP_TTL" ok 2 0
wait_status "$WD_FP_TTL" 40 || { stop_watch; fail "no status.json for missing-TTL fixture"; }
sleep 2
stop_watch
"$JSON_PYTHON" - "$WD_FP_TTL/status.json" <<'PY' || fail "missing TTL status invalid"
import json, sys
fp = json.load(open(sys.argv[1]))["fingerprint"]
assert fp["summary"] == "ttl-unavailable", fp
assert fp["ttl"] == {"active": False, "value": "unknown"}, fp
PY

FP_FIX="$WORK/fingerprint-command-failure"
mkdir -p "$FP_FIX/uci"
printf '1\n' > "$FP_FIX/uci/ua2f.enabled"
printf 'FF\n' > "$FP_FIX/uci/ua2f.custom_ua"
printf 'FF\n' > "$FP_FIX/uci/autoua2f.custom_ua"
printf '0\n' > "$FP_FIX/uci/flow_offloading"
printf '0\n' > "$FP_FIX/uci/flow_offloading_hw"
printf 'PID USER COMMAND\n100 root /usr/bin/ua2f\n' > "$FP_FIX/ps"
printf 'sensitive=fixture_field=not-for-status\n' > "$FP_FIX/rules"
: > "$FP_FIX/lsmod"
printf '8000.00 4000.00\n' > "$FP_FIX/uptime"
WD_FP_FAIL="$WORK/watch.fingerprint-command-failure"
CUR_DIR="$WD_FP_FAIL"
WATCH_UPTIME_FILE="$FP_FIX/uptime"
WATCH_FP_UCI_DIR="$FP_FIX/uci"
WATCH_FP_UCI_LOG=
WATCH_FP_PS_FILE="$FP_FIX/ps"
WATCH_FP_RULES_FILE="$FP_FIX/rules"
WATCH_FP_LSMOD_FILE="$FP_FIX/lsmod"
WATCH_FP_COMMAND_LOG=/dev/null
WATCH_FP_HNAT_PATH="$FP_FIX/no-hnat"
WATCH_FP_SAVE_FAIL=1
start_watch "$WD_FP_FAIL" ok 2 0
wait_status "$WD_FP_FAIL" 40 || { stop_watch; fail "no status.json for command-failure fixture"; }
sleep 2
stop_watch
WATCH_FP_SAVE_FAIL=0
"$JSON_PYTHON" - "$WD_FP_FAIL/status.json" <<'PY' || fail "command failure was not reported as unknown"
import json, sys
fp = json.load(open(sys.argv[1]))["fingerprint"]
assert fp["summary"] == "unknown", fp
assert fp["ua2f"]["nfqueue"] == "unknown", fp
assert fp["ttl"] == {"active": None, "value": "unknown"}, fp
PY
if grep -Eiq 'sensitive|fixture_redacted_value|not-for-status' "$WD_FP_FAIL/status.json" \
    "$WD_FP_FAIL/fingerprint.cache" \
    "$(find "$WD_FP_FAIL" -name fingerprint_001.txt -print -quit 2>/dev/null)" 2>/dev/null; then
    fail "failed command output leaked into fingerprint artifacts"
fi
finish "missing UA2F/TTL and command failure stay explicit"

echo "----------------------------------------"
if [ "$failures" -eq 0 ]; then
    echo "watch state tests PASSED"
    exit 0
fi
echo "$failures assertion(s) failed"
exit 1

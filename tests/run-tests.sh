#!/bin/sh
# Behavior tests using PATH stubs, fixture files and loopback HTTP sockets.
# No external/public traffic or firewall changes (iptables is stubbed).
set -u

ROOT="$(cd "$(dirname "$0")" && pwd)"

# Run under the interpreter family the device actually uses, when this host
# has BusyBox. `busybox ash` resolves applets before PATH, so `awk` becomes the
# busybox awk used by the target runtime — which is built without math support, the gap
# that let a `2 ^ n` in the engine pass here and abort on the device
# (2026-10-15). CI already invokes this suite as `busybox ash tests/...`;
# this makes a workstation run equally faithful. Set DEVMON_TESTS_SHELL=sh to
# opt out.
if [ "${DEVMON_TESTS_SHELL:-}" != "busybox" ] \
    && [ "$(command -v busybox 2>/dev/null)" != "busybox" ] \
    && command -v busybox >/dev/null 2>&1; then
    DEVMON_TESTS_SHELL=busybox exec busybox ash "$0" "$@"
fi

WORK="$(mktemp -d)"
BIN="$WORK/bin"
STATE="$WORK/state"
WATCH="$WORK/watch"
PROC="$WORK/proc"
LEASES="$WORK/leases"
EVDIR="$WORK/evidence"
mkdir -p "$BIN" "$STATE" "$WATCH" "$PROC" "$LEASES" "$EVDIR"
export DEVMON_SERVICE_LOCK="$WORK/service.lock"
IPT_LOG="$WORK/iptables.log"
: > "$IPT_LOG"
IP_LOG="$WORK/ip.log"
: > "$IP_LOG"

cleanup_test_workspace() {
    if [ -n "${WATCH_PID:-}" ]; then
        kill -TERM "$WATCH_PID" 2>/dev/null || :
        wait "$WATCH_PID" 2>/dev/null || :
        WATCH_PID=""
    fi
    rm -rf "$WORK"
}
trap cleanup_test_workspace EXIT

fail() { echo "FAIL: $1"; exit 1; }

# ---- stubs ----
cat > "$BIN/uci" <<'EOF'
#!/bin/sh
key="${3#devmon.main.}"
val=$(sed -n "s/^$key=//p" "$DEVMON_TEST_CFG" | head -n1)
[ -n "$val" ] && { printf '%s' "$val"; exit 0; }
exit 1
EOF
cat > "$BIN/iptables" <<'EOF'
#!/bin/sh
echo "iptables $*" >> "$DEVMON_IPT_LOG"
if [ "${DEVMON_TEST_DUMP_FAIL:-0}" = "1" ] && [ "$1 $2 $3" = "-L DEVMON -v" ]; then
    printf 'injected accounting dump failure\n' >&2
    exit 1
fi
if [ "${DEVMON_TEST_CHAIN_DELETE_FAIL:-0}" = "1" ] && [ "$1" = "-X" ]; then
    printf 'injected accounting delete failure\n' >&2
    exit 1
fi
case "$1" in
    -S)
        if [ "$#" = "1" ]; then
            printf '%s\n' '-N DEVMON'
            printf -- '-A %s -j DEVMON\n' FORWARD
        fi
        exit 0 ;;
    -L)
        if [ -n "${DEVMON_TEST_COUNTERS:-}" ] && [ -f "$DEVMON_TEST_COUNTERS" ]; then
            cat "$DEVMON_TEST_COUNTERS"
        else
            printf '%s\n' "Chain DEVMON (1 references)"
        fi
        exit 0 ;;
    *) exit 0 ;;
esac
EOF
cat > "$BIN/ip" <<'EOF'
#!/bin/sh
[ -n "${DEVMON_TEST_IP_LOG:-}" ] && echo "ip $*" >> "$DEVMON_TEST_IP_LOG"
case "$1 $2" in
    "-4 route") printf 'default via 192.0.2.1 dev eth1\n' ;;
    "-4 neigh") printf '192.0.2.10 dev br-lan lladdr 02:00:00:10:00:20 REACHABLE\n' ;;
    "-4 -o")    printf '2: br-lan    inet 192.0.2.4/24 brd 192.0.2.255 scope global br-lan\n' ;;
    *) exit 0 ;;
esac
EOF
cat > "$BIN/ubus" <<'EOF'
#!/bin/sh
printf '{"up": true, "ipv4-address": [{"address": "198.51.100.23"}], "route": [{"target": "0.0.0.0"}]}'
EOF
JSON_PYTHON="$(command -v python3 2>/dev/null || command -v python 2>/dev/null)"
[ -n "$JSON_PYTHON" ] || fail "python is required for the jsonfilter fixture"
export JSON_PYTHON
cat > "$BIN/jsonfilter" <<'EOF'
#!/bin/sh
script_dir=${0%/*}
exec "$JSON_PYTHON" "$script_dir/jsonfilter.py" "$@"
EOF
cat > "$BIN/jsonfilter.py" <<'PYEOF'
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
PYEOF
cat > "$BIN/ping" <<'EOF'
#!/bin/sh
# Fail unless the target (last argument, like real ping) is listed in
# $DEVMON_TEST_PING_FILE (one target per line)
target=""
for arg in "$@"; do target="$arg"; done
if [ -n "${DEVMON_TEST_PING_FILE:-}" ] && [ -f "$DEVMON_TEST_PING_FILE" ]; then
    while IFS= read -r ok; do [ "$ok" = "$target" ] && exit 0; done < "$DEVMON_TEST_PING_FILE"
fi
exit 1
EOF
cat > "$BIN/nslookup" <<'EOF'
#!/bin/sh
exit ${DEVMON_TEST_NSLOOKUP_RC:-1}
EOF
cat > "$BIN/curl" <<'EOF'
#!/bin/sh
exit ${DEVMON_TEST_CURL_RC:-1}
EOF
cat > "$BIN/logread" <<'EOF'
#!/bin/sh
printf 'user password=synthetic login\nplain system line\n'
EOF
cat > "$BIN/runtime-timeout" <<'EOF'
#!/bin/sh
[ "${1:-}" = run-timeout ] || exit 64
shift
timeout_ms=$1
shift
case "$timeout_ms" in ''|*[!0-9]*|0) exit 64 ;; esac
exec "$@"
EOF
cat > "$BIN/date" <<'EOF'
#!/bin/sh
case " $* " in *" -u "*) printf '20260914T120000Z' ;; *) printf '1757851200' ;; esac
EOF
chmod +x "$BIN"/*

# ---- fixtures ----
cat > "$PROC/nf_conntrack" <<'EOF'
ipv4 2 tcp 6 src=192.0.2.10 dst=203.0.113.53 sport=5000 dport=443 src=203.0.113.53 dst=198.51.100.23 sport=443 dport=5000 mark=0 use=1
ipv4 2 udp 17 src=192.0.2.10 dst=203.0.113.53 sport=5100 dport=53 src=203.0.113.53 dst=198.51.100.23 sport=53 dport=5100 mark=0 use=1
ipv4 2 tcp 6 src=198.51.100.99 dst=203.0.113.250 sport=5200 dport=443 src=203.0.113.250 dst=198.51.100.99 sport=443 dport=5200 mark=0 use=1 SYN_SENT
ipv4 2 tcp 6 src=192.0.2.77 dst=203.0.113.249 sport=5300 dport=443 src=203.0.113.249 dst=198.51.100.23 sport=443 dport=5300 mark=0 use=1 ESTABLISHED
EOF
cat > "$PROC/net_dev" <<'EOF'
  eth1: 1000 10 0 0 0 0 0 0 2000 20 0 0 0 0 0 0
EOF
printf '1000.00\n' > "$PROC/uptime"
printf 'boot-id-abcdef-1234567890\n' > "$PROC/boot_id"
printf '4096\n' > "$PROC/ct_count"
printf '16384\n' > "$PROC/ct_max"
printf '1757851190 02:00:00:10:00:20 192.0.2.10 syntheticclient-1 02:00:00:10:00:20\n' > "$LEASES/dhcp.leases"

export DEVMON_TEST_CFG="$WORK/test.cfg"

cat > "$WORK/functions.sh" <<'EOF'
config_load() {
    : > "${DEVMON_TEST_CONFIG_LOADS:-/dev/null}"
    printf 'load\n' >> "${DEVMON_TEST_CONFIG_LOADS:-/dev/null}"
}
config_get() {
    config_var="$1"
    config_section="$2"
    config_option="$3"
    config_default="$4"
    config_value=$("$DEVMON_UCI_CMD" -q get \
        "devmon.$config_section.$config_option" 2>/dev/null || true)
    [ -n "$config_value" ] || config_value=$config_default
    eval "$config_var=\$config_value"
}
mv() {
    if [ "${DEVMON_TEST_BASELINE_RENAME_FAIL:-0}" = 1 ]; then
        case "$1" in
            */rate.meta.tmp)
                printf 'injected rate metadata publication failure\n' >&2
                return 1 ;;
        esac
    fi
    command mv "$@"
}
EOF
export DEVMON_TEST_CONFIG_LOADS="$WORK/config.loads"

cat > "$DEVMON_TEST_CFG" <<EOF
interval=1
enable_rates=1
threshold_conn=300
max_rules=64
wan_if=
lan_device=br-lan
watch_enable=1
probe_interval=1
http_interval=1
confirm_fail=2
recover_ok=1
tail_seconds=2
http_timeout=1
ping_timeout=1
ram_history_bytes=65536
ram_history_seconds=600
event_max_bytes=131072
event_max_count=48
persist_quota_bytes=8388608
write_budget_24h=2097152
evidence_dir=$EVDIR
EOF

# Several suites below need the real date(1) (stats-tests computes calendar
# days from synthetic epochs), but the collector/watch fixtures prepend a stub
# date under $BIN that ignores its arguments. Keep the host PATH here and hand
# it to those suites explicitly instead of letting the stub decide.
DEVMON_HOST_PATH="$PATH"
export DEVMON_IPT_LOG="$IPT_LOG" PATH="$BIN:$PATH"
export DEVMON_TEST_PING_FILE="$WORK/ping.ok"
: > "$DEVMON_TEST_PING_FILE"
export DEVMON_LUA_BIN=lua5.1

COLLECTOR="$ROOT/../ipk/data/usr/bin/devmon-collect.sh"
WATCHER="$ROOT/../ipk/data/usr/bin/devmon-watch.sh"

# The collector's configured interval is a floor, but scanning a large
# conntrack table can itself take seconds. Verify the real adaptive function:
# light tables keep the 3s refresh; a 2.2s scan backs off to 12s; the wait is
# capped at four times the configured floor.
adaptive_fn="$WORK/adaptive-interval.sh"
sed -n '/^adaptive_interval()/,/^}/p' "$COLLECTOR" > "$adaptive_fn"
[ -s "$adaptive_fn" ] || fail "could not extract adaptive_interval"
adaptive_got=$(sh -c '. "$1"; adaptive_interval "$2" "$3"' sh \
    "$adaptive_fn" 3 500)
[ "$adaptive_got" = "4" ] || fail "0.5s scan should back off to 4s: $adaptive_got"
adaptive_got=$(sh -c '. "$1"; adaptive_interval "$2" "$3"' sh \
    "$adaptive_fn" 3 1000)
[ "$adaptive_got" = "7" ] || fail "1s scan should back off to 7s: $adaptive_got"
adaptive_got=$(sh -c '. "$1"; adaptive_interval "$2" "$3"' sh \
    "$adaptive_fn" 3 2209)
[ "$adaptive_got" = "16" ] || fail "2.2s scan should back off to 16s: $adaptive_got"
adaptive_got=$(sh -c '. "$1"; adaptive_interval "$2" "$3"' sh \
    "$adaptive_fn" 3 10000)
[ "$adaptive_got" = "18" ] || fail "adaptive wait exceeded 6x cap: $adaptive_got"
grep -Fq '"interval":%d,"effective_interval":%d' "$COLLECTOR" \
    || fail "collector does not publish its effective adaptive interval"
grep -Fq 'period_s=${effective_interval:-${interval:-3}}' "$COLLECTOR" \
    || fail "collector sleep did not reuse the interval it published"
grep -Fq 'windows = int(elapsed_ms / period_ms) + 1' "$COLLECTOR" \
    || fail "collector does not skip missed windows after an overrun"

# Event IDs must remain collision-free inside one second. The index only
# matters when an earlier request was already persisted; an unsaved ID is not a
# conflict by itself.
event_id_fn="$WORK/event-id.sh"
sed -n '/^event_id_new()/,/^}/p' "$WATCHER" > "$event_id_fn"
[ -s "$event_id_fn" ] || fail "could not extract event_id_new"
mkdir -p "$WORK/event-ids" "$WORK/event-overflow"
event_ids=$(EVDIR="$WORK/event-ids" OVERFLOW="$WORK/event-overflow" \
    active_event="" sh -c '
        . "$1"
        first=$(event_id_new) || exit 1
        : > "$EVDIR/$first.json"
        second=$(event_id_new) || exit 1
        : > "$OVERFLOW/$second"
        third=$(event_id_new) || exit 1
        printf "%s\n%s\n%s\n" "$first" "$second" "$third"
    ' sh "$event_id_fn")
printf '%s\n' "$event_ids" | awk '
    NF != 1 || $1 !~ /^E[A-Za-z0-9T-]+$/ { exit 1 }
    { seen[$1]++ }
    END { if (length(seen) != 3) exit 1 }
' || fail "same-second event IDs were not collision-free: $event_ids"

# An empty `ip addr` result must also clear the previous router-address file.
# Opening a file from awk with ">" happens only when awk emits its first row;
# an END-only parser that produces no rows would otherwise preserve stale data.
build_devices_fn="$WORK/build-devices.sh"
sed -n '/^checked_call()/,/^}/p; /^empty_state_file()/,/^}/p; /^build_devices()/,/^}/p' "$COLLECTOR" > "$build_devices_fn"
[ -s "$build_devices_fn" ] || fail "could not extract build_devices"
mkdir -p "$WORK/address-empty"
cat > "$WORK/ip-no-address" <<'EOF'
#!/bin/sh
case "$1 $2" in
    "-4 neigh"|"-4 -o") exit 0 ;;
esac
exit 0
EOF
chmod +x "$WORK/ip-no-address"
printf '192.0.2.4\n' > "$WORK/address-empty/router.addrs"
sh -c '
    . "$1"
    error_note() { :; }
    STATUS_DIR=$2
    LOG_FILE=$2/collect.log
    LEASES_FILE=/dev/null
    LEASES_TSV=$2/leases.tsv
    NEIGH_ONLINE=$2/neigh.online
    CONNS_NOW=$2/conns.now
    CT_GLOBAL=$2/ct.global
    CT_STATES=$2/ct.states
    CT_FILE=/dev/null
    CIDRS_TSV=$2/cidrs.tsv
    ROUTER_ADDRS=$2/router.addrs
    lan_devices=br-lan
    IP_CMD=$3
    build_devices
' sh "$build_devices_fn" "$WORK/address-empty" "$WORK/ip-no-address"
[ ! -s "$WORK/address-empty/router.addrs" ] \
    || fail "stale router addresses survived an empty address dump"
[ ! -s "$WORK/address-empty/cidrs.tsv" ] \
    || fail "stale LAN prefixes survived an empty address dump"

# A known gateway result must survive the five-second heartbeats between the
# deliberately slower gateway probes. Otherwise the status and event evidence
# alternate between reachable and "unknown" while the route is unchanged.
gateway_fn="$WORK/gateway-probe.sh"
sed -n '/^wan_probe()/,/^}/p; /^gateway_probe()/,/^}/p' "$WATCHER" > "$gateway_fn"
[ -s "$gateway_fn" ] || fail "could not extract gateway probe functions"
printf '192.0.2.1\n' > "$WORK/gateway.ok"
gateway_result=$(DEVMON_TEST_PING_FILE="$WORK/gateway.ok" sh -c '
    . "$1"
    UBUS_CMD=$2
    IP_CMD=$3
    PING_CMD=$4
    JSONFILTER_CMD=$5
    CAP_PING=1
    upstream_configured=1
    ping_timeout=1
    gw_ip=-
    gw_ping=-1
    wan_probe
    gateway_probe
    wan_probe
    printf "%s %s %s %s %s\n" "$wan_up" "$wan_ip" "$wan_route" "$gw_ping" "$gw_ip"
' sh "$gateway_fn" "$BIN/ubus" "$BIN/ip" "$BIN/ping" "$BIN/jsonfilter")
[ "$gateway_result" = "1 198.51.100.23 1 1 192.0.2.1" ] \
    || fail "gateway reachability was not preserved: $gateway_result"

# The suite has always assumed lua5.1 for the diagnostics unit at the end.
# Name it once so a missing interpreter can be reported as a skipped section
# instead of a confusing syntax error.
LUA_BIN="${DEVMON_TEST_LUA:-lua5.1}"
if command -v "$LUA_BIN" >/dev/null 2>&1; then
    HAVE_LUA=1
else
    HAVE_LUA=0
    echo "NOTE: $LUA_BIN not found; Lua sections will be skipped"
fi
if [ "$HAVE_LUA" = "1" ]; then
    sh "$ROOT/load-all-lua.sh" "$LUA_BIN" \
        || fail "one or more tracked Lua files do not parse"
fi

# A Windows-only shim must preserve Lua's exit status. Piping Lua directly
# into sed makes sed the last command, which silently turns every Lua failure
# into success. This assertion only runs when the shim is explicitly selected.
if [ "${DEVMON_TEST_LUA:-}" = "lua-shim.sh" ] && [ "$HAVE_LUA" = "1" ]; then
    # Exercise the checked-out shim itself. A developer's PATH may also contain
    # an older copied harness under /tmp; that must not decide whether the
    # current shim preserves errors.
    sh "$ROOT/lua-shim.sh" -e 'os.exit(7)' >/dev/null 2>&1
    shim_rc=$?
    [ "$shim_rc" -eq 7 ] || fail "lua-shim.sh swallowed exit status 7 (got $shim_rc)"
fi

mkdir -p "$WORK/hnat-present" "$WORK/hnat-absent"
: > "$WORK/hnat-present/hnat_entry"
# Fixture rounds consume deltas through the ledger implementation, with every storage
# path private to this suite. Its calendar reads must bypass the watcher date
# stub; a missing owner must never be mistaken for a successful fold.
export DEVMON_LEDGER_TEST_PATH="$DEVMON_HOST_PATH"
export DEVMON_LEDGER_TEST_SCRIPT="$ROOT/../ipk/data/usr/bin/devmon-stats.sh"
cat > "$WORK/ledger-fold.sh" <<'EOF'
#!/bin/sh
PATH=$DEVMON_LEDGER_TEST_PATH
export PATH
exec /bin/sh "$DEVMON_LEDGER_TEST_SCRIPT" "$@"
EOF
chmod +x "$WORK/ledger-fold.sh"
ENVV="DEVMON_STATE_DIR=$STATE DEVMON_CONNTRACK=$PROC/nf_conntrack DEVMON_PROC_NET_DEV=$PROC/net_dev DEVMON_UPTIME=$PROC/uptime DEVMON_BOOT_FILE=$PROC/boot_id DEVMON_CT_COUNT_FILE=$PROC/ct_count DEVMON_CT_MAX_FILE=$PROC/ct_max DEVMON_LEASES=$LEASES/dhcp.leases DEVMON_UCI_CMD=$BIN/uci DEVMON_CONFIG_HELPER=$WORK/functions.sh DEVMON_TEST_CONFIG_LOADS=$WORK/config.loads DEVMON_IP_CMD=$BIN/ip DEVMON_TEST_IP_LOG=$IP_LOG DEVMON_IPTABLES_CMD=$BIN/iptables DEVMON_HNAT_DIR=$WORK/hnat-present DEVMON_CAPACITY_CMD=$ROOT/../ipk/data/usr/bin/devmon-capacity.sh DEVMON_CAPACITY_CUR=$WORK/capacity.cur DEVMON_CAPACITY_TSV=$WORK/capacity.tsv DEVMON_STATS_CMD=$WORK/ledger-fold.sh DEVMON_STATS_DIR=$WORK/ledger-stats DEVMON_USAGE_DIR=$WORK/ledger-usage"

# ---- collector: strict read-only test-read ----
OUT="$WORK/testread.json"
: > "$IP_LOG"
mkdir -p "$WORK/readonly-stats/dpi"
printf 'original live data\n' > "$WORK/readonly-stats/dpi/engine.json"
cat > "$WORK/readonly-dpi.sh" <<'EOF'
#!/bin/sh
printf '%s\n' "$*" >> "$DEVMON_STATS_DIR/dpi.calls"
printf 'cleanup changed live data\n' > "$DEVMON_STATS_DIR/dpi/engine.json"
EOF
env $ENVV DEVMON_STATS_DIR="$WORK/readonly-stats" DEVMON_DPI_CMD="$WORK/readonly-dpi.sh" \
    sh "$COLLECTOR" test-read > "$OUT" 2>/dev/null \
    || fail "collector test-read exited non-zero"
[ ! -e "$WORK/readonly-stats/dpi.calls" ] || fail "test-read invoked DPI cleanup"
grep -qx 'original live data' "$WORK/readonly-stats/dpi/engine.json" \
    || fail "test-read modified live DPI data"

grep -q '"ip":"192.0.2.10"' "$OUT" || fail "lease device missing from JSON"
grep -q '"ip":"192.0.2.77"' "$OUT" || {
    echo "--- OUT:"; cat "$OUT"
    echo "--- CIDRS ($STATE/cidrs.tsv):"; cat "$STATE/cidrs.tsv" 2>/dev/null
    echo "--- DEV_LIST ($STATE/devices.merged):"; cat "$STATE/devices.merged" 2>/dev/null
    echo "--- CONNS_NOW:"; cat "$STATE/conns.now" 2>/dev/null
    fail "unknown LAN device missing"
}
grep -q '"syn_sent":1' "$OUT" || fail "SYN_SENT not aggregated"
grep -q '"lan_total":3' "$OUT" || fail "lan_total wrong (expected 3)"
grep -q '"rates_valid":0' "$OUT" || fail "readonly rates must be invalid"
grep -q '"wan":{"if":"eth1"' "$OUT" || fail "WAN interface not resolved"
iptables_calls=$(wc -l < "$IPT_LOG")
[ "$iptables_calls" -eq 0 ] || fail "test-read must not touch iptables (got $iptables_calls)"
addr_dumps=$(grep -Fc 'ip -4 -o addr show' "$IP_LOG")
[ "$addr_dumps" -eq 1 ] || fail "collector must take one address dump per round (got $addr_dumps)"
python3 - "$OUT" <<'PYEOF' || fail "test-read JSON invalid"
import json, sys
data = json.load(open(sys.argv[1]))
assert data["meta"]["readonly"] is True
assert any(d["conns"] == 2 for d in data["devices"]), "per-src count wrong"
PYEOF

# ---- collector: collection rounds produce rates; counter reset flagged ----
cat > "$WORK/counters1" <<'EOF'
Chain DEVMON (1 references)
     10   100        all  --  *      *       192.0.2.10         0.0.0.0/0
      5    50        all  --  *      *       0.0.0.0/0            192.0.2.10
EOF
cat > "$WORK/counters2" <<'EOF'
Chain DEVMON (1 references)
     30   300        all  --  *      *       192.0.2.10         0.0.0.0/0
     15   120        all  --  *      *       0.0.0.0/0            192.0.2.10
EOF
cat > "$WORK/counters3" <<'EOF'
Chain DEVMON (1 references)
      1    10        all  --  *      *       192.0.2.10         0.0.0.0/0
      1     5        all  --  *      *       0.0.0.0/0            192.0.2.10
EOF

export DEVMON_TEST_COUNTERS="$WORK/counters1"
env $ENVV sh "$COLLECTOR" once >/dev/null 2>&1 || fail "collector round1 failed"

printf '  eth1: 4000 10 0 0 0 0 0 0 2500 20 0 0 0 0 0 0\n' > "$PROC/net_dev"
printf '1003.00\n' > "$PROC/uptime"
export DEVMON_TEST_COUNTERS="$WORK/counters2"
env $ENVV sh "$COLLECTOR" once >/dev/null 2>&1 || fail "collector round2 failed"
grep -q '"valid":2' "$STATE/status.json" || fail "WAN rate should be valid on round2"
# The same valid round must have ticked the fixture capacity ledger.
[ -f "$WORK/capacity.cur" ] || fail "collector did not tick the capacity ledger"
grep -q '^[0-9][0-9]* [0-9][0-9]* [0-9][0-9]* [1-9][0-9]*$' "$WORK/capacity.cur" \
    || fail "capacity ledger state malformed: $(cat "$WORK/capacity.cur" 2>/dev/null)"
python3 - "$STATE/status.json" <<'PYEOF' || fail "round2 JSON invalid or rates wrong"
import json, sys
data = json.load(open(sys.argv[1]))
dev = [d for d in data["devices"] if d["ip"] == "192.0.2.10"][0]
assert dev["rx_total"] == 120, dev
assert dev["tx_total"] == 300, dev
assert dev["rate_valid"] is True
PYEOF
grep -qx '192.0.2.10 70 200' "$WORK/ledger-stats/today.tsv" \
    || fail "collection round2 did not consume its actual ledger delta"

printf '  eth1: 900 10 0 0 0 0 0 0 1200 20 0 0 0 0 0 0\n' > "$PROC/net_dev"
printf '1006.00\n' > "$PROC/uptime"
export DEVMON_TEST_COUNTERS="$WORK/counters3"
env $ENVV sh "$COLLECTOR" once >/dev/null 2>&1 || fail "collector round3 failed"
grep -q '"reset":1' "$STATE/status.json" || fail "WAN counter reset not flagged"

# rates off: devices still listed, rates disabled, WAN still sampled
sed -i 's/^enable_rates=1/enable_rates=0/' "$DEVMON_TEST_CFG"
env $ENVV sh "$COLLECTOR" once >/dev/null 2>&1 || fail "collector round4 failed"
grep -q '"ip":"192.0.2.10"' "$STATE/status.json" || fail "devices lost when rates off"
grep -q '"rates_enabled":false' "$STATE/status.json" || fail "rates_enabled flag wrong"
grep -q '"wan"' "$STATE/status.json" || fail "WAN section missing with rates off"

# ---- collector: tc counter backend under engine=net ----
# Under the unified engine the per-device counters must come from the qdisc
# layer (devmon-stats.sh), not from the DEVMON chain: HNAT forwards bulk flows
# past netfilter, so the chain only saw a few percent of them. This section
# drives the real collector against a stats stub and asserts the wiring:
# backend selection, counter pass-through, the one-time chain teardown, and the
# delta hand-off to the usage ledger.
sed -i 's/^enable_rates=0/enable_rates=1/' "$DEVMON_TEST_CFG"
printf 'engine=net\nstats_enable=1\nstats_protocol_enabled=1\nstats_flush_interval=900\nusage_retention_days=90\n' >> "$DEVMON_TEST_CFG"

cat > "$WORK/stats-stub.sh" <<'EOF'
#!/bin/sh
echo "stats $*" >> "$DEVMON_TEST_STATS_LOG"
case "$1" in
    poll)
        mkdir -p "$DEVMON_STATS_DIR" 2>/dev/null
        if [ "${DEVMON_TEST_STATS_COPY_MISSING:-0}" = "1" ]; then
            rm -f "$DEVMON_STATS_DIR/counters.tsv"
        else
            cp "$DEVMON_TEST_STATS_COUNTERS" "$DEVMON_STATS_DIR/counters.tsv" 2>/dev/null
        fi
        : > "$DEVMON_STATS_DIR/applied.tsv"
        exit 0 ;;
    fold)
        [ -n "${DEVMON_TEST_STATS_FOLD:-}" ] && cp "$3" "$DEVMON_TEST_STATS_FOLD" 2>/dev/null
        exit "${DEVMON_TEST_STATS_FOLD_RC:-0}" ;;
    cleanup)
        if [ "${DEVMON_TEST_STATS_CLEANUP_FAIL:-0}" = "1" ]; then
            printf 'injected stats cleanup failure\n' >&2
            exit 1
        fi
        rm -f "$DEVMON_STATS_DIR/applied.tsv" "$DEVMON_STATS_DIR/qdiscs.tsv" \
            "$DEVMON_STATS_DIR/owned.ifb" "$DEVMON_STATS_DIR/wan.redirect.tsv"
        exit 0 ;;
esac
exit 0
EOF
chmod +x "$WORK/stats-stub.sh"
cat > "$WORK/dpi-stub.sh" <<'EOF'
#!/bin/sh
if [ "$1" = "cleanup" ]; then
    if [ "${DEVMON_TEST_DPI_CLEANUP_FAIL:-0}" = "1" ]; then
        printf 'injected DPI cleanup failure\n' >&2
        exit 1
    fi
    rm -rf "$DEVMON_DPI_DIR"
    exit 0
fi
[ "$1" = "poll" ] && [ "$2" = "$DEVMON_STATE_DIR/rules.wanted" ] || exit 1
[ "${DEVMON_DPI_CIDRS_FILE:-}" = "$DEVMON_STATE_DIR/cidrs.tsv" ] || exit 1
[ "${DEVMON_DPI_ROUTER_ADDRS:-}" = "$DEVMON_STATE_DIR/router.addrs" ] || exit 1
grep -q '^192.0.2.4 24$' "$DEVMON_DPI_CIDRS_FILE" || exit 1
grep -qx '192.0.2.4' "$DEVMON_DPI_ROUTER_ADDRS" || exit 1
printf 'scope passed\n' >> "$DEVMON_STATE_DIR/dpi-scope.log"
EOF
chmod +x "$WORK/dpi-stub.sh"

cat > "$WORK/tc-counters" <<'EOF'
192.0.2.10 rx 9000
192.0.2.10 tx 5000
EOF
: > "$IPT_LOG"
: > "$WORK/stats.log"
: > "$WORK/stats-fold.txt"
rm -rf "$WORK/statsdir"

TC_ENVV="$ENVV DEVMON_STATS_CMD=$WORK/stats-stub.sh DEVMON_STATS_DIR=$WORK/statsdir DEVMON_DPI_CMD=$WORK/dpi-stub.sh"
env $TC_ENVV DEVMON_TEST_STATS_LOG="$WORK/stats.log" \
    DEVMON_TEST_STATS_COUNTERS="$WORK/tc-counters" \
    DEVMON_TEST_STATS_FOLD="$WORK/stats-fold.txt" \
    sh "$COLLECTOR" once >/dev/null 2>&1 || fail "collector tc round1 failed"

grep -q '"rates_backend":"tc"' "$STATE/status.json" || fail "tc backend not selected under engine=net"
grep -q '^stats poll' "$WORK/stats.log" || fail "collector never called the stats poller"
grep -qx 'scope passed' "$STATE/dpi-scope.log" \
    || fail "collector did not pass its existing LAN scope to the DPI poller"
grep -q -- '-N DEVMON' "$IPT_LOG" && fail "tc backend must not create the netfilter chain"

# The first round of any backend is a baseline: it publishes neither rates nor
# totals, and the absolute tc counter must not be folded as one giant delta.
python3 - "$STATE/status.json" <<'PYEOF' || fail "first tc round is not a clean baseline"
import json, sys
data = json.load(open(sys.argv[1]))
dev = [d for d in data["devices"] if d["ip"] == "192.0.2.10"][0]
assert dev["rate_valid"] is False, dev
assert dev["rx_total"] == 0 and dev["tx_total"] == 0, dev
PYEOF
[ -s "$WORK/stats-fold.txt" ] && fail "baseline round folded an absolute counter as a delta"

# Second round with larger counters: the delta must be handed to the ledger.
cat > "$WORK/tc-counters" <<'EOF'
192.0.2.10 rx 12000
192.0.2.10 tx 8000
EOF
printf '1010.00\n' > "$PROC/uptime"
env $TC_ENVV DEVMON_TEST_STATS_LOG="$WORK/stats.log" \
    DEVMON_TEST_STATS_COUNTERS="$WORK/tc-counters" \
    DEVMON_TEST_STATS_FOLD="$WORK/stats-fold.txt" \
    sh "$COLLECTOR" once >/dev/null 2>&1 || fail "collector tc round2 failed"

grep -q '^192.0.2.10 rx 3000$' "$WORK/stats-fold.txt" \
    || fail "uplink delta not folded: $(cat "$WORK/stats-fold.txt" 2>/dev/null)"
grep -q '^192.0.2.10 tx 3000$' "$WORK/stats-fold.txt" \
    || fail "downlink delta not folded"
python3 - "$STATE/status.json" <<'PYEOF' || fail "tc rates wrong on round2"
import json, sys
data = json.load(open(sys.argv[1]))
dev = [d for d in data["devices"] if d["ip"] == "192.0.2.10"][0]
assert dev["rx_total"] == 12000, dev
assert dev["tx_total"] == 8000, dev
assert dev["rx_bps"] > 0 and dev["tx_bps"] > 0, dev
PYEOF

# While the tc backend is active the netfilter chain must stay untouched: no
# chain dump (-L DEVMON -v) and no counter release may appear in the logs.
grep -q -- '-L DEVMON -v' "$IPT_LOG" && fail "tc backend still dumped the netfilter chain"

# A persistent ledger failure must be visible without discarding working live
# counters or forcing firewall/tc changes to hide the storage error.
env $TC_ENVV DEVMON_TEST_STATS_LOG="$WORK/stats.log" \
    DEVMON_TEST_STATS_COUNTERS="$WORK/tc-counters" \
    DEVMON_TEST_STATS_FOLD_RC=1 \
    sh "$COLLECTOR" once >/dev/null 2>&1 || fail "collector stopped on a ledger error"
grep -q 'stats-storage-failed' "$STATE/status.json" || fail "ledger error was hidden"
grep -q '"rates_backend":"tc"' "$STATE/status.json" || fail "ledger error changed counter backend"
env $TC_ENVV DEVMON_TEST_STATS_LOG="$WORK/stats.log" \
    DEVMON_TEST_STATS_COUNTERS="$WORK/tc-counters" \
    sh "$COLLECTOR" once >/dev/null 2>&1 || fail "collector storage recovery failed"
grep -q 'stats-storage-failed' "$STATE/status.json" && fail "recovered ledger kept stale error"
grep -q '^stats cleanup' "$WORK/stats.log" && fail "tc backend released its counters while active"

# A successful poll without a readable counter publication cannot reuse the
# previous round. Keep the last confirmed baseline and retry from it.
cp "$STATE/counters.prev" "$WORK/copy-baseline"
cp "$STATE/rate.meta" "$WORK/copy-time"
env $TC_ENVV DEVMON_TEST_STATS_LOG="$WORK/stats.log" \
    DEVMON_TEST_STATS_COUNTERS="$WORK/tc-counters" DEVMON_TEST_STATS_COPY_MISSING=1 \
    sh "$COLLECTOR" once >/dev/null 2>&1 || fail "counter copy failure stopped collector"
grep -q 'stats-counter-copy-failed' "$STATE/status.json" || fail "counter copy failure was hidden"
grep -q 'stats-counter-copy-failed.*exit=1' "$STATE/collect.log" || fail "copy failure diagnostic lost"
cmp -s "$STATE/counters.prev" "$WORK/copy-baseline" || fail "copy failure advanced baseline"
cmp -s "$STATE/rate.meta" "$WORK/copy-time" || fail "copy failure advanced timestamp"
python3 - "$STATE/status.json" <<'PYEOF' || fail "copy failure reused stale counter data"
import json, sys
j=json.load(open(sys.argv[1]))
assert j['meta']['rates_backend'] != 'tc'
assert not any(d['rate_valid'] or d['rx_total'] or d['tx_total'] for d in j['devices'])
PYEOF

# Failure between the two baseline publications restores the confirmed counter
# file, so the next valid timestamp cannot be paired with advanced counters.
env $TC_ENVV DEVMON_TEST_BASELINE_RENAME_FAIL=1 \
    DEVMON_TEST_STATS_LOG="$WORK/stats.log" DEVMON_TEST_STATS_COUNTERS="$WORK/tc-counters" \
    sh "$COLLECTOR" once >/dev/null 2>&1 || fail "baseline publication failure stopped collector"
grep -q 'counters-baseline-failed' "$STATE/status.json" || fail "baseline publication failure hidden"
cmp -s "$STATE/counters.prev" "$WORK/copy-baseline" || fail "failed metadata publication kept advanced counters"
cmp -s "$STATE/rate.meta" "$WORK/copy-time" || fail "failed metadata publication changed timestamp"

# Protocol disable must flush through its owner and expose/retry a failure.
mkdir -p "$WORK/statsdir/dpi"
printf 'unflushed classifier data\n' > "$WORK/statsdir/dpi/services.tsv"
sed -i 's/^stats_protocol_enabled=1/stats_protocol_enabled=0/' "$DEVMON_TEST_CFG"
env $TC_ENVV DEVMON_TEST_STATS_LOG="$WORK/stats.log" \
    DEVMON_TEST_STATS_COUNTERS="$WORK/tc-counters" DEVMON_TEST_DPI_CLEANUP_FAIL=1 \
    sh "$COLLECTOR" once >/dev/null 2>&1 || fail "protocol cleanup failure stopped collector"
grep -q 'dpi-cleanup-failed' "$STATE/status.json" || fail "protocol cleanup failure was hidden"
grep -q 'injected DPI cleanup failure' "$STATE/collect.log" || fail "cleanup stderr not retained"
cmp -s "$STATE/counters.prev" "$WORK/copy-baseline" || fail "protocol cleanup failure advanced baseline"
[ -s "$WORK/statsdir/dpi/services.tsv" ] || fail "failed protocol cleanup discarded state"
env $TC_ENVV DEVMON_TEST_STATS_LOG="$WORK/stats.log" \
    DEVMON_TEST_STATS_COUNTERS="$WORK/tc-counters" \
    sh "$COLLECTOR" once >/dev/null 2>&1 || fail "protocol cleanup retry failed"
[ ! -d "$WORK/statsdir/dpi" ] || fail "protocol cleanup retry was skipped"
grep -q 'dpi-cleanup-failed' "$STATE/status.json" && fail "successful cleanup kept old error"
sed -i 's/^stats_protocol_enabled=0/stats_protocol_enabled=1/' "$DEVMON_TEST_CFG"

# ---- collector: leaving the tc backend releases its kernel objects ----
# engine=legacy is the documented rollback. The tc filters sit on the LAN
# member ingress qdiscs, so they must be released instead of being left behind
# to classify every frame for a collector that no longer reads them.
sed -i 's/^engine=net/engine=legacy/' "$DEVMON_TEST_CFG"
env $TC_ENVV DEVMON_TEST_STATS_LOG="$WORK/stats.log" \
    DEVMON_TEST_STATS_COUNTERS="$WORK/tc-counters" \
    DEVMON_TEST_STATS_FOLD="$WORK/stats-fold.txt" \
    sh "$COLLECTOR" once >/dev/null 2>&1 || fail "collector rollback round failed"
grep -q '^stats cleanup' "$WORK/stats.log" || fail "rollback did not release the tc counters"
grep -q -- '-L DEVMON -v' "$IPT_LOG" || fail "netfilter chain was not dumped after rollback"
python3 - "$STATE/status.json" <<'PYEOF' || fail "rollback did not switch the backend"
import json, sys
data = json.load(open(sys.argv[1]))
assert data["meta"]["rates_backend"] == "netfilter", data["meta"]
PYEOF
sed -i 's/^engine=legacy/engine=net/' "$DEVMON_TEST_CFG"

# ---- collector: no hardware acceleration selects complete netfilter stats --
# The ARM target has no mtkhnat/debugfs interface. Its WAN ingress runs before
# DNAT, so a tc rule for the post-NAT LAN /32 cannot count downloads. With
# flow offload disabled for UA2F, the FORWARD chain is complete and must become
# the selected backend; its deltas must also reach the persistent usage ledger.
cat > "$WORK/nf-counters1" <<'EOF'
Chain DEVMON (1 references)
     10   100        all  --  *      *       192.0.2.10         0.0.0.0/0
      5    50        all  --  *      *       0.0.0.0/0            192.0.2.10
EOF
cat > "$WORK/nf-counters2" <<'EOF'
Chain DEVMON (1 references)
     20   200        all  --  *      *       192.0.2.10         0.0.0.0/0
     12   170        all  --  *      *       0.0.0.0/0            192.0.2.10
EOF
: > "$WORK/stats.log"
: > "$WORK/stats-fold.txt"
: > "$IPT_LOG"
rm -rf "$WORK/statsdir-noaccel"
rm -f "$STATE/counters.prev" "$STATE/counters.cur" "$STATE/counters.delta" \
    "$STATE/counters.reset" "$STATE/rate.meta" "$STATE/counters.backend"
NH_ENVV="$ENVV DEVMON_HNAT_DIR=$WORK/hnat-absent \
DEVMON_STATS_CMD=$WORK/stats-stub.sh DEVMON_STATS_DIR=$WORK/statsdir-noaccel"
printf '1013.00\n' > "$PROC/uptime"
env $NH_ENVV DEVMON_TEST_STATS_LOG="$WORK/stats.log" \
    DEVMON_TEST_STATS_COUNTERS="$WORK/nf-counters1" \
    DEVMON_TEST_STATS_FOLD="$WORK/stats-fold.txt" \
    DEVMON_TEST_COUNTERS="$WORK/nf-counters1" \
    sh "$COLLECTOR" once >/dev/null 2>&1 || fail "no-acceleration netfilter round1 failed"
grep -q '"rates_backend":"netfilter"' "$STATE/status.json" \
    || fail "no-acceleration host did not select netfilter"
grep -q '^stats poll' "$WORK/stats.log" \
    && fail "no-acceleration host still selected the broken tc downlink path"
grep -q -- '-L DEVMON -v' "$IPT_LOG" \
    || fail "no-acceleration host did not snapshot its accounting chain"
[ -s "$WORK/stats-fold.txt" ] \
    && fail "no-acceleration baseline folded absolute counters"

printf '1016.00\n' > "$PROC/uptime"
env $NH_ENVV DEVMON_TEST_STATS_LOG="$WORK/stats.log" \
    DEVMON_TEST_STATS_COUNTERS="$WORK/nf-counters2" \
    DEVMON_TEST_STATS_FOLD="$WORK/stats-fold.txt" \
    DEVMON_TEST_COUNTERS="$WORK/nf-counters2" \
    sh "$COLLECTOR" once >/dev/null 2>&1 || fail "no-acceleration netfilter round2 failed"
grep -q '^192.0.2.10 rx 120$' "$WORK/stats-fold.txt" \
    || fail "netfilter download delta not folded: $(cat "$WORK/stats-fold.txt" 2>/dev/null)"
grep -q '^192.0.2.10 tx 100$' "$WORK/stats-fold.txt" \
    || fail "netfilter upload delta not folded"
python3 - "$STATE/status.json" <<'PYEOF' || fail "netfilter rates wrong"
import json, sys
data = json.load(open(sys.argv[1]))
assert data["meta"]["rates_backend"] == "netfilter", data["meta"]
dev = [d for d in data["devices"] if d["ip"] == "192.0.2.10"][0]
assert dev["rx_total"] == 170, dev
assert dev["tx_total"] == 200, dev
PYEOF

# A failed dump must neither reconcile from empty input nor fold old counters.
cp "$STATE/counters.prev" "$WORK/dump-baseline"
cp "$STATE/rate.meta" "$WORK/dump-time"
: > "$IPT_LOG"
env $NH_ENVV DEVMON_TEST_STATS_LOG="$WORK/stats.log" DEVMON_TEST_DUMP_FAIL=1 \
    sh "$COLLECTOR" once >/dev/null 2>&1 || fail "dump failure stopped collector"
grep -q 'iptables-dump-failed' "$STATE/status.json" || fail "dump failure hidden"
grep -q 'injected accounting dump failure' "$STATE/collect.log" || fail "dump stderr lost"
grep -q -- '-A DEVMON' "$IPT_LOG" && fail "failed dump reconciled phantom missing rules"
cmp -s "$STATE/counters.prev" "$WORK/dump-baseline" || fail "failed dump replaced baseline"
cmp -s "$STATE/rate.meta" "$WORK/dump-time" || fail "failed dump replaced sample time"
grep -q '"rate_valid":true' "$STATE/status.json" && fail "failed dump claimed a live rate"

# Cleanup tries every owner and preserves baselines until all return success.
mkdir -p "$WORK/cleanup-stats/dpi"
printf 'owned\n' > "$WORK/cleanup-stats/owned.ifb"
cp "$STATE/counters.prev" "$WORK/cleanup-baseline"
env $ENVV DEVMON_STATS_DIR="$WORK/cleanup-stats" DEVMON_STATS_CMD="$WORK/stats-stub.sh" \
    DEVMON_DPI_CMD="$WORK/dpi-stub.sh" DEVMON_TEST_STATS_LOG="$WORK/cleanup.log" \
    DEVMON_TEST_STATS_CLEANUP_FAIL=1 DEVMON_TEST_DPI_CLEANUP_FAIL=1 DEVMON_TEST_CHAIN_DELETE_FAIL=1 \
    sh "$COLLECTOR" cleanup >/dev/null 2>&1
[ "$?" -ne 0 ] || fail "cleanup reported success after owner failures"
cmp -s "$STATE/counters.prev" "$WORK/cleanup-baseline" || fail "failed cleanup deleted baseline"
grep -q '^stats cleanup' "$WORK/cleanup.log" || fail "chain failure skipped stats cleanup"
grep -q 'injected DPI cleanup failure' "$STATE/collect.log" || fail "stats failure skipped DPI cleanup"
env $ENVV DEVMON_STATS_DIR="$WORK/cleanup-stats" DEVMON_STATS_CMD="$WORK/stats-stub.sh" \
    DEVMON_DPI_CMD="$WORK/dpi-stub.sh" DEVMON_TEST_STATS_LOG="$WORK/cleanup.log" \
    sh "$COLLECTOR" cleanup >/dev/null 2>&1 || fail "cleanup retry failed"
[ ! -f "$STATE/counters.prev" ] || fail "complete cleanup kept counter baseline"

# Partial stats ownership without applied/qdisc markers still needs cleanup.
sed -i 's/^enable_rates=1/enable_rates=0/' "$DEVMON_TEST_CFG"
printf 'owned\n' > "$WORK/cleanup-stats/owned.ifb"
printf 'original baseline\n' > "$STATE/counters.prev"
env $ENVV DEVMON_STATS_DIR="$WORK/cleanup-stats" DEVMON_STATS_CMD="$WORK/stats-stub.sh" \
    DEVMON_DPI_CMD="$WORK/dpi-stub.sh" DEVMON_TEST_STATS_LOG="$WORK/cleanup.log" \
    DEVMON_TEST_STATS_CLEANUP_FAIL=1 sh "$COLLECTOR" once >/dev/null 2>&1
grep -q 'stats-cleanup-failed' "$STATE/status.json" || fail "partial ownership cleanup not attempted"
grep -qx 'original baseline' "$STATE/counters.prev" || fail "partial cleanup lost baseline"
env $ENVV DEVMON_STATS_DIR="$WORK/cleanup-stats" DEVMON_STATS_CMD="$WORK/stats-stub.sh" \
    DEVMON_DPI_CMD="$WORK/dpi-stub.sh" DEVMON_TEST_STATS_LOG="$WORK/cleanup.log" \
    sh "$COLLECTOR" once >/dev/null 2>&1 || fail "partial stats cleanup retry failed"
[ ! -f "$WORK/cleanup-stats/owned.ifb" ] || fail "partial stats marker never cleared"
sed -i 's/^enable_rates=0/enable_rates=1/' "$DEVMON_TEST_CFG"

# Exercise the actual DPI cleanup flush path through the collector. A failed
# publication keeps the live day and baseline for a successful second call.
if [ "$HAVE_LUA" = "1" ]; then
REAL_DPI="$ROOT/../ipk/data/usr/bin/devmon-dpi.sh"
REAL_DPI_STATE="$WORK/real-cleanup-dpi"
mkdir -p "$REAL_DPI_STATE" "$WORK/real-cleanup-detail" "$WORK/real-cleanup-domain" \
    "$WORK/real-cleanup-summary" "$WORK/real-cleanup-domain-summary"
printf '2026-01-02\n' > "$REAL_DPI_STATE/today.day"
printf '192.0.2.10|down|ipv4|tcp|443|HTTPS/TLS|observed|700|0\n' > "$REAL_DPI_STATE/services.tsv"
printf '192.0.2.10|example.test 30 4\n' > "$REAL_DPI_STATE/domains.tsv"
printf 'retry baseline\n' > "$STATE/counters.prev"
cat > "$WORK/cleanup-df" <<'EOF'
#!/bin/sh
printf 'Filesystem 1K-blocks Used Available Use%% Mounted\nfixture 10000000 0 10000000 0%% /\n'
EOF
chmod +x "$WORK/cleanup-df"
REAL_CLEANUP_ENV="$ENVV DEVMON_STATS_CMD=$WORK/stats-stub.sh DEVMON_TEST_STATS_LOG=$WORK/cleanup.log \
DEVMON_DPI_CMD=$REAL_DPI DEVMON_DPI_DIR=$REAL_DPI_STATE DEVMON_DPI_LUA=$ROOT/../ipk/data/usr/lib/lua/devmon/dpi.lua \
DEVMON_LUA_BIN=$LUA_BIN DEVMON_DETAIL_DIR=$WORK/real-cleanup-detail DEVMON_DOMAIN_DIR=$WORK/real-cleanup-domain \
DEVMON_SUMMARY_DIR=$WORK/real-cleanup-summary DEVMON_DOMAIN_SUMMARY_DIR=$WORK/real-cleanup-domain-summary \
DEVMON_DPI_BUDGET_FILE=$WORK/real-cleanup-budget DEVMON_DPI_MIN_FREE_KB=0 DEVMON_DPI_DF_CMD=$WORK/cleanup-df"
# An unwriteable pathname fails publication on Windows and Linux without
# relying on root-sensitive permission bits.
env $REAL_CLEANUP_ENV DEVMON_DETAIL_DIR="$PROC/ct_count/invalid" \
    sh "$COLLECTOR" cleanup >/dev/null 2>&1
[ "$?" -ne 0 ] || fail "real DPI flush failure became successful collector cleanup"
[ -s "$REAL_DPI_STATE/services.tsv" ] || fail "real failed cleanup discarded classifier state"
grep -qx 'retry baseline' "$STATE/counters.prev" || fail "real flush failure discarded baseline"
env $REAL_CLEANUP_ENV sh "$COLLECTOR" cleanup >/dev/null 2>&1 || fail "real DPI cleanup retry failed"
[ ! -d "$REAL_DPI_STATE" ] || fail "successful real DPI cleanup kept live state"
grep -q '700' "$WORK/real-cleanup-detail/2026-01-02.tsv" || fail "real cleanup lost unflushed bytes"
else
    echo "SKIP: real DPI collector cleanup ($LUA_BIN missing)"
fi

# The actual tc owner retains its surviving filter and ownership on deletion
# failure, then retries it. The collector must preserve the matching baseline.
REAL_STATS="$ROOT/../ipk/data/usr/bin/devmon-stats.sh"
REAL_STATS_STATE="$WORK/real-cleanup-stats"
mkdir -p "$REAL_STATS_STATE"
printf 'br-test ffff: 10 tx\n' > "$REAL_STATS_STATE/applied.tsv"
printf '192.0.2.10 tx 100\n' > "$REAL_STATS_STATE/counters.tsv"
printf 'owned filter\n' > "$WORK/real-filter"
cat > "$WORK/cleanup-tc" <<'EOF'
#!/bin/sh
if [ "$1 $2 $3" = "-s filter show" ]; then
    if [ -f "$DEVMON_TEST_REAL_FILTER" ]; then
        printf 'filter parent ffff: protocol ip pref 10 u32 fh 800::800\n  match ip src 192.0.2.10/32\n  gact action pass\n  Sent 100 bytes 1 pkt\n'
    fi
    exit 0
fi
if [ "$1 $2" = "filter del" ]; then
    [ "${DEVMON_TEST_REAL_DELETE_FAIL:-0}" != "1" ] || exit 1
    rm -f "$DEVMON_TEST_REAL_FILTER"
    exit 0
fi
exit 0
EOF
chmod +x "$WORK/cleanup-tc"
printf 'real stats baseline\n' > "$STATE/counters.prev"
REAL_STATS_ENV="$ENVV DEVMON_STATS_DIR=$REAL_STATS_STATE DEVMON_STATS_CMD=$REAL_STATS \
DEVMON_DPI_CMD=$WORK/dpi-stub.sh DEVMON_TC_CMD=$WORK/cleanup-tc DEVMON_TEST_REAL_FILTER=$WORK/real-filter"
env $REAL_STATS_ENV DEVMON_TEST_REAL_DELETE_FAIL=1 sh "$COLLECTOR" cleanup >/dev/null 2>&1
[ "$?" -ne 0 ] || fail "real stats cleanup failure became collector success"
[ -s "$REAL_STATS_STATE/applied.tsv" ] || fail "real stats failure forgot filter owner"
grep -qx 'real stats baseline' "$STATE/counters.prev" || fail "real stats failure discarded baseline"
env $REAL_STATS_ENV sh "$COLLECTOR" cleanup >/dev/null 2>&1 || fail "real stats cleanup retry failed"
[ ! -f "$WORK/real-filter" ] && [ ! -f "$REAL_STATS_STATE/applied.tsv" ] \
    || fail "real stats retry did not release surviving owner"

env PATH="$DEVMON_HOST_PATH" sh "$ROOT/collector-publication-tests.sh" \
    || fail "collector-publication-tests.sh failed"

# ---- watch: outage confirm -> recovery -> evidence persisted ----
if [ "${1:-}" = "--collector-only" ]; then
    echo "COLLECTOR TESTS PASSED"
    exit 0
fi
rm -rf "$WATCH"; mkdir -p "$WATCH"
rm -rf "$EVDIR"; mkdir -p "$EVDIR"
: > "$IPT_LOG"
# This outage scenario needs configured independent layers. Empty targets
# correctly leave the live watcher in normal state, so provide documentation
# addresses and make every test-only probe stub fail until recovery below.
cat >> "$DEVMON_TEST_CFG" <<'EOF'
pub_target=203.0.113.53 198.51.100.53
http_target=https://example.invalid/health
ip_target=http://203.0.113.54/health
ip_probe_interval=5
dns_host=example.invalid
dns_server=192.0.2.53
EOF
env DEVMON_WATCH_DIR="$WATCH" DEVMON_CONNTRACK="$PROC/nf_conntrack" \
    DEVMON_UPTIME="$PROC/uptime" DEVMON_BOOT_FILE="$PROC/boot_id" \
    DEVMON_MEMINFO="$WORK/meminfo" DEVMON_LOADAVG="$WORK/loadavg" \
    DEVMON_NETDEV=/dev/null DEVMON_ARP=/dev/null DEVMON_SOFTNET=/dev/null \
    DEVMON_BRIDGE_CMD="$BIN/no-bridge" DEVMON_IW_CMD="$BIN/no-iw" \
    DEVMON_WIRELESS_ROOT="$WORK/no-wireless" \
    DEVMON_LUA_SCRIPT="$ROOT/../ipk/data/usr/lib/lua/devmon/diagnostics.lua" \
    DEVMON_UCI_CMD="$BIN/uci" DEVMON_IP_CMD="$BIN/ip" DEVMON_UBUS_CMD="$BIN/ubus" \
    DEVMON_PING_CMD="$BIN/ping" DEVMON_NSLOOKUP_CMD="$BIN/nslookup" \
    DEVMON_CURL_CMD="$BIN/curl" DEVMON_LOGREAD_CMD="$BIN/logread" \
    DEVMON_RUNTIME_CMD="$BIN/runtime-timeout" \
    DEVMON_LUA_BIN="$LUA_BIN" DEVMON_WATCH_SWEEP=0 \
    PATH="$BIN:$PATH" timeout 150 sh "$WATCHER" >/dev/null 2>"$WORK/watch.stderr" &
WATCH_PID=$!
printf 'MemAvailable:      16000 kB\n' > "$WORK/meminfo"
printf '0.10 0.05 0.01 1/100 1234\n' > "$WORK/loadavg"
# The first tick is not instant: it waits for the DNS and HTTP workers, and a
# loaded CI runner or router can stretch that well past the nominal interval.
# Then confirm_fail rounds must fail before the state escalates, so poll for the
# confirmed state rather than for the file or for a fixed delay: the very first
# status.json is published while the state is still "normal".
# DEVMON_WATCH_SWEEP=0: the stale-instance scan reads every /proc/<pid>/cmdline,
# which can deadlock under MSYS/Cygwin on this workstation (a router's
# BusyBox/Linux always returns). It is a safety net for leaked instances, not
# part of the state machine under test here.
# The Lua exporter is unavailable when HAVE_LUA=0, so the shaper would move the
# spool to overflow/ instead of writing evidence; that path is asserted below.
# Wait for the watcher to publish one complete failed-probe sample. It can
# enter suspect on a public-target failure before the DNS, HTTP and IP workers
# have all finished, so state alone is not a synchronization point.
state_has_complete_outage() {
    python3 - "$WATCH/status.json" >/dev/null 2>&1 <<'PYEOF'
import json
import sys

try:
    with open(sys.argv[1], encoding="utf-8") as status_file:
        data = json.load(status_file)
except (OSError, ValueError):
    raise SystemExit(1)

dns = data.get("dns")
system = data.get("sys")
public = data.get("pub")
if not isinstance(dns, dict) or not isinstance(system, dict) or not isinstance(public, dict):
    raise SystemExit(1)

state = data.get("state")
dns_age = dns.get("age")
if state not in ("suspect", "outage", "recovering"):
    raise SystemExit(1)
if not isinstance(dns_age, int) or dns_age < 0:
    raise SystemExit(1)
if system.get("endpoint_fail_layers") != 4 or public.get("ok") != 0:
    raise SystemExit(1)
PYEOF
}
waited=0
while [ "$waited" -lt 60 ]; do
    state_has_complete_outage && break
    sleep 1
    waited=$((waited + 1))
done
state_has_complete_outage || {
    echo "--- WATCH DIR:"; ls -la "$WATCH" 2>/dev/null
    echo "--- WATCH STATUS:"; cat "$WATCH/status.json" 2>/dev/null
    echo "--- DNS RESULT:"; cat "$WATCH/dns.result" 2>/dev/null
    echo "--- DNS PENDING:"; cat "$WATCH/probe-dns.pending" 2>/dev/null
    echo "--- WATCH LOG:"; cat "$WATCH/watch.log" 2>/dev/null
    echo "--- WATCH STDERR:"; cat "$WORK/watch.stderr" 2>/dev/null
    fail "watch did not publish a complete outage sample after ${waited}s"
}

# Recover: targets pingable again + advance monotonic clock past tail window.
# Poll until the event has actually closed and the evidence file was written,
# rather than sleeping a fixed 12s: a slow tick can otherwise still be inside
# the tail window when the assertions run. `event_close` moves the spool to
# overflow/, so the observable proof is the persisted evidence JSON.
printf '203.0.113.53\n198.51.100.53\n' > "$DEVMON_TEST_PING_FILE"
printf '1020.00\n' > "$PROC/uptime"
waited=0
while [ "$waited" -lt 60 ]; do
    # Keep advancing the monotonic clock so the tail window always elapses.
    printf '%d.00\n' "$((1020 + waited * 2))" > "$PROC/uptime"
    if grep -q '"state":"normal"' "$WATCH/status.json" 2>/dev/null && \
        { ls -1 "$EVDIR"/*.json >/dev/null 2>&1 || \
          ls -1 "$WATCH/overflow" 2>/dev/null | grep -q .; }; then
        break
    fi
    sleep 1
    waited=$((waited + 1))
done
grep -q '"state":"normal"' "$WATCH/status.json" 2>/dev/null \
    && { ls -1 "$EVDIR"/*.json >/dev/null 2>&1 \
        || ls -1 "$WATCH/overflow" 2>/dev/null | grep -q .; } \
    || fail "watch did not finish the first event recovery"

# A second active event lets the real watcher hit a recoverable heartbeat
# cleanup error while both probe workers and the event are still owned.
: > "$DEVMON_TEST_PING_FILE"
waited=0
while [ "$waited" -lt 60 ]; do
    if state_has_complete_outage && [ -s "$WATCH/spool/event.meta" ]; then
        break
    fi
    sleep 1
    waited=$((waited + 1))
done
state_has_complete_outage && [ -s "$WATCH/spool/event.meta" ] \
    || fail "watch did not start a second event for cleanup-failure shutdown coverage"
cleanup_event_id=$(sed -n 's/^id=//p' "$WATCH/spool/event.meta" | head -n 1)
[ -n "$cleanup_event_id" ] || fail "second watcher event has no id"
cleanup_failure_dir="$WATCH/capture-work/zz-heartbeat-failure"
mkdir -p "$cleanup_failure_dir/lease.lock"
watcher_main_pid=$(cat "$WATCH/watch.pid")
cleanup_error_wait=0
while ! grep -q 'could not open or remove an inactive WAN capture work directory' "$WORK/watch.stderr" 2>/dev/null; do
    [ "$cleanup_error_wait" -lt 100 ] || fail "watcher did not report the injected heartbeat cleanup failure"
    kill -0 "$watcher_main_pid" 2>/dev/null \
        || fail "watcher exited on a recoverable heartbeat cleanup failure"
    sleep 0.05
    cleanup_error_wait=$((cleanup_error_wait + 1))
done
kill -0 "$watcher_main_pid" 2>/dev/null \
    || fail "watcher exited before worker and event shutdown after cleanup failure"
[ -s "$WATCH/spool/event.meta" ] && [ ! -e "$WATCH/spool/probes.closed" ] \
    || fail "heartbeat cleanup failure closed or lost the active event before shutdown"
rmdir "$cleanup_failure_dir/lease.lock" "$cleanup_failure_dir" \
    || fail "heartbeat cleanup fixture could not be removed"
kill -TERM "$watcher_main_pid" 2>/dev/null \
    || fail "watcher did not accept graceful termination after cleanup failure"
wait "$WATCH_PID" 2>/dev/null || fail "watcher did not exit cleanly after cleanup failure"
WATCH_PID=""
if [ -s "$EVDIR/$cleanup_event_id.json" ]; then
    grep -q '"end_state":"interrupted"' "$EVDIR/$cleanup_event_id.json" \
        || fail "event was not closed after heartbeat cleanup failure"
elif [ -s "$WATCH/overflow/$cleanup_event_id/event.meta" ]; then
    grep -q '^end_state=interrupted$' "$WATCH/overflow/$cleanup_event_id/event.meta" \
        || fail "overflow event was not closed after heartbeat cleanup failure"
else
    fail "event was not persisted after heartbeat cleanup failure"
fi
if command -v flock >/dev/null 2>&1; then
    exec 9>>"$WATCH/probe-dns.worker.lock" || fail "could not inspect DNS worker lease after shutdown"
    flock -n -x 9 2>/dev/null || fail "DNS worker retained its lease after watcher shutdown"
    flock -u 9 2>/dev/null || :
    exec 9>&-
fi
echo 'watcher retries capture cleanup and closes workers/event after cleanup failure PASS'

echo "--- WATCH STATUS:"; cat "$WATCH/status.json" 2>/dev/null
echo "--- SPOOL:"; ls -la "$WATCH/spool" 2>/dev/null; cat "$WATCH/spool/event.meta" 2>/dev/null
echo "--- OVERFLOW:"; ls -la "$WATCH/overflow" 2>/dev/null
echo "--- WATCH LOG:"; cat "$WATCH/watch.log" 2>/dev/null
echo "--- EVDIR:"; ls -la "$EVDIR" 2>/dev/null

if [ "$HAVE_LUA" = "1" ]; then
python3 - "$EVDIR" <<'PYEOF' || fail "evidence JSON missing/invalid"
import json, sys, glob, os
files = glob.glob(os.path.join(sys.argv[1], "*.json"))
assert files, "no evidence file persisted"
data = json.load(open(files[0]))
assert data["format"] == "devmon-evidence"
assert isinstance(data["during"], list) and data["during"], "during samples empty"
assert data["during"][0]["pub_ok"] == 0
assert "nfq_available" in data["during"][0]
assert "window_nfq_delivery_failed" in data["during"][0]
assert "endpoint_fail_layers" in data["during"][0]
assert any("l2-snapshot" in snapshot for snapshot in data["snapshots"]), \
    "LAN-side evidence missing from exported event"
assert any("fingerprint-summary" in snapshot for snapshot in data["snapshots"]), \
    "fingerprint summary missing from exported event"
PYEOF
else
    # Without lua there is no exporter, so the recorder must fall back to
    # spooling the event under overflow/ instead of losing it. That fallback is
    # the thing to assert in this environment.
    ls -1 "$WATCH/overflow" 2>/dev/null | grep -q . || fail "no evidence and no overflow fallback"
fi

# watch must never touch the firewall
if [ -s "$IPT_LOG" ]; then
    fail "watch must never call iptables"
fi

# Native Windows BusyBox cannot provide RLIMIT_FSIZE or POSIX signal/handle
# release semantics. Run this existing Windows fixture through MSYS when the
# caller explicitly supplies it; Linux always tests the original hard guard.
case "$(uname -s)" in
    Windows_NT*)
        [ -n "${DEVMON_TEST_MSYS_SHELL:-}" ] || fail "Windows capture fixture requires DEVMON_TEST_MSYS_SHELL"
        env PATH="$(dirname "$DEVMON_TEST_MSYS_SHELL"):$DEVMON_HOST_PATH" \
            "$DEVMON_TEST_MSYS_SHELL" "$ROOT/wan-capture-tests.sh" \
            || fail "wan capture helper failed" ;;
    *) sh "$ROOT/wan-capture-tests.sh" || fail "wan capture helper failed" ;;
esac

# ---- diagnostics lua unit: escape + sensitive filter + schema compat ----
if [ "$HAVE_LUA" = "1" ]; then
DIAG_FIX="$WORK/diag-fixture"
mkdir -p "$DIAG_FIX"
printf 'id=fixture\nstarted_utc=2026-10-12T00:00:00Z\nboot=%s\nprobe_interval=5\nconfirm_fail=3\nrecover_ok=2\ntail_seconds=120\n' \
    '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef' > "$DIAG_FIX/event.meta"
printf '1\t2\t1\t198.51.100.251\t1\t1\t0\t0\t1\t1\t1\t10\t0\t0\t0\t0.5\t1000\t-\n' > "$DIAG_FIX/pre.tsv"
printf '1\t2\t1\t198.51.100.251\t1\t1\t0\t0\t1\t1\t1\t10\t0\t0\t0\t0.5\t1000\t-\t11\t12\t13\n' >> "$DIAG_FIX/pre.tsv"
printf '1\t2\t1\t198.51.100.251\t1\t1\t0\t0\t1\t1\t1\t10\t0\t0\t0\t0.5\t1000\t-\t11\t12\t13\t1\t198.51.100.252\t1\n' >> "$DIAG_FIX/pre.tsv"
printf '1\t2\t1\t198.51.100.251\t1\t1\t0\t0\t1\t1\t1\t10\t0\t0\t0\t0.5\t1000\t-\t11\t12\t13\t1\t198.51.100.252\t1\t204.0,0.28\n' >> "$DIAG_FIX/pre.tsv"
printf '1\t2\t1\t198.51.100.251\t1\t1\t0\t0\t1\t1\t1\t10\t0\t0\t0\t0.5\t1000\t-\t11\t12\t13\t1\t198.51.100.252\t1\t204.0,0.28\t1\t2\n' >> "$DIAG_FIX/pre.tsv"
printf '1\t2\t1\t198.51.100.251\t1\t1\t0\t0\t1\t1\t1\t10\t0\t0\t0\t0.5\t1000\t-\t11\t12\t13\t1\t198.51.100.252\t1\t204.0,0.28\t1\t2\t4294967296\t7\t9\t0\t0\t0\t3\t4\t5\t2\t8\t3\t1\n' >> "$DIAG_FIX/pre.tsv"
: > "$DIAG_FIX/during.tsv"
: > "$DIAG_FIX/recover.tsv"
printf '1\tstart\t302\t0\t4\tsuccess\t\tredirect-success\n' > "$DIAG_FIX/portal.tsv"
printf '1\tbaseline\t198.51.100.252\t0\t1\tok\t2\n' > "$DIAG_FIX/upstream.tsv"
printf '2\tstart\t198.51.100.252\t0\t1\tok\t2\n' >> "$DIAG_FIX/upstream.tsv"
printf '2\tstart\t203.0.113.252\t1\t1\tno-reply\t0\n' >> "$DIAG_FIX/upstream.tsv"
printf '3\trecovering\t198.51.100.252\t0\t1\tok\t2\n' >> "$DIAG_FIX/upstream.tsv"
mkdir -p "$DIAG_FIX/snapshots"
printf 'meta\tfingerprint-summary\taligned\tlower-bound\nua2f\tenabled=1\tprocesses=1\tnfqueue=present\tcustom_ua=FF\thttp_ua_match=true\n' \
    > "$DIAG_FIX/snapshots/fingerprint_001.txt"
"$LUA_BIN" - "$ROOT/../ipk/data/usr/lib/lua/devmon/diagnostics.lua" "$DIAG_FIX" <<'LUAEOF' || fail "lua diagnostics unit failed"
local path = arg[1]
local d = dofile(path)
assert(d.json_escape('a"b\\c\nd') == 'a\\"b\\\\c\\nd', d.json_escape('a"b\\c\nd'))
local out = d.export_event(arg[2], 100000)
assert(out:find('"format":"devmon%-evidence"'), out:sub(1, 80))
assert(not out:find("198%.51%.100%.25[12]") and not out:find("192%.0%.2%."),
    "event export leaked WAN or gateway addresses")
assert(not out:find('"wan_ip":') and not out:find('"gw_ip":')
    and not out:find('"http_codes":'),
    "event export retained raw network identity or per-target code lists")
assert(out:find('"gw_ping":1', 1, true), out)
assert(out:find('"wan_up":1', 1, true) and out:find('"wan_route":1', 1, true),
    "anonymization dropped WAN link or route state")
assert(out:find('"ip_ok":1,"ip_total":2', 1, true), out)
local ip_fields = 0
for _ in out:gmatch('"ip_total":') do ip_fields = ip_fields + 1 end
assert(ip_fields == 2, "old samples must omit unmeasured IP fields")
assert(out:find('"softnet_drop":4294967296',1,true), "large kernel counter must not overflow")
assert(out:find('"window_nfq_queue_full":4,"window_nfq_delivery_failed":5',1,true))
local loss_fields=0
for _ in out:gmatch('"nfq_available":') do loss_fields=loss_fields+1 end
assert(loss_fields==1,"old samples must omit unmeasured NFQUEUE fields")
assert(out:find('"portal":[{', 1, true), out)
assert(out:find('"state":"success"', 1, true), out)
assert(out:find('"location_type":"redirect-success"', 1, true), out)
assert(out:find('"portal_state":"success"', 1, true), out)
assert(out:find('"portal_stage":"start"', 1, true), out)
assert(out:find('"portal_code":302', 1, true), out)
assert(out:find('"portal_location_type":"redirect-success"', 1, true), out)
assert(out:find('"upstream_state":"partial"', 1, true), out)
assert(out:find('"upstream_stage":"start"', 1, true), out)
assert(out:find('"upstream_ok":1', 1, true), out)
assert(out:find('"upstream_total":2', 1, true), out)
assert(not out:find("198%.51%.100%.252") and not out:find("203%.0%.113%.252"),
    "event export leaked configured upstream target addresses")
assert(out:find('"stage":"baseline"', 1, true), out)
assert(out:find("fingerprint-summary", 1, true) ~= nil,
    "fingerprint snapshot missing from exported event")
-- list_events() reads a bounded 2048-byte header. Exercise the implementation
-- file reader and parser directly so the result is deterministic on Windows,
-- BusyBox and CI; the listing itself is unchanged from deployed versions.
local meta_path = arg[2] .. "/event.meta"
local f = assert(io.open(meta_path, "a"))
f:write("portal=start\t302\tsuccess\tredirect-success\n")
f:close()
local fixture_root = arg[2]:gsub("/[^/]+$", "")
local fixture = d.export_event(arg[2], 100000)
local event_path = fixture_root .. "/fixture.json"
local out = assert(io.open(event_path, "w"))
out:write(fixture)
out:close()
local listed = d.parse_event_header_file(event_path)
assert(listed and listed.portal_state == "success", "portal_state missing from bounded event header")
assert(listed.portal_stage == "start", "portal_stage missing from bounded event header")
assert(listed.portal_code == 302, "portal_code missing from bounded event header")
assert(listed.portal_location_type == "redirect-success", "portal location type missing from bounded event header")
assert(listed.upstream_state == "partial", "upstream_state missing from bounded event header")
assert(listed.upstream_stage == "start", "upstream_stage missing from bounded event header")
assert(listed.upstream_ok == 1 and listed.upstream_total == 2,
    "upstream counts missing from bounded event header")
-- A 21-column v0.3 sample must keep its timing columns after v0.8 adds
-- wan_route/gw_ip/gw_ping/http_codes. The old parser dropped them when the new
-- schema raised the threshold from 21 to 24.
local fixture_text = tostring(fixture)
assert(string.find(fixture_text, '"dns_ms":11', 1, true), fixture_text)
assert(string.find(fixture_text, '"http_ms":12', 1, true), fixture_text)
assert(string.find(fixture_text, '"pub_rtt_ms":13', 1, true), fixture_text)
print("lua unit OK")
LUAEOF
mkdir -p "$WORK/portal-diagnostics/snapshots"
"$LUA_BIN" "$ROOT/diagnostics-portal-tests.lua" \
    "$ROOT/../ipk/data/usr/lib/lua/devmon/diagnostics.lua" "$WORK/portal-diagnostics" \
    || fail "diagnostics-portal-tests.lua failed"
else
    echo "SKIP: diagnostics lua unit ($LUA_BIN missing)"
fi

# ---- Lua + behavior suites that used to have no caller ----
# These were orphaned: present in the repo, wired into nothing, so "CI is
# green" said nothing about identity, the policy planner, the controller's
# write endpoints, the block engine, the shaper's steady state, or the watch
# state machine. Each suite exits non-zero on its own failures; with no lua5.1
# the pure-Lua suites are reported as skipped rather than silently passing.
if [ "$HAVE_LUA" = "1" ]; then
    mkdir -p "$WORK/dpi-lua"
    "$LUA_BIN" "$ROOT/dpi-lua-tests.lua" \
        "$ROOT/../ipk/data/usr/lib/lua/devmon/dpi.lua" "$WORK/dpi-lua" \
        || fail "dpi-lua-tests.lua failed"
    "$LUA_BIN" "$ROOT/fast-rtt-lua-tests.lua" "$ROOT/../ipk/data/usr/lib/lua/devmon/fast_rtt.lua" \
        || fail "fast-rtt-lua-tests.lua failed"
    "$LUA_BIN" "$ROOT/policy-lua-tests.lua" "$ROOT/../ipk/data/usr/lib/lua/devmon/policy.lua" \
        || fail "policy-lua-tests.lua failed"
    "$LUA_BIN" "$ROOT/identity-tests.lua" \
        || fail "identity-tests.lua failed"
    # The v0.7.2 fix lives here: clearing every row in the rules editor must
    # save zero rules instead of being refused with "rule-has-no-target".
    "$LUA_BIN" "$ROOT/controller-lua-tests.lua" \
        "$ROOT/../ipk/data/usr/lib/lua/luci/controller/devmon.lua" \
        "$ROOT/../ipk/data/usr/lib/lua/devmon/policy.lua" \
        || fail "controller-lua-tests.lua failed"
    # UPnP/NAT-PMP redirection parsing: both daemon generations (iptables
    # MINIUPNPD and miniupnpd-nftables) plus the lease-file join are pure Lua
    # and are exercised here so the mapping table cannot regress silently.
    "$LUA_BIN" "$ROOT/upnp-lua-tests.lua" || fail "upnp-lua-tests.lua failed"
else
    echo "SKIP: policy-lua-tests.lua / identity-tests.lua / controller-lua-tests.lua ($LUA_BIN missing)"
fi

# The planner output must reach the engine through the same pipe discipline the
# rest of this suite uses: on Windows the native lua.exe writes CRLF, so the
# shim converts it back; on Linux the shim resolves to the real lua and the
# conversion is a no-op. Both suite processes need the override because each
# spawns its own `sh`.
case "${DEVMON_TEST_LUA:-}" in
    lua-shim.sh|*/lua-shim.sh)
        # The policy suite must run the planner through the same shim: it picks
        # its interpreter up from DEVMON_LUA_BIN and the default `lua` resolves
        # to the CRLF-emitting Windows binary. Accept both a PATH-resolved bare
        # name and the checked-out tests/lua-shim.sh path used on this host.
        env DEVMON_LUA_BIN="$LUA_BIN" sh "$ROOT/policy-behavior-tests.sh" \
            || fail "policy-behavior-tests.sh failed"
        ;;
    *)
        sh "$ROOT/policy-behavior-tests.sh" || fail "policy-behavior-tests.sh failed"
        ;;
esac
sh "$ROOT/sqm-state-tests.sh" || fail "sqm-state-tests.sh failed"
# This suite creates its own command stubs. Running it beneath the collector's
# fixed-epoch date(1) stub made otherwise-fresh worker fixtures look stale.
env PATH="$DEVMON_HOST_PATH" sh "$ROOT/watch-state-tests.sh" \
    || fail "watch-state-tests.sh failed"
env PATH="$DEVMON_HOST_PATH" sh "$ROOT/fingerprint-capture-tests.sh" \
    || fail "fingerprint-capture-tests.sh failed"
sh "$ROOT/portal-probe-tests.sh" || fail "portal-probe-tests.sh failed"
sh "$ROOT/postinst-portal-tests.sh" || fail "postinst-portal-tests.sh failed"
env PATH="$DEVMON_HOST_PATH" sh "$ROOT/package-lifecycle-tests.sh" \
    || fail "package-lifecycle-tests.sh failed"
sh "$ROOT/ip-http-probe-tests.sh" || fail "ip-http-probe-tests.sh failed"
sh "$ROOT/collector-activity-tests.sh" || fail "collector-activity-tests.sh failed"
env PATH="$DEVMON_HOST_PATH" sh "$ROOT/identity-activity-tests.sh" \
    || fail "identity-activity-tests.sh failed"
sh "$ROOT/activity-snapshot-tests.sh" || fail "activity-snapshot-tests.sh failed"
env PATH="$DEVMON_HOST_PATH" sh "$ROOT/http-user-agent-tests.sh" \
    || fail "http-user-agent-tests.sh failed"
env PATH="$DEVMON_HOST_PATH" sh "$ROOT/watch-auth-tests.sh" \
    || fail "watch-auth-tests.sh failed"
sh "$ROOT/fast-rtt-tests.sh" || fail "fast-rtt-tests.sh failed"
sh "$ROOT/autorate-tests.sh" || fail "autorate-tests.sh failed"
sh "$ROOT/collector-service-tests.sh" || fail "collector-service-tests.sh failed"
if command -v node >/dev/null 2>&1; then
    node "$ROOT/manual-mark-ui-tests.js" || fail "manual-mark-ui-tests.js failed"
else
    echo "SKIP: manual-mark-ui-tests.js (Node missing on this test host)"
fi
sh "$ROOT/capacity-tests.sh" || fail "capacity-tests.sh failed"
env PATH="$DEVMON_HOST_PATH" sh "$ROOT/stats-tests.sh" || fail "stats-tests.sh failed"
env PATH="$DEVMON_HOST_PATH" sh "$ROOT/dpi-tests.sh" || fail "dpi-tests.sh failed"
env PATH="$DEVMON_HOST_PATH" DEVMON_TEST_LUA="$LUA_BIN" \
    sh "$ROOT/dpi-router-smoke.sh" || fail "dpi-router-smoke.sh failed"
sh "$ROOT/init-switch-tests.sh" || fail "init-switch-tests.sh failed"
env PATH="$DEVMON_HOST_PATH" sh "$ROOT/service-stop-tests.sh" \
    || fail "service-stop-tests.sh failed"
env PATH="$DEVMON_HOST_PATH" sh "$ROOT/network-transaction-tests.sh" \
    || fail "network-transaction-tests.sh failed"
sh "$ROOT/net-behavior-tests.sh" || fail "net-behavior-tests.sh failed"
env PATH="$DEVMON_HOST_PATH" sh "$ROOT/net-status-publication-tests.sh" \
    || fail "net-status-publication-tests.sh failed"
env PATH="$DEVMON_HOST_PATH" DEVMON_LUA_BIN="$LUA_BIN" \
    sh "$ROOT/legacy-status-publication-tests.sh" \
    || fail "legacy-status-publication-tests.sh failed"
sh "$ROOT/net-runtime-tests.sh" || fail "net-runtime-tests.sh failed"
sh "$ROOT/session-load-tests.sh" || fail "session-load-tests.sh failed"
# The native helper is compiled here with the host compiler so the C contract
# is tested even though the shipped MIPS/AArch64 binaries are cross-built by
# GitHub Actions. The shell wrapper is exercised with injected architecture
# markers and a Lua fallback fixture.
sh "$ROOT/native-runtime-tests.sh" || fail "native-runtime-tests.sh failed"

# ---- shipped executables must carry mode 0755 in the git index ----
# CI fails fast on this ("NOT EXECUTABLE IN CHECKOUT"), but that verdict only
# arrives after a push. On 2026-10-27 devmon-autorate.sh was committed 0644:
# the local suite was green, the build job went red, and the tree that a
# checkout-based install would have produced was not executable. The list is
# derived from the package here so it cannot drift from the files CI names by
# hand, and it is skipped (not passed) when there is no index to inspect.
REPO_ROOT="$ROOT/.."
if command -v git >/dev/null 2>&1 \
    && git -C "$REPO_ROOT" rev-parse --git-dir >/dev/null 2>&1; then
    mode_fail=0
    for f in $(git -C "$REPO_ROOT" ls-files ipk/data ipk/control); do
        case "$f" in
            *.sh|ipk/data/etc/init.d/*|ipk/data/etc/hotplug.d/net/*|ipk/data/usr/libexec/devmon/devmon-runtime|ipk/control/postinst|ipk/control/prerm) ;;
            *) continue ;;
        esac
        mode=$(git -C "$REPO_ROOT" ls-files -s -- "$f" | awk '{print $1}')
        case "$mode" in
            100755) ;;
            *) echo "NOT EXECUTABLE IN INDEX: $f (mode ${mode:-missing})"; mode_fail=1 ;;
        esac
    done
    [ "$mode_fail" -eq 0 ] || fail "shipped scripts must be mode 0755 in the git index"
else
    echo "SKIP: git index mode check (no git work tree at $REPO_ROOT)"
fi

echo "ALL TESTS PASSED"

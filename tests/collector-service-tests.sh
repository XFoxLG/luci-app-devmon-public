#!/bin/sh
# Behavior coverage for the collector's adaptive service cadence.
#
# The collector has two coupled decisions after a round: the effective interval
# it publishes and the sleep it actually uses. A prior static-only check could
# pass while those values diverged. This suite runs one fixture iteration with
# command fixtures and asserts the JSON and the sleep argument together.
set -u

ROOT="$(cd "$(dirname "$0")" && pwd)"
COLLECTOR="$ROOT/../ipk/data/usr/bin/devmon-collect.sh"
WORK="$(mktemp -d)"
BIN="$WORK/bin"
STATE="$WORK/state"
mkdir -p "$BIN" "$STATE"
if command -v python3 >/dev/null 2>&1; then
    PYTHON=python3
elif command -v python >/dev/null 2>&1; then
    PYTHON=python
else
    echo "collector service tests require Python 3" >&2
    exit 1
fi

failures=0
fail() {
    echo "FAIL: $1"
    failures=$((failures + 1))
}

cat > "$BIN/uci" <<'STUB'
#!/bin/sh
printf '%s\n' "$*" >> "${DEVMON_TEST_UCI_LOG:?}"
key=${3:-}
case "$key" in
    devmon.main.interval) echo 3 ;;
    devmon.main.enable_rates) echo 0 ;;
    devmon.main.threshold_conn) echo 300 ;;
    devmon.main.max_rules) echo 64 ;;
    devmon.main.lan_device) echo br-lan ;;
    devmon.main.wan_if) echo devmontestwan0 ;;
    devmon.main.engine) echo net ;;
    devmon.main.stats_enable) echo 0 ;;
    devmon.main.stats_backend) echo disabled ;;
    devmon.main.stats_protocol_enabled) echo 0 ;;
    devmon.main.stats_domain_history) echo 0 ;;
    devmon.main.stats_detail_topn) echo 50 ;;
    devmon.main.stats_detail_flush_interval) echo 3600 ;;
    devmon.main.stats_detail_retention_days) echo 90 ;;
    devmon.main.stats_flush_interval) echo 900 ;;
    devmon.main.usage_retention_days) echo 90 ;;
    *) exit 1 ;;
esac
STUB

cat > "$WORK/functions.sh" <<'STUB'
config_load() {
    printf 'load %s\n' "$1" >> "${DEVMON_TEST_CONFIG_LOG:?}"
}
config_get() {
    target=$1
    option=$3
    default=$4
    case "$option" in
        interval) value=3 ;;
        enable_rates) value=0 ;;
        threshold_conn) value=300 ;;
        max_rules) value=64 ;;
        lan_device) value=br-lan ;;
        wan_if) value=devmontestwan0 ;;
        engine) value=net ;;
        stats_enable) value=0 ;;
        stats_backend) value=disabled ;;
        stats_protocol_enabled) value=0 ;;
        stats_domain_history) value=0 ;;
        stats_detail_topn) value=50 ;;
        stats_detail_flush_interval) value=3600 ;;
        stats_detail_retention_days) value=90 ;;
        stats_flush_interval) value=900 ;;
        usage_retention_days) value=90 ;;
        *) value=$default ;;
    esac
    eval "$target=\$value"
}
STUB

cat > "$BIN/ip" <<'STUB'
#!/bin/sh
case "$*" in
    "-4 neigh show") exit 0 ;;
    "-4 -o addr show") printf '1: br-lan inet 192.0.2.1/24 brd 192.0.2.255 scope global br-lan\n' ;;
    "-4 route show") printf 'default via 192.0.2.1 dev devmontestwan0\n' ;;
esac
exit 0
STUB

cat > "$BIN/iptables" <<'STUB'
#!/bin/sh
exit 1
STUB

cat > "$BIN/noop" <<'STUB'
#!/bin/sh
exit 0
STUB

cat > "$BIN/nowmono" <<EOF
#!/bin/sh
n=\$(cat "$WORK/clock.count" 2>/dev/null || echo 0)
n=\$((n + 1))
printf '%s\n' "\$n" > "$WORK/clock.count"
if [ "\$n" -le 3 ]; then
    echo 1000
else
    echo 1010
fi
EOF

cat > "$BIN/sleep" <<EOF
#!/bin/sh
printf '%s\n' "\$1" >> "$WORK/sleep.log"
EOF

chmod +x "$BIN"/*
: > "$WORK/leases"
: > "$WORK/conntrack"
printf 'boot-test\n' > "$WORK/boot"
printf '100\n' > "$WORK/ct_count"
printf '16384\n' > "$WORK/ct_max"
cat > "$WORK/netdev" <<'EOF'
Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
devmontestwan0: 1000 10 0 0 0 0 0 0 2000 20 0 0 0 0 0 0
EOF

DEVMON_STATE_DIR="$STATE" \
DEVMON_CONNTRACK="$WORK/conntrack" \
DEVMON_PROC_NET_DEV="$WORK/netdev" \
DEVMON_UPTIME=/dev/null \
DEVMON_BOOT_FILE="$WORK/boot" \
DEVMON_LEASES="$WORK/leases" \
DEVMON_CT_COUNT_FILE="$WORK/ct_count" \
DEVMON_CT_MAX_FILE="$WORK/ct_max" \
DEVMON_UCI_CMD="$BIN/uci" \
DEVMON_CONFIG_HELPER="$WORK/functions.sh" \
DEVMON_TEST_CONFIG_LOG="$WORK/config.log" \
DEVMON_TEST_UCI_LOG="$WORK/uci.log" \
DEVMON_IP_CMD="$BIN/ip" \
DEVMON_IPTABLES_CMD="$BIN/iptables" \
DEVMON_CAPACITY_CMD="$BIN/noop" \
DEVMON_STATS_CMD="$BIN/noop" \
DEVMON_DPI_CMD="$BIN/noop" \
DEVMON_NOW_MONO_CMD="$BIN/nowmono" \
DEVMON_SLEEP_CMD="$BIN/sleep" \
DEVMON_COLLECTOR_MAX_ROUNDS=1 \
DEVMON_HNAT_DIR="$WORK/no-hnat" \
    sh "$COLLECTOR"

STATUS="$STATE/status.json"
[ -s "$STATUS" ] || fail "collector did not publish status.json"
grep -q '"interval":3,"effective_interval":18' "$STATUS" \
    || fail "collector did not publish the adaptive 18-second interval"
grep -q '"collect_ms":10000' "$STATUS" \
    || fail "collector did not publish the measured round cost"
grep -q '"scan_ms":10000,"publish_ms":0,"round_ms":0' "$STATUS" \
    || fail "collector did not label current scan and previous publish costs"
sleep_value=$(cat "$WORK/sleep.log" 2>/dev/null)
[ "$sleep_value" = "8" ] \
    || fail "collector slept [$sleep_value], expected 8"
[ "$(wc -l < "$WORK/config.log" 2>/dev/null || echo 0)" -eq 1 ] \
    || fail "collector did not load devmon configuration exactly once"
[ ! -s "$WORK/uci.log" ] \
    || fail "collector bypassed the batch config helper: $(cat "$WORK/uci.log")"
[ -s "$STATE/round.metrics" ] \
    || fail "collector did not persist complete-round metrics"
"$PYTHON" - "$STATUS" <<'PY'
import json, sys
with open(sys.argv[1], encoding="utf-8") as fh:
    data = json.load(fh)
meta = data["meta"]
assert meta["collect_ms"] == 10000, meta
assert meta["scan_ms"] == 10000, meta
assert meta["publish_ms"] == 0, meta
assert meta["round_ms"] == 0, meta
PY
[ "$?" -eq 0 ] || fail "collector status JSON or timing fields are invalid"

if [ "${DEVMON_KEEP_TEST_WORK:-0}" = "1" ]; then
    echo "kept collector test work: $WORK"
else
    rm -rf "$WORK"
fi
if [ "$failures" -eq 0 ]; then
    echo "collector service tests PASSED"
    exit 0
fi
echo "collector service tests FAILED: $failures failure(s)"
exit 1

#!/bin/sh
# Exercise the hot-path readers and status contract without a network writer.
set -eu
ROOT=$(cd "$(dirname "$0")" && pwd)
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT HUP INT TERM
if command -v python3 >/dev/null 2>&1; then
    PYTHON=python3
elif command -v python >/dev/null 2>&1; then
    PYTHON=python
else
    echo "FAIL: Python 3 is required" >&2
    exit 1
fi
sed '/^# ---.* main ---/,$d' "$ROOT/../ipk/data/usr/bin/devmon-net.sh" > "$WORK/net-lib.sh"
export DEVMON_NET_DIR="$WORK/net" DEVMON_BLOCK_DIR="$WORK/block" DEVMON_SQM_DIR="$WORK/policy"
. "$WORK/net-lib.sh"
fail() { echo "FAIL: $*" >&2; exit 1; }

# Kernel uptime has centisecond precision. The command override must continue
# to work, and a clock read in a substitution must not overwrite WAN sampling.
UPTIME_FILE="$WORK/uptime"
NOW_MONO_CMD=""
quick_mono_now=987
printf '123.09 0.00\n' > "$UPTIME_FILE"
[ "$(now_mono_centis)" = 12309 ] || fail 'leading-zero fractional uptime'
[ "$quick_mono_now" = 987 ] || fail 'clock read changed WAN sample'
printf '123.00 0.00\n' > "$UPTIME_FILE"
[ "$(now_mono_centis)" = 12300 ] || fail 'whole centiseconds'
rm "$UPTIME_FILE"
[ "$(now_mono_centis)" = 0 ] || fail 'unavailable clock'
fixture_clock() { printf '45678'; }
NOW_MONO_CMD=fixture_clock
[ "$(now_mono_centis)" = 45678 ] || fail 'injected clock'

cat > "$WORK/runtime" <<'EOF'
#!/bin/sh
printf '%s:%s\n' "$1" "$2" >> "$DEVMON_TEST_RUNTIME_LOG"
EOF
chmod +x "$WORK/runtime"
: > "$WORK/runtime.log"
RUNTIME_CMD="$WORK/runtime"
SLEEP_CMD=false
DEVMON_TEST_RUNTIME_LOG="$WORK/runtime.log"
export DEVMON_TEST_RUNTIME_LOG
sleep_for_ms 500
grep -qx 'sleep-ms:500' "$WORK/runtime.log" \
    || fail 'subsecond wait did not use the runtime helper'
[ "$quick_wait_helper" = "runtime" ] || fail 'runtime wait helper label'
sleep_for_ms 40
grep -qx 'sleep-ms:40' "$WORK/runtime.log" || fail 'short deadline remainder was rounded up'

MEMINFO_FILE="$WORK/meminfo"
for mem in 0 4095 4096 8191 8192 32768; do
    printf 'MemTotal: 256000 kB\nMemFree: 10 kB\nMemAvailable: %s kB\nCached: 20 kB\n' "$mem" > "$MEMINFO_FILE"
    read_memory_available
    [ "$quick_memory_available_kib" = "$mem" ] || fail "memory read $mem"
done
printf 'MemTotal: 256000 kB\n' > "$MEMINFO_FILE"
read_memory_available
[ "$quick_memory_available_kib" = 0 ] || fail 'missing MemAvailable kept stale memory'
rm "$MEMINFO_FILE"
read_memory_available
[ "$quick_memory_available_kib" = 0 ] || fail 'missing meminfo kept stale memory'

# Preserve the existing escaping on quotes, backslashes and mixed values.
for value in '' 'wan-load' 'a"b' 'a\b' '\"x"\\' '目标=30,other=-'; do
    expected=$(printf '%s' "$value" | sed 's/\\/\\\\/g; s/"/\\"/g')
    json_escape_field "$value"
    [ "$json_escaped" = "$expected" ] || fail "JSON escaping: $value"
done

# Clock reads do not advance time. Only the simulated probe/decision work and
# wait do, so adding a clock read cannot alter the workload or WAN observations.
fixture_clock() { cat "$WORK/clock"; }
NOW_MONO_CMD=fixture_clock
advance_clock() {
    clock_cs=$(cat "$WORK/clock")
    printf '%s\n' "$((clock_cs + $1))" > "$WORK/clock"
}
# A fast round measures memory once. Work consumes 180 ms, leaving the rest of
# each start-to-start deadline for sleep, including memory pressure transitions.
quick_tick() {
    printf '%s\n' "$(fixture_clock)" >> "$WORK/starts"
    tick_count=$((tick_count + 1))
    case "$tick_count" in
        1) mem=16384 ;;
        2) mem=6000 ;;
        3) mem=3000 ;;
    esac
    printf 'MemAvailable: %s kB\n' "$mem" > "$MEMINFO_FILE"
    read_memory_available
    advance_clock 18
}
sleep_for_ms() {
    printf '%s\n' "$1" >> "$WORK/sleeps"
    advance_clock "$(($1 / 10))"
}
printf '10000\n' > "$WORK/clock"
tick_count=0
autorate_quick_mode=1
reconcile_interval=20
net_max_wait_steps=3
wait_for_reconcile
printf '320\n820\n1820\n' > "$WORK/expected-sleeps"
cmp -s "$WORK/sleeps" "$WORK/expected-sleeps" || fail 'memory-dependent sleep cadence'
printf '10000\n10050\n10150\n' > "$WORK/expected-starts"
cmp -s "$WORK/starts" "$WORK/expected-starts" || fail 'work was added to the fast period'
[ "$quick_wait_actual_ms" = 1000 ] || fail 'actual period did not include probe/decision work'

# An overrun skips its missed deadline instead of immediately probing again or
# adding a whole new period after the work. 730 ms of work in a 500 ms schedule
# therefore waits 270 ms, then starts on the next complete deadline (1000 ms).
quick_tick() {
    printf '%s\n' "$(fixture_clock)" >> "$WORK/starts"
    advance_clock 73
    quick_memory_available_kib=16384
}
printf '20000\n' > "$WORK/clock"
: > "$WORK/starts"; : > "$WORK/sleeps"
net_max_wait_steps=2
wait_for_reconcile
printf '270\n270\n' > "$WORK/expected-sleeps"
cmp -s "$WORK/sleeps" "$WORK/expected-sleeps" || fail 'overrun did not skip missed fast windows'
printf '20000\n20100\n' > "$WORK/expected-starts"
cmp -s "$WORK/starts" "$WORK/expected-starts" || fail 'overrun caused a catch-up probe burst'
[ "$quick_wait_actual_ms" = 1000 ] || fail 'overrun actual period was only the wait'

# A slow reconcile gets only the remaining tail of its complete deadline. Work
# leaving 40 ms must not be expanded by the old 250 ms minimum wait.
quick_tick() { advance_clock 18; quick_memory_available_kib=16384; }
printf '30000\n' > "$WORK/clock"
: > "$WORK/sleeps"
advance_clock 78
reconcile_interval=1
net_max_wait_steps=1
wait_for_reconcile 30000
grep -qx '40' "$WORK/sleeps" || fail 'slow deadline tail added another whole wait'

# All three published views keep agreeing after string serialization moves
# into the current shell. No real kernel tools are used by this fixture.
fixed_date() { printf '1791900000'; }
DATE_CMD=fixed_date
IPTABLES_CMD=false
wan_device='devmontestwan0'
block_enabled=0
shaping_enabled=0
apply_errors=""
autorate_action=hold
autorate_reason=ok
autorate_quick_source=wan-load
quick_fast_state=normal
quick_detail='a=30,b=31'
autorate_detail=$quick_detail
quick_wait_target_ms=2000
quick_wait_actual_ms=1987
quick_wait_helper=shell
quick_memory_available_kib=3000
printf 'MemAvailable: 3000 kB\n' > "$MEMINFO_FILE"
mkdir -p "$STATE_DIR"
: > "$PLAN_FILE"
publish_status active
for view in "$STATUS_JSON" "$BLOCK_VIEW_DIR/status.json" "$POLICY_VIEW_DIR/status.json"; do
    grep -Fq '"wan_dev":"devmontestwan0"' "$view" || fail "WAN field: $view"
done
for view in "$STATUS_JSON" "$POLICY_VIEW_DIR/status.json"; do
    grep -Fq '"action":"hold","reason":"ok"' "$view" || fail "decision: $view"
    grep -Fq '"state":"normal","source":"wan-load","interval_ms":2000' "$view" || fail "quick fields: $view"
    grep -Fq '"target_interval_ms":2000,"actual_interval_ms":1987,"wait_helper":"shell"' "$view" \
        || fail "quick scheduling fields: $view"
done
"$PYTHON" - "$STATUS_JSON" "$BLOCK_VIEW_DIR/status.json" "$POLICY_VIEW_DIR/status.json" <<'PY'
import json, sys
for path in sys.argv[1:]:
    with open(path, encoding="utf-8") as fh:
        json.load(fh)
PY
[ "$?" -eq 0 ] || fail 'published status view is not valid JSON'
write_fast_rtt_status normal 2000
grep -Fq '"detail":"a=30,b=31"' "$FAST_RTT_STATUS" || fail 'fast status detail'
grep -Fq '"memory_available_kib":3000' "$FAST_RTT_STATUS" || fail 'fast memory status'
echo 'PASS: net runtime readers, escaping, memory cadence and status views'

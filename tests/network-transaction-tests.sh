#!/bin/sh
# Public writer entry points with real inherited flock descriptors. Kernel
# effects are private files; no network command or live path is used.
set -eu
ROOT=$(CDPATH= cd -- "$(dirname "$0")" && pwd)
WORK=$(mktemp -d)
children=""
cleanup() {
    trap - EXIT
    : > "$WORK/release-child"
    : > "$WORK/release-status"
    : > "$WORK/release-probe"
    for child in $children; do kill "$child" 2>/dev/null || :; done
    for child in $children; do wait "$child" 2>/dev/null || :; done
    rm -rf "$WORK"
}
trap cleanup EXIT
trap 'exit 1' INT TERM
fail() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }
until_file() {
    local wanted=$1 tries=0
    while [ ! -f "$wanted" ]; do
        [ "$tries" -lt 15 ] || fail "fixture never reached $wanted"
        tries=$((tries + 1))
        sleep 1
    done
}
export TXN_WORK="$WORK"
export DEVMON_SERVICE_LOCK="$WORK/service.lock"

if ! (
    flock -n "$WORK/check.lock" -c 'sleep 4' &
    held_pid=$!
    sleep 1
    flock -n "$WORK/check.lock" -c 'sleep 0'
    conflict_rc=$?
    wait "$held_pid"
    [ "$conflict_rc" -ne 0 ]
); then
    case "$(uname -s)" in
        Windows_NT*) echo 'SKIP network transaction exclusion: native Windows flock does not enforce conflicts'; exit 0 ;;
        *) fail 'real flock exclusion is required' ;;
    esac
fi

mkdir -p "$WORK/net" "$WORK/sqm" "$WORK/policy"
SCRIPT="$ROOT/../ipk/data/usr/bin/devmon-net.sh"
awk '/^mkdir -p "\$STATE_DIR"/ {exit} {print}' "$SCRIPT" > "$WORK/net.sh"
cat >> "$WORK/net.sh" <<'EOF'
load_config() { :; }
apply_net_locked() {
    sh "$TXN_WORK/tc-child.sh"
    publish_status active
}
teardown_all() { rm -f "$STATE_DIR/kernel"; }
publish_status() { printf '%s\n' "$1" > "$STATE_DIR/published"; }
EOF
sed -n '/^mkdir -p "\$STATE_DIR"/,$p' "$SCRIPT" >> "$WORK/net.sh"
cat > "$WORK/tc-child.sh" <<'EOF'
#!/bin/sh
printf '%s\n' "$$" > "$TXN_WORK/child.pid"
: > "$TXN_WORK/child-ready"
while [ ! -f "$TXN_WORK/release-child" ]; do sleep 1; done
printf 'ingress\n' > "$DEVMON_NET_DIR/kernel"
: > "$TXN_WORK/child-done"
EOF
DEVMON_NET_DIR="$WORK/net" sh "$WORK/net.sh" apply > "$WORK/apply.out" 2> "$WORK/apply.err" &
apply_pid=$!
children="$children $apply_pid"
until_file "$WORK/child-ready"
kill -KILL "$apply_pid"
wait "$apply_pid" 2>/dev/null || :
child_pid=$(cat "$WORK/child.pid")
children="$children $child_pid"
DEVMON_NET_DIR="$WORK/net" sh "$WORK/net.sh" stop > "$WORK/stop.out" 2> "$WORK/stop.err" &
stop_pid=$!
children="$children $stop_pid"
sleep 1
[ ! -f "$WORK/net/published" ] || fail 'direct stop crossed the live tc child'
: > "$WORK/release-child"
until_file "$WORK/child-done"
wait "$stop_pid" || fail 'direct stop failed after child completion'
[ ! -f "$WORK/net/kernel" ] || fail 'late tc write survived stop'
grep -qx stopped "$WORK/net/published" || fail 'net stop did not publish stopped'
echo 'net parent death, inherited tc lock and direct stop PASS'

# A child of the fast controller holds the same transaction descriptor.
# stop waits for the changed class and its active status to finish first.
: > "$WORK/release-child"
rm -f "$WORK/release-child" "$WORK/child-ready" "$WORK/child-done" \
    "$WORK/net/published" "$WORK/net/kernel"
cat > "$WORK/fast-rate-child.sh" <<'EOF'
#!/bin/sh
printf '%s\n' "$$" > "$TXN_WORK/child.pid"
: > "$TXN_WORK/child-ready"
while [ ! -f "$TXN_WORK/release-child" ]; do sleep 1; done
: > "$DEVMON_NET_DIR/kernel"
EOF
awk '/^mkdir -p "\$STATE_DIR"/ {exit} {print}' "$SCRIPT" > "$WORK/fast.sh"
cat >> "$WORK/fast.sh" <<'EOF'
fast_helper_status() { printf 'normal\n'; }
load_config() { autorate_enabled=1; shaping_enabled=1; total_down_kbit=60000; total_up_kbit=0; }
set_live_down_rate() { sh "$TXN_WORK/fast-rate-child.sh"; }
record_autorate_success() { return 0; }
write_fast_rtt_status() { :; }
publish_status() { printf '%s\n' "$1" > "$STATUS_JSON"; }
read_last_autorate_rate() { printf '60000'; }
set -- setrate 55000
EOF
sed -n '/^mkdir -p "\$STATE_DIR"/,$p' "$SCRIPT" >> "$WORK/fast.sh"
FAST_STATE="$WORK/fast"
mkdir -p "$FAST_STATE"
rm -f "$WORK/release-child"
DEVMON_NET_DIR="$FAST_STATE" sh "$WORK/fast.sh" > "$WORK/fast.out" 2> "$WORK/fast.err" &
fast_pid=$!
children="$children $fast_pid"
until_file "$WORK/child-ready"
DEVMON_NET_DIR="$FAST_STATE" sh "$WORK/net.sh" stop > "$WORK/fast-stop.out" 2> "$WORK/fast-stop.err" &
stop_pid=$!
children="$children $stop_pid"
sleep 1
[ ! -f "$FAST_STATE/published" ] || fail 'stop crossed the live fast-rate transaction'
: > "$WORK/release-child"
wait "$fast_pid" || fail 'fast rate transaction failed'
wait "$stop_pid" || fail 'stop failed after fast-rate publication'
grep -qx stopped "$FAST_STATE/published" || fail 'stop status was not last'
echo 'fast rate and status publication remain atomic with direct stop PASS'

# init holds its service lock exclusively while invoking release. Stop must
# acquire the per-engine transaction, without reopening a shared service lock.
(
    exec 9>"$DEVMON_SERVICE_LOCK"
    flock -x 9
    DEVMON_NET_DIR="$WORK/net" sh "$WORK/net.sh" stop
) || fail 'net release deadlocked or failed under the init service lock'
echo 'net release under exclusive init service lock PASS'

SCRIPT="$ROOT/../ipk/data/usr/bin/devmon-net.sh"
# The probe itself must not retain fd7: stop completes while it is blocked.
# Returning success, returning a helper error and a stop/apply cycle all discard
# that old sample; an unchanged generation still permits manual setrate.
awk '/^mkdir -p "\$STATE_DIR"/ {exit} {print}' "$SCRIPT" > "$WORK/late-probe.sh"
cat >> "$WORK/late-probe.sh" <<'EOF'
load_config() { total_down_kbit=60000; total_up_kbit=0; shaping_enabled=1; autorate_enabled=1; }
apply_net_locked() { : > "$STATE_DIR/kernel"; publish_status active; }
teardown_all() { rm -f "$STATE_DIR/kernel" "$AUTORATE_STATE_FILE" "$AUTORATE_RATE_FILE"; }
publish_status() { printf '%s\n' "$1" > "$STATUS_JSON"; }
record_autorate_success() {
    printf '%s\n' "$effective_down_kbit" > "$AUTORATE_RATE_FILE"
}
set_live_down_rate() { return 0; }
quick_gate() { quick_gate_current=60000; quick_gate_external=0; return 0; }
quick_probe() {
    : > "$TXN_WORK/probe-ready"
    while [ ! -f "$TXN_WORK/release-probe" ]; do sleep 1; done
    quick_probe_rc=${PROBE_RC:-0}
    quick_helper_error=poll
    quick_fast_state=helper-error
    return "$quick_probe_rc"
}
quick_decide_locked() {
    : > "$STATE_DIR/decided"
    : > "$AUTORATE_STATE_FILE"
    : > "$AUTORATE_RATE_FILE"
    autorate_action=hold
}
write_fast_rtt_status() { : > "$FAST_RTT_STATUS"; }
interrupt_quick_observation() { : > "$STATE_DIR/interrupted"; }
read_memory_available() { quick_memory_available_kib=16384; }
if [ "$1" = probe ]; then
    mkdir -p "$STATE_DIR"
    rate_lock_acquire
    advance_net_generation
    net_generation=$lifecycle_generation
    rate_lock_release
    autorate_quick_mode=1
    autorate_min_kbit=20000
    autorate_max_kbit=150000
    quick_busy_until=4102444800
    quick_rx_kbit=10000
    quick_tick 0
    # The retired loop must not revive its tree on the next slow reconcile.
    if [ "${net_stopping:-0}" = 1 ]; then
        apply_net && exit 1
    fi
    exit 0
fi
EOF
sed -n '/^mkdir -p "\$STATE_DIR"/,$p' "$SCRIPT" >> "$WORK/late-probe.sh"
for scenario in success failure restart; do
    probe_state="$WORK/probe-$scenario"
    mkdir -p "$probe_state"
    : > "$probe_state/kernel"
    : > "$probe_state/autorate.state"
    : > "$probe_state/autorate.rate"
    rm -f "$WORK/probe-ready" "$WORK/release-probe"
    probe_rc=0
    [ "$scenario" != failure ] || probe_rc=3
    PROBE_RC="$probe_rc" DEVMON_NET_DIR="$probe_state" \
        sh "$WORK/late-probe.sh" probe > "$WORK/probe.out" 2> "$WORK/probe.err" &
    probe_pid=$!
    children="$children $probe_pid"
    until_file "$WORK/probe-ready"
    DEVMON_NET_DIR="$probe_state" sh "$WORK/late-probe.sh" stop \
        > "$WORK/probe-stop.out" 2> "$WORK/probe-stop.err" &
    stop_pid=$!
    children="$children $stop_pid"
    until_file "$probe_state/status.json"
    wait "$stop_pid" || fail 'stop was blocked by the RTT probe'
    grep -qx stopped "$probe_state/status.json" || fail 'stop failed to publish before RTT returned'
    if [ "$scenario" = restart ]; then
        DEVMON_NET_DIR="$probe_state" sh "$WORK/late-probe.sh" apply \
            || fail 'new lifecycle could not apply'
    fi
    cp "$probe_state/status.json" "$WORK/probe-confirmed"
    cp "$probe_state.generation" "$WORK/generation-confirmed"
    : > "$WORK/release-probe"
    wait "$probe_pid" || { cat "$WORK/probe.err" >&2; fail 'probe did not retire cleanly'; }
    cmp "$probe_state/status.json" "$WORK/probe-confirmed" \
        || fail 'late probe overwrote the new lifecycle status'
    cmp "$probe_state.generation" "$WORK/generation-confirmed" \
        || fail 'old slow reconcile reopened a retired lifecycle'
    for path in decided interrupted autorate.state autorate.rate fast-rtt.json fast-rtt-error.tsv; do
        [ ! -e "$probe_state/$path" ] || fail "late $scenario probe recreated $path"
    done
    if [ "$scenario" = restart ]; then
        [ -f "$probe_state/kernel" ] || fail 'late probe removed new kernel state'
    else
        [ ! -f "$probe_state/kernel" ] || fail 'late probe restored stopped kernel state'
    fi
    echo "late $scenario probe discarded after lifecycle change PASS"
done

probe_state="$WORK/probe-setrate"
mkdir -p "$probe_state"
rm -f "$WORK/probe-ready" "$WORK/release-probe"
DEVMON_NET_DIR="$probe_state" sh "$WORK/late-probe.sh" probe \
    > "$WORK/probe.out" 2> "$WORK/probe.err" &
probe_pid=$!
children="$children $probe_pid"
until_file "$WORK/probe-ready"
cp "$probe_state.generation" "$WORK/generation-confirmed"
DEVMON_NET_DIR="$probe_state" sh "$WORK/late-probe.sh" setrate 65000 \
    || fail 'manual setrate was blocked during the RTT probe'
cmp "$probe_state.generation" "$WORK/generation-confirmed" \
    || fail 'manual setrate changed the lifecycle'
: > "$WORK/release-probe"
wait "$probe_pid" || fail 'probe failed to adopt manual setrate'
grep -qx 65000 "$probe_state/autorate.rate" || fail 'late decision reverted manual setrate'
[ ! -e "$probe_state/decided" ] || fail 'stale quick decision was run after manual setrate'
echo 'manual setrate remains authoritative during RTT without changing lifecycle PASS'

for engine in sqm policy; do
    SCRIPT="$ROOT/../ipk/data/usr/bin/devmon-$engine.sh"
    awk '/^mkdir -p "\$STATE_DIR"/ {exit} {print}' "$SCRIPT" > "$WORK/$engine.sh"
    cat >> "$WORK/$engine.sh" <<'EOF'
load_config() { :; }
apply_sqm_locked() {
    : > "$STATE_DIR/apply-entered"
    : > "$STATE_DIR/kernel"
    publish_status active
}
apply_blocks_locked() { apply_sqm_locked; }
teardown_locked() { rm -f "$STATE_DIR/kernel"; }
publish_status() {
    if [ "$1" = stopped ]; then
        : > "$STATE_DIR/status-ready"
        while [ ! -f "$TXN_WORK/release-status" ]; do sleep 1; done
    fi
    printf '%s\n' "$1" > "$STATE_DIR/published"
}
EOF
    sed -n '/^mkdir -p "\$STATE_DIR"/,$p' "$SCRIPT" >> "$WORK/$engine.sh"
    rm -f "$WORK/release-status"
    DEVMON_SQM_DIR="$WORK/$engine" DEVMON_BLOCK_DIR="$WORK/$engine" \
        sh "$WORK/$engine.sh" stop > "$WORK/$engine.stop.out" 2> "$WORK/$engine.stop.err" &
    stop_pid=$!
    children="$children $stop_pid"
    until_file "$WORK/$engine/status-ready"
    :
    DEVMON_SQM_DIR="$WORK/$engine" DEVMON_BLOCK_DIR="$WORK/$engine" \
        sh "$WORK/$engine.sh" apply > "$WORK/$engine.apply.out" 2> "$WORK/$engine.apply.err" &
    apply_pid=$!
    children="$children $apply_pid"
    sleep 1
    [ ! -f "$WORK/$engine/apply-entered" ] || fail "$engine apply crossed stop publication"
    : > "$WORK/release-status"
    wait "$stop_pid" || fail "$engine stop failed"
    wait "$apply_pid" || fail "$engine apply did not resume"
    [ -f "$WORK/$engine/kernel" ] || fail "$engine active kernel effect is missing"
    grep -qx active "$WORK/$engine/published" || fail "$engine stale stop overwrote active"
    echo "$engine stop teardown and publication are one transaction PASS"
done
echo 'network transaction tests PASSED'

#!/bin/sh
# Valid round -> real write/rename/read failure -> recovery. Functions injected
# by the normal config helper override BusyBox's built-in mv/printf as well.
set -eu
ROOT=$(CDPATH= cd -- "$(dirname "$0")" && pwd)
WORK=$(mktemp -d)
export DEVMON_SERVICE_LOCK="$WORK/service.lock"
trap 'rm -rf "$WORK"' EXIT INT TERM
COLLECTOR="$ROOT/../ipk/data/usr/bin/devmon-collect.sh"
STATS_SCRIPT="$ROOT/../ipk/data/usr/bin/devmon-stats.sh"
PYTHON=python3
command -v "$PYTHON" >/dev/null 2>&1 || PYTHON=python
SHELL_BIN=${DEVMON_TEST_BUSYBOX:-}
if [ -z "$SHELL_BIN" ]; then
    if command -v busybox >/dev/null 2>&1; then
        SHELL_BIN=$(command -v busybox)
    fi
fi
[ -n "$SHELL_BIN" ] || { echo 'collector publication tests require real BusyBox ash' >&2; exit 1; }
NATIVE_WORK=$WORK
NATIVE_COLLECTOR=$COLLECTOR
NATIVE_STATS_SCRIPT=$STATS_SCRIPT
case "$SHELL_BIN" in
    *.exe)
        NATIVE_WORK=$(cygpath -m "$WORK")
        NATIVE_COLLECTOR=$(cygpath -m "$COLLECTOR") ;;
esac
case "$SHELL_BIN" in *.exe) NATIVE_STATS_SCRIPT=$(cygpath -m "$STATS_SCRIPT") ;; esac
fail() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }
mkdir -p "$WORK/state" "$WORK/stats"
: > "$WORK/rules.log"
cat > "$WORK/functions.sh" <<'EOF'
config_load() { :; }
config_get() {
    case "$3" in
        enable_rates|stats_enable) value=1 ;;
        stats_backend) value=tc ;;
        engine) value=${TEST_BACKEND:-net} ;;
        stats_protocol_enabled) value=0 ;;
        lan_device) value=br-lan ;;
        wan_if) value=testwan ;;
        *) value=$4 ;;
    esac
    eval "$1=\$value"
}
fixture_mono() { cat "$TEST_WORK/mono"; }
date() {
    if [ "${TEST_REAL_FOLD:-0}" = 1 ] && [ "$1" = +%s ]; then
        cat "$TEST_WORK/epoch"
    else
        command date "$@"
    fi
}
fixture_ip() {
    case "$*" in
        '-4 neigh show') echo '192.0.2.10 lladdr 02:00:00:10:00:01 REACHABLE' ;;
        '-4 -o addr show') echo '1: br-lan inet 192.0.2.1/24 scope global br-lan' ;;
    esac
}
fixture_iptables() {
    case "$*" in
        '-S') return 0 ;;
        '-S FORWARD') echo "-A" "FORWARD" "-j" "DEVMON" ;;
        '-L DEVMON -v -n -x')
            n=$(cat "$TEST_WORK/counter")
            n=$((n + 100000))
            echo "1 $n all -- * * 192.0.2.10 0.0.0.0/0"
            echo "1 $n all -- * * 0.0.0.0/0 192.0.2.10" ;;
        *) echo "$*" >> "$TEST_WORK/rules.log" ;;
    esac
}
mv() {
    if [ "${TEST_ROLLBACK_FAIL:-}" = "${2##*/}" ] && [ "${1##*/}" = "$TEST_ROLLBACK_FAIL.rollback.tmp" ]; then
        echo "injected rollback $TEST_ROLLBACK_FAIL" >&2
        return 9
    fi
    if [ "${TEST_RENAME:-}" = "${2##*/}" ] && [ "${1##*/}" = "$TEST_RENAME.tmp" ]; then
        echo "injected rename $TEST_RENAME" >&2
        return 9
    fi
    command mv "$@"
}
cat() {
    if [ "${TEST_SEQ_READ_FAIL:-0}" = 1 ] && [ "${1##*/}" = sample.seq ]; then
        echo 'injected sequence read failure' >&2
        return 9
    fi
    command cat "$@"
}
printf() {
    case "$1" in
        '"global":'*)
            if [ "${TEST_PARTIAL_JSON:-0}" = 1 ]; then
                echo 'injected JSON output failure' >&2
                return 9
            fi ;;
    esac
    command printf "$@"
}
EOF
cat > "$WORK/stats.sh" <<'EOF'
case "$1" in
    poll)
        n=$(cat "$TEST_WORK/counter")
        printf '192.0.2.10 rx %s\n198.51.100.10 tx %s\n' "$n" "$n" > "$DEVMON_STATS_DIR/counters.tsv" ;;
    fold)
        if [ "${TEST_KILL_FOLD:-}" = entry ]; then kill -KILL $$; fi
        if [ "${TEST_REAL_FOLD:-0}" = 1 ]; then
            /bin/sh "$TEST_WORK/real-stats.sh" "$@"
            rc=$?
            printf '%s\n' "$rc" > "$TEST_WORK/fold.rc"
            exit "$rc"
        fi
        awk '{print $3}' "$3" >> "$TEST_WORK/folds"
        if [ "${TEST_FOLD_FAIL:-0}" = 1 ]; then
            echo 'injected flush failure after RAM fold' >&2
            exit 2
        fi ;;
    cleanup) exit 0 ;;
esac
EOF
cat > "$WORK/real-stats.sh" <<'EOF'
# Real fold/flush dispatch; only filesystem boundary commands are injected.
DEVMON_USAGE_DIR=$TEST_WORK/usage
DEVMON_STATS_DF_CMD=fixture_df
DEVMON_STATS_FLUSH_INTERVAL=0
fixture_df() {
    printf 'Filesystem 1024-blocks Used Available Capacity Mounted\nfixture 999999 0 999999 0%% /\n'
}
date() {
    if [ "$1" = +%s ]; then cat "$TEST_WORK/epoch"; else command date "$@"; fi
}
mv() {
    if [ "${TEST_KILL_FOLD:-}" = before ] && [ "${1##*/}" = today.tsv.tmp ] && [ "${2##*/}" = today.tsv ]; then
        kill -KILL $$
    fi
    if [ "${TEST_TODAY_RENAME_FAIL:-0}" = 1 ] && [ "${1##*/}" = today.tsv.tmp ] && [ "${2##*/}" = today.tsv ]; then
        echo 'injected actual TODAY rename failure' >&2
        return 9
    fi
    if [ "${TEST_FLASH_RENAME_FAIL:-0}" = 1 ] && [ "$2" = "$TEST_WORK/usage/$(command date -d "@$(cat "$TEST_WORK/epoch")" +%Y-%m-%d).tsv" ]; then
        echo 'injected actual flash rename failure' >&2
        return 9
    fi
    command mv "$@" || return $?
    if [ "${TEST_KILL_FOLD:-}" = after ] && [ "${1##*/}" = today.tsv.tmp ] && [ "${2##*/}" = today.tsv ]; then
        kill -KILL $$
    fi
}
. "$TEST_STATS_SCRIPT"
EOF
cat > "$WORK/capacity.sh" <<'EOF'
printf '%s\n' "$*" >> "$TEST_WORK/ticks"
EOF
cat > "$WORK/run.sh" <<'EOF'
DEVMON_STATE_DIR=$TEST_WORK/state
DEVMON_CONFIG_HELPER=$TEST_WORK/functions.sh
DEVMON_CONNTRACK=$TEST_WORK/ct
DEVMON_BOOT_FILE=$TEST_WORK/boot
DEVMON_LEASES=$TEST_WORK/leases
DEVMON_PROC_NET_DEV=$TEST_WORK/netdev
DEVMON_CT_COUNT_FILE=$TEST_WORK/count
DEVMON_CT_MAX_FILE=$TEST_WORK/max
DEVMON_STATS_DIR=$TEST_WORK/stats
DEVMON_STATS_CMD=$TEST_WORK/stats.sh
DEVMON_DPI_CMD=$TEST_WORK/stats.sh
DEVMON_CAPACITY_CMD=$TEST_WORK/capacity.sh
DEVMON_NOW_MONO_CMD=fixture_mono
DEVMON_IP_CMD=fixture_ip
DEVMON_IPTABLES_CMD=fixture_iptables
export DEVMON_STATS_DIR
set -- "${TEST_ENTRY:-once}"
. "$TEST_COLLECTOR"
EOF
printf 'boot-a\n' > "$WORK/boot"
printf '0 02:00:00:10:00:01 192.0.2.10 host *\n' > "$WORK/leases"
printf '2\n' > "$WORK/count"
printf '16384\n' > "$WORK/max"
round=0
prepare() {
    round=$((round + 1))
    printf '%s\n' "$((1000 + round * 10))" > "$WORK/mono"
    printf '%s\n' "$((1796601600 + round * 10))" > "$WORK/epoch"
    printf '%s\n' "$((round * 1000))" > "$WORK/counter"
    printf 'testwan: %s 0 0 0 0 0 0 0 %s 0 0 0 0 0 0 0\n' "$((round * 10000))" "$((round * 10000))" > "$WORK/netdev"
    : > "$WORK/ct"
    i=0
    while [ "$i" -lt "$round" ]; do
        echo 'ipv4 2 tcp 6 60 ESTABLISHED src=192.0.2.10 dst=203.0.113.250' >> "$WORK/ct"
        i=$((i + 1))
    done
}
run() {
    before_counter=$(awk '$2=="rx"{print $3}' "$WORK/state/counters.prev" 2>/dev/null || true)
    before_backend=$(cat "$WORK/state/counters.backend" 2>/dev/null || true)
    result=0
    env TEST_WORK="$NATIVE_WORK" TEST_COLLECTOR="$NATIVE_COLLECTOR" TEST_STATS_SCRIPT="$NATIVE_STATS_SCRIPT" "$@" \
        "$SHELL_BIN" ash "$NATIVE_WORK/run.sh" > "$WORK/out" 2> "$WORK/err" || result=$?
    after_counter=$(awk '$2=="rx"{print $3}' "$WORK/state/counters.prev" 2>/dev/null || true)
    after_backend=$(cat "$WORK/state/counters.backend" 2>/dev/null || true)
    if [ -n "$before_counter" ] && [ "$before_backend" = "$after_backend" ]; then
        printf '%s\n' "$(((after_counter - before_counter) * 2))" >> "$WORK/expected-folds"
    fi
    return "$result"
}
snapshot_sample() {
    for f in status.json conns.now conns.prev ct.global ct.states sample.seq sample.boot round.metrics; do
        cp "$WORK/state/$f" "$WORK/$f.saved"
    done
}
same_sample() {
    for f in status.json conns.now conns.prev ct.global ct.states sample.seq sample.boot round.metrics; do
        cmp -s "$WORK/state/$f" "$WORK/$f.saved" || fail "failure advanced $f"
    done
}
assert_json() {
    "$PYTHON" - "$WORK/state/status.json" "$@" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
dev = d['devices'][0]
mode = sys.argv[2]
if mode == 'valid':
    assert d['meta']['rates_valid'] == 1 and dev['rx_bps'] == int(sys.argv[3]), d
elif mode == 'counter-fail':
    assert d['meta']['rates_valid'] == 0 and not dev['rate_valid'], d
    assert 'counters-baseline-failed' in d['meta']['errors'], d
elif mode == 'wan-fail':
    assert d['global']['wan']['valid'] == 0 and d['global']['wan']['rx_bps'] == 0, d
    assert 'wan-baseline-failed' in d['meta']['errors'], d
elif mode == 'fresh-backend':
    assert d['meta']['first_sample'] == 1 and d['meta']['rates_valid'] == 0, d
elif mode == 'recovered-sample':
    assert d['meta']['seq'] == int(sys.argv[3]), d
    assert dev['conns_net'] == 2, d
PY
}
prepare; run || fail 'initial baseline failed'
prepare; run || fail 'valid round failed'
assert_json valid 100

# Backend write and rename failures restore all three counter baselines. The
# netfilter candidate deliberately uses different absolute counters.
for fault in write rename; do
    for f in counters.prev rate.meta counters.backend; do cp "$WORK/state/$f" "$WORK/$f.saved"; done
    cp "$WORK/folds" "$WORK/folds.saved"
    prepare
    if [ "$fault" = write ]; then
        mkdir "$WORK/state/counters.backend.tmp"
        run TEST_BACKEND=legacy || fail 'backend write error killed degraded publication'
        rmdir "$WORK/state/counters.backend.tmp"
    else
        run TEST_BACKEND=legacy TEST_RENAME=counters.backend || fail 'backend rename error killed degraded publication'
    fi
    assert_json counter-fail
    for f in counters.prev rate.meta counters.backend; do cmp -s "$WORK/state/$f" "$WORK/$f.saved" || fail "backend failure changed $f"; done
    cmp -s "$WORK/folds" "$WORK/folds.saved" || fail 'failed backend commit folded bytes'
    prepare; run || fail 'backend recovery failed'; assert_json valid 100
done
prepare; run TEST_BACKEND=legacy || fail 'deliberate backend switch failed'; assert_json fresh-backend
prepare; run TEST_BACKEND=legacy || fail 'netfilter valid round failed'; assert_json valid 100
prepare; run || fail 'tc switch failed'; assert_json fresh-backend
prepare; run || fail 'tc recovery failed'; assert_json valid 100

for fault in write rename; do
    cp "$WORK/state/wan.prev" "$WORK/wan.saved"
    cp "$WORK/ticks" "$WORK/ticks.saved"
    prepare
    if [ "$fault" = write ]; then
        mkdir "$WORK/state/wan.prev.tmp"
        run || fail 'WAN write error killed device collection'
        rmdir "$WORK/state/wan.prev.tmp"
    else
        run TEST_RENAME=wan.prev || fail 'WAN rename error killed device collection'
    fi
    assert_json wan-fail
    cmp -s "$WORK/state/wan.prev" "$WORK/wan.saved" || fail 'failed WAN write changed baseline'
    cmp -s "$WORK/ticks" "$WORK/ticks.saved" || fail 'failed WAN write ticked capacity'
    prepare; run || fail 'WAN recovery failed'
    grep -q '"rx_bps":1000,"tx_bps":1000,"valid":2' "$WORK/state/status.json" || fail 'WAN recovery lost actual window'
done

# Sample identity and JSON are one publication boundary. Successful folds stay
# consumed even when the later publication fails; recovery must not bill twice.
for target in sample.seq sample.boot conns.now conns.prev ct.global ct.states status.json; do
    for fault in write rename; do
        snapshot_sample
        old_seq=$(cat "$WORK/state/sample.seq")
        prepare
        if [ "$fault" = write ]; then
            mkdir "$WORK/state/$target.tmp"
            if run; then fail "$target write failure returned success"; fi
            rmdir "$WORK/state/$target.tmp"
        else
            if run TEST_RENAME="$target"; then fail "$target rename failure returned success"; fi
        fi
        same_sample
        grep -Eq '(sample-baseline|conntrack-read|status-write|status-publish)-failed' "$WORK/state/collect.log" || fail 'publication failure lost reason'
        prepare; run || fail "$target recovery failed"
        assert_json recovered-sample "$((old_seq + 1))"
    done
done
snapshot_sample
old_seq=$(cat "$WORK/state/sample.seq")
prepare
if run TEST_SEQ_READ_FAIL=1; then fail 'sequence read failure returned success'; fi
same_sample
grep -q 'injected sequence read failure' "$WORK/state/collect.log" || fail 'sequence read stderr lost'
prepare; run || fail 'sequence read recovery failed'
assert_json recovered-sample "$((old_seq + 1))"

snapshot_sample
old_seq=$(cat "$WORK/state/sample.seq")
prepare; printf 'boot-b\n' > "$WORK/boot"
if run TEST_RENAME=sample.boot; then fail 'changed boot publication failure returned success'; fi
same_sample
prepare; run || fail 'changed boot recovery failed'
"$PYTHON" - "$WORK/state/status.json" "$((old_seq + 1))" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
assert d['meta']['boot'] == 'boot-b' and d['meta']['seq'] == int(sys.argv[2]), d
assert d['devices'][0]['conns_net'] is None, d
PY

snapshot_sample
prepare
if run TEST_PARTIAL_JSON=1; then fail 'partial JSON output returned success'; fi
same_sample
grep -q 'injected JSON output failure' "$WORK/state/collect.log" || fail 'partial JSON stderr lost'
prepare; run || fail 'partial JSON recovery failed'

snapshot_sample
cp "$WORK/state/counters.prev" "$WORK/counters.saved"
cp "$WORK/folds" "$WORK/folds.saved"
cp "$WORK/rules.log" "$WORK/rules.saved"
prepare; mv "$WORK/ct" "$WORK/ct.missing"
if run; then fail 'unreadable conntrack returned success'; fi
same_sample
cmp -s "$WORK/state/counters.prev" "$WORK/counters.saved" || fail 'unreadable conntrack advanced counters'
cmp -s "$WORK/folds" "$WORK/folds.saved" || fail 'unreadable conntrack folded bytes'
cmp -s "$WORK/rules.log" "$WORK/rules.saved" || fail 'unreadable conntrack changed rules'
prepare; run || fail 'conntrack read recovery failed'; assert_json valid 100

for fault in write rename; do
    cp "$WORK/state/round.metrics" "$WORK/metrics.saved"
    old_seq=$(cat "$WORK/state/sample.seq")
    prepare
    if [ "$fault" = write ]; then
        mkdir "$WORK/state/round.metrics.tmp"
        if run; then fail 'metrics write failure returned success'; fi
        rmdir "$WORK/state/round.metrics.tmp"
    else
        if run TEST_RENAME=round.metrics; then fail 'metrics rename failure returned success'; fi
    fi
    cmp -s "$WORK/state/round.metrics" "$WORK/metrics.saved" || fail 'failed metrics replaced previous cost'
    [ "$(cat "$WORK/state/sample.seq")" -eq "$((old_seq + 1))" ] || fail 'metrics failure undid confirmed sample'
    assert_json valid 100
    prepare; run || fail 'metrics recovery failed'
done

prepare; run TEST_FOLD_FAIL=1 || fail 'storage flush failure removed real-time collection'
assert_json valid 100
prepare; run || fail 'storage flush recovery failed'; assert_json valid 100
# Every non-zero fold is precisely the actual delta of one or two 10s windows.
# Post-fold publication retries contribute 1000, pre-fold failures contribute
# the deferred window once. Absolute counters or repeat charging violate this.
"$PYTHON" - "$WORK/folds" "$WORK/expected-folds" <<'PY'
import sys
values = [int(x) for x in open(sys.argv[1]) if x.strip()]
assert values and all(x in (0, 1000, 2000) for x in values), values
expected = sum(int(x) for x in open(sys.argv[2]))
assert sum(values) == expected, (sum(values), expected, values)
PY
prepare; run TEST_ENTRY=test-read || fail 'readonly round failed'
grep -q '"readonly":true' "$WORK/out" || fail 'readonly round omitted JSON'
if run TEST_ENTRY=test-read TEST_PARTIAL_JSON=1; then fail 'readonly publication error returned success'; fi
[ -z "$(find "$WORK/state" -maxdepth 1 -name 'testread.*' -print)" ] || fail 'readonly private state survived'

# Drive actual cmd_fold and cmd_flush through the actual collector. The tc poll
# fixture supplies absolute counters; no simulated fold decides consumption.
rm -rf "$WORK/state" "$WORK/stats"
mkdir -p "$WORK/state" "$WORK/stats" "$WORK/usage"
round=0
prepare; run TEST_REAL_FOLD=1 || fail 'actual fold baseline failed'
prepare; run TEST_REAL_FOLD=1 || fail 'actual valid fold failed'
grep -qx '192.0.2.10 1000 1000' "$WORK/stats/today.tsv" || fail 'actual initial ledger incorrect'
for fault in write rename; do
    for f in counters.prev rate.meta counters.backend; do cp "$WORK/state/$f" "$WORK/$f.fold-saved"; done
    cp "$WORK/stats/today.tsv" "$WORK/today.fold-saved"
    prepare
    if [ "$fault" = write ]; then
        mkdir "$WORK/stats/today.tsv.tmp"
        run TEST_REAL_FOLD=1 || fail 'pre-consumption write error killed degraded status'
        rmdir "$WORK/stats/today.tsv.tmp"
    else
        run TEST_REAL_FOLD=1 TEST_TODAY_RENAME_FAIL=1 || fail 'pre-consumption rename error killed degraded status'
    fi
    [ "$(cat "$WORK/fold.rc")" = 1 ] || fail 'actual pre-consumption error did not return 1'
    for f in counters.prev rate.meta counters.backend; do cmp -s "$WORK/state/$f" "$WORK/$f.fold-saved" || fail "pre-consumption failure advanced $f"; done
    cmp -s "$WORK/stats/today.tsv" "$WORK/today.fold-saved" || fail 'pre-consumption failure changed live totals'
    grep -q '"rates_valid":0' "$WORK/state/status.json" || fail 'unconsumed fold claimed rate'
    grep -q 'stats-storage-failed' "$WORK/state/status.json" || fail 'unconsumed fold hid error'
    prepare; run TEST_REAL_FOLD=1 || fail 'actual pre-consumption recovery failed'
    assert_json valid 100
    grep -qx "192.0.2.10 $(((round - 1) * 1000)) $(((round - 1) * 1000))" "$WORK/stats/today.tsv" || fail 'deferred window not billed exactly once'
done

prepare; run TEST_REAL_FOLD=1 TEST_FLASH_RENAME_FAIL=1 || fail 'actual post-consumption error removed live rate'
[ "$(cat "$WORK/fold.rc")" = 2 ] || fail 'actual consumed storage error did not return 2'
assert_json valid 100
grep -qx "192.0.2.10 $(((round - 1) * 1000)) $(((round - 1) * 1000))" "$WORK/stats/today.tsv" || fail 'post-consumption error lost RAM bytes'
prepare; run TEST_REAL_FOLD=1 || fail 'actual post-consumption recovery failed'
grep -qx "192.0.2.10 $(((round - 1) * 1000)) $(((round - 1) * 1000))" "$WORK/stats/today.tsv" || fail 'post-consumption recovery double billed'
day=$(date -d "@$(cat "$WORK/epoch")" +%Y-%m-%d)
cmp -s "$WORK/stats/today.tsv" "$WORK/usage/$day.tsv" || fail 'actual flash recovery differs from RAM'

# A later status failure must never undo successful RAM consumption.
prepare
if run TEST_REAL_FOLD=1 TEST_RENAME=status.json; then fail 'actual fold/status error returned success'; fi
prepare; run TEST_REAL_FOLD=1 || fail 'actual fold/status recovery failed'
grep -qx "192.0.2.10 $(((round - 1) * 1000)) $(((round - 1) * 1000))" "$WORK/stats/today.tsv" || fail 'later status retry double billed actual fold'

# Rollback itself is a checked boundary. Retain its old counter evidence and
# return an error; a mixed baseline must never masquerade as a normal round.
rm -rf "$WORK/state" "$WORK/stats" "$WORK/usage"
mkdir -p "$WORK/state" "$WORK/stats" "$WORK/usage"
round=0
prepare; run TEST_REAL_FOLD=1 || fail 'rollback baseline failed'
prepare; run TEST_REAL_FOLD=1 || fail 'rollback initial fold failed'
cp "$WORK/state/counters.prev" "$WORK/rollback.saved"
snapshot_sample
prepare
if run TEST_REAL_FOLD=1 TEST_TODAY_RENAME_FAIL=1 TEST_ROLLBACK_FAIL=counters.prev; then fail 'actual rollback failure returned success'; fi
same_sample
cmp -s "$WORK/state/counters.prev.rollback" "$WORK/rollback.saved" || fail 'rollback failure discarded counter evidence'
grep -q 'injected rollback counters.prev' "$WORK/state/collect.log" || fail 'rollback failure stderr lost'
prepare; run TEST_REAL_FOLD=1 || fail 'rollback EIO recovery failed'
grep -qx "192.0.2.10 $(((round - 1) * 1000)) $(((round - 1) * 1000))" "$WORK/stats/today.tsv" || fail 'rollback EIO recovery lost the refused window'
run TEST_REAL_FOLD=1 || fail 'rollback recovery repeat failed'
grep -qx "192.0.2.10 $(((round - 1) * 1000)) $(((round - 1) * 1000))" "$WORK/stats/today.tsv" || fail 'rollback EIO recovery billed twice'

for kill_point in entry before after; do
    rm -rf "$WORK/state" "$WORK/stats" "$WORK/usage"
    mkdir -p "$WORK/state" "$WORK/stats" "$WORK/usage"
    round=0
    prepare; run TEST_REAL_FOLD=1 || fail 'killed fold baseline failed'
    prepare; run TEST_REAL_FOLD=1 || fail 'killed fold initial consumption failed'
    snapshot_sample
    cp "$WORK/stats/today.tsv" "$WORK/today.kill-saved"
    prepare
    if run TEST_REAL_FOLD=1 TEST_KILL_FOLD="$kill_point"; then fail "killed fold $kill_point returned success"; fi
    same_sample
    [ -f "$WORK/state/counters.pending" ] && [ -f "$WORK/state/counters.prev.rollback" ] || fail 'killed fold discarded recovery evidence'
    if [ "$kill_point" != after ]; then
        cmp -s "$WORK/stats/today.tsv" "$WORK/today.kill-saved" || fail 'pre-consumption kill changed ledger'
    else
        grep -qx "192.0.2.10 $(((round - 1) * 1000)) $(((round - 1) * 1000))" "$WORK/stats/today.tsv" || fail 'post-consumption kill lost ledger'
    fi
    prepare; run TEST_REAL_FOLD=1 || fail "killed fold $kill_point recovery failed"
    grep -qx "192.0.2.10 $(((round - 1) * 1000)) $(((round - 1) * 1000))" "$WORK/stats/today.tsv" || fail "killed fold $kill_point lost/doubled the window"
    run TEST_REAL_FOLD=1 || fail 'killed fold recovery repeat failed'
    grep -qx "192.0.2.10 $(((round - 1) * 1000)) $(((round - 1) * 1000))" "$WORK/stats/today.tsv" || fail 'killed fold repeat billed twice'
    [ ! -e "$WORK/state/counters.pending" ] || fail 'recovered fold retained pending marker'
done

# Cleanup cannot delete the counter evidence before resolving an interrupted
# fold. The same recovery path applies even without another sampling round.
prepare
if run TEST_REAL_FOLD=1 TEST_KILL_FOLD=before; then fail 'cleanup setup kill returned success'; fi
run TEST_REAL_FOLD=1 TEST_ENTRY=cleanup || fail 'cleanup did not recover interrupted fold'
[ ! -e "$WORK/state/counters.pending" ] && [ ! -e "$WORK/state/counters.prev" ] || fail 'cleanup retained unresolved baseline'
awk 'NF!=3 || $2!=3000 || $3!=3000 {bad=1} END {exit bad || NR!=1}' "$WORK/stats/today.tsv" || fail 'cleanup changed unconsumed ledger'
printf 'collector publication tests PASSED (real BusyBox ash)\n'

#!/bin/sh
# Exercise the real status writer with bounded kernel read fixtures. Failed
# writes must never rename partial JSON over the last confirmed state.
set -eu
ROOT=$(CDPATH= cd -- "$(dirname "$0")" && pwd)
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT INT TERM
mkdir -p "$WORK/net" "$WORK/block" "$WORK/policy"
SCRIPT="$ROOT/../ipk/data/usr/bin/devmon-net.sh"
{
    sed -n '/^json_escape_field()/,/^}/p' "$SCRIPT"
    sed -n '/^publish_status()/,/^}/p' "$SCRIPT"
} > "$WORK/functions.sh"
cat > "$WORK/run.sh" <<'EOF'
#!/bin/sh
set -u
. "$1/functions.sh"
STATE_DIR=$1/net
BLOCK_VIEW_DIR=$1/block
POLICY_VIEW_DIR=$1/policy
STATUS_JSON=$STATE_DIR/status.json
STATUS_TMP=$STATUS_JSON.tmp
PLAN_FILE=$STATE_DIR/plan.tsv
APPLIED_FILE=$STATE_DIR/applied.tsv
AUTORATE_RATE_FILE=$STATE_DIR/autorate.rate
BLOCK_CHAIN=DEVMON_BLOCK
IFB_NAME=devmontestifb0
IPTABLES_CMD=fixture_iptables
DATE_CMD=fixture_date
kernel_write_failed=0
block_enabled=1
shaping_enabled=0
wan_device=devmontestwan0
autorate_min_kbit=20000
autorate_max_kbit=150000
autorate_rtt_threshold_ms=15
autorate_refractory_s=60
quick_memory_available_kib=20000
apply_errors=""
fixture_date() { printf '1796654000\n'; }
fixture_iptables() {
    case "$1" in
        -L) return 0 ;;
        -S)
            case "$2" in
                DEVMON_BLOCK) printf '%s\n' '-A DEVMON_BLOCK -s 192.0.2.10/32 -o devmontestwan0 -j REJECT' ;;
                FORWARD) printf '%s\n' '-A FORWARD -j DEVMON_BLOCK' ;;
            esac
            return 0
            ;;
    esac
}
count_plan_lines() { [ "$1" != B ] || { printf '1\n'; return; }; printf '0\n'; }
resolve_block_hook() { BLOCK_HOOK=FORWARD; }
parse_block_rules() {
    [ "${DEVMON_TEST_OBSERVED_FAILURE:-}" != partial ] || {
        command printf '1\t192.0.2.10/32\t-\tdevmontestwan0\tREJECT\t1\t-\n'
        printf 'injected observed ENOSPC after partial output\n' >&2
        return 9
    }
    [ "${DEVMON_TEST_OBSERVED_FAILURE:-}" != write ] || return 9
    printf '1\t192.0.2.10/32\t-\tdevmontestwan0\tREJECT\t1\t-\n'
}
cat() {
    [ "${DEVMON_TEST_OBSERVED_FAILURE:-}" != read ] || [ "$1" != "$STATE_DIR/blocks.observed" ] || {
        printf 'injected observed read failure\n' >&2
        return 9
    }
    command cat "$@"
}
quick_poll_interval_ms() { printf '500\n'; }
note_error() { printf '%s\n' "$1" >> "$STATE_DIR/errors"; }
mv() {
    if [ "$2" = "${DEVMON_TEST_RENAME_TARGET:-}" ]; then
        printf 'injected rename failure\n' >&2
        return 9
    fi
    command mv "$@"
}
publish_status active
EOF
fail() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }
sh "$WORK/run.sh" "$WORK"
grep -q '"observed_blocks":\[{"detail":"192.0.2.10/32"' "$WORK/net/status.json" \
    || fail 'confirmed baseline lacks actual block observation'
grep -q '"block_readback_error":false' "$WORK/net/status.json" || fail 'confirmed baseline is unreadable'
for view in net block policy; do
    cp "$WORK/$view/status.json" "$WORK/$view/confirmed.json"
    mkdir "$WORK/$view/status.json.tmp"
    if sh "$WORK/run.sh" "$WORK" > "$WORK/out" 2> "$WORK/err"; then
        fail "$view writer hid a temporary file write failure"
    fi
    cmp "$WORK/$view/status.json" "$WORK/$view/confirmed.json" \
        || fail "$view write failure replaced confirmed JSON"
    grep -q 'devmon-net: .*publication' "$WORK/err" || fail 'failure had no reason'
    rmdir "$WORK/$view/status.json.tmp"
    sh "$WORK/run.sh" "$WORK"
done
for view in net block policy; do
    cp "$WORK/$view/status.json" "$WORK/$view/confirmed.json"
    if DEVMON_TEST_RENAME_TARGET="$WORK/$view/status.json" \
        sh "$WORK/run.sh" "$WORK" > "$WORK/out" 2> "$WORK/err"; then
        fail "$view writer hid a rename failure"
    fi
    cmp "$WORK/$view/status.json" "$WORK/$view/confirmed.json" \
        || fail "$view rename failure replaced confirmed JSON"
    sh "$WORK/run.sh" "$WORK"
done
for failure in write partial read redirect; do
    for view in net block policy; do
        cp "$WORK/$view/status.json" "$WORK/$view/confirmed.json"
    done
    if [ "$failure" = redirect ]; then
        rm -f "$WORK/net/blocks.observed"
        mkdir "$WORK/net/blocks.observed"
    fi
    if DEVMON_TEST_OBSERVED_FAILURE="$failure" sh "$WORK/run.sh" "$WORK" > "$WORK/out" 2> "$WORK/err"; then
        fail "observed $failure failure returned successful empty evidence"
    fi
    for view in net block policy; do
        cmp "$WORK/$view/status.json" "$WORK/$view/confirmed.json" \
            || fail "observed $failure replaced confirmed $view JSON"
    done
    grep -q 'devmon-net: block-status-observation-' "$WORK/err" || fail 'observed failure had no reason'
    [ "$failure" != redirect ] || rmdir "$WORK/net/blocks.observed"
    sh "$WORK/run.sh" "$WORK" || fail 'observed staging did not recover'
done
printf 'net status publication tests PASSED\n'

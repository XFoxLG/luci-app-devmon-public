#!/bin/sh
# Real legacy public apply/stop entries with isolated kernel fixtures. Inject
# failures with functions because BusyBox builtins do not consult PATH.
set -eu
ROOT=$(CDPATH= cd -- "$(dirname "$0")" && pwd)
WORK=$(mktemp -d)
export DEVMON_SERVICE_LOCK="$WORK/service.lock"
trap 'rm -rf "$WORK"' EXIT INT TERM
fail() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }
for engine in sqm policy; do
    SCRIPT="$ROOT/../ipk/data/usr/bin/devmon-$engine.sh"
    mkdir -p "$WORK/$engine"
    awk '/^mkdir -p "\$STATE_DIR"/ {exit} {print}' "$SCRIPT" > "$WORK/$engine.sh"
    cat >> "$WORK/$engine.sh" <<'EOF'
fixture_date() { command printf '1796654000\n'; }
DATE_CMD=fixture_date
load_config() {
    wan_device=devmontestwan0
    total_down_kbit=60000; total_up_kbit=30000
    sqm_enabled=1; block_enabled=1
    [ "${DEVMON_TEST_APPLY_PATH:-}" != disabled ] || { sqm_enabled=0; block_enabled=0; }
}
sqm_matches_kernel() { [ "${DEVMON_TEST_APPLY_PATH:-}" != install ]; }
remove_legacy_shaping() { return 0; }
preflight_device() { return 0; }
ensure_ifb_redirect() { return 0; }
ensure_shaper() { return 0; }
fixture_ip() { [ "$#" = 2 ]; }
IP_CMD=fixture_ip
read_redirects() { : > "$STATE_DIR/filters.read"; redirect_count=0; }
log_line() { :; }
teardown_member_shaping() { return 0; }
release_marker() { rm -f "$1"; }
remove_block_chain() { return 0; }
compute_plan() { command printf 'S\t1\t1\n' > "$PLAN_FILE"; }
blocks_match_kernel() { [ "${DEVMON_TEST_APPLY_PATH:-}" != install ]; }
ensure_block_chain() { return 0; }
prune_unwanted_blocks() { return 0; }
record_applied_plan() { return 0; }
detect_block_target() { BLOCK_TARGET=REJECT; }
verify_blocks() {
    block_snapshot_ready=1; block_readback_error=false; block_hook_copies=1
    verify_class_count=0; verify_filter_count=0; verify_block_count=0
    : > "$STATE_DIR/observed.blocks"
}
printf() {
    case "${DEVMON_TEST_PUBLICATION_FAILURE:-}:$1" in
        write:\{\"ts\"*) return 9 ;;
        partial:*,\"lan_dev\"*|partial:*,\"verified\"*)
            command printf 'TRUNCATED'
            return 9
            ;;
    esac
    command printf "$@"
}
mv() {
    [ "${DEVMON_TEST_PUBLICATION_FAILURE:-}" != rename ] || [ "$2" != "$STATUS_JSON" ] || return 9
    command mv "$@"
}
EOF
    sed -n '/^mkdir -p "\$STATE_DIR"/,$p' "$SCRIPT" >> "$WORK/$engine.sh"
done
run_public() {
    DEVMON_SQM_DIR="$WORK/sqm" DEVMON_BLOCK_DIR="$WORK/policy" \
        DEVMON_SQM_IFB=devmontestifb0 sh "$WORK/$engine.sh" "$entry"
}
for engine in sqm policy; do
    for path in active disabled install; do
        for entry in apply stop; do
            DEVMON_TEST_APPLY_PATH=$path
            export DEVMON_TEST_APPLY_PATH
            run_public || fail "$engine $entry $path baseline failed"
            cp "$WORK/$engine/status.json" "$WORK/confirmed.json"
            for failure in write partial rename redirect; do
                if [ "$failure" = redirect ]; then
                    rm -f "$WORK/$engine/status.json.tmp"
                    mkdir "$WORK/$engine/status.json.tmp"
                fi
                if DEVMON_TEST_PUBLICATION_FAILURE=$failure run_public > "$WORK/out" 2> "$WORK/err"; then
                    fail "$engine $entry $path hid $failure publication failure"
                fi
                cmp "$WORK/$engine/status.json" "$WORK/confirmed.json" \
                    || fail "$engine $entry $path replaced confirmed JSON after $failure"
                grep -q 'status-publication' "$WORK/err" || fail "$engine publication failure lacked reason"
                [ "$failure" != redirect ] || rmdir "$WORK/$engine/status.json.tmp"
                run_public || fail "$engine $entry $path did not recover after $failure"
                cmp "$WORK/$engine/status.json" "$WORK/confirmed.json" || fail 'retry changed expected snapshot'
            done
            printf '%s public %s %s: write/partial/rename/redirect failure and retry PASS\n' "$engine" "$entry" "$path"
        done
    done
done
printf 'legacy status publication tests PASSED\n'

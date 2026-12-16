#!/bin/sh
# Behavior tests for devmon-stats.sh, the tc-layer per-device counter and usage
# ledger. Everything runs against a stub `tc` that models just the surface the
# script uses (qdisc show/add/del, filter show/add/del, -s action statistics),
# so no kernel object is ever touched and the whole suite runs on Windows.
set -u

ROOT="$(cd "$(dirname "$0")" && pwd)"
SCRIPT="$ROOT/../ipk/data/usr/bin/devmon-stats.sh"

WORK="$(mktemp -d)"
BIN="$WORK/bin"
STATE="$WORK/tcstate"
NET="$WORK/net"
STATS="$WORK/stats"
USAGE="$WORK/usage"
mkdir -p "$BIN" "$STATE" "$NET/br-lan/brif" "$NET/ifb-wan" "$STATS" "$USAGE"
: > "$NET/br-lan/brif/eth0"
: > "$NET/br-lan/brif/ra0"
: > "$NET/br-lan/brif/rai0"

TC_LOG="$WORK/tc.log"
: > "$TC_LOG"
IP_LOG="$WORK/ip.log"
: > "$IP_LOG"
LINKS="$WORK/links"
mkdir -p "$LINKS"
printf 'qdisc htb 1: root refcnt 2\n' > "$STATE/rootqdisc.ifb-wan"
# The shared IFB is adopted only when WAN traffic actually reaches it.
printf 'ifb-wan\n' > "$STATE/redirect.eth1.10"

fail() { echo "FAIL: $1"; exit 1; }

run_storage_regressions() {
    # Focused storage-only regressions. They deliberately avoid the tc fixture:
    # the publication bugs live in fold/flush and must be cheap enough to run
    # first when DEVMON_STATS_STORAGE_ONLY=1 is set.
    #
    # A failed day rollover must preserve the old day's totals: clearing the
    # live file before its publication succeeds turns a transient write error
    # into permanent data loss. We do not assert a pending-queue format here;
    # that remains the fix's implementation choice.
    spub_work=$(mktemp -d)
    spub_epoch=1792872048
    spub_day=$(date -d "@$spub_epoch" +%Y-%m-%d)

    # Case 1: after a reboot, /tmp has no live totals but the same day already
    # has a flash archive. Folding a delta must start from that archive, not
    # replace it. A second fold proves the recovered archive is not seeded
    # again, and an empty fold leaves the persisted bytes alone.
    spub_stats1="$spub_work/stats-recover"
    spub_usage1="$spub_work/usage-recover"
    spub_target1="$spub_usage1/$spub_day.tsv"
    mkdir -p "$spub_stats1" "$spub_usage1"
    printf '192.0.2.10 4294967296 3069253071\n' > "$spub_target1"
    printf '192.0.2.10 rx 9\n198.51.100.10 tx 7\n' > "$spub_work/delta.txt"

    env DEVMON_STATS_DIR="$spub_stats1" DEVMON_USAGE_DIR="$spub_usage1" \
        DEVMON_STATS_FLUSH_INTERVAL=0 \
        sh "$SCRIPT" fold "$spub_epoch" "$spub_work/delta.txt" \
        || fail "same-day recovery fold exited non-zero"
    printf '192.0.2.10 4294967305 3069253078\n' > "$spub_work/expected1.tsv"
    cmp -s "$spub_work/expected1.tsv" "$spub_target1" \
        || fail "same-day fold replaced the archive; expected $(cat "$spub_work/expected1.tsv" 2>/dev/null), got $(cat "$spub_target1" 2>/dev/null)"

    env DEVMON_STATS_DIR="$spub_stats1" DEVMON_USAGE_DIR="$spub_usage1" \
        DEVMON_STATS_FLUSH_INTERVAL=0 \
        sh "$SCRIPT" fold "$spub_epoch" "$spub_work/delta.txt" \
        || fail "second same-day fold exited non-zero"
    printf '192.0.2.10 4294967314 3069253085\n' > "$spub_work/expected2.tsv"
    cmp -s "$spub_work/expected2.tsv" "$spub_target1" \
        || fail "same-day archive was double-seeded; expected $(cat "$spub_work/expected2.tsv" 2>/dev/null), got $(cat "$spub_target1" 2>/dev/null)"

    env DEVMON_STATS_DIR="$spub_stats1" DEVMON_USAGE_DIR="$spub_usage1" \
        DEVMON_STATS_FLUSH_INTERVAL=0 \
        sh "$SCRIPT" fold "$spub_epoch" \
        || fail "empty fold exited non-zero"
    cmp -s "$spub_work/expected2.tsv" "$spub_target1" \
        || fail "empty fold changed persisted totals; expected $(cat "$spub_work/expected2.tsv" 2>/dev/null), got $(cat "$spub_target1" 2>/dev/null)"

    # Case 2a: a directory at the temporary publication path is a real cp
    # failure. Flush must report failure and leave the old archive, live file,
    # previous lastflush marker and the retention candidate untouched; pruning
    # only after a successful publish is the safe order.
    spub_stats2="$spub_work/stats-cp-fail"
    spub_usage2="$spub_work/usage-cp-fail"
    spub_target2="$spub_usage2/$spub_day.tsv"
    spub_live2="$spub_stats2/today.tsv"
    mkdir -p "$spub_stats2" "$spub_usage2"
    printf '192.0.2.10 2000 3000\n' > "$spub_target2"
    printf '192.0.2.10 22 33\n' > "$spub_live2"
    printf '%s\n' "$spub_day" > "$spub_stats2/today.day"
    printf '1700000000\n' > "$spub_stats2/lastflush"
    printf '192.0.2.10 1 1\n' > "$spub_usage2/2000-01-01.tsv"
    mkdir "$spub_target2.tmp"

    env DEVMON_STATS_DIR="$spub_stats2" DEVMON_USAGE_DIR="$spub_usage2" \
        DEVMON_STATS_FLUSH_INTERVAL=0 DEVMON_STATS_RETENTION_DAYS=1 \
        sh "$SCRIPT" flush
    spub_rc=$?
    [ "$spub_rc" -ne 0 ] || fail "cp failure returned success"
    printf '192.0.2.10 2000 3000\n' > "$spub_work/old-cp.tsv"
    cmp -s "$spub_target2" "$spub_work/old-cp.tsv" \
        || fail "failed cp changed the old archive: $(cat "$spub_target2" 2>/dev/null)"
    printf '192.0.2.10 22 33\n' > "$spub_work/syntheticservice-1.tsv"
    cmp -s "$spub_live2" "$spub_work/syntheticservice-1.tsv" \
        || fail "failed cp changed live totals: $(cat "$spub_live2" 2>/dev/null)"
    [ "$(cat "$spub_stats2/lastflush" 2>/dev/null)" = "1700000000" ] \
        || fail "failed cp updated lastflush"
    [ -f "$spub_usage2/2000-01-01.tsv" ] \
        || fail "failed cp pruned the older retention candidate"

    # Case 2b covers the mv half of publication: cp succeeds, but mv from the
    # temporary publication path is forced to fail. The same no-side-effects
    # contract applies.
    spub_stats3="$spub_work/stats-mv-fail"
    spub_usage3="$spub_work/usage-mv-fail"
    spub_target3="$spub_usage3/$spub_day.tsv"
    spub_live3="$spub_stats3/today.tsv"
    spub_stub="$spub_work/stub"
    mkdir -p "$spub_stats3" "$spub_usage3" "$spub_stub"
    printf '192.0.2.10 2000 3000\n' > "$spub_target3"
    printf '192.0.2.10 22 33\n' > "$spub_live3"
    printf '%s\n' "$spub_day" > "$spub_stats3/today.day"
    printf '1700000000\n' > "$spub_stats3/lastflush"
    printf '192.0.2.10 1 1\n' > "$spub_usage3/2000-01-01.tsv"
    spub_real_mv=$(command -v mv)
    cat > "$spub_stub/mv" <<'EOF'
#!/bin/sh
for spub_arg in "$@"; do
    case "$spub_arg" in
        */$DEVMON_TEST_STORAGE_PUB_TMP) exit 73 ;;
    esac
done
exec "$DEVMON_TEST_STORAGE_REAL_MV" "$@"
EOF
    chmod +x "$spub_stub/mv"

    # BusyBox standalone ash can resolve applets before PATH. Inject the
    # publication command explicitly so this failure really reaches mv.
    env DEVMON_STATS_MV_CMD="$spub_stub/mv" \
        DEVMON_TEST_STORAGE_REAL_MV="$spub_real_mv" \
        DEVMON_TEST_STORAGE_PUB_TMP="$spub_day.tsv.tmp" \
        DEVMON_STATS_DIR="$spub_stats3" DEVMON_USAGE_DIR="$spub_usage3" \
        DEVMON_STATS_FLUSH_INTERVAL=0 DEVMON_STATS_RETENTION_DAYS=1 \
        sh "$SCRIPT" flush
    spub_rc=$?
    [ "$spub_rc" -ne 0 ] || fail "mv failure returned success"
    printf '192.0.2.10 2000 3000\n' > "$spub_work/old-mv.tsv"
    cmp -s "$spub_target3" "$spub_work/old-mv.tsv" \
        || fail "failed mv changed the old archive: $(cat "$spub_target3" 2>/dev/null)"
    printf '192.0.2.10 22 33\n' > "$spub_work/syntheticservice-1.tsv"
    cmp -s "$spub_live3" "$spub_work/syntheticservice-1.tsv" \
        || fail "failed mv changed live totals: $(cat "$spub_live3" 2>/dev/null)"
    [ "$(cat "$spub_stats3/lastflush" 2>/dev/null)" = "1700000000" ] \
        || fail "failed mv updated lastflush"
    [ -f "$spub_usage3/2000-01-01.tsv" ] \
        || fail "failed mv pruned the older retention candidate"

    # No-op publication is zero flash writes, including budget bookkeeping.
    spub_budget_before=$(cat "$spub_usage1/.write-budget")
    env DEVMON_STATS_DIR="$spub_stats1" DEVMON_USAGE_DIR="$spub_usage1" \
        sh "$SCRIPT" flush || fail "unchanged flush failed"
    [ "$(cat "$spub_usage1/.write-budget")" = "$spub_budget_before" ] \
        || fail "unchanged flush consumed write budget"

    # With no budget, keep yesterday in bounded tmpfs and account today under
    # its own date. A later retry publishes each once, including after a reboot.
    spub_stats4="$spub_work/stats-rollover"; spub_usage4="$spub_work/usage-rollover"
    mkdir -p "$spub_stats4" "$spub_usage4"
    printf '192.0.2.10 2000 3000\n' > "$spub_stats4/today.tsv"
    printf '%s\n' "$spub_day" > "$spub_stats4/today.day"
    spub_day2_epoch=$((spub_epoch + 86400))
    spub_day2=$(date -d "@$spub_day2_epoch" +%Y-%m-%d)
    env DEVMON_STATS_DIR="$spub_stats4" DEVMON_USAGE_DIR="$spub_usage4" \
        DEVMON_STATS_DAILY_WRITE_BUDGET=0 DEVMON_STATS_FLUSH_INTERVAL=0 \
        sh "$SCRIPT" fold "$spub_day2_epoch" "$spub_work/delta.txt"
    [ "$?" = 2 ] || fail "consumed rollover storage refusal must return 2"
    grep -qx '192.0.2.10 2000 3000' "$spub_stats4/pending/$spub_day.tsv" \
        || fail "failed rollover lost yesterday"
    grep -qx '192.0.2.10 9 7' "$spub_stats4/today.tsv" \
        || fail "new day was mixed with yesterday"
    env DEVMON_STATS_DIR="$spub_stats4" DEVMON_USAGE_DIR="$spub_usage4" \
        sh "$SCRIPT" flush || fail "pending day retry failed"
    grep -qx '192.0.2.10 2000 3000' "$spub_usage4/$spub_day.tsv" \
        || fail "pending archive was not recovered"
    grep -qx '192.0.2.10 9 7' "$spub_usage4/$spub_day2.tsv" \
        || fail "current day lost on pending retry"
    [ ! -d "$spub_stats4/pending" ] || fail "successful retry left pending data"
    spub_budget_before=$(cat "$spub_usage4/.write-budget")
    rm -f "$spub_stats4/today.tsv" "$spub_stats4/today.day"
    env DEVMON_STATS_DIR="$spub_stats4" DEVMON_USAGE_DIR="$spub_usage4" \
        DEVMON_STATS_FLUSH_INTERVAL=0 sh "$SCRIPT" fold "$spub_day2_epoch" \
        || fail "restart seed with empty delta failed"
    [ "$(cat "$spub_usage4/.write-budget")" = "$spub_budget_before" ] \
        || fail "restart reset/rewrote the persistent budget"

    # Space refusal is distinct from budget refusal and happens before writes.
    cat > "$spub_stub/df" <<'EOF'
#!/bin/sh
printf 'Filesystem 1024-blocks Used Available Capacity Mounted\nfixture 100 99 1 99%% /\n'
EOF
    chmod +x "$spub_stub/df"
    printf '192.0.2.10 100 70\n' > "$spub_stats4/today.tsv"
    env DEVMON_STATS_DIR="$spub_stats4" DEVMON_USAGE_DIR="$spub_usage4" \
        DEVMON_STATS_DF_CMD="$spub_stub/df" sh "$SCRIPT" flush \
        && fail "low space flush returned success"
    [ "$(cat "$spub_usage4/.write-budget")" = "$spub_budget_before" ] \
        || fail "space refusal wrote the budget"
    grep -qx '192.0.2.10 9 7' "$spub_usage4/$spub_day2.tsv" \
        || fail "space refusal changed old archive"
    grep -qx '192.0.2.10 100 70' "$spub_stats4/today.tsv" \
        || fail "space refusal discarded RAM totals"
    env DEVMON_STATS_DIR="$spub_stats4" DEVMON_USAGE_DIR="$spub_usage4" \
        DEVMON_STATS_DAILY_WRITE_BUDGET=1 sh "$SCRIPT" flush \
        && fail "existing daily budget was ignored"
    env DEVMON_STATS_DIR="$spub_stats4" DEVMON_USAGE_DIR="$spub_usage4" \
        sh "$SCRIPT" flush || fail "storage recovery failed"
    grep -qx '192.0.2.10 100 70' "$spub_usage4/$spub_day2.tsv" \
        || fail "storage recovery did not save retained totals"

    # Retained reservations expire after 24h; future entries remain charged
    # across a backward clock jump. Fill only a bounded backlog of closed days.
    printf '1 524288\n' > "$spub_usage4/.write-budget"
    printf '192.0.2.10 101 70\n' > "$spub_stats4/today.tsv"
    env DEVMON_STATS_DIR="$spub_stats4" DEVMON_USAGE_DIR="$spub_usage4" \
        sh "$SCRIPT" flush || fail "expired budget did not age out"
    printf '4102444800 524288\n' > "$spub_usage4/.write-budget"
    printf '192.0.2.10 102 70\n' > "$spub_stats4/today.tsv"
    env DEVMON_STATS_DIR="$spub_stats4" DEVMON_USAGE_DIR="$spub_usage4" \
        sh "$SCRIPT" flush && fail "backward clock bypassed write budget"
    mkdir -p "$spub_stats4/pending"
    for spub_d in 01 02 03; do
        printf '192.0.2.10 1 2\n' > "$spub_stats4/pending/2001-01-$spub_d.tsv"
    done
    env DEVMON_STATS_DIR="$spub_stats4" DEVMON_USAGE_DIR="$spub_usage4" \
        DEVMON_STATS_DAILY_WRITE_BUDGET=0 sh "$SCRIPT" fold "$((spub_day2_epoch+86400))" "$spub_work/delta.txt"
    [ "$?" = 1 ] || fail "full pending queue must return unconsumed result 1"
    [ "$(cat "$spub_stats4/storage.status")" = pending-full ] \
        || fail "full pending queue not visible"
    grep -qx '192.0.2.10 102 70' "$spub_stats4/today.tsv" \
        || fail "full queue changed retained current-day totals"

    # The reservation log may refuse a new write, but must not append beyond
    # its own parser limit and make future recovery depend on repairing it.
    awk 'BEGIN {for(i=0;i<512;i++) print "4102444800 1"}' > "$spub_usage4/.write-budget"
    env DEVMON_STATS_DIR="$spub_stats4" DEVMON_USAGE_DIR="$spub_usage4" \
        sh "$SCRIPT" flush && fail "full reservation log accepted another entry"
    [ "$(wc -l < "$spub_usage4/.write-budget")" -eq 512 ] \
        || fail "reservation log exceeded its own capacity"

    # Functions reach BusyBox's built-in filesystem commands. Exercise errors
    # after consumption, then retry identical publication without another fold.
    spub_script=$SCRIPT
    case "$SCRIPT" in /[a-z]/*) spub_script=$(cygpath -m "$SCRIPT") ;; esac
    cat > "$spub_work/storage-boundary.sh" <<'EOF'
mv() {
    if [ "${TEST_STORAGE_FAIL:-}" = note ] && [ "${1##*/}" = storage.status.tmp ]; then
        echo 'injected storage.status rename EIO' >&2
        return 9
    fi
    command mv "$@"
}
rm() {
    if [ "${TEST_STORAGE_FAIL:-}" = prune ]; then
        for path in "$@"; do
            if [ "${path##*/}" = 2000-01-01.tsv ]; then
                echo 'injected prune deletion EIO' >&2
                return 9
            fi
        done
    fi
    command rm "$@"
}
. "$TEST_STORAGE_SCRIPT"
EOF
    for spub_fault in note prune; do
        spub_stats5="$spub_work/stats-$spub_fault"
        spub_usage5="$spub_work/usage-$spub_fault"
        mkdir -p "$spub_stats5" "$spub_usage5"
        printf '192.0.2.10 1 2\n' > "$spub_usage5/2000-01-01.tsv"
        env TEST_STORAGE_SCRIPT="$spub_script" TEST_STORAGE_FAIL="$spub_fault" \
            DEVMON_STATS_DIR="$spub_stats5" DEVMON_USAGE_DIR="$spub_usage5" \
            DEVMON_STATS_FLUSH_INTERVAL=0 DEVMON_STATS_RETENTION_DAYS=1 \
            sh "$spub_work/storage-boundary.sh" fold "$spub_epoch" "$spub_work/delta.txt" \
            > "$spub_work/$spub_fault.out" 2> "$spub_work/$spub_fault.err"
        [ "$?" = 2 ] || fail "$spub_fault after consumption must return 2"
        grep -qx '192.0.2.10 9 7' "$spub_stats5/today.tsv" \
            || fail "$spub_fault changed consumed live totals"
        cmp -s "$spub_stats5/today.tsv" "$spub_usage5/$spub_day.tsv" \
            || fail "$spub_fault lost successfully saved data"
        grep -q "injected" "$spub_work/$spub_fault.err" || fail "$spub_fault stderr missing"
        if [ "$spub_fault" = prune ]; then
            [ -f "$spub_usage5/2000-01-01.tsv" ] || fail "failed prune discarded source"
            [ "$(cat "$spub_stats5/storage.status")" = prune-failed ] || fail "prune failure diagnostic missing"
        else
            grep -q 'storage-status-failed' "$spub_work/$spub_fault.err" || fail "note failure diagnostic missing"
        fi
        spub_budget_before=$(cat "$spub_usage5/.write-budget")
        env TEST_STORAGE_SCRIPT="$spub_script" TEST_STORAGE_FAIL="$spub_fault" \
            DEVMON_STATS_DIR="$spub_stats5" DEVMON_USAGE_DIR="$spub_usage5" \
            DEVMON_STATS_RETENTION_DAYS=1 sh "$spub_work/storage-boundary.sh" flush \
            > "$spub_work/$spub_fault.retry.out" 2> "$spub_work/$spub_fault.retry.err"
        [ "$?" != 0 ] || fail "unchanged $spub_fault retry swallowed failure"
        env TEST_STORAGE_SCRIPT="$spub_script" \
            DEVMON_STATS_DIR="$spub_stats5" DEVMON_USAGE_DIR="$spub_usage5" \
            DEVMON_STATS_RETENTION_DAYS=1 sh "$spub_work/storage-boundary.sh" flush \
            || fail "$spub_fault recovery failed"
        [ ! -e "$spub_usage5/2000-01-01.tsv" ] || fail "unchanged recovery did not retry retention"
        [ "$(cat "$spub_stats5/storage.status")" = unchanged ] || fail "$spub_fault recovery status incorrect"
        [ "$(cat "$spub_usage5/.write-budget")" = "$spub_budget_before" ] || fail "unchanged recovery wrote flash again"
        grep -qx '192.0.2.10 9 7' "$spub_stats5/today.tsv" || fail "$spub_fault recovery recharged totals"
    done
    rm -rf "$spub_work"
}

if [ "${DEVMON_STATS_STORAGE_ONLY:-0}" = "1" ]; then
    run_storage_regressions
    echo "stats-tests PASSED"
    exit 0
fi

# ---- tc stub -----------------------------------------------------------
cat > "$BIN/tc" <<'EOF'
#!/bin/sh
STATE="${DEVMON_TEST_TC_STATE:?}"
LOG="${DEVMON_TEST_TC_LOG:?}"
mkdir -p "$STATE" 2>/dev/null
printf 'tc %s\n' "$*" >> "$LOG"

pos1=""; pos2=""
dev=""; parent=""; prio=""; action=""; kind=""; addr=""; rootmode=""; qdisc_kind=""
redirect_ifb=""
handle=""
for a in "$@"; do
    case "$a" in
        -*) : ;;
        *) if [ -z "$pos1" ]; then pos1="$a"; elif [ -z "$pos2" ]; then pos2="$a"; fi ;;
    esac
done
while [ $# -gt 0 ]; do
    case "$1" in
        dev) shift; dev="$1" ;;
        parent) shift; parent="$1" ;;
        prio) shift; prio="$1" ;;
        handle) shift; handle="$1" ;;
        root) rootmode=1 ;;
        clsact|fq_codel|noqueue|ingress) qdisc_kind="$1" ;;
        action) shift; action="$1" ;;
        redirect) shift; [ "$1" = "dev" ] && shift; redirect_ifb="$1" ;;
        match) shift; [ "$1" = "ip" ] && shift; kind="$1"; shift; addr="$1" ;;
    esac
    shift
done
case "$addr" in */*) addr="${addr%%/*}" ;; esac

# Parent handles contain colons (ffff:, 1:, ffff:fff3). A drive-letter
# TMPDIR on Windows makes "C:/.../filters.eth0.ffff:" invalid because the
# second colon is parsed as a stream separator. Keep the fixture state
# filename-safe without changing the tc arguments parsed by the product.
parent_tag=$(printf '%s' "$parent" | tr ':' '_')
ffile="$STATE/filters.$dev.$parent_tag"
case "$pos1 $pos2" in
    "qdisc show")
        [ "${DEVMON_TEST_TC_READ_FAIL_DEV:-}" != "$dev" ] || exit 2
        if [ -f "$STATE/rootqdisc.$dev" ]; then
            cat "$STATE/rootqdisc.$dev"
        elif [ "$dev" = "devmon-stats" ]; then
            # Kernel 6.6 creates a real default fq root on an IFB.
            printf 'qdisc fq 0: root refcnt 2 limit 10000p flow_limit 100p\n'
        fi
        if [ -f "$STATE/qdisc.$dev" ]; then
            printf 'qdisc ingress ffff: dev %s parent ffff:fff1\n' "$dev"
        fi
        if [ -f "$STATE/clsact.$dev" ]; then
            printf 'qdisc clsact ffff: parent ffff:fff1\n'
        fi
        exit 0
        ;;
    "qdisc add")
        [ "${DEVMON_TEST_TC_INGRESS_REJECT_DEV:-}" != "$dev" ] || exit 2
        if [ "$qdisc_kind" = "ingress" ] && [ "$dev" = "eth1" ] \
            && [ "${DEVMON_TEST_TC_INGRESS_REJECT:-0}" = "1" ]; then
            exit 1
        fi
        if [ "$qdisc_kind" = "clsact" ] && [ "${DEVMON_TEST_TC_CLSACT_REJECT:-0}" = "1" ]; then
            exit 1
        fi
        if [ "$qdisc_kind" = "clsact" ]; then
            : > "$STATE/clsact.$dev"
        elif [ "$rootmode" = "1" ]; then
            printf 'qdisc fq_codel 1: root refcnt 2\n' > "$STATE/rootqdisc.$dev"
        else
            : > "$STATE/qdisc.$dev"
        fi
        exit 0
        ;;
    "qdisc replace")
        if [ "$rootmode" = "1" ]; then
            if [ "$qdisc_kind" = "noqueue" ]; then
                printf 'qdisc noqueue 8001: root refcnt 2\n' > "$STATE/rootqdisc.$dev"
            else
                printf 'qdisc fq_codel 1: root refcnt 2\n' > "$STATE/rootqdisc.$dev"
            fi
        fi
        exit 0
        ;;
    "qdisc del")
        [ "${DEVMON_TEST_TC_DELETE_FAIL_DEV:-}" != "$dev" ] || exit 2
        [ "${DEVMON_TEST_TC_QDISC_DELETE_FAIL_DEV:-}" != "$dev" ] || exit 2
        if [ "$rootmode" = "1" ]; then
            rm -f "$STATE/rootqdisc.$dev"
        elif [ "$qdisc_kind" = "clsact" ]; then
            rm -f "$STATE/clsact.$dev"
        else
            rm -f "$STATE/qdisc.$dev"
        fi
        exit 0
        ;;
    "filter show")
        [ "${DEVMON_TEST_TC_READ_FAIL_DEV:-}" != "$dev" ] || exit 2
        if [ -f "$STATE/rawfilters.$dev.$parent_tag" ]; then
            cat "$STATE/rawfilters.$dev.$parent_tag"
            exit 0
        fi
        for redirect_file in "$STATE"/redirect."$dev".*; do
            [ "$parent" = ffff: ] || continue
            [ -f "$redirect_file" ] || continue
            rp=${redirect_file##*.}
            rifb=$(cat "$redirect_file")
            printf 'filter protocol all pref %s u32 chain 0\n' "$rp"
            printf 'filter protocol all pref %s u32 chain 0 fh 900: ht divisor 1\n' "$rp"
            printf 'filter protocol all pref %s u32 chain 0 fh 900::%s\n' "$rp" "$rp"
            printf '\tmatch 00000000/00000000 at 0\n'
            printf '\taction order 1: mirred (Egress Redirect to device %s)\n' "$rifb"
        done
        [ -f "$ffile" ] || exit 0
        row=0
        while read -r p a h offset; do
            row=$((row+1))
            [ -n "$h" ] || h="800::$row"
            [ -n "$offset" ] || offset=12
            hex=$(printf '%s' "${a%%/*}" | awk -F. '{ printf "%02x%02x%02x%02x", $1, $2, $3, $4 }')
            mask=ffffffff
            case "$a" in */0) mask=00000000 ;; esac
            printf 'filter protocol ip pref %s u32 chain 0 \n' "$p"
            printf 'filter protocol ip pref %s u32 chain 0 fh 800: ht divisor 1 \n' "$p"
            printf 'filter protocol ip pref %s u32 chain 0 fh %s order 2048 key ht 800 bkt 0 terminal flowid not_in_hw \n' "$p" "$h"
            printf '  match %s/%s at %s\n' "$hex" "$mask" "$offset"
            printf '\taction order 1: gact action pass\n'
            printf '\t random type none pass val 0\n'
            printf '\t index 1 ref 1 bind 1 installed 5 sec used 5 sec\n'
            handle_tag=$(printf '%s' "$h" | tr ':' '_')
            bytes=$(cat "$STATE/handle-bytes.$dev.$handle_tag" 2>/dev/null)
            [ -n "$bytes" ] || bytes=$(cat "$STATE/bytes.$dev.${a%%/*}" 2>/dev/null)
            [ -n "$bytes" ] || bytes=0
            printf '\tAction statistics:\n'
            printf '\tSent %s bytes 5 pkt (dropped 0, overlimits 0 requeues 0)\n' "$bytes"
            printf '\tbacklog 0b 0p requeues 0\n'
        done < "$ffile"
        exit 0
        ;;
    "filter add")
        # A kernel without act_gact (or any other rejection) must be visible to
        # the script, not silently swallowed: the alternative is a rebuild on
        # every poll because the wanted addresses never appear.
        [ "${DEVMON_TEST_TC_REJECT:-0}" = "1" ] && exit 1
        if [ "${DEVMON_TEST_TC_REJECT_DEV:-}" = "$dev" ] \
            && [ "${DEVMON_TEST_TC_REJECT_IP:-}" = "$addr" ]; then exit 2; fi
        if [ -n "$redirect_ifb" ]; then
            printf '%s\n' "$redirect_ifb" > "$STATE/redirect.$dev.$prio"
            exit 0
        fi
        seq=$(cat "$STATE/handle.seq" 2>/dev/null)
        seq=$((${seq:-100}+1))
        printf '%s\n' "$seq" > "$STATE/handle.seq"
        offset=12; [ "$kind" != dst ] || offset=16
        printf '%s %s 800::%s %s\n' "$prio" "$addr" "$seq" "$offset" >> "$ffile"
        [ -n "$redirect_ifb" ] && printf '%s\n' "$redirect_ifb" > "$STATE/redirect.$dev.$prio"
        [ -f "$STATE/bytes.$dev.$addr" ] || printf '0\n' > "$STATE/bytes.$dev.$addr"
        exit 0
        ;;
    "filter del")
        [ "${DEVMON_TEST_TC_DELETE_FAIL_DEV:-}" != "$dev" ] || exit 2
        [ "${DEVMON_TEST_TC_DELETE_FAIL_HANDLE:-}" != "$handle" ] || exit 2
        if [ -f "$STATE/rawfilters.$dev.$parent_tag" ]; then
            awk -v handle="$handle" -v prio="$prio" '
                function emit() {if(!(h==handle && p==prio)) printf "%s",block}
                $1=="filter" {
                    emit(); block=""; h=""; p=""
                    for(i=2;i<NF;i++) {if($i=="fh") h=$(i+1); if($i=="pref" || $i=="prio") p=$(i+1)}
                }
                {block=block $0 "\n"}
                END {emit()}
            ' "$STATE/rawfilters.$dev.$parent_tag" > "$STATE/rawfilters.tmp" \
                && mv "$STATE/rawfilters.tmp" "$STATE/rawfilters.$dev.$parent_tag"
        fi
        if [ -z "$handle" ] || [ "$handle" = "900::$prio" ]; then
            rm -f "$STATE/redirect.$dev.$prio"
        fi
        if [ -f "$ffile" ]; then
            awk -v p="$prio" -v h="$handle" '
                {row++; actual=$3; if(actual=="") actual="800::" row}
                $1==p && (h=="" || actual==h) {print $2}
            ' "$ffile" > "$STATE/deleted.ips"
            awk -v p="$prio" -v h="$handle" '
                {row++; actual=$3; if(actual=="") actual="800::" row}
                $1!=p || (h!="" && actual!=h)
            ' "$ffile" > "$ffile.tmp" && mv "$ffile.tmp" "$ffile"
            while read -r removed; do
                if ! awk -v a="$removed" '$2==a {found=1} END {exit !found}' "$ffile"; then
                    printf '0\n' > "$STATE/bytes.$dev.${removed%%/*}"
                fi
            done < "$STATE/deleted.ips"
            handle_tag=$(printf '%s' "$handle" | tr ':' '_')
            [ -z "$handle" ] || rm -f "$STATE/handle-bytes.$dev.$handle_tag"
        fi
        exit 0
        ;;
esac
exit 0
EOF
chmod +x "$BIN/tc"

cat > "$BIN/ip" <<'EOF'
#!/bin/sh
printf 'ip %s\n' "$*" >> "$DEVMON_TEST_IP_LOG"
case "$1 $2" in
    "link show")
        if [ -z "${4:-}" ]; then
            for link in "$DEVMON_TEST_LINKS"/*; do
                [ -f "$link" ] || continue
                printf '2: %s: <BROADCAST,UP> mtu 1500\n' "${link##*/}"
            done
            exit 0
        fi
        dev="$4"
        [ -f "$DEVMON_TEST_LINKS/$dev" ] && printf '2: %s: <BROADCAST,UP> mtu 1500\n' "$dev"
        exit $([ -f "$DEVMON_TEST_LINKS/$dev" ] && echo 0 || echo 1)
        ;;
    "link add")
        dev="$4"
        : > "$DEVMON_TEST_LINKS/$dev"
        exit 0
        ;;
    "link set")
        exit 0
        ;;
    "link del")
        [ "${DEVMON_TEST_IP_DELETE_FAIL:-0}" != 1 ] || exit 2
        rm -f "$DEVMON_TEST_LINKS/$4"
        rm -f "$DEVMON_TEST_TC_STATE/rootqdisc.$4" "$DEVMON_TEST_TC_STATE/clsact.$4"
        exit 0
        ;;
    "-4 route")
        printf 'default via 192.0.2.1 dev eth1\n'
        exit 0
        ;;
esac
exit 1
EOF
chmod +x "$BIN/ip"

STATS_ENV="DEVMON_TC_CMD=$BIN/tc DEVMON_TEST_TC_STATE=$STATE DEVMON_TEST_TC_LOG=$TC_LOG \
DEVMON_IP_CMD=$BIN/ip DEVMON_TEST_IP_LOG=$IP_LOG DEVMON_TEST_LINKS=$LINKS \
DEVMON_STATS_DIR=$STATS DEVMON_USAGE_DIR=$USAGE DEVMON_STATS_NET_ROOT=$NET \
DEVMON_STATS_IFB=ifb-wan DEVMON_STATS_WAN_DEV=eth1 DEVMON_STATS_LAN_DEVICES="

# A fw4 box with no shaper must never create the private noqueue IFB that
# failed on Linux 6.6, nor claim that pre-DNAT WAN /32 filters can count a LAN
# destination.
mkdir -p "$WORK/net-auto/br-lan/brif"
for lan_dev in eth0 ra0 rai0; do : > "$WORK/net-auto/br-lan/brif/$lan_dev"; done
STATE_AUTO="$WORK/tcstate-auto"
mkdir -p "$STATE_AUTO"
STATS_ENV_AUTO="DEVMON_TC_CMD=$BIN/tc DEVMON_TEST_TC_STATE=$STATE_AUTO DEVMON_TEST_TC_LOG=$TC_LOG \
DEVMON_IP_CMD=$BIN/ip DEVMON_TEST_IP_LOG=$IP_LOG DEVMON_TEST_LINKS=$LINKS \
DEVMON_STATS_DIR=$WORK/stats-auto DEVMON_USAGE_DIR=$WORK/usage-auto DEVMON_STATS_NET_ROOT=$WORK/net-auto \
DEVMON_STATS_WAN_DEV=eth1 DEVMON_STATS_LAN_DEVICES="

# Explicit simulation of a host that cannot create the WAN ingress qdisc.
STATS_ENV_NOIFB="$STATS_ENV_AUTO DEVMON_TEST_TC_INGRESS_REJECT=1"

# A second, empty state directory: the ledger path is exercised there without
# disturbing the syntheticservice-1 assertions the main directory carries.
STATS_ENV_BIG="DEVMON_TC_CMD=$BIN/tc DEVMON_TEST_TC_STATE=$STATE DEVMON_TEST_TC_LOG=$TC_LOG \
DEVMON_IP_CMD=$BIN/ip DEVMON_TEST_IP_LOG=$IP_LOG DEVMON_TEST_LINKS=$LINKS \
DEVMON_STATS_DIR=$WORK/stats-big DEVMON_USAGE_DIR=$WORK/usage-big DEVMON_STATS_NET_ROOT=$NET \
DEVMON_STATS_IFB=ifb-wan DEVMON_STATS_WAN_DEV=eth1 DEVMON_STATS_LAN_DEVICES="

wanted="$WORK/wanted.txt"
cat > "$wanted" <<'EOF'
192.0.2.10
192.0.2.11
192.0.2.10
999.1.2.3
not-an-ip
EOF

count_log() {
    grep -c "$1" "$TC_LOG" 2>/dev/null || true
}

# Exercise the exact same redirect parser through its public poll and cleanup
# entry points, with real table/header/node output and shared priority slots.
EXACT_STATE="$WORK/tcstate-exact"; EXACT_STATS="$WORK/stats-exact"; EXACT_NET="$WORK/net-exact"
mkdir -p "$EXACT_STATE" "$EXACT_STATS" "$EXACT_NET/br-lan/brif" "$EXACT_NET/ifb-wan"
: > "$EXACT_NET/br-lan/brif/eth0"
printf 'qdisc htb 1: root refcnt 2\n' > "$EXACT_STATE/rootqdisc.ifb-wan"
EXACT_ENV="DEVMON_TC_CMD=$BIN/tc DEVMON_TEST_TC_STATE=$EXACT_STATE DEVMON_TEST_TC_LOG=$TC_LOG \
DEVMON_IP_CMD=$BIN/ip DEVMON_TEST_IP_LOG=$IP_LOG DEVMON_TEST_LINKS=$LINKS \
DEVMON_STATS_DIR=$EXACT_STATS DEVMON_USAGE_DIR=$WORK/usage-exact DEVMON_STATS_NET_ROOT=$EXACT_NET \
DEVMON_STATS_IFB=ifb-wan DEVMON_STATS_WAN_DEV=eth1 DEVMON_STATS_LAN_DEVICES="
raw="$EXACT_STATE/rawfilters.eth1.ffff_"
write_redirect_snapshot() {
    cat > "$raw" <<EOF
filter protocol ${redirect_protocol:-all} pref ${redirect_prio:-10} u32 chain 0
filter protocol ${redirect_protocol:-all} pref ${redirect_prio:-10} u32 chain 0 fh 900: ht divisor 1
filter protocol ${redirect_protocol:-all} pref ${redirect_prio:-10} u32 chain 0 fh ${redirect_handle:-900::100}
  match ${redirect_match:-00000000/00000000} at 0
  action order 1: mirred (${redirect_action:-Egress Redirect} to device ${redirect_target:-ifb-wan})
EOF
}
sed '/^case "${1:-}" in/,$d' "$SCRIPT" > "$WORK/stats-functions.sh"
redirect_result() {
    env $EXACT_ENV sh -c '. "$1"; wan_redirects_to_ifb eth1 ifb-wan' sh "$WORK/stats-functions.sh"
}
redirect_target=ifb-wan-other; write_redirect_snapshot
redirect_result
[ "$?" = 1 ] || fail "wrong IFB target was not unsupported rc=1"
env $EXACT_ENV sh "$SCRIPT" poll "$wanted" || fail "wrong-name IFB upload-only poll failed"
grep -q '^rx$' "$EXACT_STATS/dirs.tsv" && fail "prefix target was adopted as ifb-wan"
grep -q 'ifb-wan ' "$EXACT_STATS/applied.tsv" && fail "prefix target created downlink ownership"
unset redirect_target
write_redirect_snapshot
redirect_result || fail "canonical redirect matcher did not return rc=0"
env $EXACT_ENV sh "$SCRIPT" poll "$wanted" || fail "canonical redirect did not enable downlink"
grep -q '^rx$' "$EXACT_STATS/dirs.tsv" || fail "canonical redirect downlink missing"
cp "$EXACT_STATS/counters.tsv" "$WORK/exact.counters"
cp "$EXACT_STATS/dirs.tsv" "$WORK/exact.dirs"
for variant in protocol match handle; do
    case "$variant" in
        protocol) redirect_protocol=ip ;;
        match) redirect_match=ffffffff/ffffffff ;;
        handle) redirect_handle=900: ;;
    esac
    write_redirect_snapshot
    redirect_result
    [ "$?" = 2 ] || fail "$variant invalid redirect was not error rc=2"
    env $EXACT_ENV sh "$SCRIPT" poll "$wanted" && fail "$variant malformed redirect returned a complete poll"
    cmp -s "$EXACT_STATS/counters.tsv" "$WORK/exact.counters" || fail "$variant failure replaced published counters"
    cmp -s "$EXACT_STATS/dirs.tsv" "$WORK/exact.dirs" || fail "$variant failure replaced published directions"
    unset redirect_protocol redirect_match redirect_handle
done
redirect_target=ifb-wan-other; redirect_action='Ingress Redirect'; write_redirect_snapshot
env $EXACT_ENV sh "$SCRIPT" poll "$wanted" || fail "unrelated redirect should remain unsupported upload-only"
grep -q '^rx$' "$EXACT_STATS/dirs.tsv" && fail "unrelated action enabled downlink"
unset redirect_target redirect_action
write_redirect_snapshot
env $EXACT_ENV sh "$SCRIPT" poll "$wanted" || fail "redirect retry failed"
env $EXACT_ENV DEVMON_TEST_TC_READ_FAIL_DEV=eth1 sh "$SCRIPT" poll "$wanted" \
    && fail "failed WAN snapshot returned a complete poll"
cmp -s "$EXACT_STATS/counters.tsv" "$WORK/exact.counters" || fail "read failure replaced counters"
env $EXACT_ENV DEVMON_TEST_TC_READ_FAIL_DEV=eth1 sh -c '. "$1"; wan_redirects_to_ifb eth1 ifb-wan' sh "$WORK/stats-functions.sh"
[ "$?" = 2 ] || fail "failed redirect snapshot was not error rc=2"

# Matching priority-60 node plus foreign node. Cleanup deletes only its exact
# catch-all egress redirect and leaves the foreign node and shared ingress.
printf 'eth1 devmon-stats\n' > "$EXACT_STATS/wan.redirect.tsv"
: > "$EXACT_STATE/qdisc.eth1"
redirect_prio=60; redirect_target=devmon-stats; write_redirect_snapshot
cat >> "$raw" <<'EOF'
filter protocol ip pref 60 u32 chain 0 fh 900::200
  match c0a80101/ffffffff at 12
  action order 1: gact action pass
filter protocol all pref 60 u32 chain 0 fh 900::201
  match 00000000/00000000 at 0
  action order 1: mirred (Egress Redirect to device foreign-ifb)
EOF
env $EXACT_ENV DEVMON_TEST_TC_DELETE_FAIL_HANDLE=900::100 sh "$SCRIPT" cleanup \
    && fail "failed exact legacy redirect deletion returned success"
[ -f "$EXACT_STATS/wan.redirect.tsv" ] || fail "failed exact legacy release discarded marker"
env $EXACT_ENV sh "$SCRIPT" cleanup || fail "exact legacy redirect retry failed"
grep -q 'fh 900::200' "$raw" || fail "legacy cleanup deleted foreign same-priority node"
grep -q 'fh 900::201' "$raw" || fail "legacy cleanup deleted foreign same-priority redirect"
grep -q 'fh 900::100' "$raw" && fail "legacy cleanup kept its own redirect"
[ -f "$EXACT_STATE/qdisc.eth1" ] || fail "legacy cleanup deleted shared ingress"
unset redirect_prio redirect_target
printf 'eth1 devmon-stats\n' > "$EXACT_STATS/wan.redirect.tsv"
redirect_prio=60; redirect_target=devmon-stats-other; write_redirect_snapshot
env $EXACT_ENV sh "$SCRIPT" cleanup && fail "wrong legacy prefix target discarded ownership"
grep -q 'devmon-stats-other' "$raw" || fail "wrong legacy prefix was deleted"
[ -f "$EXACT_STATS/wan.redirect.tsv" ] || fail "legacy collision marker was lost"
unset redirect_prio redirect_target
: > "$TC_LOG"; : > "$IP_LOG"

# ---- 1. poll creates one qdisc per LAN member and both directions --------
env $STATS_ENV sh "$SCRIPT" poll "$wanted" || fail "poll exited non-zero"

qdisc_adds=$(count_log 'tc qdisc add')
[ "$qdisc_adds" = "3" ] || fail "expected 3 LAN ingress qdiscs, got $qdisc_adds"
grep -q 'tc qdisc add dev eth0 ingress' "$TC_LOG" || fail "no ingress qdisc on eth0"
grep -q 'tc filter add dev ifb-wan parent 1: protocol ip prio 10' "$TC_LOG" \
    || fail "downlink counters were not attached to the shared IFB root"

filter_adds=$(count_log 'tc filter add')
[ "$filter_adds" = "8" ] || fail "expected 8 filter adds (3 LAN + ifb, 2 devices), got $filter_adds"
grep -q 'match ip src 192.0.2.10/32 action gact pass' "$TC_LOG" \
    || fail "uplink filter for 192.0.2.10 missing"
grep -q 'match ip dst 192.0.2.11/32 action gact pass' "$TC_LOG" \
    || fail "downlink filter for 192.0.2.11 missing"
grep -q 'action simple' "$TC_LOG" \
    && fail "the printk-per-packet simple action was installed again"
grep -q '999.1.2.3' "$TC_LOG" && fail "invalid address reached the kernel"
grep -q 'not-an-ip' "$TC_LOG" && fail "non-address line reached the kernel"

# The name scheme is gone on purpose: the kernel `simple` action was the only
# reason for it, and it wrote one printk per counted packet on both fixture variants
# (2732/2997 dmesg lines, all of them ours). Guard the source directly.
grep -q 'action simple' "$SCRIPT" && fail "devmon-stats.sh still installs the simple action"
grep -q 'sdata' "$SCRIPT" && fail "devmon-stats.sh still depends on action sdata names"

[ -f "$STATS/counters.tsv" ] || fail "counters.tsv missing"
# Two reads (one tx row per member) are merged per (ip, direction): two
# devices x two directions = four rows.
lines=$(grep -c . "$STATS/counters.tsv")
[ "$lines" = "4" ] || fail "expected 4 counter rows, got $lines"
grep -q '^192.0.2.10 tx 0$' "$STATS/counters.tsv" || fail "uplink row missing: $(cat "$STATS/counters.tsv")"
grep -q '^192.0.2.11 rx 0$' "$STATS/counters.tsv" || fail "downlink row missing"
grep -q '^tx$' "$STATS/dirs.tsv" || fail "dirs.tsv does not report the uplink counters"
grep -q '^rx$' "$STATS/dirs.tsv" || fail "dirs.tsv does not report the downlink counters"

# ---- 1b. tc never claims download without a field-proven shared IFB ------
wan_adds_before=$(count_log 'tc filter add dev eth1 parent ffff:')
env $STATS_ENV_AUTO sh "$SCRIPT" poll "$wanted" || fail "upload-only poll exited non-zero"
grep -q 'ip link add name devmon-stats type ifb' "$IP_LOG" \
    && fail "the failed private IFB path was recreated"
grep -q 'tc qdisc add dev devmon-stats' "$TC_LOG" \
    && fail "the failed private IFB qdisc path was recreated"
[ "$(count_log 'tc filter add dev eth1 parent ffff:')" = "$wan_adds_before" ] \
    || fail "WAN ingress filters cannot match a post-DNAT LAN address"
grep -q '^tx$' "$WORK/stats-auto/dirs.tsv" || fail "uplink direction lost on upload-only host"
grep -q '^rx$' "$WORK/stats-auto/dirs.tsv" \
    && fail "tc falsely claimed downlink without a shared IFB"

# Existing v0.12.0-v0.12.2 private IFB objects are removed and replaced by the
# safe upload-only fallback. The collector chooses its complete netfilter
# backend separately on software-forwarding hosts.
STATE_OLD="$WORK/tcstate-old"
STATS_OLD="$WORK/stats-old"
NET_OLD="$WORK/net-old"
mkdir -p "$STATE_OLD" "$STATS_OLD" "$NET_OLD/br-lan/brif"
: > "$NET_OLD/br-lan/brif/eth0"
printf 'qdisc noqueue 8005: root refcnt 2\n' > "$STATE_OLD/rootqdisc.devmon-stats"
printf 'qdisc clsact ffff: parent ffff:fff1\n' > "$STATE_OLD/clsact.devmon-stats"
printf '10 192.0.2.10 800::1 16\n10 192.0.2.11 800::2 16\n' > "$STATE_OLD/filters.devmon-stats.ffff_fff3"
printf 'devmon-stats\n' > "$STATE_OLD/redirect.eth1.60"
printf 'eth1 devmon-stats\n' > "$STATS_OLD/wan.redirect.tsv"
printf 'devmon-stats\n' > "$STATS_OLD/owned.ifb"
printf 'devmon-stats\n' > "$STATS_OLD/ifb.root"
printf 'ffff:fff3\n' > "$STATS_OLD/ifb.parent"
printf 'devmon-stats ffff:fff3 10 rx\n' > "$STATS_OLD/applied.tsv"
: > "$LINKS/devmon-stats"
STATS_ENV_OLD="DEVMON_TC_CMD=$BIN/tc DEVMON_TEST_TC_STATE=$STATE_OLD \
DEVMON_TEST_TC_LOG=$TC_LOG DEVMON_IP_CMD=$BIN/ip DEVMON_TEST_IP_LOG=$IP_LOG \
DEVMON_TEST_LINKS=$LINKS DEVMON_STATS_DIR=$STATS_OLD \
DEVMON_USAGE_DIR=$WORK/usage-old DEVMON_STATS_NET_ROOT=$NET_OLD \
DEVMON_STATS_WAN_DEV=eth1 DEVMON_STATS_LAN_DEVICES="
wan_adds_before=$(count_log 'tc filter add dev eth1 parent ffff:')
env $STATS_ENV_OLD sh "$SCRIPT" poll "$wanted" || fail "legacy IFB migration failed"
grep -q 'tc filter del dev eth1 parent ffff: protocol all prio 60 handle 900::60 u32' "$TC_LOG" \
    || fail "legacy WAN redirect was not removed"
grep -q 'tc filter del dev devmon-stats parent ffff:fff3 protocol ip prio 10 handle' "$TC_LOG" \
    || fail "legacy IFB counters were not removed"
grep -q 'ip link del dev devmon-stats' "$IP_LOG" || fail "legacy IFB interface was not removed"
[ -e "$LINKS/devmon-stats" ] && fail "legacy IFB survived migration"
[ -f "$STATS_OLD/owned.ifb" ] && fail "legacy IFB marker survived migration"
[ "$(count_log 'tc filter add dev eth1 parent ffff:')" = "$wan_adds_before" ] \
    || fail "legacy migration installed a broken WAN /32 counter"
grep -q '^rx$' "$STATS_OLD/dirs.tsv" \
    && fail "legacy migration claimed downlink after removing its only redirect"

# A v0.12.3 direct-WAN marker removes the exact priority-20 table it created,
# even when no shared IFB exists in this poll. Leaving it behind would retain
# a dead ingress qdisc and make upgrades depend on manual cleanup.
STATE_DIRECT_OLD="$WORK/tcstate-direct-old"
STATS_DIRECT_OLD="$WORK/stats-direct-old"
NET_DIRECT_OLD="$WORK/net-direct-old"
mkdir -p "$STATE_DIRECT_OLD" "$STATS_DIRECT_OLD" "$NET_DIRECT_OLD/br-lan/brif"
: > "$NET_DIRECT_OLD/br-lan/brif/eth0"
printf 'eth1 ffff: 20 rx\n' > "$STATS_DIRECT_OLD/applied.tsv"
printf 'eth1 20\n' > "$STATS_DIRECT_OLD/qdiscs.tsv"
env DEVMON_TEST_TC_STATE="$STATE_DIRECT_OLD" DEVMON_TEST_TC_LOG="$TC_LOG" \
    "$BIN/tc" qdisc add dev eth1 ingress
env DEVMON_TEST_TC_STATE="$STATE_DIRECT_OLD" DEVMON_TEST_TC_LOG="$TC_LOG" \
    "$BIN/tc" filter add dev eth1 parent ffff: protocol ip prio 20 \
    u32 match ip dst 192.0.2.10/32 action gact pass
STATS_ENV_DIRECT_OLD="DEVMON_TC_CMD=$BIN/tc \
DEVMON_TEST_TC_STATE=$STATE_DIRECT_OLD DEVMON_TEST_TC_LOG=$TC_LOG \
DEVMON_IP_CMD=$BIN/ip DEVMON_TEST_IP_LOG=$IP_LOG DEVMON_TEST_LINKS=$LINKS \
DEVMON_STATS_DIR=$STATS_DIRECT_OLD DEVMON_USAGE_DIR=$WORK/usage-direct-old \
DEVMON_STATS_NET_ROOT=$NET_DIRECT_OLD DEVMON_STATS_WAN_DEV=eth1 \
DEVMON_STATS_LAN_DEVICES="
env $STATS_ENV_DIRECT_OLD sh "$SCRIPT" poll "$wanted" \
    || fail "retired direct-WAN migration failed"
grep -q 'tc filter del dev eth1 parent ffff: protocol ip prio 20 handle' "$TC_LOG" \
    || fail "retired direct-WAN filter was not removed"
env DEVMON_TEST_TC_STATE="$STATE_DIRECT_OLD" DEVMON_TEST_TC_LOG="$TC_LOG" \
    "$BIN/tc" filter show dev eth1 parent ffff: > "$WORK/direct-old-filter.txt"
grep -q 'pref 20 ' "$WORK/direct-old-filter.txt" \
    && fail "retired direct-WAN filter survived migration"
grep -q '^rx$' "$STATS_DIRECT_OLD/dirs.tsv" \
    && fail "retired direct-WAN migration claimed downlink"

# A stale marker must not delete a foreign filter that reused priority 60.
# This is the dangerous direction of an ownership check: removing another
# package's redirect would break forwarding, while keeping a dead marker is
# harmless and can be retried after the foreign owner releases the priority.
STATE_FOREIGN60="$WORK/tcstate-foreign60"
STATS_FOREIGN60="$WORK/stats-foreign60"
NET_FOREIGN60="$WORK/net-foreign60"
mkdir -p "$STATE_FOREIGN60" "$STATS_FOREIGN60" "$NET_FOREIGN60/br-lan/brif"
: > "$NET_FOREIGN60/br-lan/brif/eth0"
printf 'eth1 devmon-stats\n' > "$STATS_FOREIGN60/wan.redirect.tsv"
printf 'devmon-stats\n' > "$STATS_FOREIGN60/owned.ifb"
printf 'devmon-stats\n' > "$STATS_FOREIGN60/ifb.root"
printf 'ffff:fff3\n' > "$STATS_FOREIGN60/ifb.parent"
: > "$LINKS/devmon-stats"
env DEVMON_TEST_TC_STATE="$STATE_FOREIGN60" DEVMON_TEST_TC_LOG="$TC_LOG" \
    "$BIN/tc" qdisc add dev eth1 ingress
env DEVMON_TEST_TC_STATE="$STATE_FOREIGN60" DEVMON_TEST_TC_LOG="$TC_LOG" \
    "$BIN/tc" filter add dev eth1 parent ffff: protocol all prio 60 \
    u32 match u32 0 0 action mirred egress redirect dev foreign-ifb
STATS_ENV_FOREIGN60="DEVMON_TC_CMD=$BIN/tc DEVMON_TEST_TC_STATE=$STATE_FOREIGN60 \
DEVMON_TEST_TC_LOG=$TC_LOG DEVMON_IP_CMD=$BIN/ip DEVMON_TEST_IP_LOG=$IP_LOG \
DEVMON_TEST_LINKS=$LINKS DEVMON_STATS_DIR=$STATS_FOREIGN60 \
DEVMON_USAGE_DIR=$WORK/usage-foreign60 DEVMON_STATS_NET_ROOT=$NET_FOREIGN60 \
DEVMON_STATS_WAN_DEV=eth1 DEVMON_STATS_LAN_DEVICES="
env $STATS_ENV_FOREIGN60 sh "$SCRIPT" poll "$wanted" \
    && fail "unreleased legacy ownership collision returned success"
[ -f "$STATE_FOREIGN60/redirect.eth1.60" ] \
    || fail "a stale marker deleted a foreign priority-60 redirect"
[ -f "$STATS_FOREIGN60/wan.redirect.tsv" ] \
    || fail "foreign priority-60 collision discarded the ownership evidence"
[ -e "$LINKS/devmon-stats" ] \
    || fail "foreign priority-60 collision deleted the IFB it may still use"
grep -q '^rx$' "$STATS_FOREIGN60/dirs.tsv" 2>/dev/null \
    && fail "foreign priority-60 collision falsely claimed downlink"

# Failed member setup and a partially installed host set cannot replace the
# last complete publication, and cleanup must still find every created filter.
PARTIAL_STATE="$WORK/tcstate-partial"; PARTIAL_STATS="$WORK/stats-partial"
PARTIAL_NET="$WORK/net-partial"
mkdir -p "$PARTIAL_STATE" "$PARTIAL_STATS" "$PARTIAL_NET/br-lan/brif"
for member in eth0 rai0; do : > "$PARTIAL_NET/br-lan/brif/$member"; done
PARTIAL_ENV="DEVMON_TC_CMD=$BIN/tc DEVMON_TEST_TC_STATE=$PARTIAL_STATE DEVMON_TEST_TC_LOG=$TC_LOG \
DEVMON_IP_CMD=$BIN/ip DEVMON_TEST_IP_LOG=$IP_LOG DEVMON_TEST_LINKS=$LINKS \
DEVMON_STATS_DIR=$PARTIAL_STATS DEVMON_USAGE_DIR=$WORK/usage-partial \
DEVMON_STATS_NET_ROOT=$PARTIAL_NET DEVMON_STATS_WAN_DEV=eth1"
printf '192.0.2.10 tx 123456\n' > "$PARTIAL_STATS/counters.tsv"
printf 'tx\n' > "$PARTIAL_STATS/dirs.tsv"
cp "$PARTIAL_STATS/counters.tsv" "$WORK/partial-counters"
cp "$PARTIAL_STATS/dirs.tsv" "$WORK/partial-dirs"
env $PARTIAL_ENV DEVMON_TEST_TC_INGRESS_REJECT_DEV=rai0 sh "$SCRIPT" poll "$wanted" \
    && fail "failed member ingress returned a complete poll"
cmp -s "$PARTIAL_STATS/counters.tsv" "$WORK/partial-counters" || fail "failed member replaced counters"
cmp -s "$PARTIAL_STATS/dirs.tsv" "$WORK/partial-dirs" || fail "failed member replaced directions"
grep -qx 'eth0 ffff: 10 tx' "$PARTIAL_STATS/applied.tsv" || fail "successful member ownership lost after setup failure"
env $PARTIAL_ENV DEVMON_TEST_TC_REJECT_DEV=rai0 DEVMON_TEST_TC_REJECT_IP=192.0.2.11 \
    sh "$SCRIPT" poll "$wanted" && fail "partial member reconcile returned success"
grep -qx 'rai0 ffff: 10 tx' "$PARTIAL_STATS/applied.tsv" || fail "partially created member ownership lost"
grep -q '192.0.2.10' "$PARTIAL_STATE/filters.rai0.ffff_" || fail "fixture did not create a partial filter"
cmp -s "$PARTIAL_STATS/counters.tsv" "$WORK/partial-counters" || fail "partial reconcile replaced counters"
env $PARTIAL_ENV sh "$SCRIPT" poll "$wanted" || fail "partial poll retry failed"
partial_handle=$(awk '$2=="192.0.2.10" {print $3; exit}' "$PARTIAL_STATE/filters.rai0.ffff_")
cp "$PARTIAL_STATS/counters.tsv" "$WORK/cleanup-counters"
env $PARTIAL_ENV DEVMON_TEST_TC_DELETE_FAIL_HANDLE="$partial_handle" sh "$SCRIPT" cleanup \
    && fail "failed exact filter cleanup returned success"
grep -qx 'rai0 ffff: 10 tx' "$PARTIAL_STATS/applied.tsv" || fail "failed filter cleanup lost ownership"
grep -qx 'rai0 10' "$PARTIAL_STATS/qdiscs.tsv" || fail "failed filter cleanup lost ingress ownership"
cmp -s "$PARTIAL_STATS/counters.tsv" "$WORK/cleanup-counters" || fail "failed cleanup lost last complete counters"
env $PARTIAL_ENV sh "$SCRIPT" cleanup || fail "filter cleanup retry failed"
[ ! -e "$PARTIAL_STATS/applied.tsv" ] || fail "successful cleanup retained ownership"
[ ! -e "$PARTIAL_STATS/counters.tsv" ] || fail "successful cleanup retained counters"
env $PARTIAL_ENV sh "$SCRIPT" poll "$wanted" || fail "poll after cleanup failed"
env $PARTIAL_ENV DEVMON_TEST_TC_QDISC_DELETE_FAIL_DEV=rai0 sh "$SCRIPT" cleanup \
    && fail "failed qdisc/filter release returned success"
grep -qx 'rai0 10' "$PARTIAL_STATS/qdiscs.tsv" || fail "failed qdisc release lost ownership"
grep -q 'rai0' "$PARTIAL_STATS/applied.tsv" && fail "successfully released host ownership was retained"
env $PARTIAL_ENV sh "$SCRIPT" cleanup || fail "qdisc/filter release retry failed"

# A legacy private IFB retains all markers while an exact redirect or the
# interface deletion fails. Successful retries also clean v0.12.0's parent 1:.
LEGACY_RETRY_STATE="$WORK/tcstate-legacy-retry"; LEGACY_RETRY_STATS="$WORK/stats-legacy-retry"
mkdir -p "$LEGACY_RETRY_STATE" "$LEGACY_RETRY_STATS"
LEGACY_RETRY_ENV="DEVMON_TC_CMD=$BIN/tc DEVMON_TEST_TC_STATE=$LEGACY_RETRY_STATE \
DEVMON_TEST_TC_LOG=$TC_LOG DEVMON_IP_CMD=$BIN/ip DEVMON_TEST_IP_LOG=$IP_LOG \
DEVMON_TEST_LINKS=$LINKS DEVMON_STATS_DIR=$LEGACY_RETRY_STATS DEVMON_STATS_WAN_DEV=eth1"
printf 'eth1 devmon-stats\n' > "$LEGACY_RETRY_STATS/wan.redirect.tsv"
printf 'devmon-stats\n' > "$LEGACY_RETRY_STATS/owned.ifb"
printf 'devmon-stats\n' > "$LEGACY_RETRY_STATS/ifb.root"
printf 'qdisc fq_codel 1: root refcnt 2\n' > "$LEGACY_RETRY_STATE/rootqdisc.devmon-stats"
printf '10 192.0.2.10 800::501 16\n' > "$LEGACY_RETRY_STATE/filters.devmon-stats.1_"
printf 'devmon-stats\n' > "$LEGACY_RETRY_STATE/redirect.eth1.60"
: > "$LEGACY_RETRY_STATE/qdisc.eth1"
: > "$LINKS/devmon-stats"
printf '192.0.2.10 rx 88\n' > "$LEGACY_RETRY_STATS/counters.tsv"
env $LEGACY_RETRY_ENV DEVMON_TEST_TC_DELETE_FAIL_HANDLE=900::60 sh "$SCRIPT" cleanup \
    && fail "failed legacy redirect cleanup returned success"
[ -e "$LEGACY_RETRY_STATS/wan.redirect.tsv" ] || fail "failed legacy redirect lost marker"
[ -e "$LEGACY_RETRY_STATS/owned.ifb" ] || fail "failed legacy redirect lost IFB ownership"
grep -qx '192.0.2.10 rx 88' "$LEGACY_RETRY_STATS/counters.tsv" || fail "failed legacy cleanup lost counters"
env $LEGACY_RETRY_ENV DEVMON_TEST_IP_DELETE_FAIL=1 sh "$SCRIPT" cleanup \
    && fail "failed private IFB deletion returned success"
[ -e "$LEGACY_RETRY_STATS/owned.ifb" ] || fail "failed IFB deletion lost marker"
[ -e "$LINKS/devmon-stats" ] || fail "fixture did not keep failed IFB"
env $LEGACY_RETRY_ENV sh "$SCRIPT" cleanup || fail "legacy private IFB retry failed"
[ ! -e "$LINKS/devmon-stats" ] || fail "v0.12.0 IFB survived retry"
[ ! -e "$LEGACY_RETRY_STATS/owned.ifb" ] || fail "successful legacy retry retained IFB marker"

# An IFB left behind without a WAN redirect is not a valid downlink counter.
# tc must keep reporting upload-only instead of publishing a confident zero.
mkdir -p "$WORK/net-auto/ifb-wan"
wan_adds_before=$(count_log 'tc filter add dev eth1 parent ffff:')
env $STATS_ENV_AUTO sh "$SCRIPT" poll "$wanted" \
    || fail "unredirected IFB should leave upload-only polling healthy"
grep -q '^rx$' "$WORK/stats-auto/dirs.tsv" \
    && fail "an unredirected IFB was treated as a downlink counter"
[ "$(count_log 'tc filter add dev eth1 parent ffff:')" = "$wan_adds_before" ] \
    || fail "an unredirected IFB triggered WAN /32 filters"

# When shaping later creates ifb-wan, the count moves to the shared IFB without
# touching the shaper redirect.
printf 'qdisc htb 1: root refcnt 2\n' > "$STATE_AUTO/rootqdisc.ifb-wan"
env DEVMON_TEST_TC_STATE="$STATE_AUTO" DEVMON_TEST_TC_LOG="$TC_LOG" \
    "$BIN/tc" filter add dev eth1 parent ffff: protocol all prio 10 \
    u32 match u32 0 0 action mirred egress redirect dev ifb-wan
env $STATS_ENV_AUTO sh "$SCRIPT" poll "$wanted" \
    || fail "poll did not adopt the shaper IFB"
[ -f "$STATE_AUTO/redirect.eth1.10" ] || fail "shaper WAN redirect was removed"
grep -q '^rx$' "$WORK/stats-auto/dirs.tsv" \
    || fail "downlink unavailable after adopting the shaper IFB"
grep -q 'dev ifb-wan parent 1: protocol ip prio 10' "$TC_LOG" \
    || fail "device counters were not moved to the shaper IFB"

# If ingress already carries an unknown redirect and no shared IFB is
# discoverable, the safe result is upload-only accounting with no competing
# object.
STATE_FOREIGN="$WORK/tcstate-foreign"
STATS_FOREIGN="$WORK/stats-foreign"
NET_FOREIGN="$WORK/net-foreign"
mkdir -p "$STATE_FOREIGN" "$STATS_FOREIGN" "$NET_FOREIGN"
STATS_ENV_FOREIGN="DEVMON_TC_CMD=$BIN/tc DEVMON_TEST_TC_STATE=$STATE_FOREIGN \
DEVMON_TEST_TC_LOG=$TC_LOG DEVMON_IP_CMD=$BIN/ip DEVMON_TEST_IP_LOG=$IP_LOG \
DEVMON_TEST_LINKS=$LINKS DEVMON_STATS_DIR=$STATS_FOREIGN \
DEVMON_USAGE_DIR=$WORK/usage-foreign DEVMON_STATS_NET_ROOT=$NET_FOREIGN \
DEVMON_STATS_WAN_DEV=eth1 DEVMON_STATS_LAN_DEVICES="
env DEVMON_TEST_TC_STATE="$STATE_FOREIGN" DEVMON_TEST_TC_LOG="$TC_LOG" \
    "$BIN/tc" qdisc add dev eth1 ingress
env DEVMON_TEST_TC_STATE="$STATE_FOREIGN" DEVMON_TEST_TC_LOG="$TC_LOG" \
    "$BIN/tc" filter add dev eth1 parent ffff: protocol all prio 10 \
    u32 match u32 0 0 action mirred egress redirect dev foreign-ifb
env $STATS_ENV_FOREIGN sh "$SCRIPT" poll "$wanted" \
    || fail "foreign redirect should leave upload-only polling healthy"
[ -f "$STATE_FOREIGN/redirect.eth1.20" ] \
    && fail "tc counter competed with a foreign redirect"
grep -q '^rx$' "$STATS_FOREIGN/dirs.tsv" && fail "downlink was falsely claimed with a foreign redirect"
grep -q '^tx$' "$STATS_FOREIGN/dirs.tsv" || fail "uplink accounting was lost with a foreign redirect"

# An unknown filter at the retired direct-counter priority is never adopted or
# deleted.
STATE_FOREIGN20="$WORK/tcstate-foreign20"
STATS_FOREIGN20="$WORK/stats-foreign20"
NET_FOREIGN20="$WORK/net-foreign20"
mkdir -p "$STATS_FOREIGN20" "$NET_FOREIGN20/br-lan/brif"
: > "$NET_FOREIGN20/br-lan/brif/eth0"
STATS_ENV_FOREIGN20="DEVMON_TC_CMD=$BIN/tc DEVMON_TEST_TC_STATE=$STATE_FOREIGN20 \
DEVMON_TEST_TC_LOG=$TC_LOG DEVMON_IP_CMD=$BIN/ip DEVMON_TEST_IP_LOG=$IP_LOG \
DEVMON_TEST_LINKS=$LINKS DEVMON_STATS_DIR=$STATS_FOREIGN20 \
DEVMON_USAGE_DIR=$WORK/usage-foreign20 DEVMON_STATS_NET_ROOT=$NET_FOREIGN20 \
DEVMON_STATS_WAN_DEV=eth1 DEVMON_STATS_LAN_DEVICES="
env DEVMON_TEST_TC_STATE="$STATE_FOREIGN20" DEVMON_TEST_TC_LOG="$TC_LOG" \
    "$BIN/tc" qdisc add dev eth1 ingress
env DEVMON_TEST_TC_STATE="$STATE_FOREIGN20" DEVMON_TEST_TC_LOG="$TC_LOG" \
    "$BIN/tc" filter add dev eth1 parent ffff: protocol ip prio 20 \
    u32 match ip dst 192.0.2.10/32 action gact pass
env $STATS_ENV_FOREIGN20 sh "$SCRIPT" poll "$wanted" \
    || fail "foreign priority 20 should leave upload-only polling healthy"
grep -q '^rx$' "$STATS_FOREIGN20/dirs.tsv" \
    && fail "foreign priority 20 was falsely adopted"
[ -f "$STATE_FOREIGN20/filters.eth1.ffff_" ] \
    || fail "foreign priority-20 filter was removed"

# ---- 1c. a host without HNAT does not call the tc backend ----------------
# Collector selection is covered by tests/run-tests.sh. At the stats layer,
# there is deliberately no direct WAN fallback left to exercise.

# ---- 2. steady state: no kernel writes on the next poll -----------------
adds_before=$(count_log 'tc filter add')
dels_before=$(count_log 'tc filter del')
env $STATS_ENV sh "$SCRIPT" poll "$wanted" || fail "second poll exited non-zero"
adds_after=$(count_log 'tc filter add')
dels_after=$(count_log 'tc filter del')
[ "$adds_before" = "$adds_after" ] || fail "steady state added filters"
[ "$dels_before" = "$dels_after" ] || fail "steady state deleted filters"
for member in eth0 ra0 rai0 ifb-wan; do
    [ "$(awk -v d="$member" '$0=="tc -s filter show dev " d " parent " (d=="ifb-wan" ? "1:" : "ffff:") {n++} END {print n+0}' "$TC_LOG")" -ge 1 ] \
        || fail "statistics snapshot missing on $member"
done

# A duplicate host handle is removed individually while the retained action
# stays monotonic. A foreign destination match at our source priority remains.
printf '222\n' > "$STATE/bytes.rai0.192.0.2.10"
printf '10 192.0.2.10 800::999 12\n10 192.0.2.200 800::998 16\n' >> "$STATE/filters.rai0.ffff_"
printf '0\n' > "$STATE/handle-bytes.rai0.800__999"
env $STATS_ENV sh "$SCRIPT" poll "$wanted" || fail "duplicate reconcile failed"
[ "$(awk '$1==10 && $2=="192.0.2.10" {n++} END {print n+0}' "$STATE/filters.rai0.ffff_")" = 1 ] \
    || fail "duplicate host filter remained"
grep -qx '192.0.2.10 tx 222' "$STATS/counters.tsv" || fail "duplicate removal reset retained counter"
grep -qx '10 192.0.2.200 800::998 16' "$STATE/filters.rai0.ffff_" \
    || fail "source reconcile removed foreign destination handle"
grep -q 'tc filter del dev rai0 parent ffff: protocol ip prio 10 handle 800::999 u32' "$TC_LOG" \
    || fail "duplicate removal did not use exact handle"

# ---- 3. device set change rewrites exactly once ---------------------------
printf '123\n' > "$STATE/bytes.rai0.192.0.2.10"
printf '456\n' > "$STATE/bytes.ifb-wan.192.0.2.10"
# 203.0.113.100 keeps the old truncation cliff honest even though the scheme
# behind it is gone (filters are identified by their match clause now): a long
# address must still install, count and then sit still instead of being
# rebuilt on every poll.
cat > "$wanted" <<'EOF'
192.0.2.10
203.0.113.100
EOF
env $STATS_ENV sh "$SCRIPT" poll "$wanted" || fail "third poll exited non-zero"
grep -qx '192.0.2.10 tx 123' "$STATS/counters.tsv" || fail "set change reset retained upload counter"
grep -qx '192.0.2.10 rx 456' "$STATS/counters.tsv" || fail "set change reset retained download counter"
lines=$(grep -c . "$STATS/counters.tsv")
[ "$lines" = "4" ] || fail "expected 4 counter rows after set change, got $lines"
grep -q '^203.0.113.100 rx 0$' "$STATS/counters.tsv" || fail "new device missing after change"
grep -q '^192.0.2.11 ' "$STATS/counters.tsv" && fail "removed device still counted"
grep -q 'match ip src 203.0.113.100/32 action gact pass' "$TC_LOG" \
    || fail "long address was not installed"

# The steady-state invariant must also hold for that long address: a second
# poll with the same set may not add or delete anything.
adds_before=$(count_log 'tc filter add')
dels_before=$(count_log 'tc filter del')
env $STATS_ENV sh "$SCRIPT" poll "$wanted" || fail "fourth poll exited non-zero"
[ "$(count_log 'tc filter add')" = "$adds_before" ] || fail "long address caused filter adds on the steady poll"
[ "$(count_log 'tc filter del')" = "$dels_before" ] || fail "long address caused filter deletes on the steady poll"

# ---- 4. dump sums the members, one row per (ip, direction) --------------
# A roam leaves filters on two members with nonzero counters; the dump must
# add them, not keep whichever row sorted last.
printf '4242\n' > "$STATE/bytes.rai0.192.0.2.10"
printf '100\n' > "$STATE/bytes.eth0.192.0.2.10"
printf '777\n' > "$STATE/bytes.ifb-wan.192.0.2.10"
env $STATS_ENV sh "$SCRIPT" poll "$wanted" || fail "poll before dump failed"
out=$(env $STATS_ENV sh "$SCRIPT" dump)
printf '%s\n' "$out" | grep -q '^192.0.2.10 tx 4342$' || fail "dump did not sum the uplink members: $out"
printf '%s\n' "$out" | grep -q '^192.0.2.10 rx 777$' || fail "dump lost the downlink counter"

# ---- 4b. a foreign filter at another priority is never adopted ----------
# The shaper and the engine keep their own filters on the same parents. A poll
# must neither count them nor mistake them for ours: adopting one would delete
# and re-add on every round, the churn class this plugin exists to avoid.
printf '5 192.0.2.200\n' >> "$STATE/filters.ifb-wan.ffff_"
printf '999999\n' > "$STATE/bytes.ifb-wan.192.0.2.200"
adds_before=$(count_log 'tc filter add')
dels_before=$(count_log 'tc filter del')
env $STATS_ENV sh "$SCRIPT" poll "$wanted" || fail "poll with a foreign filter failed"
[ "$(count_log 'tc filter add')" = "$adds_before" ] || fail "foreign filter triggered a rebuild"
[ "$(count_log 'tc filter del')" = "$dels_before" ] || fail "foreign filter triggered a delete"
grep -q '^192.0.2.200' "$STATS/counters.tsv" && fail "foreign filter was counted as a device"
printf '%s\n' "$(env $STATS_ENV sh "$SCRIPT" dump)" | grep -q '^192.0.2.10 rx 777$' \
    || fail "foreign filter disturbed the downlink counter"
grep -q '^5 192.0.2.200$' "$STATE/filters.ifb-wan.ffff_" || fail "foreign filter was removed"

# ---- 4b'. a wider mask at our priority is not a device -------------------
# The engine's own redirect rule is a "match anything" u32 at our priority on
# the WAN device. If the parser ever accepted a non-/32 match it would report
# that whole range as one host's traffic - a quiet lie rather than a missing
# number - so only host masks count.
printf '10 0.0.0.0/0\n' >> "$STATE/filters.ifb-wan.ffff_"
printf '123456\n' > "$STATE/bytes.ifb-wan.0.0.0.0"
env $STATS_ENV sh "$SCRIPT" poll "$wanted" || fail "poll with a /0 match failed"
grep -q '^0\.0\.0\.0' "$STATS/counters.tsv" && fail "a /0 match was reported as a device address"
printf '%s\n' "$(env $STATS_ENV sh "$SCRIPT" dump)" | grep -q '^192.0.2.10 rx 777$' \
    || fail "the /0 match disturbed the downlink counter"

# ---- 4c. byte counters above 2 GiB survive the 32-bit awk ----------------
# Measured on both fixture variants 2026-10-26: busybox awk's `%d` clamps at
# 2147483647, so a 3069253071-byte uplink counter reached the ledger as
# 2147483647 and then stopped moving for the rest of the day. Every byte total
# has to travel through %f-style widths instead.
BIG=3069253071
bigday=1792872048
bigday_name=$(date -d "@$bigday" +%Y-%m-%d)
mkdir -p "$WORK/stats-big" "$WORK/usage-big"
printf 'gact\n' > "$WORK/stats-big/action.mode"
printf '%s\n' "$BIG" > "$STATE/bytes.rai0.192.0.2.10"
printf '0\n' > "$STATE/bytes.eth0.192.0.2.10"
env $STATS_ENV_BIG sh "$SCRIPT" poll "$wanted" || fail "poll with a large counter failed"
grep -q "^192.0.2.10 tx $BIG\$" "$WORK/stats-big/counters.tsv" \
    || fail "counter above 2 GiB was clamped: $(grep '^192.0.2.10 ' "$WORK/stats-big/counters.tsv" 2>/dev/null)"
cat > "$WORK/delta-big.txt" <<'EOF'
192.0.2.10 tx 3069253071
192.0.2.10 rx 4294967296
EOF
env $STATS_ENV_BIG DEVMON_STATS_FLUSH_INTERVAL=0 \
    sh "$SCRIPT" fold "$bigday" "$WORK/delta-big.txt" || fail "fold with a large total failed"
grep -q '^192.0.2.10 4294967296 3069253071$' "$WORK/usage-big/$bigday_name.tsv" \
    || fail "ledger clamped a large total: $(cat "$WORK/usage-big/$bigday_name.tsv" 2>/dev/null)"

# ---- 5. fold accumulates, flushes, and survives the day rollover --------
day1=1792872048            # 2026-10-25 local
day1_name=$(date -d "@$day1" +%Y-%m-%d)
day2=$((day1 + 86400))
day2_name=$(date -d "@$day2" +%Y-%m-%d)

printf '192.0.2.10 tx 1000\n198.51.100.10 rx 2000\n' > "$WORK/delta1.txt"
env $STATS_ENV DEVMON_STATS_FLUSH_INTERVAL=0 sh "$SCRIPT" fold "$day1" "$WORK/delta1.txt" \
    || fail "fold exited non-zero"
[ -f "$USAGE/$day1_name.tsv" ] || fail "day file was not flushed"
grep -q '^192.0.2.10 2000 1000$' "$USAGE/$day1_name.tsv" \
    || fail "day file content wrong: $(cat "$USAGE/$day1_name.tsv")"

printf '192.0.2.10 tx 500\n198.51.100.11 rx 60\n' > "$WORK/delta2.txt"
env $STATS_ENV DEVMON_STATS_FLUSH_INTERVAL=0 sh "$SCRIPT" fold "$day1" "$WORK/delta2.txt" \
    || fail "second fold exited non-zero"
# The flush stamps wall-clock time, and the synthetic fold epoch above is
# earlier than it, so the cadence check legitimately throttles this second
# write. Assert the live totals, then flush explicitly to publish them.
grep -q '^192.0.2.10 2000 1500$' "$STATS/today.tsv" \
    || fail "accumulated uplink wrong in the live totals: $(cat "$STATS/today.tsv")"
env $STATS_ENV sh "$SCRIPT" flush || fail "explicit flush exited non-zero"
grep -q '^192.0.2.10 2000 1500$' "$USAGE/$day1_name.tsv" \
    || fail "flushed day file lost the accumulation: $(cat "$USAGE/$day1_name.tsv")"
grep -q '^192.0.2.11 60 0$' "$USAGE/$day1_name.tsv" \
    || fail "second device missing from the day file"

printf '192.0.2.10 rx 9\n' > "$WORK/delta3.txt"
env $STATS_ENV DEVMON_STATS_FLUSH_INTERVAL=0 sh "$SCRIPT" fold "$day2" "$WORK/delta3.txt" \
    || fail "rollover fold exited non-zero"
[ "$(cat "$STATS/today.day")" = "$day2_name" ] || fail "day did not roll over"
grep -q '^192.0.2.10 9 0$' "$STATS/today.tsv" || fail "new day did not reset totals: $(cat "$STATS/today.tsv")"
grep -q '^192.0.2.10 2000 1500$' "$USAGE/$day1_name.tsv" || fail "rollover damaged the finished day"
[ -f "$USAGE/$day2_name.tsv" ] || fail "new day file missing after rollover"

# ---- 6. retention prunes only beyond the window -------------------------
# "Keep the newest N day files" is counted over the whole directory, so run
# this step against a fresh usage dir that holds only the four old files plus
# whatever today's flush publishes.
RET="$WORK/usage-ret"
mkdir -p "$RET"
for d in 01 02 03 04; do
    printf '192.0.2.1 1 1\n' > "$RET/2026-01-$d.tsv"
done
env $STATS_ENV DEVMON_USAGE_DIR="$RET" DEVMON_STATS_FLUSH_INTERVAL=0 DEVMON_STATS_RETENTION_DAYS=2 \
    sh "$SCRIPT" flush || fail "retention flush exited non-zero"
kept=$(ls "$RET" | grep -c '\.tsv$' || true)
[ "$kept" = "2" ] || fail "retention kept $kept files (expected today + the newest old day)"
ls "$RET" | grep -q '^2026-01-01.tsv$' && fail "oldest day file was not pruned"
ls "$RET" | grep -q '^2026-01-04.tsv$' || fail "newest old day file was pruned"
ls "$RET" | grep -q "^$day2_name.tsv$" || fail "today's file was pruned"

# ---- 6b. an upgrade (or a reboot, which empties /tmp) rebuilds once ------
# A fixture that already ran an older release still holds filters with exactly
# the wanted addresses, so a plain set comparison would adopt them - including
# the printk-per-packet action they carried. The recorded action mode is what
# breaks that tie, and the rebuild must stay surgery: only our own priority.
rm -f "$STATS/action.mode"
adds_before=$(count_log 'tc filter add')
env $STATS_ENV sh "$SCRIPT" poll "$wanted" || fail "migration poll exited non-zero"
[ "$(cat "$STATS/action.mode")" = "gact" ] || fail "poll did not record the action mode"
[ "$(count_log 'tc filter add')" -gt "$adds_before" ] \
    || fail "stale filters were adopted instead of rebuilt"
grep -q '^5 192.0.2.200$' "$STATE/filters.ifb-wan.ffff_" \
    || fail "the forced rebuild removed a filter that was not ours"
adds_mid=$(count_log 'tc filter add')
dels_mid=$(count_log 'tc filter del')
env $STATS_ENV sh "$SCRIPT" poll "$wanted" || fail "post-migration poll exited non-zero"
[ "$(count_log 'tc filter add')" = "$adds_mid" ] || fail "post-migration steady state added filters"
[ "$(count_log 'tc filter del')" = "$dels_mid" ] || fail "post-migration steady state deleted filters"

# ---- 6c. a rejected action fails the poll instead of churning ------------
# Without the read-back, a kernel that refuses the action would leave the
# addresses missing, so every later poll would compare an empty set against a
# full one and rebuild again - forever. Failing the poll hands the round to the
# collector's netfilter counters instead, and the mode file must stay unwritten
# so the rebuild is retried rather than remembered as done.
rm -f "$STATS/action.mode"
env $STATS_ENV DEVMON_TEST_TC_REJECT=1 sh "$SCRIPT" poll "$wanted" \
    && fail "poll reported success although every filter add was rejected"
[ -f "$STATS/action.mode" ] && fail "a failed rebuild was recorded as done"
env $STATS_ENV sh "$SCRIPT" poll "$wanted" || fail "recovery poll exited non-zero"
[ "$(cat "$STATS/action.mode")" = "gact" ] || fail "recovery poll did not record the action mode"
grep -q '^192.0.2.10 tx ' "$STATS/counters.tsv" || fail "recovery poll lost the counters"
adds_mid=$(count_log 'tc filter add')
env $STATS_ENV sh "$SCRIPT" poll "$wanted" || fail "poll after recovery exited non-zero"
[ "$(count_log 'tc filter add')" = "$adds_mid" ] || fail "recovery did not settle into a steady state"

# ---- 7. cleanup removes only what it recorded ---------------------------
: > "$STATE/qdisc.eth1"          # pre-existing qdisc the script never added
wan_qdisc_dels_before=$(grep -c 'tc qdisc del dev eth1' "$TC_LOG" 2>/dev/null || true)
env $STATS_ENV sh "$SCRIPT" cleanup || fail "cleanup exited non-zero"
grep -q 'tc filter del dev eth0 parent ffff: protocol ip prio 10 handle' "$TC_LOG" || fail "cleanup did not delete the uplink filters"
grep -q 'tc filter del dev ifb-wan parent 1: protocol ip prio 10 handle' "$TC_LOG" || fail "cleanup did not delete the downlink filters"
grep -q 'tc qdisc del dev eth0 parent ffff:' "$TC_LOG" || fail "cleanup did not release the qdisc it created"
grep -q 'tc qdisc del dev ifb-wan' "$TC_LOG" \
    && fail "cleanup deleted the shared IFB root qdisc"
wan_qdisc_dels_after=$(grep -c 'tc qdisc del dev eth1' "$TC_LOG" 2>/dev/null || true)
[ "$wan_qdisc_dels_before" = "$wan_qdisc_dels_after" ] \
    || fail "cleanup deleted a qdisc it never created"
[ -f "$STATS/applied.tsv" ] && fail "cleanup left the applied state behind"
[ -f "$STATS/action.mode" ] && fail "cleanup left the action mode behind"
grep -qx '10 192.0.2.200 800::998 16' "$STATE/filters.rai0.ffff_" \
    || fail "cleanup deleted the opposite-direction foreign handle at our priority"
[ -f "$STATE/qdisc.rai0" ] || fail "cleanup deleted the ingress shared by a foreign destination filter"

# The shared-IFB path owns only its device filters and leaves the shaper
# redirect/root queue intact.
wan20_dels_before=$(grep -c 'tc filter del dev eth1 parent ffff: prio 20' "$TC_LOG" 2>/dev/null || true)
env $STATS_ENV_AUTO sh "$SCRIPT" cleanup || fail "shared-IFB cleanup failed"
grep -q 'tc filter del dev ifb-wan parent 1: protocol ip prio 10 handle' "$TC_LOG" \
    || fail "cleanup did not remove the active IFB counters"
wan20_dels_after=$(grep -c 'tc filter del dev eth1 parent ffff: prio 20' "$TC_LOG" 2>/dev/null || true)
[ "$wan20_dels_before" = "$wan20_dels_after" ] \
    || fail "cleanup deleted a retired WAN filter it never installed"
[ -f "$STATE/redirect.eth1.10" ] || fail "cleanup removed the shaper WAN redirect"
grep -q 'ip link add name devmon-stats type ifb' "$IP_LOG" \
    && fail "cleanup test detected a recreated private IFB"

run_storage_regressions

echo "stats-tests PASSED"

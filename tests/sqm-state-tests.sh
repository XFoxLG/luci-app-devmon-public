#!/bin/sh
# Behaviour tests for devmon-sqm.sh.
#
# The shaper's one job in steady state is to do nothing: it is a total-bandwidth
# HTB on the WAN device, and every unnecessary rebuild drops the fq_codel queues
# of live connections. Two defects made that impossible to rely on, and both are
# asserted against here:
#
#   1) an asymmetric steady-state predicate. It demanded a WAN root htb even
#      when the upload rate was 0, while apply_sqm() deliberately removes that
#      root in exactly that configuration. The signature matched, the kernel
#      check could never match, so the shaper rewrote tc every interval.
#   2) a leaf qdisc attached with `add`. When the root qdisc above it was
#      changed rather than replaced, the leaf was still there, `add` returned
#      EEXIST, and a correctly shaped device was reported as an error.
#
# tc and uci are replaced by stateful fakes that log every invocation, so the
# assertions are about what the engine actually asked the kernel to do.
set -u

ROOT="$(cd "$(dirname "$0")" && pwd)"
WORK="$(mktemp -d)"
export DEVMON_SERVICE_LOCK="$WORK/service.lock"
BIN="$WORK/bin"
STATE="$WORK/state"
mkdir -p "$BIN" "$STATE"

# Non-existent interface names: even a bypassed stub has no real device here.
TEST_WAN="devmontestwan0"
IFB_NAME="devmontestifb0"

TC_LOG="$WORK/tc.log"
FAKE_QDISC="$WORK/fake.qdisc"
FAKE_LINKS="$WORK/fake.links"
FAKE_CLASSES="$WORK/fake.classes"
FAKE_FILTERS="$WORK/fake.filters"
NET="$WORK/net"
mkdir -p "$NET/br-lan/brif"
: > "$TC_LOG"; : > "$FAKE_QDISC"; : > "$FAKE_LINKS"; : > "$FAKE_CLASSES"
: > "$FAKE_FILTERS"

failures=0
checkpoint=0
fail() { echo "  FAIL: $1"; failures=$((failures + 1)); }
begin() { echo "=== $1 ==="; checkpoint=$failures; }
finish() {
    if [ "$failures" -eq "$checkpoint" ]; then
        echo "  ok: $1"
    else
        echo "  section failed: $1"
    fi
    echo
}

# ---------------------------------------------------------------- fake tc ---
# Fake kernel state, tab separated:
#   qdisc <dev> <kind> <handle> <root|parent> <parent>
# `add` fails with EEXIST when the handle is already present on that parent,
# which is what makes the replace-vs-add distinction observable.
cat > "$BIN/tc" <<'STUB'
#!/bin/sh
echo "tc $*" >> "$FAKE_TC_LOG"
object="$1"; action="$2"
ARGS="$*"

arg_after() {
    want="$1"; prev=""
    for a in $ARGS; do
        [ "$prev" = "$want" ] && { printf '%s' "$a"; return; }
        prev="$a"
    done
}
has_word() {
    for a in $ARGS; do [ "$a" = "$1" ] && return 0; done
    return 1
}

dev=$(arg_after dev)
TAB=$(printf '\t')

case "$object:$action" in
    qdisc:show)
        if [ -f "${FAKE_AFTER_CLASS_FAIL_FILE:-/nonexistent}" ]; then
            rm -f "$FAKE_AFTER_CLASS_FAIL_FILE"
            exit 2
        fi
        [ "${FAKE_READ_FAIL_DEV:-}" != "$dev" ] || exit 2
        if has_word ingress; then
            awk -F"$TAB" -v d="$dev" '$2 == d && $3 == "ingress" {
                print "qdisc ingress ffff: parent ffff:fff1"
            }' "$FAKE_QDISC"
            exit 0
        fi
        awk -F"$TAB" -v d="$dev" '$2 == d {
            if ($5 == "root") print "qdisc " $3 " " $4 " root refcnt 2" ($3=="htb" ? " default " ($7=="" ? "30" : $7) : "")
            else print "qdisc " $3 " " $4 " parent " $6
        }' "$FAKE_QDISC"
        exit 0 ;;
    qdisc:add)
        # The ingress qdisc carries no handle of its own in the add call and is
        # identified by the word itself, so it must be matched before the
        # root/parent forms.
        if has_word ingress; then
            awk -F"$TAB" -v d="$dev" '$2 == d && $3 == "ingress" { f = 1 } END { exit(f ? 0 : 1) }' \
                "$FAKE_QDISC" && exit 2
            printf 'qdisc\t%s\tingress\tffff:\tparent\tffff:fff1\n' "$dev" >> "$FAKE_QDISC"
            exit 0
        fi
        handle=$(arg_after handle)
        if has_word root; then
            awk -F"$TAB" -v d="$dev" '$2 == d && $5 == "root" { f = 1 } END { exit(f ? 0 : 1) }' \
                "$FAKE_QDISC" && exit 2
            printf 'qdisc\t%s\thtb\t%s\troot\t-\n' "$dev" "$handle" >> "$FAKE_QDISC"
        else
            parent=$(arg_after parent)
            awk -F"$TAB" -v d="$dev" -v p="$parent" '$2 == d && $6 == p { f = 1 } END { exit(f ? 0 : 1) }' \
                "$FAKE_QDISC" && exit 2
            printf 'qdisc\t%s\tfq_codel\t%s\tparent\t%s\n' "$dev" "$handle" "$parent" >> "$FAKE_QDISC"
        fi
        exit 0 ;;
    qdisc:change|qdisc:replace)
        handle=$(arg_after handle)
        if has_word root; then
            # A live classful root with a child qdisc below it cannot be
            # re-issued to this kernel: tc answers EINVAL (observed by the
            # the vendor 4.4 kernel, 2026-10-13, when the total rate moved
            # from 400M to 60M/30M). The stub reproduces that failure so an
            # engine that keeps re-issuing the root on every rate change
            # fails this suite instead of passing silently and leaving the
            # old rate live behind a repeating "htb-add-failed" log line.
            # The ingress qdisc is stored as a parent too, but it hangs off
            # ffff: and never blocks a root replace; only a real child of the
            # classful root does.
            awk -F"$TAB" -v d="$dev" '$2 == d && $5 == "parent" && $3 != "ingress" { f = 1 } END { exit(f ? 0 : 1) }' \
                "$FAKE_QDISC" && exit 2
            awk -F"$TAB" -v d="$dev" '!($2 == d && $5 == "root")' "$FAKE_QDISC" > "$FAKE_QDISC.n"
            mv "$FAKE_QDISC.n" "$FAKE_QDISC"
            printf 'qdisc\t%s\thtb\t%s\troot\t-\n' "$dev" "$handle" >> "$FAKE_QDISC"
        else
            parent=$(arg_after parent)
            [ "${FAKE_LEAF_FAIL_DEV:-}" != "$dev" ] || exit 2
            awk -F"$TAB" -v d="$dev" -v p="$parent" '!($2 == d && $6 == p)' "$FAKE_QDISC" > "$FAKE_QDISC.n"
            mv "$FAKE_QDISC.n" "$FAKE_QDISC"
            printf 'qdisc\t%s\tfq_codel\t%s\tparent\t%s\n' "$dev" "$handle" "$parent" >> "$FAKE_QDISC"
        fi
        exit 0 ;;
    qdisc:del)
        [ "${FAKE_DELETE_FAIL_DEV:-}" != "$dev" ] || exit 2
        if has_word ingress; then
            awk -F"$TAB" -v d="$dev" '!($2 == d && $3 == "ingress")' "$FAKE_QDISC" > "$FAKE_QDISC.n"
            mv "$FAKE_QDISC.n" "$FAKE_QDISC"
            exit 0
        fi
        if has_word root; then
            want_handle=$(arg_after handle)
            if [ -n "$want_handle" ]; then
                awk -F"$TAB" -v d="$dev" -v h="$want_handle" \
                    '$2 == d && $5 == "root" && $4 == h { f = 1 } END { exit(f ? 0 : 1) }' \
                    "$FAKE_QDISC" || exit 2
                awk -F"$TAB" -v d="$dev" -v h="$want_handle" \
                    '!($2 == d && $5 == "root" && $4 == h)' "$FAKE_QDISC" > "$FAKE_QDISC.n"
            else
                awk -F"$TAB" -v d="$dev" '!($2 == d && $5 == "root")' "$FAKE_QDISC" > "$FAKE_QDISC.n"
            fi
            mv "$FAKE_QDISC.n" "$FAKE_QDISC"
            awk -F"$TAB" -v d="$dev" '$2!=d || $5!="parent" || $3=="ingress"' "$FAKE_QDISC" > "$FAKE_QDISC.n"
            mv "$FAKE_QDISC.n" "$FAKE_QDISC"
            awk -F"$TAB" -v d="$dev" '$2!=d' "$FAKE_CLASSES" > "$FAKE_CLASSES.n"
            mv "$FAKE_CLASSES.n" "$FAKE_CLASSES"
            awk -F"$TAB" -v d="$dev" '$2!=d || $3!="1:"' "$FAKE_FILTERS" > "$FAKE_FILTERS.n"
            mv "$FAKE_FILTERS.n" "$FAKE_FILTERS"
        else
            parent=$(arg_after parent)
            awk -F"$TAB" -v d="$dev" -v p="$parent" '!($2 == d && $6 == p)' "$FAKE_QDISC" > "$FAKE_QDISC.n"
            mv "$FAKE_QDISC.n" "$FAKE_QDISC"
        fi
        exit 0 ;;
    # The class operation is the one that carries the shaper rate and is the
    # only syntheticservice-1 write the engine is allowed to make; the stub records it
    # so the assertions can read the effective rate back.
    class:replace|class:add|class:change)
        classid=$(arg_after classid)
        rate=$(arg_after rate)
        [ "${FAKE_CLASS_FAIL_DEV:-}" != "$dev" ] || exit 2
        awk -F"$TAB" -v d="$dev" -v c="$classid" '!($2==d && $3==c)' "$FAKE_CLASSES" > "$FAKE_CLASSES.n"
        mv "$FAKE_CLASSES.n" "$FAKE_CLASSES"
        parent=$(arg_after parent)
        [ -n "$classid" ] && printf 'class\t%s\t%s\t%s\t%s\t%s\n' "$dev" "$classid" "$rate" "$(arg_after ceil)" "$parent" >> "$FAKE_CLASSES"
        [ -z "${FAKE_AFTER_CLASS_FAIL_FILE:-}" ] || : > "$FAKE_AFTER_CLASS_FAIL_FILE"
        exit 0 ;;
    class:show)
        awk -F"$TAB" -v d="$dev" '$2==d {
            print "class htb " $3 ($6=="1:" ? " root" : " parent " $6) " rate " $4 " ceil " $5
        }' "$FAKE_CLASSES"
        exit 0 ;;
    filter:show)
        [ "${FAKE_READ_FAIL_DEV:-}" != "$dev" ] || exit 2
        parent=$(arg_after parent)
        awk -F"$TAB" -v d="$dev" -v p="$parent" '$2==d && $3==p {
            protocol=$8=="protocol" ? "ip" : "all"
            type=$8=="nou32" ? "flower" : "u32"
            print "filter parent " p " protocol " protocol " pref " $4 " " type " chain 0"
            print "filter parent " p " protocol " protocol " pref " $4 " " type " chain 0 fh 800: ht divisor 1"
            print "filter parent " p " protocol " protocol " pref " $4 " " type " chain 0 fh " $5 " order 2048" ($8=="partial" ? "" : " terminal") " flowid not_in_hw"
            if($6=="redirect") {
                print " match 00000000/00000000 at 0"
                if($8=="extra-match") print " match 00000001/ffffffff at 4"
                print " action order 1: mirred (" ($8=="Ingress" ? "Ingress" : "Egress") " Redirect to device " $7 ")" ($8=="unstolen" ? " pipe" : " stolen")
                if($8=="extra-action") print " action order 2: gact action pass"
            }
            else {print " match c0a80101/ffffffff at 12"; print " action order 1: gact action pass"}
        }' "$FAKE_FILTERS"
        exit 0 ;;
    filter:del)
        [ "${FAKE_DELETE_FAIL_DEV:-}" != "$dev" ] || exit 2
        parent=$(arg_after parent); handle=$(arg_after handle); prio=$(arg_after prio)
        awk -F"$TAB" -v d="$dev" -v p="$parent" -v h="$handle" -v pr="$prio" \
            '!($2==d && $3==p && (pr=="" || $4==pr) && (h=="" || $5==h))' "$FAKE_FILTERS" > "$FAKE_FILTERS.n"
        mv "$FAKE_FILTERS.n" "$FAKE_FILTERS"
        exit 0 ;;
    filter:add)
        [ "${FAKE_REDIRECT_FAIL:-0}" != 1 ] || exit 2
        # redirect dev <ifb> is the final selector in the published command.
        target=$(printf '%s\n' "$ARGS" | awk '{print $NF}')
        printf 'filter\t%s\t%s\t%s\t800::900\tredirect\t%s\n' "$dev" "$(arg_after parent)" "$(arg_after prio)" "$target" >> "$FAKE_FILTERS"
        exit 0 ;;
esac
exit 0
STUB

# --------------------------------------------------------------- fake ip ---
# `link show <ifb>` succeeds only when the interface is listed in the fake link
# table, so the engine's "does the ifb exist" probe is under test control.
cat > "$BIN/ip" <<'STUB'
#!/bin/sh
case "$1 $2" in
    "link show")
        if [ -z "${3:-}" ]; then
            awk '{print "2: " $1 ": <BROADCAST> mtu 1500"}' "$FAKE_LINKS"
            exit 0
        fi
        grep -qx "$3" "$FAKE_LINKS" || exit 1
        printf '%s: <BROADCAST> mtu 1500\n' "$3"
        exit 0 ;;
    "link add")
        # `ip link add <name> type ifb`: the name is the third word. Recording
        # $4 here would record the word "type" and every later existence check
        # would fail, which is exactly the bug this test is meant to catch in
        # the engine — so the stub must not have it.
        printf '%s\n' "$3" >> "$FAKE_LINKS"
        exit 0 ;;
    "link del")
        [ "${FAKE_LINK_DELETE_FAIL:-0}" != 1 ] || exit 2
        grep -vx "$3" "$FAKE_LINKS" > "$FAKE_LINKS.n" 2>/dev/null
        mv "$FAKE_LINKS.n" "$FAKE_LINKS"
        awk -F'\t' -v d="$3" '$2!=d' "$FAKE_QDISC" > "$FAKE_QDISC.n"; mv "$FAKE_QDISC.n" "$FAKE_QDISC"
        awk -F'\t' -v d="$3" '$2!=d' "$FAKE_CLASSES" > "$FAKE_CLASSES.n"; mv "$FAKE_CLASSES.n" "$FAKE_CLASSES"
        exit 0 ;;
    "link set")
        exit 0 ;;
    "-4 route")
        exit 0 ;;
esac
exit 0
STUB

# --------------------------------------------------------------- fake uci ---
cat > "$BIN/uci" <<'STUB'
#!/bin/sh
key="$3"
[ -n "$key" ] || exit 1
value=$(awk -F'=' -v k="$key" '$1 == k { sub(/^[^=]*=/, ""); print; exit }' "$FAKE_UCI_CFG")
[ -n "$value" ] || exit 1
printf '%s' "$value"
exit 0
STUB

chmod +x "$BIN/tc" "$BIN/ip" "$BIN/uci"

ENGINE="$ROOT/../ipk/data/usr/bin/devmon-sqm.sh"
[ -f "$ENGINE" ] || { echo "engine not found: $ENGINE"; exit 1; }

CFG="$WORK/uci.cfg"
export FAKE_TC_LOG="$TC_LOG" FAKE_QDISC FAKE_LINKS FAKE_CLASSES FAKE_FILTERS FAKE_UCI_CFG="$CFG"

write_config() {
    cat > "$CFG" <<EOF
devmon.policy.enabled=${cfg_enabled:-1}
devmon.policy.wan_device=${cfg_wan:-$TEST_WAN}
devmon.policy.total_down_kbit=${cfg_down:-0}
devmon.policy.total_up_kbit=${cfg_up:-0}
devmon.policy.interval=20
EOF
}

run_engine() {
    env DEVMON_SQM_DIR="$STATE" DEVMON_SQM_IFB="$IFB_NAME" \
        DEVMON_SQM_NET_ROOT="$NET" \
        DEVMON_UCI_CMD="$BIN/uci" DEVMON_IP_CMD="$BIN/ip" \
        DEVMON_TC_CMD="$BIN/tc" \
        sh "$ENGINE" "$1" > "$WORK/out.$1" 2> "$WORK/err.$1"
}

count_writes() {
    writes=$(grep -cE '^tc (qdisc|class|filter) (add|del|change|replace)' "$TC_LOG" 2>/dev/null)
    [ -n "$writes" ] || writes=0
    echo "$writes"
}
reset_logs() { : > "$TC_LOG"; }
state_of() {
    sed -n 's/.*"state":"\([a-z]*\)".*/\1/p' "$STATE/status.json" 2>/dev/null
}

begin "both directions off: no shaper, and the second run is a no-op"
cfg_down=0; cfg_up=0
write_config
rm -f "$STATE/sqm.applied"
: > "$FAKE_QDISC"; : > "$FAKE_LINKS"
reset_logs
run_engine apply
first_state=$(state_of)
[ "$first_state" = "active" ] || fail "first apply state was '$first_state', expected active"
grep -q 'htb 1:' "$FAKE_QDISC" \
    && fail "a shaper was installed with both rates at 0"
reset_logs
run_engine apply
steady_writes=$(count_writes)
[ "$steady_writes" -eq 0 ] \
    || fail "second apply with both rates 0 performed $steady_writes writes, expected 0"
[ "$(state_of)" = "active" ] || fail "state was not active after the steady run"
finish "zero-rate configuration settles instead of rebuilding every interval"

begin "upload off with a leftover WAN root: not a match, and cleaned up"
cfg_down=0; cfg_up=0
write_config
printf 'qdisc\t%s\thtb\t1:\troot\t-\nqdisc\t%s\tfq_codel\t110:\tparent\t1:30\n' "$TEST_WAN" "$TEST_WAN" > "$FAKE_QDISC"
printf 'class\t%s\t1:30\t400000kbit\t400000kbit\t1:\n' "$TEST_WAN" > "$FAKE_CLASSES"
# The published previous configuration owned this upload tree.
printf '1 %s 0 400000' "$TEST_WAN" > "$STATE/sqm.applied"
reset_logs
run_engine apply
grep -q "tc qdisc del dev $TEST_WAN root handle 1:" "$TC_LOG" \
    || fail "leftover WAN root qdisc was not removed"
grep -q "^qdisc	$TEST_WAN	htb	1:	root" "$FAKE_QDISC" \
    && fail "leftover WAN root qdisc survived the reconcile"
finish "a stale WAN root is detected and released"

begin "both directions on: second run performs zero writes"
cfg_down=400000; cfg_up=400000
write_config
rm -f "$STATE/sqm.applied"
: > "$FAKE_QDISC"; : > "$FAKE_LINKS"
reset_logs
run_engine apply
[ "$(state_of)" = "active" ] || fail "first apply did not reach active"
grep -q "^qdisc	$TEST_WAN	htb	1:	root" "$FAKE_QDISC" \
    || fail "upload shaper not installed on the WAN device"
grep -q "^qdisc	$IFB_NAME	htb	1:	root" "$FAKE_QDISC" \
    || fail "download shaper not installed on the ifb"
grep -q "^qdisc	$TEST_WAN	ingress" "$FAKE_QDISC" \
    || fail "WAN ingress qdisc not installed for the redirect"
reset_logs
run_engine apply
steady_writes=$(count_writes)
if [ "$steady_writes" -ne 0 ]; then
    echo "  --- unexpected writes:"
    grep -E '^tc (qdisc|class|filter) (add|del|change|replace)' "$TC_LOG" | head -8
    fail "steady state performed $steady_writes writes, expected 0"
fi
finish "two-direction steady state is write-free"

begin "an existing leaf qdisc does not turn a rebuild into an error"
cfg_down=400000; cfg_up=400000
write_config
# Force a rebuild while the leaf under the default class is still present: the
# root qdisc is replaced, so `add` for the leaf would fail with EEXIST.
printf 'qdisc	%s	htb	1:	root	-\n' "$TEST_WAN" > "$FAKE_QDISC"
printf 'qdisc	%s	htb	1:	root	-\n' "$IFB_NAME" >> "$FAKE_QDISC"
printf 'qdisc	%s	fq_codel	110:	parent	1:30\n' "$TEST_WAN" >> "$FAKE_QDISC"
printf 'qdisc	%s	fq_codel	110:	parent	1:30\n' "$IFB_NAME" >> "$FAKE_QDISC"
printf '%s\n' "$IFB_NAME" > "$FAKE_LINKS"
printf '1 %s 400000 400000' "$TEST_WAN" > "$STATE/sqm.applied"
reset_logs
run_engine apply
[ "$(state_of)" = "active" ] \
    || fail "state was '$(state_of)' instead of active after a leaf-exists rebuild"
grep -q 'qdisc add .*110:' "$TC_LOG" \
    && fail "engine used add for the leaf qdisc, which fails when it already exists"
finish "leaf attach is idempotent"

begin "a live rate change goes through the class and never re-issues the root"
cfg_down=400000; cfg_up=400000
write_config
rm -f "$STATE/sqm.applied"
: > "$FAKE_QDISC"; : > "$FAKE_LINKS"; : > "$FAKE_CLASSES"
run_engine apply
[ "$(state_of)" = "active" ] || fail "baseline apply did not reach active"

# Move to the conservative tier with the tree live. Re-issuing the root here
# is what the vendor kernel rejects, so the engine must change only the class.
cfg_down=60000; cfg_up=30000
write_config
reset_logs
run_engine apply
[ "$(state_of)" = "active" ] \
    || fail "state was '$(state_of)' instead of active after a live rate change"
grep -qE "^tc qdisc (add|change|replace) dev $IFB_NAME root" "$TC_LOG" \
    && fail "engine re-issued the live ifb root qdisc instead of changing the class"
grep -qE "^tc qdisc (add|change|replace) dev $TEST_WAN root" "$TC_LOG" \
    && fail "engine re-issued the live WAN root qdisc instead of changing the class"
grep -q "^class	$IFB_NAME	1:30	60000kbit" "$FAKE_CLASSES" \
    || fail "download class did not move to 60000kbit"
grep -q "^class	$TEST_WAN	1:30	30000kbit" "$FAKE_CLASSES" \
    || fail "upload class did not move to 30000kbit"

# The new rate is the signature from then on: no repeated rebuild.
reset_logs
run_engine apply
steady_writes=$(count_writes)
[ "$steady_writes" -eq 0 ] \
    || fail "after the rate change, steady state performed $steady_writes writes, expected 0"
finish "live rate changes apply in place and settle"

begin "status publishes only what this engine owns"
cfg_down=400000; cfg_up=400000
write_config
# status prints whatever the last apply published, so the shaper has to be
# applied first; reading a status file that was never written would test the
# fallback branch instead of the field set.
rm -f "$STATE/sqm.applied"
: > "$FAKE_QDISC"; : > "$FAKE_LINKS"
run_engine apply >/dev/null 2>&1
run_engine status >/dev/null 2>&1
# run_engine already captures stdout into $WORK/out.<subcommand>, so the status
# output is read from there rather than from a redirect of the wrapper.
cp "$WORK/out.status" "$WORK/status.out" 2>/dev/null
for borrowed in rules_total rules_active verified block_target registry_entries applied; do
    grep -q "\"$borrowed\"" "$WORK/status.out" \
        && fail "shaper status still publishes '$borrowed', which belongs elsewhere"
done
grep -q "\"lan_dev\":\"$IFB_NAME\"" "$WORK/status.out" \
    || fail "download shaper interface not reported as the ifb"
cfg_down=0; cfg_up=0
write_config
run_engine apply >/dev/null 2>&1
run_engine status >/dev/null 2>&1
cp "$WORK/out.status" "$WORK/status-off.out" 2>/dev/null
grep -q '"lan_dev":"-"' "$WORK/status-off.out" \
    || fail "download interface not reported as absent when the downlink is off"
finish "shaper status carries its own fields only"

begin "net and stats objects survive legacy stop without a marker"
rm -f "$STATE/sqm.applied" "$STATE/sqm.applied.pending"
printf 'qdisc\t%s\thtb\t1:\troot\t-\t30\n' "$TEST_WAN" > "$FAKE_QDISC"
printf 'qdisc\t%s\tingress\tffff:\tparent\tffff:fff1\n' "$TEST_WAN" >> "$FAKE_QDISC"
printf 'qdisc\t%s\thtb\t1:\troot\t-\t30\n' "$IFB_NAME" >> "$FAKE_QDISC"
printf '%s\n' "$IFB_NAME" > "$FAKE_LINKS"
printf 'filter\t%s\tffff:\t10\t800::801\tredirect\t%s\n' "$TEST_WAN" "$IFB_NAME" > "$FAKE_FILTERS"
printf 'filter\t%s\tffff:\t10\t800::802\tgact\t-\n' "$TEST_WAN" >> "$FAKE_FILTERS"
cp "$FAKE_QDISC" "$WORK/foreign.qdisc"; cp "$FAKE_FILTERS" "$WORK/foreign.filters"
reset_logs
run_engine stop || fail "unmarked net stop failed"
[ "$(count_writes)" -eq 0 ] || fail "unmarked stop wrote tc"
cmp -s "$FAKE_QDISC" "$WORK/foreign.qdisc" || fail "unmarked stop deleted net qdisc"
cmp -s "$FAKE_FILTERS" "$WORK/foreign.filters" || fail "unmarked stop deleted stats filter"
cfg_down=0; cfg_up=0; write_config
run_engine apply || fail "zero rates with foreign objects failed"
cmp -s "$FAKE_QDISC" "$WORK/foreign.qdisc" || fail "zero-rate apply deleted foreign qdisc"
finish "unmarked net and stats ownership is preserved"

begin "same-handle foreign tree is refused before writes"
cfg_down=400000; cfg_up=400000; write_config
reset_logs
run_engine apply
[ "$?" -ne 0 ] || fail "same-handle foreign tree was adopted"
[ "$(state_of)" = error ] || fail "foreign tree shown active"
[ "$(count_writes)" -eq 0 ] || fail "foreign tree refusal performed writes"
grep -q 'root-owner' "$STATE/status.json" || fail "foreign ownership reason missing"
finish "same handle alone never establishes ownership"

begin "owned cleanup retains failed marker and shared WAN counters"
: > "$FAKE_QDISC"; : > "$FAKE_CLASSES"; : > "$FAKE_LINKS"; : > "$FAKE_FILTERS"
rm -f "$STATE/sqm.applied" "$STATE/sqm.applied.pending"
run_engine apply || fail "owned baseline failed"
printf 'filter\t%s\tffff:\t10\t800::802\tgact\t-\n' "$TEST_WAN" >> "$FAKE_FILTERS"
FAKE_DELETE_FAIL_DEV="$TEST_WAN" run_engine stop
[ "$?" -ne 0 ] || fail "failed cleanup returned success"
[ -s "$STATE/sqm.applied" ] || fail "failed cleanup lost marker"
[ "$(state_of)" = error ] || fail "failed cleanup reported stopped"
FAKE_LINK_DELETE_FAIL=1 run_engine stop
[ "$?" -ne 0 ] || fail "failed IFB deletion returned success"
[ -s "$STATE/sqm.applied" ] || fail "failed IFB deletion lost marker"
run_engine stop || fail "owned cleanup retry failed"
grep -q '800::802' "$FAKE_FILTERS" || fail "cleanup removed stats at redirect priority"
grep -q 'ingress' "$FAKE_QDISC" || fail "cleanup removed shared ingress"
[ ! -s "$STATE/sqm.applied" ] || fail "successful cleanup retained marker"
finish "failed cleanup retries while shared counters survive"

begin "foreign redirect and IFB counters prevent destructive cleanup"
: > "$FAKE_QDISC"; : > "$FAKE_CLASSES"; : > "$FAKE_LINKS"; : > "$FAKE_FILTERS"
rm -f "$STATE/sqm.applied" "$STATE/sqm.applied.pending"
printf 'qdisc\t%s\tingress\tffff:\tparent\tffff:fff1\n' "$TEST_WAN" > "$FAKE_QDISC"
printf 'filter\t%s\tffff:\t10\t800::850\tredirect\tforeign-ifb\n' "$TEST_WAN" > "$FAKE_FILTERS"
reset_logs
run_engine apply
[ "$?" -ne 0 ] || fail "foreign redirect was shadowed"
[ "$(count_writes)" -eq 0 ] || fail "foreign redirect refusal wrote tc"
: > "$FAKE_FILTERS"
run_engine apply || fail "shared IFB baseline failed"
printf 'filter\t%s\t1:\t10\t800::851\tgact\t-\n' "$IFB_NAME" >> "$FAKE_FILTERS"
reset_logs
run_engine stop
[ "$?" -ne 0 ] || fail "IFB stats collision returned success"
grep -q '800::851' "$FAKE_FILTERS" || fail "cleanup deleted IFB stats"
grep -q "$IFB_NAME" "$FAKE_LINKS" || fail "cleanup deleted shared IFB"
grep -q 'ifb-shared' "$STATE/status.json" || fail "shared IFB failure reason hidden"
awk -F'\t' '$5!="800::851"' "$FAKE_FILTERS" > "$FAKE_FILTERS.n"; mv "$FAKE_FILTERS.n" "$FAKE_FILTERS"
run_engine stop || fail "shared IFB cleanup retry failed"
finish "foreign redirect and IFB stats retain their objects"

begin "old WAN is released from its marker before the new WAN starts"
: > "$FAKE_QDISC"; : > "$FAKE_CLASSES"; : > "$FAKE_LINKS"; : > "$FAKE_FILTERS"
cfg_wan="$TEST_WAN"; cfg_down=400000; cfg_up=400000; write_config
run_engine apply || fail "old WAN baseline failed"
cfg_wan=devmontestwan1; write_config
FAKE_DELETE_FAIL_DEV="$TEST_WAN" run_engine apply
[ "$?" -ne 0 ] || fail "failed old WAN cleanup was ignored"
grep -q "^1 $TEST_WAN " "$STATE/sqm.applied" || fail "old WAN marker was overwritten"
run_engine apply || fail "WAN switch retry failed"
grep -q "tc qdisc del dev $TEST_WAN root handle 1:" "$TC_LOG" || fail "old WAN root was not released"
grep -q "^1 $cfg_wan " "$STATE/sqm.applied" || fail "new WAN marker missing"
run_engine stop || fail "new WAN stop failed"
unset cfg_wan
finish "WAN changes release the recorded original interface"

begin "failed partial apply is owned and retryable"
: > "$FAKE_QDISC"; : > "$FAKE_CLASSES"; : > "$FAKE_LINKS"; : > "$FAKE_FILTERS"
write_config
FAKE_CLASS_FAIL_DEV="$IFB_NAME" run_engine apply
[ "$?" -ne 0 ] || fail "class failure returned success"
[ -s "$STATE/sqm.applied.pending" ] || fail "partial tree lost ownership"
run_engine apply || fail "partial apply retry failed"
[ ! -e "$STATE/sqm.applied.pending" ] || fail "successful retry retained pending marker"
run_engine stop || fail "partial retry cleanup failed"
run_engine apply || fail "rate failure baseline failed"
cfg_down=60000; cfg_up=30000; write_config
FAKE_CLASS_FAIL_DEV="$TEST_WAN" run_engine apply
[ "$?" -ne 0 ] || fail "second-direction class failure returned success"
cfg_down=50000; cfg_up=25000; write_config
run_engine apply || fail "changed configuration could not release previous partial rate ownership"
run_engine stop || fail "changed partial rate cleanup failed"
cfg_down=400000; cfg_up=400000; write_config
finish "partial apply is recorded before writes and retries safely"

begin "live class failures preserve both rate owners through retry and stop"
for update_dev in "$TEST_WAN" "$IFB_NAME"; do
    for update_failure in leaf readback; do
        for recovery in retry stop; do
            : > "$FAKE_QDISC"; : > "$FAKE_CLASSES"; : > "$FAKE_LINKS"; : > "$FAKE_FILTERS"
            rm -f "$STATE/sqm.applied" "$STATE/sqm.applied.pending"
            cfg_down=0; cfg_up=0
            if [ "$update_dev" = "$TEST_WAN" ]; then cfg_up=30000; else cfg_down=30000; fi
            write_config
            run_engine apply || fail "$update_dev baseline failed"
            owner_before=$(cat "$STATE/sqm.applied")
            if [ "$update_dev" = "$TEST_WAN" ]; then cfg_up=40000; else cfg_down=40000; fi
            write_config
            if [ "$update_failure" = leaf ]; then
                awk -F'\t' -v d="$update_dev" '!($2==d && $3=="fq_codel")' "$FAKE_QDISC" > "$FAKE_QDISC.n"
                mv "$FAKE_QDISC.n" "$FAKE_QDISC"
                FAKE_LEAF_FAIL_DEV="$update_dev" run_engine apply
            else
                FAKE_AFTER_CLASS_FAIL_FILE="$WORK/qdisc-fail-once" run_engine apply
            fi
            [ "$?" -ne 0 ] || fail "$update_dev $update_failure returned active"
            grep -q "40000kbit" "$FAKE_CLASSES" || fail "failure did not occur after the class update"
            [ "$(cat "$STATE/sqm.applied")" = "$owner_before" ] || fail "failed update overwrote confirmed ownership"
            [ -s "$STATE/sqm.applied.pending" ] || fail "failed update lost requested ownership"
            if [ "$recovery" = retry ]; then
                run_engine apply || fail "$update_dev $update_failure retry failed"
                reset_logs
                run_engine apply || fail "recovered apply failed"
                [ "$(count_writes)" = 0 ] || fail "recovered class update churned"
            fi
            run_engine stop || fail "$update_dev $update_failure stop failed"
            grep -q 'htb' "$FAKE_QDISC" && fail "stop left interrupted HTB"
            [ ! -s "$STATE/sqm.applied.pending" ] || fail "stop retained released ownership"
        done
    done
done
cfg_down=400000; cfg_up=400000; write_config
finish "existing WAN and IFB rate changes retain recoverable ownership"

begin "redirect cleanup retains partial nodes and non-Egress actions"
for redirect_variant in Ingress unstolen extra-match extra-action partial nou32 protocol handle; do
    : > "$FAKE_QDISC"; : > "$FAKE_CLASSES"; : > "$FAKE_LINKS"; : > "$FAKE_FILTERS"
    rm -f "$STATE/sqm.applied" "$STATE/sqm.applied.pending"
    cfg_down=60000; cfg_up=0; write_config
    run_engine apply || fail "redirect baseline failed"
    redirect_handle=800::900
    [ "$redirect_variant" != handle ] || redirect_handle=800:
    printf 'filter\t%s\tffff:\t10\t%s\tredirect\t%s\t%s\n' "$TEST_WAN" "$redirect_handle" "$IFB_NAME" "$redirect_variant" > "$FAKE_FILTERS"
    cp "$FAKE_FILTERS" "$WORK/foreign.redirect"
    reset_logs
    run_engine apply
    [ "$?" -ne 0 ] || fail "$redirect_variant was treated as active"
    [ "$(count_writes)" = 0 ] || fail "$redirect_variant was repaired by overwriting a foreign node"
    run_engine stop
    [ "$?" -ne 0 ] || fail "$redirect_variant stop reported successful release"
    cmp -s "$FAKE_FILTERS" "$WORK/foreign.redirect" || fail "$redirect_variant foreign node was deleted"
    grep -qx "$IFB_NAME" "$FAKE_LINKS" || fail "$redirect_variant foreign reference lost its IFB"
    [ -s "$STATE/sqm.applied" ] || fail "$redirect_variant lost retry evidence"
    printf 'filter\t%s\tffff:\t10\t800::900\tredirect\t%s\n' "$TEST_WAN" "$IFB_NAME" > "$FAKE_FILTERS"
    run_engine stop || fail "$redirect_variant canonical restoration could not release"
done
cfg_down=400000; cfg_up=400000; write_config
finish "only complete terminal catch-all stolen Egress nodes are removable"

begin "active requires default class rate ceil leaf and real redirect"
: > "$FAKE_QDISC"; : > "$FAKE_CLASSES"; : > "$FAKE_LINKS"; : > "$FAKE_FILTERS"
run_engine apply || fail "readback baseline failed"
cp "$FAKE_CLASSES" "$WORK/good.classes"
awk -F'\t' -v OFS='\t' -v d="$TEST_WAN" '$2==d && $3=="1:30" {$5="1kbit"} {print}' "$FAKE_CLASSES" > "$FAKE_CLASSES.n"
mv "$FAKE_CLASSES.n" "$FAKE_CLASSES"
reset_logs
run_engine apply
[ "$?" -ne 0 ] || fail "unknown changed ceil was called active"
[ "$(count_writes)" -eq 0 ] || fail "unknown changed ceil overwrote a live class"
cp "$WORK/good.classes" "$FAKE_CLASSES"
awk -F'\t' -v d="$IFB_NAME" '!($2==d && $3=="fq_codel")' "$FAKE_QDISC" > "$FAKE_QDISC.n"
mv "$FAKE_QDISC.n" "$FAKE_QDISC"
run_engine apply || fail "missing leaf not repaired"
awk -F'\t' '$6!="redirect"' "$FAKE_FILTERS" > "$FAKE_FILTERS.n"; mv "$FAKE_FILTERS.n" "$FAKE_FILTERS"
run_engine apply || fail "missing redirect not repaired"
awk -F'\t' -v OFS='\t' -v d="$TEST_WAN" '$2==d && $3=="htb" {$7="2"} {print}' "$FAKE_QDISC" > "$FAKE_QDISC.n"
mv "$FAKE_QDISC.n" "$FAKE_QDISC"
reset_logs
run_engine apply
[ "$?" -ne 0 ] || fail "wrong HTB default was called active"
[ "$(count_writes)" -eq 0 ] || fail "unknown HTB default changed live root"
finish "readback verifies the complete shaper and redirect"

begin "retired member cleanup preserves counters and retries"
: > "$FAKE_QDISC"; : > "$FAKE_CLASSES"; : > "$FAKE_LINKS"; : > "$FAKE_FILTERS"
rm -f "$STATE/sqm.applied" "$STATE/sqm.applied.pending"
member=devmontestlan0; twin=$(printf 'ifb-%s' "$member" | cut -c1-15)
: > "$NET/br-lan/brif/$member"
printf 'qdisc\t%s\tingress\tffff:\tparent\tffff:fff1\n' "$member" > "$FAKE_QDISC"
printf 'filter\t%s\tffff:\t10\t800::810\tgact\t-\n' "$member" > "$FAKE_FILTERS"
reset_logs
run_engine stop || fail "member counters stop failed"
[ "$(count_writes)" -eq 0 ] || fail "member counters triggered retired cleanup"
printf 'qdisc\t%s\thtb\t1:\troot\t-\t2\n' "$twin" >> "$FAKE_QDISC"
printf 'class\t%s\t1:1\t1000Mbit\t1000Mbit\t1:\nclass\t%s\t1:2\t1000Mbit\t1000Mbit\t1:1\n' "$twin" "$twin" >> "$FAKE_CLASSES"
printf '%s\n' "$twin" > "$FAKE_LINKS"
printf 'filter\t%s\tffff:\t10\t800::811\tredirect\t%s\n' "$member" "$twin" >> "$FAKE_FILTERS"
FAKE_DELETE_FAIL_DEV="$member" run_engine stop
[ "$?" -ne 0 ] || fail "failed retired redirect cleanup returned success"
grep -q '800::811' "$FAKE_FILTERS" || fail "failed retired cleanup lost redirect"
run_engine stop || fail "retired member retry failed"
grep -q '800::810' "$FAKE_FILTERS" || fail "retired cleanup deleted member stats"
grep -q 'ingress' "$FAKE_QDISC" || fail "retired cleanup deleted shared member ingress"
finish "retired scaffold cleanup retains foreign counters"

if [ "${DEVMON_KEEP_TEST_WORK:-0}" = 1 ]; then echo "kept test work: $WORK"; else rm -rf "$WORK"; fi
echo "----------------------------------------"
if [ "$failures" -eq 0 ]; then
    echo "sqm state tests PASSED"
    exit 0
fi
echo "$failures assertion(s) failed"
exit 1

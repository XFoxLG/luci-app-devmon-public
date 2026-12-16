#!/bin/sh
# Behavior tests for devmon-policy.sh.
#
# The engine is tested in the one mode it still has: `apply`/`loop` own the
# DEVMON_BLOCK chain and must never call tc at all, so the shaper's WAN queues
# stay untouched. The retired per-member shaping path (and its `apply-shaping`
# experiment subcommand) was removed in v0.9.0, superseded by the hardware
# queue caps in devmon-net.sh. What survives of the old design is the one-time
# migration teardown: stop still removes member qdiscs and ifb twins a
# pre-0.9.0 install could have left behind, and that cleanup is asserted below.
#
# tc, iptables, ip and uci are replaced by stateful fakes: they log every
# invocation and keep a fake kernel state that the `show`/`-S` subcommands
# render back. That makes it possible to assert on what the engine does across
# repeated cycles, in particular that an unchanged plan performs zero kernel
# writes.
#
# Two independent safeguards keep this from touching a real system:
#   1) the engine only ever calls tools through DEVMON_*_CMD overrides, which
#      are pointed at the fakes below;
#   2) the configured interfaces are deliberately non-existent dummy names, so
#      even a bypassed stub would have no real device to act on.
set -u

ROOT="$(cd "$(dirname "$0")" && pwd)"
WORK="$(mktemp -d)"
export DEVMON_SERVICE_LOCK="$WORK/service.lock"
BIN="$WORK/bin"
STATE="$WORK/state"
mkdir -p "$BIN" "$STATE"

# Interfaces that do not exist on any machine running these tests.
TEST_LAN="devmontestlan0"
TEST_WAN="devmontestwan0"

TC_LOG="$WORK/tc.log"
IPT_LOG="$WORK/ipt.log"
FAKE_QDISC="$WORK/fake.qdisc"
FAKE_CLASS="$WORK/fake.class"
FAKE_FILTER="$WORK/fake.filter"
FAKE_IPT="$WORK/fake.ipt"
# Non-empty = libipt_REJECT is missing: any -j REJECT write then fails the way
# the real kernel refuses a missing match module.
FAKE_NO_REJECT="$WORK/no-reject"
: > "$TC_LOG"; : > "$IPT_LOG"
: > "$FAKE_QDISC"; : > "$FAKE_CLASS"; : > "$FAKE_FILTER"; : > "$FAKE_IPT"
mkdir -p "$WORK/identity"

failures=0
checkpoint=0
fail() { echo "  FAIL: $1"; failures=$((failures + 1)); }
begin() { echo "=== $1 ==="; checkpoint=$failures; }
# Report the section outcome based on whether any assertion failed in it.
finish() {
    if [ "$failures" -eq "$checkpoint" ]; then
        echo "  ok: $1"
    else
        echo "  section failed: $1"
    fi
    echo
}

# ---------------------------------------------------------------- fake tc ---
# Fake kernel state is tab separated:
#   qdisc  <dev> <kind> <handle> <root|parent> <parent>
#   class  <dev> <classid>
#   filter <dev> <prio> <flowid>
cat > "$BIN/tc" <<'STUB'
#!/bin/sh
echo "tc $*" >> "${FAKE_TC_LOG:-/dev/null}"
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
        awk -F"$TAB" -v d="$dev" '$2 == d {
            if ($5 == "root") print "qdisc " $3 " " $4 " root refcnt 2"
            else print "qdisc " $3 " " $4 " parent " $6
        }' "$FAKE_QDISC"
        exit 0 ;;
    qdisc:add)
        handle=$(arg_after handle)
        if has_word root; then
            printf 'qdisc\t%s\thtb\t%s\troot\t-\n' "$dev" "$handle" >> "$FAKE_QDISC"
        else
            printf 'qdisc\t%s\tfq_codel\t%s\tparent\t%s\n' \
                "$dev" "$handle" "$(arg_after parent)" >> "$FAKE_QDISC"
        fi
        exit 0 ;;
    qdisc:del)
        [ "${FAKE_TC_DELETE_FAIL:-0}" != 1 ] || exit 2
        if has_word root; then
            # Real tc refuses to delete a root qdisc when an explicit `handle`
            # does not match the installed one. Honoring that here is what makes
            # the ownership assertions meaningful: a fake that ignores handle
            # would let a buggy engine look correct.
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
            awk -F"$TAB" -v d="$dev" '$2 != d' "$FAKE_CLASS" > "$FAKE_CLASS.n"
            mv "$FAKE_CLASS.n" "$FAKE_CLASS"
            awk -F"$TAB" -v d="$dev" '$2 != d' "$FAKE_FILTER" > "$FAKE_FILTER.n"
            mv "$FAKE_FILTER.n" "$FAKE_FILTER"
        else
            parent=$(arg_after parent)
            has_word ingress && parent=ffff:
            awk -F"$TAB" -v d="$dev" -v p="$parent" '!($2 == d && $6 == p)' "$FAKE_QDISC" > "$FAKE_QDISC.n"
            mv "$FAKE_QDISC.n" "$FAKE_QDISC"
        fi
        exit 0 ;;
    class:show)
        awk -F"$TAB" -v d="$dev" '$2 == d {
            if ($3 == "1:1") print "class htb 1:1 root rate 1000Mbit ceil 1000Mbit"
            else print "class htb " $3 " parent 1:1 leaf x: rate 40Mbit ceil 40Mbit"
        }' "$FAKE_CLASS"
        exit 0 ;;
    class:add)
        classid=$(arg_after classid)
        awk -F"$TAB" -v d="$dev" -v c="$classid" '$2 == d && $3 == c { found = 1 } END { exit(found ? 0 : 1) }' \
            "$FAKE_CLASS" && exit 0
        printf 'class\t%s\t%s\n' "$dev" "$classid" >> "$FAKE_CLASS"
        exit 0 ;;
    class:change)
        classid=$(arg_after classid)
        awk -F"$TAB" -v d="$dev" -v c="$classid" '$2 == d && $3 == c { found = 1 } END { exit(found ? 0 : 1) }' \
            "$FAKE_CLASS"
        exit $? ;;
    class:del)
        classid=$(arg_after classid)
        awk -F"$TAB" -v d="$dev" -v c="$classid" '!($2 == d && $3 == c)' "$FAKE_CLASS" > "$FAKE_CLASS.n"
        mv "$FAKE_CLASS.n" "$FAKE_CLASS"
        exit 0 ;;
    filter:show)
        # Real tc prints selectors in hex, never as the CIDR that was passed in.
        # Reproducing that is what proves the engine cannot rely on text matching.
        parent=$(arg_after parent)
        awk -F"$TAB" -v d="$dev" -v p="$parent" '$2 == d && ($5==p || ($5=="" && p=="1:")) {
            print "filter parent " p " protocol all pref " $3 " u32 chain 0 fh " ($6=="" ? "800::800" : $6)
            if($4 ~ /^ifb-/) print "  action order 1: mirred (Egress Redirect to device " $4 ")"
            else {print "  match c0a80140/ffffffff at 12"; print "  action order 1: gact action pass"}
        }' "$FAKE_FILTER"
        exit 0 ;;
    filter:add)
        printf 'filter\t%s\t%s\t%s\n' "$dev" "$(arg_after prio)" "$(arg_after flowid)" >> "$FAKE_FILTER"
        exit 0 ;;
    filter:del)
        [ "${FAKE_TC_DELETE_FAIL:-0}" != 1 ] || exit 2
        prio=$(arg_after prio)
        handle=$(arg_after handle)
        awk -F"$TAB" -v d="$dev" -v p="$prio" -v h="$handle" '!($2 == d && $3 == p && (h=="" || $6==h))' "$FAKE_FILTER" > "$FAKE_FILTER.n"
        mv "$FAKE_FILTER.n" "$FAKE_FILTER"
        exit 0 ;;
esac
exit 0
STUB

# ---------------------------------------------------------- fake iptables ---
# State: "chain <name>" / "jump <chain> <target>" /
#        "rule <chain> <src> <out> <mac> <target>"
cat > "$BIN/iptables" <<'STUB'
#!/bin/sh
echo "iptables $*" >> "${FAKE_IPT_LOG:-/dev/null}"
ARGS="$*"
arg_after() {
    want="$1"; prev=""
    for a in $ARGS; do
        [ "$prev" = "$want" ] && { printf '%s' "$a"; return; }
        prev="$a"
    done
}
TAB=$(printf '\t')
chain="$2"
src=$(arg_after -s)
target=$(arg_after -j)
out=$(arg_after -o)
mac=$(arg_after --mac-source)
if [ "$mac" = "-" ]; then mac=""; fi

chain_exists() {
    awk -F"$TAB" -v c="$1" '$1 == "chain" && $2 == c { f = 1 } END { exit(f ? 0 : 1) }' "$FAKE_IPT_STATE"
}

# fw3 always has forwarding_rule; the engine hooks its own chain into it and
# reads that hook back to decide whether the kernel still matches the plan.
# fw4 has no such chain — its rules live in nftables — and the engine must
# fall back to hooking FORWARD instead. FAKE_FW4=1 selects that world.
if [ "${FAKE_FW4:-0}" != "1" ]; then
    chain_exists "forwarding_rule" || printf 'chain\tforwarding_rule\n' >> "$FAKE_IPT_STATE"
fi
chain_exists FORWARD || printf 'chain\tFORWARD\n' >> "$FAKE_IPT_STATE"

case "$1" in
    -N) chain_exists "$chain" && exit 1
        printf 'chain\t%s\n' "$chain" >> "$FAKE_IPT_STATE"; exit 0 ;;
    -L) chain_exists "$chain" || exit 1
        echo "Chain $chain (1 references)"; exit 0 ;;
    -S) if [ -n "${FAKE_READ_FAIL:-}" ] && [ "$FAKE_READ_FAIL" = "$chain" ]; then exit 2; fi
        if [ -z "$chain" ]; then
            [ "${FAKE_READ_ALL_FAIL:-0}" != 1 ] || exit 2
            awk -F"$TAB" '$1=="chain" {print "-N " $2}' "$FAKE_IPT_STATE"
            exit 0
        fi
        chain_exists "$chain" || exit 1
        echo "-N $chain"
        # Jump entries are printed as well, because the engine reads the hook
        # back to decide whether the chain is still reachable. A stub that
        # omitted them would make the steady-state predicate unsatisfiable and
        # the zero-write assertions would pass for the wrong reason.
        awk -F"$TAB" -v c="$chain" '$1 == "jump" && $2 == c {
            print "-A " c " -j " $3
        }' "$FAKE_IPT_STATE"
        # Real iptables -S renders the full rule with the MAC in uppercase and
        # the stored target preserved; the engine's removal parsing and the
        # applied-cache comparison depend on both.
        awk -F"$TAB" -v c="$chain" '$1 == "rule" && $2 == c {
            mac_part = ($5 == "" || $5 == "-") ? "" : " -m mac --mac-source " toupper($5)
            print "-A " c " -s " $3 " -o " $4 mac_part " -j " $6 ($7=="" ? "" : " " $7)
        }' "$FAKE_IPT_STATE"
        exit 0 ;;
    -C) if [ -n "$src" ] || [ -n "$mac" ]; then
            chain_exists "$chain" || exit 1
            # Real iptables -C compares the complete rule, so a rule with the
            # same address but a different MAC must not count as a match.
            awk -F"$TAB" -v c="$chain" -v s="$src" -v m="$mac" -v o="$out" -v t="$target" \
                '$1 == "rule" && $2 == c && $3 == s && $4 == o && $6 == t && ($7=="" || $7=="--reject-with icmp-port-unreachable") && (m == "" ? $5 == "" || $5 == "-" : tolower($5) == tolower(m)) { f = 1 }
                 END { exit(f ? 0 : 1) }' \
                "$FAKE_IPT_STATE"
            exit $?
        fi
        chain_exists "$chain" || exit 1
        awk -F"$TAB" -v c="$chain" -v t="$target" '$1 == "jump" && $2 == c && $3 == t { f = 1 } END { exit(f ? 0 : 1) }' \
            "$FAKE_IPT_STATE"
        exit $? ;;
    -A|-I)
        [ "$1" != -I ] || [ "${FAKE_HOOK_FAIL:-0}" != 1 ] || exit 2
        [ -z "$mac" ] || [ "${FAKE_NO_MAC:-0}" != "1" ] || exit 2
        if [ "$target" = "REJECT" ] && [ -s "$FAKE_NO_REJECT" ]; then
            exit 2
        fi
        # Real iptables auto-creates a base chain (FORWARD on fw4) the first
        # time a rule references it; user chains still need -N, which the
        # case above enforces.
        chain_exists "$chain" || printf 'chain\t%s\n' "$chain" >> "$FAKE_IPT_STATE"
        if [ -n "$src" ]; then
            printf 'rule\t%s\t%s\t%s\t%s\t%s\n' "$chain" "$src" "$out" "${mac:-}" "$target" >> "$FAKE_IPT_STATE"
        else
            printf 'jump\t%s\t%s\n' "$chain" "$target" >> "$FAKE_IPT_STATE"
        fi
        exit 0 ;;
    -D)
        chain_exists "$chain" || exit 1
        [ "${FAKE_DELETE_FAIL:-0}" != "1" ] || exit 2
        case "${3:-}" in
            ''|*[!0-9]*) ;;
            *) awk -F"$TAB" -v c="$chain" -v want="$3" '
                $2==c && ($1=="rule" || $1=="jump") {row++; if(row==want) {removed=1; next}}
                {print}
                END {if(!removed) exit 1}
            ' "$FAKE_IPT_STATE" > "$FAKE_IPT_STATE.n" || exit 1
            mv "$FAKE_IPT_STATE.n" "$FAKE_IPT_STATE"; exit 0 ;;
        esac
        if [ -n "$src" ]; then
            awk -F"$TAB" -v c="$chain" -v s="$src" -v m="$mac" -v o="$out" -v t="$target" '
                !removed && $1=="rule" && $2==c && $3==s && $4==o &&
                tolower($5)==tolower(m) && $6==t {removed=1; next}
                {print}
            ' "$FAKE_IPT_STATE" > "$FAKE_IPT_STATE.n"
        else
            awk -F"$TAB" -v c="$chain" -v t="$target" '!($1 == "jump" && $2 == c && $3 == t)' "$FAKE_IPT_STATE" > "$FAKE_IPT_STATE.n"
        fi
        mv "$FAKE_IPT_STATE.n" "$FAKE_IPT_STATE"; exit 0 ;;
    -F) awk -F"$TAB" -v c="$chain" '!($1 == "rule" && $2 == c)' "$FAKE_IPT_STATE" > "$FAKE_IPT_STATE.n"
        mv "$FAKE_IPT_STATE.n" "$FAKE_IPT_STATE"; exit 0 ;;
    -X) awk -F"$TAB" -v c="$chain" '!($1 == "chain" && $2 == c)' "$FAKE_IPT_STATE" > "$FAKE_IPT_STATE.n"
        mv "$FAKE_IPT_STATE.n" "$FAKE_IPT_STATE"; exit 0 ;;
esac
exit 0
STUB

# --------------------------------------------------------- fake uci and ip ---
cat > "$BIN/uci" <<'STUB'
#!/bin/sh
# The engine only uses `uci -q get <key>`.
key="$3"
[ -n "$key" ] || exit 1
value=$(awk -F'=' -v k="$key" '$1 == k { sub(/^[^=]*=/, ""); print; exit }' "$FAKE_UCI_CFG")
[ -n "$value" ] || exit 1
printf '%s' "$value"
exit 0
STUB

cat > "$BIN/ip" <<'STUB'
#!/bin/sh
case "$1 $2" in
    'link show') [ -f "$FAKE_LINKS/$3" ]; exit $? ;;
    'link del')
        [ "${FAKE_LINK_DELETE_FAIL:-0}" != 1 ] || exit 2
        rm -f "$FAKE_LINKS/$3"
        awk -F'\t' -v d="$3" '$2!=d' "$FAKE_QDISC" > "$FAKE_QDISC.n"
        mv "$FAKE_QDISC.n" "$FAKE_QDISC"
        exit 0 ;;
esac
exit 0
STUB

chmod +x "$BIN/tc" "$BIN/iptables" "$BIN/uci" "$BIN/ip"

# ------------------------------------------------------------------ config ---
CFG="$WORK/uci.cfg"
# Blocking is the supported feature in this fixture. Rates belong to the retired shaping path
# and are refused by the current engine, so they get their own config to prove that.
write_block_config() {
    cat > "$CFG" <<EOF
devmon.block.enabled=${cfg_block_enabled:-1}
devmon.block.interval=20
devmon.policy.wan_device=${cfg_wan:-$TEST_WAN}
devmon.policy.lan_device=$TEST_LAN
devmon.policy.total_down_kbit=0
devmon.policy.total_up_kbit=0
devmon.@rule[0]=rule
devmon.@rule[0].enable=1
devmon.@rule[0].target=192.0.2.64/26
devmon.@rule[0].down_kbit=0
devmon.@rule[0].up_kbit=0
devmon.@rule[0].block=1
devmon.@rule[0].time_start=00:00
devmon.@rule[0].time_end=00:00
devmon.@rule[0].days=0
devmon.@rule[0].name=group-one
EOF
    if [ "${cfg_with_second_block:-0}" = "1" ]; then
        cat >> "$CFG" <<EOF
devmon.@rule[1]=rule
devmon.@rule[1].enable=1
devmon.@rule[1].target=192.0.2.200-192.0.2.203
devmon.@rule[1].down_kbit=0
devmon.@rule[1].up_kbit=0
devmon.@rule[1].block=1
devmon.@rule[1].time_start=00:00
devmon.@rule[1].time_end=00:00
devmon.@rule[1].days=0
devmon.@rule[1].name=blocked
EOF
    fi
}

write_rate_config() {
    cat > "$CFG" <<EOF
devmon.block.enabled=1
devmon.block.interval=20
devmon.policy.wan_device=$TEST_WAN
devmon.policy.lan_device=$TEST_LAN
devmon.policy.total_down_kbit=0
devmon.policy.total_up_kbit=0
devmon.@rule[0]=rule
devmon.@rule[0].enable=1
devmon.@rule[0].target=192.0.2.64/26
devmon.@rule[0].down_kbit=40000
devmon.@rule[0].up_kbit=16000
devmon.@rule[0].block=0
devmon.@rule[0].time_start=00:00
devmon.@rule[0].time_end=00:00
devmon.@rule[0].days=0
devmon.@rule[0].name=group-one
EOF
}
write_block_config

ENGINE="$ROOT/../ipk/data/usr/bin/devmon-policy.sh"
POLICY_LUA="$ROOT/../ipk/data/usr/lib/lua/devmon/policy.lua"
IDENTITY_SCRIPT="$ROOT/../ipk/data/usr/bin/devmon-identity.sh"
IDENTITY_LUA="$ROOT/../ipk/data/usr/lib/lua/devmon/identity.lua"
[ -f "$ENGINE" ] || { echo "engine not found: $ENGINE"; exit 1; }
[ -f "$POLICY_LUA" ] || { echo "planner not found: $POLICY_LUA"; exit 1; }
[ -f "$IDENTITY_SCRIPT" ] || { echo "identity script not found: $IDENTITY_SCRIPT"; exit 1; }
[ -f "$IDENTITY_LUA" ] || { echo "identity lua not found: $IDENTITY_LUA"; exit 1; }

LUA_BIN="${DEVMON_LUA_BIN:-lua}"
if ! command -v "$LUA_BIN" >/dev/null 2>&1; then
    echo "SKIP: no '$LUA_BIN' interpreter available."
    echo "These tests need Lua because the engine delegates planning to policy.lua."
    echo "Run them where Lua exists (the test runtime has lua 5.1)."
    rm -rf "$WORK"
    exit 2
fi

export FAKE_TC_LOG="$TC_LOG" FAKE_IPT_LOG="$IPT_LOG"
export FAKE_QDISC FAKE_CLASS FAKE_FILTER
export FAKE_IPT_STATE="$FAKE_IPT" FAKE_UCI_CFG="$CFG"
export FAKE_NO_REJECT
export FAKE_LINKS="$WORK/links"
mkdir -p "$FAKE_LINKS"

# Device-rule scenarios resolve through the devmon-identity.sh implementation,
# pointed at fixture leases and an isolated registry.
run_identity() {
    env DEVMON_REGISTRY_DIR="$WORK/identity" DEVMON_LEASES="$WORK/leases" \
        DEVMON_BLOCK_DIR="$STATE" DEVMON_IDENTITY_LOCK="$WORK/identity-lock" \
        DEVMON_IDENTITY_LOG="$WORK/identity.log" \
        DEVMON_IDENTITY_LUA="$IDENTITY_LUA" DEVMON_LUA_BIN="$LUA_BIN" \
        sh "$IDENTITY_SCRIPT" "$1"
}

# Fixture invocation: the blocking engine entry point.
run_engine() {
    env DEVMON_BLOCK_DIR="$STATE" \
        DEVMON_UCI_CMD="$BIN/uci" DEVMON_IP_CMD="$BIN/ip" \
        DEVMON_TC_CMD="$BIN/tc" DEVMON_IPTABLES_CMD="$BIN/iptables" \
        DEVMON_POLICY_LUA="$POLICY_LUA" DEVMON_LUA_BIN="$LUA_BIN" \
        DEVMON_IDENTITY_SCRIPT="$IDENTITY_SCRIPT" \
        DEVMON_IDENTITY_LUA="$IDENTITY_LUA" \
        DEVMON_LEASES="$WORK/leases" \
        DEVMON_REGISTRY_DIR="$WORK/identity" \
        DEVMON_IDENTITY_LOCK="$WORK/identity-lock" \
        DEVMON_IDENTITY_LOG="$WORK/identity.log" \
        sh "$ENGINE" "$1" > "$WORK/out.$1" 2> "$WORK/err.$1"
}

# Count only state-changing invocations. `grep -c` already prints 0 when there
# is no match, so adding `|| echo 0` would emit a second line and break the sum.
count_writes() {
    tc_writes=$(grep -cE '^tc (qdisc|class|filter) (add|del|change|replace)' "$TC_LOG" 2>/dev/null)
    ipt_writes=$(grep -cE '^iptables (-A|-I|-D|-N|-X|-F)' "$IPT_LOG" 2>/dev/null)
    [ -n "$tc_writes" ] || tc_writes=0
    [ -n "$ipt_writes" ] || ipt_writes=0
    echo $((tc_writes + ipt_writes))
}
count_tc_calls() {
    calls=$(grep -c '^tc ' "$TC_LOG" 2>/dev/null)
    [ -n "$calls" ] || calls=0
    echo "$calls"
}
reset_logs() { : > "$TC_LOG"; : > "$IPT_LOG"; }

begin "fixture apply installs the block chain and never calls tc"
run_engine apply
grep -q 'iptables -N DEVMON_BLOCK' "$IPT_LOG" || fail "block chain not created"
grep -q 'iptables -I forwarding_rule 1 -j DEVMON_BLOCK' "$IPT_LOG" \
    || fail "block chain not hooked into forwarding_rule"
grep -q 'iptables -A DEVMON_BLOCK -s 192.0.2.64/26 ' "$IPT_LOG" \
    || fail "block rule not installed for the group"
grep -q 'iptables -A DEVMON_BLOCK .*-j REJECT' "$IPT_LOG" \
    || fail "block rule does not REJECT"
grep -qE 'tc (qdisc|class|filter) (add|del|change|replace)' "$TC_LOG" \
    && fail "fixture apply wrote to tc; the shaper owns those queues"
tc_calls=$(count_tc_calls)
[ "$tc_calls" -eq 0 ] || fail "fixture apply called tc $tc_calls times, expected 0"
grep -q '"state":"active"' "$STATE/status.json" 2>/dev/null \
    || fail "status not active after apply"
grep -q '"blocks":1' "$STATE/status.json" 2>/dev/null \
    || fail "kernel read-back count not published"
# rules_total/rules_active and block_target are the blocking engine's own
# numbers. lan_dev belongs to the shaper and must not appear here.
grep -q '"lan_dev"' "$STATE/status.json" 2>/dev/null \
    && fail "blocking status publishes the shaper's interface field"
[ -f "$STATE/block.target" ] || fail "detected block target was not cached"
finish "block chain installed without touching tc"

begin "unchanged block plan performs zero kernel writes"
reset_logs
run_engine apply
writes_steady=$(count_writes)
if [ "$writes_steady" -ne 0 ]; then
    echo "  --- unexpected writes:"
    grep -E '^iptables (-A|-I|-D|-N|-X|-F)' "$IPT_LOG" | head -8
    grep -E '^tc (qdisc|class|filter) (add|del|change|replace)' "$TC_LOG" | head -8
    fail "steady state performed $writes_steady kernel writes, expected 0"
fi
grep -q '"state":"active"' "$STATE/status.json" 2>/dev/null \
    || fail "status not active in steady state"
finish "steady state performed zero kernel writes"

begin "duplicate block sources keep provenance and one kernel selector"
sed '/^# ---* main ---/,$d' "$ENGINE" > "$WORK/policy-source-functions.sh"
cat > "$WORK/policy-source-retry.sh" <<'EOF'
#!/bin/sh
. "$DEVMON_TEST_POLICY_FUNCTIONS"
compute_plan() {
    printf 'S\t2\t2\nB\t0\t198.51.100.64/26\t-\nB\t1\t198.51.100.64/26\t-\n' > "$PLAN_FILE"
}
apply_blocks || exit 1
apply_errors=""; apply_error_count=0
apply_blocks || exit 1
[ "$(count_plan_lines B)" = 1 ] || exit 1
[ "$(awk -F '\t' '$1=="block" {n++} END {print n+0}' "$APPLIED_FILE")" = 2 ] || exit 1
EOF
reset_logs
env DEVMON_TEST_POLICY_FUNCTIONS="$WORK/policy-source-functions.sh" DEVMON_BLOCK_DIR="$STATE" \
    DEVMON_UCI_CMD="$BIN/uci" DEVMON_IP_CMD="$BIN/ip" DEVMON_TC_CMD="$BIN/tc" \
    DEVMON_IPTABLES_CMD="$BIN/iptables" sh "$WORK/policy-source-retry.sh" \
    || fail "duplicate source plan failed or dropped provenance"
[ "$(count_writes)" -eq 0 ] || fail "duplicate source plan duplicated the kernel selector"
grep -q '"rule":0' "$STATE/status.json" || fail "first block source missing"
grep -q '"rule":1' "$STATE/status.json" || fail "second block source missing"
run_engine apply || fail "normal source plan recovery failed"
finish "one selector retains every originating rule index"

begin "same-count legacy block drift repairs the complete selector"
for drift in address exit target; do
    awk -F'\t' -v OFS='\t' -v drift="$drift" '
        $1=="rule" && $2=="DEVMON_BLOCK" {
            if(drift=="address") $3="192.0.2.99/32"
            if(drift=="exit") $4="devmontestother0"
            if(drift=="target") $6="ACCEPT"
        } {print}
    ' "$FAKE_IPT" > "$FAKE_IPT.n"
    mv "$FAKE_IPT.n" "$FAKE_IPT"
    reset_logs
    run_engine apply
    [ "$(count_writes)" -eq 2 ] || fail "$drift should replace only the stale selector"
    reset_logs
    run_engine apply
    [ "$(count_writes)" -eq 0 ] || fail "$drift repair did not settle"
done
finish "legacy readback checks the rule itself, not only its count"

begin "additional selectors are observed and cannot satisfy the complete block plan"
for extra in '-d 203.0.113.8/32' '-p tcp --dport 443' '! -s 192.0.2.1/32' '-m comment --comment "quote\\path"'; do
    FAKE_EXTRA_SELECTOR="$extra" awk -F'\t' -v OFS='\t' '$1=="rule" && $2=="DEVMON_BLOCK" {$7=ENVIRON["FAKE_EXTRA_SELECTOR"]} {print}' "$FAKE_IPT" > "$FAKE_IPT.n"
    mv "$FAKE_IPT.n" "$FAKE_IPT"
    reset_logs
    FAKE_DELETE_FAIL=1 run_engine apply
    [ "$?" -ne 0 ] || fail "extra selector deletion failure returned success"
    grep -q '"full_scope":false' "$STATE/status.json" || fail "extra selector was called a complete block"
    grep -q '"extra_matches":"' "$STATE/status.json" || fail "extra selector evidence missing"
    [ "$(count_writes)" -gt 0 ] || fail "extra selector was accepted as steady state"
    if [ "$extra" = '-d 203.0.113.8/32' ]; then
        grep -q '"extra_matches":"-d 203.0.113.8/32"' "$STATE/status.json" || fail "destination evidence was dropped"
    fi
    if [ "$extra" = '-m comment --comment "quote\\path"' ]; then
        grep -Fq '\"quote\\\\path\"' "$STATE/status.json" || fail "quoted extra match was not JSON escaped"
    fi
    run_engine apply || fail "extra selector retry failed"
    grep -q '"full_scope":false' "$STATE/status.json" && fail "extra selector remained after repair"
    reset_logs
    run_engine apply || fail "repaired complete block failed"
    [ "$(count_writes)" -eq 0 ] || fail "repaired block did not settle"
done
awk -F'\t' -v OFS='\t' '$1=="rule" && $2=="DEVMON_BLOCK" {$7="--reject-with icmp-port-unreachable"} {print}' "$FAKE_IPT" > "$FAKE_IPT.n"
mv "$FAKE_IPT.n" "$FAKE_IPT"
reset_logs
run_engine apply || fail "normal REJECT rendering was rejected"
[ "$(count_writes)" -eq 0 ] || fail "normal REJECT rendering rewrote the rule"
grep -q '"full_scope":true,"extra_matches":""' "$STATE/status.json" || fail "REJECT rendering not canonical"
finish "canonical block matching includes every actual selector"

begin "failed prune keeps observed residual selectors visible until retry"
cfg_with_second_block=1
write_block_config
run_engine apply
cfg_with_second_block=0
write_block_config
FAKE_DELETE_FAIL=1 run_engine apply
[ "$?" -ne 0 ] || fail "failed prune returned success"
grep -q '"detail":"192.0.2.200/30"' "$STATE/status.json" \
    || fail "residual block disappeared from observed status"
grep -q '"block_hook_copies":1' "$STATE/status.json" || fail "residual lost runtime hook count"
grep -q '"block_readback_error":false' "$STATE/status.json" || fail "successful residual readback marked unknown"
grep -q 'block-delete' "$STATE/status.json" || fail "failed prune lost error"
run_engine apply || fail "prune retry failed"
grep -q '"detail":"192.0.2.200/30"' "$STATE/status.json" && fail "retry left residual observed block"
grep -q '"errors":\[\]' "$STATE/status.json" || fail "successful retry retained errors"
finish "observed residual clears after successful retry"

begin "hookless, wrong output and failed readback are explicit"
awk -F'\t' '$1!="jump"' "$FAKE_IPT" > "$FAKE_IPT.n"; mv "$FAKE_IPT.n" "$FAKE_IPT"
FAKE_HOOK_FAIL=1 run_engine apply
grep -q '"block_hook_copies":0' "$STATE/status.json" || fail "hookless rule reported reachable"
grep -q '"detail":"192.0.2.64/26"' "$STATE/status.json" || fail "hookless rule missing observed selector"
run_engine apply
awk -F'\t' -v OFS='\t' '$1=="rule" {$4="devmontestother0"} {print}' "$FAKE_IPT" > "$FAKE_IPT.n"
mv "$FAKE_IPT.n" "$FAKE_IPT"
FAKE_DELETE_FAIL=1 run_engine apply
grep -q '"wan_dev":"devmontestother0"' "$STATE/status.json" || fail "observed output was replaced by configured WAN"
run_engine apply
FAKE_READ_FAIL=DEVMON_BLOCK run_engine apply
[ "$?" -ne 0 ] || fail "failed chain read returned success"
grep -q '"block_readback_error":true' "$STATE/status.json" || fail "failed chain read became known empty"
FAKE_READ_FAIL=forwarding_rule run_engine apply
grep -q '"block_readback_error":true' "$STATE/status.json" || fail "failed hook read became fw4 absence"
run_engine apply || fail "readback recovery failed"
finish "runtime selectors and unknown readback remain distinguishable"

begin "losing the chain triggers a rebuild"
# Simulate an fw3 reload or a manual flush wiping our objects.
: > "$FAKE_IPT"
reset_logs
run_engine apply
writes_drift=$(count_writes)
[ "$writes_drift" -gt 0 ] || fail "drift did not trigger a rebuild"
grep -q 'iptables -A DEVMON_BLOCK -s 192.0.2.64/26 ' "$IPT_LOG" \
    || fail "rebuild did not recreate the block rule"
finish "drift triggered a rebuild ($writes_drift writes)"

begin "a disabled block switch releases the chain"
cfg_block_enabled=0
write_block_config
reset_logs
run_engine apply
grep -q '"state":"disabled"' "$STATE/status.json" 2>/dev/null \
    || fail "status not disabled when blocking is off"
grep -q 'iptables -X DEVMON_BLOCK' "$IPT_LOG" || fail "block chain not deleted"
grep -qE 'tc (qdisc|class|filter) (add|change|replace)' "$TC_LOG" \
    && fail "disabling blocking wrote to tc"
cfg_block_enabled=1
write_block_config
finish "disabled switch reported and cleaned up"

begin "a rate rule is refused instead of silently saved"
write_rate_config
: > "$FAKE_IPT"
rm -f "$STATE/plan.applied.tsv"
reset_logs
run_engine apply
grep -q 'rate-not-enforced' "$STATE/status.json" 2>/dev/null \
    || fail "rate rule not reported as unenforced"
grep -q 'iptables -A DEVMON_BLOCK' "$IPT_LOG" \
    && fail "a refused rate rule still installed a block"
grep -qE 'tc class add' "$TC_LOG" \
    && fail "fixture installed a shaping class"
write_block_config
finish "rate rule refused with a readable reason"

write_device_config() {
    cat > "$CFG" <<EOF
devmon.block.enabled=1
devmon.block.interval=20
devmon.policy.wan_device=$TEST_WAN
devmon.policy.lan_device=$TEST_LAN
devmon.policy.total_down_kbit=0
devmon.policy.total_up_kbit=0
devmon.@rule[0]=rule
devmon.@rule[0].enable=1
devmon.@rule[0].device_id=hostname:syntheticdevice-0
devmon.@rule[0].down_kbit=0
devmon.@rule[0].up_kbit=0
devmon.@rule[0].block=1
devmon.@rule[0].time_start=00:00
devmon.@rule[0].time_end=00:00
devmon.@rule[0].days=0
devmon.@rule[0].name=device-block
EOF
}

begin "a device rule follows a MAC and IP rotation"
# The lease fixture mirrors a synthetic rotation on the test runtime:
# same hostname, MAC and IP both changed.
printf '1758000000 02:00:00:10:00:04 192.0.2.75 syntheticdevice-0 02:00:00:10:00:04\n' > "$WORK/leases"
run_identity sync
write_device_config
: > "$FAKE_IPT"
rm -f "$STATE/plan.applied.tsv"
reset_logs
run_engine apply
grep -q 'iptables -A DEVMON_BLOCK -s 192.0.2.75/32 ' "$IPT_LOG" \
    || fail "device rule did not resolve to the lease address"
grep -q '02:00:00:10:00:04' "$IPT_LOG" \
    || fail "device rule did not pair the MAC with the address"
# Rotation with the hook active: the hook re-syncs the registry, the engine
# re-resolves on the next cycle and moves the rule.
printf '1758000900 02:00:00:10:00:06 192.0.2.66 syntheticdevice-0 02:00:00:10:00:06\n' > "$WORK/leases"
run_identity sync
reset_logs
run_engine apply
grep -q 'iptables -A DEVMON_BLOCK -s 192.0.2.66/32 ' "$IPT_LOG" \
    || fail "rule did not follow the new address after rotation"
grep -q '02:00:00:10:00:06' "$IPT_LOG" \
    || fail "rule did not follow the new MAC after rotation"
grep -qE '^iptables -D DEVMON_BLOCK [0-9]+$' "$IPT_LOG" \
    || fail "old address rule not removed after rotation"
# A third cycle after the rotation is steady: no writes.
reset_logs
run_engine apply
steady_rotation=$(count_writes)
[ "$steady_rotation" -eq 0 ] \
    || fail "cycle after rotation performed $steady_rotation writes, expected 0"
finish "device rule followed the rotation and then settled"

begin "a stale registry does not pin the rule to the old address"
# The hook never re-synced after the rotation: the registry still holds the
# pre-rotation address while the lease file has the new one. Resolution is
# lease-first, so the rule must follow the lease, not the stale registry.
printf '1758000000 02:00:00:10:00:04 192.0.2.75 syntheticdevice-0 02:00:00:10:00:04\n' > "$WORK/identity/registry.tsv"
printf '1758000900 02:00:00:10:00:06 192.0.2.66 syntheticdevice-0 02:00:00:10:00:06\n' > "$WORK/leases"
: > "$FAKE_IPT"
rm -f "$STATE/plan.applied.tsv"
reset_logs
run_engine apply
grep -q 'iptables -A DEVMON_BLOCK -s 192.0.2.66/32 ' "$IPT_LOG" \
    || fail "stale registry pinned the rule to the old address"
grep -q 'iptables -A DEVMON_BLOCK -s 192.0.2.75/32 ' "$IPT_LOG" \
    && fail "enforced the stale registry address"
finish "lease-first resolution beat the stale registry"

begin "no dhcp hook at all still lets the rule bind"
# Registry removed entirely: the hook never ran. The identity script is still
# present and resolve reads the lease file directly, so enforcement works.
rm -f "$WORK/identity/registry.tsv"
: > "$FAKE_IPT"
rm -f "$STATE/plan.applied.tsv"
reset_logs
run_engine apply
grep -q 'iptables -A DEVMON_BLOCK -s 192.0.2.66/32 ' "$IPT_LOG" \
    || fail "empty registry blocked enforcement; leases were not consulted"
grep -q 'no-identity-script' "$STATE/status.json" 2>/dev/null \
    && fail "identity script present but reported as missing"
finish "hook-missing did not block enforcement"

begin "REJECT unavailable falls back to DROP and is published"
write_block_config
: > "$FAKE_IPT"
# The target is cached between cycles so a steady state stays write-free; the
# cache is dropped here to simulate a fresh probe on a kernel without
# libipt_REJECT.
rm -f "$STATE/plan.applied.tsv" "$STATE/block.target" "$WORK/identity/registry.tsv"
printf 'x' > "$FAKE_NO_REJECT"
reset_logs
run_engine apply
grep -q 'iptables -A DEVMON_BLOCK .*-j DROP' "$IPT_LOG" \
    || fail "block rule did not fall back to DROP when REJECT is unavailable"
grep -q 'iptables -A DEVMON_BLOCK .*-j REJECT' "$IPT_LOG" \
    && fail "engine still tried REJECT after the probe failed"
grep -q '"block_target":"DROP"' "$STATE/status.json" 2>/dev/null \
    || fail "DROP fallback not published in status"
rm -f "$FAKE_NO_REJECT"
finish "DROP fallback applied and published"

begin "legacy block failures report error and retry in the same loop"
cat > "$CFG" <<EOF
devmon.block.enabled=1
devmon.policy.wan_device=$TEST_WAN
devmon.@rule[0]=rule
devmon.@rule[0].enable=1
devmon.@rule[0].device_id=hostname:syntheticdevice-0
devmon.@rule[0].block=1
EOF
: > "$FAKE_IPT"
rm -f "$STATE/plan.applied.tsv"
FAKE_NO_MAC=1 run_engine apply
grep -q '"state":"error"' "$STATE/status.json" || fail "MAC install failure was shown active"
grep -q 'block-mac-unavailable' "$STATE/status.json" || fail "MAC install failure was hidden"
# Run two reconciles inside one shell, with the first apply forced to fail.
sed '/^# ---* main ---/,$d' "$ENGINE" > "$WORK/policy-functions.sh"
cat > "$WORK/policy-retry.sh" <<EOF
#!/bin/sh
. "$WORK/policy-functions.sh"
FAKE_NO_MAC=1; export FAKE_NO_MAC
apply_blocks
unset FAKE_NO_MAC
apply_errors=""; apply_error_count=0
apply_blocks
EOF
env DEVMON_BLOCK_DIR="$STATE" DEVMON_UCI_CMD="$BIN/uci" DEVMON_IP_CMD="$BIN/ip" \
    DEVMON_TC_CMD="$BIN/tc" DEVMON_IPTABLES_CMD="$BIN/iptables" \
    DEVMON_POLICY_LUA="$POLICY_LUA" DEVMON_LUA_BIN="$LUA_BIN" \
    DEVMON_IDENTITY_SCRIPT="$IDENTITY_SCRIPT" DEVMON_IDENTITY_LUA="$IDENTITY_LUA" \
    DEVMON_LEASES="$WORK/leases" DEVMON_REGISTRY_DIR="$WORK/identity" \
    DEVMON_IDENTITY_LOCK="$WORK/identity-lock" DEVMON_IDENTITY_LOG="$WORK/identity.log" \
    sh "$WORK/policy-retry.sh"
grep -q '"state":"active"' "$STATE/status.json" || fail "successful retry did not clear failure state"
[ -s "$STATE/plan.applied.tsv" ] || fail "successful retry was not remembered"
FAKE_DELETE_FAIL=1 run_engine stop
grep -q '"state":"error"' "$STATE/status.json" || fail "failed stop was shown stopped"
grep -q 'block-hook-delete' "$STATE/status.json" || fail "failed stop lost its reason"
run_engine stop
finish "failed installs/removals are visible and a healthy retry clears the failure"

begin "stop removes our chain and never touches the WAN device"
write_block_config
: > "$FAKE_IPT"
rm -f "$STATE/plan.applied.tsv"
reset_logs
run_engine apply
reset_logs
run_engine stop
grep -q 'iptables -X DEVMON_BLOCK' "$IPT_LOG" || fail "stop did not delete the block chain"
grep -q 'iptables -D forwarding_rule -j DEVMON_BLOCK' "$IPT_LOG" \
    || fail "stop did not remove the jump"
grep -qE "tc (qdisc|filter) (add|del|change|replace) dev $TEST_WAN" "$TC_LOG" \
    && fail "stop touched the WAN device's tc objects"
grep -q '"state":"stopped"' "$STATE/status.json" 2>/dev/null \
    || fail "status not stopped after teardown"
finish "stop scoped to the block chain"

begin "stop preserves shared ingress without a retired twin"
printf 'qdisc\t%s\tingress\tffff:\tparent\tffff:\n' "$TEST_LAN" > "$FAKE_QDISC"
printf 'filter\t%s\t10\tgact\tffff:\t800::901\n' "$TEST_LAN" > "$FAKE_FILTER"
cp "$FAKE_QDISC" "$WORK/shared.qdisc"
cp "$FAKE_FILTER" "$WORK/shared.filter"
reset_logs
run_engine stop || fail "shared ingress stop failed"
cmp -s "$FAKE_QDISC" "$WORK/shared.qdisc" || fail "stop deleted stats ingress"
cmp -s "$FAKE_FILTER" "$WORK/shared.filter" || fail "stop deleted stats gact counter"
[ "$(count_writes)" -eq 0 ] || fail "shared ingress stop performed writes"
finish "shared counters survive legacy stop"

begin "retired twin cleanup uses exact redirect and retains failed ownership"
twin="ifb-$TEST_LAN"
twin=$(printf '%s' "$twin" | cut -c1-15)
printf 'qdisc\t%s\thtb\t1:\troot\t-\n' "$twin" >> "$FAKE_QDISC"
printf 'class\t%s\t1:1\nclass\t%s\t1:2\n' "$twin" "$twin" >> "$FAKE_CLASS"
printf 'filter\t%s\t10\t%s\tffff:\t800::902\n' "$TEST_LAN" "$twin" >> "$FAKE_FILTER"
: > "$FAKE_LINKS/$twin"
FAKE_TC_DELETE_FAIL=1 run_engine stop
[ "$?" -ne 0 ] || fail "failed retired delete returned success"
grep -q '"state":"error"' "$STATE/status.json" || fail "failed retired cleanup reported stopped"
grep -q '800::902' "$FAKE_FILTER" || fail "failed redirect lost ownership"
FAKE_LINK_DELETE_FAIL=1 run_engine stop
[ "$?" -ne 0 ] || fail "failed twin delete returned success"
grep -q "$twin" "$FAKE_QDISC" || fail "failed link delete lost root ownership"
run_engine stop || fail "retired cleanup retry failed"
[ ! -e "$FAKE_LINKS/$twin" ] || fail "retired twin survived retry"
grep -q '800::901' "$FAKE_FILTER" || fail "retired cleanup removed shared stats handle"
cmp -s "$FAKE_QDISC" "$WORK/shared.qdisc" || fail "retired cleanup removed shared ingress"
finish "retired redirect released while shared counters survived"

begin "retired member scaffold is removed but unknown HTB ownership is kept"
printf 'qdisc\t%s\thtb\t1:\troot\t-\n' "$TEST_LAN" >> "$FAKE_QDISC"
run_engine stop
[ "$?" -ne 0 ] || fail "unidentified HTB root reported successful cleanup"
grep -q 'legacy-root-owner' "$STATE/status.json" || fail "unknown legacy ownership was hidden"
grep -q 'htb' "$FAKE_QDISC" || fail "unknown HTB root was deleted"
printf 'class\t%s\t1:1\nclass\t%s\t1:2\n' "$TEST_LAN" "$TEST_LAN" >> "$FAKE_CLASS"
FAKE_TC_DELETE_FAIL=1 run_engine stop
[ "$?" -ne 0 ] || fail "failed owned member root delete returned success"
grep -q 'htb' "$FAKE_QDISC" || fail "failed root delete discarded ownership"
run_engine stop || fail "owned member root retry failed"
grep -q 'htb' "$FAKE_QDISC" && fail "owned member root survived cleanup"
finish "published scaffold and unknown root ownership remain distinct"

# ---------------------------------------------------------------- fw4 mode ---
# fw4 ships xtables-nft as the `iptables` command: the rule syntax is
# unchanged, but there is no forwarding_rule chain. The hook must fall back to
# FORWARD, and install, steady-state read-back and teardown must all agree on
# that chain — a read-back that looked at the other chain would see zero copies
# and reinstall the hook every cycle, which is the churn class of bug this
# engine is built to avoid.
export FAKE_FW4=1
begin "fw4: the block hook falls back to FORWARD when forwarding_rule is absent"
write_block_config
: > "$FAKE_IPT"
rm -f "$STATE/plan.applied.tsv" "$STATE/block.target" "$WORK/identity/registry.tsv"
reset_logs
run_engine apply
grep -q 'iptables -S forwarding_rule' "$IPT_LOG" \
    || fail "engine did not probe for the fw3 hook chain"
grep -q 'iptables -I FORWARD 1 -j DEVMON_BLOCK' "$IPT_LOG" \
    || fail "block chain not hooked into FORWARD"
grep -q 'iptables -I forwarding_rule' "$IPT_LOG" \
    && fail "engine still hooked forwarding_rule, which does not exist on fw4"
grep -q 'iptables -A DEVMON_BLOCK -s 192.0.2.64/26 ' "$IPT_LOG" \
    || fail "block rule not installed on fw4"
grep -q '"state":"active"' "$STATE/status.json" 2>/dev/null \
    || fail "status not active after fw4 apply"
finish "fw4 hook installed on FORWARD"

begin "fw4: unchanged plan performs zero kernel writes"
reset_logs
run_engine apply
writes_fw4_steady=$(count_writes)
if [ "$writes_fw4_steady" -ne 0 ]; then
    echo "  --- unexpected writes:"
    grep -E '^iptables (-A|-I|-D|-N|-X|-F)' "$IPT_LOG" | head -8
    fail "fw4 steady state performed $writes_fw4_steady kernel writes, expected 0"
fi
grep -q '"state":"active"' "$STATE/status.json" 2>/dev/null \
    || fail "status not active in fw4 steady state"
finish "fw4 steady state performed zero kernel writes"

begin "fw4: stop removes the FORWARD hook and the chain"
reset_logs
run_engine stop
grep -q 'iptables -D FORWARD -j DEVMON_BLOCK' "$IPT_LOG" \
    || fail "stop did not remove the FORWARD hook"
grep -q 'iptables -X DEVMON_BLOCK' "$IPT_LOG" \
    || fail "stop did not delete the block chain"
grep -q '"state":"stopped"' "$STATE/status.json" 2>/dev/null \
    || fail "status not stopped after fw4 teardown"
finish "fw4 teardown scoped to the block chain"
unset FAKE_FW4

begin "empty legacy rules settle without repeated target probing"
write_block_config
sed '/devmon\.@rule\[/d' "$CFG" > "$CFG.n"
mv "$CFG.n" "$CFG"
run_engine apply
reset_logs
run_engine apply
[ "$(count_writes)" -eq 0 ] || fail "empty legacy plan kept probing or rewriting"
grep -q '"state":"idle"' "$STATE/status.json" || fail "empty legacy plan was not idle"
finish "no active block is a stable zero-write state"

begin "the retired shaping subcommand is gone from the CLI"
reset_logs
run_engine apply-shaping
rc=$?
[ "$rc" -ne 0 ] || fail "apply-shaping must not be a recognized subcommand any more"
grep -qE 'tc (qdisc|class|filter) (add|change|replace)' "$TC_LOG" \
    && fail "an unknown subcommand must not write to tc"
finish "retired subcommand is rejected without touching the kernel"

begin "plan subcommand refuses rates under the legacy engine"
write_rate_config
reset_logs
run_engine plan
plan_writes=$(count_writes)
[ "$plan_writes" -eq 0 ] || fail "plan subcommand performed $plan_writes kernel writes"
grep -q 'rate-not-enforced' "$WORK/out.plan" \
    || fail "plan subcommand did not refuse the rate rule"
write_block_config
finish "plan subcommand touched nothing"

rm -rf "$WORK"
echo "----------------------------------------"
if [ "$failures" -eq 0 ]; then
    echo "policy behavior tests PASSED"
    exit 0
fi
echo "$failures assertion(s) failed"
exit 1

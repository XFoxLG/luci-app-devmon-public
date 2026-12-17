#!/bin/sh
# Behaviour tests for devmon-net.sh, the v0.9.0 unified engine.
#
# What is asserted here, and why each one is worth a test rather than a comment:
#
#   * engine=legacy refuses to apply. Two writers on one chain means whichever
#     reconciles second deletes the other's rules, so the gate is load-bearing.
#   * block enabled with zero active rules settles. An earlier draft demanded a
#     hook while zero rules were active, which the apply path removes, so the
#     predicate could never be satisfied and the loop rewrote the kernel every
#     interval. That is the churn class this whole engine is built to avoid.
#   * the QDMA write line keeps the live scheduler. A first draft wrote the qid
#     into the scheduler field, which silently re-programs which scheduler
#     feeds the queue: a malformed line the driver accepts and acts on.
#   * the queue pool excludes qid 0 and the PPPQ port queues 1-5. qid 0 belongs
#     to every unmarked packet on the box, so marking a device into it would cap
#     traffic this plugin does not own.
#   * steady state performs zero kernel writes, in every combination of the two
#     switches.
#   * stop releases everything this engine owns and restores the queues.
#   * the established-flow kill writes exactly the matching HNAT entries.
#   * fw4 (no forwarding_rule) hooks FORWARD instead.
#
# uci, ip, tc, iptables and the HNAT debugfs tree are all fakes: they log every
# invocation and keep state the `show`/`-S` subcommands render back. The
# configured interface names do not exist on any machine, so even a bypassed
# stub has nothing real to act on.
set -u

ROOT="$(cd "$(dirname "$0")" && pwd)"
WORK="$(mktemp -d)"
export DEVMON_SERVICE_LOCK="$WORK/service.lock"
BIN="$WORK/bin"
STATE="$WORK/state"
HNAT="$WORK/hnat"
REAL_AWK="$(command -v awk)"
mkdir -p "$BIN" "$STATE" "$HNAT"

TEST_WAN="devmontestwan0"
TEST_IFB="devmontestifb0"

IPT_LOG="$WORK/iptables.log"
TC_LOG="$WORK/tc.log"
FAKE_IPT="$WORK/fake.ipt"
FAKE_QDISC="$WORK/fake.qdisc"
FAKE_LINKS="$WORK/fake.links"
FAKE_CLASSES="$WORK/fake.classes"
FAKE_FILTER="$WORK/fake.filter"
FAKE_DATE_EPOCH="$WORK/date.epoch"
FAKE_AQM_STATS="$WORK/aqm.stats"
FAKE_TC_CLASS_READBACK="$WORK/class.readback"
FAKE_NET_DEV="$WORK/net.dev"
FAKE_MEMINFO_FILE="$WORK/meminfo"
FAKE_MONO_FILE="$WORK/mono.counter"
FAKE_MONO_MODE="$WORK/mono.mode"
FAST_RTT_STUB="$WORK/fast-rtt.stub"
FAST_RTT_CALLS="$WORK/fast-rtt.calls"
FAST_RTT_OUTPUT="$WORK/fast-rtt.output"
FAST_RTT_LOG="$WORK/fast-rtt.log"
SLEEP_LOG="$WORK/sleep.log"
DATE_LOG="$WORK/date.log"
AUTORATE_STUB="$WORK/autorate.stub"
AUTORATE_CALLS="$WORK/autorate.calls"
JSON_AWK_LOG="$WORK/json-awk.log"
: > "$IPT_LOG"; : > "$TC_LOG"; : > "$FAKE_IPT"; : > "$FAKE_QDISC"
: > "$FAKE_LINKS"; : > "$FAKE_CLASSES"; : > "$FAKE_FILTER"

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

# ------------------------------------------------------------ fake HNAT ---- #
# One file per queue, in the dump format the driver's read handler prints. The
# engine rebuilds its 7-field write line from these, so the fixture is what
# defines "the live scheduler" the regression is about.
write_queue() { # write_queue <qid> <scheduler> <min_en> <min_kbit> <max_en> <max_kbit> <weight> <resv>
    cat > "$HNAT/qdma_txq$1" <<EOF
scheduler: $2
min $3 $4
max $5 $6 $7
hw resv: $8
EOF
}

reset_queues() {
    qid=0
    while [ "$qid" -le 15 ]; do
        if [ "$qid" -le 5 ]; then
            # PPPQ port queues: resv is not free (reads 4 on the real box).
            write_queue "$qid" 0 0 0 0 0 0 4
        else
            write_queue "$qid" 0 0 0 0 0 0 0
        fi
        qid=$((qid + 1))
    done
    : > "$HNAT/hnat_entry"
    printf '0\n' > "$HNAT/qos_toggle"
}

reset_queues

# --------------------------------------------------------------- fake uci --- #
cat > "$BIN/uci" <<'STUB'
#!/bin/sh
# The engine asks in two shapes: `uci -q get devmon.<path>` for options and
# `uci -q get devmon.@rule[N]` (no option) to test whether a rule section
# exists. Both are answered from a flat key=value fixture.
key="$3"
[ -n "$key" ] || exit 1
value=$(awk -F'=' -v k="$key" '$1 == k { sub(/^[^=]*=/, ""); print; exit }' "$FAKE_UCI_CFG")
if [ -z "$value" ]; then
    # Existence probe for a rule section.
    case "$key" in
        devmon.@rule\[*\])
            grep -Fqx "$key=rule" "$FAKE_UCI_CFG" && exit 0
            exit 1 ;;
    esac
    exit 1
fi
printf '%s' "$value"
exit 0
STUB

# ---------------------------------------------------------------- fake ip --- #
cat > "$BIN/ip" <<'STUB'
#!/bin/sh
echo "ip $*" >> "${FAKE_IP_LOG:-/dev/null}"
case "$1 $2" in
    "-4 route")
        case "$*" in
            *"show default"*) printf 'default via 192.0.2.1 dev %s\n' "$FAKE_WAN" ;;
        esac
        exit 0 ;;
    "link show")
        grep -qx "$3" "$FAKE_LINKS" || exit 1
        printf '%s: <BROADCAST> mtu 1500\n' "$3"
        exit 0 ;;
    "link add")
        printf '%s\n' "$3" >> "$FAKE_LINKS"
        exit 0 ;;
    "link del")
        target="$3"
        [ "$target" = "dev" ] && target="$4"
        [ "${FAKE_IP_DELETE_FAIL:-0}" != "1" ] || exit 2
        [ "${FAKE_IP_DELETE_IGNORE:-0}" != "1" ] || exit 0
        grep -vx "$target" "$FAKE_LINKS" > "$FAKE_LINKS.n" 2>/dev/null
        mv "$FAKE_LINKS.n" "$FAKE_LINKS"
        awk -F'\t' -v d="$target" '$2 != d' "$FAKE_QDISC" > "$FAKE_QDISC.n"
        mv "$FAKE_QDISC.n" "$FAKE_QDISC"
        awk -F'\t' -v d="$target" '$2 != d' "$FAKE_CLASSES" > "$FAKE_CLASSES.n"
        mv "$FAKE_CLASSES.n" "$FAKE_CLASSES"
        exit 0 ;;
    "link set")
        exit 0 ;;
esac
exit 0
STUB

# ---------------------------------------------------------------- fake tc --- #
# Enough of a kernel to answer the shaper's questions: one root qdisc per
# device, one child qdisc per parent, and an ingress qdisc. Writes are logged.
cat > "$BIN/tc" <<'STUB'
#!/bin/sh
echo "tc $*" >> "${FAKE_TC_LOG:-/dev/null}"
object="$1"; action="$2"
if [ "$1" = "-s" ]; then object="$2"; action="$3"; fi
ARGS="$*"
TAB=$(printf '\t')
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
if [ "$action" = del ]; then
    [ "${FAKE_TC_DELETE_FAIL:-}" != "$object:$dev" ] || exit 2
    [ "${FAKE_TC_DELETE_IGNORE:-}" != "$object:$dev" ] || exit 0
fi

# A forced write failure, used to prove that a broken shaper does not also
# disable the block chain. Reads keep working, so the engine still reaches the
# shaping decision and can report the failure honestly.
if [ -n "${FAKE_TC_FAIL_DEV:-}" ] && [ "$dev" = "$FAKE_TC_FAIL_DEV" ]; then
    case "$object:$action" in
        qdisc:add|qdisc:replace|qdisc:del|class:add|class:replace|class:change|filter:add|filter:del)
            exit 1 ;;
    esac
fi

case "$object:$action" in
    qdisc:show)
        if [ -f "${FAKE_TC_AFTER_CLASS_FAIL_FILE:-/nonexistent}" ]; then
            rm -f "$FAKE_TC_AFTER_CLASS_FAIL_FILE"
            exit 2
        fi
        if has_word ingress; then
            awk -F"$TAB" -v d="$dev" '$2 == d && $3 == "ingress" {
                print "qdisc ingress ffff: parent ffff:fff1"
            }' "$FAKE_QDISC"
            exit 0
        fi
        awk -F"$TAB" -v d="$dev" '$2 == d && $3 != "ingress" {
            if ($5 == "root") print "qdisc " $3 " " $4 " root refcnt 2" ($3 == "htb" ? " r2q 10 default " $7 " direct_packets_stat 0" : "")
            else print "qdisc " $3 " " $4 " parent " $6
        }' "$FAKE_QDISC"
        if [ -n "${FAKE_AQM_STATS:-}" ] && [ -f "$FAKE_AQM_STATS.$dev" ]; then
            /bin/cat "$FAKE_AQM_STATS.$dev"
        fi
        exit 0 ;;
    qdisc:add)
        if has_word ingress; then
            printf 'qdisc\t%s\tingress\tffff:\tparent\tffff:fff1\n' "$dev" >> "$FAKE_QDISC"
            exit 0
        fi
        handle=$(arg_after handle)
        if has_word root; then
            printf 'qdisc\t%s\thtb\t%s\troot\t-\t%s\n' "$dev" "$handle" "$(arg_after default)" >> "$FAKE_QDISC"
        else
            parent=$(arg_after parent)
            printf 'qdisc\t%s\tfq_codel\t%s\tparent\t%s\n' "$dev" "$handle" "$parent" >> "$FAKE_QDISC"
        fi
        exit 0 ;;
    qdisc:replace)
        [ "${FAKE_TC_LEAF_FAIL_DEV:-}" != "$dev" ] || has_word root || exit 2
        [ "${FAKE_TC_LEAF_IGNORE_CHANGE:-0}" != "1" ] || has_word root || exit 0
        handle=$(arg_after handle)
        if has_word root; then
            awk -F"$TAB" -v d="$dev" '!($2 == d && $5 == "root")' "$FAKE_QDISC" > "$FAKE_QDISC.n"
            mv "$FAKE_QDISC.n" "$FAKE_QDISC"
            awk -F"$TAB" -v d="$dev" '!($2 == d)' "$FAKE_CLASSES" > "$FAKE_CLASSES.n"
            mv "$FAKE_CLASSES.n" "$FAKE_CLASSES"
            printf 'qdisc\t%s\thtb\t%s\troot\t-\t%s\n' "$dev" "$handle" "$(arg_after default)" >> "$FAKE_QDISC"
        else
            parent=$(arg_after parent)
            awk -F"$TAB" -v d="$dev" -v p="$parent" '!($2 == d && $6 == p)' "$FAKE_QDISC" > "$FAKE_QDISC.n"
            mv "$FAKE_QDISC.n" "$FAKE_QDISC"
            printf 'qdisc\t%s\tfq_codel\t%s\tparent\t%s\n' "$dev" "$handle" "$parent" >> "$FAKE_QDISC"
        fi
        exit 0 ;;
    qdisc:del)
        if has_word ingress; then
            awk -F"$TAB" -v d="$dev" '!($2 == d && $3 == "ingress")' "$FAKE_QDISC" > "$FAKE_QDISC.n"
        elif has_word root; then
            awk -F"$TAB" -v d="$dev" '!($2 == d && $5 == "root")' "$FAKE_QDISC" > "$FAKE_QDISC.n"
        else
            parent=$(arg_after parent)
            awk -F"$TAB" -v d="$dev" -v p="$parent" '!($2 == d && $6 == p)' "$FAKE_QDISC" > "$FAKE_QDISC.n"
        fi
        mv "$FAKE_QDISC.n" "$FAKE_QDISC"
        exit 0 ;;
    class:show)
        classid=$(arg_after classid)
        if [ -s "${FAKE_TC_CLASS_READBACK:-/nonexistent}" ]; then
            readback_rate=$(sed -n '1p' "$FAKE_TC_CLASS_READBACK")
            sed '1d' "$FAKE_TC_CLASS_READBACK" > "$FAKE_TC_CLASS_READBACK.n"
            mv "$FAKE_TC_CLASS_READBACK.n" "$FAKE_TC_CLASS_READBACK"
            if [ "$readback_rate" != "actual" ]; then
                printf 'class htb %s root rate %s ceil %s\n' \
                    "$classid" "$readback_rate" "$readback_rate"
                exit 0
            fi
        fi
        awk -F"$TAB" -v d="$dev" -v c="$classid" \
            '$2 == d && $3 == c { print "class htb " $3 ($6 == "" || $6 == "1:" ? " root" : " parent " $6) " rate " $4 " ceil " ($5 == "" ? $4 : $5); exit }' \
            "$FAKE_CLASSES"
        exit 0 ;;
    class:add|class:replace|class:change)
        [ "${FAKE_TC_CLASS_FAIL:-0}" != 1 ] || exit 2
        classid=$(arg_after classid)
        rate=$(arg_after rate)
        ceil=$(arg_after ceil)
        if [ -e "${FAKE_TC_CLASS_IGNORE_CHANGE:-$WORK/no-such-ignore}" ]; then
            exit 0
        fi
        if [ -n "$classid" ]; then
            awk -F"$TAB" -v d="$dev" -v c="$classid" \
                '!($2 == d && $3 == c)' "$FAKE_CLASSES" > "$FAKE_CLASSES.n"
            mv "$FAKE_CLASSES.n" "$FAKE_CLASSES"
            printf 'class\t%s\t%s\t%s\t%s\t%s\n' "$dev" "$classid" "$rate" "$ceil" "$(arg_after parent)" >> "$FAKE_CLASSES"
            [ -z "${FAKE_TC_AFTER_CLASS_FAIL_FILE:-}" ] || : > "$FAKE_TC_AFTER_CLASS_FAIL_FILE"
        fi
        exit 0 ;;
    filter:show)
        awk -F'\t' -v d="$dev" '$1 == d {
            protocol=$6=="" ? "all" : $6
            handle=$5=="" ? "800::800" : $5
            print "filter protocol " protocol " pref " $2 " u32 chain 0"
            print "filter protocol " protocol " pref " $2 " u32 chain 0 fh 800: ht divisor 1"
            type=$8=="nou32" ? "flower" : "u32"
            terminal=$8=="partial" ? "" : " terminal"
            print "filter protocol " protocol " pref " $2 " " type " chain 0 fh " handle " order 2048" terminal " flowid not_in_hw"
            print "  match " ($7=="" ? "00000000/00000000 at 0" : $7)
            if($8=="extra-match") print "  match 00000001/ffffffff at 4"
            print "\taction order 1: mirred (" ($8=="Ingress" ? "Ingress" : "Egress") " Redirect to device " $4 ")" ($8=="unstolen" ? " pipe" : " stolen")
            if($8=="extra-action") print "\taction order 2: gact action pass"
        }' "$FAKE_FILTER"
        exit 0 ;;
    filter:del)
        prio=$(arg_after prio)
        handle=$(arg_after handle)
        awk -F"$TAB" -v d="$dev" -v p="$prio" -v h="$handle" \
            '!(($1 == d) && (p == "" || $2 == p) && (h == "" || ($5 == "" ? "800::800" : $5) == h))' \
            "$FAKE_FILTER" > "$FAKE_FILTER.n"
        mv "$FAKE_FILTER.n" "$FAKE_FILTER"
        exit 0 ;;
    filter:add)
        prio=$(arg_after prio)
        ifb=""
        prev=""
        for a in $ARGS; do
            if [ "$prev" = "dev" ]; then ifb="$a"; fi
            prev="$a"
        done
        printf '%s\t%s\tffff:\t%s\t%s\n' "$dev" "${prio:-0}" "$ifb" "$(arg_after handle)" >> "$FAKE_FILTER"
        exit 0 ;;
esac
exit 0
STUB

# ---------------------------------------------------------- fake iptables --- #
# Stateful for both the filter table (block chain) and the mangle table (the
# QoS chain), because the engine reads both back to decide whether the kernel
# still matches its plan. A stub that always said "absent" would make the
# zero-write assertions pass for the wrong reason.
cat > "$BIN/iptables" <<'STUB'
#!/bin/sh
echo "iptables $*" >> "${FAKE_IPT_LOG:-/dev/null}"
# The engine calls iptables through a wrapper that inserts `-w 5`, so the
# table and operation are not always $1/$2. Walk the argv properly.
table="filter"
op=""
ARGS="$*"
expect_table=0
for a in "$@"; do
    if [ "$expect_table" = "1" ]; then table="$a"; expect_table=0; continue; fi
    case "$a" in
        -t) expect_table=1 ;;
        -w) expect_table=0 ;;
        [0-9]*) ;;
        -N|-L|-S|-C|-A|-I|-D|-F|-X)
            [ -n "$op" ] || op="$a" ;;
    esac
done
arg_after() {
    want="$1"; prev=""
    for a in $ARGS; do
        [ "$prev" = "$want" ] && { printf '%s' "$a"; return; }
        prev="$a"
    done
}
TAB=$(printf '\t')
chain=""
prev=""
for a in $ARGS; do
    if [ "$prev" = "$op" ]; then chain="$a"; break; fi
    prev="$a"
done
src=$(arg_after -s)
dst=$(arg_after -d)
target=$(arg_after -j)
out=$(arg_after -o)
mac=$(arg_after --mac-source)
[ "$mac" = "-" ] && mac=""
STATE="$FAKE_IPT_STATE.$table"
if [ "$table" = mangle ] && [ "$chain" = DEVMON_QOS ]; then
    [ "${FAKE_QOS_FAIL_OP:-}" != "$op" ] || exit 2
    [ "${FAKE_QOS_IGNORE_OP:-}" != "$op" ] || exit 0
fi

chain_exists() {
    awk -F"$TAB" -v c="$1" '$1 == "chain" && $2 == c { f = 1 } END { exit(f ? 0 : 1) }' "$STATE"
}

# fw3 always has forwarding_rule; fw4 has none and the hook must fall back to
# FORWARD. FAKE_FW4=1 selects that world.
if [ "$table" = "filter" ] && [ "${FAKE_FW4:-0}" != "1" ]; then
    chain_exists "forwarding_rule" || printf 'chain\tforwarding_rule\n' >> "$STATE"
fi

case "$op" in
    -N) chain_exists "$chain" && exit 1
        printf 'chain\t%s\n' "$chain" >> "$STATE"; exit 0 ;;
    -L) chain_exists "$chain" || exit 1
        echo "Chain $chain (1 references)"; exit 0 ;;
    -S) [ "${FAKE_BLOCK_READ_FAIL:-0}" != 1 ] || [ "$chain" != DEVMON_BLOCK ] || exit 2
        if [ -z "$chain" ]; then
            awk -F'\t' '$1 == "chain" {print "-N " $2}' "$STATE"
            exit 0
        fi
        chain_exists "$chain" || exit 1
        echo "-N $chain"
        awk -F"$TAB" -v c="$chain" '$1 == "jump" && $2 == c { print "-A " c " -j " $3 }' "$STATE"
        awk -F"$TAB" -v c="$chain" '$1 == "rule" && $2 == c {
            mac_part = ($5 == "" || $5 == "-") ? "" : " -m mac --mac-source " toupper($5)
            dst_part = ($7 == "" || $7 == "-") ? "" : " -d " $7
            if ($8 != "" && $8 != "-") {
                print "-A " c dst_part " -j " ($6 == "-" ? "MARK" : $6) " --set-" $8 " " $9
            } else print "-A " c " -s " $3 " -o " $4 mac_part dst_part " -j " $6 ($10=="" ? "" : " " $10)
        }' "$STATE"
        exit 0 ;;
    -C) if [ -n "$src" ] || [ -n "$mac" ]; then
            chain_exists "$chain" || exit 1
            awk -F"$TAB" -v c="$chain" -v s="$src" -v m="$mac" -v o="$out" -v t="$target" \
                '$1 == "rule" && $2 == c && $3 == s && $4 == o && $6 == t && ($7=="" || $7=="-") && ($10=="" || $10 ~ /^--reject-with icmp-[a-z-]+$/) && (m == "" ? ($5 == "" || $5 == "-") : tolower($5) == tolower(m)) { f = 1 }
                 END { exit(f ? 0 : 1) }' "$STATE"
            exit $?
        fi
        chain_exists "$chain" || exit 1
        awk -F"$TAB" -v c="$chain" -v t="$target" '$1 == "jump" && $2 == c && $3 == t { f = 1 } END { exit(f ? 0 : 1) }' "$STATE"
        exit $? ;;
    -A|-I)
        if [ "$target" = "REJECT" ] && [ -s "$FAKE_NO_REJECT" ]; then
            exit 2
        fi
        if [ -n "$mac" ] && [ "${FAKE_NO_MAC:-0}" = "1" ]; then
            exit 2
        fi
        if [ "$target" = "MARK" ]; then
            mark_arg=$(arg_after -j)
            set -- $ARGS
            mark_val=""; mark_style=""
            for a in $ARGS; do
                case "$a" in
                    --set-xmark) mark_style="xmark"; continue ;;
                    --set-mark)  mark_style="mark"; continue ;;
                esac
                [ -z "$mark_style" ] || mark_val="$a"
            done
            printf 'rule\t%s\t-\t%s\t-\t-\t%s\t%s\t%s\n' \
                "$chain" "$out" "$dst" "$mark_style" "$mark_val" >> "$STATE"
            exit 0
        fi
        chain_exists "$chain" || printf 'chain\t%s\n' "$chain" >> "$STATE"
        if [ -n "$src" ]; then
            printf 'rule\t%s\t%s\t%s\t%s\t%s\t-\t-\t-\n' "$chain" "$src" "$out" "${mac:-}" "$target" >> "$STATE"
        else
            printf 'jump\t%s\t%s\n' "$chain" "$target" >> "$STATE"
        fi
        exit 0 ;;
    -D) chain_exists "$chain" || exit 1
        [ "${FAKE_DELETE_FAIL:-0}" != "1" ] || exit 2
        previous=""; delete_number=""
        for token in $ARGS; do
            if [ "$previous" = "$chain" ]; then delete_number="$token"; break; fi
            previous="$token"
        done
        case "$delete_number" in ''|*[!0-9]*) delete_number="" ;; esac
        if [ -n "$delete_number" ]; then
            awk -F'\t' -v c="$chain" -v number="$delete_number" '
                $1=="rule" && $2==c {n++; if(n==number) next} {print}
            ' "$STATE" > "$STATE.n"
        elif [ -n "$src" ]; then
            awk -F"$TAB" -v c="$chain" -v s="$src" -v m="$mac" -v o="$out" -v t="$target" '
                !removed && $1 == "rule" && $2 == c && $3 == s && $4 == o &&
                tolower($5) == tolower(m) && $6 == t { removed = 1; next }
                { print }
            ' "$STATE" > "$STATE.n"
        elif [ -n "$dst" ]; then
            awk -F"$TAB" -v c="$chain" -v d="$dst" '!($1 == "rule" && $2 == c && $7 == d)' "$STATE" > "$STATE.n"
        else
            awk -F"$TAB" -v c="$chain" -v t="$target" '!($1 == "jump" && $2 == c && $3 == t)' "$STATE" > "$STATE.n"
        fi
        mv "$STATE.n" "$STATE"; exit 0 ;;
    -F) awk -F"$TAB" -v c="$chain" '!($1 == "rule" && $2 == c)' "$STATE" > "$STATE.n"
        mv "$STATE.n" "$STATE"; exit 0 ;;
    -X) awk -F"$TAB" -v c="$chain" '!($1 == "chain" && $2 == c)' "$STATE" > "$STATE.n"
        mv "$STATE.n" "$STATE"; exit 0 ;;
esac
exit 0
STUB

# --------------------------------------------------------------- fake date --- #
cat > "$BIN/date" <<'STUB'
#!/bin/sh
[ -z "${DATE_LOG:-}" ] || printf '%s\n' "$*" >> "$DATE_LOG"
if [ -f "${FAKE_DATE_DYNAMIC:-}" ]; then
    case " $* " in
        *" +%s "*)
            base=$(cat "$FAKE_DATE_EPOCH" 2>/dev/null || echo 1791900000)
            calls=$(cat "$FAST_RTT_CALLS" 2>/dev/null || echo 0)
            now=$((base + calls * 61))
            # A real watcher publishes a fresh timestamp while the quick loop
            # runs. Keep that invariant in the accelerated fixture; the separate
            # stale-watch case deliberately turns dynamic time off.
            if [ -n "${DEVMON_WATCH_STATUS:-}" ] && [ -f "$DEVMON_WATCH_STATUS" ]; then
                sed "s/\"ts\":[0-9][0-9]*/\"ts\":$now/" \
                    "$DEVMON_WATCH_STATUS" > "$DEVMON_WATCH_STATUS.tmp" \
                    && mv "$DEVMON_WATCH_STATUS.tmp" "$DEVMON_WATCH_STATUS"
            fi
            echo "$now"
            exit 0
            ;;
    esac
fi
if [ -f "${FAKE_DATE_EPOCH:-}" ]; then
    case " $* " in
        *" +%H %M "*) printf '%s' "${FAKE_DATE_HOUR_MINUTE:-12 34}"; exit 0 ;;
        *" +%u "*) printf '3'; exit 0 ;;
        *" +%H:%M:%S "*) printf '12:34:56'; exit 0 ;;
    esac
    cat "$FAKE_DATE_EPOCH"
    exit 0
fi
case " $* " in
    *" +%s "*) printf '1791900000' ;;
    *" +%H %M "*) printf '%s' "${FAKE_DATE_HOUR_MINUTE:-12 34}" ;;
    *" +%u "*) printf '3' ;;
    *" +%H:%M:%S "*) printf '12:34:56' ;;
    *) printf '1791900000' ;;
esac
STUB

chmod +x "$BIN"/*

cat > "$BIN/sleep" <<EOF
#!/bin/sh
printf '%s\n' "\$1" >> "$SLEEP_LOG"
n=\$(cat "$FAKE_MONO_FILE" 2>/dev/null || echo 100000)
delta=\$(awk -v value="\$1" 'BEGIN { printf "%.0f", value * 100 }')
printf '%s\n' "\$((n + delta))" > "$FAKE_MONO_FILE"
exit 0
EOF

# Centiseconds for the quick controller. Reading time never advances it: only
# simulated sleep does. Busy traffic grows with elapsed time rather than the
# number of clock reads, so extra scheduling measurements cannot change load.
cat > "$BIN/mono" <<EOF
#!/bin/sh
n=\$(cat "$FAKE_MONO_FILE" 2>/dev/null || echo 100000)
mode=\$(cat "$FAKE_MONO_MODE" 2>/dev/null || echo idle)
threshold=\$(cat "$WORK/mono.threshold" 2>/dev/null || echo 999999)
if [ "\$mode" = "busy" ] || { [ "\$mode" = "busy-then-idle" ] && [ "\$n" -le "\$threshold" ]; }; then
    bytes=\$((1000 + (n - 100000) * 7000))
else
    bytes=1000
fi
printf '  $TEST_WAN: %s 10 0 0 0 0 0 0 2000 20 0 0 0 0 0 0\n' "\$bytes" > "$FAKE_NET_DEV"
if [ -f "$WORK/remove-wan-after-probe" ] && [ -s "$FAST_RTT_CALLS" ]; then
    rm -f "$FAKE_NET_DEV"
fi
printf '%s\n' "\$n"
EOF

cat > "$FAST_RTT_STUB" <<EOF
#!/bin/sh
n=\$(cat "$FAST_RTT_CALLS" 2>/dev/null || echo 0)
n=\$((n + 1))
printf '%s\n' "\$n" > "$FAST_RTT_CALLS"
printf '%s\n' "\$*" >> "$FAST_RTT_LOG"
if [ -n "\${DEVMON_TEST_RACE_RATE:-}" ] \
    && [ "\$n" = "\${DEVMON_TEST_RACE_PROBE:-1}" ] \
    && [ ! -e "$WORK/race.fired" ]; then
    : > "$WORK/race.fired"
    env sh "\${DEVMON_TEST_ENGINE}" setrate "\$DEVMON_TEST_RACE_RATE" \
        >> "$WORK/race.out" 2>> "$WORK/race.err"
    printf '%s\n' "\$?" > "$WORK/race.rc"
fi
rc=\$(cat "$WORK/fast-rtt.rc" 2>/dev/null || echo 0)
if [ "\$rc" != "0" ]; then
    printf 'devmon-rtt-error:poll\n' >&2
    exit "\$rc"
fi
cat "$FAST_RTT_OUTPUT"
EOF
chmod +x "$BIN/sleep" "$BIN/mono" "$FAST_RTT_STUB"

cat > "$BIN/json-awk" <<EOF
#!/bin/sh
printf '%s\n' "\$*" >> "$JSON_AWK_LOG"
exec "$REAL_AWK" "\$@"
EOF
chmod +x "$BIN/json-awk"

cat > "$AUTORATE_STUB" <<EOF
#!/bin/sh
if [ "\${1:-}" = "decide" ]; then
    printf '%s\t' "\$@" >> "$AUTORATE_CALLS"
    printf '\n' >> "$AUTORATE_CALLS"
fi
exec sh "$ROOT/../ipk/data/usr/bin/devmon-autorate.sh" "\$@"
EOF
chmod +x "$AUTORATE_STUB"

# ---------------------------------------------------------------- cat shim --- #
# The real qdma_txq debugfs file has two faces: you write the driver's 7-field
# line, and you read back the labelled dump. A plain file cannot do both, so
# the shim renders a written line as the dump the engine's parser expects.
# Without it the engine would see its own write as malformed and the suite
# would report a bug that only exists in the fixture.
cat > "$BIN/cat" <<'STUB'
#!/bin/sh
case "$1" in
    */qdma_txq[0-9]|*/qdma_txq[0-9][0-9])
        content=$(/bin/cat "$1" 2>/dev/null)
        case "$content" in
            *"scheduler:"*) exec /bin/cat "$1" ;;
        esac
        # shellcheck disable=SC2086  # deliberate word splitting of the 7 fields
        set -- $content
        if [ "$#" -eq 7 ]; then
            printf 'scheduler: %s\nmin %s %s\nmax %s %s %s\nhw resv: %s\n' \
                "$1" "$2" "$3" "$4" "$5" "$6" "$7"
            exit 0
        fi
        ;;
esac
exec /bin/cat "$@"
STUB
chmod +x "$BIN/cat"
cat > "$BIN/flock" <<'STUB'
#!/bin/sh
# This suite's kernel, commands and state are private file fixtures. Mutual
# exclusion with real inherited descriptors is covered by network-transaction-
# tests.sh, where Linux flock is mandatory. A no-op here lets the behavior tests
# run on Windows shells that cannot pass an opened descriptor to flock.
exit 0
STUB
chmod +x "$BIN/flock"
cat > "$BIN/dmesg" <<'STUB'
#!/bin/sh
printf 'value=%s, QoS\n' "$(/bin/cat "$DEVMON_HNAT_DIR/qos_toggle")"
STUB
chmod +x "$BIN/dmesg"

# The engine reaches its tools through DEVMON_*_CMD overrides, including the
# qdma_txq `cat` shim: BusyBox ash resolves applets before PATH, so a
# PATH-based `cat` shim is silently bypassed as soon as the suite runs under
# `busybox ash` (which is how CI and the device run this). Prepending the stub
# directory here still matters for the engine's awk/grep pipelines; it must
# come after the shim is written, or the shim is not on PATH yet.
PATH="$BIN:$PATH"
export PATH

# ---------------------------------------------------------------- fixture --- #
ENGINE="$ROOT/../ipk/data/usr/bin/devmon-net.sh"
POLICY_LUA="$ROOT/../ipk/data/usr/lib/lua/devmon/policy.lua"
[ -f "$ENGINE" ] || { echo "engine not found: $ENGINE"; exit 1; }
[ -f "$POLICY_LUA" ] || { echo "planner not found: $POLICY_LUA"; exit 1; }

CFG="$WORK/uci.cfg"
export FAKE_TC_LOG="$TC_LOG" FAKE_IPT_LOG="$IPT_LOG" FAKE_IP_LOG="$WORK/ip.log"
export FAKE_QDISC FAKE_LINKS FAKE_UCI_CFG="$CFG"
export FAKE_IPT_STATE="$FAKE_IPT" FAKE_WAN="$TEST_WAN"
export FAKE_NO_REJECT="$WORK/no-reject"
export FAKE_CLASSES FAKE_FILTER FAKE_DATE_EPOCH FAKE_AQM_STATS
export FAKE_TC_CLASS_READBACK
export FAKE_NET_DEV FAKE_MEMINFO_FILE FAKE_MONO_FILE FAKE_MONO_MODE
export FAST_RTT_STUB FAST_RTT_CALLS FAST_RTT_OUTPUT FAST_RTT_LOG SLEEP_LOG
export DATE_LOG
export JSON_AWK_LOG
export FAKE_TC_CLASS_IGNORE_CHANGE="$WORK/class.ignore"
export FAKE_DATE_DYNAMIC="$WORK/date.dynamic"
export DEVMON_HNAT_DIR="$HNAT"

# The Lua interpreter: the same shim the rest of the suite uses, because a
# native Windows lua writes CRLF into the plan and the engine reads tab
# separated fields with `read -r`, where a trailing CR becomes part of the last
# field. CI runs a real Linux lua and the shim is a no-op there.
LUA_BIN="${DEVMON_TEST_LUA:-lua}"
if ! command -v "$LUA_BIN" >/dev/null 2>&1; then
    echo "SKIP: no '$LUA_BIN' interpreter available; devmon-net.sh needs Lua."
    rm -rf "$WORK"
    exit 0
fi

write_config() {
    cat > "$CFG" <<EOF
devmon.main.engine=${cfg_engine:-net}
devmon.block.enabled=${cfg_block:-0}
devmon.block.interval=20
devmon.policy.enabled=${cfg_shaping:-0}
devmon.policy.wan_device=${cfg_wan:-$TEST_WAN}
devmon.policy.total_down_kbit=${cfg_down:-0}
devmon.policy.total_up_kbit=${cfg_up:-0}
devmon.policy.autorate_enabled=${cfg_autorate:-0}
devmon.policy.autorate_min_kbit=${cfg_auto_min:-20000}
devmon.policy.autorate_max_kbit=${cfg_auto_max:-150000}
devmon.policy.autorate_rtt_threshold_ms=${cfg_auto_threshold:-15}
devmon.policy.autorate_refractory_s=${cfg_auto_refractory:-60}
${cfg_rules:-}
EOF
}

RULE_BLOCK='devmon.@rule[0]=rule
devmon.@rule[0].enable=1
devmon.@rule[0].target=192.0.2.64/26
devmon.@rule[0].down_kbit=0
devmon.@rule[0].up_kbit=0
devmon.@rule[0].block=1
devmon.@rule[0].time_start=00:00
devmon.@rule[0].time_end=00:00
devmon.@rule[0].days=0
devmon.@rule[0].name=blocked-group'

RULE_CAP='devmon.@rule[0]=rule
devmon.@rule[0].enable=1
devmon.@rule[0].target=192.0.2.64/26
devmon.@rule[0].down_kbit=40000
devmon.@rule[0].up_kbit=0
devmon.@rule[0].block=0
devmon.@rule[0].time_start=00:00
devmon.@rule[0].time_end=00:00
devmon.@rule[0].days=0
devmon.@rule[0].name=capped-group'

# Both actions in one rule set, so a single apply installs the block chain and
# a hardware cap. Two separate applies would release one while installing the
# other, which is correct engine behaviour but useless as a teardown fixture.
RULE_BOTH='devmon.@rule[0]=rule
devmon.@rule[0].enable=1
devmon.@rule[0].target=192.0.2.64/26
devmon.@rule[0].down_kbit=0
devmon.@rule[0].up_kbit=0
devmon.@rule[0].block=1
devmon.@rule[0].time_start=00:00
devmon.@rule[0].time_end=00:00
devmon.@rule[0].days=0
devmon.@rule[0].name=blocked-group
devmon.@rule[1]=rule
devmon.@rule[1].enable=1
devmon.@rule[1].target=192.0.2.128/26
devmon.@rule[1].down_kbit=40000
devmon.@rule[1].up_kbit=0
devmon.@rule[1].block=0
devmon.@rule[1].time_start=00:00
devmon.@rule[1].time_end=00:00
devmon.@rule[1].days=0
devmon.@rule[1].name=capped-group'

run_engine() {
    env DEVMON_NET_DIR="$STATE" DEVMON_BLOCK_DIR="$WORK/block-view" \
        DEVMON_SQM_DIR="$WORK/policy-view" \
        DEVMON_UCI_CMD="$BIN/uci" DEVMON_IP_CMD="$BIN/ip" \
        DEVMON_TC_CMD="$BIN/tc" DEVMON_IPTABLES_CMD="$BIN/iptables" \
        DEVMON_DATE_CMD="$BIN/date" DEVMON_SQM_IFB="$TEST_IFB" \
        DEVMON_SLEEP_CMD="$BIN/sleep" \
        DEVMON_PROC_NET_DEV="$FAKE_NET_DEV" DEVMON_MEMINFO="$FAKE_MEMINFO_FILE" \
        DEVMON_UPTIME="${test_uptime_file:-/dev/null}" \
        DEVMON_NOW_MONO_CMD="${test_now_mono_cmd-$BIN/mono}" \
        DEVMON_JSON_AWK_CMD="$BIN/json-awk" \
        DEVMON_FAST_RTT_SCRIPT="$FAST_RTT_STUB" \
        DEVMON_FAST_START_LOAD_PCT="${test_fast_start_load_pct:-5}" \
        DEVMON_FAST_MIN_KBIT="${test_fast_min_kbit:-1000}" \
        DEVMON_FAST_HOLD_SECONDS="${test_fast_hold_seconds:-60}" \
        DEVMON_FAST_INTERVAL_MS="${test_fast_interval_ms:-500}" \
        DEVMON_FAST_RTT_TIMEOUT="${test_fast_rtt_timeout:-1}" \
        DEVMON_NET_MAX_WAIT_STEPS="${test_net_max_wait_steps:-}" \
        DEVMON_NET_MAX_APPLY_PASSES="${test_net_max_apply_passes:-}" \
        DEVMON_STATS_REDIRECT_FILE="$WORK/stats.redirect" \
        DEVMON_CAT_CMD="$BIN/cat" \
        DEVMON_AUTORATE_SCRIPT="${test_autorate_script:-$ROOT/../ipk/data/usr/bin/devmon-autorate.sh}" \
        DEVMON_AUTORATE_STATE="$STATE/autorate.state" \
        DEVMON_COLLECT_STATUS="$WORK/collector.json" \
        DEVMON_WATCH_STATUS="$WORK/watch.json" \
        DEVMON_POLICY_LUA="$POLICY_LUA" DEVMON_LUA_BIN="$LUA_BIN" \
        DEVMON_IDENTITY_SCRIPT="${test_identity_script:-/nonexistent/identity.sh}" \
        DEVMON_IDENTITY_LUA="$ROOT/../ipk/data/usr/lib/lua/devmon/identity.lua" \
        DEVMON_LEASES="$WORK/leases" DEVMON_REGISTRY_DIR="$WORK/identity" \
        DEVMON_TEST_ENGINE="$ENGINE" \
        sh "${test_engine_script:-$ENGINE}" "$@" > "$WORK/out.$1" 2> "$WORK/err.$1"
}

set_epoch() {
    printf '%s\n' "$1" > "$FAKE_DATE_EPOCH"
}

write_signals() {
    signal_epoch=${signal_epoch:-1791900000}
    signal_rx_bps=$1
    signal_rtt=$2
    signal_state=${3:-normal}
    cat > "$WORK/collector.json" <<EOF
{"meta":{"ts":$signal_epoch,"rates_valid":1,"rates_backend":"tc"},"global":{"wan":{"if":"$TEST_WAN","rx_bps":$signal_rx_bps,"tx_bps":0,"valid":2,"reset":0,"first":0}},"devices":[]}
EOF
    cat > "$WORK/watch.json" <<EOF
{"ts":$signal_epoch,"state":"$signal_state","pub":{"ok":3,"total":3,"rtt_ms":$signal_rtt,"rtt_max_ms":$signal_rtt}}
EOF
}

class_rate_of() {
    awk -F"$(printf '\t')" -v d="$1" -v c="$2" \
        '$2 == d && $3 == c { print $4; exit }' "$FAKE_CLASSES"
}

class_write_count() {
    count=$(grep -cE '^tc class (add|change|replace)' "$TC_LOG" 2>/dev/null)
    [ -n "$count" ] || count=0
    printf '%s' "$count"
}

count_writes() {
    ipt=$(grep -cE '^iptables .*(-A|-I|-D|-N|-X|-F)' "$IPT_LOG" 2>/dev/null)
    tc=$(grep -cE '^tc (qdisc|class|filter) (add|del|change|replace)' "$TC_LOG" 2>/dev/null)
    [ -n "$ipt" ] || ipt=0
    [ -n "$tc" ] || tc=0
    echo $((ipt + tc))
}
reset_logs() { : > "$IPT_LOG"; : > "$TC_LOG"; : > "$WORK/ip.log"; }
reset_quick_fixtures() {
    printf '  %s: 1000 10 0 0 0 0 0 0 2000 20 0 0 0 0 0 0\n' "$TEST_WAN" > "$FAKE_NET_DEV"
    printf 'MemAvailable: 32768 kB\n' > "$FAKE_MEMINFO_FILE"
    printf 'idle\n' > "$FAKE_MONO_MODE"
    rm -f "$FAKE_MONO_FILE" "$FAST_RTT_CALLS" "$FAST_RTT_LOG" \
        "$JSON_AWK_LOG" \
        "$SLEEP_LOG" "$DATE_LOG" "$FAKE_DATE_DYNAMIC" "$FAKE_TC_CLASS_IGNORE_CHANGE" \
        "$FAKE_TC_CLASS_READBACK" "$AUTORATE_CALLS" \
        "$WORK/mono.threshold" "$WORK/fast-rtt.rc" "$WORK/race.fired" \
        "$WORK/race.rc" "$WORK/race.out" "$WORK/race.err" \
        "$WORK/remove-wan-after-probe"
    rm -f "$STATE/sqm.applied.tmp" 2>/dev/null
    rmdir "$STATE/sqm.applied.tmp" 2>/dev/null || true
    printf '3 3 30 34 203.0.113.250:0:30,2.2.2.2:0:28,3.3.3.3:0:32\n' > "$FAST_RTT_OUTPUT"
    test_fast_start_load_pct=5
    test_fast_min_kbit=1000
    test_fast_hold_seconds=60
    test_fast_interval_ms=500
    test_fast_rtt_timeout=1
    test_net_max_wait_steps=""
    test_net_max_apply_passes=""
    test_autorate_script=""
    test_uptime_file="/dev/null"
    test_now_mono_cmd="$BIN/mono"
}
# The status file has several "state" keys (top level, block, shaping), so a
# greedy sed would pick the last one. Match only the top-level key, which is
# always the first field after ts/engine.
state_of() {
    sed -n 's/^{"ts":[0-9]*,"engine":"[a-z]*","state":"\([a-z]*\)".*/\1/p' \
        "$STATE/status.json" 2>/dev/null
}
block_state_of() {
    sed -n 's/.*"block":{"enabled":[01],"state":"\([a-z]*\)".*/\1/p' \
        "$STATE/status.json" 2>/dev/null
}
shaping_state_of() {
    sed -n 's/.*"shaping":{"enabled":[01],"state":"\([a-z-]*\)".*/\1/p' \
        "$STATE/status.json" 2>/dev/null
}
queue_line() { # the 7-field write line the engine last wrote for <qid>
    # Through the same cat shim the engine reads with: the file holds the
    # driver's write line, and the shim renders it back as the labelled dump.
    /bin/cat "$HNAT/qdma_txq$1" 2>/dev/null | awk '
        /^[0-9]+ [0-9]+ [0-9]+ [0-9]+ [0-9]+ [0-9]+ [0-9]+$/ {
            print; exit
        }
        /^scheduler:/ { s = $2 }
        /^hw resv:/   { r = $3 }
        /^max /       { men = $2; mrate = $3; weight = $4 }
        /^min /       { nen = $2; nrate = $3 }
        END {
            if (s == "" || men == "" || r == "") exit 1
            printf "%s %s %s %s %s %s %s\n", s, nen, nrate, men, mrate, weight, r
        }
    ' "$HNAT/qdma_txq$1"
}

# ===========================================================================

# Source the real engine functions without dispatching its command, so the
# quick-consumed and same-centisecond cases keep one shell and one cursor.
sed '/^# ---* main ---/,$d' "$ENGINE" > "$WORK/net-functions.sh"
cat > "$WORK/qos-corrections.sh" <<'STUB'
#!/bin/sh
. "${DEVMON_NET_DIR%/*}/net-functions.sh"
load_config
case "$1" in
    hot-range)
        autorate_quick_mode=1
        quick_signal_ts=1791900000
        quick_signal_applied=1
        quick_last_action=hold
        quick_rx_kbit=0
        apply_net
        ;;
    observations)
        printf 'v4 0 0 0\no 100000\n' > "$AUTORATE_STATE_FILE"
        last_autorate_observation_id=0
        next_autorate_observation_id >/dev/null
        first=$last_autorate_observation_id
        # Poison the saved cursor. The next successful in-process call must
        # use its own floor, without reading the state again.
        printf 'v4 0 0 0\no 999999\n' > "$AUTORATE_STATE_FILE"
        next_autorate_observation_id >/dev/null
        [ "$first" = 100001 ] && [ "$last_autorate_observation_id" = 100002 ]
        ;;
    quick-failure)
        effective_down_kbit=145000
        pub_targets='203.0.113.250 2.2.2.2 3.3.3.3'
        autorate_quick_mode=1
        quick_busy_until=1791900060
        quick_rx_kbit=2100
        quick_gate() { quick_gate_current=145000; quick_gate_external=0; return 0; }
        publish_status() { :; }
        write_fast_rtt_status() { :; }
        quick_tick 0 && exit 1
        [ "$quick_next_retry_epoch" = 1791900010 ] || exit 1
        awk '$1 == "t" && $4 != 0 {bad=1} $1 == "f" {bad=1} END {exit bad}' "$AUTORATE_STATE_FILE" || exit 1
        # Eleven seconds later, one returned majority cannot inherit votes.
        printf '101100\n' > "$FAKE_MONO_FILE"
        rm -f "${DEVMON_NET_DIR%/*}/fast-rtt.rc"
        printf '3 3 140 150 203.0.113.250:0:130,2.2.2.2:0:140,3.3.3.3:0:150\n' > "$FAST_RTT_OUTPUT"
        quick_probe || exit 1
        quick_decide 145000 || exit 1
        [ "$effective_down_kbit" = 145000 ] && [ "$autorate_action" = hold ]
        ;;
    quick-flow)
        effective_down_kbit=145000
        quick_detail='203.0.113.250:0:130,2.2.2.2:0:140,3.3.3.3:0:150'
        quick_rtt_ms=140
        quick_rx_kbit=$2
        last_autorate_observation_id=100000
        for obs in 100100 100299 100300 100350; do
            printf '%s\n' "$obs" > "$FAKE_MONO_FILE"
            quick_decide 145000 || exit 1
            if [ "$obs" = 100100 ]; then
                # A poisoned disk cursor proves later successful quick rounds
                # do not read it to generate their next observation ID.
                sed 's/^o .*/o 999999/' "$AUTORATE_STATE_FILE" > "$AUTORATE_STATE_FILE.n"
                mv "$AUTORATE_STATE_FILE.n" "$AUTORATE_STATE_FILE"
            fi
            [ "$last_autorate_observation_id" = "$obs" ] || exit 1
            [ "$obs" = 100350 ] || [ "$effective_down_kbit" = 145000 ] || exit 1
        done
        ;;
    slow-flow)
        for obs in 100100 100299 100300 100350; do
            printf '%s\n' "$obs" > "$FAKE_MONO_FILE"
            prepare_autorate
            [ "$obs" = 100350 ] || [ "$effective_down_kbit" = 145000 ] || exit 1
        done
        expected=145000
        [ "$2" != 2100 ] || expected=123250
        [ "$effective_down_kbit" = "$expected" ]
        ;;
esac
STUB

if [ "${DEVMON_NET_FAILURES_ONLY:-0}" != 1 ] && [ "${DEVMON_NET_OWNERSHIP_ONLY:-0}" != 1 ]; then
begin "hot autorate range edits settle with a consumed quick sample"
for range_case in lower-max raise-min; do
    reset_queues
    reset_quick_fixtures
    cfg_engine=net cfg_block=0 cfg_shaping=1 cfg_down=150000 cfg_up=30000 cfg_autorate=1 cfg_rules=""
    cfg_auto_min=20000 cfg_auto_max=150000
    write_config
    : > "$FAKE_QDISC"; : > "$FAKE_LINKS"; : > "$FAKE_CLASSES"; : > "$FAKE_FILTER"
    : > "$FAKE_IPT.filter"; : > "$FAKE_IPT.mangle"
    rm -f "$STATE/plan.applied.tsv" "$STATE/sqm.applied" "$STATE/autorate.state" "$STATE/autorate.rate"
    set_epoch 1791900000
    write_signals 0 30
    run_engine apply
    if [ "$range_case" = lower-max ]; then
        cfg_auto_max=145000
        expected_rate=145000
    else
        run_engine setrate 100000
        cfg_auto_min=110000
        expected_rate=110000
    fi
    write_config
    reset_logs
    test_engine_script="$WORK/qos-corrections.sh"
    run_engine hot-range
    unset test_engine_script
    [ "$(class_rate_of "$TEST_IFB" 1:30)" = "${expected_rate}kbit" ] || fail "$range_case did not clamp the live class"
    [ "$(class_write_count)" -eq 1 ] || fail "$range_case did not use one class write"
    grep -qE '^tc (qdisc|filter) (add|del|replace|change)' "$TC_LOG" && fail "$range_case rebuilt the tree"
    grep -q "^$expected_rate " "$STATE/autorate.rate" || fail "$range_case did not persist the clamped rate"
    reset_logs
    run_engine apply
    [ "$(count_writes)" -eq 0 ] || fail "$range_case did not settle on the next apply"
done
unset cfg_auto_min cfg_auto_max
finish "range changes alter one class and the following apply writes nothing"

begin "owned shaper drift repairs only the changed class or leaf"
for drift in missing pfifo handle parent ceil; do
    # Restore a complete tree before independently changing one property.
    run_engine apply
    if [ "$drift" = ceil ]; then
        awk -F'\t' -v OFS='\t' -v d="$TEST_IFB" '$2 == d && $3 == "1:30" {$5="150000kbit"} {print}' "$FAKE_CLASSES" > "$FAKE_CLASSES.n"
        mv "$FAKE_CLASSES.n" "$FAKE_CLASSES"
    else
        awk -F'\t' -v OFS='\t' -v d="$TEST_IFB" -v drift="$drift" '
            $2 == d && $5 == "parent" {
                if (drift == "missing") next
                if (drift == "pfifo") $3="pfifo"
                if (drift == "handle") $4="120:"
                if (drift == "parent") $6="1:31"
            } {print}
        ' "$FAKE_QDISC" > "$FAKE_QDISC.n"
        mv "$FAKE_QDISC.n" "$FAKE_QDISC"
    fi
    reset_logs
    run_engine setrate 100000
    [ "$?" -ne 0 ] || fail "$drift drift allowed the quick writer"
    [ "$(count_writes)" -eq 0 ] || fail "$drift drift quick check wrote the kernel"
    run_engine apply
    expected_writes=1
    [ "$drift" != parent ] || expected_writes=2
    [ "$(count_writes)" -eq "$expected_writes" ] || fail "$drift repair used unexpected writes"
    grep -qE '^tc qdisc (add|del|replace|change).* root' "$TC_LOG" && fail "$drift rebuilt the root"
    reset_logs
    run_engine apply
    [ "$(count_writes)" -eq 0 ] || fail "$drift repair did not settle"
done
# A successful command with stale readback must still fail the apply pass.
awk -F'\t' -v OFS='\t' -v d="$TEST_IFB" '$2 == d && $5 == "parent" {$3="pfifo"} {print}' "$FAKE_QDISC" > "$FAKE_QDISC.n"
mv "$FAKE_QDISC.n" "$FAKE_QDISC"
FAKE_TC_LEAF_IGNORE_CHANGE=1 run_engine apply
grep -q 'shaping-failed' "$STATE/status.json" || fail "leaf readback failure was hidden"
[ ! -s "$STATE/plan.applied.tsv" ] || fail "leaf readback failure published an applied plan"
run_engine apply
awk -F'\t' -v OFS='\t' -v d="$TEST_IFB" '$2 == d && $3 == "1:30" {$5="150000kbit"} {print}' "$FAKE_CLASSES" > "$FAKE_CLASSES.n"
mv "$FAKE_CLASSES.n" "$FAKE_CLASSES"
: > "$FAKE_TC_CLASS_IGNORE_CHANGE"
run_engine apply
rm -f "$FAKE_TC_CLASS_IGNORE_CHANGE"
grep -q 'shaping-failed' "$STATE/status.json" || fail "ceil readback failure was hidden"
[ ! -s "$STATE/plan.applied.tsv" ] || fail "ceil readback failure published an applied plan"
finish "leaf and ceil drift are checked and repaired without replacing the HTB root"

begin "quick failures interrupt old votes and low-flow duration"
for failure_case in all-failed helper-error helper-invalid; do
    reset_quick_fixtures
    cfg_down=145000 cfg_autorate=1 cfg_auto_min=20000 cfg_auto_max=150000
    write_config
    rm -f "$STATE/autorate.rate"
    run_engine apply
    printf 'v4 0 0 0\no 99900\nr 99000 0 0\nf 99000\nt 203.0.113.250 30 1 99900\nt 2.2.2.2 40 1 99900\nt 3.3.3.3 50 1 99900\n' > "$STATE/autorate.state"
    case "$failure_case" in
        all-failed) printf '0 3 0 0 203.0.113.250:1:-,2.2.2.2:1:-,3.3.3.3:1:-\n' > "$FAST_RTT_OUTPUT" ;;
        helper-error) printf '1\n' > "$WORK/fast-rtt.rc" ;;
        helper-invalid) printf 'bad 3 0 0 detail\n' > "$FAST_RTT_OUTPUT" ;;
    esac
    test_engine_script="$WORK/qos-corrections.sh"
    reset_logs
    run_engine quick-failure
    [ "$?" -eq 0 ] || fail "$failure_case retained a vote/window or changed the rate"
    unset test_engine_script
    [ "$(count_writes)" -eq 0 ] || fail "$failure_case changed the kernel"
done
finish "failed rounds clear evidence and retain the ten-second retry"

begin "actual 2.1M WAN flow reaches both quick and slow decisions"
for flow in 2100 1999; do
    reset_quick_fixtures
    rm -f "$STATE/autorate.rate" "$STATE/autorate.state"
    write_signals 0 30
    run_engine apply
    printf 'v4 0 0 0\no 100000\nr 99000 0 0\nt 203.0.113.250 30 0 100000\nt 2.2.2.2 40 0 100000\nt 3.3.3.3 50 0 100000\n' > "$STATE/autorate.state"
    test_engine_script="$WORK/qos-corrections.sh"
    reset_logs
    run_engine quick-flow "$flow"
    [ "$?" -eq 0 ] || fail "$flow quick flow failed before its duration"
    unset test_engine_script
    expected_rate=145000
    [ "$flow" != 2100 ] || expected_rate=123250
    [ "$(class_rate_of "$TEST_IFB" 1:30)" = "${expected_rate}kbit" ] || fail "$flow quick flow used rounded percentage"
done
reset_quick_fixtures
for flow in 2100 1999; do
    write_signals "$((flow * 125))" 140
    printf '{"ts":1791900000,"state":"normal","pub":{"rtt_ms":140,"detail":"203.0.113.250:0:130,2.2.2.2:0:140,3.3.3.3:0:150"}}\n' > "$WORK/watch.json"
    printf '145000 1791900000\n' > "$STATE/autorate.rate"
    printf 'v4 0 0 0\no 100000\nr 99000 0 0\nt 203.0.113.250 30 0 100000\nt 2.2.2.2 40 0 100000\nt 3.3.3.3 50 0 100000\n' > "$STATE/autorate.state"
    test_engine_script="$WORK/qos-corrections.sh"
    run_engine slow-flow "$flow"
    [ "$?" -eq 0 ] || fail "$flow slow decision lost actual WAN kbit"
done
reset_quick_fixtures
run_engine observations
[ "$?" -eq 0 ] || fail "same-centisecond observation cursor reread saved state"
unset test_engine_script cfg_auto_min cfg_auto_max
finish "2.1M lasts two seconds before voting and observation IDs advance in the parent shell"
fi

# QOS_CORRECTIONS_END
reset_quick_fixtures
unset cfg_engine cfg_block cfg_shaping cfg_down cfg_up cfg_autorate cfg_rules
: > "$FAKE_QDISC"; : > "$FAKE_LINKS"; : > "$FAKE_CLASSES"; : > "$FAKE_FILTER"
rm -f "$STATE/plan.applied.tsv" "$STATE/sqm.applied" "$STATE/autorate.state" "$STATE/autorate.rate"

cat > "$WORK/failure-repairs.sh" <<'STUB'
#!/bin/sh
. "${DEVMON_NET_DIR%/*}/net-functions.sh"
load_config
case "$1" in
    restore-failed)
        write_txq() { return 1; }
        apply_net
        ;;
    driver-refuses)
        write_txq() { return 0; }
        apply_net
        ;;
    baseline-failed)
        mkdir "$STATE_DIR/txq6.baseline.tmp"
        apply_net
        rc=$?
        rmdir "$STATE_DIR/txq6.baseline.tmp"
        exit "$rc"
        ;;
    toggle-failed)
        mv "$HNAT_DIR/qos_toggle" "$HNAT_DIR/qos_toggle.saved"
        mkdir "$HNAT_DIR/qos_toggle"
        apply_net
        rc=$?
        rmdir "$HNAT_DIR/qos_toggle"
        mv "$HNAT_DIR/qos_toggle.saved" "$HNAT_DIR/qos_toggle"
        exit "$rc"
        ;;
    rate-write|rate-rename)
        failure_mode=$1
        if [ "$failure_mode" = rate-write ]; then
            mkdir "$AUTORATE_RATE_FILE.tmp.$$"
        else
            mv() {
                [ "${2:-}" != "$AUTORATE_RATE_FILE" ] || return 1
                command mv "$@"
            }
        fi
        # Source the complete entry point in the same process, so the temporary
        # filename uses its actual PID and setrate runs its normal dispatch.
        set -- setrate 55000
        . "$DEVMON_TEST_ENGINE"
        ;;
    quick-rate-write|quick-rate-rename)
        failure_mode=$1
        if [ "$failure_mode" = quick-rate-write ]; then
            mkdir "$AUTORATE_RATE_FILE.tmp.$$"
        else
            mv() {
                [ "${2:-}" != "$AUTORATE_RATE_FILE" ] || return 1
                command mv "$@"
            }
        fi
        effective_down_kbit=60000
        quick_detail='203.0.113.250:0:100,2.2.2.2:0:110'
        quick_rtt_ms=105
        quick_rx_kbit=60000
        quick_decide 60000
        rc=$?
        publish_status active
        exit "$rc"
        ;;
    lock-busy|lock-command-failed)
        lock_fixture_rc=1
        [ "$1" != lock-command-failed ] || lock_fixture_rc=2
        flock() { return "$lock_fixture_rc"; }
        "$SLEEP_CMD" 0 >/dev/null
        if rate_lock_acquire; then exit 1; fi
        [ "$rlock_tries" = 50 ]
        ;;
    setrate-lock-busy)
        flock() {
            case "$*" in
                "-n 7") return 1 ;;
                "-s 8") return 0 ;;
            esac
            return 2
        }
        set -- setrate "${2:-}"
        . "$DEVMON_TEST_ENGINE"
        ;;
    observed-status)
        publish_status active
        ;;
    kick-awk-failed)
        awk() {
            case " $* " in *" entry_file="*) return 2 ;; esac
            command awk "$@"
        }
        apply_net
        ;;
esac
STUB

reset_failure_fixtures() {
    reset_queues
    reset_quick_fixtures
    : > "$FAKE_QDISC"; : > "$FAKE_LINKS"; : > "$FAKE_CLASSES"; : > "$FAKE_FILTER"
    : > "$FAKE_IPT.filter"; : > "$FAKE_IPT.mangle"
    rm -f "$STATE/plan.applied.tsv" "$STATE/sqm.applied" "$STATE/autorate.state" \
        "$STATE/autorate.rate" "$STATE/qos.applied" "$STATE/qos.expected" \
        "$STATE/qos.prev" "$STATE/txq6.baseline" "$STATE/mark.mode" \
        "$STATE/shaping.pending" "$STATE/kick.pending" "$WORK/stats.redirect"
    : > "$HNAT/all_entry"
    unset cfg_wan
    cfg_engine=net cfg_block=0 cfg_shaping=0 cfg_down=0 cfg_up=0 cfg_autorate=0 cfg_rules=""
    set_epoch 1791900000
    write_signals 0 30
}

begin "interrupted owned class updates remain retryable and releasable"
for update_dev in "$TEST_WAN" "$TEST_IFB"; do
    for update_failure in leaf readback; do
        for recovery in retry stop; do
            reset_failure_fixtures
            cfg_shaping=1
            if [ "$update_dev" = "$TEST_WAN" ]; then cfg_up=30000; else cfg_down=30000; fi
            write_config
            run_engine apply || fail "$update_dev baseline failed"
            old_owner=$(cat "$STATE/sqm.applied")
            if [ "$update_dev" = "$TEST_WAN" ]; then cfg_up=40000; else cfg_down=40000; fi
            write_config
            if [ "$update_failure" = leaf ]; then
                awk -F'\t' -v d="$update_dev" '!($2==d && $3=="fq_codel")' "$FAKE_QDISC" > "$FAKE_QDISC.n"
                mv "$FAKE_QDISC.n" "$FAKE_QDISC"
                FAKE_TC_LEAF_FAIL_DEV="$update_dev" run_engine apply
            else
                FAKE_TC_AFTER_CLASS_FAIL_FILE="$WORK/qdisc-fail-once" run_engine apply
            fi
            [ "$?" -ne 0 ] || fail "$update_dev $update_failure returned active"
            [ "$(class_rate_of "$update_dev" 1:30)" = 40000kbit ] || fail "$update_dev class write failure was not reached"
            [ "$(cat "$STATE/sqm.applied")" = "$old_owner" ] || fail "failed update changed the confirmed marker"
            [ -s "$STATE/shaping.pending" ] || fail "failed update has no retry ownership"
            [ ! -s "$STATE/plan.applied.tsv" ] || fail "failed update cached success"
            run_engine "$([ "$recovery" = retry ] && echo apply || echo stop)"
            [ "$?" = 0 ] || fail "$update_dev $update_failure $recovery failed"
            if [ "$recovery" = retry ]; then
                [ "$(class_rate_of "$update_dev" 1:30)" = 40000kbit ] || fail "retry did not confirm the requested rate"
                reset_logs
                run_engine apply
                [ "$(count_writes)" = 0 ] || fail "successful retry did not settle"
                run_engine stop || fail "stop after retry failed"
            fi
            grep -q 'htb' "$FAKE_QDISC" && fail "$update_dev $update_failure left HTB after stop"
            [ ! -s "$STATE/shaping.pending" ] || fail "released update retained pending ownership"
        done
    done
done
# A journal authorizes only the old/requested rates, never a third-party edit.
reset_failure_fixtures
cfg_shaping=1; cfg_up=30000; write_config
run_engine apply
cfg_up=40000; write_config
FAKE_TC_AFTER_CLASS_FAIL_FILE="$WORK/qdisc-fail-once" run_engine apply
awk -F'\t' -v OFS='\t' '$3=="1:30" {$4="45000kbit"; $5="45000kbit"} {print}' "$FAKE_CLASSES" > "$FAKE_CLASSES.n"
mv "$FAKE_CLASSES.n" "$FAKE_CLASSES"
reset_logs
run_engine stop
[ "$?" -ne 0 ] || fail "pending update adopted an unrelated class rate"
[ "$(count_writes)" = 0 ] || fail "pending update deleted the foreign rate"
[ -s "$STATE/shaping.pending" ] || fail "foreign drift discarded pending ownership"
finish "WAN and IFB leaf/readback failures keep old and requested rate evidence"

begin "an IFB rate drift without a pending update retains its owned path"
for release_entry in apply stop; do
    reset_failure_fixtures
    cfg_shaping=1; cfg_down=60000; write_config
    run_engine apply || fail "IFB drift baseline failed"
    owner_before=$(cat "$STATE/sqm.applied")
    [ ! -s "$STATE/shaping.pending" ] || fail "baseline left pending evidence"
    awk -F'\t' -v OFS='\t' -v d="$TEST_IFB" '$2==d && $3=="1:30" {$4="45000kbit"; $5="45000kbit"} {print}' \
        "$FAKE_CLASSES" > "$FAKE_CLASSES.n"
    mv "$FAKE_CLASSES.n" "$FAKE_CLASSES"
    # Preserve even a reachable shared filter while rejecting the changed tree.
    printf '%s\t60\tffff:\t%s\t800::61\n' "$TEST_WAN" "$TEST_IFB" >> "$FAKE_FILTER"
    cp "$FAKE_FILTER" "$WORK/drift.filters"
    cp "$FAKE_QDISC" "$WORK/drift.qdiscs"
    cfg_down=0; write_config
    for attempt in 1 2; do
        reset_logs
        run_engine "$release_entry"
        [ "$?" -ne 0 ] || fail "$release_entry accepted IFB drift without pending"
        [ "$(count_writes)" = 0 ] || fail "$release_entry wrote a drifted path"
        cmp -s "$FAKE_FILTER" "$WORK/drift.filters" || fail "IFB drift lost redirects"
        cmp -s "$FAKE_QDISC" "$WORK/drift.qdiscs" || fail "IFB drift lost qdiscs"
        grep -qx "$TEST_IFB" "$FAKE_LINKS" || fail "IFB drift lost its link"
        [ "$(cat "$STATE/sqm.applied")" = "$owner_before" ] || fail "IFB drift lost owner"
        grep -q 'shaping-down-release-ownership-drift' "$STATE/status.json" || fail "IFB drift lacked reason"
    done
    awk -F'\t' -v OFS='\t' -v d="$TEST_IFB" '$2==d && $3=="1:30" {$4="60000kbit"; $5="60000kbit"} {print}' \
        "$FAKE_CLASSES" > "$FAKE_CLASSES.n"
    mv "$FAKE_CLASSES.n" "$FAKE_CLASSES"
    # The shared reference has its own owner; remove it before our release retry.
    awk -F'\t' '$5!="800::61"' "$FAKE_FILTER" > "$FAKE_FILTER.n"
    mv "$FAKE_FILTER.n" "$FAKE_FILTER"
    run_engine "$release_entry" || fail "restored IFB rate did not release"
    grep -qx "$TEST_IFB" "$FAKE_LINKS" && fail "restored IFB survived release"
    grep -q "$TEST_IFB" "$FAKE_FILTER" && fail "restored IFB redirect survived release"
    reset_logs
    run_engine "$release_entry" || fail "released path retry failed"
    [ "$(count_writes)" = 0 ] || fail "released path did not settle"
done
finish "no-pending drift refuses teardown and restored ownership releases normally"

begin "redirect ownership requires one complete stolen Egress catch-all node"
for redirect_variant in Ingress unstolen extra-match extra-action partial nou32 protocol handle; do
    reset_failure_fixtures
    cfg_shaping=1; cfg_down=60000; write_config
    printf '%s devmon-stats\n' "$TEST_WAN" > "$WORK/stats.redirect"
    redirect_protocol=all; redirect_handle=800::60
    [ "$redirect_variant" != protocol ] || redirect_protocol=ip
    [ "$redirect_variant" != handle ] || redirect_handle=800:
    printf '%s\t60\tffff:\tdevmon-stats\t%s\t%s\t00000000/00000000 at 0\t%s\n' \
        "$TEST_WAN" "$redirect_handle" "$redirect_protocol" "$redirect_variant" > "$FAKE_FILTER"
    printf 'qdisc\t%s\tingress\tffff:\tparent\tffff:fff1\n' "$TEST_WAN" > "$FAKE_QDISC"
    cp "$FAKE_FILTER" "$WORK/foreign.redirect"
    reset_logs
    run_engine apply
    [ "$?" -ne 0 ] || fail "$redirect_variant stats redirect was claimed"
    cmp -s "$FAKE_FILTER" "$WORK/foreign.redirect" || fail "$redirect_variant foreign node was deleted"
    grep -qE '^tc filter (del|add)' "$TC_LOG" && fail "$redirect_variant handoff wrote filters"
    # The shaping release path must reject the same malformed node at prio10.
    awk -F'\t' -v OFS='\t' -v twin="$TEST_IFB" '{$2=10; $4=twin; if($5!="800:") $5="800::10"; print}' "$FAKE_FILTER" > "$FAKE_FILTER.n"
    mv "$FAKE_FILTER.n" "$FAKE_FILTER"
    printf '%s\n' "$TEST_IFB" > "$FAKE_LINKS"
    cp "$FAKE_FILTER" "$WORK/foreign.redirect"
    run_engine stop
    cmp -s "$FAKE_FILTER" "$WORK/foreign.redirect" || fail "$redirect_variant shaping node was deleted"
    grep -qx "$TEST_IFB" "$FAKE_LINKS" || fail "$redirect_variant foreign IFB was deleted"
done
finish "Ingress partial nodes and additional actions or matches retain their objects"

if [ "${DEVMON_NET_OWNERSHIP_ONLY:-0}" = 1 ]; then
    echo "kept test work: $WORK"
    [ "$failures" = 0 ] && { echo 'net ownership regression tests PASSED'; exit 0; }
    echo "$failures assertion(s) failed"
    exit 1
fi

begin "queue restoration failures retain the cap and retry record"
reset_failure_fixtures
cfg_rules="$RULE_CAP" write_config
run_engine apply
cfg_rules="" write_config
test_engine_script="$WORK/failure-repairs.sh"
run_engine restore-failed
[ "$?" -ne 0 ] || fail "failed restore returned success"
unset test_engine_script
grep -q '^6' "$STATE/qos.applied" || fail "failed restore discarded its queue entry"
[ -s "$STATE/txq6.baseline" ] || fail "failed restore discarded its baseline"
[ "$(state_of)" = error ] || fail "failed restore was reported as active"
run_engine apply
[ "$(queue_line 6)" = '0 0 0 0 0 0 0' ] || fail "retry did not restore the pristine queue"
[ ! -s "$STATE/qos.applied" ] || fail "released queue still marked applied"
reset_logs
run_engine apply
[ "$(count_writes)" = 0 ] || fail "released queue did not settle"
finish "the restore retry preserves the original queue line"

begin "QoS chain flush and deletion errors survive until retry"
for fail_op in -F -X; do
    reset_failure_fixtures
    cfg_rules="$RULE_CAP" write_config
    run_engine apply
    cfg_rules="" write_config
    FAKE_QOS_FAIL_OP="$fail_op" run_engine apply
    [ "$?" -ne 0 ] || fail "$fail_op failure returned success"
    [ "$(state_of)" = error ] || fail "$fail_op failure was hidden"
    grep -q 'DEVMON_QOS' "$FAKE_IPT.mangle" || fail "$fail_op removed failed chain state"
    [ -s "$STATE/qos.applied" ] || fail "$fail_op discarded the cap entry"
    run_engine apply
    [ "$(queue_line 6)" = '0 0 0 0 0 0 0' ] || fail "$fail_op retry left a cap"
done
finish "chain release failures report errors and converge"

begin "QoS drift compares destination target mark and mask"
for drift in destination target qid mask hook; do
    reset_failure_fixtures
    cfg_rules="$RULE_CAP" write_config
    run_engine apply
    awk -F'\t' -v OFS='\t' -v drift="$drift" '
        $1 == "rule" && $2 == "DEVMON_QOS" {
            if (drift == "destination") $7="198.51.100.64/26"
            if (drift == "target") $6="RETURN"
            if (drift == "qid") $9="7/0xf"
            if (drift == "mask") $9="6/0xff"
        }
        $1 == "jump" && $3 == "DEVMON_QOS" && drift == "hook" {$2="OTHER"}
        {print}
    ' "$FAKE_IPT.mangle" > "$FAKE_IPT.mangle.n"
    mv "$FAKE_IPT.mangle.n" "$FAKE_IPT.mangle"
    reset_logs
    run_engine apply
    grep -q -- '-A DEVMON_QOS -d 192.0.2.64/26 -j MARK --set-xmark 6/0xf' "$IPT_LOG" \
        || fail "$drift drift passed the steady predicate"
    reset_logs
    run_engine apply
    [ "$(count_writes)" = 0 ] || fail "$drift repair did not settle"
done
finish "same rule counts cannot hide a changed selector or mark"

begin "baseline toggle and driver readback failures cannot publish a cap"
for failure_mode in baseline-failed toggle-failed driver-refuses; do
    reset_failure_fixtures
    cfg_rules="$RULE_CAP" write_config
    test_engine_script="$WORK/failure-repairs.sh"
    run_engine "$failure_mode"
    [ "$?" -ne 0 ] || fail "$failure_mode returned success"
    unset test_engine_script
    [ "$(state_of)" = error ] || fail "$failure_mode was hidden"
    [ ! -s "$STATE/plan.applied.tsv" ] || fail "$failure_mode published an applied plan"
    if [ "$failure_mode" = driver-refuses ]; then
        [ -s "$STATE/qos.applied" ] || fail "refused cap lost its recovery record"
    fi
    run_engine apply
    [ "$(queue_line 6)" = '0 0 0 1 40000 4 0' ] || fail "$failure_mode did not recover"
    reset_logs
    run_engine apply
    [ "$(count_writes)" = 0 ] || fail "$failure_mode recovery churned"
done
finish "only confirmed queue caps become active"

begin "HTB default and class parent are checked against real tc attributes"
reset_failure_fixtures
cfg_shaping=1 cfg_down=60000 cfg_up=30000 cfg_autorate=1 write_config
run_engine apply
awk -F'\t' -v OFS='\t' -v d="$TEST_IFB" '$2 == d && $5 == "root" {$7="0"} {print}' "$FAKE_QDISC" > "$FAKE_QDISC.n"
mv "$FAKE_QDISC.n" "$FAKE_QDISC"
reset_logs
run_engine setrate 55000
[ "$?" -ne 0 ] || fail "HTB default 0 allowed the live writer"
[ "$(count_writes)" = 0 ] || fail "invalid default live check wrote the kernel"
run_engine apply
[ "$(state_of)" = error ] || fail "HTB default drift was reported active"
grep -q 'shaping-root-default-drift' "$STATE/status.json" || fail "default drift had no actionable error"
grep -qE '^tc qdisc replace .* root' "$TC_LOG" && fail "default drift replaced a live root"
awk -F'\t' -v OFS='\t' -v d="$TEST_IFB" '$2 == d && $5 == "root" {$7="0x30"} {print}' "$FAKE_QDISC" > "$FAKE_QDISC.n"
mv "$FAKE_QDISC.n" "$FAKE_QDISC"
awk -F'\t' -v OFS='\t' -v d="$TEST_IFB" '$2 == d && $3 == "1:30" {$6="1:10"} {print}' "$FAKE_CLASSES" > "$FAKE_CLASSES.n"
mv "$FAKE_CLASSES.n" "$FAKE_CLASSES"
reset_logs
run_engine setrate 55000
[ "$?" -ne 0 ] || fail "class below an extra cap allowed the live writer"
[ "$(count_writes)" = 0 ] || fail "wrong-parent live check wrote the kernel"
run_engine apply
[ "$(class_write_count)" = 1 ] || fail "class-parent repair did not change just the class"
reset_logs
run_engine apply
[ "$(count_writes)" = 0 ] || fail "class-parent repair did not settle"
finish "default drift fails safely and root-class drift repairs one class"

begin "release failures retain owned WAN and IFB objects until retry"
reset_failure_fixtures
cfg_shaping=1
write_config
printf '%s\t10\tffff:\tforeign-ifb\n%s\t60\tffff:\t%s\n' "$TEST_WAN" "$TEST_WAN" "$TEST_IFB" > "$FAKE_FILTER"
printf '%s\n' "$TEST_IFB" > "$FAKE_LINKS"
reset_logs
run_engine apply
[ "$(count_writes)" = 0 ] || fail "mixed filter records were falsely claimed"
grep -q 'foreign-ifb' "$FAKE_FILTER" || fail "mixed record deleted foreign priority 10"
printf '%s\t10\tffff:\t%s-suffix\n' "$TEST_WAN" "$TEST_IFB" > "$FAKE_FILTER"
reset_logs
run_engine apply
[ "$(count_writes)" = 0 ] || fail "IFB name prefix was falsely claimed"
grep -q "$TEST_IFB-suffix" "$FAKE_FILTER" || fail "IFB prefix deleted foreign filter"
for release_case in wan-fail wan-ignore ifb-fail ifb-ignore; do
    reset_failure_fixtures
    cfg_shaping=1 cfg_down=60000 cfg_up=30000 cfg_autorate=1
    write_config
    run_engine apply
    owner_before=$(cat "$STATE/sqm.applied")
    cfg_down=0 cfg_up=0 write_config
    case "$release_case" in
        wan-fail) FAKE_TC_DELETE_FAIL="qdisc:$TEST_WAN" run_engine apply ;;
        wan-ignore) FAKE_TC_DELETE_IGNORE="qdisc:$TEST_WAN" run_engine apply ;;
        ifb-fail) FAKE_IP_DELETE_FAIL=1 run_engine apply ;;
        ifb-ignore) FAKE_IP_DELETE_IGNORE=1 run_engine apply ;;
    esac
    [ "$?" -ne 0 ] || fail "$release_case returned success"
    [ "$(cat "$STATE/sqm.applied")" = "$owner_before" ] || fail "$release_case discarded ownership"
    [ "$(state_of)" = error ] || fail "$release_case was hidden"
    run_engine apply
    [ "$(state_of)" = idle ] || fail "$release_case retry did not release shaping"
    [ ! -s "$STATE/autorate.rate" ] || fail "$release_case kept the obsolete adaptive rate"
    reset_logs
    run_engine apply
    [ "$(count_writes)" = 0 ] || fail "$release_case zero state churned"
done
finish "static zero releases an adaptive cap and preserves failed ownership"

begin "failed rate persistence rolls back setrate and quick decisions"
cat > "$WORK/repair-autorate.sh" <<'STUB'
#!/bin/sh
printf 'changed-decision\n' > "$DEVMON_AUTORATE_STATE"
printf '55000 lower\n'
STUB
for failure_mode in rate-write rate-rename quick-rate-write quick-rate-rename; do
    reset_failure_fixtures
    cfg_shaping=1 cfg_down=60000 cfg_up=30000 cfg_autorate=1 write_config
    run_engine apply
    printf 'original-decision\n' > "$STATE/autorate.state"
    test_engine_script="$WORK/failure-repairs.sh"
    test_autorate_script="$WORK/repair-autorate.sh"
    reset_logs
    run_engine "$failure_mode"
    [ "$?" -ne 0 ] || fail "$failure_mode returned success"
    unset test_engine_script test_autorate_script
    [ "$(class_rate_of "$TEST_IFB" 1:30)" = 60000kbit ] || fail "$failure_mode retained the new class rate"
    [ "$(cat "$STATE/sqm.applied")" = "1 $TEST_WAN 60000 30000" ] || fail "$failure_mode left an incoherent owner marker"
    grep -q '^60000 ' "$STATE/autorate.rate" || fail "$failure_mode changed the last confirmed rate"
    [ "$(cat "$STATE/autorate.state")" = original-decision ] || fail "$failure_mode retained failed decision memory"
    grep -q 'autorate-rate-state' "$STATE/status.json" || fail "$failure_mode did not report persistence failure"
    for rate_tmp in "$STATE"/autorate.rate.tmp.*; do
        [ ! -d "$rate_tmp" ] || rmdir "$rate_tmp"
    done
done
finish "persistence errors restore class marker rate and decision memory"

begin "unavailable transaction locks exit within their retry budget"
for lock_case in lock-busy lock-command-failed; do
    reset_failure_fixtures
    test_engine_script="$WORK/failure-repairs.sh"
    run_engine "$lock_case"
    [ "$?" = 0 ] || fail "$lock_case did not stop at 50 attempts"
    unset test_engine_script
done
finish "lock contention and command failures cannot spin forever"

begin "observed block status retains failed deletions and actual hooks"
reset_failure_fixtures
cfg_block=1 cfg_rules="$RULE_BLOCK"
write_config
run_engine apply
FAKE_DELETE_FAIL=1 run_engine stop
[ "$?" -ne 0 ] || fail "failed block stop returned success"
[ "$(block_state_of)" = error ] || fail "failed block stop was shown active"
cfg_rules="" write_config
FAKE_DELETE_FAIL=1 run_engine apply
grep -q '"applied":\[\]' "$STATE/status.json" || fail "removed plan still reported a wanted install"
for status_file in "$STATE/status.json" "$WORK/block-view/status.json"; do
    grep -q '"observed_blocks":\[{"detail":"192.0.2.64/26","mac":"-","wan_dev":"devmontestwan0","target":"REJECT","full_scope":true,"extra_matches":""}\]' "$status_file" \
        || fail "failed deletion missing from $status_file"
    grep -q '"block_hook_copies":1,"block_readback_error":false' "$status_file" \
        || fail "failed deletion did not preserve actual hook evidence"
done
cfg_rules="$RULE_BLOCK" write_config
for hook_case in missing wrong; do
    awk -F'\t' -v OFS='\t' -v mode="$hook_case" '
        $1 == "jump" && $3 == "DEVMON_BLOCK" {
            if(mode == "missing") next
            $2="OTHER"
        } {print}
    ' "$FAKE_IPT.filter" > "$FAKE_IPT.filter.n"
    mv "$FAKE_IPT.filter.n" "$FAKE_IPT.filter"
    test_engine_script="$WORK/failure-repairs.sh"
    run_engine observed-status
    unset test_engine_script
    grep -q '"block_hook_copies":0' "$STATE/status.json" || fail "$hook_case hook counted effective"
    [ "$(block_state_of)" = error ] || fail "$hook_case hook reported blocking active"
done
test_engine_script="$WORK/failure-repairs.sh"
FAKE_BLOCK_READ_FAIL=1 run_engine observed-status
unset test_engine_script
grep -q '"block_readback_error":true' "$STATE/status.json" || fail "read failure reported successful empty observation"
[ "$(block_state_of)" = error ] || fail "read failure reported successful unblocked state"
finish "observations distinguish residual rules missing hooks and unreadable state"

begin "WAN changes and partial first installs release their recorded owner"
reset_failure_fixtures
cfg_shaping=1 cfg_down=60000 cfg_up=30000
write_config
run_engine apply
cfg_wan=devmontestwan1
write_config
FAKE_TC_DELETE_FAIL="qdisc:$TEST_WAN" run_engine stop
[ "$?" -ne 0 ] || fail "old WAN delete failure returned stopped"
grep -q "$TEST_WAN" "$STATE/sqm.applied" || fail "failed old-WAN stop discarded owner"
run_engine stop
[ "$?" = 0 ] || fail "old-WAN stop retry failed"
grep -q "htb" "$FAKE_QDISC" && fail "WAN change stop left an old HTB"
[ ! -s "$FAKE_FILTER" ] || fail "WAN change stop left old redirect"
reset_failure_fixtures
cfg_shaping=1 cfg_up=30000
write_config
FAKE_TC_CLASS_FAIL=1 run_engine apply
[ "$?" -ne 0 ] || fail "first class failure returned active"
grep -q "root $TEST_WAN" "$STATE/shaping.pending" || fail "partial root has no pending owner"
run_engine stop
[ "$?" = 0 ] || fail "partial root stop failed"
grep -q "htb" "$FAKE_QDISC" && fail "partial root survived stop"
reset_failure_fixtures
cfg_shaping=1 cfg_down=60000
write_config
FAKE_TC_CLASS_FAIL=1 run_engine apply
[ "$?" -ne 0 ] || fail "partial IFB install returned active"
[ -s "$STATE/shaping.pending" ] || fail "partial IFB install lost its journal"
run_engine apply
[ "$?" = 0 ] || fail "partial IFB install did not retry successfully"
reset_logs
run_engine apply
[ "$(count_writes)" = 0 ] || fail "partial-install retry did not settle"
finish "old and pending ownership survive failures and release safely"

begin "kick read and write failures retry without caching success"
for kick_failure in write read awk; do
    reset_failure_fixtures
    cfg_block=1 cfg_rules="$RULE_BLOCK"
    write_config
    printf 'index=17 state=BIND 192.0.2.65:50100->203.0.113.8:443\nindex=18 state=BIND 198.51.100.65:50100->203.0.113.8:443\n' > "$HNAT/all_entry"
    case "$kick_failure" in
        write) rm "$HNAT/hnat_entry"; mkdir "$HNAT/hnat_entry" ;;
        read) rm "$HNAT/all_entry" ;;
        awk) test_engine_script="$WORK/failure-repairs.sh" ;;
    esac
    if [ "$kick_failure" = awk ]; then run_engine kick-awk-failed; else run_engine apply; fi
    [ "$?" -ne 0 ] || fail "$kick_failure kick failure returned success"
    unset test_engine_script
    [ ! -s "$STATE/plan.applied.tsv" ] || fail "$kick_failure kick failure cached success"
    if [ "$kick_failure" != read ]; then
        [ -f "$STATE/kick.pending" ] || fail "$kick_failure kick failure lost pending evidence"
    fi
    if [ "$kick_failure" = write ]; then rmdir "$HNAT/hnat_entry"; : > "$HNAT/hnat_entry"; fi
    printf 'index=17 state=BIND 192.0.2.65:50100->203.0.113.8:443\nindex=18 state=BIND 198.51.100.65:50100->203.0.113.8:443\n' > "$HNAT/all_entry"
    run_engine apply
    [ "$?" = 0 ] || fail "$kick_failure kick retry failed"
    [ "$(cat "$HNAT/hnat_entry")" = '3 17' ] || fail "$kick_failure retry cleared a foreign flow"
    [ ! -e "$STATE/kick.pending" ] || fail "$kick_failure retry retained completed evidence"
done
finish "kick failures preserve retry and only clear matching BIND entries"
reset_failure_fixtures
cfg_block=1 cfg_rules="$RULE_BLOCK"
write_config
awk 'BEGIN {for(i=1;i<=130;i++) print "index=" i " state=BIND 192.0.2.65:50100->203.0.113.8:443"}' > "$HNAT/all_entry"
run_engine apply
[ "$?" -ne 0 ] || fail "kick budget reported complete with remaining entries"
[ "$(cat "$HNAT/hnat_entry")" = '3 128' ] || fail "kick exceeded its 128-write budget"
[ -f "$STATE/kick.pending" ] || fail "kick budget lost unfinished evidence"
printf 'index=129 state=BIND 192.0.2.65:50100->203.0.113.8:443\nindex=130 state=BIND 192.0.2.65:50100->203.0.113.8:443\n' > "$HNAT/all_entry"
run_engine apply
[ "$?" = 0 ] && [ ! -e "$STATE/kick.pending" ] || fail "remaining kick entries did not complete on retry"

begin "extra block conditions are observed as partial and repaired exactly"
for extra_condition in '-d 203.0.113.8/32' '-p tcp --dport 443' '! -s 192.0.2.64/26'; do
    reset_failure_fixtures
    cfg_block=1 cfg_rules="$RULE_BLOCK"
    write_config
    run_engine apply
    awk -F'\t' -v OFS='\t' -v extra="$extra_condition" '$1=="rule" && $2=="DEVMON_BLOCK" {$10=extra} {print}' "$FAKE_IPT.filter" > "$FAKE_IPT.filter.n"
    mv "$FAKE_IPT.filter.n" "$FAKE_IPT.filter"
    test_engine_script="$WORK/failure-repairs.sh"
    run_engine observed-status
    unset test_engine_script
    grep -q '"full_scope":false' "$STATE/status.json" || fail "$extra_condition was reported full scope"
    [ "$(block_state_of)" = error ] || fail "$extra_condition was reported active"
    run_engine apply
    [ "$?" = 0 ] || fail "$extra_condition repair failed"
    grep -q '"full_scope":true,"extra_matches":""' "$STATE/status.json" || fail "$extra_condition repair left partial rule"
    reset_logs
    run_engine apply
    [ "$(count_writes)" = 0 ] || fail "$extra_condition repair did not settle"
done
finish "destination protocol port and negation cannot count full-device blocking"
reset_failure_fixtures
cfg_block=1 cfg_rules="$RULE_BLOCK"
write_config
run_engine apply
awk -F'\t' -v OFS='\t' '$1=="rule" && $2=="DEVMON_BLOCK" {$10="--reject-with icmp-port-unreachable"} {print}' "$FAKE_IPT.filter" > "$FAKE_IPT.filter.n"
mv "$FAKE_IPT.filter.n" "$FAKE_IPT.filter"
reset_logs
run_engine apply
[ "$?" = 0 ] && [ "$(count_writes)" = 0 ] || fail "canonical REJECT rendering drifted"

begin "redirect handoff deletes only the canonical private handle"
reset_failure_fixtures
cfg_shaping=1 cfg_down=60000
write_config
printf '%s devmon-stats\n' "$TEST_WAN" > "$WORK/stats.redirect"
printf '%s\t60\tffff:\tdevmon-stats\t800::60\n%s\t60\tffff:\tforeign-ifb\t800::61\n' "$TEST_WAN" "$TEST_WAN" > "$FAKE_FILTER"
printf 'qdisc\t%s\tingress\tffff:\tparent\tffff:fff1\n' "$TEST_WAN" > "$FAKE_QDISC"
run_engine apply
[ "$?" = 0 ] || fail "canonical stats handle handoff failed"
grep -q 'foreign-ifb' "$FAKE_FILTER" || fail "handoff deleted same-priority foreign filter"
grep -q 'handle 800::60 u32' "$TC_LOG" || fail "handoff did not delete by private handle"
run_engine stop
grep -q 'foreign-ifb' "$FAKE_FILTER" || fail "shaper stop deleted foreign filter"
for foreign_target in devmon-stats-other devmon-stats; do
    reset_failure_fixtures
    cfg_shaping=1 cfg_down=60000
    write_config
    printf '%s devmon-stats\n' "$TEST_WAN" > "$WORK/stats.redirect"
    extra_match='00000000/00000000 at 0'
    [ "$foreign_target" != devmon-stats ] || extra_match='00000001/ffffffff at 0'
    printf '%s\t60\tffff:\t%s\t800::60\tall\t%s\n' "$TEST_WAN" "$foreign_target" "$extra_match" > "$FAKE_FILTER"
    run_engine apply
    [ "$?" -ne 0 ] || fail "$foreign_target was falsely claimed"
    grep -q "$foreign_target" "$FAKE_FILTER" || fail "$foreign_target was deleted"
done
finish "prefix and extra-match redirects stay foreign in the shared namespace"

begin "duplicate block selectors retain every provenance without duplicate rules"
reset_failure_fixtures
cfg_block=1
write_config
cat > "$WORK/duplicate-block-lua" <<'STUB'
#!/bin/sh
printf 'B\t0\t198.51.100.64/26\t-\nB\t1\t198.51.100.64/26\t-\nS\t2\t2\n'
STUB
chmod +x "$WORK/duplicate-block-lua"
original_lua=$LUA_BIN
LUA_BIN="$WORK/duplicate-block-lua"
run_engine apply
[ "$?" = 0 ] || fail "duplicate provenance apply failed"
[ "$(awk -F'\t' '$1=="rule" && $2=="DEVMON_BLOCK" {n++} END {print n+0}' "$FAKE_IPT.filter")" = 1 ] \
    || fail "duplicate selector installed duplicate kernel rules"
[ "$(awk -F'\t' '$1=="block" {n++} END {print n+0}' "$STATE/applied.tsv")" = 2 ] \
    || fail "duplicate selector lost provenance"
grep -q '"rules_active":2,"installed":1' "$STATE/status.json" || fail "provenance and unique installed count disagree"
reset_logs
run_engine apply
[ "$(count_writes)" = 0 ] || fail "duplicate provenance churned"
LUA_BIN=$original_lua
finish "one selector has one kernel rule and multiple applied sources"

if [ "${DEVMON_NET_FAILURES_ONLY:-0}" = 1 ]; then
    echo "kept test work: $WORK"
    [ "$failures" = 0 ] && { echo 'net failure regression tests PASSED'; exit 0; }
    echo "$failures assertion(s) failed"
    exit 1
fi
reset_failure_fixtures
unset cfg_engine cfg_block cfg_shaping cfg_down cfg_up cfg_autorate cfg_rules

begin "engine=legacy refuses to apply and says so"
reset_queues
cfg_engine=legacy cfg_block=1 cfg_rules="$RULE_BLOCK" write_config
: > "$FAKE_IPT.filter"; : > "$FAKE_IPT.mangle"
rm -f "$STATE/plan.applied.tsv"
reset_logs
run_engine apply
rc=$?
[ "$rc" -ne 0 ] || fail "apply must fail under engine=legacy"
writes=$(count_writes)
[ "$writes" -eq 0 ] || fail "refused apply performed $writes kernel writes"
grep -q 'refusing apply' "$STATE/net.log" 2>/dev/null || fail "refusal not logged"
grep -q '"state":"disabled"' "$STATE/status.json" 2>/dev/null \
    || fail "status not disabled"
finish "legacy engine left the kernel alone"

begin "net + block: chain installed, hooked exactly once, no tc calls"
reset_queues
cfg_engine=net cfg_block=1 cfg_rules="$RULE_BLOCK" write_config
: > "$FAKE_IPT.filter"; : > "$FAKE_IPT.mangle"
rm -f "$STATE/plan.applied.tsv" "$STATE/block.target"
reset_logs
run_engine apply
grep -q 'iptables -N DEVMON_BLOCK' "$IPT_LOG" || fail "block chain not created"
grep -q 'iptables -I forwarding_rule 1 -j DEVMON_BLOCK' "$IPT_LOG" \
    || fail "chain not hooked into forwarding_rule"
grep -q 'iptables -A DEVMON_BLOCK -s 192.0.2.64/26 -o devmontestwan0 -j REJECT' "$IPT_LOG" \
    || fail "block rule not installed"
hooks=$(grep -c 'iptables -I forwarding_rule 1 -j DEVMON_BLOCK' "$IPT_LOG")
[ "$hooks" -eq 1 ] || fail "expected exactly one hook, got $hooks"
[ "$(state_of)" = "active" ] || fail "status not active (got $(state_of))"
grep -q '"installed":1' "$STATE/status.json" || fail "installed count not published"
# Reads are fine and expected (the shaping probe asks whether anything of ours
# is still there); writes are what must never happen beside the shaper.
tc_writes=$(grep -cE '^tc (qdisc|class|filter) (add|del|change|replace)' "$TC_LOG" 2>/dev/null)
[ -n "$tc_writes" ] || tc_writes=0
[ "$tc_writes" -eq 0 ] || fail "block-only apply made $tc_writes tc writes"
finish "block chain installed and read back"

begin "net + block: unchanged plan performs zero kernel writes"
reset_logs
run_engine apply
writes=$(count_writes)
[ "$writes" -eq 0 ] || fail "steady state performed $writes kernel writes"
[ "$(state_of)" = "active" ] || fail "steady state lost its state"
finish "steady state touched nothing"

begin "same-count block selector drift is detected and repaired"
for drift in address exit target; do
    awk -F'\t' -v OFS='\t' -v drift="$drift" '
        $1=="rule" && $2=="DEVMON_BLOCK" {
            if(drift=="address") $3="192.0.2.99/32"
            if(drift=="exit") $4="devmontestother0"
            if(drift=="target") $6="ACCEPT"
        } {print}
    ' "$FAKE_IPT.filter" > "$FAKE_IPT.filter.n"
    mv "$FAKE_IPT.filter.n" "$FAKE_IPT.filter"
    reset_logs
    run_engine apply
    [ "$(count_writes)" -eq 2 ] || fail "$drift should replace exactly one stale rule"
    grep -q '192.0.2.64/26.*devmontestwan0.*REJECT' "$IPT_LOG" \
        || fail "$drift did not restore the complete selector"
    reset_logs
    run_engine apply
    [ "$(count_writes)" -eq 0 ] || fail "$drift did not settle after repair"
done
finish "rule counts cannot hide selector drift"

begin "scheduled device blocks expire without removing an overlapping IP block"
reset_queues
test_identity_script="$ROOT/../ipk/data/usr/bin/devmon-identity.sh"
printf '0 02:00:00:10:00:65 192.0.2.65 overlap-client *\n0 02:00:00:10:00:77 192.0.2.77 temporary-client *\n' > "$WORK/leases"
cfg_engine=net cfg_block=1
block_ip64=$(printf '%s\n' "$RULE_BLOCK" | sed 's#192\.168\.1\.64/26#192.0.2.65/32#')
cfg_rules="$block_ip64
devmon.@rule[1]=rule
devmon.@rule[1].enable=1
devmon.@rule[1].device_id=hostname:overlap-client
devmon.@rule[1].block=1
devmon.@rule[1].time_start=12:34
devmon.@rule[1].time_end=12:35
devmon.@rule[2]=rule
devmon.@rule[2].enable=1
devmon.@rule[2].device_id=hostname:temporary-client
devmon.@rule[2].block=1
devmon.@rule[2].time_start=12:34
devmon.@rule[2].time_end=12:35"
write_config
: > "$FAKE_IPT.filter"; : > "$FAKE_IPT.mangle"
rm -f "$STATE/plan.applied.tsv"
run_engine apply
grep -q '"installed":3' "$STATE/status.json" \
    || fail "overlapping IP and device blocks should coexist"
grep -q 'DEVMON_BLOCK -s 192.0.2.77/32 -m mac --mac-source 02:00:00:10:00:77 -o devmontestwan0 -j REJECT' "$IPT_LOG" \
    || fail "the separate device was not blocked on WAN forwarding"
reset_logs
FAKE_DATE_HOUR_MINUTE='12 35' run_engine apply
grep -q '"installed":1' "$STATE/status.json" \
    || fail "scheduled expiry left the wrong number of blocks"
grep -qE '^iptables -D DEVMON_BLOCK [0-9]+$' "$IPT_LOG" \
    || fail "the expired single device was not released"
awk -F'\t' '$1=="rule" && $2=="DEVMON_BLOCK" && $3=="192.0.2.77/32" {bad=1} END {exit bad}' "$FAKE_IPT.filter" \
    || fail "expired device selector remains installed"
awk -F'\t' '$1=="rule" && $2=="DEVMON_BLOCK" && $3=="192.0.2.65/32" {found=1} END {exit !found}' "$FAKE_IPT.filter" \
    || fail "removing the MAC rule deleted the independent IP block"
reset_logs
FAKE_DATE_HOUR_MINUTE='12 35' run_engine apply
[ "$(count_writes)" -eq 0 ] || fail "expiry left rule state inconsistent"
finish "only scheduled WAN rules expired, and the surviving block settled"

begin "a failed MAC match does not fall back to blocking by IP"
reset_queues
cfg_rules='devmon.@rule[0]=rule
devmon.@rule[0].enable=1
devmon.@rule[0].device_id=hostname:temporary-client
devmon.@rule[0].block=1'
write_config
: > "$FAKE_IPT.filter"; : > "$FAKE_IPT.mangle"
rm -f "$STATE/plan.applied.tsv"
reset_logs
printf 'index=31 state=BIND 192.0.2.77:5000->192.0.2.10:443\n' > "$HNAT/all_entry"
FAKE_NO_MAC=1 run_engine apply
grep -q '"block-mac-unavailable"' "$STATE/status.json" || fail "failed MAC match was not reported"
grep -q '"block":{"enabled":1,"state":"error"' "$STATE/status.json" \
    || fail "failed MAC match was shown active"
grep -q 'iptables -A DEVMON_BLOCK -s 192.0.2.77/32 -o' "$IPT_LOG" \
    && fail "engine fell back to the IP alone"
[ ! -s "$STATE/blocked.set" ] || fail "failed block was used to kick established flows"
run_engine apply
grep -q '"block":{"enabled":1,"state":"active"' "$STATE/status.json" \
    || fail "healthy retry did not install the precise block"
FAKE_DELETE_FAIL=1 run_engine stop
grep -q '"block-hook-delete"' "$STATE/status.json" || fail "failed stop lost its reason"
grep -q '"block":{"enabled":1,"state":"error"' "$STATE/status.json" \
    || fail "failed stop was shown stopped"
run_engine stop
: > "$HNAT/all_entry"
unset test_identity_script
finish "a rejected selector did not cut traffic for the address"

begin "net + block with zero rules settles instead of churning"
# The regression: an earlier draft required the hook to be present while zero
# rules were active, but the apply path removes the chain in exactly that case,
# so the predicate could never be satisfied and every interval rewrote the
# kernel. Both halves are asserted: the first apply cleans up, the second is
# silent.
reset_queues
cfg_engine=net
cfg_block=1
cfg_rules="$RULE_BLOCK"
write_config
: > "$FAKE_IPT.filter"; : > "$FAKE_IPT.mangle"
rm -f "$STATE/plan.applied.tsv"
reset_logs
run_engine apply
grep -q 'iptables -N DEVMON_BLOCK' "$IPT_LOG" || fail "setup: chain not installed"
# Now the rules disappear from the configuration while the chain is still in
# the kernel. The next reconcile must release it, and the one after that must
# be silent.
cfg_rules=""
write_config
reset_logs
run_engine apply
grep -q 'iptables -X DEVMON_BLOCK' "$IPT_LOG" || fail "empty plan did not release the chain"
grep -q 'iptables -D forwarding_rule -j DEVMON_BLOCK' "$IPT_LOG" \
    || fail "empty plan did not remove the hook"
[ "$(state_of)" = "idle" ] || fail "empty plan should report idle (got $(state_of))"
reset_logs
run_engine apply
writes=$(count_writes)
[ "$writes" -eq 0 ] || fail "empty plan churned: $writes writes on the second apply"
finish "an empty block plan is a settled state"

begin "net + block disabled releases the chain"
reset_queues
cfg_engine=net
cfg_block=1
cfg_rules="$RULE_BLOCK"
write_config
: > "$FAKE_IPT.filter"; : > "$FAKE_IPT.mangle"
rm -f "$STATE/plan.applied.tsv"
run_engine apply
grep -q 'iptables -N DEVMON_BLOCK' "$IPT_LOG" || fail "setup: chain not installed"
# The switch goes off while the chain is still installed; the next reconcile
# must release it.
cfg_block=0
write_config
reset_logs
run_engine apply
grep -q 'iptables -X DEVMON_BLOCK' "$IPT_LOG" || fail "switch off did not release the chain"
[ "$(state_of)" = "disabled" ] || fail "status should be disabled (got $(state_of))"
finish "switch off released the chain"

begin "the established-flow kill writes only the matching HNAT entries"
# Two BIND entries carry a blocked address, one BIND entry does not, and one
# non-BIND entry carries the blocked address but cannot be carrying traffic.
reset_queues
cfg_engine=net cfg_block=1 cfg_rules="$RULE_BLOCK" write_config
# The fixture copies the supported debugfs format:
#   index=<n> state=BIND <five-tuple>
# There are no pipe separators, which is exactly what an earlier draft of the
# matcher got wrong.
cat > "$HNAT/all_entry" <<'EOF'
index=17 state=BIND 198.51.100.3:443->192.0.2.64:5000
index=18 state=BIND 198.51.100.3:443->192.0.2.200:5001
index=19 state=UNBIND 198.51.100.3:443->192.0.2.64:5002
index=20 state=BIND 198.51.100.3:443->192.0.2.90:5003
EOF
: > "$FAKE_IPT.filter"; : > "$FAKE_IPT.mangle"
rm -f "$STATE/plan.applied.tsv"
run_engine apply
# hnat_entry is a command interface, not a log: each write is a separate
# delete request and the file keeps only the last one. The observable record
# of which entries were targeted is kick.idx, and the count is published in
# the status file.
grep -qx '17' "$STATE/kick.idx" || fail "matching BIND entry not targeted"
grep -qx '20' "$STATE/kick.idx" || fail "second matching BIND entry not targeted"
grep -qx '18' "$STATE/kick.idx" && fail "unrelated entry was targeted"
grep -qx '19' "$STATE/kick.idx" && fail "non-BIND entry was targeted"
grep -q '^3 ' "$HNAT/hnat_entry" || fail "no delete command was issued"
grep -q '"deleted":2' "$STATE/status.json" || fail "kick count not published"
finish "only the blocked device's live flows were killed"

begin "a killed flow is not re-killed on the next apply"
reset_logs
run_engine apply
[ "$(state_of)" = "active" ] || fail "state lost after kick"
writes=$(count_writes)
[ "$writes" -eq 0 ] || fail "steady state after a kick performed $writes writes"
finish "the kick is a one-shot, not a loop"

# --------------------------------------------------------------- qdma cap --- #

begin "net + cap: one MARK rule per block and one capped hardware queue"
reset_queues
cfg_engine=net cfg_block=0 cfg_rules="$RULE_CAP" write_config
: > "$FAKE_IPT.filter"; : > "$FAKE_IPT.mangle"
rm -f "$STATE/plan.applied.tsv" "$STATE/qos.applied" "$STATE/mark.mode" \
    "$STATE/txq6.baseline" "$STATE/qos.prev"
reset_logs
run_engine apply
grep -q 'iptables -t mangle -N DEVMON_QOS' "$IPT_LOG" || fail "qos chain not created"
grep -q 'iptables -t mangle -A FORWARD -j DEVMON_QOS' "$IPT_LOG" \
    || fail "qos chain not hooked"
grep -q -- '-t mangle -A DEVMON_QOS -d 192.0.2.64/26 -j MARK --set-xmark 6/0xf' "$IPT_LOG" \
    || fail "mark rule missing or marking the wrong queue"
capped=$(queue_line 6)
[ "$capped" = "0 0 0 1 40000 4 0" ] \
    || fail "qdma_txq6 not capped as expected (got '$capped')"
finish "cap installed through the hardware queue"

begin "the capped queue keeps its live scheduler and the port queues stay untouched"
# The regression: the first draft wrote the qid into the scheduler field, so
# qdma_txq6 read "6 0 0 1 40000 4 0" instead of "0 0 0 1 40000 4 0". The
# driver accepts that line and re-programs which scheduler feeds the queue.
line=$(queue_line 6)
set -- $line
sched="$1"; max_en="$4"; max_rate="$5"
[ "$sched" = "0" ] || fail "scheduler field corrupted: got '$sched', expected the live value 0"
[ "$max_en" = "1" ] || fail "max_en not set"
[ "$max_rate" = "40000" ] || fail "max rate wrong: $max_rate"
qid=1
while [ "$qid" -le 5 ]; do
    line=$(queue_line "$qid")
    set -- $line
    port_max_en="$4"
    [ "$port_max_en" = "0" ] || fail "PPPQ port queue $qid was capped; it is not ours to own"
    qid=$((qid + 1))
done
finish "scheduler preserved and the reserved queues untouched"

begin "the cap appears in the status file"
grep -q '"qid":6' "$STATE/status.json" || fail "group qid not published"
grep -q '"down_kbit":40000' "$STATE/status.json" || fail "group rate not published"
grep -q '"pool":10' "$STATE/status.json" || fail "queue pool not published as 10 usable queues"
finish "status reports the hardware group"

begin "net + cap: steady state performs zero kernel writes"
reset_logs
run_engine apply
writes=$(count_writes)
[ "$writes" -eq 0 ] || fail "steady state performed $writes writes"
finish "the cap is reconciled without churn"

begin "removing the cap restores the pristine queue and drops the chain"
cfg_engine=net cfg_block=0 cfg_rules="" write_config
reset_logs
run_engine apply
[ "$(queue_line 6)" = "0 0 0 0 0 0 0" ] \
    || fail "queue not restored (got '$(queue_line 6)')"
grep -q 'iptables -t mangle -X DEVMON_QOS' "$IPT_LOG" || fail "qos chain not removed"
finish "releasing a cap gives the queue back"

# --------------------------------------------------------------- autorate --- #

begin "zero-rate shaping preserves the statistics redirect"
# The ARM target regression: policy.enabled=1 with both total rates at zero used
# to delete every WAN ingress filter. That silently removed the separate
# per-device statistics redirect, so downlink counters disappeared and the
# next stats poll rebuilt the hook. Zero-rate shaping must release only the
# engine's own priority-10 redirect to ifb-wan.
reset_queues
cfg_engine=net
cfg_block=0
cfg_shaping=1
cfg_down=0
cfg_up=0
cfg_autorate=0
cfg_rules=""
write_config
: > "$FAKE_QDISC"
: > "$FAKE_CLASSES"
printf '%s\t60\tffff:\tdevmon-stats\n' "$TEST_WAN" > "$FAKE_FILTER"
: > "$FAKE_IPT.filter"
: > "$FAKE_IPT.mangle"
rm -f "$STATE/plan.applied.tsv" "$STATE/sqm.applied"
reset_logs
run_engine apply
grep -q "^${TEST_WAN}$(printf '\t')60$(printf '\t')ffff:$(printf '\t')devmon-stats$" "$FAKE_FILTER" \
    || fail "zero-rate shaping deleted the statistics redirect"
grep -q "tc filter del dev $TEST_WAN parent ffff: prio 60" "$TC_LOG" \
    && fail "zero-rate shaping deleted the statistics owner by priority"
grep -q "tc filter del dev $TEST_WAN parent ffff:$" "$TC_LOG" \
    && fail "zero-rate shaping still used a broad ingress filter delete"
tc_writes=$(grep -cE '^tc (qdisc|class|filter) (add|del|change|replace)' "$TC_LOG" 2>/dev/null)
[ -n "$tc_writes" ] || tc_writes=0
[ "$tc_writes" -eq 0 ] \
    || fail "zero-rate shaping wrote $tc_writes tc objects on a foreign hook"
[ "$(state_of)" = "idle" ] \
    || fail "zero-rate shaping should leave the engine idle (got $(state_of))"
[ "$(shaping_state_of)" = "enabled-zero-rate" ] \
    || fail "enabled zero-rate shaping was reported as $(shaping_state_of)"
grep -q '"down_dev":"-"' "$STATE/status.json" \
    || fail "zero-rate shaping still named a downlink device"
grep -q '"devices":\[\]' "$WORK/policy-view/status.json" \
    || fail "compatibility policy view invented device objects"
reset_logs
run_engine apply
tc_writes=$(grep -cE '^tc (qdisc|class|filter) (add|del|change|replace)' "$TC_LOG" 2>/dev/null)
[ -n "$tc_writes" ] || tc_writes=0
[ "$tc_writes" -eq 0 ] || fail "zero-rate shaping churned on its steady pass"
finish "statistics and disabled shaping coexist without churn"

begin "disabled shaping does not claim a foreign ingress hook"
# An ingress qdisc belongs to the last remaining filter. Its presence is not
# evidence that this engine owns a shaper, so the disabled path must be silent
# and must leave a statistics redirect alive.
cfg_shaping=0
write_config
printf '%s\t60\tffff:\tdevmon-stats\n' "$TEST_WAN" > "$FAKE_FILTER"
: > "$FAKE_QDISC"
printf 'qdisc\t%s\tingress\tffff:\tparent\tffff:fff1\n' "$TEST_WAN" >> "$FAKE_QDISC"
rm -f "$STATE/plan.applied.tsv" "$STATE/sqm.applied"
reset_logs
run_engine apply
grep -q "devmon-stats" "$FAKE_FILTER" || fail "disabled shaping removed a foreign redirect"
tc_writes=$(grep -cE '^tc (qdisc|class|filter) (add|del|change|replace)' "$TC_LOG" 2>/dev/null)
[ -n "$tc_writes" ] || tc_writes=0
[ "$tc_writes" -eq 0 ] || fail "disabled shaping wrote $tc_writes tc objects beside statistics"
[ "$(shaping_state_of)" = "disabled" ] \
    || fail "disabled shaping was reported as $(shaping_state_of)"
grep -q '"down_dev":"-"' "$STATE/status.json" \
    || fail "disabled shaping named an active downlink device"
finish "disabled shaping left the statistics hook alone"

begin "shaping transfers the marked statistics redirect"
cfg_shaping=1
cfg_down=50000
cfg_up=30000
write_config
: > "$FAKE_QDISC"; : > "$FAKE_LINKS"; : > "$FAKE_CLASSES"
printf '%s\t60\tffff:\tdevmon-stats\n' "$TEST_WAN" > "$FAKE_FILTER"
printf 'qdisc\t%s\tingress\tffff:\tparent\tffff:fff1\n' "$TEST_WAN" > "$FAKE_QDISC"
printf '%s devmon-stats\n' "$TEST_WAN" > "$WORK/stats.redirect"
rm -f "$STATE/plan.applied.tsv" "$STATE/sqm.applied"
reset_logs
cat > "$FAKE_AQM_STATS.$TEST_IFB" <<'EOF'
qdisc fq_codel 110: parent 1:30
 Sent 123456789 bytes 98765 pkt (dropped 17, overlimits 23 requeues 0)
EOF
cat > "$FAKE_AQM_STATS.$TEST_WAN" <<'EOF'
qdisc fq_codel 110: parent 1:30
 Sent 987654321 bytes 65432 pkt (dropped 11, overlimits 13 requeues 0)
EOF
run_engine apply
awk -F'\t' -v wan="$TEST_WAN" -v ifb="$TEST_IFB" '$1==wan && $2==10 && $3=="ffff:" && $4==ifb && $5=="800::10" {found=1} END {exit !found}' "$FAKE_FILTER" \
    || fail "marked statistics redirect was not transferred to shaping"
grep -q "^${TEST_WAN}$(printf '\t')60$(printf '\t')ffff:$(printf '\t')devmon-stats$" "$FAKE_FILTER" \
    && fail "shadowed statistics redirect survived the handoff"
[ "$(shaping_state_of)" = "active" ] \
    || fail "live shaping was reported as $(shaping_state_of)"
grep -q '"aqm":{"down":{"sent_bytes":123456789,"sent_packets":98765,"dropped":17},"up":{"sent_bytes":987654321,"sent_packets":65432,"dropped":11}}' \
    "$STATE/status.json" || fail "fq_codel AQM counters were not parsed"
rm -f "$FAKE_AQM_STATS.$TEST_IFB" "$FAKE_AQM_STATS.$TEST_WAN"
finish "the statistics marker authorizes one exact redirect handoff"

begin "shaping refuses a foreign same-name IFB"
cfg_shaping=1
cfg_down=50000
cfg_up=0
write_config
: > "$FAKE_QDISC"; : > "$FAKE_LINKS"; : > "$FAKE_CLASSES"; : > "$FAKE_FILTER"
printf '%s\n' "$TEST_IFB" > "$FAKE_LINKS"
printf 'qdisc\t%s\thtb\t1:\troot\t-\n' "$TEST_IFB" > "$FAKE_QDISC"
rm -f "$STATE/plan.applied.tsv" "$STATE/sqm.applied"
reset_logs
run_engine apply
grep -q 'shaping-failed' "$STATE/status.json" \
    || fail "foreign IFB failure was not published"
[ "$(state_of)" = "error" ] \
    || fail "foreign IFB failure did not make the engine error (got $(state_of))"
[ "$(shaping_state_of)" = "error" ] \
    || fail "foreign IFB failure did not mark shaping error"
grep -q "^tc qdisc \(add\|del\|replace\|change\) dev $TEST_IFB\b" "$TC_LOG" \
    && fail "shaping modified a foreign same-name IFB"
finish "a fixed IFB name is not treated as an ownership token"

begin "shaping refuses a foreign ingress redirect"
cfg_shaping=1
cfg_down=50000
cfg_up=0
write_config
: > "$FAKE_QDISC"; : > "$FAKE_LINKS"; : > "$FAKE_CLASSES"
printf '%s\t20\tffff:\t%s\n' "$TEST_WAN" "$TEST_IFB" > "$FAKE_FILTER"
printf 'qdisc\t%s\tingress\tffff:\tparent\tffff:fff1\n' "$TEST_WAN" >> "$FAKE_QDISC"
rm -f "$STATE/plan.applied.tsv" "$STATE/sqm.applied"
reset_logs
run_engine apply
grep -q "^${TEST_WAN}$(printf '\t')20$(printf '\t')ffff:$(printf '\t')${TEST_IFB}$" "$FAKE_FILTER" \
    || fail "foreign ingress redirect was removed"
grep -q "^tc filter add dev $TEST_WAN .*prio 10" "$TC_LOG" \
    && fail "shaping shadowed a foreign ingress redirect"
grep -qx "$TEST_IFB" "$FAKE_LINKS" \
    && fail "failed shaping left its newly-created IFB behind"
finish "foreign redirects make shaping fail closed"

begin "stop preserves foreign IFB and WAN queue"
cfg_shaping=0
cfg_down=0
cfg_up=0
write_config
: > "$FAKE_QDISC"; : > "$FAKE_LINKS"; : > "$FAKE_CLASSES"
printf '%s\n' "$TEST_IFB" > "$FAKE_LINKS"
printf 'qdisc\t%s\thtb\t1:\troot\t-\n' "$TEST_IFB" > "$FAKE_QDISC"
printf 'qdisc\t%s\thtb\t1:\troot\t-\n' "$TEST_WAN" >> "$FAKE_QDISC"
printf '%s\t20\tffff:\t%s\n' "$TEST_WAN" "$TEST_IFB" > "$FAKE_FILTER"
: > "$STATE/sqm.applied"
: > "$FAKE_IPT.filter"; : > "$FAKE_IPT.mangle"
reset_logs
run_engine stop
grep -qx "$TEST_IFB" "$FAKE_LINKS" || fail "stop deleted a foreign IFB"
grep -q "^qdisc$(printf '\t')${TEST_IFB}$(printf '\t')htb" "$FAKE_QDISC" \
    || fail "stop deleted a foreign IFB queue"
grep -q "^qdisc$(printf '\t')${TEST_WAN}$(printf '\t')htb" "$FAKE_QDISC" \
    || fail "stop deleted a foreign WAN queue"
grep -q "^${TEST_WAN}$(printf '\t')20$(printf '\t')ffff:$(printf '\t')${TEST_IFB}$" "$FAKE_FILTER" \
    || fail "stop deleted a foreign redirect"
finish "stop removes only proven devmon shaping objects"

begin "autorate is off by default and leaves a valid signal unused"
cfg_engine=net
cfg_block=0
cfg_shaping=1
cfg_down=60000
cfg_up=30000
cfg_autorate=0
cfg_rules=""
write_config
: > "$FAKE_QDISC"; : > "$FAKE_LINKS"; : > "$FAKE_CLASSES"; : > "$FAKE_FILTER"
rm -f "$STATE/plan.applied.tsv" "$STATE/sqm.applied" \
    "$STATE/autorate.state" "$STATE/autorate.rate"
signal_epoch=1791900000
set_epoch "$signal_epoch"
write_signals 6750000 30
run_engine apply
[ "$(class_rate_of "$TEST_IFB" 1:30)" = "60000kbit" ] \
    || fail "static shaper did not use the configured 60000kbit"
[ ! -e "$STATE/autorate.state" ] || fail "disabled controller wrote baseline state"
[ ! -e "$STATE/autorate.rate" ] || fail "disabled controller wrote an effective rate"
finish "the opt-in switch gates the whole controller"

begin "first valid autorate sample learns a baseline without a kernel write"
cfg_autorate=1
write_config
write_signals 0 30
reset_logs
run_engine apply
class_writes=$(class_write_count)
[ "$class_writes" -eq 0 ] || fail "baseline initialization made $class_writes class writes"
grep -q '^v4 1791900000 0 30$' "$STATE/autorate.state" \
    || fail "baseline state was not initialized exactly once"
grep -q '^60000 1791900000$' "$STATE/autorate.rate" \
    || fail "confirmed effective rate was not recorded"
finish "baseline initialization is observation-only"

begin "loaded and quiet traffic raises through the live class only"
signal_epoch=1791900061
set_epoch "$signal_epoch"
write_signals 6750000 30
reset_logs
run_engine apply
[ "$(class_rate_of "$TEST_IFB" 1:30)" = "63000kbit" ] \
    || fail "expected 5% raise to 63000kbit, got '$(class_rate_of "$TEST_IFB" 1:30)'"
[ "$(class_write_count)" -eq 1 ] || fail "raise was not exactly one class write"
grep -qE "^tc qdisc (add|change|replace) dev $TEST_IFB root" "$TC_LOG" \
    && fail "autorate re-issued the live ifb root"
grep -qE "^tc filter (add|del) dev $TEST_WAN" "$TC_LOG" \
    && fail "autorate disturbed the existing WAN redirect filter"
finish "a rate increase changes only the HTB class"

begin "two loaded and late samples lower the ceiling once"
signal_epoch=1791900080
set_epoch "$signal_epoch"
write_signals 6750000 60
reset_logs
run_engine apply
[ "$(class_write_count)" -eq 0 ] || fail "first congestion strike changed the kernel"
[ "$(class_rate_of "$TEST_IFB" 1:30)" = "63000kbit" ] \
    || fail "first strike moved the rate"
signal_epoch=1791900100
set_epoch "$signal_epoch"
write_signals 6750000 60
reset_logs
run_engine apply
[ "$(class_rate_of "$TEST_IFB" 1:30)" = "53550kbit" ] \
    || fail "second strike did not lower 15% to 53550kbit"
[ "$(class_write_count)" -eq 1 ] || fail "lower was not exactly one class write"
finish "sustained congestion backs off without resetting the qdisc"

begin "ordinary loaded traffic settles with zero kernel writes"
signal_epoch=1791900120
set_epoch "$signal_epoch"
write_signals 3750000 30
reset_logs
run_engine apply
steady_first=$(count_writes)
run_engine apply
steady_second=$(count_writes)
[ "$steady_first" -eq 0 ] && [ "$steady_second" -eq 0 ] \
    || fail "loaded hold performed kernel writes ($steady_first/$steady_second)"
[ "$(class_rate_of "$TEST_IFB" 1:30)" = "53550kbit" ] \
    || fail "hold changed the confirmed adaptive rate"
finish "the controller's steady state is write-free"

begin "stale collector data holds the last confirmed rate"
signal_epoch=1791900000
set_epoch 1791900500
write_signals 9000000 80
reset_logs
run_engine apply
[ "$(count_writes)" -eq 0 ] || fail "stale data changed the kernel"
[ "$(class_rate_of "$TEST_IFB" 1:30)" = "53550kbit" ] \
    || fail "stale data changed the effective rate"
grep -q '"reason":"stale-collector"' "$STATE/status.json" \
    || fail "stale collector reason was not published"
finish "stale telemetry fails closed"

begin "turning autorate off restores the static ceiling once"
cfg_autorate=0
write_config
reset_logs
run_engine apply
[ "$(class_rate_of "$TEST_IFB" 1:30)" = "60000kbit" ] \
    || fail "disable did not restore the static 60000kbit ceiling"
[ "$(class_write_count)" -eq 1 ] || fail "disable did not perform exactly one class write"
[ ! -e "$STATE/autorate.state" ] || fail "disable left adaptive state behind"
[ ! -e "$STATE/autorate.rate" ] || fail "disable left adaptive rate behind"
reset_logs
run_engine apply
[ "$(count_writes)" -eq 0 ] || fail "disabled autorate did not settle"
finish "the opt-out path returns to the administrator's static value"

begin "a broken shaper does not suppress the device block"
# The regression: apply_net used to `return 1` on a shaping failure, so a
# broken ifb/qdisc silently stopped enforcing a device block even though the
# two features have separate switches. The pass must keep reconciling the
# block chain, keep the plan out of the applied cache (so it retries), and
# publish the failure instead of hiding it.
reset_queues
cfg_engine=net
cfg_block=1
cfg_shaping=1
cfg_down=60000
cfg_up=30000
cfg_autorate=0
cfg_rules="$RULE_BOTH"
write_config
: > "$FAKE_IPT.filter"; : > "$FAKE_IPT.mangle"
: > "$FAKE_QDISC"; : > "$FAKE_LINKS"; : > "$FAKE_CLASSES"; : > "$FAKE_FILTER"
rm -f "$STATE/plan.applied.tsv" "$STATE/sqm.applied" "$STATE/block.target" \
    "$STATE/autorate.state" "$STATE/autorate.rate"
export FAKE_TC_FAIL_DEV="$TEST_IFB"
reset_logs
run_engine apply
unset FAKE_TC_FAIL_DEV
grep -q 'iptables -N DEVMON_BLOCK' "$IPT_LOG" \
    || fail "shaping failure suppressed the block chain"
grep -q 'iptables -A DEVMON_BLOCK -s 192.0.2.64/26 -o devmontestwan0 -j REJECT' "$IPT_LOG" \
    || fail "shaping failure suppressed the block rule"
grep -q 'shaping-failed' "$STATE/status.json" \
    || fail "the shaping failure was not published"
[ ! -s "$STATE/plan.applied.tsv" ] \
    || fail "a failed pass recorded its plan as applied"
finish "a broken shaper cannot silently disable blocking"

begin "the pass retries once the shaper works again"
reset_queues
: > "$FAKE_QDISC"; : > "$FAKE_LINKS"; : > "$FAKE_CLASSES"; : > "$FAKE_FILTER"
: > "$FAKE_IPT.filter"; : > "$FAKE_IPT.mangle"
rm -f "$STATE/plan.applied.tsv"
reset_logs
run_engine apply
[ "$(class_rate_of "$TEST_IFB" 1:30)" = "60000kbit" ] \
    || fail "recovery pass did not install the shaper (got '$(class_rate_of "$TEST_IFB" 1:30)')"
[ -s "$STATE/plan.applied.tsv" ] \
    || fail "recovery pass did not record its plan"
grep -q 'shaping-failed' "$STATE/status.json" \
    && fail "the stale shaping error survived a healthy pass"
reset_logs
run_engine apply
writes=$(count_writes)
[ "$writes" -eq 0 ] || fail "the recovered tree did not settle ($writes writes)"
finish "recovery converges to a write-free steady state"

begin "stop releases everything this engine owns"
reset_queues
cfg_engine=net
cfg_block=1
cfg_shaping=1
cfg_down=60000
cfg_up=30000
cfg_rules="$RULE_BOTH"
write_config
: > "$FAKE_IPT.filter"; : > "$FAKE_IPT.mangle"
: > "$FAKE_QDISC"; : > "$FAKE_LINKS"
rm -f "$STATE/plan.applied.tsv" "$STATE/qos.applied" "$STATE/txq6.baseline"
run_engine apply
grep -q 'iptables -N DEVMON_BLOCK' "$IPT_LOG" || fail "setup: block chain not installed"
grep -q 'iptables -t mangle -N DEVMON_QOS' "$IPT_LOG" || fail "setup: qos chain not installed"
grep -q 'htb' "$FAKE_QDISC" || fail "setup: shaper not installed"
reset_logs
run_engine stop
grep -q 'iptables -X DEVMON_BLOCK' "$IPT_LOG" || fail "stop left the block chain"
grep -q 'iptables -t mangle -X DEVMON_QOS' "$IPT_LOG" || fail "stop left the qos chain"
[ "$(queue_line 6)" = "0 0 0 0 0 0 0" ] || fail "stop left a queue capped"
[ "$(state_of)" = "stopped" ] || fail "stop did not publish stopped (got $(state_of))"
[ "$(shaping_state_of)" = "stopped" ] || fail "stop did not mark shaping stopped"
finish "stop scoped to this engine's objects"

begin "fw4: the block hook falls back to FORWARD"
reset_queues
cfg_engine=net cfg_block=1 cfg_shaping=0 cfg_rules="$RULE_BLOCK" write_config
: > "$FAKE_IPT.filter"; : > "$FAKE_IPT.mangle"
rm -f "$STATE/plan.applied.tsv"
export FAKE_FW4=1
reset_logs
run_engine apply
grep -q 'iptables -S forwarding_rule' "$IPT_LOG" || fail "did not probe for forwarding_rule"
grep -q 'iptables -I FORWARD 1 -j DEVMON_BLOCK' "$IPT_LOG" || fail "not hooked into FORWARD"
grep -q 'iptables -I forwarding_rule' "$IPT_LOG" && fail "hooked a chain that does not exist"
reset_logs
run_engine apply
writes=$(count_writes)
[ "$writes" -eq 0 ] || fail "fw4 steady state performed $writes writes"
unset FAKE_FW4
finish "fw4 hooked FORWARD and settled"

begin "REJECT unavailable falls back to DROP and is published"
reset_queues
cfg_engine=net cfg_block=1 cfg_shaping=0 cfg_rules="$RULE_BLOCK" write_config
: > "$FAKE_IPT.filter"; : > "$FAKE_IPT.mangle"
rm -f "$STATE/plan.applied.tsv" "$STATE/block.target"
printf 'no reject here\n' > "$FAKE_NO_REJECT"
reset_logs
run_engine apply
grep -q 'iptables -A DEVMON_BLOCK -s 192.0.2.64/26 -o devmontestwan0 -j DROP' "$IPT_LOG" \
    || fail "DROP fallback not installed"
grep -q '"target":"DROP"' "$STATE/status.json" || fail "fallback target not published"
rm -f "$FAKE_NO_REJECT"
finish "the block still works without the REJECT extension"

# ------------------------------------------------------------ quick RTT ----- #

begin "setrate changes only the already-owned live HTB class"
reset_queues
reset_quick_fixtures
cfg_engine=net cfg_block=0 cfg_shaping=1 cfg_down=60000 cfg_up=30000
cfg_autorate=1 cfg_rules=""
write_config
: > "$FAKE_QDISC"; : > "$FAKE_LINKS"; : > "$FAKE_CLASSES"; : > "$FAKE_FILTER"
: > "$FAKE_IPT.filter"; : > "$FAKE_IPT.mangle"
rm -f "$STATE/plan.applied.tsv" "$STATE/sqm.applied" \
    "$STATE/autorate.state" "$STATE/autorate.rate"
set_epoch 1791900000
write_signals 0 30
run_engine apply
reset_logs
run_engine setrate 55000
rc=$?
[ "$rc" -eq 0 ] || fail "setrate failed"
[ "$(class_rate_of "$TEST_IFB" 1:30)" = "55000kbit" ] \
    || fail "setrate did not move the live class"
[ "$(class_write_count)" -eq 1 ] || fail "setrate did not make exactly one class write"
grep -qE '^tc qdisc (add|del|change|replace)' "$TC_LOG" \
    && fail "setrate touched a qdisc"
grep -qE '^tc filter (add|del|change|replace)' "$TC_LOG" \
    && fail "setrate touched an ingress filter"
grep -q '^55000 ' "$STATE/autorate.rate" || fail "setrate did not publish the confirmed rate"
reset_logs
run_engine setrate 55000
[ "$(class_write_count)" -eq 0 ] || fail "same-rate setrate was not idempotent"
finish "the quick actuator has no qdisc or filter side effects"

begin "setrate lock timeout leaves shared status and confirmed rate untouched"
printf 'stopped\n' > "$STATE/status.json"
cp "$STATE/autorate.rate" "$WORK/autorate.rate.before-lock-timeout"
locked_class_before=$(class_rate_of "$TEST_IFB" 1:30)
test_engine_script="$WORK/failure-repairs.sh"
run_engine setrate-lock-busy 50000
rc=$?
unset test_engine_script
[ "$rc" -ne 0 ] || fail "setrate proceeded after failing to acquire the writer lock"
grep -qx 'stopped' "$STATE/status.json" \
    || fail "lock timeout overwrote the state published by stop"
[ "$(class_rate_of "$TEST_IFB" 1:30)" = "$locked_class_before" ] \
    || fail "lock timeout changed the live class rate"
cmp -s "$STATE/autorate.rate" "$WORK/autorate.rate.before-lock-timeout" \
    || fail "lock timeout changed the last confirmed rate"
if grep -q 'tc class \(add\|change\|replace\)' "$TC_LOG"; then
    fail "lock timeout issued a class write"
fi
if grep -q 'writer lock timed out' "$WORK/err.setrate-lock-busy"; then
    :
else
    fail "lock timeout did not return a useful error"
fi
finish "a failed writer never publishes state or mutates the live rate"

begin "setrate refuses a tree whose live class no longer matches its marker"
awk -F"$(printf '\t')" -v OFS="$(printf '\t')" -v d="$TEST_IFB" '
    $2 == d && $3 == "1:30" { $4 = "59000kbit" }
    { print }
' "$FAKE_CLASSES" > "$FAKE_CLASSES.n"
mv "$FAKE_CLASSES.n" "$FAKE_CLASSES"
reset_logs
run_engine setrate 50000
rc=$?
[ "$rc" -ne 0 ] || fail "setrate accepted a mismatched live class"
[ "$(class_write_count)" -eq 0 ] || fail "ownership mismatch still reached a class write"
grep -q 'quick-rate-ownership' "$STATE/status.json" \
    || fail "ownership failure was not published"
finish "foreign or drifted ownership fails closed"

begin "setrate readback failure restores the old class"
reset_queues
cfg_engine=net cfg_block=0 cfg_shaping=1 cfg_down=60000 cfg_up=30000
cfg_autorate=1 cfg_rules=""
write_config
: > "$FAKE_QDISC"; : > "$FAKE_LINKS"; : > "$FAKE_CLASSES"; : > "$FAKE_FILTER"
: > "$FAKE_IPT.filter"; : > "$FAKE_IPT.mangle"
rm -f "$STATE/plan.applied.tsv" "$STATE/sqm.applied" \
    "$STATE/autorate.state" "$STATE/autorate.rate"
set_epoch 1791900000
write_signals 0 30
run_engine apply
reset_logs
# The pre-flight owns three reads (one WAN class and two IFB class checks).
# Let those report the real fixture, then return stale values after the forward
# write and after the rollback write. The fake kernel therefore makes the new
# rate unconfirmed and the restore itself unconfirmed, without pretending the
# original class vanished.
printf 'actual\nactual\nactual\n60000kbit\n50000kbit\n' > "$FAKE_TC_CLASS_READBACK"
run_engine setrate 50000
rc=$?
[ "$rc" -ne 0 ] || fail "setrate accepted a failed readback"
[ "$(class_write_count)" -eq 2 ] \
    || fail "failed readback did not issue one restore write"
[ "$(class_rate_of "$TEST_IFB" 1:30)" = "60000kbit" ] \
    || fail "rollback did not leave the old class intact"
grep -q 'quick-rate-readback' "$STATE/status.json" \
    || fail "readback failure was not published"
grep -q 'quick-rate-rollback-failed' "$STATE/status.json" \
    || fail "failed rollback was not distinguished"
rm -f "$FAKE_TC_CLASS_READBACK"
finish "a bad write cannot leave an unconfirmed rate"

begin "setrate rolls back when its ownership marker cannot be persisted"
reset_queues
reset_quick_fixtures
cfg_engine=net cfg_block=0 cfg_shaping=1 cfg_down=60000 cfg_up=30000
cfg_autorate=1 cfg_rules=""
write_config
: > "$FAKE_QDISC"; : > "$FAKE_LINKS"; : > "$FAKE_CLASSES"; : > "$FAKE_FILTER"
: > "$FAKE_IPT.filter"; : > "$FAKE_IPT.mangle"
rm -f "$STATE/plan.applied.tsv" "$STATE/sqm.applied" \
    "$STATE/autorate.state" "$STATE/autorate.rate"
rm -rf "$STATE/sqm.applied.tmp"
set_epoch 1791900000
write_signals 0 30
run_engine apply
reset_logs
mkdir "$STATE/sqm.applied.tmp"
run_engine setrate 55000
rc=$?
rmdir "$STATE/sqm.applied.tmp"
[ "$rc" -ne 0 ] || fail "setrate accepted a failed ownership-marker write"
[ "$(class_rate_of "$TEST_IFB" 1:30)" = "60000kbit" ] \
    || fail "marker failure did not restore the previous rate"
grep -q 'quick-rate-state' "$STATE/status.json" \
    || fail "marker failure was not published"
finish "a confirmed class is not trusted without a durable owner marker"

begin "quick probing fails closed on stale or degraded watch evidence"
for quick_gate_case in sampling-gap clock-jump memory-pressure stale; do
    reset_queues
    reset_quick_fixtures
    cfg_engine=net cfg_block=0 cfg_shaping=1 cfg_down=60000 cfg_up=30000
    cfg_autorate=1 cfg_rules=""
    write_config
    : > "$FAKE_QDISC"; : > "$FAKE_LINKS"; : > "$FAKE_CLASSES"; : > "$FAKE_FILTER"
    : > "$FAKE_IPT.filter"; : > "$FAKE_IPT.mangle"
    rm -f "$STATE/plan.applied.tsv" "$STATE/sqm.applied" \
        "$STATE/autorate.state" "$STATE/autorate.rate" "$FAST_RTT_CALLS"
    signal_epoch=1791900000
    set_epoch "$signal_epoch"
    write_signals 0 30
    run_engine apply

    if [ "$quick_gate_case" = "stale" ]; then
        set_epoch 1791900011
    else
        cat > "$WORK/watch.json" <<EOF
{"ts":1791900000,"state":"normal","degraded":["$quick_gate_case"],"pub":{"ok":3,"total":3,"rtt_ms":30,"rtt_max_ms":30}}
EOF
    fi
    printf 'busy\n' > "$FAKE_MONO_MODE"
    : > "$FAST_RTT_CALLS"
    test_net_max_wait_steps=2
    run_engine loop
    [ ! -s "$FAST_RTT_CALLS" ] \
        || fail "quick mode probed while watch evidence was $quick_gate_case"
done
finish "the subsecond path cannot outrun the evidence state machine"

begin "fractional uptime with a leading zero stays decimal"
reset_queues
reset_quick_fixtures
cfg_engine=net cfg_block=0 cfg_shaping=1 cfg_down=60000 cfg_up=30000
cfg_autorate=1 cfg_rules=""
write_config
: > "$FAKE_QDISC"; : > "$FAKE_LINKS"; : > "$FAKE_CLASSES"; : > "$FAKE_FILTER"
: > "$FAKE_IPT.filter"; : > "$FAKE_IPT.mangle"
rm -f "$STATE/plan.applied.tsv" "$STATE/sqm.applied" \
    "$STATE/autorate.state" "$STATE/autorate.rate" "$FAST_RTT_CALLS"
printf '1000.09 500.00\n' > "$WORK/uptime.leading-zero"
set_epoch 1791900000
write_signals 0 30
test_uptime_file="$WORK/uptime.leading-zero"
test_now_mono_cmd=""
test_net_max_wait_steps=1
run_engine loop
grep -Eqi 'illegal number|octal' "$WORK/err.loop" \
    && fail "fractional uptime .09 was parsed as octal"
[ ! -s "$FAST_RTT_CALLS" ] \
    || fail "single leading-zero uptime sample unexpectedly opened quick mode"
finish "BusyBox-safe uptime parsing handles .09 without a subprocess"

begin "an idle WAN performs no quick RTT probes"
reset_queues
reset_quick_fixtures
cfg_engine=net cfg_block=0 cfg_shaping=1 cfg_down=60000 cfg_up=30000
cfg_autorate=1 cfg_rules=""
write_config
: > "$FAKE_QDISC"; : > "$FAKE_LINKS"; : > "$FAKE_CLASSES"; : > "$FAKE_FILTER"
: > "$FAKE_IPT.filter"; : > "$FAKE_IPT.mangle"
rm -f "$STATE/plan.applied.tsv" "$STATE/sqm.applied" \
    "$STATE/autorate.state" "$STATE/autorate.rate" "$FAST_RTT_CALLS"
set_epoch 1791900000
write_signals 0 30
# Measure only the idle wait loop. The first apply installs the fixture tree;
# comparing it with an already-converged run would mix creation calls into the
# date count and falsely implicate the per-second WAN receipt probe.
run_engine apply
: > "$JSON_AWK_LOG"
: > "$DATE_LOG"
test_net_max_wait_steps=1
run_engine loop
json_calls_one_wake=$(grep -Fc "$WORK/watch.json" "$JSON_AWK_LOG" 2>/dev/null || true)
[ -n "${json_calls_one_wake:-}" ] || json_calls_one_wake=0
date_calls_one_wake=$(wc -l < "$DATE_LOG" 2>/dev/null || true)
[ -n "${date_calls_one_wake:-}" ] || date_calls_one_wake=0
: > "$JSON_AWK_LOG"
: > "$DATE_LOG"
test_net_max_wait_steps=4
run_engine loop
json_calls_four_wakes=$(grep -Fc "$WORK/watch.json" "$JSON_AWK_LOG" 2>/dev/null || true)
[ -n "${json_calls_four_wakes:-}" ] || json_calls_four_wakes=0
date_calls_four_wakes=$(wc -l < "$DATE_LOG" 2>/dev/null || true)
[ -n "${date_calls_four_wakes:-}" ] || date_calls_four_wakes=0
[ ! -s "$FAST_RTT_CALLS" ] || fail "idle link still launched quick RTT probes"
[ ! -s "$FAST_RTT_LOG" ] || fail "idle link wrote a fast-RTT probe log"
[ "$json_calls_four_wakes" -eq "$json_calls_one_wake" ] \
    || fail "idle wait steps parsed watch JSON every second ($json_calls_one_wake vs $json_calls_four_wakes)"
[ "$date_calls_four_wakes" -eq "$date_calls_one_wake" ] \
    || fail "idle wait steps called date every second ($date_calls_one_wake vs $date_calls_four_wakes)"
grep -q '"quick":{"active":0' "$STATE/status.json" \
    || fail "idle status did not remain in slow mode"
finish "the extra per-probe cost is gated by real WAN receive traffic"

begin "5.6M download enters quick mode under a 150M ceiling"
reset_queues
reset_quick_fixtures
cfg_engine=net cfg_block=0 cfg_shaping=1 cfg_down=150000 cfg_up=30000
cfg_autorate=1 cfg_rules=""
write_config
printf 'devmon.main.pub_target=203.0.113.249 203.0.113.248\n' >> "$CFG"
: > "$FAKE_QDISC"; : > "$FAKE_LINKS"; : > "$FAKE_CLASSES"; : > "$FAKE_FILTER"
: > "$FAKE_IPT.filter"; : > "$FAKE_IPT.mangle"
rm -f "$STATE/plan.applied.tsv" "$STATE/sqm.applied" \
    "$STATE/autorate.state" "$STATE/autorate.rate" "$FAST_RTT_CALLS"
set_epoch 1791900000
write_signals 0 30
# The fixture adds 700000 bytes per monotonic second: 5600 kbit/s,
# below the old 5% trigger of 7500 but above the new 2000 cap.
printf 'busy\n' > "$FAKE_MONO_MODE"
: > "$FAKE_DATE_DYNAMIC"
test_net_max_wait_steps=3
run_engine loop
[ "$(cat "$FAST_RTT_CALLS" 2>/dev/null || echo 0)" -ge 1 ] \
    || fail "capacity-limited download did not open quick sampling"
rm -f "$FAKE_DATE_DYNAMIC"
finish "small real downloads reach the controller without idle probes"

begin "busy traffic enters quick mode at the low-memory-safe cadence"
reset_queues
reset_quick_fixtures
cfg_engine=net cfg_block=0 cfg_shaping=1 cfg_down=60000 cfg_up=30000
cfg_autorate=1 cfg_rules=""
write_config
printf 'devmon.main.pub_target=203.0.113.249 203.0.113.248\n' >> "$CFG"
: > "$FAKE_QDISC"; : > "$FAKE_LINKS"; : > "$FAKE_CLASSES"; : > "$FAKE_FILTER"
: > "$FAKE_IPT.filter"; : > "$FAKE_IPT.mangle"
rm -f "$STATE/plan.applied.tsv" "$STATE/sqm.applied" \
    "$STATE/autorate.state" "$STATE/autorate.rate" "$FAST_RTT_CALLS"
set_epoch 1791900000
write_signals 0 30
printf 'busy\n' > "$FAKE_MONO_MODE"
: > "$FAKE_DATE_DYNAMIC"
test_net_max_wait_steps=3
run_engine loop
quick_calls=$(cat "$FAST_RTT_CALLS" 2>/dev/null || echo 0)
[ "$quick_calls" -ge 2 ] || fail "busy traffic did not run quick probes"
grep -Fq 'sample 203.0.113.249 203.0.113.248 ' "$FAST_RTT_LOG" \
    || fail "quick probes ignored the configured devmon.main.pub_target list"
grep -qx '0.500' "$SLEEP_LOG" || fail "healthy quick mode did not schedule 500 ms"
grep -q '"quick":{"active":1' "$STATE/status.json" \
    || fail "quick mode was not visible in status"
grep -q '"source":"wan-load"' "$STATE/status.json" \
    || fail "quick mode source was not published"
grep -q '"interval_ms":500' "$STATE/status.json" \
    || fail "healthy quick interval was not 500 ms"
rm -f "$FAKE_DATE_DYNAMIC"
finish "WAN load opens a subsecond probe window"

begin "helper failures retain a bounded reason without changing the live rate"
reset_logs
printf '3\n' > "$WORK/fast-rtt.rc"
printf 'busy\n' > "$FAKE_MONO_MODE"
: > "$FAKE_DATE_DYNAMIC"
test_net_max_wait_steps=3
run_engine loop
grep -q 'reason=poll' "$STATE/net.log" || fail "helper reason disappeared at the process boundary"
awk -F '\t' 'NF==3 && $2==3 && $3=="poll" {ok=1} END{exit !ok}' \
    "$STATE/fast-rtt-error.tsv" || fail "last helper failure was not retained for event snapshots"
grep -q '"helper_rc":3,"helper_error":"poll"' "$STATE/fast-rtt.json" \
    || fail "quick status lost bounded helper reason"
[ "$(class_rate_of "$TEST_IFB" 1:30)" = "60000kbit" ] \
    || fail "helper failure changed the shaper rate"
rm -f "$WORK/fast-rtt.rc" "$FAKE_DATE_DYNAMIC"
finish "probe errors stay diagnostic and cannot trigger rate writes"

begin "missing WAN counters stop an already active quick window"
reset_queues
reset_quick_fixtures
cfg_engine=net cfg_block=0 cfg_shaping=1 cfg_down=60000 cfg_up=30000
cfg_autorate=1 cfg_rules=""
write_config
printf 'devmon.main.pub_target=203.0.113.249 203.0.113.248\n' >> "$CFG"
: > "$FAKE_QDISC"; : > "$FAKE_LINKS"; : > "$FAKE_CLASSES"; : > "$FAKE_FILTER"
: > "$FAKE_IPT.filter"; : > "$FAKE_IPT.mangle"
rm -f "$STATE/plan.applied.tsv" "$STATE/sqm.applied" \
    "$STATE/autorate.state" "$STATE/autorate.rate" "$FAST_RTT_CALLS"
set_epoch 1791900000
write_signals 0 30
printf 'busy\n' > "$FAKE_MONO_MODE"
: > "$FAKE_DATE_DYNAMIC"
: > "$WORK/remove-wan-after-probe"
test_net_max_wait_steps=3
run_engine loop
[ "$(cat "$FAST_RTT_CALLS" 2>/dev/null || echo 0)" = 1 ] \
    || fail "missing WAN sample reused the last busy rate"
grep -q 'fast-rtt window closed: wan-sample-unavailable' "$STATE/net.log" \
    || fail "unavailable WAN samples were not distinguished from idle"
rm -f "$FAKE_DATE_DYNAMIC" "$WORK/remove-wan-after-probe"
finish "unreadable counters cannot sustain stale quick decisions"

begin "memory pressure slows quick probes to two seconds"
reset_queues
reset_quick_fixtures
printf 'MemAvailable: 2048 kB\n' > "$FAKE_MEMINFO_FILE"
cfg_engine=net cfg_block=0 cfg_shaping=1 cfg_down=60000 cfg_up=30000
cfg_autorate=1 cfg_rules=""
write_config
printf 'devmon.main.pub_target=203.0.113.249 203.0.113.248\n' >> "$CFG"
: > "$FAKE_QDISC"; : > "$FAKE_LINKS"; : > "$FAKE_CLASSES"; : > "$FAKE_FILTER"
: > "$FAKE_IPT.filter"; : > "$FAKE_IPT.mangle"
rm -f "$STATE/plan.applied.tsv" "$STATE/sqm.applied" \
    "$STATE/autorate.state" "$STATE/autorate.rate" "$FAST_RTT_CALLS"
set_epoch 1791900000
write_signals 0 30
printf 'busy\n' > "$FAKE_MONO_MODE"
: > "$FAKE_DATE_DYNAMIC"
test_net_max_wait_steps=2
run_engine loop
grep -q '"interval_ms":2000' "$STATE/status.json" \
    || fail "low memory did not slow quick mode to two seconds"
grep -q '"quick":{"active":1' "$STATE/status.json" \
    || fail "low memory incorrectly disabled quick mode"
grep -qx '2' "$SLEEP_LOG" || fail "low-memory quick loop slept the wrong interval"
rm -f "$FAKE_DATE_DYNAMIC"
finish "resource pressure automatically reduces sampling cost"

begin "quick mode exits after its idle hold window"
reset_queues
reset_quick_fixtures
cfg_engine=net cfg_block=0 cfg_shaping=1 cfg_down=60000 cfg_up=30000
cfg_autorate=1 cfg_rules=""
write_config
printf 'devmon.main.pub_target=203.0.113.249 203.0.113.248\n' >> "$CFG"
: > "$FAKE_QDISC"; : > "$FAKE_LINKS"; : > "$FAKE_CLASSES"; : > "$FAKE_FILTER"
: > "$FAKE_IPT.filter"; : > "$FAKE_IPT.mangle"
rm -f "$STATE/plan.applied.tsv" "$STATE/sqm.applied" \
    "$STATE/autorate.state" "$STATE/autorate.rate" "$FAST_RTT_CALLS"
set_epoch 1791900000
write_signals 0 30
printf 'busy-then-idle\n' > "$FAKE_MONO_MODE"
# Stay busy through the entry observation, then go idle on the next quick
# sample. The accelerated wall clock advances 61 seconds per RTT call, so that
# sample is beyond the hold window. Busy lasts through the first one-second
# wait and the first entry observation, independently of clock read count.
printf '100100\n' > "$WORK/mono.threshold"
: > "$FAKE_DATE_DYNAMIC"
test_net_max_wait_steps=4
run_engine loop
[ "$(cat "$FAST_RTT_CALLS" 2>/dev/null || echo 0)" -ge 1 ] \
    || fail "setup: quick mode never sampled"
grep -q 'fast-rtt window closed: idle' "$STATE/net.log" \
    || fail "idle hold expiry was not logged"
grep -q '"quick":{"active":0,"state":"idle"' "$STATE/status.json" \
    || fail "expired quick mode did not return to idle status"
rm -f "$FAKE_DATE_DYNAMIC"
finish "quick mode is a bounded window rather than a second daemon"

begin "a quick sample reaches the decision engine only once"
reset_queues
reset_quick_fixtures
cfg_engine=net cfg_block=0 cfg_shaping=1 cfg_down=60000 cfg_up=30000
cfg_autorate=1 cfg_rules=""
write_config
printf 'devmon.main.pub_target=203.0.113.249 203.0.113.248\n' >> "$CFG"
: > "$FAKE_QDISC"; : > "$FAKE_LINKS"; : > "$FAKE_CLASSES"; : > "$FAKE_FILTER"
: > "$FAKE_IPT.filter"; : > "$FAKE_IPT.mangle"
rm -f "$STATE/plan.applied.tsv" "$STATE/sqm.applied" \
    "$STATE/autorate.state" "$STATE/autorate.rate" "$FAST_RTT_CALLS"
set_epoch 1791900000
write_signals 0 30
printf 'busy-then-idle\n' > "$FAKE_MONO_MODE"
# Traffic lasts through the first one-second baseline window, allowing exactly
# the first quick probe before the accelerated idle hold expires.
printf '100100\n' > "$WORK/mono.threshold"
: > "$FAKE_DATE_DYNAMIC"
test_net_max_wait_steps=2
test_net_max_apply_passes=2
test_autorate_script="$AUTORATE_STUB"
run_engine loop
decision_calls=$(wc -l < "$AUTORATE_CALLS" 2>/dev/null)
[ "${decision_calls:-0}" -ge 2 ] \
    || fail "setup: expected a slow baseline and one quick decision"
duplicate_observations=$(awk -F '\t' '$1 == "decide" { print $11 }' "$AUTORATE_CALLS" \
    | sort | uniq -d)
[ -z "$duplicate_observations" ] \
    || fail "quick sample was decided twice at observation(s): $duplicate_observations"
empty_observations=$(awk -F '\t' '$1 == "decide" && ($11 == "" || $11 !~ /^[0-9]+$/)' "$AUTORATE_CALLS")
[ -z "$empty_observations" ] \
    || fail "a decision omitted its monotonic observation id"
rm -f "$FAKE_DATE_DYNAMIC"
finish "the subsecond path and the next reconcile share one decision"

begin "external setrate during a probe wins without a stale rollback"
reset_queues
reset_quick_fixtures
cfg_engine=net cfg_block=0 cfg_shaping=1 cfg_down=60000 cfg_up=30000
cfg_autorate=1 cfg_rules=""
write_config
printf 'devmon.main.pub_target=203.0.113.249 203.0.113.248\n' >> "$CFG"
: > "$FAKE_QDISC"; : > "$FAKE_LINKS"; : > "$FAKE_CLASSES"; : > "$FAKE_FILTER"
: > "$FAKE_IPT.filter"; : > "$FAKE_IPT.mangle"
rm -f "$STATE/plan.applied.tsv" "$STATE/sqm.applied" \
    "$STATE/autorate.state" "$STATE/autorate.rate"
set_epoch 1791900000
write_signals 0 30
run_engine apply
reset_logs
printf 'busy\n' > "$FAKE_MONO_MODE"
: > "$FAKE_DATE_DYNAMIC"
# The probe stub runs a real second engine process while the loop is between
# its gate and its decision. This is the field failure: the loop held 60000
# while setrate confirmed 65000 and persisted it.
export DEVMON_TEST_RACE_RATE=65000
export DEVMON_TEST_RACE_PROBE=1
# The first wait step establishes the WAN byte baseline by design. The second
# starts the first real probe, which is the window where the external command
# must win.
test_net_max_wait_steps=2
run_engine loop
unset DEVMON_TEST_RACE_RATE DEVMON_TEST_RACE_PROBE
rm -f "$FAKE_DATE_DYNAMIC"
race_rc=$(cat "$WORK/race.rc" 2>/dev/null || echo 1)
if [ "$race_rc" != "0" ]; then
    cat "$WORK/race.err" 2>/dev/null
    fail "the external setrate failed during the race fixture (rc=$race_rc)"
fi
[ "$(class_rate_of "$TEST_IFB" 1:30)" = "65000kbit" ] \
    || fail "rate was '$(class_rate_of "$TEST_IFB" 1:30)' instead of external 65000kbit"
[ "$(class_write_count)" -eq 1 ] \
    || fail "race window contained $(class_write_count) class writes instead of one"
grep -q '^65000 ' "$STATE/autorate.rate" \
    || fail "rate file was '$(cat "$STATE/autorate.rate" 2>/dev/null)' instead of 65000"
grep -q '"reason":"external-rate"' "$STATE/status.json" \
    || fail "external adoption was not published"
reset_logs
run_engine apply
[ "$(class_write_count)" -eq 0 ] \
    || fail "the next slow reconcile reverted the external rate"
[ "$(class_rate_of "$TEST_IFB" 1:30)" = "65000kbit" ] \
    || fail "slow reconcile did not settle on the external rate"
finish "operator-confirmed rate is monotonic across quick and slow paths"

if [ "${DEVMON_KEEP_TEST_WORK:-0}" = "1" ]; then
    echo "kept test work: $WORK"
else
    rm -rf "$WORK"
fi
echo "----------------------------------------"
if [ "$failures" -eq 0 ]; then
    echo "net behavior tests PASSED"
    exit 0
fi
echo "$failures assertion(s) failed"
exit 1

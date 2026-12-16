#!/bin/sh
# Reproduce the rotation test with full iptables logging so the failed removal
# can be inspected: what was added, what was deleted, what -S showed.
set -u

ROOT="$(cd "$(dirname "$0")" && pwd)"
WORK="$(mktemp -d)"
BIN="$WORK/bin"
STATE="$WORK/state"
mkdir -p "$BIN" "$STATE" "$WORK/identity"

TEST_LAN="devmontestlan0"
TEST_WAN="devmontestwan0"
TC_LOG="$WORK/tc.log"
IPT_LOG="$WORK/ipt.log"
FAKE_QDISC="$WORK/fake.qdisc"
FAKE_CLASS="$WORK/fake.class"
FAKE_FILTER="$WORK/fake.filter"
FAKE_IPT="$WORK/fake.ipt"
: > "$TC_LOG"; : > "$IPT_LOG"
: > "$FAKE_QDISC"; : > "$FAKE_CLASS"; : > "$FAKE_FILTER"; : > "$FAKE_IPT"

# Minimal fakes: same contracts as policy-behavior-tests.sh.
cat > "$BIN/tc" <<'STUB'
#!/bin/sh
echo "tc $*" >> "$FAKE_TC_LOG"
exit 0
STUB
cat > "$BIN/iptables" <<'STUB'
#!/bin/sh
echo "iptables $*" >> "$FAKE_IPT_LOG"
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
chain_exists() {
    awk -F"$TAB" -v c="$1" '$1 == "chain" && $2 == c { f = 1 } END { exit(f ? 0 : 1) }' "$FAKE_IPT_STATE"
}
case "$1" in
    -N) chain_exists "$chain" && exit 1
        printf 'chain\t%s\n' "$chain" >> "$FAKE_IPT_STATE"; exit 0 ;;
    -L) chain_exists "$chain" || exit 1
        echo "Chain $chain (1 references)"; exit 0 ;;
    -S) chain_exists "$chain" || exit 1
        echo "-N $chain"
        awk -F"$TAB" -v c="$chain" '$1 == "rule" && $2 == c {
            print "-A " c " -s " $3 " -o " $4 " -j REJECT" }' "$FAKE_IPT_STATE"
        exit 0 ;;
    -A|-I)
        if [ -n "$src" ]; then
            printf 'rule\t%s\t%s\t%s\n' "$chain" "$src" "$out" >> "$FAKE_IPT_STATE"
        else
            printf 'jump\t%s\t%s\n' "$chain" "$target" >> "$FAKE_IPT_STATE"
        fi
        exit 0 ;;
    -D)
        if [ -n "$src" ]; then
            awk -F"$TAB" -v c="$chain" -v s="$src" '!($1 == "rule" && $2 == c && $3 == s)' "$FAKE_IPT_STATE" > "$FAKE_IPT_STATE.n"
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
cat > "$BIN/uci" <<'STUB'
#!/bin/sh
key="$3"
[ -n "$key" ] || exit 1
value=$(awk -F'=' -v k="$key" '$1 == k { sub(/^[^=]*=/, ""); print; exit }' "$FAKE_UCI_CFG")
[ -n "$value" ] || exit 1
printf '%s' "$value"
exit 0
STUB
cat > "$BIN/ip" <<'STUB'
#!/bin/sh
exit 0
STUB
chmod +x "$BIN/tc" "$BIN/iptables" "$BIN/uci" "$BIN/ip"

CFG="$WORK/uci.cfg"
cat > "$CFG" <<EOF
devmon.block.enabled=1
devmon.policy.lan_device=$TEST_LAN
devmon.policy.wan_device=$TEST_WAN
devmon.policy.interval=20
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

run_engine() {
    env DEVMON_BLOCK_DIR="$STATE" \
        DEVMON_UCI_CMD="$BIN/uci" DEVMON_IP_CMD="$BIN/ip" \
        DEVMON_TC_CMD="$BIN/tc" DEVMON_IPTABLES_CMD="$BIN/iptables" \
        DEVMON_POLICY_LUA="$ROOT/../ipk/data/usr/lib/lua/devmon/policy.lua" \
        DEVMON_IDENTITY_SCRIPT="$ROOT/../ipk/data/usr/bin/devmon-identity.sh" \
        DEVMON_IDENTITY_LUA="$ROOT/../ipk/data/usr/lib/lua/devmon/identity.lua" \
        DEVMON_LEASES="$WORK/leases" DEVMON_REGISTRY_DIR="$WORK/identity" \
        DEVMON_IDENTITY_LOCK="$WORK/lock" DEVMON_IDENTITY_LOG="$WORK/ilog" \
        FAKE_UCI_CFG="$CFG" DEVMON_LUA_BIN=lua5.1 \
        FAKE_TC_LOG="$TC_LOG" FAKE_IPT_LOG="$IPT_LOG" \
        FAKE_QDISC="$FAKE_QDISC" FAKE_CLASS="$FAKE_CLASS" \
        FAKE_FILTER="$FAKE_FILTER" FAKE_IPT_STATE="$FAKE_IPT" \
        sh "$ROOT/../ipk/data/usr/bin/devmon-policy.sh" "$1" > "$WORK/out.$1" 2>&1
}

show_engine_output() {
    echo "--- engine output ($1):"
    cat "$WORK/out.$1" 2>&1
}

printf '1758000000 02:00:00:10:00:03 192.0.2.75 syntheticdevice-0 02:00:00:10:00:04\n' > "$WORK/leases"
run_engine apply
show_engine_output apply
echo "=== iptables log after first apply ==="
grep -E '^iptables (-N|-A|-D|-I)' "$IPT_LOG"

printf '1758000900 02:00:00:10:00:05 192.0.2.66 syntheticdevice-0 02:00:00:10:00:06\n' > "$WORK/leases"
run_engine apply
show_engine_output apply
echo "=== iptables log after rotation apply ==="
grep -E '^iptables (-N|-A|-D|-I)' "$IPT_LOG"
echo "=== applied plan after rotation ==="
grep '^block' "$STATE/applied.tsv" 2>&1
echo "=== plan.tsv B lines ==="
grep '^B' "$STATE/plan.tsv" 2>&1

rm -rf "$WORK"

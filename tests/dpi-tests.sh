#!/bin/sh
# Behavior tests for the bounded protocol/application shadow classifier.
# They use fixture files only; no conntrack or network access is performed.
set -u

ROOT="$(cd "$(dirname "$0")" && pwd)"
SCRIPT="$ROOT/../ipk/data/usr/bin/devmon-dpi.sh"
WORK="$(mktemp -d)"
STATE="$WORK/state"
DETAIL="$WORK/detail"
DOMAINS="$WORK/domains"
SUMMARY="$WORK/summary"
DOMAIN_SUMMARY="$WORK/domain-summary"
BUDGET="$WORK/write-budget"
mkdir -p "$STATE" "$DETAIL" "$DOMAINS" "$SUMMARY" "$DOMAIN_SUMMARY"

fail() { echo "FAIL: $1"; exit 1; }

read_domain_month() (
    query_state=$1; query_domain=$2; query_summary=$3; query_month=$4
    : > "$query_state/query.names" || exit 1
    for path in "$query_domain"/"$query_month"-*.tsv "$query_summary"/"$query_month"-*.carry.tsv; do
        [ -f "$path" ] || continue
        name=${path##*/}; name=${name%.tsv}; name=${name%.carry}
        printf '%s.tsv\n' "$name" >> "$query_state/query.names" || exit 1
    done
    sort -u "$query_state/query.names" > "$query_state/query.sorted" || exit 1
    "${DEVMON_TEST_LUA:-lua}" "$ROOT/../ipk/data/usr/lib/lua/devmon/dpi.lua" month \
        "$query_state" domain "$query_month" "$query_summary" "$query_state/query.sorted" "$query_domain"
)

WANTED="$WORK/wanted"
CT="$WORK/conntrack"
MAP="$WORK/dns-map"
SOURCE="$WORK/domain-source"
TODAY="$WORK/today.tsv"
cat > "$WANTED" <<'EOF'
192.0.2.10
192.0.2.11
192.0.2.12
2001:db8::20
EOF
cat > "$MAP" <<'EOF'
203.0.113.10 example.test
203.0.113.50 cdn.test
2001:db8::10 v6.test
EOF
cat > "$TODAY" <<'EOF'
192.0.2.10 8000 2000
192.0.2.11 1000 1000
192.0.2.12 5000 1000
EOF

ENVV="DEVMON_DPI_LUA=$ROOT/../ipk/data/usr/lib/lua/devmon/dpi.lua DEVMON_LUA_BIN=${DEVMON_TEST_LUA:-lua} DEVMON_DPI_DIR=$STATE DEVMON_STATS_TODAY=$TODAY DEVMON_CONNTRACK=$CT \
DEVMON_DNS_MAP=$MAP DEVMON_DOMAIN_SOURCE=$SOURCE DEVMON_DETAIL_DIR=$DETAIL \
DEVMON_DOMAIN_DIR=$DOMAINS DEVMON_SUMMARY_DIR=$SUMMARY DEVMON_DPI_INTERVAL=5 \
DEVMON_DPI_FLUSH_INTERVAL=60 DEVMON_DPI_TOP_N=1 DEVMON_DPI_RETENTION_DAYS=90 \
DEVMON_DPI_MIN_FREE_KB=0 DEVMON_DOMAIN_SUMMARY_DIR=$DOMAIN_SUMMARY \
DEVMON_DPI_BUDGET_FILE=$BUDGET"

cat > "$CT" <<'EOF'
ipv4 2 tcp 6 7440 ESTABLISHED src=192.0.2.10 dst=203.0.113.10 sport=50000 dport=443 packets=5 bytes=1000 src=203.0.113.10 dst=198.51.100.3 sport=443 dport=50000 packets=8 bytes=2000 mark=0 use=1
ipv4 2 udp 17 30 src=192.0.2.11 dst=203.0.113.20 sport=51000 dport=4433 packets=2 bytes=400 src=203.0.113.20 dst=198.51.100.3 sport=4433 dport=51000 packets=3 bytes=900 mark=0 use=1
ipv6 10 tcp 6 120 SYN_SENT src=2001:db8::20 dst=2001:db8::10 sport=52000 dport=443 packets=1 bytes=80 src=2001:db8::10 dst=2001:db8::20 sport=443 dport=52000 packets=0 bytes=0 mark=0 use=1
ipv6 10 tcp 6 120 SYN_SENT src=2001:db8::99 dst=2001:db8::10 sport=54000 dport=443 packets=1 bytes=90 src=2001:db8::10 dst=2001:db8::99 sport=443 dport=54000 packets=0 bytes=0 mark=0 use=1
ipv4 2 tcp 6 120 SYN_SENT src=198.51.100.99 dst=198.51.100.1 sport=53000 dport=80 packets=1 bytes=70 src=198.51.100.1 dst=198.51.100.99 sport=80 dport=53000 packets=0 bytes=0 mark=0 use=1
ipv6 10 icmpv6 58 30 src=2001:db8::20 dst=2001:db8::30 type=128 code=0 id=1 packets=2 bytes=120 src=2001:db8::30 dst=2001:db8::20 type=129 code=0 id=1 packets=1 bytes=80 mark=0 use=1
ipv4 2 tcp 6 120 ESTABLISHED src=203.0.113.50 dst=198.51.100.3 sport=443 dport=60000 packets=20 bytes=5000 src=192.0.2.12 dst=203.0.113.50 sport=60000 dport=443 packets=5 bytes=1000 mark=0 use=1
EOF

# First observation establishes the baseline and must not invent traffic.
env $ENVV sh "$SCRIPT" poll "$WANTED" || fail "baseline poll failed"
[ -s "$STATE/flows.now.tsv" ] || fail "flow snapshot was not produced"
[ -s "$STATE/services.tsv" ] && fail "baseline poll folded an absolute counter as traffic"

# Increment all visible counters by a known amount. The classifier must emit
# both directions separately and must not double-count upload when bytes=0 is
# the first tuple value.
cat > "$CT" <<'EOF'
ipv4 2 tcp 6 7440 ESTABLISHED src=192.0.2.10 dst=203.0.113.10 sport=50000 dport=443 packets=15 bytes=3000 src=203.0.113.10 dst=198.51.100.3 sport=443 dport=50000 packets=18 bytes=6000 mark=0 use=1
ipv4 2 udp 17 30 src=192.0.2.11 dst=203.0.113.20 sport=51000 dport=4433 packets=3 bytes=500 src=203.0.113.20 dst=198.51.100.3 sport=4433 dport=51000 packets=4 bytes=1100 mark=0 use=1
ipv4 2 udp 17 30 src=192.0.2.10 dst=203.0.113.30 sport=51001 dport=9999 packets=1 bytes=0 src=203.0.113.30 dst=198.51.100.3 sport=9999 dport=51001 packets=2 bytes=300 mark=0 use=1
ipv6 10 tcp 6 120 SYN_SENT src=2001:db8::20 dst=2001:db8::10 sport=52000 dport=443 packets=2 bytes=180 src=2001:db8::10 dst=2001:db8::20 sport=443 dport=52000 packets=1 bytes=100 mark=0 use=1
ipv6 10 tcp 6 120 SYN_SENT src=2001:db8::99 dst=2001:db8::10 sport=54000 dport=443 packets=2 bytes=190 src=2001:db8::10 dst=2001:db8::99 sport=443 dport=54000 packets=1 bytes=100 mark=0 use=1
ipv6 10 icmpv6 58 30 src=2001:db8::20 dst=2001:db8::30 type=128 code=0 id=1 packets=3 bytes=220 src=2001:db8::30 dst=2001:db8::20 type=129 code=0 id=1 packets=2 bytes=180 mark=0 use=1
ipv4 2 tcp 6 120 ESTABLISHED src=203.0.113.50 dst=198.51.100.3 sport=443 dport=60000 packets=25 bytes=8000 src=192.0.2.12 dst=203.0.113.50 sport=60000 dport=443 packets=7 bytes=1400 mark=0 use=1
EOF
rm -f "$STATE/lastpoll"
env $ENVV sh "$SCRIPT" poll "$WANTED" || fail "delta poll failed"

grep -q '^192.0.2.10|up|ipv4|tcp|443|example.test|observed|0|2000$' \
    "$STATE/services.tsv" || fail "DNS-associated upload was not classified: $(cat "$STATE/services.tsv")"
grep -q '^192.0.2.10|down|ipv4|tcp|443|example.test|observed|4000|0$' \
    "$STATE/services.tsv" || fail "download direction was wrong or folded into upload"
grep -q '^192.0.2.11|down|ipv4|udp|4433|QUIC|observed|200|0$' \
    "$STATE/services.tsv" || fail "IPv4 QUIC classification missing"
grep -q '^192.0.2.10|down|ipv4|udp|9999|udp-9999|unknown|300|0$' \
    "$STATE/services.tsv" || fail "unknown traffic was not preserved with unknown confidence"
grep -q '^2001:db8::20|down|ipv6|tcp|443|v6.test|observed|100|0$' \
    "$STATE/services.tsv" || fail "IPv6 synthetic flow was not classified"
grep -q '^2001:db8::20|down|ipv6|icmpv6|0|ICMPv6|observed|100|0$' \
    "$STATE/services.tsv" || fail "ICMPv6 flow was not classified without transport ports"
grep -q '^2001:db8::20|up|ipv6|icmpv6|0|ICMPv6|observed|0|100$' \
    "$STATE/services.tsv" || fail "ICMPv6 upload was not classified"
grep -q '^192.0.2.12|down|ipv4|tcp|443|cdn.test|observed|3000|0$' \
    "$STATE/services.tsv" || fail "inbound DNAT flow was not attributed to its LAN client"
grep -q '^192.0.2.12|up|ipv4|tcp|443|cdn.test|observed|0|400$' \
    "$STATE/services.tsv" || fail "inbound DNAT upload direction was wrong"
grep -q '198.51.100.99' "$STATE/services.tsv" && fail "a non-LAN source was classified"
grep -q '2001:db8::99' "$STATE/services.tsv" && fail "a non-LAN IPv6 source was classified"

# Compare all incremental outputs against a full service aggregation before
# status or archival can change any cache file.
"${DEVMON_TEST_LUA:-lua}" "$ROOT/../ipk/data/usr/lib/lua/devmon/dpi.lua" aggregate "$STATE" \
    || fail "full aggregation oracle failed"
for name in protocols.tsv classification.tsv aggregate.meta; do
    cmp -s "$STATE/$name" "$STATE/$name.tmp" || fail "incremental oracle mismatch: $name"
done

env $ENVV sh "$SCRIPT" status > "$WORK/engine.json" || fail "status failed"
python3 - "$WORK/engine.json" "$STATE/protocols.tsv" "$STATE/classification.tsv" <<'PYEOF' || fail "engine JSON/invariants invalid"
import json, sys
j = json.load(open(sys.argv[1]))
assert j["backend"] == "tc-total+conntrack-shadow"
assert j["exact_ebpf"] is False
assert j["ready"] is False
assert j["ipv6_rows"] >= 1
assert 0 < j["coverage_pct"] <= 100
assert j["poll_ms"] >= 0
assert j["daily_write_budget"] == 1572864
assert j["detail_history_budget"] == 16777216
assert j["domain_history_budget"] == 8388608
assert open(sys.argv[2]).read(), "protocols.tsv empty"
assert open(sys.argv[3]).read(), "classification.tsv empty"
PYEOF

# Domain history is adapter-driven and must be persisted with the same daily
# rollover and retention machinery as protocol detail.
cat > "$SOURCE" <<'EOF'
192.0.2.10 down example.test 700
192.0.2.10 up example.test 100
EOF
env $ENVV sh "$SCRIPT" poll "$WANTED" || fail "domain poll failed"
rm -f "$STATE/lastpoll"
env $ENVV sh "$SCRIPT" poll "$WANTED" || fail "unchanged domain poll failed"
day=$(date +%Y-%m-%d)
env $ENVV sh "$SCRIPT" flush "$day" || fail "detail flush failed"
[ -f "$DETAIL/$day.tsv" ] || fail "protocol day file missing"
[ -f "$DOMAINS/$day.tsv" ] || fail "domain day file missing"
read_domain_month "$STATE" "$DOMAINS" "$DOMAIN_SUMMARY" "${day%-*}" || fail "domain month query failed"
cp "$STATE/month.tsv" "$WORK/domain.month.tsv"
grep -q 'Other' "$DETAIL/$day.tsv" || fail "Top-N overflow was not summarized as Other"
grep -q 'example.test' "$DOMAINS/$day.tsv" || fail "domain history missing"
[ -f "$SOURCE" ] && fail "domain source batch was not consumed"
[ "$(grep -c 'example.test' "$DOMAINS/$day.tsv")" = "1" ] \
    || fail "domain source was folded more than once"
flushes_before=$(grep -c . "$BUDGET" 2>/dev/null)
env $ENVV sh "$SCRIPT" flush "$day" || fail "unchanged detail flush failed"
flushes_after=$(grep -c . "$BUDGET" 2>/dev/null)
[ "$flushes_after" = "$flushes_before" ] \
    || fail "unchanged detail files were written again"
case "$(uname -s 2>/dev/null)" in
    Windows_NT|MINGW*|MSYS*|CYGWIN*) : ;;
    *)
        [ "$(stat -c '%a' "$DETAIL/$day.tsv" 2>/dev/null)" = "600" ] \
            || fail "detail file permissions are not 0600"
        ;;
esac

# All archive bytes and monthly columns must survive end to end.
python3 - "$DETAIL/$day.tsv" "$DOMAINS/$day.tsv" "$SUMMARY/$(date +%Y-%m).tsv" "$WORK/domain.month.tsv" <<'PYEOF' || fail "archive bytes or top ordering wrong"
import sys
rows = [line.rstrip("\n").split("\t") for line in open(sys.argv[1])]
assert all(len(r)==6 and r[3].isdigit() and r[4].isdigit() for r in rows), rows
assert [r for r in rows if r[0]=="192.0.2.10" and r[2]=="example.test"] == [["192.0.2.10","ipv4","example.test","4000","2000","observed"]], rows
assert [r for r in rows if r[0]=="192.0.2.10" and r[2]=="Other"] == [["192.0.2.10","-mixed","Other","300","0","unknown"]], rows
assert sum(int(r[3]) for r in rows)==7700, rows
assert sum(int(r[4]) for r in rows)==2700, rows
assert open(sys.argv[1]).read()==open(sys.argv[3]).read()
assert open(sys.argv[2]).read()=="192.0.2.10\texample.test\t700\t100\n"
assert open(sys.argv[2]).read()==open(sys.argv[4]).read()
PYEOF

# Repeated unchanged flows add no zero service rows and do not rebuild the
# aggregates. Keep the full flow snapshot for the next increment.
sort "$STATE/services.tsv" > "$WORK/services.before"
printf '192.0.2.10|down|ipv4|udp|8|zero|unknown|0|0\n' >> "$STATE/services.tsv"
rm -f "$STATE/services.compacted" "$STATE/lastpoll"
env $ENVV sh "$SCRIPT" poll "$WANTED" || fail "zero compaction poll failed"
sort "$STATE/services.tsv" > "$WORK/services.after"
cmp -s "$WORK/services.before" "$WORK/services.after" || fail "zero compaction changed nonzero history"
[ ! -s "$STATE/services.delta.tsv" ] || fail "unchanged flow created zero deltas"
# The released shell parser also generated empty-confidence zero rows when an
# application label contained a space. A real poll must compact those rows,
# while status/flush/cleanup can still preserve all measured bytes before it.
printf '192.0.2.10|up|ipv4|tcp|5223|Apple||0|0\n198.51.100.10|down|ipv4|tcp|5228|Google||0|0\n' >> "$STATE/services.tsv"
rm -f "$STATE/services.compacted" "$STATE/lastpoll"
: > "$STATE/aggregate.dirty"
env $ENVV sh "$SCRIPT" status > "$WORK/released-zero.json" || fail "released zero rows blocked status"
env $ENVV sh "$SCRIPT" flush "$day" || fail "released zero rows blocked flush"
env $ENVV sh "$SCRIPT" poll "$WANTED" || fail "released zero rows blocked poll"
sort "$STATE/services.tsv" > "$WORK/services.after"
cmp -s "$WORK/services.before" "$WORK/services.after" || fail "released zero compaction changed measured bytes"
printf 'unchanged-aggregate\n' > "$STATE/protocols.tsv"
rm -f "$STATE/lastpoll"
env $ENVV sh "$SCRIPT" poll "$WANTED" || fail "no-data reuse poll failed"
grep -qx unchanged-aggregate "$STATE/protocols.tsv" || fail "no-data poll rebuilt services aggregate"
: > "$STATE/aggregate.dirty"
env $ENVV sh "$SCRIPT" status >/dev/null || fail "aggregate refresh failed"

# Same application in two address families keeps separate truthful rows.
printf '192.0.2.10|down|ipv6|tcp|443|example.test|observed|5|0\n' >> "$STATE/services.tsv"
: > "$STATE/aggregate.dirty"
env $ENVV sh "$SCRIPT" status >/dev/null || fail "family status failed"
[ "$(awk -F '\t' '$1=="192.0.2.10" && $3=="example.test" {n++} END {print n+0}' "$STATE/protocols.tsv")" = 2 ] || fail "v4/v6 application rows merged"
# Remove the synthetic family row before subsequent original-day assertions.
sed '/|ipv6|tcp|443|example.test|/d' "$STATE/services.tsv" > "$STATE/services.tmp"
mv "$STATE/services.tmp" "$STATE/services.tsv"
: > "$STATE/aggregate.dirty"

# A per-day cap alone is not a flash budget: hundreds of retained days could
# still exhaust overlay. The oldest detail files are pruned before the total
# cap is exceeded; monthly summaries remain independent.
today_epoch=$(date +%s)
old_day=$(date -d "@$((today_epoch - 172800))" +%Y-%m-%d)
new_day=$(date -d "@$((today_epoch - 86400))" +%Y-%m-%d)
awk 'BEGIN {for(i=0;i<17000;i++) printf "192.0.2.10\tipv4\tarchive-app\t1\t1\tobserved\n"}' > "$DETAIL/$old_day.tsv"
awk 'BEGIN {for(i=0;i<17000;i++) printf "192.0.2.10\tipv4\tarchive-app\t1\t1\tobserved\n"}' > "$DETAIL/$new_day.tsv"
env $ENVV DEVMON_DPI_MIN_FREE_KB=0 DEVMON_DPI_DETAIL_TOTAL_BUDGET=1048576 sh "$SCRIPT" flush "$day" \
    || fail "total history cap flush failed"
[ -f "$DETAIL/$old_day.tsv" ] && fail "oldest detail file was not pruned"
[ -f "$DETAIL/$new_day.tsv" ] || fail "newer detail file was pruned too early"

# quality-pass exists for the external performance gate; it cannot make the
# conntrack-only classifier look like an exact eBPF backend.
printf '%s\n' "$(( $(date +%s) - 90000 ))" > "$STATE/shadow.start"
env $ENVV sh "$SCRIPT" quality-pass
env $ENVV sh "$SCRIPT" status > "$WORK/ready.json"
python3 - "$WORK/ready.json" <<'PYEOF' || fail "quality gate leaked into exact backend"
import json, sys
j = json.load(open(sys.argv[1]))
assert j["ready"] is False  # coverage gate still applies
assert j["exact_ebpf"] is False
PYEOF

# Reboot recovery resumes the saved Top-N application/Other aggregates exactly
# once. Service protocol and port detail are explicitly unknown after recovery.
env $ENVV sh "$SCRIPT" cleanup || fail "recovery cleanup failed"
env $ENVV sh "$SCRIPT" poll "$WANTED" || fail "same-day recovery poll failed"
grep -qx '192.0.2.10|down|ipv4|unknown|0|example.test|observed|4000|0' "$STATE/services.tsv" || fail "same-day saved application lost"
grep -qx '192.0.2.10|down|-mixed|unknown|0|Other|unknown|300|0' "$STATE/services.tsv" || fail "saved Other aggregate lost"
cp "$STATE/services.tsv" "$WORK/recovered.before"
rm -f "$STATE/lastpoll"
env $ENVV sh "$SCRIPT" poll "$WANTED" || fail "second recovery poll failed"
cmp -s "$WORK/recovered.before" "$STATE/services.tsv" || fail "archive was seeded twice"

# A failed rollover does not clear old totals, consume the next conntrack delta,
# or stamp successful polls/flushes. Retry folds every byte exactly once.
roll_old=$(date -d "@$(( $(date +%s)-86400 ))" +%Y-%m-%d)
printf '%s\n' "$roll_old" > "$STATE/today.day"
printf '10\n' > "$STATE/lastpoll"
printf '20\n' > "$STATE/lastflush"
cp "$STATE/services.tsv" "$WORK/roll.before"
cp "$STATE/flows.prev.tsv" "$WORK/prev.before"
printf '%s 65536\n' "$(date +%s)" > "$WORK/full-budget"
env $ENVV DEVMON_DPI_BUDGET_FILE="$WORK/full-budget" DEVMON_DPI_DAILY_WRITE_BUDGET=65536 \
    sh "$SCRIPT" poll "$WANTED" 2>"$WORK/roll.err" && fail "failed rollover returned success"
grep -q 'day-flush-failed' "$WORK/roll.err" || fail "rollover error lacks stage"
cmp -s "$WORK/roll.before" "$STATE/services.tsv" || fail "rollover discarded old bytes"
cmp -s "$WORK/prev.before" "$STATE/flows.prev.tsv" || fail "rollover advanced flow baseline"
[ "$(cat "$STATE/lastpoll")" = 10 ] || fail "failed rollover stamped lastpoll"
[ "$(cat "$STATE/lastflush")" = 20 ] || fail "failed rollover stamped lastflush"
env $ENVV sh "$SCRIPT" poll "$WANTED" || fail "rollover retry failed"
[ "$(cat "$STATE/today.day")" = "$day" ] || fail "retry did not advance day"

# Snapshot and domain parse failures remain retryable at the same flow baseline.
cp "$STATE/flows.prev.tsv" "$WORK/prev.before"
rm -f "$STATE/lastpoll"
env $ENVV DEVMON_CONNTRACK="$WORK/missing-conntrack" sh "$SCRIPT" poll "$WANTED" 2>"$WORK/snapshot.err" \
    && fail "missing snapshot returned success"
grep -q snapshot-failed "$WORK/snapshot.err" || fail "missing snapshot error hidden"
cmp -s "$WORK/prev.before" "$STATE/flows.prev.tsv" || fail "snapshot failure advanced baseline"
printf '192.0.2.10 side domain.test missing-bytes\n' > "$SOURCE"
env $ENVV sh "$SCRIPT" poll "$WANTED" 2>"$WORK/domain.err" && fail "invalid domain batch returned success"
grep -q domain-fold-failed "$WORK/domain.err" || fail "domain error hidden"
cmp -s "$WORK/prev.before" "$STATE/flows.prev.tsv" || fail "domain failure consumed flow delta"
printf '192.0.2.10 down retry.test 19\n' > "$STATE/domains.source.processing"
env $ENVV sh "$SCRIPT" poll "$WANTED" || fail "domain batch retry failed"
grep -qx '192.0.2.10|retry.test 19 0' "$STATE/domains.tsv" || fail "domain retry lost bytes"

# Two ICMP IDs with different absolute counters must remain separate snapshots.
env $ENVV sh "$SCRIPT" cleanup || fail "icmp cleanup failed"
rm -f "$DETAIL/$day.tsv" "$DOMAINS/$day.tsv"
: > "$CT"
for id in 1 2; do
    printf 'ipv4 2 icmp 1 30 src=192.0.2.10 dst=203.0.113.90 type=8 code=0 id=%s bytes=%s src=203.0.113.90 dst=192.0.2.10 type=0 code=0 id=%s bytes=%s\n' "$id" "$((id*100))" "$id" "$((id*200))" >> "$CT"
done
env $ENVV sh "$SCRIPT" poll "$WANTED" || fail "icmp baseline failed"
: > "$CT"
for id in 1 2; do
    printf 'ipv4 2 icmp 1 30 src=192.0.2.10 dst=203.0.113.90 type=8 code=0 id=%s bytes=%s src=203.0.113.90 dst=192.0.2.10 type=0 code=0 id=%s bytes=%s\n' "$id" "$((id*100+10))" "$id" "$((id*200+20))" >> "$CT"
done
rm -f "$STATE/lastpoll"
env $ENVV sh "$SCRIPT" poll "$WANTED" || fail "icmp delta failed"
grep -qx '192.0.2.10|down|ipv4|icmp|0|ICMP|observed|40|0' "$STATE/services.tsv" || fail "two ICMP IDs double charged download"
grep -qx '192.0.2.10|up|ipv4|icmp|0|ICMP|observed|0|20' "$STATE/services.tsv" || fail "two ICMP IDs double charged upload"

# Published malformed application archives retain their embedded counts after
# restart and in month summaries. Reads leave prior-day source bytes intact.
env $ENVV sh "$SCRIPT" cleanup || fail "legacy cleanup failed"
cat > "$DETAIL/$day.tsv" <<'EOF'
192.0.2.10	ipv4	HTTPS/TLS	0	0	observed 7000 2000
192.0.2.10	-mixed	Other	0	0	unknown
192.0.2.10	ipv4	unused	0	0	 0 0
192.0.2.11	SSH	100	200	observed
192.0.2.12	HTTP	0	0	observed 30 40
EOF
cp "$DETAIL/$day.tsv" "$WORK/legacy.before"
mkdir -p "$STATE" || fail "legacy restart state setup failed"
date +%s > "$STATE/lastflush"
env $ENVV sh "$SCRIPT" poll "$WANTED" || fail "published legacy archive rejected"
cmp -s "$WORK/legacy.before" "$DETAIL/$day.tsv" || fail "restart seed rewrote the original archive"
grep -qx '192.0.2.10|down|ipv4|unknown|0|HTTPS/TLS|observed|7000|0' "$STATE/services.tsv" \
    || fail "legacy embedded download lost"
grep -qx '192.0.2.10|up|ipv4|unknown|0|HTTPS/TLS|observed|0|2000' "$STATE/services.tsv" \
    || fail "legacy embedded upload lost"
grep -qx '192.0.2.12|down|ipv4|unknown|0|HTTP|observed|30|0' "$STATE/services.tsv" \
    || fail "five-column embedded download lost after restart"
grep -qx '192.0.2.12|up|ipv4|unknown|0|HTTP|observed|0|40' "$STATE/services.tsv" \
    || fail "five-column embedded upload lost after restart"
env $ENVV sh "$SCRIPT" flush "$day" || fail "recovered legacy archive flush failed"
grep -qx '192.0.2.10	ipv4	HTTPS/TLS	7000	2000	observed' "$SUMMARY/$(date +%Y-%m).tsv" \
    || fail "month summary lost recovered counts"

env $ENVV sh "$SCRIPT" cleanup || fail "cleanup failed"
[ -d "$STATE" ] && fail "cleanup left runtime state"

# A pre-existing daily budget must stop new detail writes before they consume
# more overlay space. The live /tmp aggregate remains available for the next
# day or after the operator increases/clears the budget.
OVER_DETAIL="$WORK/over-detail"
OVER_DOMAIN="$WORK/over-domain"
OVER_SUMMARY="$WORK/over-summary"
OVER_DOMAIN_SUMMARY="$WORK/over-domain-summary"
OVER_BUDGET="$WORK/over-budget"
mkdir -p "$STATE" "$OVER_DETAIL" "$OVER_DOMAIN" "$OVER_SUMMARY" "$OVER_DOMAIN_SUMMARY"
printf '192.0.2.10|down|ipv4|tcp|443|HTTPS/TLS|observed|100|0\n' \
    > "$STATE/services.tsv"
printf '%s 65536\n' "$(date +%s)" > "$OVER_BUDGET"
env $ENVV DEVMON_DETAIL_DIR="$OVER_DETAIL" DEVMON_DOMAIN_DIR="$OVER_DOMAIN" \
    DEVMON_SUMMARY_DIR="$OVER_SUMMARY" DEVMON_DOMAIN_SUMMARY_DIR="$OVER_DOMAIN_SUMMARY" \
    DEVMON_DPI_BUDGET_FILE="$OVER_BUDGET" DEVMON_DPI_DAILY_WRITE_BUDGET=65536 \
    sh "$SCRIPT" flush "$day" && fail "detail write ignored the daily budget"
[ -f "$OVER_DETAIL/$day.tsv" ] && fail "budget-exceeded protocol file was written"

# Retention and byte pruning carry exact canonical contributions by day.
# Rebuilding a monthly summary never adds a carried day a second time.
CARRY_STATE="$WORK/carry-state"
CARRY_DETAIL="$WORK/carry-detail"
CARRY_DOMAIN="$WORK/carry-domain"
CARRY_SUMMARY="$WORK/carry-summary"
CARRY_DOMAIN_SUMMARY="$WORK/carry-domain-summary"
CARRY_BUDGET="$WORK/carry-budget"
mkdir -p "$CARRY_STATE" "$CARRY_DETAIL" "$CARRY_DOMAIN" "$CARRY_SUMMARY" "$CARRY_DOMAIN_SUMMARY"
CARRY_ENV="DEVMON_DPI_LUA=$ROOT/../ipk/data/usr/lib/lua/devmon/dpi.lua DEVMON_LUA_BIN=${DEVMON_TEST_LUA:-lua} DEVMON_DPI_DIR=$CARRY_STATE DEVMON_DETAIL_DIR=$CARRY_DETAIL DEVMON_DOMAIN_DIR=$CARRY_DOMAIN DEVMON_SUMMARY_DIR=$CARRY_SUMMARY DEVMON_DOMAIN_SUMMARY_DIR=$CARRY_DOMAIN_SUMMARY DEVMON_DPI_BUDGET_FILE=$CARRY_BUDGET DEVMON_DPI_MIN_FREE_KB=0 DEVMON_DPI_RETENTION_DAYS=1 DEVMON_DPI_DOMAIN_TOTAL_BUDGET=1048576"
printf '192.0.2.1\tipv4\tHTTP\t0\t0\tobserved 10 20\n192.0.2.1\tSSH\t30\t40\tinferred\n' > "$CARRY_DETAIL/2026-11-01.tsv"
printf '192.0.2.1\tipv4\tHTTP\t50\t60\tobserved\n' > "$CARRY_DETAIL/2026-11-02.tsv"
printf '192.0.2.1\tipv4\tHTTP\t70\t80\tobserved\n' > "$CARRY_DETAIL/2026-11-03.tsv"
for d in 01 02; do
    awk 'BEGIN {for(i=0;i<23000;i++) printf "192.0.2.1\tretained-domain.test\t1\t2\n"}' > "$CARRY_DOMAIN/2026-11-$d.tsv"
done
env $CARRY_ENV sh "$SCRIPT" flush 2026-11-03 || fail "carry retention flush failed"
[ ! -f "$CARRY_DETAIL/2026-11-01.tsv" ] && [ ! -f "$CARRY_DETAIL/2026-11-02.tsv" ] || fail "retention kept carried source days"
[ ! -f "$CARRY_DOMAIN/2026-11-01.tsv" ] && [ -f "$CARRY_DOMAIN/2026-11-02.tsv" ] || fail "domain byte pruning wrong"
read_domain_month "$CARRY_STATE" "$CARRY_DOMAIN" "$CARRY_DOMAIN_SUMMARY" 2026-11 || fail "pruned domain month query failed"
python3 - "$CARRY_SUMMARY" "$CARRY_SUMMARY/2026-11.tsv" "$CARRY_DOMAIN_SUMMARY/2026-11-01.carry.tsv" "$CARRY_STATE/month.tsv" <<'PYEOF' || fail "carry rows or totals wrong"
import sys
from pathlib import Path
carry = [r.rstrip().split('\t') for path in sorted(Path(sys.argv[1]).glob('2026-11-*.carry.tsv')) for r in open(path)]
assert [r for r in carry if r[0]=='D'] == [['D','2026-11-01'],['D','2026-11-02']], carry
assert all(len(r)==8 for r in carry if r[0]=='R'), carry
rows = [r.rstrip().split('\t') for r in open(sys.argv[2])]
assert rows == [['192.0.2.1','ipv4','HTTP','130','160','observed'],['192.0.2.1','ipv4','SSH','30','40','inferred']], rows
assert open(sys.argv[3]).read() == 'D\t2026-11-01\nR\t2026-11-01\t192.0.2.1\tretained-domain.test\t23000\t46000\n'
assert open(sys.argv[4]).read() == '192.0.2.1\tretained-domain.test\t46000\t92000\n'
PYEOF
cp "$CARRY_SUMMARY/2026-11.tsv" "$WORK/carry-month.before"
cp "$CARRY_STATE/month.tsv" "$WORK/domain-month.before"
rm -f "$CARRY_SUMMARY/2026-11.tsv"
env $CARRY_ENV sh "$SCRIPT" flush 2026-11-03 || fail "monthly carry recovery failed"
cmp -s "$WORK/carry-month.before" "$CARRY_SUMMARY/2026-11.tsv" || fail "month shrank after carry recovery"
read_domain_month "$CARRY_STATE" "$CARRY_DOMAIN" "$CARRY_DOMAIN_SUMMARY" 2026-11 || fail "domain month carry recovery query failed"
cmp -s "$WORK/domain-month.before" "$CARRY_STATE/month.tsv" || fail "domain month shrank after carry recovery"

# Failed carry publication keeps the source day and the successful-flush stamp.
printf '192.0.2.1\tipv4\tHTTP\t7\t8\tobserved\n' > "$CARRY_DETAIL/2026-11-04.tsv"
cp "$CARRY_DETAIL/2026-11-03.tsv" "$WORK/prune-source.before"
mkdir "$CARRY_SUMMARY/2026-11-03.carry.tsv.tmp"
printf '123\n' > "$CARRY_STATE/lastflush"
env $CARRY_ENV sh "$SCRIPT" flush 2026-11-04 2>"$WORK/carry.err" && fail "carry target conflict returned success"
grep -q publish-target-conflict "$WORK/carry.err" || fail "carry conflict cause hidden"
cmp -s "$WORK/prune-source.before" "$CARRY_DETAIL/2026-11-03.tsv" || fail "failed carry discarded source"
[ "$(cat "$CARRY_STATE/lastflush")" = 123 ] || fail "failed carry stamped flush"
rmdir "$CARRY_SUMMARY/2026-11-03.carry.tsv.tmp"

# BusyBox ash may resolve applets before PATH scripts. Source the implementation
# in a private runner with shell functions so both injected failures are reached.
FAULT_RUNNER="$WORK/fault-runner.sh"
cat > "$FAULT_RUNNER" <<'EOF'
#!/bin/sh
rm() {
    for path in "$@"; do
        if [ "$path" = "${DEVMON_TEST_FAIL_DELETE:-}" ]; then
            echo "injected source deletion failure" >&2
            return 1
        fi
    done
    command rm "$@"
}
df() {
    if [ "${DEVMON_TEST_LOW_SPACE:-0}" = 1 ]; then
        printf 'Filesystem 1024-blocks Used Available Capacity Mounted on\nfixture 100 99 1 99%% /\n'
        return 0
    fi
    command df "$@"
}
cp() {
    for path in "$@"; do
        if [ "$path" = "${DEVMON_TEST_FAIL_COPY:-}" ]; then
            echo "injected staging copy failure" >&2
            return 1
        fi
    done
    command cp "$@"
}
product=$1
shift
. "$product"
EOF
# A deletion failure after exact carry publication must remain retryable.
env $CARRY_ENV DEVMON_TEST_FAIL_DELETE="$CARRY_DETAIL/2026-11-03.tsv" \
    sh "$FAULT_RUNNER" "$SCRIPT" flush 2026-11-04 2>"$WORK/delete.err" && fail "source deletion failure returned success"
grep -q 'injected source deletion failure' "$WORK/delete.err" || fail "source deletion fault was not injected"
grep -q prune-delete-failed "$WORK/delete.err" || fail "source deletion cause hidden"
[ -f "$CARRY_DETAIL/2026-11-03.tsv" ] || fail "failed delete removed source"
printf 'D\t2026-11-03\nR\t2026-11-03\t192.0.2.1\tipv4\tHTTP\t70\t80\tobserved\n' > "$WORK/delete-carry.expected"
# Native Windows Lua writes CRLF to files; compare the canonical TSV rows.
sed 's/\r$//' "$CARRY_SUMMARY/2026-11-03.carry.tsv" > "$WORK/delete-carry.rows" || fail "cannot read published carry"
cmp -s "$WORK/delete-carry.expected" "$WORK/delete-carry.rows" || fail "delete failure preceded exact carry publication"
cp "$CARRY_SUMMARY/2026-11.tsv" "$WORK/delete-month.before"
env $CARRY_ENV sh "$SCRIPT" flush 2026-11-04 || fail "source deletion retry failed"
cmp -s "$WORK/delete-month.before" "$CARRY_SUMMARY/2026-11.tsv" || fail "source deletion retry counted day twice"
[ "$(cat "$CARRY_SUMMARY"/2026-11-*.carry.tsv | grep -c '^D')" = 3 ] || fail "carry retry duplicated day marker"

# Sidecars share the 12-month summary retention window.
for m in 01 02 03 04 05 06 07 08 09 10 11 12; do
    printf 'D\t2025-%s-01\n' "$m" > "$CARRY_SUMMARY/2025-$m-01.carry.tsv"
    : > "$CARRY_SUMMARY/2025-$m.tsv"
done
env $CARRY_ENV sh "$SCRIPT" flush 2026-11-04 || fail "carry month retention failed"
[ ! -f "$CARRY_SUMMARY/2025-01-01.carry.tsv" ] && [ ! -f "$CARRY_SUMMARY/2025-01.tsv" ] || fail "carry exceeded twelve months"
[ -f "$CARRY_SUMMARY/2025-02-01.carry.tsv" ] || fail "carry month pruned too early"

# A malformed carry fails explicitly and keeps its source archive.
cp "$CARRY_SUMMARY/2026-11-01.carry.tsv" "$WORK/carry.valid"
printf 'D\t2026-11-01\nR\t2026-11-02\t192.0.2.1\tipv4\tHTTP\t7\t8\tobserved\n' > "$CARRY_SUMMARY/2026-11-01.carry.tsv"
env $CARRY_ENV sh "$SCRIPT" flush 2026-11-04 2>"$WORK/corrupt-carry.err" && fail "corrupt carry returned success"
grep -q 'invalid carry row provenance' "$WORK/corrupt-carry.err" || fail "corrupt carry cause hidden"
[ -f "$CARRY_DETAIL/2026-11-04.tsv" ] || fail "corrupt carry discarded current source"
cp "$WORK/carry.valid" "$CARRY_SUMMARY/2026-11-01.carry.tsv"

# Capacity and daily-write limits apply to sidecars before source deletion.
mkdir "$WORK/cap-state" "$WORK/cap-detail" "$WORK/cap-summary"
awk 'BEGIN {for(i=0;i<1800;i++) printf "192.0.2.1\tipv4\tapp-%04d\t1\t2\tobserved\n",i}' > "$WORK/cap-detail/2026-11-02.tsv"
printf '192.0.2.1\tipv4\tnew\t1\t2\tobserved\n' > "$WORK/cap-detail/2026-11-03.tsv"
CAP_ENV="DEVMON_DPI_DIR=$WORK/cap-state DEVMON_DETAIL_DIR=$WORK/cap-detail DEVMON_SUMMARY_DIR=$WORK/cap-summary DEVMON_DPI_BUDGET_FILE=$WORK/cap-budget DEVMON_DPI_MAX_DETAIL_BYTES=65536"
printf '321\n' > "$WORK/cap-state/lastflush"
env $CARRY_ENV $CAP_ENV sh "$SCRIPT" flush 2026-11-03 2>"$WORK/cap.err" && fail "oversized carry returned success"
grep -q archive-capacity "$WORK/cap.err" || fail "carry capacity cause hidden"
[ -f "$WORK/cap-detail/2026-11-02.tsv" ] || fail "oversized carry discarded source"
[ "$(cat "$WORK/cap-state/lastflush")" = 321 ] || fail "oversized carry stamped flush"
printf '192.0.2.1\tipv4\told\t1\t2\tobserved\n' > "$WORK/cap-detail/2026-11-01.tsv"
rm -f "$WORK/cap-detail/2026-11-02.tsv"
# Generate the same month first, then saturate only the upcoming carry write.
env $CARRY_ENV $CAP_ENV DEVMON_DPI_RETENTION_DAYS=90 sh "$SCRIPT" flush 2026-11-03 || fail "carry budget fixture failed"
printf '%s 65536\n' "$(date +%s)" > "$WORK/cap-budget"
env $CARRY_ENV $CAP_ENV DEVMON_DPI_DAILY_WRITE_BUDGET=65536 sh "$SCRIPT" flush 2026-11-03 2>"$WORK/cap-budget.err" && fail "carry ignored write budget"
grep -q budget-exhausted "$WORK/cap-budget.err" || fail "carry budget cause hidden"
[ -f "$WORK/cap-detail/2026-11-01.tsv" ] || fail "budget-exceeded carry discarded source"

# A carried current day restores after a reboot, including if the carry was
# published before a daily rewrite failed. The carry is the coherent source.
mkdir "$WORK/restore-state" "$WORK/restore-detail" "$WORK/restore-summary" "$WORK/restore-domain" "$WORK/restore-domain-summary"
printf 'D\t%s\nR\t%s\t192.0.2.1\tipv4\tHTTP\t10\t20\tobserved\n' "$day" "$day" > "$WORK/restore-summary/$day.carry.tsv"
printf '192.0.2.1\tipv4\tHTTP\t1\t2\tobserved\n' > "$WORK/restore-detail/$day.tsv"
printf 'D\t%s\nR\t%s\t192.0.2.1\tcarry.test\t30\t40\n' "$day" "$day" > "$WORK/restore-domain-summary/$day.carry.tsv"
RESTORE_ENV="DEVMON_DPI_DIR=$WORK/restore-state DEVMON_DETAIL_DIR=$WORK/restore-detail DEVMON_SUMMARY_DIR=$WORK/restore-summary DEVMON_DOMAIN_DIR=$WORK/restore-domain DEVMON_DOMAIN_SUMMARY_DIR=$WORK/restore-domain-summary DEVMON_DPI_BUDGET_FILE=$WORK/restore-budget DEVMON_DPI_INTERVAL=5"
env $ENVV $RESTORE_ENV sh "$SCRIPT" poll "$WANTED" || fail "carried current-day restore failed"
grep -qx '192.0.2.1|down|ipv4|unknown|0|HTTP|observed|10|0' "$WORK/restore-state/services.tsv" || fail "carry restore chose stale daily bytes"
grep -qx '192.0.2.1|carry.test 30 40' "$WORK/restore-state/domains.tsv" || fail "carry domain restore lost bytes"
cp "$WORK/restore-state/services.tsv" "$WORK/restore.before"
rm -f "$WORK/restore-state/lastpoll"
env $ENVV $RESTORE_ENV sh "$SCRIPT" poll "$WANTED" || fail "carried restore retry failed"
cmp -s "$WORK/restore.before" "$WORK/restore-state/services.tsv" || fail "carry restore counted same day twice"

# Interrupted folds resume remaining renames without re-adding service/domain
# deltas. A failed remaining rename reports its exact file and preserves ready.
mkdir "$WORK/restore-state/poll.commit"
cp "$WORK/restore-state/flows.prev.tsv" "$WORK/restore-state/poll.commit/flows.prev.tsv"
printf '192.0.2.1|carry.test 50 60\n' > "$WORK/restore-state/poll.commit/domains.tsv"
: > "$WORK/restore-state/poll.commit/ready"
rm -f "$WORK/restore-state/domains.tsv"
mkdir "$WORK/restore-state/domains.tsv"
printf 'conflict\n' > "$WORK/restore-state/domains.tsv/keep"
env $ENVV $RESTORE_ENV sh "$SCRIPT" poll "$WANTED" 2>"$WORK/remaining.err" && fail "remaining target conflict returned success"
grep -q 'fold-target-conflict:domains.tsv' "$WORK/remaining.err" || fail "remaining target conflict cause hidden"
[ -f "$WORK/restore-state/poll.commit/ready" ] || fail "failed remaining rename discarded commit"
rm -f "$WORK/restore-state/domains.tsv/keep"
rmdir "$WORK/restore-state/domains.tsv"
env $ENVV $RESTORE_ENV sh "$SCRIPT" poll "$WANTED" || fail "remaining rename retry failed"
grep -qx '192.0.2.1|carry.test 50 60' "$WORK/restore-state/domains.tsv" || fail "remaining fold retry lost domain totals"
[ ! -d "$WORK/restore-state/poll.commit" ] || fail "remaining commit left ready staging"

# Twelve carried days exceed the former shared 512 KiB sidecar while each
# fragment stays bounded. Repeated pruning must not rewrite earlier fragments.
mkdir "$WORK/scale-state" "$WORK/scale-detail" "$WORK/scale-summary"
for d in 01 02 03 04 05 06 07 08 09 10 11 12 13; do
    awk 'BEGIN {for(device=1;device<=16;device++) for(app=1;app<=50;app++) printf "198.51.100.%d\tipv4\tapplication-%03d.test\t100\t200\tobserved\n",device,app}' > "$WORK/scale-detail/2026-11-$d.tsv"
done
SCALE_ENV="DEVMON_DPI_DIR=$WORK/scale-state DEVMON_DETAIL_DIR=$WORK/scale-detail DEVMON_SUMMARY_DIR=$WORK/scale-summary DEVMON_DPI_BUDGET_FILE=$WORK/scale-budget"
env $CARRY_ENV $SCALE_ENV sh "$SCRIPT" flush 2026-11-13 || fail "twelve day carry scale failed"
python3 - "$WORK/scale-summary" <<'PYEOF' || fail "daily carry scale totals wrong"
import sys
from pathlib import Path
root=Path(sys.argv[1])
fragments=sorted(root.glob('2026-11-*.carry.tsv'))
assert len(fragments)==12
assert sum(p.stat().st_size for p in fragments)>524288
assert all(p.stat().st_size<=524288 for p in fragments)
rows=[line.rstrip().split('\t') for line in open(root/'2026-11.tsv')]
assert sum(int(r[3]) for r in rows)==16*50*13*100
assert sum(int(r[4]) for r in rows)==16*50*13*200
PYEOF
cp "$WORK/scale-summary/2026-11-01.carry.tsv" "$WORK/scale-fragment.before"
env $CARRY_ENV $SCALE_ENV sh "$SCRIPT" flush 2026-11-13 || fail "carry scale retry failed"
cmp -s "$WORK/scale-fragment.before" "$WORK/scale-summary/2026-11-01.carry.tsv" || fail "carry retry rewrote old fragment"

# A month with application churn may exceed one-file capacity. Monthly Top-N
# and Other conserve both byte directions, while fragments keep all identities.
mkdir "$WORK/churn-state" "$WORK/churn-detail" "$WORK/churn-summary"
for d in 01 02 03; do
    awk -v day="$d" 'BEGIN {for(device=1;device<=16;device++) for(app=1;app<=50;app++) printf "198.51.100.%d\tipv4\tday-%s-application-%03d.test\t100\t200\tobserved\n",device,day,app}' > "$WORK/churn-detail/2026-11-$d.tsv"
done
env $CARRY_ENV DEVMON_DPI_DIR="$WORK/churn-state" DEVMON_DETAIL_DIR="$WORK/churn-detail" DEVMON_SUMMARY_DIR="$WORK/churn-summary" \
    DEVMON_DPI_BUDGET_FILE="$WORK/churn-budget" DEVMON_DPI_MAX_DETAIL_BYTES=65536 DEVMON_DPI_TOP_N=50 \
    sh "$SCRIPT" flush 2026-11-03 || fail "monthly Top-N capacity failed"
python3 - "$WORK/churn-summary/2026-11.tsv" <<'PYEOF' || fail "monthly Top-N lost bytes"
import sys
rows=[line.rstrip().split('\t') for line in open(sys.argv[1])]
assert len(rows)==16*51
assert sum(int(r[3]) for r in rows)==16*50*3*100
assert sum(int(r[4]) for r in rows)==16*50*3*200
assert sum(r[2]=='Other' for r in rows)==16
PYEOF

# Disabling DPI flushes committed live totals before clearing tmpfs. Failed
# flush keeps the state and a ready fold can finish before the cleanup retry.
mkdir "$WORK/stop-state" "$WORK/stop-detail" "$WORK/stop-domain" "$WORK/stop-summary" "$WORK/stop-domain-summary"
STOP_ENV="DEVMON_DPI_DIR=$WORK/stop-state DEVMON_DETAIL_DIR=$WORK/stop-detail DEVMON_DOMAIN_DIR=$WORK/stop-domain DEVMON_SUMMARY_DIR=$WORK/stop-summary DEVMON_DOMAIN_SUMMARY_DIR=$WORK/stop-domain-summary DEVMON_DPI_BUDGET_FILE=$WORK/stop-budget"
printf '%s\n' "$day" > "$WORK/stop-state/today.day"
printf '192.0.2.1|down|ipv4|tcp|443|HTTPS/TLS|observed|111|0\n' > "$WORK/stop-state/services.tsv"
printf '192.0.2.1|stop.test 222 333\n' > "$WORK/stop-state/domains.tsv"
printf '%s 65536\n' "$(date +%s)" > "$WORK/stop-budget"
env $ENVV $STOP_ENV DEVMON_DPI_DAILY_WRITE_BUDGET=65536 sh "$SCRIPT" cleanup 2>"$WORK/stop.err" && fail "cleanup ignored failed flush"
grep -q cleanup-flush-failed "$WORK/stop.err" || fail "cleanup flush failure hidden"
grep -qx '192.0.2.1|stop.test 222 333' "$WORK/stop-state/domains.tsv" || fail "failed cleanup lost live domains"
rm -f "$WORK/stop-budget"
mkdir "$WORK/stop-state/poll.commit"
printf '192.0.2.1|stop.test 444 555\n' > "$WORK/stop-state/poll.commit/domains.tsv"
: > "$WORK/stop-state/poll.commit/ready"
env $ENVV $STOP_ENV sh "$SCRIPT" cleanup || fail "cleanup retry failed"
[ ! -d "$WORK/stop-state" ] || fail "successful cleanup retained state"
grep -qx '192.0.2.1	ipv4	HTTPS/TLS	111	0	observed' "$WORK/stop-detail/$day.tsv" || fail "cleanup lost service bytes"
grep -qx '192.0.2.1	stop.test	444	555' "$WORK/stop-domain/$day.tsv" || fail "cleanup lost remaining committed domain bytes"
env $ENVV $STOP_ENV sh "$SCRIPT" cleanup || fail "empty cleanup not idempotent"

# Initial and new-day polls can have empty live aggregates when staging fails
# before ready. Cleanup keeps the moved domain batch and staged bytes until a
# poll retries from the unchanged live baseline, then archives them exactly once.
for mode in initial new-day; do
    PENDING_STATE="$WORK/pending-$mode-state"
    PENDING_DETAIL="$WORK/pending-$mode-detail"
    PENDING_DOMAIN="$WORK/pending-$mode-domain"
    PENDING_SUMMARY="$WORK/pending-$mode-summary"
    PENDING_DOMAIN_SUMMARY="$WORK/pending-$mode-domain-summary"
    PENDING_SOURCE="$WORK/pending-$mode-source"
    mkdir "$PENDING_STATE" "$PENDING_DETAIL" "$PENDING_DOMAIN" "$PENDING_SUMMARY" "$PENDING_DOMAIN_SUMMARY"
    if [ "$mode" = new-day ]; then
        printf '%s\n' "$roll_old" > "$PENDING_STATE/today.day"
        : > "$PENDING_STATE/services.tsv"
        : > "$PENDING_STATE/domains.tsv"
    fi
    printf '192.0.2.1 down pending.test 70\n192.0.2.1 up pending.test 80\n' > "$PENDING_SOURCE"
    PENDING_ENV="DEVMON_DPI_DIR=$PENDING_STATE DEVMON_DETAIL_DIR=$PENDING_DETAIL DEVMON_DOMAIN_DIR=$PENDING_DOMAIN DEVMON_SUMMARY_DIR=$PENDING_SUMMARY DEVMON_DOMAIN_SUMMARY_DIR=$PENDING_DOMAIN_SUMMARY DEVMON_DPI_BUDGET_FILE=$WORK/pending-$mode-budget DEVMON_DOMAIN_SOURCE=$PENDING_SOURCE"
    env $ENVV $PENDING_ENV DEVMON_TEST_FAIL_COPY="$PENDING_STATE/poll.commit/flows.prev.tsv" \
        sh "$FAULT_RUNNER" "$SCRIPT" poll "$WANTED" 2>"$WORK/pending-$mode-poll.err" \
        && fail "pre-ready $mode poll returned success"
    grep -q 'fold-flow-stage-failed' "$WORK/pending-$mode-poll.err" \
        || fail "pre-ready $mode staging fault was not reached"
    [ ! -s "$PENDING_STATE/services.tsv" ] && [ ! -s "$PENDING_STATE/domains.tsv" ] \
        || fail "pre-ready $mode fixture changed live aggregates"
    [ ! -f "$PENDING_STATE/poll.commit/ready" ] || fail "pre-ready $mode fixture was committed"
    cp "$PENDING_STATE/domains.source.processing" "$WORK/pending-$mode-batch.before"
    cp "$PENDING_STATE/poll.commit/domains.tsv" "$WORK/pending-$mode-stage.before"
    env $ENVV $PENDING_ENV sh "$SCRIPT" cleanup 2>"$WORK/pending-$mode-cleanup.err" \
        && fail "cleanup discarded a pre-ready $mode fold"
    grep -q 'fold-publication-pending' "$WORK/pending-$mode-cleanup.err" \
        || fail "pre-ready $mode cleanup failure was not explicit"
    cmp -s "$WORK/pending-$mode-batch.before" "$PENDING_STATE/domains.source.processing" \
        || fail "pre-ready $mode cleanup lost the recoverable domain batch"
    cmp -s "$WORK/pending-$mode-stage.before" "$PENDING_STATE/poll.commit/domains.tsv" \
        || fail "pre-ready $mode cleanup lost staged domain totals"
    env $ENVV $PENDING_ENV sh "$SCRIPT" poll "$WANTED" || fail "pre-ready $mode retry failed"
    grep -qx '192.0.2.1|pending.test 70 80' "$PENDING_STATE/domains.tsv" \
        || fail "pre-ready $mode retry lost or duplicated domain bytes"
    env $ENVV $PENDING_ENV sh "$SCRIPT" cleanup || fail "pre-ready $mode cleanup retry failed"
    [ ! -d "$PENDING_STATE" ] || fail "pre-ready $mode cleanup retained completed state"
    grep -qx '192.0.2.1	pending.test	70	80' "$PENDING_DOMAIN/$day.tsv" \
        || fail "pre-ready $mode cleanup did not archive recovered bytes"
done

# A domain parse/staging failure before creating poll.commit also retains the
# batch inside the state directory. Cleanup must require its poll retry.
mkdir "$WORK/uncommitted-batch-state"
cp "$WORK/pending-initial-batch.before" "$WORK/uncommitted-batch-state/domains.source.processing"
env $ENVV DEVMON_DPI_DIR="$WORK/uncommitted-batch-state" sh "$SCRIPT" cleanup \
    2>"$WORK/uncommitted-batch.err" && fail "cleanup discarded an uncommitted domain batch"
grep -q 'cleanup-domain-batch-pending' "$WORK/uncommitted-batch.err" \
    || fail "uncommitted batch cleanup failure was not explicit"
cmp -s "$WORK/pending-initial-batch.before" "$WORK/uncommitted-batch-state/domains.source.processing" \
    || fail "cleanup changed an uncommitted domain batch"

# Distinct domains across legal days can exceed a persistent monthly file cap.
# Day/carry sources retain the full month, including after byte pruning and a
# rollover. Existing published month caches keep their original bytes.
DOMAIN_CAP_STATE="$WORK/domain-cap-state"
DOMAIN_CAP_DAYS="$WORK/domain-cap-days"
DOMAIN_CAP_SUMMARY="$WORK/domain-cap-summary"
mkdir "$DOMAIN_CAP_STATE" "$DOMAIN_CAP_DAYS" "$DOMAIN_CAP_SUMMARY" "$WORK/domain-cap-detail" "$WORK/domain-cap-app-summary"
for d in 01 02 03 04 05 06 07 08 09 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28; do
    awk -v day="$d" 'BEGIN {for(i=1;i<=1000;i++) printf "192.0.2.1\tday-%s-domain-%04d.test\t10\t20\n",day,i}' > "$DOMAIN_CAP_DAYS/2026-11-$d.tsv"
done
printf '192.0.2.1\tlegacy-month.test\t123\t456\n' > "$DOMAIN_CAP_SUMMARY/2026-11.tsv"
cp "$DOMAIN_CAP_SUMMARY/2026-11.tsv" "$WORK/domain-old-month.before"
awk -F '\t' '{printf "%s|%s %s %s\n",$1,$2,$3,$4}' "$DOMAIN_CAP_DAYS/2026-11-28.tsv" > "$DOMAIN_CAP_STATE/domains.tsv"
: > "$DOMAIN_CAP_STATE/services.tsv"
printf '2026-11-28\n' > "$DOMAIN_CAP_STATE/today.day"
printf '17\n' > "$DOMAIN_CAP_STATE/lastflush"
DOMAIN_CAP_ENV="DEVMON_DPI_DIR=$DOMAIN_CAP_STATE DEVMON_DOMAIN_DIR=$DOMAIN_CAP_DAYS DEVMON_DOMAIN_SUMMARY_DIR=$DOMAIN_CAP_SUMMARY DEVMON_DETAIL_DIR=$WORK/domain-cap-detail DEVMON_SUMMARY_DIR=$WORK/domain-cap-app-summary DEVMON_DPI_BUDGET_FILE=$WORK/domain-cap-budget DEVMON_DPI_MAX_DETAIL_BYTES=65536 DEVMON_DPI_DOMAIN_TOTAL_BUDGET=1048576"
env $ENVV $DOMAIN_CAP_ENV sh "$SCRIPT" flush 2026-11-28 || fail "large domain month flush failed"
[ "$(cat "$DOMAIN_CAP_STATE/lastflush")" -gt 17 ] || fail "large domain month did not stamp flush"
[ -f "$DOMAIN_CAP_SUMMARY/2026-11-01.carry.tsv" ] && [ ! -f "$DOMAIN_CAP_DAYS/2026-11-01.tsv" ] || fail "domain capacity did not prune into carry"
cmp -s "$WORK/domain-old-month.before" "$DOMAIN_CAP_SUMMARY/2026-11.tsv" || fail "flush rewrote published domain month"
read_domain_month "$DOMAIN_CAP_STATE" "$DOMAIN_CAP_DAYS" "$DOMAIN_CAP_SUMMARY" 2026-11 || fail "large domain month query failed"
python3 - "$DOMAIN_CAP_STATE/month.tsv" "$DOMAIN_CAP_DAYS" "$DOMAIN_CAP_SUMMARY" <<'PYEOF' || fail "large domain month incomplete"
import sys
from pathlib import Path
result=Path(sys.argv[1])
assert result.stat().st_size>65536
rows=[line.rstrip('\n').split('\t') for line in open(result)]
expected={f'day-{d:02d}-domain-{i:04d}.test' for d in range(1,29) for i in range(1,1001)}
assert len(rows)==28000 and {r[1] for r in rows}==expected
assert all(len(r)==4 and r[0]=='192.0.2.1' and r[2:] == ['10','20'] for r in rows)
assert sum(int(r[2]) for r in rows)==280000
assert sum(int(r[3]) for r in rows)==560000
assert all(p.stat().st_size<=65536 for folder in sys.argv[2:] for p in Path(folder).glob('2026-11-*.tsv'))
PYEOF
cp "$DOMAIN_CAP_STATE/month.tsv" "$WORK/domain-cap-month.before"
env $ENVV $DOMAIN_CAP_ENV sh "$SCRIPT" flush 2026-11-28 || fail "large domain month flush retry failed"
read_domain_month "$DOMAIN_CAP_STATE" "$DOMAIN_CAP_DAYS" "$DOMAIN_CAP_SUMMARY" 2026-11 || fail "large domain month retry query failed"
cmp -s "$WORK/domain-cap-month.before" "$DOMAIN_CAP_STATE/month.tsv" || fail "large domain month retry double counted"
env $ENVV $DOMAIN_CAP_ENV sh "$SCRIPT" poll "$WANTED" || fail "large domain month rollover failed"
[ "$(cat "$DOMAIN_CAP_STATE/today.day")" = "$day" ] || fail "large domain month blocked rollover"
read_domain_month "$DOMAIN_CAP_STATE" "$DOMAIN_CAP_DAYS" "$DOMAIN_CAP_SUMMARY" 2026-11 || fail "large domain month rollover query failed"
cmp -s "$WORK/domain-cap-month.before" "$DOMAIN_CAP_STATE/month.tsv" || fail "rollover lost domain history"
cmp -s "$WORK/domain-old-month.before" "$DOMAIN_CAP_SUMMARY/2026-11.tsv" || fail "rollover rewrote published domain month"

# Daily publication still rejects a single oversized current day and retains
# all live rows for retry. Low overlay space and write-budget failures retain
# the day source before a carry can be published and deleted.
awk 'BEGIN {for(i=1;i<=2000;i++) printf "192.0.2.1|oversized-current-domain-%04d.test 10 20\n",i}' > "$DOMAIN_CAP_STATE/domains.tsv"
cp "$DOMAIN_CAP_STATE/domains.tsv" "$WORK/domain-too-large.before"
printf '23\n' > "$DOMAIN_CAP_STATE/lastflush"
env $ENVV $DOMAIN_CAP_ENV sh "$SCRIPT" flush "$day" 2>"$WORK/domain-too-large.err" && fail "oversized domain day returned success"
grep -q archive-capacity "$WORK/domain-too-large.err" || fail "oversized domain day cause hidden"
cmp -s "$WORK/domain-too-large.before" "$DOMAIN_CAP_STATE/domains.tsv" || fail "oversized domain day lost live rows"
[ "$(cat "$DOMAIN_CAP_STATE/lastflush")" = 23 ] || fail "oversized domain day stamped flush"
: > "$DOMAIN_CAP_STATE/domains.tsv"
# Restore a carried day source to exercise a real carry publication attempt.
printf '192.0.2.1\tnew-budget-domain.test\t7\t9\n' > "$DOMAIN_CAP_DAYS/2026-11-01.tsv"
awk -v day=29 'BEGIN {for(i=1;i<=1000;i++) printf "192.0.2.1\tday-%02d-domain-%04d.test\t10\t20\n",day,i}' > "$DOMAIN_CAP_DAYS/2026-11-29.tsv"
env $ENVV $DOMAIN_CAP_ENV DEVMON_TEST_LOW_SPACE=1 DEVMON_DPI_MIN_FREE_KB=4096 \
    sh "$FAULT_RUNNER" "$SCRIPT" flush 2026-11-29 2>"$WORK/domain-space.err" && fail "domain carry ignored low space"
grep -q space-low "$WORK/domain-space.err" || fail "domain carry low-space cause hidden"
grep -qx '192.0.2.1	new-budget-domain.test	7	9' "$DOMAIN_CAP_DAYS/2026-11-01.tsv" || fail "low-space domain carry deleted source"
printf '%s 65536\n' "$(date +%s)" > "$WORK/domain-cap-budget"
env $ENVV $DOMAIN_CAP_ENV DEVMON_DPI_DAILY_WRITE_BUDGET=65536 sh "$SCRIPT" flush 2026-11-29 2>"$WORK/domain-budget.err" && fail "domain carry ignored exhausted budget"
grep -q budget-exhausted "$WORK/domain-budget.err" || fail "domain carry budget cause hidden"
[ -f "$DOMAIN_CAP_DAYS/2026-11-01.tsv" ] || fail "budget-exceeded domain carry deleted source"

echo "dpi-tests PASSED"

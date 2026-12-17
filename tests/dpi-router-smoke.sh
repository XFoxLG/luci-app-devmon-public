#!/bin/sh
# BusyBox-only smoke test for devmon-dpi.sh. It exercises the conntrack parser,
# ICMP without transport ports, inbound DNAT attribution and the status JSON
# without requiring Python in the target runtime.
set -eu

ROOT=$(CDPATH= cd -- "$(dirname "$0")" && pwd)
SCRIPT=${DEVMON_DPI_SCRIPT:-$ROOT/../ipk/data/usr/bin/devmon-dpi.sh}
DEVMON_DPI_LUA=${DEVMON_DPI_LUA:-$ROOT/../ipk/data/usr/lib/lua/devmon/dpi.lua}
DEVMON_LUA_BIN=${DEVMON_TEST_LUA:-${DEVMON_LUA_BIN:-lua}}
export DEVMON_DPI_LUA DEVMON_LUA_BIN
# BusyBox on Windows cannot combine a drive-qualified TMPDIR with an explicit
# POSIX /tmp template. The bare -d form still creates a unique private temp
# directory in both the target-runtime and compatibility-host fixtures.
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT INT TERM

STATE=$WORK/state
TODAY=$WORK/today.tsv
WANTED=$WORK/wanted
CT=$WORK/conntrack
MAP=$WORK/dns.map
SOURCE=$WORK/domains.source
DETAIL=$WORK/detail
DOMAIN=$WORK/domain
SUMMARY=$WORK/summary
DOMAIN_SUMMARY=$WORK/domain-summary
BUDGET=$WORK/budget
CIDRS=$WORK/cidrs
ROUTER_ADDRS=$WORK/router.addrs
printf '192.0.2.1 24\n2001:db8:1::1 64\n' > "$CIDRS"
printf '192.0.2.1\n198.51.100.253\n' > "$ROUTER_ADDRS"

cat > "$WANTED" <<'EOF'
192.0.2.10
192.0.2.11
2001:db8::20
EOF
cat > "$TODAY" <<'EOF'
192.0.2.10 5000 1000
192.0.2.11 5000 1000
2001:db8::20 700 300
EOF
cat > "$MAP" <<'EOF'
203.0.113.10 example.test
EOF
: > "$SOURCE"

run_poll() {
    printf 'dpi-router-smoke: main poll\n' >&2
    DEVMON_DPI_DIR="$STATE" \
    DEVMON_STATS_TODAY="$TODAY" \
    DEVMON_CONNTRACK="$CT" \
    DEVMON_DNS_MAP="$MAP" \
    DEVMON_DPI_CIDRS_FILE="$CIDRS" \
    DEVMON_DPI_ROUTER_ADDRS="$ROUTER_ADDRS" \
    DEVMON_DOMAIN_SOURCE="$SOURCE" \
    DEVMON_DETAIL_DIR="$DETAIL" \
    DEVMON_DOMAIN_DIR="$DOMAIN" \
    DEVMON_SUMMARY_DIR="$SUMMARY" \
    DEVMON_DOMAIN_SUMMARY_DIR="$DOMAIN_SUMMARY" \
    DEVMON_DPI_BUDGET_FILE="$BUDGET" \
    DEVMON_DPI_INTERVAL=5 \
    DEVMON_DPI_MIN_FREE_KB=0 \
        sh "$SCRIPT" poll "$WANTED"
}

cat > "$CT" <<'EOF'
ipv4 2 tcp 6 7440 ESTABLISHED src=192.0.2.10 dst=203.0.113.10 sport=50000 dport=443 packets=5 bytes=1000 src=203.0.113.10 dst=198.51.100.3 sport=443 dport=50000 packets=8 bytes=2000 mark=0 use=1
ipv6 10 icmpv6 58 30 src=2001:db8::20 dst=2001:db8::30 type=128 code=0 id=1 packets=2 bytes=120 src=2001:db8::30 dst=2001:db8::20 type=129 code=0 id=1 packets=1 bytes=80 mark=0 use=1
ipv4 2 tcp 6 120 ESTABLISHED src=203.0.113.50 dst=198.51.100.3 sport=443 dport=60000 packets=20 bytes=5000 src=192.0.2.11 dst=203.0.113.50 sport=60000 dport=443 packets=5 bytes=1000 mark=0 use=1
EOF
# Duplicate dump rows must produce one coherent observation. LAN DNS and
# unlisted inter-LAN clients must not enter the WAN classification numerator.
head -n 1 "$CT" >> "$WORK/duplicate"
cat "$WORK/duplicate" >> "$CT"
cat >> "$CT" <<'EOF'
ipv4 2 udp 17 30 src=192.0.2.10 dst=192.0.2.1 sport=55000 dport=53 bytes=1000 src=192.0.2.1 dst=192.0.2.10 sport=53 dport=55000 bytes=2000
ipv4 2 tcp 6 30 src=192.0.2.10 dst=192.0.2.99 sport=55001 dport=80 bytes=1000 src=192.0.2.99 dst=192.0.2.10 sport=80 dport=55001 bytes=2000
ipv4 2 udp 17 30 src=192.0.2.10 dst=224.0.0.251 sport=55002 dport=5353 bytes=1000 src=224.0.0.251 dst=192.0.2.10 sport=5353 dport=55002 bytes=2000
ipv4 2 udp 17 30 src=192.0.2.10 dst=255.255.255.255 sport=55003 dport=67 bytes=1000 src=255.255.255.255 dst=192.0.2.10 sport=67 dport=55003 bytes=2000
EOF
run_poll
rm -f "$STATE/lastpoll"

cat > "$CT" <<'EOF'
ipv4 2 tcp 6 7440 ESTABLISHED src=192.0.2.10 dst=203.0.113.10 sport=50000 dport=443 packets=15 bytes=3000 src=203.0.113.10 dst=198.51.100.3 sport=443 dport=50000 packets=18 bytes=6000 mark=0 use=1
ipv6 10 icmpv6 58 30 src=2001:db8::20 dst=2001:db8::30 type=128 code=0 id=1 packets=3 bytes=220 src=2001:db8::30 dst=2001:db8::20 type=129 code=0 id=1 packets=2 bytes=180 mark=0 use=1
ipv4 2 tcp 6 120 ESTABLISHED src=203.0.113.50 dst=198.51.100.3 sport=443 dport=60000 packets=25 bytes=8000 src=192.0.2.11 dst=203.0.113.50 sport=60000 dport=443 packets=7 bytes=1400 mark=0 use=1
EOF
head -n 1 "$CT" > "$WORK/duplicate"
cat "$WORK/duplicate" >> "$CT"
cat >> "$CT" <<'EOF'
ipv4 2 udp 17 30 src=192.0.2.10 dst=192.0.2.1 sport=55000 dport=53 bytes=3000 src=192.0.2.1 dst=192.0.2.10 sport=53 dport=55000 bytes=6000
ipv4 2 tcp 6 30 src=192.0.2.10 dst=192.0.2.99 sport=55001 dport=80 bytes=3000 src=192.0.2.99 dst=192.0.2.10 sport=80 dport=55001 bytes=6000
ipv4 2 udp 17 30 src=192.0.2.10 dst=224.0.0.251 sport=55002 dport=5353 bytes=3000 src=224.0.0.251 dst=192.0.2.10 sport=5353 dport=55002 bytes=6000
ipv4 2 udp 17 30 src=192.0.2.10 dst=255.255.255.255 sport=55003 dport=67 bytes=3000 src=255.255.255.255 dst=192.0.2.10 sport=67 dport=55003 bytes=6000
EOF
run_poll
[ "$(grep -c . "$STATE/flows.now.tsv")" = 3 ]

grep -q '^192.0.2.10|down|ipv4|tcp|443|example.test|observed|4000|0$' \
    "$STATE/services.tsv"
grep -q '^192.0.2.11|down|ipv4|tcp|443|HTTPS/TLS|observed|3000|0$' \
    "$STATE/services.tsv"
grep -q '^2001:db8::20|down|ipv6|icmpv6|0|ICMPv6|observed|100|0$' \
    "$STATE/services.tsv"
grep -q '^2001:db8::20|up|ipv6|icmpv6|0|ICMPv6|observed|0|100$' \
    "$STATE/services.tsv"

status=$(DEVMON_DPI_DIR="$STATE" DEVMON_STATS_TODAY="$TODAY" \
    DEVMON_CONNTRACK="$CT" DEVMON_DNS_MAP="$MAP" \
    DEVMON_DETAIL_DIR="$DETAIL" DEVMON_DOMAIN_DIR="$DOMAIN" \
    DEVMON_SUMMARY_DIR="$SUMMARY" DEVMON_DOMAIN_SUMMARY_DIR="$DOMAIN_SUMMARY" \
    DEVMON_DPI_BUDGET_FILE="$BUDGET" sh "$SCRIPT" status)
printf '%s\n' "$status" | grep -q '"exact_ebpf":false'
printf '%s\n' "$status" | grep -q '"detail_history_budget":16777216'
printf '%s\n' "$status" | grep -q '"domain_history_budget":8388608'

printf 'dpi-router-smoke: main archive flush\n' >&2
DEVMON_DPI_DIR="$STATE" DEVMON_STATS_TODAY="$TODAY" \
    DEVMON_CONNTRACK="$CT" DEVMON_DNS_MAP="$MAP" DEVMON_DOMAIN_SOURCE="$SOURCE" \
    DEVMON_DETAIL_DIR="$DETAIL" DEVMON_DOMAIN_DIR="$DOMAIN" \
    DEVMON_SUMMARY_DIR="$SUMMARY" DEVMON_DOMAIN_SUMMARY_DIR="$DOMAIN_SUMMARY" \
    DEVMON_DPI_MIN_FREE_KB=0 DEVMON_DPI_BUDGET_FILE="$BUDGET" \
    sh "$SCRIPT" flush
awk -F '\t' '
    NF!=6 || $4 !~ /^[0-9]+$/ || $5 !~ /^[0-9]+$/ {exit 1}
    {down+=$4; up+=$5}
    END {if(down!=7100 || up!=2500) exit 1}
' "$DETAIL/$(date +%Y-%m-%d).tsv"

# Router-side month carry recovery uses only BusyBox and Lua.
printf '192.0.2.1\tipv4\tHTTP\t10\t20\tobserved\n' > "$DETAIL/2026-11-01.tsv"
printf '192.0.2.1\tipv4\tHTTP\t30\t40\tobserved\n' > "$DETAIL/2026-11-02.tsv"
printf 'dpi-router-smoke: retention flush\n' >&2
DEVMON_DPI_DIR="$STATE" DEVMON_DETAIL_DIR="$DETAIL" DEVMON_DOMAIN_DIR="$DOMAIN" \
DEVMON_SUMMARY_DIR="$SUMMARY" DEVMON_DOMAIN_SUMMARY_DIR="$DOMAIN_SUMMARY" \
DEVMON_DPI_RETENTION_DAYS=1 DEVMON_DPI_MIN_FREE_KB=0 DEVMON_DPI_BUDGET_FILE="$BUDGET" \
    sh "$SCRIPT" flush
[ ! -f "$DETAIL/2026-11-01.tsv" ] && [ ! -f "$DETAIL/2026-11-02.tsv" ]
grep -qx '192.0.2.1	ipv4	HTTP	40	60	observed' "$SUMMARY/2026-11.tsv"
[ "$(cat "$SUMMARY"/2026-11-*.carry.tsv | grep -c '^D')" = 2 ]

# Domain month queries stream daily/carry rows even when the merged result is
# larger than the daily publication cap. Flush keeps an existing month cache.
QUERY_STATE="$WORK/query-state"
QUERY_DOMAIN="$WORK/query-domain"
QUERY_SUMMARY="$WORK/query-summary"
mkdir "$QUERY_STATE" "$QUERY_DOMAIN" "$QUERY_SUMMARY"
for d in 01 02 03; do
    awk -v day="$d" 'BEGIN {for(i=1;i<=1000;i++) printf "192.0.2.1\tday-%s-domain-%04d.test\t10\t20\n",day,i}' > "$QUERY_DOMAIN/2026-11-$d.tsv"
    printf '2026-11-%s.tsv\n' "$d" >> "$QUERY_STATE/query.names"
done
printf '192.0.2.1\tlegacy.test\t7\t9\n' > "$QUERY_SUMMARY/2026-11.tsv"
cp "$QUERY_SUMMARY/2026-11.tsv" "$WORK/query-legacy.before"
DEVMON_DPI_DIR="$QUERY_STATE" DEVMON_DOMAIN_DIR="$QUERY_DOMAIN" \
DEVMON_DOMAIN_SUMMARY_DIR="$QUERY_SUMMARY" DEVMON_DETAIL_DIR="$WORK/query-detail" \
DEVMON_SUMMARY_DIR="$WORK/query-app-summary" DEVMON_DPI_MIN_FREE_KB=0 \
DEVMON_DPI_MAX_DETAIL_BYTES=65536 DEVMON_DPI_BUDGET_FILE="$WORK/query-budget" \
    sh "$SCRIPT" flush 2026-11-03
"$DEVMON_LUA_BIN" "$DEVMON_DPI_LUA" month "$QUERY_STATE" domain 2026-11 \
    "$QUERY_SUMMARY" "$QUERY_STATE/query.names" "$QUERY_DOMAIN"
[ "$(wc -c < "$QUERY_STATE/month.tsv")" -gt 65536 ]
awk -F '\t' '
    NF!=4 || $3!=10 || $4!=20 {bad=1}
    {rows++; down+=$3; up+=$4}
    END {if(bad || rows!=3000 || down!=30000 || up!=60000) exit 1}
' "$QUERY_STATE/month.tsv"
cmp -s "$WORK/query-legacy.before" "$QUERY_SUMMARY/2026-11.tsv"

# A date is published only after its seeded live aggregate. The actual poll
# entry point must preserve the old archive and flow baseline if snapshot fails
# immediately after rollover, then fold the recovered delta exactly once.
DAY_STATE="$WORK/day-state"
DAY_DETAIL="$WORK/day-detail"
DAY_DOMAIN="$WORK/day-domain"
DAY_SUMMARY="$WORK/day-summary"
DAY_DOMAIN_SUMMARY="$WORK/day-domain-summary"
DAY_CT="$WORK/day-ct"
mkdir "$DAY_STATE" "$DAY_DETAIL" "$DAY_DOMAIN" "$DAY_SUMMARY" "$DAY_DOMAIN_SUMMARY"
DAY_OLD=$(date -d '@1796515200' +%Y-%m-%d)
DAY_NEW=$(date -d '@1796601600' +%Y-%m-%d)
cat > "$WORK/day-runner.sh" <<'EOF'
#!/bin/sh
date() {
    if [ "$1" = +%s ]; then printf '1796601600\n'; else command date "$@"; fi
}
mv() {
    if [ "$2" = "${DEVMON_TEST_DAY_FAIL_MOVE:-}" ]; then
        echo "injected day move failure" >&2
        return 1
    fi
    command mv "$@"
}
rm() {
    for path in "$@"; do
        if [ "$path" = "${DEVMON_TEST_DAY_FAIL_DELETE:-}" ]; then
            echo "injected day deletion failure" >&2
            return 1
        fi
    done
    command rm "$@"
}
product=$1
shift
. "$product"
EOF
run_day() {
    printf 'dpi-router-smoke: day poll/flush %s\n' "$*" >&2
    DEVMON_DPI_DIR="$DAY_STATE" DEVMON_STATS_TODAY="$TODAY" \
    DEVMON_CONNTRACK="$DAY_CT" DEVMON_DNS_MAP="$MAP" \
    DEVMON_DOMAIN_SOURCE="$WORK/day-source" \
    DEVMON_DETAIL_DIR="$DAY_DETAIL" DEVMON_DOMAIN_DIR="$DAY_DOMAIN" \
    DEVMON_SUMMARY_DIR="$DAY_SUMMARY" DEVMON_DOMAIN_SUMMARY_DIR="$DAY_DOMAIN_SUMMARY" \
    DEVMON_DPI_BUDGET_FILE="$WORK/day-budget" DEVMON_DPI_MIN_FREE_KB=0 \
        sh "$WORK/day-runner.sh" "$SCRIPT" "$@"
}
seed_old_day() {
    : > "$WORK/day-budget"
    printf '%s\n' "$DAY_OLD" > "$DAY_STATE/today.day"
    printf '192.0.2.10|down|ipv4|tcp|443|example.test|observed|100|0\n' > "$DAY_STATE/services.tsv"
    printf '192.0.2.10|old-day.test 300 400\n' > "$DAY_STATE/domains.tsv"
    : > "$DAY_STATE/aggregate.dirty"
    rm -f "$DAY_STATE/lastpoll"
}
cat > "$DAY_CT" <<'EOF'
ipv4 2 tcp 6 30 src=192.0.2.10 dst=203.0.113.10 sport=50000 dport=443 bytes=10 src=203.0.113.10 dst=192.0.2.10 sport=443 dport=50000 bytes=20
EOF
run_day poll "$WANTED"
seed_old_day
cp "$DAY_STATE/flows.prev.tsv" "$WORK/day-prev.before"
mv "$DAY_CT" "$WORK/day-ct.saved"
if run_day poll "$WANTED" 2>"$WORK/day-snapshot.err"; then exit 1; fi
grep -q snapshot-failed "$WORK/day-snapshot.err"
[ "$(cat "$DAY_STATE/today.day")" = "$DAY_NEW" ]
[ ! -s "$DAY_STATE/protocols.tsv" ] && [ ! -s "$DAY_STATE/domains.tsv" ]
grep -qx '192.0.2.10	ipv4	example.test	100	0	observed' "$DAY_DETAIL/$DAY_OLD.tsv"
grep -qx '192.0.2.10	old-day.test	300	400' "$DAY_DOMAIN/$DAY_OLD.tsv"
cmp -s "$WORK/day-prev.before" "$DAY_STATE/flows.prev.tsv"
cat > "$DAY_CT" <<'EOF'
ipv4 2 tcp 6 30 src=192.0.2.10 dst=203.0.113.10 sport=50000 dport=443 bytes=17 src=203.0.113.10 dst=192.0.2.10 sport=443 dport=50000 bytes=31
EOF
run_day poll "$WANTED"
grep -qx '192.0.2.10	ipv4	example.test	11	7	observed' "$DAY_STATE/protocols.tsv"
rm -f "$DAY_STATE/lastpoll"
run_day poll "$WANTED"
grep -qx '192.0.2.10	ipv4	example.test	11	7	observed' "$DAY_STATE/protocols.tsv"

# Failed withdrawal, release, seed, aggregate and final date publication
# cannot leave a misleading valid date. Retry seeds the new carry once, leaves
# the old archive intact and preserves the conntrack baseline throughout.
printf 'D\t%s\nR\t%s\t192.0.2.10\tipv4\tcarry-app\t13\t17\tobserved\n' "$DAY_NEW" "$DAY_NEW" > "$DAY_SUMMARY/$DAY_NEW.carry.tsv"
printf 'D\t%s\nR\t%s\t192.0.2.10\tcarry-day.test\t19\t23\n' "$DAY_NEW" "$DAY_NEW" > "$DAY_DOMAIN_SUMMARY/$DAY_NEW.carry.tsv"
for stage in withdraw release seed generate protocols classes meta datewrite date receipt; do
    seed_old_day
    run_day status > /dev/null
    cp "$DAY_STATE/flows.prev.tsv" "$WORK/day-prev.before"
    DEVMON_TEST_DAY_FAIL_MOVE=
    DEVMON_TEST_DAY_FAIL_DELETE=
    case "$stage" in
        seed) mkdir "$DAY_STATE/domains.tsv.tmp" ;;
        generate) mkdir "$DAY_STATE/protocols.tsv.tmp" ;;
        datewrite) mkdir "$DAY_STATE/today.day.tmp" ;;
    esac
    case "$stage" in
        withdraw) DEVMON_TEST_DAY_FAIL_MOVE="$DAY_STATE/today.day.pending" ;;
        release) DEVMON_TEST_DAY_FAIL_DELETE="$DAY_STATE/domains.tsv" ;;
        protocols) DEVMON_TEST_DAY_FAIL_MOVE="$DAY_STATE/protocols.tsv" ;;
        classes) DEVMON_TEST_DAY_FAIL_MOVE="$DAY_STATE/classification.tsv" ;;
        meta) DEVMON_TEST_DAY_FAIL_MOVE="$DAY_STATE/aggregate.meta" ;;
        date) DEVMON_TEST_DAY_FAIL_MOVE="$DAY_STATE/today.day" ;;
        receipt) DEVMON_TEST_DAY_FAIL_DELETE="$DAY_STATE/today.day.pending" ;;
    esac
    export DEVMON_TEST_DAY_FAIL_MOVE DEVMON_TEST_DAY_FAIL_DELETE
    if run_day poll "$WANTED" 2>"$WORK/day-$stage.err"; then exit 1; fi
    printf 'dpi-router-smoke: day failure stage=%s\n' "$stage" >&2
    case "$stage" in
        seed) rmdir "$DAY_STATE/domains.tsv.tmp" ;;
        generate)
            grep -q day-aggregate-failed "$WORK/day-$stage.err"
            rmdir "$DAY_STATE/protocols.tsv.tmp" ;;
        datewrite)
            grep -q day-target-conflict "$WORK/day-$stage.err"
            rmdir "$DAY_STATE/today.day.tmp" ;;
        *)
            if ! grep -q 'injected day' "$WORK/day-$stage.err"; then
                cat "$WORK/day-$stage.err" >&2
                exit 1
            fi ;;
    esac
    cmp -s "$WORK/day-prev.before" "$DAY_STATE/flows.prev.tsv" || {
        echo "FAIL: day $stage changed the conntrack baseline" >&2
        diff -u "$WORK/day-prev.before" "$DAY_STATE/flows.prev.tsv" >&2 || :
        exit 1
    }
    case "$stage" in
        withdraw)
            [ -f "$DAY_STATE/today.day" ] || {
                echo "FAIL: withdraw left the published day marker missing" >&2
                ls -la "$DAY_STATE" >&2
                exit 1
            }
            actual_day=$(cat "$DAY_STATE/today.day")
            [ "$actual_day" = "$DAY_OLD" ] || {
                echo "FAIL: withdraw changed the published day to $actual_day" >&2
                ls -la "$DAY_STATE" >&2
                exit 1
            }
            grep -qx '192.0.2.10	ipv4	example.test	100	0	observed' "$DAY_STATE/protocols.tsv" || {
                echo "FAIL: withdraw did not preserve the old protocol aggregate" >&2
                cat "$DAY_STATE/protocols.tsv" >&2
                exit 1
            } ;;
        receipt)
            [ "$(cat "$DAY_STATE/today.day")" = "$DAY_NEW" ]
            grep -qx '192.0.2.10	ipv4	carry-app	13	17	observed' "$DAY_STATE/protocols.tsv" ;;
        *)
            [ ! -f "$DAY_STATE/today.day" ] && [ -f "$DAY_STATE/today.day.pending" ]
            if run_day flush "$DAY_OLD" 2>"$WORK/day-pending-flush.err"; then exit 1; fi
            grep -q day-publication-pending "$WORK/day-pending-flush.err" ;;
    esac
    unset DEVMON_TEST_DAY_FAIL_MOVE DEVMON_TEST_DAY_FAIL_DELETE
    printf 'dpi-router-smoke: day %s retry without conntrack snapshot\n' "$stage" >&2
    mv "$DAY_CT" "$WORK/day-ct.saved"
    if run_day poll "$WANTED" 2>"$WORK/day-retry.err"; then
        echo "FAIL: day $stage retry unexpectedly succeeded without conntrack snapshot" >&2
        exit 1
    fi
    grep -q snapshot-failed "$WORK/day-retry.err" || {
        echo "FAIL: day $stage retry did not report snapshot-failed" >&2
        cat "$WORK/day-retry.err" >&2
        exit 1
    }
    actual_day=$(cat "$DAY_STATE/today.day" 2>/dev/null || true)
    [ "$actual_day" = "$DAY_NEW" ] || {
        echo "FAIL: day $stage retry published '$actual_day', expected '$DAY_NEW'" >&2
        ls -la "$DAY_STATE" >&2
        exit 1
    }
    [ ! -f "$DAY_STATE/today.day.pending" ] || {
        echo "FAIL: day $stage retry left the pending receipt" >&2
        ls -la "$DAY_STATE" >&2
        exit 1
    }
    grep -qx '192.0.2.10	ipv4	carry-app	13	17	observed' "$DAY_STATE/protocols.tsv" || {
        echo "FAIL: day $stage retry lost the protocol carry" >&2
        cat "$DAY_STATE/protocols.tsv" >&2
        exit 1
    }
    grep -qx '192.0.2.10|carry-day.test 19 23' "$DAY_STATE/domains.tsv" || {
        echo "FAIL: day $stage retry lost the domain carry" >&2
        cat "$DAY_STATE/domains.tsv" >&2
        exit 1
    }
    grep -qx '192.0.2.10	ipv4	example.test	100	0	observed' "$DAY_DETAIL/$DAY_OLD.tsv" || {
        echo "FAIL: day $stage retry changed the old-day archive" >&2
        cat "$DAY_DETAIL/$DAY_OLD.tsv" >&2
        exit 1
    }
    cmp -s "$WORK/day-prev.before" "$DAY_STATE/flows.prev.tsv" || {
        echo "FAIL: day $stage retry changed the conntrack baseline" >&2
        diff -u "$WORK/day-prev.before" "$DAY_STATE/flows.prev.tsv" >&2 || :
        exit 1
    }
    printf 'dpi-router-smoke: day %s retry with recovered conntrack snapshot\n' "$stage" >&2
    mv "$WORK/day-ct.saved" "$DAY_CT"
    run_day poll "$WANTED"
    grep -qx '192.0.2.10	ipv4	carry-app	13	17	observed' "$DAY_STATE/protocols.tsv" || {
        printf "FAIL: day %s repeated snapshot changed the protocol carry\n" "$stage" >&2
        cat "$DAY_STATE/protocols.tsv" >&2
        exit 1
    }
done

# Healthy delta polls sort only their delta apps. Every generated aggregate is
# staged with services and the baseline, and public readers settle the receipt.
INC_STATE="$WORK/increment-state"
INC_CT="$WORK/increment-ct"
INC_SOURCE="$WORK/increment-source"
INC_TRACE="$WORK/increment-trace"
INC_RUNNER="$WORK/increment-runner.sh"
mkdir "$INC_STATE"
cat > "$INC_RUNNER" <<'EOF'
#!/bin/sh
mv() {
    if [ "$2" = "${DEVMON_TEST_INC_MOVE:-}" ]; then
        echo "injected increment move failure" >&2
        return 1
    fi
    case "$2" in
        "$DEVMON_DPI_DIR/services.tsv"|"$DEVMON_DPI_DIR/protocols.tsv"|"$DEVMON_DPI_DIR/classification.tsv"|"$DEVMON_DPI_DIR/aggregate.meta")
            [ ! -f "$DEVMON_DPI_DIR/poll.commit/ready" ] || [ -f "$DEVMON_DPI_DIR/aggregate.dirty" ] || return 1 ;;
    esac
    command mv "$@"
}
rm() {
    for path in "$@"; do
        if [ "$path" = "${DEVMON_TEST_INC_DELETE:-}" ]; then
            echo "injected increment deletion failure" >&2
            return 1
        fi
    done
    command rm "$@"
}
rmdir() {
    if [ "$1" = "${DEVMON_TEST_INC_RMDIR:-}" ]; then
        echo "injected increment stage deletion failure" >&2
        return 1
    fi
    command rmdir "$@"
}
lua_record() {
    printf '%s %s\n' "$2" "${4:-}" >> "$DEVMON_TEST_INC_TRACE" || return 1
    if [ "$2" = fold ] && [ -n "${DEVMON_TEST_INC_GENERATE:-}" ]; then
        mkdir "$DEVMON_DPI_DIR/$DEVMON_TEST_INC_GENERATE.tmp" || return 1
    fi
    "$DEVMON_TEST_LUA" "$@"
}
DEVMON_LUA_BIN=lua_record
product=$1
shift
. "$product"
EOF
run_increment() {
    printf 'dpi-router-smoke: increment poll/flush %s\n' "$*" >&2
    DEVMON_DPI_DIR="$INC_STATE" DEVMON_STATS_TODAY="$TODAY" \
    DEVMON_CONNTRACK="$INC_CT" DEVMON_DNS_MAP="$MAP" DEVMON_DOMAIN_SOURCE="$INC_SOURCE" \
    DEVMON_DETAIL_DIR="$WORK/inc-detail" DEVMON_DOMAIN_DIR="$WORK/inc-domain" \
    DEVMON_SUMMARY_DIR="$WORK/inc-summary" DEVMON_DOMAIN_SUMMARY_DIR="$WORK/inc-domain-summary" \
    DEVMON_DPI_BUDGET_FILE="$WORK/inc-budget" DEVMON_DPI_MIN_FREE_KB=0 \
    DEVMON_DPI_INTERVAL=5 DEVMON_TEST_INC_TRACE="$INC_TRACE" \
        sh "$INC_RUNNER" "$SCRIPT" "$@"
}
increment_ct() {
    printf 'ipv4 2 tcp 6 30 src=192.0.2.10 dst=203.0.113.10 sport=50000 dport=443 bytes=%s src=203.0.113.10 dst=192.0.2.10 sport=443 dport=50000 bytes=%s\n' "$1" "$2" > "$INC_CT"
}
increment_ct 10 20
run_increment poll "$WANTED"
increment_ct 17 31
rm -f "$INC_STATE/lastpoll"
run_increment poll "$WANTED"
cp "$INC_STATE/services.tsv" "$WORK/inc-services.seed"
cp "$INC_STATE/flows.prev.tsv" "$WORK/inc-prev.seed"
cp "$INC_STATE/domains.tsv" "$WORK/inc-domains.seed"
for name in protocols.tsv classification.tsv aggregate.meta; do cp "$INC_STATE/$name" "$WORK/inc-$name.seed"; done
reset_increment() {
    : > "$WORK/inc-budget"
    cp "$WORK/inc-services.seed" "$INC_STATE/services.tsv"
    cp "$WORK/inc-prev.seed" "$INC_STATE/flows.prev.tsv"
    cp "$WORK/inc-domains.seed" "$INC_STATE/domains.tsv"
    for name in protocols.tsv classification.tsv aggregate.meta; do cp "$WORK/inc-$name.seed" "$INC_STATE/$name"; done
    rm -f "$INC_STATE/lastpoll" "$INC_STATE/aggregate.dirty"
    date +%s > "$INC_STATE/lastflush"
    : > "$INC_TRACE"
    increment_ct 24 42
}
check_increment() {
    grep -qx '192.0.2.10|down|ipv4|tcp|443|example.test|observed|22|0' "$INC_STATE/services.tsv" || {
        echo "FAIL: incremental down-service total" >&2
        cat "$INC_STATE/services.tsv" >&2
        exit 1
    }
    grep -qx '192.0.2.10|up|ipv4|tcp|443|example.test|observed|0|14' "$INC_STATE/services.tsv" || {
        echo "FAIL: incremental up-service total" >&2
        cat "$INC_STATE/services.tsv" >&2
        exit 1
    }
    grep -qx '192.0.2.10	ipv4	example.test	22	14	observed' "$INC_STATE/protocols.tsv" || {
        echo "FAIL: incremental protocol aggregate" >&2
        cat "$INC_STATE/protocols.tsv" >&2
        exit 1
    }
    grep -qx 'observed	2	36' "$INC_STATE/classification.tsv" || {
        echo "FAIL: incremental classification aggregate" >&2
        cat "$INC_STATE/classification.tsv" >&2
        exit 1
    }
    grep -qx '36 2 1 0' "$INC_STATE/aggregate.meta" || {
        echo "FAIL: incremental aggregate metadata" >&2
        cat "$INC_STATE/aggregate.meta" >&2
        exit 1
    }
    cmp -s "$INC_STATE/flows.now.tsv" "$INC_STATE/flows.prev.tsv" || {
        echo "FAIL: incremental conntrack baseline" >&2
        diff -u "$INC_STATE/flows.now.tsv" "$INC_STATE/flows.prev.tsv" >&2 || :
        exit 1
    }
    [ ! -d "$INC_STATE/poll.commit" ] && [ ! -f "$INC_STATE/aggregate.dirty" ] || {
        echo "FAIL: incremental commit or dirty marker remains" >&2
        ls -la "$INC_STATE" "$INC_STATE/poll.commit" >&2
        exit 1
    }
}
reset_increment
run_increment poll "$WANTED"
check_increment
grep -qx 'fold incremental' "$INC_TRACE"
if grep -q '^aggregate ' "$INC_TRACE"; then exit 1; fi
for missing in protocols.tsv classification.tsv aggregate.meta dirty; do
    reset_increment
    if [ "$missing" = dirty ]; then : > "$INC_STATE/aggregate.dirty"; else rm -f "$INC_STATE/$missing"; fi
    run_increment poll "$WANTED"
    grep -q '^aggregate ' "$INC_TRACE"
    check_increment
    reset_increment
    increment_ct 17 31
    if [ "$missing" = dirty ]; then : > "$INC_STATE/aggregate.dirty"; else rm -f "$INC_STATE/$missing"; fi
    run_increment poll "$WANTED"
    grep -q '^aggregate ' "$INC_TRACE"
    for name in protocols.tsv classification.tsv aggregate.meta; do cmp -s "$WORK/inc-$name.seed" "$INC_STATE/$name"; done
done
for invalid in columns confidence duplicate order; do
    reset_increment
    case "$invalid" in
        columns) printf 'broken\n' > "$INC_STATE/protocols.tsv" ;;
        confidence) printf '192.0.2.10\tipv4\texample.test\t0\t0\tobserved 11 7\n' > "$INC_STATE/protocols.tsv" ;;
        duplicate) cat "$WORK/inc-protocols.tsv.seed" >> "$INC_STATE/protocols.tsv" ;;
        order) printf '192.0.2.10\tipv4\tzzz\t1\t2\tobserved\n' > "$INC_STATE/protocols.tsv"; cat "$WORK/inc-protocols.tsv.seed" >> "$INC_STATE/protocols.tsv" ;;
    esac
    if run_increment poll "$WANTED" 2>"$WORK/inc-invalid-$invalid.err"; then exit 1; fi
    grep -q 'application cache' "$WORK/inc-invalid-$invalid.err"
    cmp -s "$WORK/inc-services.seed" "$INC_STATE/services.tsv"
    cmp -s "$WORK/inc-prev.seed" "$INC_STATE/flows.prev.tsv"
    [ ! -f "$INC_STATE/poll.commit/ready" ]
done
for stage in generate-protocols generate-classes generate-meta stage-protocols stage-classes stage-meta live-protocols live-classes live-meta dirty-delete stage-delete temp-delete uncommitted-delete; do
    reset_increment
    printf '192.0.2.10 down once.test 19\n' > "$INC_SOURCE"
    DEVMON_TEST_INC_MOVE= DEVMON_TEST_INC_DELETE= DEVMON_TEST_INC_RMDIR= DEVMON_TEST_INC_GENERATE=
    case "$stage" in
        generate-protocols) DEVMON_TEST_INC_GENERATE=protocols.tsv ;;
        generate-classes) DEVMON_TEST_INC_GENERATE=classification.tsv ;;
        generate-meta) DEVMON_TEST_INC_GENERATE=aggregate.meta ;;
        stage-protocols) DEVMON_TEST_INC_MOVE="$INC_STATE/poll.commit/protocols.tsv" ;;
        stage-classes) DEVMON_TEST_INC_MOVE="$INC_STATE/poll.commit/classification.tsv" ;;
        stage-meta) DEVMON_TEST_INC_MOVE="$INC_STATE/poll.commit/aggregate.meta" ;;
        live-protocols) DEVMON_TEST_INC_MOVE="$INC_STATE/protocols.tsv" ;;
        live-classes) DEVMON_TEST_INC_MOVE="$INC_STATE/classification.tsv" ;;
        live-meta) DEVMON_TEST_INC_MOVE="$INC_STATE/aggregate.meta" ;;
        dirty-delete) DEVMON_TEST_INC_DELETE="$INC_STATE/aggregate.dirty" ;;
        stage-delete) DEVMON_TEST_INC_RMDIR="$INC_STATE/poll.commit" ;;
        temp-delete) DEVMON_TEST_INC_DELETE="$INC_STATE/classification.tsv.tmp" ;;
        uncommitted-delete) mkdir "$INC_STATE/poll.commit"; DEVMON_TEST_INC_DELETE="$INC_STATE/poll.commit" ;;
    esac
    export DEVMON_TEST_INC_MOVE DEVMON_TEST_INC_DELETE DEVMON_TEST_INC_RMDIR DEVMON_TEST_INC_GENERATE
    if run_increment poll "$WANTED" 2>"$WORK/inc-$stage.err"; then exit 1; fi
    case "$stage" in
        generate-*)
            grep -q service-fold-failed "$WORK/inc-$stage.err"
            case "$stage" in
                generate-protocols) rmdir "$INC_STATE/protocols.tsv.tmp" ;;
                generate-classes) rmdir "$INC_STATE/classification.tsv.tmp" ;;
                generate-meta) rmdir "$INC_STATE/aggregate.meta.tmp" ;;
            esac ;;
        *) grep -q 'injected increment' "$WORK/inc-$stage.err" ;;
    esac
    if [ -d "$INC_STATE/poll.commit" ]; then
        if run_increment status >"$WORK/inc-pending.json" 2>"$WORK/inc-pending.err"; then exit 1; fi
        [ ! -s "$WORK/inc-pending.json" ]
        if run_increment flush 2>"$WORK/inc-pending-flush.err"; then exit 1; fi
    fi
    case "$stage" in
        live-*|dirty-delete|stage-delete)
            [ -f "$INC_STATE/poll.commit/ready" ] && [ -f "$INC_STATE/poll.commit/aggregate-dirty" ] ;;
        *) cmp -s "$WORK/inc-services.seed" "$INC_STATE/services.tsv"; cmp -s "$WORK/inc-prev.seed" "$INC_STATE/flows.prev.tsv" ;;
    esac
    unset DEVMON_TEST_INC_MOVE DEVMON_TEST_INC_DELETE DEVMON_TEST_INC_RMDIR DEVMON_TEST_INC_GENERATE
    run_increment poll "$WANTED"
    check_increment
    grep -qx '192.0.2.10|once.test 19 0' "$INC_STATE/domains.tsv"
    rm -f "$INC_STATE/lastpoll"
    run_increment poll "$WANTED"
    check_increment
    grep -qx '192.0.2.10|once.test 19 0' "$INC_STATE/domains.tsv"
done

echo "dpi-router-smoke PASSED"

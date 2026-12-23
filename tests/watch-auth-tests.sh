#!/bin/sh
# A login redirect is independent of DNS/ICMP, and cached results cannot vote.
set -eu
ROOT="$(cd "$(dirname "$0")" && pwd)"
WORK="$(mktemp -d)"
export DEVMON_SERVICE_LOCK="$WORK/service.lock"
WATCH="$ROOT/../ipk/data/usr/bin/devmon-watch.sh"
mkdir -p "$WORK/bin" "$WORK/evidence"
WATCH_PID=""
WATCH_LAUNCH_PID=""
printf '1000.00 0.00\n' > "$WORK/uptime"
printf 'auth-test-boot\n' > "$WORK/boot"
(
    while :; do
        sleep 1
        awk '{ printf "%.2f 0.00\n", $1 + 1 }' "$WORK/uptime" > "$WORK/uptime.tmp"
        mv "$WORK/uptime.tmp" "$WORK/uptime"
    done
) &
CLOCK_PID=$!
stop_watch() {
    [ -n "$WATCH_PID" ] || return 0
    kill -TERM "$WATCH_PID" 2>/dev/null || :
    [ -z "$WATCH_LAUNCH_PID" ] || wait "$WATCH_LAUNCH_PID" 2>/dev/null || :
    WATCH_PID=""
    WATCH_LAUNCH_PID=""
}
cleanup() {
    stop_watch
    kill "$CLOCK_PID" 2>/dev/null || :
    wait "$CLOCK_PID" 2>/dev/null || :
    for cleanup_wait in 1 2 4; do
        rm -rf "$WORK" 2>/dev/null && break
        sleep "$cleanup_wait"
    done
}
trap cleanup EXIT HUP INT TERM
# Isolate observation voting as well as exercising the full event loop below.
# A domain success cannot clear an IP-only login requirement.
sed -n '/^auth_observe()/,/^}/p' "$WATCH" > "$WORK/auth-observe.sh"
. "$WORK/auth-observe.sh"
confirm_fail=2; recover_ok_n=2
auth_pending=0; auth_confirmed=0; http_auth_pending=0; ip_auth_pending=0
http_auth_fails=0; ip_auth_fails=0; http_auth_recover=0; ip_auth_recover=0
http_auth_last_seq=0; ip_auth_last_seq=0
http_known=1; http_result_seq=1; http_ok=2; http_total=2; http_login_redirects=0
ip_known=1; ip_result_seq=1; ip_ok=2; ip_total=2; ip_login_redirects=2; ip_codes='302.0,302.0'
auth_observe
[ "$auth_pending" = 1 ] && [ "$auth_confirmed" = 0 ]
auth_observe
[ "$ip_auth_fails" = 1 ]
http_result_seq=2; ip_result_seq=3
auth_observe
[ "$ip_auth_fails" = 1 ] && [ "$auth_state" = suspect ]
http_result_seq=3; ip_result_seq=4
auth_observe
[ "$auth_state" = login-required ]
http_result_seq=4
auth_observe
http_result_seq=5
auth_observe
[ "$auth_pending" = 1 ] && [ "$ip_auth_recover" = 0 ]
ip_login_redirects=0; ip_result_seq=5
auth_observe
ip_result_seq=6
auth_observe
[ "$auth_pending" = 1 ] && [ "$ip_auth_recover" = 0 ]
ip_codes='404.0,000.28'; ip_ok=1; ip_result_seq=7
auth_observe
ip_result_seq=8
auth_observe
[ "$auth_pending" = 1 ] && [ "$ip_auth_recover" = 0 ]
ip_codes='404.0,403.0'; ip_ok=2; ip_result_seq=9
auth_observe
auth_observe
[ "$ip_auth_recover" = 1 ] && [ "$auth_pending" = 1 ]
ip_known=0
auth_observe
[ "$ip_auth_recover" = 0 ] && [ "$auth_pending" = 1 ]
ip_known=1; ip_result_seq=10
auth_observe
[ "$auth_pending" = 1 ]
ip_result_seq=11
auth_observe
[ "$auth_pending" = 0 ] && [ "$auth_confirmed" = 0 ]
http_result_seq=6; http_ok=0; http_login_redirects=1
auth_observe
http_result_seq=8
auth_observe
[ "$http_auth_fails" = 1 ] && [ "$auth_state" = suspect ]
http_result_seq=9
auth_observe
[ "$auth_state" = login-required ]
http_login_redirects=0; http_ok=1; http_result_seq=10
auth_observe
http_result_seq=11
auth_observe
[ "$auth_pending" = 1 ] && [ "$http_auth_recover" = 0 ]
http_ok=2; http_result_seq=12
auth_observe
[ "$auth_pending" = 1 ]
http_result_seq=13
auth_observe
[ "$auth_pending" = 0 ]
http_policy_restrictions=2; http_ok=0; http_login_redirects=0; http_result_seq=14
auth_observe
[ "$auth_pending" = 1 ] && [ "$auth_confirmed" = 0 ] && [ "$auth_state" = policy-suspect ]
http_result_seq=15
auth_observe
[ "$auth_confirmed" = 1 ] && [ "$auth_state" = policy-restriction ]
http_policy_restrictions=0; http_ok=2; http_result_seq=16
auth_observe
[ "$auth_pending" = 1 ] && [ "$auth_state" = policy-restriction ]
http_result_seq=17
auth_observe
[ "$auth_pending" = 0 ] && [ "$auth_confirmed" = 0 ] && [ "$auth_state" = no-login-redirect ]
cat > "$WORK/bin/uci" <<'EOF'
#!/bin/sh
case "$3" in
    devmon.main.probe_interval|devmon.main.watch_enable) echo 1 ;;
    devmon.main.confirm_fail|devmon.main.recover_ok) echo 2 ;;
    devmon.main.tail_seconds) echo 0 ;;
    devmon.main.http_target) echo 'https://example.invalid/health' ;;
    devmon.main.ip_target) echo 'http://203.0.113.54/health http://203.0.113.55/health' ;;
    devmon.main.ip_probe_interval) echo 5 ;;
    devmon.main.evidence_dir) echo "$AUTH_TEST_EVDIR" ;;
    *) exit 1 ;;
esac
EOF
cat > "$WORK/bin/ubus" <<'EOF'
#!/bin/sh
echo '{"up":true,"ipv4-address":[{"address":"198.51.100.3"}]}'
EOF
cat > "$WORK/bin/jsonfilter" <<'EOF'
#!/bin/sh
case "$1:$2" in
    '-t:@') printf 'object\n' ;;
    '-t:@.up') printf 'boolean\n' ;;
    '-e:@.up') printf '1\n' ;;
    '-e:@["ipv4-address"][0].address') printf '198.51.100.3\n' ;;
    *) exit 2 ;;
esac
EOF
cat > "$WORK/bin/ip" <<'EOF'
#!/bin/sh
echo 'default via 192.0.2.1 dev eth1'
EOF
cat > "$WORK/bin/ping" <<'EOF'
#!/bin/sh
for argument in "$@"; do target="$argument"; done
[ "$AUTH_TEST_PING" = ok ] || [ "$target" = 192.0.2.1 ] || exit 1
echo "64 bytes from $target: icmp_seq=1 ttl=52 time=2.0 ms"
EOF
chmod +x "$WORK/bin/"*
printf 'MemTotal: 128000 kB\nMemAvailable: 24000 kB\n' > "$WORK/meminfo"
printf '0.10 0.10 0.10 1/20 100\n' > "$WORK/loadavg"
: > "$WORK/empty"
printf '100\n' > "$WORK/ct_count"
printf '16384\n' > "$WORK/ct_max"
write_results() {
    directory="$1"; seq="$2"; login="$3"; http_codes="$4"; policy="${5:-0}"; proxy="${6:-0}"
    mono=$(cut -d' ' -f1 "$WORK/uptime")
    http_ok=0
    ip_ok=2
    [ "$http_codes" != '204.0,204.0' ] || [ "$policy" -gt 0 ] || http_ok=2
    [ "$policy" -eq 0 ] || ip_ok=0
    printf '{"ts":%s,"mono":%s,"elapsed_ms":1,"ok":%s,"total":2,"codes":"%s","login_redirects":%s,"policy_restrictions":%s,"proxy_bans":%s,"seq":%s}\n' \
        "$(date +%s)" "$mono" "$http_ok" "$http_codes" "$login" "$policy" "$proxy" "$seq" > "$directory/http.tmp"
    mv "$directory/http.tmp" "$directory/http.result"
    printf '{"ts":%s,"mono":%s,"elapsed_ms":1,"ok":%s,"total":2,"codes":"%s","login_redirects":%s,"policy_restrictions":%s,"proxy_bans":%s,"seq":%s}\n' \
        "$(date +%s)" "$mono" "$ip_ok" "$http_codes" "$login" "$policy" "$proxy" "$seq" > "$directory/ip.tmp"
    mv "$directory/ip.tmp" "$directory/ip.result"
    printf '{"ts":%s,"mono":%s,"elapsed_ms":1,"local_rc":0,"upstream_rc":0,"seq":%s}\n' \
        "$(date +%s)" "$mono" "$seq" > "$directory/dns.result"
}
start_watch() {
    directory="$1"; ping_mode="$2"; login="$3"; codes="$4"; policy="${5:-0}"; proxy="${6:-0}"
    mkdir -p "$directory"
    # Assign in the launching shell. Native Windows env spawns an extra process;
    # killing its PID would leave the actual watcher alive after wait returned.
    DEVMON_WATCH_DIR="$directory" DEVMON_UPTIME="$WORK/uptime" DEVMON_BOOT_FILE="$WORK/boot" \
        DEVMON_UCI_CMD="$WORK/bin/uci" DEVMON_UBUS_CMD="$WORK/bin/ubus" \
        DEVMON_JSONFILTER_CMD="$WORK/bin/jsonfilter" \
        DEVMON_IP_CMD="$WORK/bin/ip" DEVMON_PING_CMD="$WORK/bin/ping" \
        DEVMON_MEMINFO="$WORK/meminfo" DEVMON_LOADAVG="$WORK/loadavg" \
        DEVMON_NFQUEUE="$WORK/empty" DEVMON_CONNTRACK_STAT="$WORK/empty" \
        DEVMON_CT_COUNT_FILE="$WORK/ct_count" DEVMON_CT_MAX_FILE="$WORK/ct_max" \
        DEVMON_NETDEV="$WORK/empty" DEVMON_ARP="$WORK/empty" DEVMON_SOFTNET="$WORK/empty" \
        DEVMON_CONNTRACK="$WORK/empty" \
        DEVMON_NSLOOKUP_CMD="$WORK/bin/missing" DEVMON_CURL_CMD="$WORK/bin/missing" \
        DEVMON_LUA_BIN="$WORK/bin/missing" DEVMON_LOGREAD_CMD="$WORK/bin/missing" \
        DEVMON_BRIDGE_CMD="$WORK/bin/missing" DEVMON_IW_CMD="$WORK/bin/missing" \
        DEVMON_BRCTL_CMD="$WORK/bin/missing" DEVMON_IWCONFIG_CMD="$WORK/bin/missing" \
        DEVMON_WAN_CAPTURE_SCRIPT="$WORK/bin/missing" DEVMON_WATCH_SWEEP=0 \
        AUTH_TEST_EVDIR="$WORK/evidence" AUTH_TEST_PING="$ping_mode" \
        sh "$WATCH" > "$directory/out" 2> "$directory/err" &
    WATCH_LAUNCH_PID=$!
    watch_pid_wait=0
    while [ ! -s "$directory/watch.pid" ]; do
        [ "$watch_pid_wait" -lt 10 ] || {
            cat "$directory/err" 2>/dev/null || :
            echo 'FAIL: watcher did not publish its pid' >&2
            return 1
        }
        watch_pid_wait=$((watch_pid_wait + 1))
        sleep 1
    done
    WATCH_PID=$(cat "$directory/watch.pid")
    watch_status_wait=0
    while [ ! -s "$directory/status.json" ]; do
        [ "$watch_status_wait" -lt 10 ] || {
            cat "$directory/err" 2>/dev/null || :
            echo 'FAIL: watcher did not publish its initial status' >&2
            return 1
        }
        watch_status_wait=$((watch_status_wait + 1))
        sleep 1
    done
    write_results "$directory" 1 "$login" "$codes" "$policy" "$proxy"
}
wait_state() {
    directory="$1"; wanted="$2"; max_ticks="${3:-35}"
    for tick in $(seq 1 "$max_ticks"); do
        observed_state=$(sed -n \
            's/.*,"state":"\([^"]*\)","state_since_mono":.*/\1/p' \
            "$directory/status.json" 2>/dev/null)
        [ "$observed_state" = "$wanted" ] && return 0
        sleep 1
    done
    final_status=$(cat "$directory/status.json" 2>/dev/null || :)
    final_state=$(printf '%s\n' "$final_status" | sed -n \
        's/.*,"state":"\([^"]*\)","state_since_mono":.*/\1/p')
    [ "$final_state" = "$wanted" ] && return 0
    printf '%s\n' "$final_status"
    cat "$directory/err" 2>/dev/null || :
    echo "FAIL: expected $wanted, observed ${final_state:-unavailable} in $directory" >&2
    return 1
}
wait_auth_rounds() {
    directory="$1"; key="$2"; wanted="$3"
    for tick in $(seq 1 45); do
        rounds=$(grep -o "\"$key\":[0-9]*" "$directory/status.json" 2>/dev/null | tail -n1 | cut -d: -f2)
        [ "$rounds" = "$wanted" ] && return 0
        sleep 1
    done
    cat "$directory/status.json" "$directory/err" 2>/dev/null || :
    echo "FAIL: expected auth.$key=$wanted" >&2
    return 1
}
for ping_mode in ok fail; do
    directory="$WORK/login-$ping_mode"
    start_watch "$directory" "$ping_mode" 2 '302.0,302.0'
    wait_state "$directory" suspect
    sleep 3
    grep -q '"state":"suspect"' "$directory/status.json"
    grep -q '"layers":"portal"' "$directory/status.json"
    write_results "$directory" 2 2 '302.0,302.0'
    wait_state "$directory" outage
    write_results "$directory" 3 0 '204.0,204.0'
    wait_auth_rounds "$directory" ip_recover_rounds 1
    grep -q '"state":"outage"' "$directory/status.json"
    write_results "$directory" 4 0 '204.0,204.0'
    wait_state "$directory" normal 90
    stop_watch
    evidence=$(find "$directory/overflow" -name during.tsv | head -n1)
    [ -n "$evidence" ]
    awk -F'\t' 'NF >= 42 && $41 == 2 && $42 == 2 { found=1 } END { exit !found }' "$evidence"
done
directory="$WORK/transient-login"
start_watch "$directory" ok 2 '302.0,302.0'
wait_state "$directory" suspect
write_results "$directory" 2 0 '204.0,204.0'
wait_auth_rounds "$directory" ip_recover_rounds 1
grep -q '"state":"suspect"' "$directory/status.json"
write_results "$directory" 3 0 '204.0,204.0'
wait_state "$directory" normal 90
stop_watch
metadata=$(find "$directory/overflow" -name event.meta | head -n1)
[ -n "$metadata" ]
grep -q '^end_state=false-alarm$' "$metadata"
directory="$WORK/ordinary-redirect"
start_watch "$directory" ok 0 '302.0,302.0'
wait_state "$directory" normal
sleep 2
grep -q '"event":null' "$directory/status.json"
stop_watch
directory="$WORK/policy-restriction-http"
start_watch "$directory" ok 0 '200.0,200.0' 2
wait_state "$directory" suspect
grep -q '"state":"policy-suspect"' "$directory/status.json"
grep -q '"http_policy_restrictions":2' "$directory/status.json"
grep -q '"layers":"policy"' "$directory/status.json"
write_results "$directory" 2 0 '200.0,200.0' 2
wait_state "$directory" outage
grep -q '"state":"policy-restriction"' "$directory/status.json"
write_results "$directory" 3 0 '204.0,204.0' 0
wait_auth_rounds "$directory" ip_recover_rounds 1
grep -q '"state":"outage"' "$directory/status.json"
write_results "$directory" 4 0 '204.0,204.0' 0
wait_state "$directory" normal 90
stop_watch
evidence=$(find "$directory/overflow" -name during.tsv | head -n1)
[ -n "$evidence" ]
awk -F'\t' 'NF >= 44 && $43 == 2 && $44 == 2 { found=1 } END { exit !found }' "$evidence"
directory="$WORK/proxy-ban-http"
start_watch "$directory" ok 0 '200.0,200.0' 2 2
wait_state "$directory" suspect
grep -q '"http_proxy_bans":2' "$directory/status.json"
grep -q '"ip_proxy_bans":2' "$directory/status.json"
grep -q '"layers":"policy"' "$directory/status.json"
sleep 2
grep -q '"state":"suspect"' "$directory/status.json"
write_results "$directory" 2 0 '200.0,200.0' 2 2
wait_state "$directory" outage
grep -q '"state":"policy-restriction"' "$directory/status.json"
write_results "$directory" 3 0 '204.0,204.0'
wait_auth_rounds "$directory" ip_recover_rounds 1
grep -q '"state":"outage"' "$directory/status.json"
write_results "$directory" 4 0 '204.0,204.0'
wait_state "$directory" normal 90
stop_watch
evidence=$(find "$directory/overflow" -name during.tsv | head -n1)
[ -n "$evidence" ]
awk -F'\t' 'NF == 46 && $43 == 2 && $44 == 2 && $45 == 2 && $46 == 2 { found=1 } END { exit !found }' "$evidence"
echo 'HTTP login redirect state tests PASSED'

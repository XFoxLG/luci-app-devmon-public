#!/bin/sh
# Exercise the HTTP worker implementation without network requests or a daemon.
set -eu
ROOT="$(cd "$(dirname "$0")" && pwd)"
WORK="$(mktemp -d)"
dns_worker_cleanup() {
    [ -n "${dns_scenario_dir:-}" ] || return 0
    : > "$dns_scenario_dir/release-upstream" 2>/dev/null || :
    dns_cleanup_worker=$(cat "$dns_scenario_dir/watch.pid" 2>/dev/null \
        || printf '%s' "${dns_harness_pid:-}")
    [ -z "$dns_cleanup_worker" ] || kill "$dns_cleanup_worker" 2>/dev/null || :
    [ -z "${dns_harness_pid:-}" ] || wait "$dns_harness_pid" 2>/dev/null || :
}
trap 'dns_worker_cleanup; rm -rf "$WORK"' EXIT
mkdir -p "$WORK/bin" "$WORK/watch"
if ! command -v flock >/dev/null 2>&1; then
    cat > "$WORK/bin/flock" <<'EOF'
#!/bin/sh
exit 0
EOF
    chmod +x "$WORK/bin/flock"
    PATH="$WORK/bin:$PATH"
    export PATH
fi
cat > "$WORK/bin/uci" <<'EOF'
#!/bin/sh
case "$3" in
    devmon.main.ip_target) printf '%s\n' "$TEST_IP_TARGETS" ;;
    devmon.main.http_target) printf '%s\n' "${TEST_HTTP_TARGETS:-http://domain.test/a http://domain.test/b}" ;;
    devmon.main.dns_host) printf '%s\n' "${TEST_DNS_HOST:-probe.test}" ;;
    devmon.main.dns_server) printf '%s\n' "${TEST_DNS_SERVER:-192.0.2.53}" ;;
    devmon.main.dns_timeout) printf '%s\n' "${TEST_DNS_TIMEOUT:-1}" ;;
    devmon.main.portal_probe_url) printf '%s\n' "${TEST_PORTAL_PROBE_URL:-http://192.0.2.1/}" ;;
    devmon.main.portal_success_url) printf '%s\n' "${TEST_PORTAL_SUCCESS_URL:-http://192.0.2.1/eportal/redirectortosuccess.jsp}" ;;
    devmon.main.ip_probe_interval) printf '%s\n' 30 ;;
    devmon.main.http_interval) printf '%s\n' "${TEST_HTTP_INTERVAL:-12}" ;;
    devmon.main.ip_probe_interval) printf '%s\n' "${TEST_IP_INTERVAL:-30}" ;;
    devmon.main.http_timeout) printf '%s\n' 1 ;;
    devmon.main.evidence_dir) printf '%s\n' "$TEST_EVIDENCE" ;;
    *) exit 1 ;;
esac
EOF
cat > "$WORK/bin/nslookup" <<'EOF'
#!/bin/sh
printf '%s\t%s\t%s\n' "$TEST_DNS_MODE" "$1" "$2" >> "$TEST_DNS_LOG"
case "$TEST_DNS_MODE:$2" in
    timeout:127.0.0.1|timeout:192.0.2.53)
        printf ';; connection timed out; no servers could be reached\n'
        exit 1 ;;
    nxdomain:*)
        printf '*** server cannot find %s: NXDOMAIN\n' "$1"
        exit 1 ;;
    no-answer:*)
        printf 'Name: %s\n' "$1"
        exit 0 ;;
    answers-different:127.0.0.1)
        printf 'Name: %s\nAddress 1: 192.0.2.10\nAddress 2: 192.0.2.11\n' "$1"
        exit 0 ;;
    answers-different:192.0.2.53)
        printf 'Name: %s\nAddress: 192.0.2.20\nAddress: 192.0.2.21\n' "$1"
        exit 0 ;;
    answers-upstream:192.0.2.53)
        printf 'Name: %s\nAddress: 192.0.2.20\nAddress: 192.0.2.21\n' "$1"
        exit 0 ;;
    answers-same:127.0.0.1)
        printf 'Name: %s\nAddress: 192.0.2.10\nAddress: 192.0.2.11\n' "$1"
        exit 0 ;;
    answers-same:192.0.2.53)
        printf 'Name: %s\nAddress: 192.0.2.10\nAddress: 192.0.2.11\n' "$1"
        exit 0 ;;
    barrier:127.0.0.1)
        printf 'Name: %s\nAddress: 192.0.2.10\n' "$1"
        exit 0 ;;
    barrier:192.0.2.53)
        printf '%s\n' entered > "$TEST_DNS_BARRIER_DIR/upstream.entered"
        while [ ! -e "$TEST_DNS_BARRIER_DIR/release-upstream" ]; do sleep 0.05; done
        case "$TEST_DNS_PAIR" in
            same) printf 'Name: %s\nAddress: 192.0.2.10\n' "$1" ;;
            different) printf 'Name: %s\nAddress: 192.0.2.20\n' "$1" ;;
            unknown) printf 'resolver failure\n'; exit 2 ;;
        esac
        exit 0 ;;
    resolver-error:*)
        printf 'resolver failure\n'
        exit 2 ;;
    *)
        printf 'Name: %s\nAddress: 192.0.2.30\n' "$1"
        exit 0 ;;
esac
EOF

cat > "$WORK/bin/curl" <<'EOF'
#!/bin/sh
printf '%s\n' "$*" >> "$TEST_CURL_LOG"
body_out=""
curl_url=""
ua="(curl-default)"
while [ "$#" -gt 0 ]; do
    case "$1" in
        -o) shift; body_out="$1" ;;
        -A) shift; ua="$1" ;;
        http://*|https://*) curl_url="$1" ;;
    esac
    shift
done
printf 'ua=%s\n' "$ua" >> "$TEST_CURL_LOG.ua"
case "$TEST_IP_MODE" in
    curl-dns-error) printf '000\n'; exit 6 ;;
    curl-connect-error) printf '000\n'; exit 7 ;;
    curl-tls-error) printf '000\n'; exit 35 ;;
    curl-no-response) printf '000\n'; exit 52 ;;
    policy-403)
        [ -n "$body_out" ] && printf '<title>禁止共享网络</title><p>根据安全策略，禁止共享网络行为，您的网络连接已被限制。</p>' > "$body_out"
        printf '403\n'; exit 0 ;;
    policy-200)
        [ -n "$body_out" ] && printf '<title>禁止共享网络</title><p>您的网络连接已被限制</p>' > "$body_out"
        printf '200\n'; exit 0 ;;
    proxy-ban-200|proxy-ban-403|proxy-ban-timeout)
        [ -n "$body_out" ] && printf '<form><input type="password"></form><div>您之前存在代理上网行为，已被禁止上网！释放时间为2030-01-01 00:00:00</div>' > "$body_out"
        code=200
        [ "$TEST_IP_MODE" != proxy-ban-403 ] || code=403
        printf '%s\n' "$code"
        [ "$TEST_IP_MODE" != proxy-ban-timeout ] || exit 28
        exit 0 ;;
    proxy-warning)
        [ -n "$body_out" ] && printf '<form><input type="password"></form><div>您之前存在代理上网行为，请注意网络安全。</div>' > "$body_out"
        printf '200\n'; exit 0 ;;
    script-template-ban)
        [ -n "$body_out" ] && printf '<form><input type="password"></form><script>var example="您之前存在代理上网行为，已被禁止上网！";</script>' > "$body_out"
        printf '200\n'; exit 0 ;;
    generic-403)
        [ -n "$body_out" ] && printf '<title>Forbidden</title><p>Access denied</p>' > "$body_out"
        printf '403\n'; exit 0 ;;
    login|port-login|foreign-login|ordinary-redirect|failed-login|success-redirect|query-login|temporary-login|relative-login|crlf-login)
        case "$TEST_IP_MODE" in
            login|failed-login|temporary-login|crlf-login) redirect='http://192.0.2.1/eportal/index.jsp?userIndex=synthetic_index&mac=synthetic_mac' ;;
            port-login) redirect='http://192.0.2.1:80/eportal/index.jsp?userIndex=synthetic_index' ;;
            foreign-login) redirect='http://unrelated.test/eportal/index.jsp?userIndex=synthetic_index' ;;
            ordinary-redirect) redirect='https://domain.test/' ;;
            success-redirect) redirect='http://192.0.2.1/eportal/redirectortosuccess.jsp' ;;
            query-login) redirect='http://192.0.2.1/other?next=/eportal/index.jsp' ;;
            relative-login) redirect='/eportal/index.jsp?userIndex=synthetic_index' ;;
        esac
        redirect_code=302
        [ "$TEST_IP_MODE" != temporary-login ] || redirect_code=307
        if [ "$TEST_IP_MODE" = crlf-login ]; then
            printf '%s\r\n%s' "$redirect_code" "$redirect"
        else
            printf '%s\n%s' "$redirect_code" "$redirect"
        fi
        [ "$TEST_IP_MODE" != failed-login ] || exit 28
        exit 0 ;;
esac
case "$curl_url" in
    http://domain.test/*|https://domain.test/*)
        if [ "$TEST_IP_MODE" = domain-response ]; then
            printf 503
            exit 0
        fi ;;
    http://203.0.113.1/)
        case "$TEST_IP_MODE" in
            fail) printf 000; exit 28 ;;
            malformed) printf 000; exit 0 ;;
            *) printf 404; exit 0 ;;
        esac ;;
    http://203.0.113.2/)
        case "$TEST_IP_MODE" in
            one|fail|malformed) printf 000; exit 28 ;;
            *) printf 403; exit 0 ;;
        esac ;;
    *) printf 000; exit 6 ;;
esac
EOF
mv "$WORK/bin/curl" "$WORK/bin/curl-inner"
cat > "$WORK/bin/curl" <<'EOF'
#!/bin/sh
"$TEST_CURL_INNER" "$@" > "$TEST_CURL_LOG.response"
curl_rc=$?
code=$(sed -n '1p' "$TEST_CURL_LOG.response")
redirect=$(sed -n '2p' "$TEST_CURL_LOG.response")
timing=$(sed -n '3p' "$TEST_CURL_LOG.response")
[ -n "$timing" ] || timing='0.001000	0.002000	0.003000	0.004000	0.005000'
printf '%s\n%s\n%s\n' "$code" "$redirect" "$timing"
exit "$curl_rc"
EOF
chmod +x "$WORK/bin/curl" "$WORK/bin/curl-inner"
chmod +x "$WORK/bin/uci" "$WORK/bin/curl"
export TEST_CURL_LOG="$WORK/curl.log" TEST_EVIDENCE="$WORK/evidence"
export TEST_CURL_INNER="$WORK/bin/curl-inner"
export TEST_IP_TARGETS='https://203.0.113.1/ http://user@203.0.113.1/ http://domain.test/ http://999.0.0.1/ http://203.0.113.1/ http://203.0.113.1/ http://203.0.113.2/ http://203.0.113.3/'
export TEST_DNS_LOG="$WORK/dns.log"
chmod +x "$WORK/bin/nslookup"
run_probe() {
    export TEST_IP_MODE="$1"
    export TEST_DNS_MODE="${2:-success}"
    TEST_HTTP_TARGETS='http://domain.test/a http://domain.test/b'
    TEST_IP_TARGETS="${TEST_IP_TARGETS_OVERRIDE-${TEST_IP_TARGETS:-http://203.0.113.1/ http://203.0.113.2/}}"
    export TEST_HTTP_TARGETS TEST_IP_TARGETS
    : > "$TEST_CURL_LOG"
    : > "$TEST_CURL_LOG.ua"
    : > "$TEST_DNS_LOG"
    : > "$WORK/watch/probe-dns.ring.tsv"
    : > "$WORK/watch/probe-http.ring.tsv"
    mkdir -p "$WORK/watch/spool"
    printf 'id=probe-test\n' > "$WORK/watch/spool/event.meta"
    printf '{"state":"outage"}\n' > "$WORK/watch/status.json"
    : > "$WORK/watch/spool/probe-dns.tsv"
    : > "$WORK/watch/spool/probe-http.tsv"
    env DEVMON_HTTP_TEST_ONCE=1 DEVMON_WATCH_DIR="$WORK/watch" \
        DEVMON_UCI_CMD="$WORK/bin/uci" DEVMON_CURL_CMD="$WORK/bin/curl" \
        DEVMON_NSLOOKUP_CMD="$WORK/bin/nslookup" DEVMON_WATCH_SWEEP=0 \
        sh "$ROOT/../ipk/data/usr/bin/devmon-watch.sh"
}
run_probe both
grep -q '"ok":2,"total":2' "$WORK/watch/ip.result"
grep -q '"codes":"404.0,403.0"' "$WORK/watch/ip.result"
awk -F '\t' '
    NR == 1 {
        if (NF != 17 || $4 != "ip-http" || $5 != 1 || $6 != 0 ||
            $7 != 404 || $8 != "http-response" || $9 != "-" || $10 != "-" ||
            $11 != "0.001000" || $12 != "0.002000" || $13 != "0.003000" ||
            $14 != "0.004000" || $15 != "0.005000" ||
            $16 != 1 || ($17 != "during" && $17 != "pre")) {
            printf "FAIL: per-target HTTP schema mismatch (%d fields): %s\n",
                NF, $0 > "/dev/stderr"
            exit 1
        }
        found = 1
    }
    END { if (!found) exit 1 }
' "$WORK/watch/spool/probe-http.tsv" || exit 1
run_probe domain-response
awk -F '\t' '
    $4 == "http" && $5 == 1 && $6 == 0 && $7 == 503 && $8 == "http-response" &&
        $11 == "0.001000" && $12 == "0.002000" &&
        $14 == "0.004000" && $15 == "0.005000" && $16 == 1 { found = 1 }
    END { if (!found) exit 1 }
' "$WORK/watch/spool/probe-http.tsv" || {
    echo "FAIL: domain HTTP phase timings were not recorded"
    exit 1
}
if grep -Eq 'domain\.test|203\.0\.113|http://' "$WORK/watch/spool/probe-http.tsv"; then
    echo "FAIL: probe target identity leaked into event rows"; exit 1
fi
if grep -Eq 'synthetic_index|synthetic_mac|Forbidden|Access denied' \
    "$WORK/watch/spool/probe-http.tsv"; then
    echo "FAIL: response content leaked into event rows"; exit 1
fi
grep -q '"ok":0,"total":2' "$WORK/watch/http.result"
[ "$(wc -l < "$TEST_CURL_LOG")" -eq 4 ]
sed -n '1p' "$TEST_CURL_LOG" | grep -q 'http://203.0.113.1/$'
sed -n '2p' "$TEST_CURL_LOG" | grep -q 'http://203.0.113.2/$'
# Disable curlrc and every proxy, even when the shell has proxy variables.
[ "$(grep -c '^\-q .*\-\-noproxy \* \-\-proxy ' "$TEST_CURL_LOG")" -eq 4 ]
[ "$(grep -c '^ua=$' "$TEST_CURL_LOG.ua")" -eq 4 ]
grep -q 'devmon-health/' "$TEST_CURL_LOG" && exit 1
run_probe one
grep -q '"ok":1,"total":2' "$WORK/watch/ip.result"
run_probe fail
grep -q '"ok":0,"total":2' "$WORK/watch/ip.result"
grep -q 'timeout' "$WORK/watch/spool/probe-http.tsv" || {
    echo "FAIL: timeout category missing"; exit 1;
}
for probe_case in \
    'curl-dns-error 6 dns-resolution' \
    'curl-connect-error 7 tcp-connect' \
    'curl-tls-error 35 tls-error' \
    'curl-no-response 52 no-http-response'; do
    set -- $probe_case
    run_probe "$1"
    awk -F '\t' -v rc="$2" -v category="$3" '
        $4 == "http" && $6 == rc && $8 == category { found = 1 }
        END { if (!found) exit 1 }
    ' "$WORK/watch/spool/probe-http.tsv" || {
        echo "FAIL: curl rc $2 was not categorized as $3"; exit 1;
    }
done

sed -n \
    -e '/^dns_answer_tokens()/,/^}/p' \
    -e '/^dns_answer_count()/,/^}/p' \
    -e '/^dns_answers_match()/,/^}/p' \
    -e '/^dns_error_category()/,/^}/p' \
    "$ROOT/../ipk/data/usr/bin/devmon-watch.sh" > "$WORK/dns-helpers.sh"
. "$WORK/dns-helpers.sh"
printf 'Name: probe.test\nAddress 1: 192.0.2.10\nAddress 2: 192.0.2.11\n' > "$WORK/dns.local.out"
printf 'Name: probe.test\nAddress: 192.0.2.20\nAddress: 192.0.2.21\n' > "$WORK/dns.upstream.out"
printf 'Name: probe.test\nAddress: 192.0.2.10\nAddress: 192.0.2.11\n' > "$WORK/dns.same.out"
printf 'Name: probe.test\n' > "$WORK/dns.no-answer.out"
printf '*** server cannot find probe.test: NXDOMAIN\n' > "$WORK/dns.nxdomain.out"
printf ';; connection timed out; no servers could be reached\n' > "$WORK/dns.timeout.out"
printf 'resolver failure\n' > "$WORK/dns.error.out"
local_answers=$(dns_answer_count "$WORK/dns.local.out")
upstream_answers=$(dns_answer_count "$WORK/dns.upstream.out")
local_tokens=$(dns_answer_tokens "$WORK/dns.local.out")
upstream_tokens=$(dns_answer_tokens "$WORK/dns.upstream.out")
[ "$local_answers" = 2 ] && [ "$upstream_answers" = 2 ] || {
    echo "FAIL: DNS answer counts were wrong"; exit 1;
}
[ "$(dns_answers_match "$local_answers" "$upstream_answers" "$local_tokens" "$upstream_tokens")" = different ] || {
    echo "FAIL: different DNS answer sets were not distinguished"; exit 1;
}
same_tokens=$(dns_answer_tokens "$WORK/dns.same.out")
[ "$(dns_answers_match "$local_answers" "$local_answers" "$local_tokens" "$same_tokens")" = match ] || {
    echo "FAIL: matching DNS answer sets were not recognized"; exit 1;
}
[ "$(dns_error_category "$WORK/dns.no-answer.out" 0 0)" = no-answer ] || exit 1
[ "$(dns_error_category "$WORK/dns.nxdomain.out" 1 -)" = nxdomain ] || exit 1
[ "$(dns_error_category "$WORK/dns.timeout.out" 1 -)" = timeout ] || exit 1
[ "$(dns_error_category "$WORK/dns.error.out" 2 -)" = resolver-error ] || exit 1

# Exercise the production DNS worker and spool writer with a resolver barrier.
# The local resolver returns first while the upstream resolver stays in flight,
# so event closure can be placed exactly between the two observations.
mkdir -p "$WORK/dns-worker"
sed -n \
    -e '/^probe_lock_acquire()/,/^}/p' \
    -e '/^probe_lock_release()/,/^}/p' \
    -e '/^event_final_bytes()/,/^}/p' \
    -e '/^event_close()/,/^}/p' \
    "$ROOT/../ipk/data/usr/bin/devmon-watch.sh" \
    > "$WORK/dns-worker/close-functions.sh"
cat > "$WORK/dns-worker/close-event.sh" <<'EOF'
#!/bin/sh
WDIR=$1
SPOOL="$WDIR/spool"
OVERFLOW="$WDIR/overflow"
EVDIR="$WDIR/evidence"
MARKS="$WDIR/marks"
mkdir -p "$OVERFLOW" "$EVDIR" "$MARKS"
active_event=dns-race
event_marks=""
event_layers=outage
wan_capture_pid=""
CAP_LUA=0
event_max_count=48
degraded=""
degr_add() {
    degraded="${degraded:+$degraded,}$1"
}
. "$DNS_CLOSE_FUNCTIONS"
event_close recovered tick-complete
EOF
chmod +x "$WORK/dns-worker/close-event.sh"
wait_for_file() {
    wait_path=$1
    wait_attempt=0
    while [ ! -e "$wait_path" ]; do
        [ "$wait_attempt" -lt 200 ] || {
            echo "FAIL: DNS worker did not create $wait_path"
            return 1
        }
        wait_attempt=$((wait_attempt + 1))
        sleep 0.05
    done
}
finish_dns_worker() {
    finish_dir=$1
    wait_attempt=0
    while [ "$(wc -l < "$finish_dir/probe-dns.ring.tsv")" -lt 2 ]; do
        [ "$wait_attempt" -lt 200 ] || {
            echo "FAIL: DNS worker did not record both ring rows"
            kill "$(cat "$finish_dir/watch.pid")" 2>/dev/null || :
            wait "$dns_harness_pid" 2>/dev/null || :
            return 1
        }
        wait_attempt=$((wait_attempt + 1))
        sleep 0.05
    done
    kill "$(cat "$finish_dir/watch.pid")"
    wait "$dns_harness_pid" || {
        echo "FAIL: DNS worker did not stop after TERM"
        return 1
    }
    dns_harness_pid=""
    dns_scenario_dir=""
}
close_dns_event() {
    close_dir=$1
    DNS_CLOSE_FUNCTIONS="$WORK/dns-worker/close-functions.sh" \
        sh "$WORK/dns-worker/close-event.sh" "$close_dir" || {
        echo "FAIL: production event_close did not persist the DNS event"
        return 1
    }
}
run_dns_worker() {
    rm -rf "$WORK/dns-worker/$2"
    dns_scenario=$2
    dns_scenario_dir="$WORK/dns-worker/$dns_scenario"
    mkdir -p "$dns_scenario_dir/spool"
    printf 'id=dns-race\nstarted_mono=1.000\n' \
        > "$dns_scenario_dir/spool/event.meta"
    : > "$dns_scenario_dir/spool/probe-dns.tsv"
    : > "$dns_scenario_dir/probe-dns.ring.tsv"
    TEST_DNS_PAIR=$1
    export TEST_DNS_PAIR
    env DEVMON_DNS_TEST_ONCE=1 DEVMON_WATCH_DIR="$dns_scenario_dir" \
        DEVMON_UCI_CMD="$WORK/bin/uci" DEVMON_NSLOOKUP_CMD="$WORK/bin/nslookup" \
        DEVMON_WATCH_SWEEP=0 TEST_DNS_MODE=barrier TEST_DNS_TIMEOUT=15 \
        TEST_DNS_BARRIER_DIR="$dns_scenario_dir" \
        TEST_EVIDENCE="$dns_scenario_dir/evidence" \
        sh "$ROOT/../ipk/data/usr/bin/devmon-watch.sh" &
    dns_harness_pid=$!
    wait_for_file "$dns_scenario_dir/upstream.entered"
}
run_dns_worker same dns-closed
[ "$(awk -F '\t' '$4 == "dns-local" { count++ } END { print count+0 }' \
    "$WORK/dns-worker/dns-closed/spool/probe-dns.tsv")" = 1 ] || {
    echo "FAIL: completed local DNS result was not spooled before upstream completion"
    exit 1
}
awk -F '\t' '$4 == "dns-local" && $10 == "unknown" { found=1 } END { exit !found }' \
    "$WORK/dns-worker/dns-closed/spool/probe-dns.tsv" || {
    echo "FAIL: pending local DNS comparison was reported as a conclusion"
    exit 1
}
close_dns_event "$WORK/dns-worker/dns-closed"
: > "$WORK/dns-worker/dns-closed/release-upstream"
finish_dns_worker "$WORK/dns-worker/dns-closed"
[ "$(wc -l < "$WORK/dns-worker/dns-closed/overflow/dns-race/probe-dns.tsv")" = 1 ] || {
    echo "FAIL: late DNS result rewrote the persisted closed event"
    exit 1
}
awk -F '\t' '$4 == "dns-local" && $10 == "unknown" { found=1 } END { exit !found }' \
    "$WORK/dns-worker/dns-closed/overflow/dns-race/probe-dns.tsv" || {
    echo "FAIL: local DNS result was not retained in the closed event"
    exit 1
}
awk -F '\t' '$4 == "dns-upstream" { found=1 } END { exit found }' \
    "$WORK/dns-worker/dns-closed/overflow/dns-race/probe-dns.tsv" || {
    echo "FAIL: late upstream result appeared in the persisted closed event"
    exit 1
}
awk -F '\t' '$4 == "dns-upstream" && $10 == "same" { found=1 } END { exit !found }' \
    "$WORK/dns-worker/dns-closed/probe-dns.ring.tsv" || {
    echo "FAIL: late upstream DNS result was not retained in the ring"
    exit 1
}
echo 'DNS local result survives event closure during upstream lookup PASS'

for dns_pair in same different unknown; do
    run_dns_worker "$dns_pair" "dns-pair-$dns_pair"
    : > "$WORK/dns-worker/dns-pair-$dns_pair/release-upstream"
    finish_dns_worker "$WORK/dns-worker/dns-pair-$dns_pair"
    expected_match=$dns_pair
    [ "$dns_pair" != same ] || expected_match=same
    awk -F '\t' -v expected="$expected_match" '
        $4 == "dns-local" && $10 == "unknown" { local_unknown=1 }
        $4 == "dns-upstream" && $10 == expected { upstream_match=1 }
        END { exit !(local_unknown && upstream_match) }
    ' "$WORK/dns-worker/dns-pair-$dns_pair/spool/probe-dns.tsv" || {
        echo "FAIL: DNS pair contract mismatch for $dns_pair"
        exit 1
    }
done
echo 'DNS paired answer comparison remains unknown until upstream completes PASS'

run_probe malformed
grep -q '"ok":0,"total":2' "$WORK/watch/ip.result"
run_probe login
grep -q '"ok":2,"total":2' "$WORK/watch/ip.result"
grep -q '"login_redirects":2' "$WORK/watch/ip.result"
grep -q '"login_redirects":2' "$WORK/watch/http.result"
grep -q '"codes":"302.0,302.0"' "$WORK/watch/http.result"
grep -Eq 'synthetic_index|synthetic_mac|userIndex|index.jsp' "$WORK/watch/"*.result && exit 1
[ "$(wc -l < "$TEST_CURL_LOG")" -eq 4 ]
grep -E '(^| )(-L|--location)( |$)' "$TEST_CURL_LOG" && exit 1
run_probe temporary-login
grep -q '"login_redirects":2' "$WORK/watch/http.result"
run_probe crlf-login
grep -q '"login_redirects":2' "$WORK/watch/http.result"
grep -q '"login_redirects":2' "$WORK/watch/ip.result" || {
    echo "FAIL: CRLF IP login redirect was not counted"
    cat "$WORK/watch/ip.result"
    cat "$TEST_CURL_LOG"
    exit 1
}
run_probe port-login
grep -q '"login_redirects":2' "$WORK/watch/http.result"
for redirect_mode in foreign-login ordinary-redirect failed-login success-redirect query-login relative-login; do
    run_probe "$redirect_mode"
    grep -q '"login_redirects":0' "$WORK/watch/http.result"
    grep -q '"login_redirects":0' "$WORK/watch/ip.result"
done
export TEST_IP_TARGETS_OVERRIDE='http://192.0.2.1/'
run_probe relative-login
grep -q '"login_redirects":1' "$WORK/watch/ip.result"
grep -q '"login_redirects":0' "$WORK/watch/http.result"
unset TEST_IP_TARGETS_OVERRIDE
TEST_IP_TARGETS='http://domain.test/ https://203.0.113.1/'
run_probe both
grep -q '"ok":0,"total":0' "$WORK/watch/ip.result"
[ "$(wc -l < "$TEST_CURL_LOG")" -eq 2 ]

unset TEST_IP_TARGETS
run_probe policy-403
grep -q '"ok":0,"total":2' "$WORK/watch/http.result"
grep -q '"policy_restrictions":2' "$WORK/watch/http.result"
grep -q '"ok":0,"total":2' "$WORK/watch/ip.result" || {
    echo "FAIL: IP policy response was not counted as a restriction"
    cat "$WORK/watch/ip.result"
    cat "$TEST_CURL_LOG"
    exit 1
}
grep -q '"policy_restrictions":2' "$WORK/watch/ip.result" || {
    echo "FAIL: IP policy restriction count mismatch"
    cat "$WORK/watch/ip.result"
    cat "$TEST_CURL_LOG"
    exit 1
}
grep -Eq '禁止共享网络|您的网络连接已被限制|根据安全策略' "$WORK/watch/"*.result && exit 1
[ -z "$(find "$WORK/watch" -name 'http.body.*')" ]

run_probe policy-200
grep -q '"ok":0,"total":2' "$WORK/watch/http.result"
grep -q '"policy_restrictions":2' "$WORK/watch/http.result"
grep -q '"ok":0,"total":2' "$WORK/watch/ip.result"
grep -q '"policy_restrictions":2' "$WORK/watch/ip.result"

run_probe generic-403
grep -q '"ok":0,"total":2' "$WORK/watch/http.result"
grep -q '"policy_restrictions":0' "$WORK/watch/http.result"
grep -q '"ok":2,"total":2' "$WORK/watch/ip.result"
grep -q '"policy_restrictions":0' "$WORK/watch/ip.result"

for proxy_mode in proxy-ban-200 proxy-ban-403; do
    run_probe "$proxy_mode"
    for result in "$WORK/watch/http.result" "$WORK/watch/ip.result"; do
        grep -q '"ok":0,"total":2' "$result"
        grep -q '"policy_restrictions":2' "$result"
        grep -q '"proxy_bans":2' "$result"
        grep -q '"login_redirects":0' "$result"
    done
    grep -Eq '代理上网行为|已被禁止上网|释放时间|2030-01-01' "$WORK/watch/"*.result && exit 1
    [ -z "$(find "$WORK/watch" -name 'http.body.*')" ]
done
for proxy_mode in proxy-warning script-template-ban proxy-ban-timeout; do
    run_probe "$proxy_mode"
    for result in "$WORK/watch/http.result" "$WORK/watch/ip.result"; do
        grep -q '"policy_restrictions":0' "$result"
        grep -q '"proxy_bans":0' "$result"
    done
done
run_probe policy-200
grep -q '"policy_restrictions":2' "$WORK/watch/http.result"
grep -q '"proxy_bans":0' "$WORK/watch/http.result"
grep -q '"proxy_bans":0' "$WORK/watch/ip.result"

# In a normal state the expensive literal-IP HTTP cross-check runs every 30s,
# while the domain HTTP path continues at its configured interval. The old
# worker re-opened both blackholed IP sockets every round and kept curl in
# D-state for most of the MIPS target's wall clock without improving 5s ICMP
# detection. During suspect/outage/recovering, the fast branch bypasses the
# cadence so the independent TCP evidence catches up immediately.
sed -n '/^ip_probe_due()/,/^}/p' \
    "$ROOT/../ipk/data/usr/bin/devmon-watch.sh" > "$WORK/ip-probe-due.sh"
. "$WORK/ip-probe-due.sh"
ip_probe_due 100 200 0 && { echo "FAIL: early normal IP probe"; exit 1; }
ip_probe_due 200 200 0 || { echo "FAIL: due normal IP probe was skipped"; exit 1; }
ip_probe_due 100 200 1 || { echo "FAIL: fast IP probe was skipped"; exit 1; }
grep -Eq '"state":"(suspect|outage|recovering)"' \
    "$ROOT/../ipk/data/usr/bin/devmon-watch.sh" \
    || { echo "FAIL: unstable-state status matcher missing"; exit 1; }
echo "IP HTTP worker tests PASSED"

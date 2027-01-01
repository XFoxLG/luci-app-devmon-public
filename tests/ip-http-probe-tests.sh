#!/bin/sh
# Exercise HTTP and DNS workers without network requests or a daemon.
set -eu
ROOT="$(cd "$(dirname "$0")" && pwd)"
WORK="$(mktemp -d)"
BUSYBOX_BIN=${DEVMON_TEST_BUSYBOX:-}
if [ -z "$BUSYBOX_BIN" ]; then
    BUSYBOX_BIN=$(command -v busybox 2>/dev/null || true)
fi
[ -z "$BUSYBOX_BIN" ] || [ -x "$BUSYBOX_BIN" ] || {
    echo "FAIL: DEVMON_TEST_BUSYBOX is not executable: $BUSYBOX_BIN" >&2
    exit 1
}
run_test_ash() {
    if [ -n "$BUSYBOX_BIN" ]; then
        "$BUSYBOX_BIN" ash "$@"
    else
        sh "$@"
    fi
}
run_test_ash_direct() {
    if [ -n "$BUSYBOX_BIN" ]; then
        exec "$BUSYBOX_BIN" ash "$@"
    fi
    exec sh "$@"
}
dns_worker_cleanup() {
    [ -z "${DEVMON_CAPTURE_RELEASE:-}" ] \
        || : > "$DEVMON_CAPTURE_RELEASE" 2>/dev/null || :
    if [ -n "${capture_crash_helper_pid:-}" ]; then
        wait "$capture_crash_helper_pid" 2>/dev/null || :
        capture_crash_helper_pid=""
    fi
    if [ -n "${capture_tcpdump_pid:-}" ]; then
        while [ -n "${DEVMON_CAPTURE_FINISHED:-}" ] \
            && [ ! -e "$DEVMON_CAPTURE_FINISHED" ] \
            && kill -0 "$capture_tcpdump_pid" 2>/dev/null; do
            sleep 0.05
        done
        capture_tcpdump_pid=""
    fi
    if [ -n "${capture_cleanup_watcher_pid:-}" ]; then
        kill -TERM "$capture_cleanup_watcher_pid" 2>/dev/null || :
        wait "$capture_cleanup_watcher_pid" 2>/dev/null || :
        capture_cleanup_watcher_pid=""
    fi
    [ -n "${dns_scenario_dir:-}" ] || return 0
    : > "$dns_scenario_dir/release-local" 2>/dev/null || :
    : > "$dns_scenario_dir/release-upstream" 2>/dev/null || :
    if [ -n "${dns_harness_pid:-}" ]; then
        kill -TERM "$dns_harness_pid" 2>/dev/null || :
        wait "$dns_harness_pid" 2>/dev/null || :
    fi
}
trap 'dns_worker_cleanup; rm -rf "$WORK"' EXIT
mkdir -p "$WORK/bin" "$WORK/watch"
command -v flock >/dev/null 2>&1 || {
    echo "FAIL: flock is required to exercise probe/event serialization" >&2
    exit 1
}
cat > "$WORK/bin/uci" <<'EOF'
#!/bin/sh
case "$3" in
    devmon.main.ip_target) printf '%s\n' "$TEST_IP_TARGETS" ;;
    devmon.main.http_target) printf '%s\n' "${TEST_HTTP_TARGETS:-http://domain.test/a http://domain.test/b}" ;;
    devmon.main.dns_host) printf '%s\n' "${TEST_DNS_HOST:-probe.test}" ;;
    devmon.main.dns_server) printf '%s\n' "${TEST_DNS_SERVER:-192.0.2.53}" ;;
    devmon.main.dns_timeout) printf '%s\n' "${TEST_DNS_TIMEOUT:-1}" ;;
    devmon.main.probe_interval) printf '%s\n' "${TEST_PROBE_INTERVAL:-5}" ;;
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
    local-barrier:127.0.0.1)
        printf '%s\n' entered > "$TEST_DNS_BARRIER_DIR/local.entered"
        printf '%s\n' "$$" > "$TEST_DNS_BARRIER_DIR/local.pid"
        while [ ! -e "$TEST_DNS_BARRIER_DIR/release-local" ]; do sleep 0.05; done
        printf 'Name: %s\nAddress: 192.0.2.10\n' "$1"
        exit 0 ;;
    local-barrier:192.0.2.53)
        printf '%s\n' entered > "$TEST_DNS_BARRIER_DIR/upstream.entered"
        while [ ! -e "$TEST_DNS_BARRIER_DIR/release-upstream" ]; do sleep 0.05; done
        printf 'Name: %s\nAddress: 192.0.2.10\n' "$1"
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
CC_BIN=${CC:-cc}
if [ "$(uname -s)" = Linux ] && command -v "$CC_BIN" >/dev/null 2>&1; then
    "$CC_BIN" -std=c99 -O2 -Wall -Wextra -Werror \
        -o "$WORK/bin/runtime-timeout" "$ROOT/../native/devmon-runtime.c"
    echo 'DNS and capture integration tests using the native runtime supervisor'
else
    cat > "$WORK/bin/runtime-timeout" <<'EOF'
#!/bin/sh
[ "${1:-}" = run-timeout ] || exit 64
shift
timeout_ms=$1
shift
case "$timeout_ms" in ''|*[!0-9]*|0) exit 64 ;; esac
exec "$@"
EOF
    chmod +x "$WORK/bin/runtime-timeout"
    echo 'DNS and capture integration tests using the portable runtime stub'
fi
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
    -e '/^probe_generation_start()/,/^}/p' \
    -e '/^probe_dns_marker_sequence()/,/^}/p' \
    -e '/^probe_dns_worker_running()/,/^}/p' \
    -e '/^probe_dns_inherit_pending()/,/^}/p' \
    -e '/^probe_dns_request_stop()/,/^}/p' \
    -e '/^capture_work_cleanup()/,/^}/p' \
    -e '/^probe_trim_file()/,/^}/p' \
    -e '/^event_final_bytes()/,/^}/p' \
    -e '/^event_close()/,/^}/p' \
    -e '/^recover_unclosed_event()/,/^}/p' \
    -e '/^finish_watch_workers()/,/^}/p' \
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
dns_timeout=15
wan_capture_pid=""
CAP_LUA=0
event_max_count=48
degraded=""
DEVMON_WATCH_GENERATION=$(cat "$WDIR/watch.generation" 2>/dev/null)
export DEVMON_WATCH_GENERATION
degr_add() {
    degraded="${degraded:+$degraded,}$1"
}
. "$DNS_CLOSE_FUNCTIONS"
if [ "${DNS_CLOSE_RECOVER:-0}" = "1" ]; then
    probe_generation_start || exit 1
    capture_work_cleanup || exit 1
    recover_unclosed_event
else
    : > "$WDIR/close.started"
    event_close recovered tick-complete
    close_rc=$?
    : > "$WDIR/close.done"
    exit "$close_rc"
fi
EOF
chmod +x "$WORK/dns-worker/close-event.sh"
cat > "$WORK/dns-worker/dns-supervisor.sh" <<'EOF'
#!/bin/sh
set -eu
WDIR=$1
WATCH_SCRIPT=$2
SPOOL="$WDIR/spool"
OVERFLOW="$WDIR/overflow"
EVDIR="$WDIR/evidence"
MARKS="$WDIR/marks"
mkdir -p "$OVERFLOW" "$EVDIR" "$MARKS"
active_event=dns-race
event_marks=""
event_layers=outage
dns_timeout=15
http_worker_pid=""
wan_capture_pid=""
CAP_LUA=0
event_max_count=48
degraded=""
watch_stopping=0
degr_add() {
    degraded="${degraded:+$degraded,}$1"
}
. "$DNS_CLOSE_FUNCTIONS"
if [ -n "${DEVMON_TEST_BUSYBOX:-}" ]; then
    DEVMON_DNS_TEST_ONCE=1 DEVMON_WATCH_DIR="$WDIR" \
        "$DEVMON_TEST_BUSYBOX" ash "$WATCH_SCRIPT" &
else
    DEVMON_DNS_TEST_ONCE=1 DEVMON_WATCH_DIR="$WDIR" \
        sh "$WATCH_SCRIPT" &
fi
dns_worker_pid=$!
printf '%s\n' "$dns_worker_pid" > "$WDIR/dns-worker.pid"
wait_attempt=0
while [ ! -s "$WDIR/probe-dns.pending" ]; do
    [ "$wait_attempt" -lt 200 ] || exit 1
    wait_attempt=$((wait_attempt + 1))
    sleep 0.05
done
DEVMON_WATCH_GENERATION=$(cat "$WDIR/watch.generation")
export DEVMON_WATCH_GENERATION
on_term() {
    trap - TERM INT HUP
    watch_stopping=1
    finish_watch_workers || exit 1
    event_close interrupted tick-complete || exit 1
    : > "$WDIR/close.done"
    exit 0
}
trap 'on_term' TERM INT HUP
: > "$WDIR/supervised.ready"
while :; do sleep 0.05; done
EOF
chmod +x "$WORK/dns-worker/dns-supervisor.sh"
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
        run_test_ash "$WORK/dns-worker/close-event.sh" "$close_dir" || {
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
    DEVMON_DNS_TEST_ONCE=1 DEVMON_WATCH_DIR="$dns_scenario_dir" \
        DEVMON_UCI_CMD="$WORK/bin/uci" DEVMON_NSLOOKUP_CMD="$WORK/bin/nslookup" \
        DEVMON_RUNTIME_CMD="$WORK/bin/runtime-timeout" \
        DEVMON_WATCH_SWEEP=0 TEST_DNS_MODE="${3:-barrier}" TEST_DNS_TIMEOUT=15 \
        TEST_DNS_BARRIER_DIR="$dns_scenario_dir" \
        TEST_EVIDENCE="$dns_scenario_dir/evidence" \
        run_test_ash "$ROOT/../ipk/data/usr/bin/devmon-watch.sh" &
    dns_harness_pid=$!
    wait_attempt=0
    while [ ! -s "$dns_scenario_dir/watch.pid" ]; do
        [ "$wait_attempt" -lt 200 ] || {
            echo "FAIL: production DNS watcher PID was not published under the test shell"
            return 1
        }
        wait_attempt=$((wait_attempt + 1))
        sleep 0.05
    done
    DNS_TEST_MAIN_PID=$(cat "$dns_scenario_dir/watch.pid")
    kill -0 "$DNS_TEST_MAIN_PID" 2>/dev/null || {
        echo "FAIL: production DNS watcher PID is not running"
        return 1
    }
    case "${3:-barrier}" in
        local-barrier) wait_for_file "$dns_scenario_dir/local.entered" ;;
        barrier) wait_for_file "$dns_scenario_dir/upstream.entered" ;;
        *) wait_for_file "$dns_scenario_dir/dns.result" ;;
    esac
}
start_supervised_dns_worker() {
    supervisor_dir=$1
    dns_scenario_dir=$supervisor_dir
    TEST_DNS_PAIR=same \
    TEST_DNS_MODE=local-barrier \
    TEST_DNS_TIMEOUT=15 \
    TEST_DNS_BARRIER_DIR="$supervisor_dir" \
    TEST_DNS_LOG="$supervisor_dir/dns.log" \
    TEST_EVIDENCE="$supervisor_dir/evidence" \
    DEVMON_UCI_CMD="$WORK/bin/uci" \
    DEVMON_NSLOOKUP_CMD="$WORK/bin/nslookup" \
    DEVMON_RUNTIME_CMD="$WORK/bin/runtime-timeout" \
    DEVMON_WATCH_SWEEP=0 \
    DEVMON_TEST_BUSYBOX="$BUSYBOX_BIN" \
    DNS_CLOSE_FUNCTIONS="$WORK/dns-worker/close-functions.sh" \
        run_test_ash_direct "$WORK/dns-worker/dns-supervisor.sh" "$supervisor_dir" \
            "$ROOT/../ipk/data/usr/bin/devmon-watch.sh" &
    dns_harness_pid=$!
    wait_for_file "$supervisor_dir/supervised.ready"
}

cat > "$WORK/dns-worker/dns-lease-tests.sh" <<'EOF'
#!/bin/sh
set -eu
fixture_dir=$1
mode=$2
if [ "$mode" = stale-pid-sentinel ] && [ "${DEVMON_TEST_TRACE:-0}" = 1 ]; then
    set -x
fi
WDIR="$fixture_dir/wdir"
SPOOL="$WDIR/spool"
DEVMON_WATCH_GENERATION=watch.generation.current123
export DEVMON_WATCH_GENERATION
mkdir -p "$WDIR" "$SPOOL"
printf '%s\n' "$DEVMON_WATCH_GENERATION" > "$WDIR/watch.generation"
. "$DNS_CLOSE_FUNCTIONS"
wait_for_file() {
    wait_path=$1
    wait_attempt=0
    while [ ! -e "$wait_path" ]; do
        [ "$wait_attempt" -lt 200 ] || return 1
        wait_attempt=$((wait_attempt + 1))
        sleep 0.05
    done
}
case "$mode" in
    stale-generation)
        printf '%s\n' 'watch.generation.previous9:7' > "$WDIR/probe-dns.pending"
        probe_dns_inherit_pending
        [ ! -e "$WDIR/probe-dns.pending" ]
        [ ! -e "$SPOOL/probe-dns.pending" ]
        ;;
    unrelated-live-pid)
        printf '%s\n' "$DEVMON_WATCH_GENERATION:6" > "$WDIR/probe-dns.pending"
        sleep 30 &
        unrelated_pid=$!
        dns_worker_pid=$unrelated_pid
        probe_dns_inherit_pending
        [ ! -e "$WDIR/probe-dns.pending" ]
        [ ! -e "$SPOOL/probe-dns.pending" ]
        kill -0 "$unrelated_pid" 2>/dev/null
        kill "$unrelated_pid" 2>/dev/null || :
        wait "$unrelated_pid" 2>/dev/null || :
        ;;
    live-lease)
        printf '%s\n' "$DEVMON_WATCH_GENERATION:8" > "$WDIR/probe-dns.pending"
        (
            exec 7>>"$WDIR/probe-dns.worker.lock"
            flock -x 7
            : > "$fixture_dir/lease.ready"
            while [ ! -e "$fixture_dir/release-lease" ]; do sleep 0.05 7>&-; done
        ) &
        lease_owner_pid=$!
        wait_for_file "$fixture_dir/lease.ready"
        probe_dns_inherit_pending
        [ "$(cat "$SPOOL/probe-dns.pending")" = "$DEVMON_WATCH_GENERATION:8" ]
        : > "$fixture_dir/release-lease"
        wait "$lease_owner_pid"
        ;;
    automatic-reap)
        printf '%s\n' "$DEVMON_WATCH_GENERATION:9" > "$WDIR/probe-dns.pending"
        (
            exec 7>>"$WDIR/probe-dns.worker.lock"
            flock -x 7
            : > "$fixture_dir/lease.ready"
            sleep 0.1 7>&-
        ) &
        lease_owner_pid=$!
        wait_for_file "$fixture_dir/lease.ready"
        sleep 0.2
        probe_dns_inherit_pending
        [ ! -e "$WDIR/probe-dns.pending" ]
        [ ! -e "$SPOOL/probe-dns.pending" ]
        wait "$lease_owner_pid"
        ;;
    stale-pid-sentinel)
        ( sleep 0.2; : > "$fixture_dir/sentinel-survived" ) &
        dns_worker_pid=$!
        http_worker_pid=""
        wan_capture_pid=""
        finish_watch_workers
        [ -e "$fixture_dir/sentinel-survived" ]
        [ -z "$dns_worker_pid" ]
        ;;
    graceful-stop)
        (
            exec 7>>"$WDIR/probe-dns.worker.lock"
            flock -x 7
            : > "$fixture_dir/lease.ready"
            while [ "$(cat "$WDIR/probe-dns.stop" 2>/dev/null)" != "$DEVMON_WATCH_GENERATION" ]; do
                sleep 0.05 7>&-
            done
        ) &
        dns_worker_pid=$!
        http_worker_pid=""
        wan_capture_pid=""
        wait_for_file "$fixture_dir/lease.ready"
        finish_watch_workers
        [ -z "$dns_worker_pid" ]
        [ ! -e "$WDIR/probe-dns.stop" ]
        ;;
esac
EOF
chmod +x "$WORK/dns-worker/dns-lease-tests.sh"
cat > "$WORK/dns-worker/dns-lease-check.sh" <<'EOF'
#!/bin/sh
set -u
WDIR=$1
. "$DNS_CLOSE_FUNCTIONS"
probe_dns_worker_running
EOF
chmod +x "$WORK/dns-worker/dns-lease-check.sh"
if [ "${DEVMON_TEST_TRACE:-0}" = 1 ]; then
    set -x
fi
for dns_lease_mode in stale-generation unrelated-live-pid live-lease automatic-reap stale-pid-sentinel graceful-stop; do
    DNS_CLOSE_FUNCTIONS="$WORK/dns-worker/close-functions.sh" \
        run_test_ash "$WORK/dns-worker/dns-lease-tests.sh" \
        "$WORK/dns-worker/dns-$dns_lease_mode" "$dns_lease_mode"
done
echo 'DNS generation, reaping, stale-PID isolation, and graceful stop PASS'

run_dns_worker same dns-result-json answers-same
python3 - "$WORK/dns-worker/dns-result-json/dns.result" <<'PYEOF'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as result_file:
    result = json.load(result_file)
assert result["local_state_rc"] == 0
assert result["upstream_state_rc"] == 0
assert isinstance(result["mono"], (int, float)) and result["mono"] > 0
assert result["seq"] == 1
PYEOF
finish_dns_worker "$WORK/dns-worker/dns-result-json"
echo 'DNS worker publishes parseable JSON with a monotonic timestamp PASS'

run_dns_worker same dns-local-close-second local-barrier
dns_local_close_pid=$(cat "$WORK/dns-worker/dns-local-close-second/watch.pid")
dns_wait_started=$(date +%s)
DNS_CLOSE_FUNCTIONS="$WORK/dns-worker/close-functions.sh" \
    run_test_ash "$WORK/dns-worker/close-event.sh" "$WORK/dns-worker/dns-local-close-second" &
dns_close_pid=$!
wait_for_file "$WORK/dns-worker/dns-local-close-second/close.started"
close_wait_attempt=0
while [ ! -e "$WORK/dns-worker/dns-local-close-second/close.done" ] \
    && kill -0 "$dns_local_close_pid" 2>/dev/null \
    && [ "$close_wait_attempt" -lt 200 ]; do
    close_wait_attempt=$((close_wait_attempt + 1))
    sleep 0.05
done
[ ! -e "$WORK/dns-worker/dns-local-close-second/close.done" ] \
    && kill -0 "$dns_local_close_pid" 2>/dev/null || {
    echo "FAIL: DNS close fixture did not observe a live production worker"
    exit 1
}
dns_wait_elapsed=$(( $(date +%s) - dns_wait_started ))
[ "$dns_wait_elapsed" -ge 1 ] || {
    echo "FAIL: normal event close did not wait for the pending DNS observation"
    exit 1
}
: > "$WORK/dns-worker/dns-local-close-second/release-local"
wait "$dns_close_pid" || {
    echo "FAIL: production event close did not finish after the DNS row was committed"
    exit 1
}
dns_close_pid=""
wait_for_file "$WORK/dns-worker/dns-local-close-second/upstream.entered"
[ "$(awk -F '\t' '$4 == "dns-local" { count++ } END { print count+0 }' \
    "$WORK/dns-worker/dns-local-close-second/overflow/dns-race/probe-dns.tsv")" = 1 ] || {
    echo "FAIL: closed event did not retain exactly one local DNS observation"
    exit 1
}
grep -q '^end_state=recovered$' \
    "$WORK/dns-worker/dns-local-close-second/overflow/dns-race/event.meta" || {
    echo "FAIL: event close did not persist its completed end state"
    exit 1
}
: > "$WORK/dns-worker/dns-local-close-second/release-upstream"
finish_dns_worker "$WORK/dns-worker/dns-local-close-second"
echo 'event close waits for and persists the local DNS observation PASS'

dns_term_dir="$WORK/dns-worker/dns-local-term"
mkdir -p "$dns_term_dir/spool"
printf 'id=dns-race\nstarted_mono=1.000\n' > "$dns_term_dir/spool/event.meta"
: > "$dns_term_dir/spool/probe-dns.tsv"
start_supervised_dns_worker "$dns_term_dir"
wait_for_file "$dns_term_dir/local.entered"
kill -TERM "$dns_harness_pid"
wait_for_file "$dns_term_dir/probe-dns.stop"
: > "$dns_term_dir/release-local"
wait "$dns_harness_pid" || {
    echo "FAIL: supervised TERM shutdown did not finish cleanly"
    exit 1
}
dns_harness_pid=""
[ "$(awk -F '\t' '$4 == "dns-local" { count++ } END { print count+0 }' \
    "$dns_term_dir/overflow/dns-race/probe-dns.tsv")" = 1 ] || {
    echo "FAIL: supervised TERM event close lost the completed local DNS observation"
    exit 1
}
grep -q '^end_state=interrupted$' "$dns_term_dir/overflow/dns-race/event.meta" || {
    echo "FAIL: supervised TERM DNS event did not record an interrupted close state"
    exit 1
}
dns_scenario_dir=""
echo 'BusyBox ash parent TERM shutdown preserves the production DNS worker row PASS'

run_dns_worker same dns-local-kill local-barrier
wait_for_file "$WORK/dns-worker/dns-local-kill/local.entered"
wait_for_file "$WORK/dns-worker/dns-local-kill/spool/probe-dns.pending"
dns_killed_pid=$(cat "$WORK/dns-worker/dns-local-kill/watch.pid")
kill -KILL "$dns_killed_pid"
if wait "$dns_harness_pid"; then
    echo "FAIL: SIGKILL fixture watcher exited successfully"
    exit 1
fi
dns_harness_pid=""
[ -e "$WORK/dns-worker/dns-local-kill/spool/probe-dns.pending" ] || {
    echo "FAIL: SIGKILL did not leave pending DNS evidence for restart"
    exit 1
}
DNS_CLOSE_FUNCTIONS="$WORK/dns-worker/close-functions.sh" \
    DNS_CLOSE_RECOVER=1 \
    run_test_ash "$WORK/dns-worker/close-event.sh" "$WORK/dns-worker/dns-local-kill" || {
    echo "FAIL: production restart recovery did not close the interrupted DNS event"
    exit 1
}
[ -e "$WORK/dns-worker/dns-local-kill/overflow/dns-race/probes.truncated" ] || {
    echo "FAIL: recovered event did not record the interrupted DNS observation"
    exit 1
}
[ ! -e "$WORK/dns-worker/dns-local-kill/overflow/dns-race/probe-dns.pending" ] || {
    echo "FAIL: recovered event retained a stale pending DNS marker"
    exit 1
}
[ ! -e "$WORK/dns-worker/dns-local-kill/probe-dns.pending" ] || {
    echo "FAIL: restart recovery retained the worker DNS marker"
    exit 1
}
grep -q '^end_state=interrupted$' \
    "$WORK/dns-worker/dns-local-kill/overflow/dns-race/event.meta" || {
    echo "FAIL: recovered DNS event did not record an interrupted end state"
    exit 1
}
dns_scenario_dir=""
echo 'SIGKILL pending DNS evidence survives production restart recovery PASS'

dns_orphan_dir="$WORK/dns-worker/dns-orphaned-query"
mkdir -p "$dns_orphan_dir/spool"
printf 'id=dns-race\nstarted_mono=1.000\n' > "$dns_orphan_dir/spool/event.meta"
: > "$dns_orphan_dir/spool/probe-dns.tsv"
start_supervised_dns_worker "$dns_orphan_dir"
wait_for_file "$dns_orphan_dir/local.entered"
dns_orphan_worker_pid=$(cat "$dns_orphan_dir/dns-worker.pid")
dns_orphan_resolver_pid=$(cat "$dns_orphan_dir/local.pid")
kill -KILL "$dns_orphan_worker_pid"
kill -0 "$dns_orphan_resolver_pid" 2>/dev/null || {
    echo "FAIL: resolver child did not survive its DNS worker shell"
    exit 1
}
if DNS_CLOSE_FUNCTIONS="$WORK/dns-worker/close-functions.sh" \
    run_test_ash "$WORK/dns-worker/dns-lease-check.sh" "$dns_orphan_dir"; then
    :
else
    echo "FAIL: resolver child did not retain the DNS worker lease after its shell was killed"
    exit 1
fi
DNS_CLOSE_FUNCTIONS="$WORK/dns-worker/close-functions.sh" \
    DNS_CLOSE_RECOVER=1 \
    run_test_ash "$WORK/dns-worker/close-event.sh" "$dns_orphan_dir" || {
    echo "FAIL: restart recovery waited on an orphaned DNS resolver"
    : > "$dns_orphan_dir/release-local"
    exit 1
}
[ -e "$dns_orphan_dir/overflow/dns-race/probes.truncated" ] \
    && [ ! -e "$dns_orphan_dir/overflow/dns-race/probe-dns.pending" ] \
    && [ ! -e "$dns_orphan_dir/probe-dns.pending" ] || {
    echo "FAIL: restart recovery did not close orphaned DNS evidence as truncated"
    : > "$dns_orphan_dir/release-local"
    exit 1
}
if ! kill -0 "$dns_orphan_resolver_pid" 2>/dev/null; then
    echo "FAIL: recovery killed the orphaned resolver before its barrier was released"
    exit 1
fi
: > "$dns_orphan_dir/release-local"
lease_wait=0
while DNS_CLOSE_FUNCTIONS="$WORK/dns-worker/close-functions.sh" \
    run_test_ash "$WORK/dns-worker/dns-lease-check.sh" "$dns_orphan_dir"; do
    [ "$lease_wait" -lt 200 ] || {
        echo "FAIL: orphaned resolver did not release the DNS lease after completion"
        exit 1
    }
    lease_wait=$((lease_wait + 1))
    sleep 0.05
done
[ "$(awk -F '\t' '$4 == "dns-local" { count++ } END { print count+0 }' \
    "$dns_orphan_dir/overflow/dns-race/probe-dns.tsv")" = 0 ] || {
    echo "FAIL: killed DNS worker published a row after restart recovery"
    exit 1
}
kill -KILL "$dns_harness_pid" 2>/dev/null || :
wait "$dns_harness_pid" 2>/dev/null || :
dns_harness_pid=""
dns_scenario_dir=""
rm -f "$dns_orphan_dir/dns.local.out"
echo 'SIGKILLed DNS worker keeps its lease through resolver exit and recovery PASS'

# A WAN capture helper may outlive a SIGKILLed watcher. Hold the production
# helper at its tcpdump boundary while restart recovery changes the generation
# and moves the old spool, then recreate the reusable spool path as a new event.
capture_scenario_dir="$WORK/dns-worker/dns-capture-kill"
mkdir -p "$capture_scenario_dir/spool/snapshots" \
    "$capture_scenario_dir/capture-work/orphan-stale"
printf 'id=dns-race\nstarted_mono=1.000\n' > "$capture_scenario_dir/spool/event.meta"
: > "$capture_scenario_dir/spool/probe-dns.tsv"
: > "$capture_scenario_dir/capture-work/orphan-stale/lease.lock"
capture_generation=watch.generation.captureold123
printf '%s\n' "$capture_generation" > "$capture_scenario_dir/watch.generation"
mkdir -p "$WORK/dns-worker/capture-tools"
cat > "$WORK/dns-worker/capture-tools/tcpdump" <<'EOF'
#!/bin/sh
: > "$DEVMON_CAPTURE_ENTERED"
while [ ! -e "$DEVMON_CAPTURE_RELEASE" ]; do sleep 0.05; done
printf '1794030000.100000 IP 192.0.2.2 > 203.0.113.250: ICMP echo request, id 9, seq 1, length 16\n'
printf '0 packets dropped by kernel\n' >&2
EOF
chmod +x "$WORK/dns-worker/capture-tools/tcpdump"
printf 'MemAvailable: 8192 kB\n' > "$WORK/dns-worker/capture-tools/meminfo"
export DEVMON_CAPTURE_ENTERED="$capture_scenario_dir/capture.entered"
export DEVMON_CAPTURE_RELEASE="$capture_scenario_dir/capture.release"
export DEVMON_TCPDUMP_CMD="$WORK/dns-worker/capture-tools/tcpdump"
export DEVMON_MEMINFO="$WORK/dns-worker/capture-tools/meminfo"
export DEVMON_RUNTIME_CMD="$WORK/bin/runtime-timeout"
run_test_ash "$ROOT/../ipk/data/usr/bin/devmon-wan-capture.sh" \
    "$capture_scenario_dir/spool/snapshots" eth1 192.0.2.2 \
    '203.0.113.250' 15 "$capture_scenario_dir" "$capture_generation" dns-race &
capture_helper_pid=$!
wait_for_file "$capture_scenario_dir/capture.entered"
DNS_CLOSE_FUNCTIONS="$WORK/dns-worker/close-functions.sh" \
    DNS_CLOSE_RECOVER=1 \
    run_test_ash "$WORK/dns-worker/close-event.sh" "$capture_scenario_dir" || {
    echo "FAIL: restart recovery did not close the event while capture was pending"
    : > "$capture_scenario_dir/capture.release"
    wait "$capture_helper_pid" 2>/dev/null || :
    exit 1
}
capture_next_generation=$(cat "$capture_scenario_dir/watch.generation")
[ "$capture_next_generation" != "$capture_generation" ] || {
    echo "FAIL: restart recovery did not advance the capture generation"
    : > "$capture_scenario_dir/capture.release"
    wait "$capture_helper_pid" 2>/dev/null || :
    exit 1
}
[ -d "$capture_scenario_dir/overflow/dns-race/snapshots" ] || {
    echo "FAIL: restart recovery did not move the old capture spool"
    : > "$capture_scenario_dir/capture.release"
    wait "$capture_helper_pid" 2>/dev/null || :
    exit 1
}
[ ! -e "$capture_scenario_dir/capture-work/orphan-stale" ] && \
    [ -z "$(find "$capture_scenario_dir/overflow/dns-race/snapshots" -type f -print)" ] || {
    echo "FAIL: recovery retained temporary WAN capture files in the event spool"
    : > "$capture_scenario_dir/capture.release"
    wait "$capture_helper_pid" 2>/dev/null || :
    exit 1
}
mkdir -p "$capture_scenario_dir/spool/snapshots"
printf 'id=next-event\nstarted_mono=2.000\n' > "$capture_scenario_dir/spool/event.meta"
: > "$capture_scenario_dir/spool/probe-dns.tsv"
: > "$capture_scenario_dir/capture.release"
wait "$capture_helper_pid" || {
    echo "FAIL: stale capture helper did not finish after restart recovery"
    exit 1
}
[ ! -e "$capture_scenario_dir/overflow/dns-race/snapshots/00-wan-capture.txt" ] \
    && [ ! -e "$capture_scenario_dir/spool/snapshots/00-wan-capture.txt" ] \
    && [ -z "$(find "$capture_scenario_dir/spool/snapshots" -type f -print)" ] || {
    echo "FAIL: stale capture helper published into a recovered or new event spool"
    exit 1
}
[ -z "$(find "$capture_scenario_dir/capture-work" -type f -print)" ] || {
    echo "FAIL: completed capture retained its leased temporary files"
    exit 1
}
unset DEVMON_CAPTURE_ENTERED DEVMON_CAPTURE_RELEASE DEVMON_TCPDUMP_CMD DEVMON_MEMINFO DEVMON_RUNTIME_CMD
echo 'restart recovery fences stale WAN capture publication and reaps temp files PASS'

# If the helper is SIGKILLed, its runtime child and tcpdump can retain the
# capture lease after restart recovery has skipped the busy work dir. The
# production watcher must retry cleanup on later heartbeats after release.
capture_crash_dir="$WORK/dns-worker/dns-capture-helper-kill"
mkdir -p "$capture_crash_dir/spool/snapshots"
printf 'id=dns-race\nstarted_mono=1.000\n' > "$capture_crash_dir/spool/event.meta"
: > "$capture_crash_dir/spool/probe-dns.tsv"
capture_generation=watch.generation.capturedead123
printf '%s\n' "$capture_generation" > "$capture_crash_dir/watch.generation"
cat > "$WORK/dns-worker/capture-tools/tcpdump" <<'EOF'
#!/bin/sh
printf '%s\n' "$$" > "$DEVMON_CAPTURE_TCPDUMP_PIDFILE"
: > "$DEVMON_CAPTURE_ENTERED"
while [ ! -e "$DEVMON_CAPTURE_RELEASE" ]; do sleep 0.05; done
printf '1794030000.100000 IP 192.0.2.2 > 203.0.113.250: ICMP echo request, id 9, seq 1, length 16\n'
printf '0 packets dropped by kernel\n' >&2
: > "$DEVMON_CAPTURE_FINISHED"
EOF
chmod +x "$WORK/dns-worker/capture-tools/tcpdump"
export DEVMON_CAPTURE_ENTERED="$capture_crash_dir/capture.entered"
export DEVMON_CAPTURE_RELEASE="$capture_crash_dir/capture.release"
export DEVMON_CAPTURE_FINISHED="$capture_crash_dir/capture.finished"
export DEVMON_CAPTURE_TCPDUMP_PIDFILE="$capture_crash_dir/capture.tcpdump.pid"
export DEVMON_TCPDUMP_CMD="$WORK/dns-worker/capture-tools/tcpdump"
cat > "$WORK/dns-worker/no-capture.sh" <<'EOF'
#!/bin/sh
exit 0
EOF
export DEVMON_WAN_CAPTURE_SCRIPT="$WORK/dns-worker/no-capture.sh"
export DEVMON_MEMINFO="$WORK/dns-worker/capture-tools/meminfo"
export DEVMON_RUNTIME_CMD="$WORK/bin/runtime-timeout"
capture_script="$ROOT/../ipk/data/usr/bin/devmon-wan-capture.sh"
if [ -n "$BUSYBOX_BIN" ]; then
    "$BUSYBOX_BIN" ash "$capture_script" \
        "$capture_crash_dir/spool/snapshots" eth1 192.0.2.2 \
        '203.0.113.250' 15 "$capture_crash_dir" "$capture_generation" dns-race &
else
    sh "$capture_script" \
        "$capture_crash_dir/spool/snapshots" eth1 192.0.2.2 \
        '203.0.113.250' 15 "$capture_crash_dir" "$capture_generation" dns-race &
fi
capture_crash_helper_pid=$!
wait_for_file "$capture_crash_dir/capture.entered"
capture_tcpdump_pid=$(cat "$capture_crash_dir/capture.tcpdump.pid")
kill -KILL "$capture_crash_helper_pid"
if wait "$capture_crash_helper_pid" 2>/dev/null; then
    capture_crash_helper_pid=""
    echo "FAIL: SIGKILLed capture helper exited successfully"
    exit 1
fi
capture_crash_helper_pid=""
kill -0 "$capture_tcpdump_pid" 2>/dev/null || {
    echo "FAIL: tcpdump stub did not survive the capture helper SIGKILL"
    exit 1
}
cat > "$WORK/dns-worker/run-main-watcher.sh" <<'EOF'
#!/bin/sh
if [ -n "${DEVMON_TEST_BUSYBOX:-}" ]; then
    exec "$DEVMON_TEST_BUSYBOX" ash "$DEVMON_TEST_WATCH_SCRIPT"
fi
exec sh "$DEVMON_TEST_WATCH_SCRIPT"
EOF
chmod +x "$WORK/dns-worker/run-main-watcher.sh"
printf 'MemAvailable: 16384 kB\n' > "$capture_crash_dir/meminfo"
printf '0.10 0.05 0.01 1/100 1234\n' > "$capture_crash_dir/loadavg"
printf 'capture-cleanup-test\n' > "$capture_crash_dir/boot_id"
mkdir -p "$capture_crash_dir/capture-work/zz-startup-failure/lease.lock"
TEST_DNS_MODE=success \
TEST_DNS_PAIR=same \
TEST_DNS_TIMEOUT=1 \
TEST_DNS_LOG="$capture_crash_dir/dns.log" \
TEST_CURL_LOG="$capture_crash_dir/curl.log" \
TEST_IP_MODE=both \
TEST_IP_TARGETS='http://203.0.113.250/' \
TEST_HTTP_TARGETS='http://domain.test/a' \
TEST_EVIDENCE="$capture_crash_dir/evidence" \
TEST_PROBE_INTERVAL=1 \
DEVMON_TEST_BUSYBOX="$BUSYBOX_BIN" \
DEVMON_TEST_WATCH_SCRIPT="$ROOT/../ipk/data/usr/bin/devmon-watch.sh" \
DEVMON_SERVICE_LOCK="$capture_crash_dir/service.lock" \
DEVMON_WATCH_DIR="$capture_crash_dir" \
DEVMON_CONNTRACK=/dev/null \
DEVMON_CONNTRACK_STAT=/dev/null \
DEVMON_CT_COUNT_FILE=/dev/null \
DEVMON_CT_MAX_FILE=/dev/null \
DEVMON_MEMINFO="$capture_crash_dir/meminfo" \
DEVMON_LOADAVG="$capture_crash_dir/loadavg" \
DEVMON_NETDEV=/dev/null \
DEVMON_ARP=/dev/null \
DEVMON_SOFTNET=/dev/null \
DEVMON_NFQUEUE=/dev/null \
DEVMON_BOOT_FILE="$capture_crash_dir/boot_id" \
DEVMON_BRIDGE_CMD="$WORK/bin/no-bridge" \
DEVMON_BRCTL_CMD="$WORK/bin/no-brctl" \
DEVMON_IW_CMD="$WORK/bin/no-iw" \
DEVMON_IWCONFIG_CMD="$WORK/bin/no-iwconfig" \
DEVMON_WIRELESS_ROOT="$WORK/no-wireless" \
DEVMON_IP_CMD="$WORK/bin/no-ip" \
DEVMON_UBUS_CMD="$WORK/bin/no-ubus" \
DEVMON_JSONFILTER_CMD="$WORK/bin/no-jsonfilter" \
DEVMON_PING_CMD="$WORK/bin/no-ping" \
DEVMON_NSLOOKUP_CMD="$WORK/bin/nslookup" \
DEVMON_CURL_CMD="$WORK/bin/curl" \
DEVMON_RUNTIME_CMD="$WORK/bin/runtime-timeout" \
DEVMON_LOGREAD_CMD="$WORK/bin/no-logread" \
DEVMON_IPTABLES_SAVE_CMD="$WORK/bin/no-iptables-save" \
DEVMON_LSMOD_CMD="$WORK/bin/no-lsmod" \
DEVMON_HNAT_PATH="$WORK/no-hnat" \
DEVMON_LUA_BIN="$WORK/bin/no-lua" \
DEVMON_LUA_SCRIPT="$ROOT/../ipk/data/usr/lib/lua/devmon/diagnostics.lua" \
DEVMON_WAN_CAPTURE_SCRIPT="$WORK/dns-worker/no-capture.sh" \
DEVMON_ACTIVITY_HISTORY_PATH="$capture_crash_dir/activity.tsv" \
DEVMON_ACTIVITY_DEVICE_HISTORY_PATH="$capture_crash_dir/activity-devices.tsv" \
DEVMON_ACTIVITY_DEVICE_PREVIOUS_PATH="$capture_crash_dir/activity-devices.previous.tsv" \
DEVMON_ACTIVITY_LEASE_PATH="$capture_crash_dir/activity-leases.tsv" \
DEVMON_ACTIVITY_WIFI_HISTORY_PATH="$capture_crash_dir/activity-wifi.tsv" \
DEVMON_FAST_RTT_ERROR="$capture_crash_dir/fast-rtt-error.tsv" \
DEVMON_WATCH_SWEEP=0 \
PATH="$WORK/bin:$PATH" \
    "$WORK/dns-worker/run-main-watcher.sh" \
    > "$capture_crash_dir/watcher.stdout" 2> "$capture_crash_dir/watcher.stderr" &
capture_cleanup_watcher_pid=$!
wait_for_file "$capture_crash_dir/status.json"
grep -q 'continuing startup; inactive WAN capture cleanup will be retried' \
    "$capture_crash_dir/watcher.stderr" || {
    echo "FAIL: startup capture cleanup failure was not reported"
    cat "$capture_crash_dir/watcher.stderr"
    exit 1
}
grep -q '^end_state=interrupted$' \
    "$capture_crash_dir/overflow/dns-race/event.meta" || {
    echo "FAIL: startup cleanup failure skipped interrupted-event recovery"
    cat "$capture_crash_dir/watcher.stderr"
    exit 1
}
rmdir "$capture_crash_dir/capture-work/zz-startup-failure/lease.lock" \
    "$capture_crash_dir/capture-work/zz-startup-failure" || {
    echo "FAIL: startup cleanup fixture could not be removed"
    exit 1
}
kill -0 "$capture_cleanup_watcher_pid" 2>/dev/null || {
    echo "FAIL: production watcher exited before the first heartbeat"
    cat "$capture_crash_dir/watcher.stderr"
    exit 1
}
capture_work_dir=$(find "$capture_crash_dir/capture-work" \
    -mindepth 1 -maxdepth 1 -type d -print | head -n 1)
[ -d "$capture_work_dir" ] || {
    echo "FAIL: restart cleanup removed a capture work directory while tcpdump held its lease"
    exit 1
}
: > "$capture_crash_dir/capture.release"
wait_for_file "$capture_crash_dir/capture.finished"
capture_cleanup_wait=0
while [ -d "$capture_work_dir" ]; do
    [ "$capture_cleanup_wait" -lt 400 ] || {
        echo "FAIL: production watcher did not retry capture cleanup after the lease was released"
        cat "$capture_crash_dir/watcher.stderr"
        exit 1
    }
    capture_cleanup_wait=$((capture_cleanup_wait + 1))
    sleep 0.05
done
[ ! -e "$capture_crash_dir/overflow/dns-race/snapshots/00-wan-capture.txt" ] \
    && [ -z "$(find "$capture_crash_dir/spool/snapshots" -type f -print)" ] || {
    echo "FAIL: SIGKILLed capture helper published into the recovered or new event spool"
    exit 1
}
kill -TERM "$capture_cleanup_watcher_pid"
wait "$capture_cleanup_watcher_pid" || {
    capture_cleanup_watcher_pid=""
    echo "FAIL: production watcher did not stop cleanly after capture cleanup"
    cat "$capture_crash_dir/watcher.stderr"
    exit 1
}
capture_cleanup_watcher_pid=""
dns_scenario_dir=""
unset DEVMON_CAPTURE_ENTERED DEVMON_CAPTURE_RELEASE \
    DEVMON_CAPTURE_FINISHED DEVMON_CAPTURE_TCPDUMP_PIDFILE \
    DEVMON_TCPDUMP_CMD DEVMON_WAN_CAPTURE_SCRIPT DEVMON_MEMINFO \
    DEVMON_RUNTIME_CMD DEVMON_TEST_BUSYBOX DEVMON_TEST_WATCH_SCRIPT
echo 'SIGKILLed capture lease cleanup retries after restart recovery PASS'

dns_saved_local_row=$(awk -F '\t' '$4 == "dns-local" && $16 == 1 { print; exit }' \
    "$WORK/dns-worker/dns-local-close-second/overflow/dns-race/probe-dns.tsv")
[ -n "$dns_saved_local_row" ] || {
    echo "FAIL: completed DNS fixture has no local row for restart recovery tests"
    exit 1
}
dns_saved_local_generation=$(printf '%s\n' "$dns_saved_local_row" \
    | awk -F '\t' '$18 ~ /^watch\.generation\./ { print $18; exit }')
case "$dns_saved_local_generation" in
    watch.generation.*) : ;;
    *) echo "FAIL: completed DNS row did not retain its watcher generation"; exit 1 ;;
esac
dns_saved_local_legacy_row=$(printf '%s\n' "$dns_saved_local_row" \
    | awk -F '\t' 'BEGIN { OFS="\t" } { NF=17; print; exit }')

# A crash after the event marker is removed but before the worker marker is
# removed leaves the completed local row plus only the worker marker.
dns_recovery_dir="$WORK/dns-worker/dns-local-marker-after-row"
mkdir -p "$dns_recovery_dir/spool"
printf 'id=dns-race\nstarted_mono=1.000\n' > "$dns_recovery_dir/spool/event.meta"
printf '%s\n' "$dns_saved_local_legacy_row" > "$dns_recovery_dir/spool/probe-dns.tsv"
printf '1\n' > "$dns_recovery_dir/probe-dns.pending"
DNS_CLOSE_FUNCTIONS="$WORK/dns-worker/close-functions.sh" \
    DNS_CLOSE_RECOVER=1 \
    run_test_ash "$WORK/dns-worker/close-event.sh" "$dns_recovery_dir" || {
    echo "FAIL: restart recovery did not close the completed local DNS observation"
    exit 1
}
[ ! -e "$dns_recovery_dir/overflow/dns-race/probes.truncated" ] || {
    echo "FAIL: saved local DNS observation was marked truncated after marker cleanup"
    exit 1
}
[ ! -e "$dns_recovery_dir/overflow/dns-race/probe-dns.pending" ] \
    && [ ! -e "$dns_recovery_dir/probe-dns.pending" ] || {
    echo "FAIL: recovery retained a stale DNS marker after the local row was saved"
    exit 1
}

# Normal event close can observe only the worker marker after a SIGKILL between
# removing the event marker and the worker marker. The saved local row makes
# the worker marker stale and safe to clear without marking the event truncated.
dns_recovery_dir="$WORK/dns-worker/dns-local-marker-after-row-normal"
mkdir -p "$dns_recovery_dir/spool"
printf '%s\n' 'id=dns-race' 'started_mono=1.000' > "$dns_recovery_dir/spool/event.meta"
printf '%s\n' "$dns_saved_local_legacy_row" > "$dns_recovery_dir/spool/probe-dns.tsv"
printf '%s\n' '1' > "$dns_recovery_dir/probe-dns.pending"
close_dns_event "$dns_recovery_dir" || {
    echo "FAIL: normal event close did not reconcile the completed local DNS row"
    exit 1
}
[ "$(awk -F '\t' '$4 == "dns-local" { count++ } END { print count+0 }' \
    "$dns_recovery_dir/overflow/dns-race/probe-dns.tsv")" = 1 ] || {
    echo "FAIL: normal event close lost the saved local DNS row"
    exit 1
}
[ ! -e "$dns_recovery_dir/overflow/dns-race/probes.truncated" ] || {
    echo "FAIL: normal event close marked the completed local DNS row truncated"
    exit 1
}
[ ! -e "$dns_recovery_dir/overflow/dns-race/probe-dns.pending" ] &&
    [ ! -e "$dns_recovery_dir/probe-dns.pending" ] || {
    echo "FAIL: normal event close retained the stale worker DNS marker"
    exit 1
}

# A crash before either marker is removed is also complete when the local row
# has already been committed to the event spool.
dns_recovery_dir="$WORK/dns-worker/dns-local-markers-after-row"
mkdir -p "$dns_recovery_dir/spool"
printf 'id=dns-race\nstarted_mono=1.000\n' > "$dns_recovery_dir/spool/event.meta"
printf '%s\n' "$dns_saved_local_legacy_row" > "$dns_recovery_dir/spool/probe-dns.tsv"
printf '1\n' > "$dns_recovery_dir/spool/probe-dns.pending"
printf '1\n' > "$dns_recovery_dir/probe-dns.pending"
DNS_CLOSE_FUNCTIONS="$WORK/dns-worker/close-functions.sh" \
    DNS_CLOSE_RECOVER=1 \
    run_test_ash "$WORK/dns-worker/close-event.sh" "$dns_recovery_dir" || {
    echo "FAIL: restart recovery did not close matching DNS markers after the row was saved"
    exit 1
}
[ ! -e "$dns_recovery_dir/overflow/dns-race/probes.truncated" ] || {
    echo "FAIL: completed local DNS row was marked truncated while both markers remained"
    exit 1
}
[ ! -e "$dns_recovery_dir/overflow/dns-race/probe-dns.pending" ] \
    && [ ! -e "$dns_recovery_dir/probe-dns.pending" ] || {
    echo "FAIL: recovery retained matching markers after the local row was saved"
    exit 1
}

# Mismatched markers do not imply missing evidence when each referenced local
# DNS row was committed before the process stopped.
dns_recovery_dir="$WORK/dns-worker/dns-local-marker-mismatch"
mkdir -p "$dns_recovery_dir/spool"
printf 'id=dns-race\nstarted_mono=1.000\n' > "$dns_recovery_dir/spool/event.meta"
{
    printf '%s\n' "$dns_saved_local_legacy_row"
    printf '%s\n' "$dns_saved_local_legacy_row" | awk -F '\t' 'BEGIN { OFS="\t" } { $16=2; print }'
} > "$dns_recovery_dir/spool/probe-dns.tsv"
printf '1\n' > "$dns_recovery_dir/spool/probe-dns.pending"
printf '2\n' > "$dns_recovery_dir/probe-dns.pending"
DNS_CLOSE_FUNCTIONS="$WORK/dns-worker/close-functions.sh" \
    DNS_CLOSE_RECOVER=1 \
    run_test_ash "$WORK/dns-worker/close-event.sh" "$dns_recovery_dir" || {
    echo "FAIL: restart recovery did not close saved DNS rows with mismatched markers"
    exit 1
}
[ ! -e "$dns_recovery_dir/overflow/dns-race/probes.truncated" ] || {
    echo "FAIL: saved local DNS rows were marked truncated because markers differed"
    exit 1
}
[ ! -e "$dns_recovery_dir/overflow/dns-race/probe-dns.pending" ] \
    && [ ! -e "$dns_recovery_dir/probe-dns.pending" ] || {
    echo "FAIL: recovery retained mismatched stale DNS markers"
    exit 1
}
dns_recovery_dir="$WORK/dns-worker/dns-local-generation-match"
mkdir -p "$dns_recovery_dir/spool"
printf 'id=dns-race\nstarted_mono=1.000\n' > "$dns_recovery_dir/spool/event.meta"
printf '%s\n' "$dns_saved_local_row" > "$dns_recovery_dir/spool/probe-dns.tsv"
printf '%s\n' "$dns_saved_local_generation:1" > "$dns_recovery_dir/spool/probe-dns.pending"
printf '%s\n' "$dns_saved_local_generation:1" > "$dns_recovery_dir/probe-dns.pending"
DNS_CLOSE_FUNCTIONS="$WORK/dns-worker/close-functions.sh" \
    DNS_CLOSE_RECOVER=1 \
    run_test_ash "$WORK/dns-worker/close-event.sh" "$dns_recovery_dir" || {
    echo "FAIL: recovery rejected a DNS row from the marker's watcher generation"
    exit 1
}
[ ! -e "$dns_recovery_dir/overflow/dns-race/probes.truncated" ] || {
    echo "FAIL: matching generation and DNS sequence were marked truncated"
    exit 1
}

dns_recovery_dir="$WORK/dns-worker/dns-local-generation-mismatch"
mkdir -p "$dns_recovery_dir/spool"
printf 'id=dns-race\nstarted_mono=1.000\n' > "$dns_recovery_dir/spool/event.meta"
dns_old_generation=watch.generation.old0001
dns_new_generation=watch.generation.new0001
printf '%s\n' "$dns_saved_local_row" | \
    awk -F '\t' -v generation="$dns_old_generation" \
        'BEGIN { OFS="\t" } { $18=generation; print }' \
    > "$dns_recovery_dir/spool/probe-dns.tsv"
printf '%s:1\n' "$dns_new_generation" > "$dns_recovery_dir/spool/probe-dns.pending"
printf '%s:1\n' "$dns_new_generation" > "$dns_recovery_dir/probe-dns.pending"
DNS_CLOSE_FUNCTIONS="$WORK/dns-worker/close-functions.sh" \
    DNS_CLOSE_RECOVER=1 \
    run_test_ash "$WORK/dns-worker/close-event.sh" "$dns_recovery_dir" || {
    echo "FAIL: restart recovery did not close the cross-generation DNS event"
    exit 1
}
[ -e "$dns_recovery_dir/overflow/dns-race/probes.truncated" ] || {
    echo "FAIL: an old-generation row falsely satisfied a new-generation DNS marker"
    exit 1
}
echo 'restart recovery matches DNS rows by watcher generation and sequence PASS'
echo 'restart recovery reconciles DNS markers against saved local rows PASS'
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

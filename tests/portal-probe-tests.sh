#!/bin/sh
# Portal evidence classification tests.
#
# The watcher never calls the authenticated ePortal API. These tests pin the
# only watcher behavior: literal, read-only GETs with no redirect following,
# bounded time, and evidence that contains classification fields rather than a
# Location query, cookies, userIndex, account or password.
set -u

ROOT="$(cd "$(dirname "$0")" && pwd)"
WORK="$(mktemp -d)"
BIN="$WORK/bin"
mkdir -p "$BIN"
PORTAL_TEST_HOLD_FIFO="$WORK/portal-hold.fifo"
mkfifo "$PORTAL_TEST_HOLD_FIFO"
export PORTAL_TEST_HOLD_FIFO
WATCH="$ROOT/../ipk/data/usr/bin/devmon-watch.sh"
[ -f "$WATCH" ] || { echo "watch not found: $WATCH"; exit 1; }
MONO_FILE="$WORK/uptime"
BOOT_FILE="$WORK/boot_id"
CLOCK_TMP="$WORK/.uptime.tmp"
printf '1000.00 500.00\n' > "$MONO_FILE"
printf 'busybox-portal-test-boot\n' > "$BOOT_FILE"
(
    while :; do
        sleep 1
        awk '{ printf "%.2f 500.00\n", $1 + 1 }' \
            "$MONO_FILE" > "$CLOCK_TMP" 2>/dev/null \
            && mv "$CLOCK_TMP" "$MONO_FILE" 2>/dev/null
    done
) &
CLOCK_PID=$!
cleanup_portal_tests() {
    trap - EXIT HUP INT TERM
    kill "$CLOCK_PID" 2>/dev/null
    wait "$CLOCK_PID" 2>/dev/null
    rm -rf "$WORK" 2>/dev/null || :
}
trap cleanup_portal_tests EXIT HUP INT TERM
# The Windows BusyBox compatibility run pays native-process startup cost on
# every stub invocation. Keep the implementation default at three seconds while
# giving that emulation enough room to execute the second bounded request.
portal_test_timeout_default=3
case "$(uname -s 2>/dev/null || true)" in
    Windows_NT|MINGW*|MSYS*|CYGWIN*) portal_test_timeout_default=8 ;;
esac
PORTAL_TEST_TIMEOUT="${PORTAL_TEST_TIMEOUT:-$portal_test_timeout_default}"
export PORTAL_TEST_TIMEOUT

cat > "$BIN/uci" <<'STUB'
#!/bin/sh
key="$3"
case "$key" in
    devmon.main.watch_enable) echo 1 ;;
    devmon.main.portal_probe_url) echo "${PORTAL_TEST_ROOT:-}" ;;
    devmon.main.portal_success_url) echo "${PORTAL_TEST_SUCCESS:-}" ;;
    devmon.main.portal_probe_timeout) echo "${PORTAL_TEST_TIMEOUT:-3}" ;;
    devmon.main.portal_recheck_seconds) echo 60 ;;
    devmon.main.http_target) echo 'https://example.invalid/health https://example.invalid/health-alt' ;;
    devmon.main.ip_target) echo 'http://203.0.113.54/health http://203.0.113.55/health' ;;
    devmon.main.ip_probe_interval) echo 5 ;;
    devmon.main.http_user_agent) [ -n "${PORTAL_TEST_CONFIG_UA:-}" ] && echo "$PORTAL_TEST_CONFIG_UA" ;;
    *) exit 1 ;;
esac
STUB

cat > "$BIN/curl" <<'STUB'
#!/bin/sh
printf '%s\n' "$*" >> "${PORTAL_TEST_CURL_LOG:?}"
url=""
headers=""
body=""
format=""
ua="(curl-default)"
while [ "$#" -gt 0 ]; do
    case "$1" in
        -D) shift; headers="$1" ;;
        -o) shift; body="$1" ;;
        -w) shift; format="$1" ;;
        -A) shift; ua="$1" ;;
        http://*|https://*) url="$1" ;;
    esac
    shift
done
printf 'ua=%s\n' "$ua" >> "$PORTAL_TEST_CURL_LOG.ua"
mode="${PORTAL_TEST_MODE:-success-literal}"
case "$url" in
    */redirectortosuccess.jsp)
        case "$mode" in
            success-literal)
                printf 'HTTP/1.1 302 Moved Temporarily\r\nLocation: %s\r\nSet-Cookie: synthetic_cookie\r\n\r\n' \
                    "$PORTAL_TEST_SUCCESS" > "$headers"
                [ -n "$body" ] && : > "$body"
                printf 302; exit 0 ;;
            slow-fallback)
                printf 'HTTP/1.1 302 Found\r\nLocation: /eportal/success.jsp\r\n\r\n' > "$headers"
                # Block inside this single shell process. The the worker records
                # and terminates one PID, matching curl rather than
                # leaving a detached sleep child on the Windows test runtime.
                read portal_hold < "${PORTAL_TEST_HOLD_FIFO:?}"
                exit 124 ;;
            *) printf 000; exit 28 ;;
        esac
        ;;
    *)
        case "$mode" in
            success-literal)
                printf 'HTTP/1.1 204 No Content\r\n\r\n' > "$headers"
                [ -n "$body" ] && : > "$body"
                printf 204; exit 0 ;;
            login)
                printf 'HTTP/1.1 302 Moved Temporarily\r\nLocation: http://192.0.2.1/eportal/index.jsp?wlanuserip=192.0.2.10&mac=02:00:00:10:00:10\r\n\r\n' > "$headers"
                [ -n "$body" ] && : > "$body"
                printf 302; exit 0 ;;
            redirect-success)
                printf 'HTTP/1.1 302 Moved Temporarily\r\nLocation: %s\r\nSet-Cookie: synthetic_cookie\r\n\r\n' \
                    "$PORTAL_TEST_SUCCESS" > "$headers"
                [ -n "$body" ] && : > "$body"
                printf 302; exit 0 ;;
            redirect-public)
                printf 'HTTP/1.1 302 Moved Temporarily\r\nLocation: %s\r\n\r\n' \
                    "$PORTAL_TEST_SUCCESS" > "$headers"
                [ -n "$body" ] && : > "$body"
                printf 302; exit 0 ;;
            error-with-login)
                printf 'HTTP/1.1 503 Service Unavailable\r\n\r\n' > "$headers"
                printf '<title>登录成功</title><script>login</script>' > "$body"
                printf 503; exit 0 ;;
            policy-restriction)
                printf 'HTTP/1.1 403 Forbidden\r\n\r\n' > "$headers"
                printf '<title>禁止共享网络</title><p>根据安全策略，禁止共享网络行为，您的网络连接已被限制。请停止共享网络，并重新进行上网认证。</p>' > "$body"
                printf 403; exit 0 ;;
            policy-restriction-timeout)
                printf 'HTTP/1.1 403 Forbidden\r\n\r\n' > "$headers"
                printf '<title>禁止共享网络</title><p>您的网络连接已被限制</p>' > "$body"
                printf 403; exit 28 ;;
            partial-policy-restriction)
                printf 'HTTP/1.1 403 Forbidden\r\n\r\n' > "$headers"
                printf '<title>禁止共享网络</title><p>Access denied</p>' > "$body"
                printf 403; exit 0 ;;
            policy-text-ok)
                printf 'HTTP/1.1 200 OK\r\n\r\n' > "$headers"
                printf '<title>禁止共享网络</title><p>您的网络连接已被限制</p><form><input type="password"></form>' > "$body"
                printf 200; exit 0 ;;
            proxy-ban|proxy-ban-forbidden|proxy-ban-timeout)
                code=200
                [ "$mode" != proxy-ban-forbidden ] || code=403
                printf 'HTTP/1.1 %s\r\n\r\n' "$code" > "$headers"
                printf '<SCRIPT>var before=1;</SCRIPT><form><input type="password"></form><div>您之前存在代理上网行<span>为</span>，已被禁止上网！释放时间为2030-01-01 00:00:00</div><script>var after=1;</script>' > "$body"
                printf '%s' "$code"
                [ "$mode" != proxy-ban-timeout ] || exit 28
                exit 0 ;;
            proxy-warning)
                printf 'HTTP/1.1 200 OK\r\n\r\n' > "$headers"
                printf '<form><input type="password"></form><div>您之前存在代理上网行为，请注意网络安全。</div>' > "$body"
                printf 200; exit 0 ;;
            script-template-ban)
                printf 'HTTP/1.1 200 OK\r\n\r\n' > "$headers"
                printf '<form><input type="password"></form><script>var example="您之前存在代理上网行为，已被禁止上网！";</script>' > "$body"
                printf 200; exit 0 ;;
            generic-forbidden)
                printf 'HTTP/1.1 403 Forbidden\r\n\r\n' > "$headers"
                printf '<title>Forbidden</title><p>Access denied</p>' > "$body"
                printf 403; exit 0 ;;
            linked-success)
                printf 'HTTP/1.1 200 OK\r\n\r\n' > "$headers"
                printf '<title>WEB认证设备未注册</title><script>var next="/eportal/success.jsp"; var login=false;</script>' > "$body"
                printf 200; exit 0 ;;
            foreign-success)
                printf 'HTTP/1.1 302 Found\r\nLocation: http://example.test/eportal/success.jsp?userIndex=synthetic_value\r\n\r\n' > "$headers"
                printf 302; exit 0 ;;
            query-success)
                printf 'HTTP/1.1 302 Found\r\nLocation: http://example.test/?next=/eportal/success.jsp\r\n\r\n' > "$headers"
                printf 302; exit 0 ;;
            lower-location)
                printf 'HTTP/1.1 302 Found\r\nlocation: /eportal/success.jsp?userIndex=synthetic_value\r\n\r\n' > "$headers"
                printf 302; exit 0 ;;
            login-form)
                printf 'HTTP/1.1 200 OK\r\n\r\n' > "$headers"
                printf '<form action="/eportal/InterFace.do?method=login"><input name="username"><input type="password"></form>' > "$body"
                printf 200; exit 0 ;;
            success-heading)
                printf 'HTTP/1.1 200 OK\r\n\r\n' > "$headers"
                printf '<h1>认证成功</h1>' > "$body"
                printf 200; exit 0 ;;
            slow-fallback)
                sleep 1
                printf 'HTTP/1.1 204 No Content\r\n\r\n' > "$headers"
                printf 204; exit 0 ;;
            stuck)
                printf 'HTTP/1.1 200 OK\r\nSet-Cookie: synthetic_cookie\r\n\r\n' > "$headers"
                printf '<title>waiting</title>' > "$body"
                read portal_hold < "${PORTAL_TEST_HOLD_FIFO:?}"
                exit 124 ;;
            timeout)
                printf 000; exit 28 ;;
            *) printf 000; exit 7 ;;
        esac
        ;;
esac
STUB

cat > "$BIN/sleep" <<'STUB'
#!/bin/sh
# The deployed OpenWrt-compatible BusyBox rejects fractional sleeps. Keep that constraint
# in local tests even when the runner's sleep supports fractions.
case "$1" in
    *.*) echo "sleep: invalid number '$1'" >&2; exit 1 ;;
esac
exec "$PORTAL_TEST_REAL_SLEEP" "$@"
STUB

PORTAL_TEST_REAL_SLEEP=$(command -v sleep)
case "$PORTAL_TEST_REAL_SLEEP" in
    /*) : ;;
    *)
        # BusyBox ash can report the applet name rather than a path. Passing
        # that name into this PATH stub would exec the stub recursively.
        for real_sleep in /bin/sleep /usr/bin/sleep; do
            if [ -x "$real_sleep" ]; then PORTAL_TEST_REAL_SLEEP="$real_sleep"; break; fi
        done
        ;;
esac
export PORTAL_TEST_REAL_SLEEP
chmod +x "$BIN/sleep"
chmod +x "$BIN/uci" "$BIN/curl"
failures=0
fail() { echo "  FAIL: $1"; failures=$((failures + 1)); }

run_case() {
    name="$1"; mode="$2"; want="$3"; want_code="$4"; want_calls="$5"
    want_kind="${6:-}"
    success_url="${7:-http://192.0.2.1/eportal/redirectortosuccess.jsp}"
    dir="$WORK/$name"
    mkdir -p "$dir"
    env DEVMON_WATCH_DIR="$dir" \
        DEVMON_UPTIME="$MONO_FILE" DEVMON_BOOT_FILE="$BOOT_FILE" \
        DEVMON_UCI_CMD="$BIN/uci" \
        DEVMON_CURL_CMD="$BIN/curl" DEVMON_PORTAL_TEST_ONCE=1 \
        PORTAL_TEST_ROOT="http://192.0.2.1/" \
        PORTAL_TEST_SUCCESS="$success_url" \
        PORTAL_TEST_MODE="$mode" PORTAL_TEST_CURL_LOG="$dir/curl.log" \
        PATH="$BIN:$PATH" \
        sh "$WATCH" > "$dir/result" 2>"$dir/err"
    test_rc=$?
    [ "$test_rc" -eq 0 ] || fail "$name watcher exited with $test_rc"
    grep -q 'sleep: invalid number' "$dir/err" && fail "$name used a fractional sleep on OpenWrt-compatible"
    state=$(cut -f6 "$dir/spool/portal.tsv" 2>/dev/null)
    [ "$state" = "$want" ] || fail "$name expected state '$want', got '${state:-<empty>}' ($(cat "$dir/err" 2>/dev/null))"
    kind=$(cut -f7 "$dir/spool/portal.tsv" 2>/dev/null)
    case "$kind" in
        policy-restriction|proxy-ban)
            [ "$state" = "policy-restriction" ] || fail "$name persisted a policy classification without the explicit warning state" ;;
    esac
    [ -z "$want_kind" ] || [ "$kind" = "$want_kind" ] || fail "$name expected kind '$want_kind', got '$kind'"
    code=$(cut -f3 "$dir/spool/portal.tsv" 2>/dev/null)
    [ "$code" = "$want_code" ] || fail "$name expected HTTP '$want_code', got '${code:-<empty>}'"
    calls=$(wc -l < "$dir/curl.log")
    [ "$calls" -eq "$want_calls" ] || fail "$name expected $want_calls request(s), got $calls"
    grep -Eq -- '(^| )(-L|--location|--cookie|--cookie-jar)( |$)' "$dir/curl.log" && fail "$name followed redirects or used cookies"
    grep -q -- '--max-filesize 65536' "$dir/curl.log" || fail "$name has no response-size limit"
    grep -q 'devmon-health/' "$dir/curl.log" && fail "$name leaked legacy custom devmon-health UA"
    grep -q 'curl/' "$dir/curl.log" && fail "$name leaked curl's default User-Agent"
    omitted_calls=$(grep -c '^ua=$' "$dir/curl.log.ua" 2>/dev/null)
    [ "$omitted_calls" -eq "$calls" ] || fail "$name did not suppress every User-Agent ($omitted_calls/$calls)"
    grep -q 'Mozilla/' "$dir/curl.log" && fail "$name used a browser UA"
    if grep -Eq 'secret|password|userIndex|wlanuserip|mac=' "$dir/spool/portal.tsv" 2>/dev/null; then
        fail "$name persisted a sensitive Location/cookie field"
    fi
    if grep -Eq '根据安全策略|您的网络连接已被限制|请停止共享网络|代理上网行为|已被禁止上网|释放时间|2030-01-01' "$dir/spool/portal.tsv" 2>/dev/null; then
        fail "$name persisted portal response body text"
    fi
    temp_wait=0
    temp_wait_limit=3
    case "$(uname -s 2>/dev/null || true)" in
        Windows_NT|MINGW*|MSYS*|CYGWIN*) temp_wait_limit=8 ;;
    esac
    temp_leak=""
    while [ "$temp_wait" -lt "$temp_wait_limit" ]; do
        temp_leak=""
        for tmp in portal.headers portal-success.headers portal.body portal.out portal-success.out portal.pid portal.timeout; do
            [ -e "$dir/$tmp" ] && temp_leak="$tmp"
        done
        for tmp in "$dir"/portal*.out.*.tmp; do
            [ -e "$tmp" ] && temp_leak="${tmp##*/}"
        done
        [ -z "$temp_leak" ] && break
        sleep 1
        temp_wait=$((temp_wait + 1))
    done
    [ -z "$temp_leak" ] || fail "$name left sensitive temporary file $temp_leak"
}

echo "=== portal successful session via literal success endpoint ==="
run_case success-literal success-literal success-literal 302 2

echo "=== portal asks for login without leaking its query ==="
run_case login login login 302 1

echo "=== a redirect to the success page is classified without following it ==="
run_case redirect-success redirect-success success 302 1

echo "=== an authenticated public redirect is classified as success ==="
run_case redirect-public redirect-public success 302 1 "" \
    "http://192.0.2.254/eportal/redirectortosuccess.jsp"

echo "=== portal timeout is explicit, not guessed as login/offline ==="
run_case timeout timeout timeout 0 1

echo "=== service errors and script links do not prove authentication ==="
run_case error-with-login error-with-login server-error 503 1
run_case generic-forbidden generic-forbidden unexpected 403 2
run_case partial-policy-restriction partial-policy-restriction unexpected 403 2
run_case policy-restriction policy-restriction policy-restriction 403 1
run_case policy-restriction-timeout policy-restriction-timeout timeout 403 1
run_case policy-text-ok policy-text-ok policy-restriction 200 1
run_case proxy-ban proxy-ban policy-restriction 200 1 proxy-ban
run_case proxy-ban-forbidden proxy-ban-forbidden policy-restriction 403 1 proxy-ban
run_case proxy-ban-timeout proxy-ban-timeout timeout 200 1
run_case proxy-warning proxy-warning login 200 1 login
run_case script-template-ban script-template-ban login 200 1 login
run_case linked-success linked-success reachable-page 200 2
run_case foreign-success foreign-success portal-redirect 302 2
run_case query-success query-success portal-redirect 302 2

echo "=== literal portal redirects and visible forms/headings are classified ==="
run_case lower-location lower-location success 302 1
run_case login-form login-form login 200 1
run_case success-heading success-heading success 200 1

echo "=== fallback shares the original deadline and reports total elapsed time ==="
run_case slow-fallback slow-fallback reachable-empty 204 2
spent=$(cut -f5 "$WORK/slow-fallback/spool/portal.tsv")
spent_slack=500
case "$(uname -s 2>/dev/null || true)" in
    Windows_NT|MINGW*|MSYS*|CYGWIN*) spent_slack=2000 ;;
esac
spent_max=$((PORTAL_TEST_TIMEOUT * 1000 + spent_slack))
case "$spent" in
    ''|*[!0-9]*) fail "fallback elapsed time was not numeric" ;;
    *) [ "$spent" -le "$spent_max" ] || \
    fail "fallback did not respect the ${PORTAL_TEST_TIMEOUT}-second total budget ($spent ms)"
    ;;
esac

echo "=== hard deadline is a timeout, with temporary response files cleaned ==="
run_case stuck stuck timeout 0 1

echo "=== custom UA override is honored for tests ==="
override_dir="$WORK/ua-override"
mkdir -p "$override_dir"
env DEVMON_WATCH_DIR="$override_dir" \
    DEVMON_UPTIME="$MONO_FILE" DEVMON_BOOT_FILE="$BOOT_FILE" \
    DEVMON_UCI_CMD="$BIN/uci" DEVMON_CURL_CMD="$BIN/curl" \
    DEVMON_PORTAL_TEST_ONCE=1 DEVMON_HTTP_USER_AGENT="TestBrowser/1.0" \
    PORTAL_TEST_ROOT="http://192.0.2.1/" \
    PORTAL_TEST_SUCCESS="http://192.0.2.1/eportal/redirectortosuccess.jsp" \
    PORTAL_TEST_MODE="redirect-success" PORTAL_TEST_CURL_LOG="$override_dir/curl.log" \
    PATH="$BIN:$PATH" \
    sh "$WATCH" > "$override_dir/result" 2>"$override_dir/err"
grep -q -- '-A TestBrowser/1.0' "$override_dir/curl.log" || fail "ua-override did not apply DEVMON_HTTP_USER_AGENT"
grep -q 'devmon-health/' "$override_dir/curl.log" && fail "ua-override leaked devmon-health UA"

echo "=== default HTTP workers omit User-Agent on domain and IP probes ==="
worker_dir="$WORK/http-workers"
mkdir -p "$worker_dir"
env DEVMON_WATCH_DIR="$worker_dir" \
    DEVMON_UPTIME="$MONO_FILE" DEVMON_BOOT_FILE="$BOOT_FILE" \
    DEVMON_UCI_CMD="$BIN/uci" DEVMON_CURL_CMD="$BIN/curl" \
    DEVMON_HTTP_TEST_ONCE=1 \
    PORTAL_TEST_MODE="success-literal" PORTAL_TEST_CURL_LOG="$worker_dir/curl.log" \
    PATH="$BIN:$PATH" \
    sh "$WATCH" > "$worker_dir/result" 2>"$worker_dir/err"
test_rc=$?
[ "$test_rc" -eq 0 ] || fail "HTTP worker test exited with $test_rc"
worker_calls=$(wc -l < "$worker_dir/curl.log" 2>/dev/null)
[ "$worker_calls" -ge 4 ] || fail "HTTP worker did not exercise domain and IP probes ($worker_calls)"
worker_omitted=$(grep -c '^ua=$' "$worker_dir/curl.log.ua" 2>/dev/null)
[ "$worker_omitted" -eq "$worker_calls" ] || fail "not every HTTP worker request suppressed UA ($worker_omitted/$worker_calls)"
grep -q 'curl/' "$worker_dir/curl.log" && fail "HTTP worker leaked curl's default User-Agent"

echo "=== UCI http_user_agent remains an override ==="
config_ua_dir="$WORK/ua-config"
mkdir -p "$config_ua_dir"
env DEVMON_WATCH_DIR="$config_ua_dir" \
    DEVMON_UPTIME="$MONO_FILE" DEVMON_BOOT_FILE="$BOOT_FILE" \
    DEVMON_UCI_CMD="$BIN/uci" DEVMON_CURL_CMD="$BIN/curl" \
    DEVMON_PORTAL_TEST_ONCE=1 PORTAL_TEST_ROOT="http://192.0.2.1/" \
    PORTAL_TEST_SUCCESS="http://192.0.2.1/eportal/redirectortosuccess.jsp" \
    PORTAL_TEST_CONFIG_UA="ConfigBrowser/2.0" \
    PORTAL_TEST_MODE="redirect-success" PORTAL_TEST_CURL_LOG="$config_ua_dir/curl.log" \
    PATH="$BIN:$PATH" \
    sh "$WATCH" > "$config_ua_dir/result" 2>"$config_ua_dir/err"
grep -q -- '-A ConfigBrowser/2.0' "$config_ua_dir/curl.log" || fail "uci-http-ua did not apply devmon.main.http_user_agent"

if [ "$failures" -eq 0 ]; then
    echo "portal probe tests PASSED"
    exit 0
fi
echo "$failures assertion(s) failed"
exit 1

#!/bin/sh
set -u

ROOT="$(cd "$(dirname "$0")" && pwd)"
SCRIPT="$ROOT/../ipk/data/usr/bin/devmon-fast-rtt.sh"
# These three auto-backend cases need PATH's fake default ping. A standalone
# BusyBox shell resolves its ping applet before PATH, which would send a real
# packet. Run them via the host POSIX shell; injected-ping cases above/below
# still exercise the caller's BusyBox interpreter.
POSIX_SH="${DEVMON_TEST_POSIX_SH:-/bin/sh}"
WORK="$(mktemp -d)"
failures=0

fail() { echo "FAIL: $1"; failures=$((failures + 1)); }
assert_eq() {
    [ "$2" = "$3" ] || fail "$1: expected [$2] got [$3]"
}

mkdir -p "$WORK/bin"
cat > "$WORK/bin/ping" <<'STUB'
#!/bin/sh
target=""
for arg in "$@"; do target="$arg"; done
case "$target" in
    203.0.113.250)
        printf '64 bytes from 203.0.113.250: seq=0 ttl=55 time=11.6 ms\n'
        exit 0
        ;;
    2.2.2.2)
        printf '\n--- 2.2.2.2 ping statistics ---\n1 packets transmitted, 0 packets received\n'
        exit 1
        ;;
    3.3.3.3)
        printf '64 bytes from 3.3.3.3: seq=0 ttl=54 time=24.4ms\n'
        exit 0
        ;;
esac
exit 1
STUB
chmod +x "$WORK/bin/ping"

run_fast() {
    env DEVMON_FAST_PING_CMD="$WORK/bin/ping" \
        DEVMON_FAST_TMPDIR="$WORK/tmp" \
        sh "$SCRIPT" "$@"
}

mkdir -p "$WORK/tmp"
out=$(run_fast sample "203.0.113.250 2.2.2.2 3.3.3.3" 1)
assert_eq "parallel round summary" "2 3 18 24 203.0.113.250:0:11.6,2.2.2.2:1:-,3.3.3.3:0:24.4" "$out"

out=$(run_fast sample "invalid 4.4.4.4;reboot" 1)
assert_eq "invalid targets are ignored" "0 1 0 0 -" "$out"

out=$(env DEVMON_FAST_PING_CMD="$WORK/no-such-ping" \
    DEVMON_FAST_TMPDIR="$WORK/tmp" sh "$SCRIPT" sample "203.0.113.250" 1 2>/dev/null)
rc=$?
assert_eq "missing ping fails closed" "2" "$rc"
assert_eq "missing ping prints no fake success" "" "$out"

cat > "$WORK/bin/lua" <<'STUB'
#!/bin/sh
printf '%s\n' called >> "$DEVMON_TEST_LUA_CALLS"
case "$DEVMON_TEST_LUA_RESULT" in
    unavailable) exit 2 ;;
    failed) exit 3 ;;
    timeout) printf '0 1 0 0 203.0.113.250:1:-\n' ;;
    *) printf '1 1 12 12 203.0.113.250:0:12.000\n' ;;
esac
STUB
chmod +x "$WORK/bin/lua"
: > "$WORK/backend.lua"
export DEVMON_TEST_LUA_CALLS="$WORK/lua.calls"
export DEVMON_FAST_LUA_SCRIPT="$WORK/backend.lua"
export DEVMON_FAST_LUA_CMD="$WORK/bin/lua"
export DEVMON_TEST_LUA_RESULT=ok
out=$(run_fast sample "203.0.113.250" 1)
[ ! -f "$WORK/lua.calls" ] || fail "injected ping unexpectedly used a real backend"
assert_eq "injected ping remains authoritative" "1 1 12 11 203.0.113.250:0:11.6" "$out"
out=$(env DEVMON_FAST_BACKEND=lua sh "$SCRIPT" sample "203.0.113.250" 1)
assert_eq "explicit Lua uses same protocol" "1 1 12 12 203.0.113.250:0:12.000" "$out"
export DEVMON_TEST_LUA_RESULT=unavailable
out=$(env PATH="$WORK/bin:$PATH" DEVMON_FAST_TMPDIR="$WORK/tmp" "$POSIX_SH" "$SCRIPT" sample "203.0.113.250" 1)
assert_eq "unavailable Lua falls back to ash" "1 1 12 11 203.0.113.250:0:11.6" "$out"
export DEVMON_TEST_LUA_RESULT=timeout
out=$(env PATH="$WORK/bin:$PATH" "$POSIX_SH" "$SCRIPT" sample "203.0.113.250" 1)
assert_eq "measured timeout is not hidden by ash retry" "0 1 0 0 203.0.113.250:1:-" "$out"
export DEVMON_TEST_LUA_RESULT=failed
out=$(env PATH="$WORK/bin:$PATH" "$POSIX_SH" "$SCRIPT" sample "203.0.113.250" 1)
rc=$?
assert_eq "post-send Lua error fails closed" "3" "$rc"
assert_eq "post-send error emits no false success" "" "$out"

targets=""
for index in $(seq 1 65); do targets="$targets 203.0.113.250"; done
out=$(run_fast sample "$targets" 1)
set -- $out
assert_eq "ash fallback has a target cap" "64" "$2"

rm -rf "$WORK"
if [ "$failures" -eq 0 ]; then
    echo "fast RTT tests PASSED"
    exit 0
fi
echo "fast RTT tests FAILED: $failures failure(s)"
exit 1

#!/bin/sh
# Real ash jobs and rc.common dispatch, with all service/state paths private.
# Windows lacks /proc and SIGSTOP in native BusyBox, so the tree-freeze cases
# require the Linux BusyBox CI job. Descriptor and CLI races run on both hosts.
set -eu
ROOT=$(CDPATH= cd -- "$(dirname "$0")" && pwd)
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
trap 'exit 1' INT TERM
SHELL_BIN=${DEVMON_TEST_BUSYBOX:-$(command -v busybox 2>/dev/null || true)}
[ -n "$SHELL_BIN" ] || { echo 'real BusyBox required' >&2; exit 1; }
NATIVE_WORK=$WORK
case "$SHELL_BIN" in *.exe) NATIVE_WORK=$(cygpath -m "$WORK") ;; esac
export STOP_WORK="$NATIVE_WORK"
export DEVMON_SERVICE_LOCK="$NATIVE_WORK/service.lock"
export DEVMON_TEST_LIFECYCLE_ROOT="$NATIVE_WORK"
export DEVMON_STOP_WAIT=4
export CALL_LOG="$NATIVE_WORK/calls"
mkdir -p "$WORK/bin" "$WORK/lib/functions" "$WORK/etc/rc.d" "$WORK/service"
cp "$ROOT/fixtures/rc.common-devmon" "$WORK/rc.common"
run_ash() { "$SHELL_BIN" ash "$@"; }
IPKG_INSTROOT="$NATIVE_WORK" run_ash "$NATIVE_WORK/rc.common" --prepare-procd
: > "$WORK/lib/functions/service.sh"
cat > "$WORK/lib/functions.sh" <<'EOF'
list_contains() { local list; eval "list=\${$1}"; case " $list " in *" $2 "*) return 0 ;; *) return 1 ;; esac; }
flock() {
    [ "${1:-}" != 1000 ] && [ "${2:-}" != 1000 ] || return 0
    command flock "$@"
}
jsonfilter() {
    cat >/dev/null
    [ "$2" != '@' ] || return 0
    if [ "$2" = '@.*' ]; then
        [ ! -f "$STOP_WORK/service.present" ] || echo service
        return 0
    fi
    if [ -f "$STOP_WORK/main.pid" ]; then
        pid=$(cat "$STOP_WORK/main.pid")
        if [ -r "/proc/$pid/stat" ]; then
            read -r stat < "/proc/$pid/stat"
            stat=${stat##*) }
            case "$stat" in Z\ *) return 0 ;; esac
        fi
        kill -0 "$pid" 2>/dev/null && echo "$pid"
    fi
    return 0
}
ubus() {
    [ "$1" != -t ] || shift 2
    printf '%s\n' "$3" >> "$CALL_LOG"
    if [ "$3" = delete ] && [ "${STOP_NOT_FOUND:-0}" = 1 ]; then return 252; fi
    [ "${STOP_FAIL:-}" != "$3" ] || return 9
    case "$3" in
        list) printf '{}\n' ;;
        delete)
            if [ -f "$STOP_WORK/main.pid" ]; then
                kill "$(cat "$STOP_WORK/main.pid")" 2>/dev/null || :
            fi ;;
    esac
}
EOF
cat > "$WORK/bin/uci" <<'EOF'
#!/bin/sh
case "$3" in devmon.main.engine) echo net ;; *) echo 0 ;; esac
EOF
for owner in collect net policy sqm; do
    cat > "$WORK/bin/devmon-$owner.sh" <<'EOF'
#!/bin/sh
printf 'cleanup %s\n' "${0##*/}" >> "$CALL_LOG"
rm -f "$STOP_WORK/baseline" "$STOP_WORK/receipt" "$STOP_WORK/owner"
EOF
done
chmod +x "$WORK/bin"/*
export PATH="$WORK/bin:$PATH"
sed -e "s#/usr/bin/devmon-#$NATIVE_WORK/bin/devmon-#g" \
    "$ROOT/../ipk/data/etc/init.d/devmon" > "$WORK/service/devmon"
entry() {
    IPKG_INSTROOT="$NATIVE_WORK" run_ash "$NATIVE_WORK/rc.common" "$NATIVE_WORK/service/devmon" "$@"
}
fail() { echo "FAIL: $*" >&2; exit 1; }
until_file() {
    local expected=$1 n=0
    while [ ! -f "$expected" ]; do
        [ "$n" -lt 15 ] || fail "fixture did not become ready: $expected"
        n=$((n + 1)); sleep 1
    done
}
seed() { : > "$WORK/calls"; echo baseline > "$WORK/baseline"; echo receipt > "$WORK/receipt"; echo owner > "$WORK/owner"; }
kept() { [ -s "$WORK/baseline" ] && [ -s "$WORK/receipt" ] && [ -s "$WORK/owner" ] || fail 'recovery material lost'; }

# A child inherits fd8, even if the shell procd knew has already exited.
cat > "$WORK/check-flock.sh" <<'EOF'
exec 8>"$DEVMON_SERVICE_LOCK"
flock -s 8 || exit 1
"$STOP_BUSYBOX" ash -c 'exec 9>"$DEVMON_SERVICE_LOCK"; flock -n 9' && exit 1
exit 0
EOF
export STOP_BUSYBOX="$SHELL_BIN"
case "$SHELL_BIN" in *.exe) STOP_BUSYBOX=$(cygpath -m "$SHELL_BIN"); export STOP_BUSYBOX ;; esac
if ! run_ash "$NATIVE_WORK/check-flock.sh"; then
    case "$SHELL_BIN" in *.exe) ;; *) fail "Linux BusyBox did not enforce flock exclusion" ;; esac
    echo 'SKIP service stop mutual exclusion and process-tree tests: this BusyBox host does not enforce flock conflicts'
    exit 0
fi
cat > "$WORK/late-child.sh" <<'EOF'
exec 8>"$DEVMON_SERVICE_LOCK"
flock -s 8 || exit 1
echo ready > "$STOP_WORK/ready"
while [ ! -f "$STOP_WORK/release-child" ]; do sleep 1; done
echo committed > "$STOP_WORK/late.commit"
EOF
seed
run_ash "$NATIVE_WORK/late-child.sh" & child=$!
until_file "$WORK/ready"
if entry restart > "$WORK/out" 2> "$WORK/err"; then fail 'restart ignored live child'; fi
kept
grep -q 'timed out' "$WORK/err" || fail 'stop timeout lacked reason'
! grep -qx set "$WORK/calls" || fail 'restart submitted new writers on timeout'
: > "$WORK/release-child"
wait "$child"
entry stop || fail 'stop retry failed after child exit'
[ ! -f "$WORK/baseline" ] || fail 'retry skipped cleanup'
echo 'inherited child descriptor, timeout preservation and retry PASS'

for name in dpi-commit owner-apply watch-publish; do
    seed
    rm -f "$WORK/ready" "$WORK/$name.done"
    cat > "$WORK/delayed-$name.sh" <<EOF
exec 8>"\$DEVMON_SERVICE_LOCK"
flock -s 8 || exit 1
echo "\$\$" > "\$STOP_WORK/main.pid"
trap 'stopping=1' TERM
stopping=0
(sleep 3; echo done > "\$STOP_WORK/$name.done") &
echo ready > "\$STOP_WORK/ready"
wait
[ "\$stopping" = 0 ] || exit 0
EOF
    run_ash "$NATIVE_WORK/delayed-$name.sh" & daemon=$!
    until_file "$WORK/ready"
    entry stop || fail "$name stop failed"
    wait "$daemon" || fail "$name daemon failed"
    [ -f "$WORK/$name.done" ] || fail "$name child not drained"
    [ ! -f "$WORK/baseline" ] || fail "$name cleanup not reached"
    rm -f "$WORK/main.pid"
done
echo 'delayed writer jobs finish before owner cleanup PASS'

for op in delete list; do
    seed
    if STOP_FAIL="$op" entry stop > "$WORK/out" 2> "$WORK/err"; then fail "$op failure swallowed"; fi
    kept
    ! grep -q '^cleanup ' "$WORK/calls" || fail "$op failure ran cleanup"
    entry stop || fail "$op retry failed"
done
echo 'query/delete failures preserve recovery PASS'

# Real ubus returns NOT_FOUND when already stopped. Cleanup must remain
# retryable after the old instance has disappeared, but other errors and a
# contradictory NOT_FOUND for a present service are failures.
seed
STOP_NOT_FOUND=1 entry stop || fail 'already-absent service prevented cleanup'
[ ! -f "$WORK/baseline" ] || fail 'NOT_FOUND skipped cleanup'
STOP_NOT_FOUND=1 entry stop || fail 'repeated stop was not idempotent'
seed
: > "$WORK/service.present"
if STOP_NOT_FOUND=1 entry stop > "$WORK/out" 2> "$WORK/err"; then fail 'present service NOT_FOUND became success'; fi
kept
rm -f "$WORK/service.present"
echo 'absent-service NOT_FOUND retry and contradictory response rejection PASS'

# The collector sleep must be interruptible even at its 360s cap.
awk '/^sleep_for_ms\(\)/ {printing=1} printing {print} printing && /^}/ {exit}' \
    "$ROOT/../ipk/data/usr/bin/devmon-collect.sh" > "$WORK/collector-sleep.sh"
cat >> "$WORK/collector-sleep.sh" <<'EOF'
SLEEP_CMD=sleep
RUNTIME_CMD=/nonexistent
collect_stopping=0
collect_sleep_pid=""
trap 'collect_stopping=1; [ -z "$collect_sleep_pid" ] || kill "$collect_sleep_pid" 2>/dev/null' TERM
echo "$$" > "$STOP_WORK/sleep.pid"
sleep_for_ms 360000
echo stopped > "$STOP_WORK/sleep.stopped"
EOF
run_ash "$NATIVE_WORK/collector-sleep.sh" & sleeper=$!
until_file "$WORK/sleep.pid"
sleep 1
kill "$(cat "$WORK/sleep.pid")"
for i in 1 2 3 4 5; do [ -f "$WORK/sleep.stopped" ] && break; sleep 1; done
[ -f "$WORK/sleep.stopped" ] || fail 'collector TERM left 360-second sleep active'
wait "$sleeper"
echo 'collector long idle sleep interrupted by TERM PASS'

# Test the real HTTP worker with a delayed in-flight request. TERM must prevent
# the result publication and every subsequent request.
awk '/^dns_worker_loop\(\)/ {exit} {print}' \
    "$ROOT/../ipk/data/usr/bin/devmon-watch.sh" > "$WORK/http-stop.sh"
awk '/^http_worker_loop\(\)/ {printing=1} printing {print} printing && /^}/ {exit}' \
    "$ROOT/../ipk/data/usr/bin/devmon-watch.sh" >> "$WORK/http-stop.sh"
cat >> "$WORK/http-stop.sh" <<'EOF'
WDIR="$STOP_WORK/watch"
mkdir -p "$WDIR"
DEVMON_WATCH_MAIN_PID=$$
echo "$$" > "$WDIR/watch.pid"
echo "$$" > "$STOP_WORK/http.pid"
WSTATUS="$WDIR/status"
IP_TARGETS=""; HTTP_TARGETS="http://fixture.test/"
CAP_CURL=1; http_interval=120; ip_probe_interval=30
ip_probe_due() { return 1; }
http_probe_once() {
    echo request >> "$STOP_WORK/requests"
    echo entered > "$STOP_WORK/http.entered"
    sleep 3
    http_probe_code=204; http_probe_rc=0
    http_probe_login=0; http_probe_policy=0; http_probe_proxy_ban=0
}
http_worker_loop
echo stopped > "$STOP_WORK/http.stopped"
EOF
run_ash "$NATIVE_WORK/http-stop.sh" & http=$!
until_file "$WORK/http.entered"
kill "$(cat "$WORK/http.pid")"
wait "$http" || fail 'HTTP TERM did not finish worker'
[ ! -f "$WORK/watch/http.result" ] || fail 'HTTP worker published after TERM'
[ "$(wc -l < "$WORK/requests")" = 1 ] || fail 'HTTP worker started a new request after TERM'
echo 'real watch HTTP worker delayed request and TERM publication barrier PASS'

awk '/^wait_child_exit\(\)/ {printing=1} printing {print} printing && /^}/ {exit}' \
    "$ROOT/../ipk/data/usr/bin/devmon-watch.sh" > "$WORK/watch-wait.sh"
cat >> "$WORK/watch-wait.sh" <<'EOF'
trap 'stopping=1' TERM
(sleep 3; echo complete > "$STOP_WORK/wait.child.done") & child=$!
echo "$$" > "$STOP_WORK/wait.parent.pid"
wait_child_exit "$child"
[ -f "$STOP_WORK/wait.child.done" ] || exit 8
echo complete > "$STOP_WORK/wait.parent.done"
EOF
run_ash "$NATIVE_WORK/watch-wait.sh" & wait_parent=$!
until_file "$WORK/wait.parent.pid"
kill "$(cat "$WORK/wait.parent.pid")"
wait "$wait_parent" || fail 'interrupted watcher wait returned before child finished'
[ -f "$WORK/wait.parent.done" ] || fail 'watcher did not finish bounded child wait'
echo 'watch interrupted wait retains child until final publication PASS'

awk '/^probe_dns_request_stop\(\)/ {printing=1} printing {print} printing && /^}/ {exit}' \
    "$ROOT/../ipk/data/usr/bin/devmon-watch.sh" > "$WORK/watch-reap.sh"
awk '/^finish_watch_workers\(\)/ {printing=1} printing {print} printing && /^}/ {exit}' \
    "$ROOT/../ipk/data/usr/bin/devmon-watch.sh" >> "$WORK/watch-reap.sh"
cat >> "$WORK/watch-reap.sh" <<'EOF'
WDIR="$STOP_WORK/watch-reap"
DEVMON_WATCH_GENERATION=watch.generation.stop-test
mkdir -p "$WDIR"
true & dns_worker_pid=$!
true & http_worker_pid=$!
wan_capture_pid=""
sleep 1
finish_watch_workers
[ ! -e "$WDIR/probe-dns.stop" ] || exit 1
EOF
run_ash "$NATIVE_WORK/watch-reap.sh" || fail 'already-exited workers caused stop timeout'
echo 'watch already-exited workers reaped without zombie timeout PASS'

awk '/^with_writer_lock\(\)/ {printing=1} printing {print} printing && /^}/ {exit}' \
    "$ROOT/../ipk/data/usr/bin/devmon-collect.sh" > "$WORK/collector-lock.sh"
cat >> "$WORK/collector-lock.sh" <<'EOF'
STATUS_DIR="$STOP_WORK/collector-cold/state"
do_round() { echo ready > "$STOP_WORK/collector.entered"; sleep 3; echo committed > "$STOP_WORK/collector.commit"; }
do_cleanup() { [ -f "$STOP_WORK/collector.commit" ] || exit 8; echo clean > "$STOP_WORK/collector.cleaned"; }
with_writer_lock "$1"
EOF
run_ash "$NATIVE_WORK/collector-lock.sh" do_round & collector=$!
until_file "$WORK/collector.entered"
run_ash "$NATIVE_WORK/collector-lock.sh" do_cleanup & collector_cleanup=$!
wait "$collector"
wait "$collector_cleanup" || fail 'direct cleanup overtook collector round'
echo 'collector cold path and direct cleanup serialized with active round PASS'

# Runtime shared descriptors must also exclude cleanup after a writer's main
# is gone. The delay cases above deliberately exercise a surviving child.
cat > "$WORK/main-with-child.sh" <<'EOF'
exec 8>"$DEVMON_SERVICE_LOCK"
flock -s 8 || exit 1
(sleep 3; echo committed > "$STOP_WORK/orphan.commit") &
echo "$$" > "$STOP_WORK/main.pid"
echo ready > "$STOP_WORK/orphan.ready"
exit 0
EOF
seed
run_ash "$NATIVE_WORK/main-with-child.sh" & orphan_main=$!
until_file "$WORK/orphan.ready"
wait "$orphan_main"
entry stop || fail 'orphaned descriptor holder stop failed'
[ -f "$WORK/orphan.commit" ] || fail 'cleanup ran before orphan child commit'
rm -f "$WORK/main.pid"
echo 'main exit retains child descriptor until final commit PASS'

# Use the DPI CLI implementation and delay its actual Lua fold subprocess.
cp "$ROOT/../ipk/data/usr/bin/devmon-dpi.sh" "$WORK/dpi.sh"
cat > "$WORK/lua-delay.sh" <<'EOF'
#!/bin/sh
case " $* " in *' fold '*)
    echo fold > "$STOP_WORK/fold.entered"
    while [ ! -f "$STOP_WORK/fold.release" ]; do sleep 1; done ;;
esac
exec "$STOP_LUA" "$@"
EOF
chmod +x "$WORK/lua-delay.sh"
cat > "$WORK/run-dpi.sh" <<'EOF'
exec /bin/sh "$STOP_WORK/dpi.sh" "$@"
EOF
export DEVMON_DPI_DIR="$NATIVE_WORK/dpi"
export DEVMON_DETAIL_DIR="$NATIVE_WORK/detail" DEVMON_DOMAIN_DIR="$NATIVE_WORK/domains"
export DEVMON_SUMMARY_DIR="$NATIVE_WORK/summary" DEVMON_DOMAIN_SUMMARY_DIR="$NATIVE_WORK/domain-summary"
export DEVMON_DPI_BUDGET_FILE="$NATIVE_WORK/budget" DEVMON_STATS_TODAY="$NATIVE_WORK/today"
export DEVMON_CONNTRACK="$NATIVE_WORK/conntrack" DEVMON_DNS_MAP="$NATIVE_WORK/map"
export DEVMON_DOMAIN_SOURCE="$NATIVE_WORK/source" DEVMON_DPI_MIN_FREE_KB=0
export STOP_LUA="${DEVMON_REAL_LUA:-${DEVMON_TEST_LUA:-lua}}" DEVMON_LUA_BIN="$NATIVE_WORK/lua-delay.sh"
case "$SHELL_BIN" in *.exe) STOP_LUA=$(cygpath -m "$STOP_LUA"); export STOP_LUA ;; esac
DPI_LUA="$ROOT/../ipk/data/usr/lib/lua/devmon/dpi.lua"
case "$SHELL_BIN" in *.exe) DPI_LUA=$(cygpath -m "$DPI_LUA") ;; esac
export DEVMON_DPI_LUA="$DPI_LUA"
mkdir -p "$WORK/detail" "$WORK/domains" "$WORK/summary" "$WORK/domain-summary"
echo 192.0.2.10 > "$WORK/wanted"
echo '192.0.2.10 100 100' > "$WORK/today"
: > "$WORK/map"; : > "$WORK/source"
cat > "$WORK/conntrack" <<'EOF'
ipv4 2 tcp 6 60 ESTABLISHED src=192.0.2.10 dst=192.0.2.1 sport=50000 dport=443 packets=1 bytes=100 src=192.0.2.1 dst=192.0.2.1 sport=443 dport=50000 packets=1 bytes=100 mark=0 use=1
EOF
echo release > "$WORK/fold.release"
run_ash "$NATIVE_WORK/run-dpi.sh" poll "$NATIVE_WORK/wanted" || fail 'initial DPI baseline failed'
rm -f "$WORK/fold.entered" "$WORK/fold.release" "$WORK/dpi/lastpoll"
sed 's/bytes=100/bytes=200/g' "$WORK/conntrack" > "$WORK/conntrack.next"
mv "$WORK/conntrack.next" "$WORK/conntrack"
run_ash "$NATIVE_WORK/run-dpi.sh" poll "$NATIVE_WORK/wanted" & poll=$!
until_file "$WORK/fold.entered"
[ -f "$WORK/fold.entered" ] || fail 'real fold delay not entered'
run_ash "$NATIVE_WORK/run-dpi.sh" cleanup & cleanup=$!
sleep 1
kill -0 "$cleanup" 2>/dev/null || fail 'cleanup overtook active fold'
echo release > "$WORK/fold.release"
wait "$poll" || fail 'delayed poll failed'
wait "$cleanup" || fail 'serialized cleanup failed'
[ ! -d "$WORK/dpi" ] || fail 'late DPI commit recreated cleaned directory'
awk -F '\t' '{down+=$4; up+=$5} END {exit !(down==100 && up==100)}' \
    "$WORK/detail"/*.tsv || fail 'cleanup lost final DPI delta'
echo 'real DPI delayed fold and direct cleanup serialization PASS'

# Exercise the actual legacy writer locks. Direct stop cannot release markers
# or publish stopped while an apply transaction is still inside its boundary.
for owner in policy sqm; do
    awk '/^with_.*_writer\(\)/ {printing=1} printing {print} printing && /^}/ {exit}' \
        "$ROOT/../ipk/data/usr/bin/devmon-$owner.sh" > "$WORK/$owner-writer.sh"
    cat >> "$WORK/$owner-writer.sh" <<EOF
STATE_DIR="\$STOP_WORK/$owner-state"
change() { echo ready > "\$STOP_WORK/$owner.entered"; sleep 3; echo committed > "\$STOP_WORK/$owner.committed"; }
release() { [ -f "\$STOP_WORK/$owner.committed" ] || return 8; echo cleaned > "\$STOP_WORK/$owner.cleaned"; }
with_${owner}_writer "\$1"
EOF
    run_ash "$NATIVE_WORK/$owner-writer.sh" change & apply_pid=$!
    until_file "$WORK/$owner.entered"
    run_ash "$NATIVE_WORK/$owner-writer.sh" release & stop_pid=$!
    wait "$apply_pid" || fail "$owner apply failed"
    wait "$stop_pid" || fail "$owner direct stop overtook apply"
    [ -f "$WORK/$owner.cleaned" ] || fail "$owner stop did not finish"
done
echo 'direct legacy owner stop waits for active apply transaction PASS'

if [ -r /proc/$$/stat ] && run_ash -c 'kill -l' | grep -q STOP; then
    cat > "$WORK/old-loop.sh" <<'EOF'
(sleep 3; echo committed > "$STOP_WORK/old.commit") &
echo "$$" > "$STOP_WORK/main.pid"
wait
EOF
    seed
    rm -f "$WORK/main.pid"
    run_ash "$NATIVE_WORK/old-loop.sh" & old=$!
    until_file "$WORK/main.pid"
    entry stop || fail 'old-generation tree stop failed'
    wait "$old" 2>/dev/null || :
    [ -f "$WORK/old.commit" ] || fail 'old child lost final commit'
    rm -f "$WORK/main.pid"
    echo 'old daemon descendant freeze and drain PASS'

    # Deployment invokes the new quiesce entry BEFORE the old prerm. Retain
    # ownership and data here; the package hook runs only after all descendants
    # have finished, including an old child without fd8.
    seed
    rm -f "$WORK/main.pid" "$WORK/old.commit"
    run_ash "$NATIVE_WORK/old-loop.sh" & old=$!
    until_file "$WORK/main.pid"
    entry quiesce || fail 'pre-upgrade quiesce failed'
    wait "$old" 2>/dev/null || :
    [ -f "$WORK/old.commit" ] || fail 'pre-upgrade quiesce lost old final child write'
    kept
    ! grep -q '^cleanup ' "$WORK/calls" || fail 'quiesce released data or kernel ownership'
    rm -f "$WORK/main.pid"
    STOP_NOT_FOUND=1 entry stop || fail 'old hook after quiesce could not finish cleanup'
    echo 'first-upgrade quiesce precedes old hook without losing final writes PASS'
else
    echo 'SKIP old-generation /proc identity and SIGSTOP freeze require Linux BusyBox'
fi
echo 'service stop tests PASSED'

#!/bin/sh
# Behavior tests for the switch combinations in /etc/init.d/devmon.
#
# The plan for 0.7.0 requires that the two switches be provably independent:
# "两个开关的四种组合各自该有哪些内核对象". The engines are already covered
# individually (policy-behavior-tests.sh, sqm-state-tests.sh), but the code that
# DECIDES which engine to start — start_service() in the init script — had no
# test at all. That is exactly the layer where the old bug lived: blocking and
# shaping shared one UCI value, so the device "block" button silently started
# total-bandwidth shaping.
#
# The public entries run through the observed router rc.common fixture. Its
# procd API dependency records service submissions and kills, and UCI/owner
# binaries are isolated fixtures. This covers the wrapper that continues after
# a failed start_service/stop_service and can otherwise swallow their result.
#
# Two guards keep this off a real system, matching the other suites: uci and the
# engine binaries are reached through PATH stubs, and the engine names are the
# real ones but every invocation is recorded by a stub rather than executed.
set -u

ROOT="$(cd "$(dirname "$0")" && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT INT TERM
export DEVMON_TEST_LIFECYCLE_ROOT="$WORK"
export DEVMON_SERVICE_LOCK="$WORK/service.lock"
BIN="$WORK/bin"
mkdir -p "$BIN" "$WORK/lib/functions" "$WORK/etc/rc.d"
LUA_BIN="${DEVMON_TEST_LUA:-lua}"
command -v "$LUA_BIN" >/dev/null 2>&1 || { echo 'FATAL: Lua 5.1 required for procd JSON fixture'; exit 1; }

INIT_SCRIPT="$ROOT/../ipk/data/etc/init.d/devmon"
CALL_LOG="$WORK/calls.log"
UCI_STATE="$WORK/uci.state"

failures=0
checkpoint=0
fail() { echo "  FAIL: $1"; failures=$((failures + 1)); }
begin() { echo "=== $1 ==="; checkpoint=$failures; }
finish() {
    if [ "$failures" -eq "$checkpoint" ]; then echo "  ok: $1"; else echo "  section failed: $1"; fi
    echo
}

# --------------------------------------------------------- framework fixture ---
cp "$ROOT/fixtures/rc.common-devmon" "$WORK/rc.common"
IPKG_INSTROOT="$WORK" sh "$WORK/rc.common" --prepare-procd || exit 1
cat > "$WORK/lib/functions.sh" <<'STUB'
list_contains() {
    local list
    eval "list=\${$1}"
    case " $list " in *" $2 "*) return 0 ;; *) return 1 ;; esac
}
flock() { printf 'PROCD lock\n' >> "$CALL_LOG"; return 0; }
ubus() {
    [ "$1" != -t ] || shift 2
    if [ "${START_DELETE_RACE:-}" != "" ]; then
        if [ "$3" = list ]; then
            if [ ! -f "$WORK/race.deleted" ] || [ "$START_DELETE_RACE" = present ]; then
                printf '{"service":{"instances":{"collector":{"pid":2147483647}}}}\n'
            else
                printf '{}\n'
            fi
            return 0
        fi
        if [ "$3" = delete ]; then
            : > "$WORK/race.deleted"
            return 252
        fi
    fi
    if [ "$3" = list ]; then printf '{}\n'; return 0; fi
    printf 'PROCD %s %s\n' "$([ "$3" = delete ] && echo kill || echo close)" "$3" >> "$CALL_LOG"
    printf '%s\n' "$4" > "$WORK/submission.json"
    [ "${FAIL_UBUS:-}" != "$3" ] || {
        echo "injected ubus $3 failure" >&2
        return 9
    }
    printf '%s\n' "$3" >> "$WORK/accepted"
    return 0
}
jsonfilter() {
    local reply
    reply=$(cat)
    case "$2:$reply" in
        '@.*.instances.*.pid:'*'"pid":2147483647'*) echo 2147483647 ;;
        '@.*:'*'"service"'*) echo service ;;
    esac
    return 0
}
cut() {
    case "$*" in "-d  -f1 /proc/uptime") echo 100; return 0 ;; esac
    command cut "$@"
}
STUB
: > "$WORK/lib/functions/service.sh"

# The init script is invoked as "/bin/sh /usr/bin/devmon-....sh", i.e. by absolute
# path, so a PATH stub cannot intercept it. The copy under test rewrites just that
# prefix to point at the stub directory: the control flow (which switch starts
# which engine, and which cleanup always runs) is preserved verbatim, only the
# binary location is rebound. Every other absolute path is left untouched, so the
# assertions still describe the real decision logic.
#
# The framework sources this isolated copy, so the installed shebang is never
# executed. Every executable owner path is rebound before any entry is called.
sed -e '1s|.*|#!/bin/sh|' -e "s|/usr/bin/devmon-|$BIN/devmon-|g" \
    "$INIT_SCRIPT" > "$WORK/init.under.test"
grep -q "$BIN/devmon-policy.sh" "$WORK/init.under.test" \
    || { echo "FATAL: path rebinding did not apply; the test would silently stub nothing"; exit 1; }

# ------------------------------------------------------------------ uci stub ---
# Answers "uci -q get devmon.<section>.<option>" from a two-line state file, and
# records every call. Anything unset returns empty with exit 0, which is what a
# missing UCI option looks like in practice (`uci -q get` on a missing option
# exits 1 in the real tool, but the init script only ever compares the string, so
# empty is the honest stand-in for "not configured").
cat > "$BIN/uci" <<'STUB'
#!/bin/sh
echo "uci $*" >> "$CALL_LOG"
case "$1" in
    -q) shift ;;
esac
[ "$1" = "get" ] || exit 0
key="$2"
case "$key" in
    devmon.block.enabled)  cat "$UCI_STATE.block" 2>/dev/null ;;
    devmon.policy.enabled) cat "$UCI_STATE.policy" 2>/dev/null ;;
    devmon.main.engine)    cat "$UCI_STATE.engine" 2>/dev/null ;;
    *) exit 0 ;;
esac
exit 0
STUB

# --------------------------------------------------------------- engine stubs ---
# Each engine records how it was invoked. "stop" and "loop" are the only two the
# init script uses, and their presence or absence is the whole assertion.
for engine in devmon-policy.sh devmon-sqm.sh devmon-net.sh devmon-collect.sh devmon-watch.sh; do
    cat > "$BIN/$engine" <<STUB
#!/bin/sh
echo "$engine \$*" >> "\$CALL_LOG"
[ "\${FAIL_OWNER:-}" != "$engine" ] || { echo "$engine fixture cleanup failure" >&2; exit 7; }
exit 0
STUB
    chmod +x "$BIN/$engine"
done
chmod +x "$BIN/uci"

export CALL_LOG UCI_STATE WORK BIN
export PATH="$BIN:$PATH"

# Run the public start entry with the two switches set to the given values.
run_start() {
    block="$1"
    policy="$2"
    printf '%s' "$block" > "$UCI_STATE.block"
    printf '%s' "$policy" > "$UCI_STATE.policy"
    # The third argument selects the enforcement generation; legacy is the
    # default the matrix above was written against, and the net cases pass
    # "net" explicitly.
    printf '%s' "${3:-legacy}" > "$UCI_STATE.engine"
    : > "$CALL_LOG"
    run_entry start 2>"$WORK/start.err"
}

run_entry() {
    : > "$WORK/accepted"
    IPKG_INSTROOT="$WORK" sh "$WORK/rc.common" "$WORK/init.under.test" "$@"
}

instances_containing() {
    grep "^INSTANCE .*$1" "$CALL_LOG" 2>/dev/null
}

# ============================================================ the matrix =======

begin "block=0 shaping=0: neither enforcement engine is started"
run_start 0 0
if instances_containing "devmon-policy.sh loop" >/dev/null; then
    fail "block engine started with devmon.block.enabled=0"
fi
if instances_containing "devmon-sqm.sh loop" >/dev/null; then
    fail "shaper started with devmon.policy.enabled=0"
fi
# Turning shaping off must actively release queues, so the stop call is expected.
grep -q "^devmon-sqm.sh stop" "$CALL_LOG" || fail "shaping was off but its queues were not released"
# The retired per-member path is always stopped so an upgrade cannot strand it.
grep -q "^devmon-policy.sh stop" "$CALL_LOG" || fail "retired member-shaping path was not stopped on start"
finish "both off: no engine instance, both cleanups still run"

begin "block=1 shaping=0: only the block engine runs"
run_start 1 0
instances_containing "devmon-policy.sh loop" >/dev/null || fail "block engine did not start"
instances_containing "devmon-sqm.sh loop" >/dev/null && fail "blocking also started the shaper"
grep -q "^devmon-sqm.sh stop" "$CALL_LOG" || fail "shaping was off but its queues were not released"
finish "blocking alone starts only the block engine"

begin "block=0 shaping=1: only the shaper runs"
run_start 0 1
instances_containing "devmon-sqm.sh loop" >/dev/null || fail "shaper did not start"
instances_containing "devmon-policy.sh loop" >/dev/null && fail "shaping also started the block engine"
finish "shaping alone starts only the shaper"

begin "block=1 shaping=1: both engines run"
run_start 1 1
instances_containing "devmon-policy.sh loop" >/dev/null || fail "block engine did not start"
instances_containing "devmon-sqm.sh loop" >/dev/null || fail "shaper did not start"
grep -q "^devmon-sqm.sh stop" "$CALL_LOG" && fail "shaping was on but its queues were still released"
finish "both on: both engines run"

begin "the collector and recorder always run, whatever the switches say"
for combo in "0 0" "1 0" "0 1" "1 1"; do
    set -- $combo
    run_start "$1" "$2"
    instances_containing "devmon-collect.sh" >/dev/null || fail "collector not started with block=$1 shaping=$2"
    instances_containing "devmon-watch.sh" >/dev/null || fail "recorder not started with block=$1 shaping=$2"
done
finish "monitoring is independent of both enforcement switches"

# --------------------------------------------------------------- net engine --- #
# engine=net is a third, mutually exclusive generation: one loop owns shaping,
# blocking and hardware groups together. The two legacy loops must not run
# beside it, or two writers end up on the same chains and devices.

begin "engine=net: the unified loop starts and both legacy loops stop"
run_start 1 1 net
instances_containing "devmon-net.sh loop" >/dev/null || fail "unified engine did not start"
instances_containing "devmon-policy.sh loop" >/dev/null && fail "legacy block engine ran beside the unified engine"
instances_containing "devmon-sqm.sh loop" >/dev/null && fail "legacy shaper ran beside the unified engine"
# The legacy engines must be released explicitly: switching generations leaves
# their chains and qdiscs behind otherwise.
grep -q "^devmon-policy.sh stop" "$CALL_LOG" || fail "legacy block objects were not released"
grep -q "^devmon-sqm.sh stop" "$CALL_LOG" || fail "legacy shaping objects were not released"
finish "net is the single writer"

begin "engine=net ignores the two legacy switches"
# net is itself the opt-in; the old switches describe the legacy generation and
# must not gate the unified loop, or switching to net with both switches off
# would silently run nothing.
run_start 0 0 net
instances_containing "devmon-net.sh loop" >/dev/null \
    || fail "unified engine skipped because the legacy switches were off"
finish "the unified engine does not depend on legacy switches"

begin "engine=legacy: the unified engine is released first"
run_start 1 1 legacy
instances_containing "devmon-net.sh loop" >/dev/null && fail "unified engine ran under engine=legacy"
grep -q "^devmon-net.sh stop" "$CALL_LOG" || fail "unified engine objects were not released on the way back"
instances_containing "devmon-policy.sh loop" >/dev/null || fail "legacy block engine did not start"
finish "switching back releases the unified engine"

begin "stop_service releases its own objects and never leaves enforcement behind"
: > "$CALL_LOG"
run_entry stop 2>/dev/null
grep -q "^devmon-policy.sh stop" "$CALL_LOG" || fail "stop did not release the block chain"
grep -q "^devmon-sqm.sh stop" "$CALL_LOG" || fail "stop did not release the shaping queues"
grep -q "^devmon-net.sh stop" "$CALL_LOG" || fail "stop did not release the unified engine"
grep -q "^devmon-collect.sh cleanup" "$CALL_LOG" || fail "stop did not remove the collector's counting chain"
finish "stopping the service releases block, shaping and counting objects"

begin "failed transition cleanup prevents every mutually exclusive loop"
for owner in devmon-policy.sh devmon-sqm.sh; do
    FAIL_OWNER="$owner" run_start 1 1 net
    [ "$?" -ne 0 ] || fail "$owner failed net transition returned success"
    instances_containing 'devmon-net.sh loop' >/dev/null && fail "net loop started after $owner cleanup failure"
    grep -q "$owner stop failed" "$WORK/start.err" || fail "$owner cleanup reason was suppressed"
done
FAIL_OWNER=devmon-net.sh run_start 1 1 legacy
[ "$?" -ne 0 ] || fail "failed net cleanup returned success"
instances_containing 'devmon-policy.sh loop' >/dev/null && fail "legacy block loop started after net failure"
instances_containing 'devmon-sqm.sh loop' >/dev/null && fail "legacy shaper loop started after net failure"
FAIL_OWNER=devmon-sqm.sh run_start 1 0 legacy
[ "$?" -ne 0 ] || fail "disabled shaper cleanup failure returned success"
instances_containing 'devmon-policy.sh loop' >/dev/null && fail "block loop started before all cleanup completed"
run_start 1 1 net || fail "successful transition retry failed"
finish "failed release blocks conflicting loops and a retry starts normally"

begin "stop attempts every owner and returns aggregate failure"
for owner in devmon-collect.sh devmon-net.sh devmon-policy.sh devmon-sqm.sh; do
    : > "$CALL_LOG"
    FAIL_OWNER="$owner" run_entry stop 2>"$WORK/stop.err"
    [ "$?" -ne 0 ] || fail "$owner stop failure was swallowed"
    for expected in devmon-collect.sh devmon-net.sh devmon-policy.sh devmon-sqm.sh; do
        grep -q "^$expected " "$CALL_LOG" || fail "$owner failure prevented $expected cleanup"
    done
    grep -q "$owner.*failed" "$WORK/stop.err" || fail "$owner stop failure lacked stderr"
    grep -q '^PROCD kill ' "$CALL_LOG" || fail "failed cleanup skipped process termination"
done
run_entry stop || fail "stop retry failed"
finish "independent releases continue after a failure"

begin "restart and reload refuse a new start after failed stop"
for entry in restart reload; do
    for owner in devmon-collect.sh devmon-net.sh devmon-policy.sh devmon-sqm.sh; do
        : > "$CALL_LOG"
        FAIL_OWNER="$owner" run_entry "$entry" 2>"$WORK/stop.err"
        [ "$?" -ne 0 ] || fail "$entry swallowed $owner cleanup failure"
        grep -q '^INSTANCE ' "$CALL_LOG" && fail "$entry started writers after failed stop"
        grep -q '^PROCD open ' "$CALL_LOG" && fail "$entry submitted start after failed stop"
        grep -q '^PROCD kill ' "$CALL_LOG" || fail "$entry failed to terminate the old service"
    done
    : > "$CALL_LOG"
    run_entry "$entry" || fail "$entry success retry failed"
    instances_containing 'devmon-net.sh loop' >/dev/null || fail "$entry retry did not start net"
done
finish "public restart/reload preserve failed cleanup and allow successful retries"

begin "boot and shutdown propagate their delegated lifecycle result"
for entry in start boot; do
    : > "$CALL_LOG"
    FAIL_OWNER=devmon-policy.sh run_entry "$entry" 2>"$WORK/start.err"
    [ "$?" -ne 0 ] || fail "$entry swallowed cleanup failure"
    grep -q '^INSTANCE ' "$CALL_LOG" && fail "$entry prepared writers after failed cleanup"
    grep -q '^PROCD close set$' "$CALL_LOG" && fail "$entry submitted an empty service after failed cleanup"
    run_entry "$entry" || fail "$entry retry failed"
done
: > "$CALL_LOG"
FAIL_OWNER=devmon-net.sh run_entry shutdown 2>"$WORK/stop.err"
[ "$?" -ne 0 ] || fail "shutdown swallowed cleanup failure"
grep -q '^PROCD kill ' "$CALL_LOG" || fail "shutdown skipped termination"
run_entry shutdown || fail "shutdown retry failed"
finish "public boot/shutdown preserve start/stop failures"

begin "actual ubus set and delete failures survive the complete procd dispatcher"
for entry in start boot stop shutdown restart reload; do
  for operation in set delete; do
    case "$entry:$operation" in start:delete|boot:delete|stop:set|shutdown:set) continue ;; esac
    : > "$CALL_LOG"
    FAIL_UBUS="$operation" run_entry "$entry" 2>"$WORK/ubus.err"
    rc=$?
    [ "$rc" = 9 ] || fail "$entry did not retain actual ubus $operation rc9 (got $rc)"
    grep -q "devmon: procd $operation failed (9)" "$WORK/ubus.err" || fail "$entry lacked ubus reason"
    grep -qx set "$WORK/accepted" && fail "$entry accepted a writer after rejected $operation"
    case "$entry:$operation" in
        restart:delete|reload:delete) grep -q '^PROCD close set$' "$CALL_LOG" && fail "$entry submitted set after delete failure" ;;
    esac
    run_entry "$entry" || fail "$entry did not recover after ubus retry"
    grep -qx "$operation" "$WORK/accepted" || fail "$entry retry never reached ubus"
  done
done
finish "set/delete failures block new writers and successful retries traverse real JSON and locks"

begin "start reconciles NOT_FOUND only after proving the old service disappeared"
for race in absent present; do
    rm -f "$WORK/race.deleted"
    START_DELETE_RACE="$race" run_start 1 1 net
    rc=$?
    if [ "$race" = absent ]; then
        [ "$rc" = 0 ] || fail "start rejected an already-exited instance ($rc)"
        instances_containing 'devmon-net.sh loop' >/dev/null || fail "start skipped replacement after confirmed absence"
    else
        [ "$rc" = 252 ] || fail "start accepted contradictory NOT_FOUND ($rc)"
        grep -qx set "$WORK/accepted" && fail "start submitted replacement while old service remained"
    fi
done
rm -f "$WORK/race.deleted"
finish "confirmed absence permits start; contradictory NOT_FOUND still fails"

echo "----------------------------------------"
if [ "$failures" -eq 0 ]; then
    echo "init switch tests PASSED"
    exit 0
fi
echo "init switch tests FAILED: $failures failure(s)"
exit 1

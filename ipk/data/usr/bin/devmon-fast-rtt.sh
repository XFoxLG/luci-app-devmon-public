#!/bin/sh
# devmon-fast-rtt.sh: one bounded, parallel RTT round for the adaptive shaper.
#
# The normal five-second watcher remains the outage recorder. This helper is
# deliberately narrower and only runs while the unified engine sees WAN load:
# it sends one echo per configured public target at the same time and
# emits the same target:failed:rtt detail shape that devmon-autorate.sh already
# consumes. It never writes tc or firewall state.
#
# Usage:
#   devmon-fast-rtt.sh sample "<targets>" <timeout-seconds>
#
# Output (one line):
#   <ok> <total> <avg_ms> <max_ms> <target:failed:rtt,...>
#
# Lua/nixio uses one socket for the round. Pure ash remains the fallback when
# raw sockets or the existing Lua library are unavailable.

set -u

PING_CMD="${DEVMON_FAST_PING_CMD:-ping}"
TMP_BASE="${DEVMON_FAST_TMPDIR:-${TMPDIR:-/tmp}}"
LUA_CMD="${DEVMON_FAST_LUA_CMD:-lua}"
LUA_SCRIPT="${DEVMON_FAST_LUA_SCRIPT:-/usr/lib/lua/devmon/fast_rtt.lua}"
BACKEND="${DEVMON_FAST_BACKEND:-auto}"

fail_usage() {
    printf 'usage: %s sample "<ipv4-targets>" <timeout-seconds>\n' "$0" >&2
    exit 1
}

valid_ipv4() {
    printf '%s\n' "$1" | awk '
        BEGIN { ok = 0 }
        {
            if (NF != 1 || $1 !~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/) exit
            split($1, p, ".")
            for (i = 1; i <= 4; i++) if ((p[i] + 0) < 0 || (p[i] + 0) > 255) exit
            ok = 1
        }
        END { exit(ok ? 0 : 1) }
    '
}

cmd_sample() {
    targets=${1:-}
    timeout=${2:-1}
    case "$timeout" in ''|*[!0-9]*) timeout=1 ;; esac
    [ "$timeout" -ge 1 ] || timeout=1
    [ "$timeout" -le 5 ] || timeout=5

    case "$BACKEND" in auto|ash|lua) ;; *) return 2 ;; esac
    # An injected ping command is an explicit test/diagnostic dependency; do not
    # accidentally send real raw traffic when a fixture supplies a fake ping.
    if [ "$BACKEND" = "lua" ] || { [ "$BACKEND" = "auto" ] && [ -z "${DEVMON_FAST_PING_CMD:-}" ]; }; then
        if [ -r "$LUA_SCRIPT" ] && command -v "$LUA_CMD" >/dev/null 2>&1; then
            "$LUA_CMD" "$LUA_SCRIPT" sample "$targets" "$timeout"
            lua_rc=$?
            # Exit 2 means no packet was sent. A measured timeout is exit 0,
            # and errors after sending are exit 3: neither is silently retried.
            [ "$lua_rc" -eq 2 ] || return "$lua_rc"
        fi
        [ "$BACKEND" != "lua" ] || return 2
    fi

    command -v "$PING_CMD" >/dev/null 2>&1 || return 2

    mkdir -p "$TMP_BASE" 2>/dev/null || return 2
    work=$(mktemp -d "$TMP_BASE/devmon-fast-rtt.XXXXXX") || return 2
    trap 'rm -rf "$work" 2>/dev/null' EXIT HUP INT TERM

    index=0
    pids=""
    files=""
    for target in $targets; do
        valid_ipv4 "$target" || continue
        [ "$index" -lt 64 ] || break
        index=$((index + 1))
        file="$work/$index.out"
        files="$files $file"
        {
            printf 'TARGET\t%s\n' "$target"
            "$PING_CMD" -c 1 -W "$timeout" -s 8 "$target" 2>/dev/null
        } > "$file" &
        pids="$pids $!"
    done

    for pid in $pids; do
        wait "$pid" 2>/dev/null || :
    done

    if [ -z "$files" ]; then
        printf '0 1 0 0 -\n'
        return 0
    fi

    # shellcheck disable=SC2086  # files is a private list of generated paths
    awk '
        function flush_target() {
            if (target == "") return
            if (have_rtt) {
                detail = detail (detail == "" ? "" : ",") target ":0:" rtt
                ok++
                sum += rtt
                if (rtt > maximum) maximum = rtt
            } else {
                detail = detail (detail == "" ? "" : ",") target ":1:-"
            }
            total++
            target = ""
            have_rtt = 0
            rtt = 0
        }
        FILENAME != previous_file {
            flush_target()
            previous_file = FILENAME
        }
        $1 == "TARGET" {
            target = $2
            next
        }
        target != "" {
            for (i = 1; i <= NF; i++) {
                if ($i ~ /^time=/) {
                    value = substr($i, 6)
                    sub(/ms$/, "", value)
                    if (value ~ /^[0-9]+([.][0-9]+)?$/) {
                        rtt = value + 0
                        have_rtt = 1
                    }
                }
            }
        }
        END {
            flush_target()
            average = ok > 0 ? int(sum / ok + 0.5) : 0
            if (detail == "") detail = "-"
            printf "%d %d %d %d %s\n", ok, total, average, maximum, detail
        }
    ' $files
}

case "${1:-}" in
    sample)
        shift
        cmd_sample "$@"
        ;;
    *)
        fail_usage
        ;;
esac

#!/bin/sh
# luci-app-devmon outage recorder.
# Observes WAN / public reachability / DNS / HTTP layers plus system pressure,
# keeps a bounded in-RAM history, and stores bounded evidence files for
# confirmed outages. It NEVER reboots, restarts interfaces, flushes conntrack
# or changes firewall/network configuration.
#
# Environment overrides for behavior tests:
#   DEVMON_WATCH_DIR  DEVMON_CONNTRACK  DEVMON_UPTIME  DEVMON_BOOT_FILE
#   DEVMON_MEMINFO  DEVMON_LOADAVG  DEVMON_SOFTNET  DEVMON_NFQUEUE
#   DEVMON_NETDEV  DEVMON_ARP  DEVMON_BRIDGE_CMD  DEVMON_IW_CMD
#   DEVMON_WIRELESS_ROOT
#   DEVMON_PS_CMD  DEVMON_IPTABLES_SAVE_CMD  DEVMON_LSMOD_CMD
#   DEVMON_HNAT_PATH  DEVMON_FINGERPRINT_CACHE_SECONDS
#   DEVMON_WATCH_SWEEP=0 skips the stale-instance scan (see below)

WDIR="${DEVMON_WATCH_DIR:-/tmp/devmon/watch}"
CT_FILE="${DEVMON_CONNTRACK:-/proc/net/nf_conntrack}"
CT_STAT_FILE="${DEVMON_CONNTRACK_STAT:-/proc/net/stat/nf_conntrack}"
CT_COUNT_FILE="${DEVMON_CT_COUNT_FILE:-/proc/sys/net/netfilter/nf_conntrack_count}"
CT_MAX_FILE="${DEVMON_CT_MAX_FILE:-/proc/sys/net/netfilter/nf_conntrack_max}"
UPTIME_FILE="${DEVMON_UPTIME:-/proc/uptime}"
BOOT_FILE="${DEVMON_BOOT_FILE:-/proc/sys/kernel/random/boot_id}"
MEMINFO="${DEVMON_MEMINFO:-/proc/meminfo}"
LOADAVG="${DEVMON_LOADAVG:-/proc/loadavg}"
SOFTNET="${DEVMON_SOFTNET:-/proc/net/softnet_stat}"
NFQUEUE="${DEVMON_NFQUEUE:-/proc/net/netfilter/nfnetlink_queue}"
NETDEV_FILE="${DEVMON_NETDEV:-/proc/net/dev}"
ARP_FILE="${DEVMON_ARP:-/proc/net/arp}"
BRIDGE_CMD="${DEVMON_BRIDGE_CMD:-bridge}"
BRCTL_CMD="${DEVMON_BRCTL_CMD:-brctl}"
IW_CMD="${DEVMON_IW_CMD:-iw}"
IWCONFIG_CMD="${DEVMON_IWCONFIG_CMD:-iwconfig}"
WIRELESS_ROOT="${DEVMON_WIRELESS_ROOT:-/sys/class/net}"
FAST_RTT_ERROR="${DEVMON_FAST_RTT_ERROR:-/tmp/devmon/net/fast-rtt-error.tsv}"
WAN_CAPTURE_SCRIPT="${DEVMON_WAN_CAPTURE_SCRIPT:-/usr/bin/devmon-wan-capture.sh}"
wan_capture_pid=""

RING="$WDIR/ram.tsv"
WSTATUS="$WDIR/status.json"
WSTATUS_TMP="$WDIR/status.json.tmp"
ACTIVITY_SOURCE="${DEVMON_ACTIVITY_HISTORY_PATH:-/tmp/devmon/activity.tsv}"
ACTIVITY_DEVICE_SOURCE="${DEVMON_ACTIVITY_DEVICE_HISTORY_PATH:-/tmp/devmon/activity-devices.tsv}"
ACTIVITY_DEVICE_PREVIOUS="${DEVMON_ACTIVITY_DEVICE_PREVIOUS_PATH:-/tmp/devmon/activity-devices.previous.tsv}"
ACTIVITY_LEASE_SOURCE="${DEVMON_ACTIVITY_LEASE_PATH:-/tmp/devmon/activity-leases.tsv}"
ACTIVITY_WIFI_SOURCE="${DEVMON_ACTIVITY_WIFI_HISTORY_PATH:-/tmp/devmon/activity-wifi.tsv}"
MARKS="$WDIR/marks"
SPOOL="$WDIR/spool"
OVERFLOW="$WDIR/overflow"
LOG_FILE="$WDIR/watch.log"
LUA_SCRIPT="${DEVMON_LUA_SCRIPT:-/usr/lib/lua/devmon/diagnostics.lua}"
LUA_BIN="${DEVMON_LUA_BIN:-lua}"
CLOCK_DATE_CMD="${DEVMON_CLOCK_DATE_CMD:-date}"
CLOCK_RECOVER_ROUNDS="${DEVMON_CLOCK_RECOVER_ROUNDS:-10}"
case "$CLOCK_RECOVER_ROUNDS" in ''|*[!0-9]*) CLOCK_RECOVER_ROUNDS=10 ;; esac
[ "$CLOCK_RECOVER_ROUNDS" -ge 1 ] || CLOCK_RECOVER_ROUNDS=10

# Command overrides (tests inject stubs without relying on PATH).
UCI_CMD="${DEVMON_UCI_CMD:-uci}"
IP_CMD="${DEVMON_IP_CMD:-ip}"
UBUS_CMD="${DEVMON_UBUS_CMD:-ubus}"
JSONFILTER_CMD="${DEVMON_JSONFILTER_CMD:-jsonfilter}"
PING_CMD="${DEVMON_PING_CMD:-ping}"
NSLOOKUP_CMD="${DEVMON_NSLOOKUP_CMD:-nslookup}"
CURL_CMD="${DEVMON_CURL_CMD:-curl}"
TIMEOUT_CMD="${DEVMON_TIMEOUT_CMD:-timeout}"
LOGREAD_CMD="${DEVMON_LOGREAD_CMD:-logread}"
RUNTIME_CMD="${DEVMON_RUNTIME_CMD:-/usr/libexec/devmon/devmon-runtime}"
PS_CMD="${DEVMON_PS_CMD:-ps}"
IPTABLES_SAVE_CMD="${DEVMON_IPTABLES_SAVE_CMD:-iptables-save}"
LSMOD_CMD="${DEVMON_LSMOD_CMD:-lsmod}"
HNAT_PATH="${DEVMON_HNAT_PATH:-/sys/kernel/debug/hnat/hnat_entry}"
FINGERPRINT_CACHE="$WDIR/fingerprint.cache"
FINGERPRINT_CACHE_SECONDS="${DEVMON_FINGERPRINT_CACHE_SECONDS:-60}"
case "$FINGERPRINT_CACHE_SECONDS" in ''|*[!0-9]*) FINGERPRINT_CACHE_SECONDS=60 ;; esac
[ "$FINGERPRINT_CACHE_SECONDS" -ge 1 ] \
    && [ "$FINGERPRINT_CACHE_SECONDS" -le 3600 ] || FINGERPRINT_CACHE_SECONDS=60

cfg_get() {
    value=$("$UCI_CMD" -q get "devmon.main.$1" 2>/dev/null)
    [ -n "$value" ] || value="$2"
    printf '%s' "$value"
}
list_configured() {
    case "$1" in
        *[![:space:]]*) return 0 ;;
        *) return 1 ;;
    esac
}
clamp_int() {
    awk -v v="$1" -v lo="$2" -v hi="$3" 'BEGIN{
        if (v + 0 != v) v = lo + 0
        if (v < lo) v = lo
        if (v > hi) v = hi
        printf "%d", v
    }'
}
now_mono() { cut -d' ' -f1 "$UPTIME_FILE" 2>/dev/null; }
now_mono_int() {
    awk -v m="$(cut -d' ' -f1 "$UPTIME_FILE" 2>/dev/null)" 'BEGIN{printf "%d", m + 0}'
}
sleep_for_ms() {
    watch_sleep_ms=${1:-0}
    case "$watch_sleep_ms" in ''|*[!0-9]*) watch_sleep_ms=0 ;; esac
    [ "$watch_sleep_ms" -gt 0 ] || return 0
    [ "${watch_stopping:-0}" = 0 ] || return 0
    if [ "${watch_main_sleep_pid+x}" = x ]; then
        watch_sleep_child=""
        trap '[ -z "$watch_sleep_child" ] || kill "$watch_sleep_child" 2>/dev/null; [ -z "$watch_sleep_child" ] || wait "$watch_sleep_child" 2>/dev/null; exit 0' TERM INT HUP
        sleep "$(printf '%s.%03d' "$((watch_sleep_ms / 1000))" "$((watch_sleep_ms % 1000))")" &
        watch_sleep_child=$!
        if wait "$watch_sleep_child"; then return 0; fi
        sleep "$((watch_sleep_ms / 1000 + 1))" & watch_sleep_child=$!
        wait "$watch_sleep_child"
        return $?
    fi
    if [ -x "$RUNTIME_CMD" ]; then
        "$RUNTIME_CMD" sleep-ms "$watch_sleep_ms" 2>/dev/null && return 0
    fi
    watch_whole=$((watch_sleep_ms / 1000))
    watch_fraction=$((watch_sleep_ms % 1000))
    if [ "$watch_fraction" -eq 0 ]; then
        sleep "$watch_whole"
        return
    fi
    watch_decimal=$(printf '%s.%03d' "$watch_whole" "$watch_fraction")
    sleep "$watch_decimal" 2>/dev/null || sleep "$((watch_whole + 1))"
}
san() { printf '%s' "$1" | tr -cd 'a-zA-Z0-9.:@/_-'; }
upstream_target_valid() {
    # Accept dotted-quad IPv4 only. The UCI value is administrator-controlled,
    # but every future ping is built by expansion, so validate before it can
    # ever reach the command line.
    [ -n "$1" ] || return 1
    [ "$(printf '%s' "$1" | tr -cd '0-9.')" = "$1" ] || return 1
    awk -v ip="$1" 'BEGIN {
        ok = 1
        n = split(ip, parts, ".")
        if (n != 4) ok = 0
        for (i = 1; i <= 4; i++) {
            if (parts[i] == "" || parts[i] ~ /[^0-9]/ || length(parts[i]) > 3 || parts[i] + 0 > 255) ok = 0
        }
        exit !ok
    }'
}

ip_http_target_valid() {
    # Literal IPv4 HTTP URLs only: no DNS, credentials or redirect following.
    case "$1" in http://*) : ;; *) return 1 ;; esac
    ip_authority=${1#http://}; ip_authority=${ip_authority%%/*}
    case "$1" in *[!a-zA-Z0-9./:_-]*) return 1 ;; esac
    ip_host=${ip_authority%%:*}
    upstream_target_valid "$ip_host" || return 1
    case "$ip_authority" in
        *:*)
            ip_port=${ip_authority#*:}
            case "$ip_port" in ''|*[!0-9]*) return 1 ;; esac
            [ "$ip_port" -ge 1 ] && [ "$ip_port" -le 65535 ] || return 1
            ;;
    esac
}

http_target_valid() {
    case "$1" in
        http://*|https://*) : ;;
        *) return 1 ;;
    esac
    case "$1" in
        *[!a-zA-Z0-9./:_?\&=%+#~-]*) return 1 ;;
    esac
    return 0
}

# Plugin-level hard deadline: run a command with a bounded wait (works without
# the busybox `timeout` applet). A stuck command is killed; never unbounded.
bounded_run() {
    # bounded_run <seconds> <outfile> <cmd...> -> exit code (124 on timeout)
    limit="$1"; out_file="$2"; shift 2
    : > "$out_file"
    "$@" > "$out_file" 2>&1 &
    bg_pid=$!
    waited=0
    while [ "$waited" -lt "$limit" ]; do
        kill -0 "$bg_pid" 2>/dev/null || break
        sleep 1
        waited=$((waited + 1))
    done
    if kill -0 "$bg_pid" 2>/dev/null; then
        kill "$bg_pid" 2>/dev/null
        wait "$bg_pid" 2>/dev/null
        return 124
    fi
    wait "$bg_pid" 2>/dev/null
    return $?
}

dns_bounded_run() {
    # The runtime helper owns the command child and its timeout signals.
    limit="$1"; out_file="$2"; shift 2
    : > "$out_file" || return 1
    case "$limit" in ''|*[!0-9]*|0) return 64 ;; esac
    [ -x "$RUNTIME_CMD" ] || return 69
    "$RUNTIME_CMD" run-timeout "$((limit * 1000))" "$@" \
        > "$out_file" 2>&1
}

probe_record() {
    # Keep recent samples in /tmp, then copy that bounded window into each event.
    probe_record_saved=0
    probe_lock_owned=0
    case "$4" in
        dns-local|dns-upstream)
            probe_file="$SPOOL/probe-dns.tsv"
            probe_ring="$WDIR/probe-dns.ring.tsv"
            ;;
        http|ip-http)
            probe_file="$SPOOL/probe-http.tsv"
            probe_ring="$WDIR/probe-http.ring.tsv"
            ;;
        *) return 0 ;;
    esac
    if [ "${18:-}" = lock-held ]; then
        probe_lock_owned=1
    else
        [ "${DEVMON_WATCH_MAIN_PID:-}" = "$(cat "$WDIR/watch.pid" 2>/dev/null)" ] \
            || return 0
        kill -0 "$DEVMON_WATCH_MAIN_PID" 2>/dev/null || return 0
        probe_lock_acquire || {
            [ -f "$SPOOL/event.meta" ] && : > "$SPOOL/probes.truncated"
            : > "$WDIR/probe-ring.truncated"
            return 0
        }
    fi
    probe_generation_field=""
    case "$4" in
        dns-local|dns-upstream) probe_generation_field=${DEVMON_WATCH_GENERATION:-} ;;
    esac
    probe_ring_row=$(printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\tpre' \
        "$1" "$2" "$3" "$4" "$5" "$6" "$7" "$8" "$9" \
        "${10}" "${11}" "${12}" "${13}" "${14}" "${15}" "${16}")
    if [ -n "$probe_generation_field" ]; then
        probe_ring_row=$(printf '%s\t%s' "$probe_ring_row" "$probe_generation_field")
    fi
    if ! printf '%s\n' "$probe_ring_row" >> "$probe_ring" 2>/dev/null; then
        : > "$WDIR/probe-ring.truncated"
    else
        chmod 600 "$probe_ring" 2>/dev/null || :
        probe_trim_file "$probe_ring" "$WDIR/probe-ring.truncated" || :
        probe_record_saved=1
    fi
    if [ -f "$SPOOL/event.meta" ] && [ ! -e "$SPOOL/probes.closed" ]; then
        probe_phase_for_start "$2"
        probe_row=$(printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s' \
            "$1" "$2" "$3" "$4" "$5" "$6" "$7" "$8" "$9" \
            "${10}" "${11}" "${12}" "${13}" "${14}" "${15}" "${16}" "$probe_phase")
        if [ -n "$probe_generation_field" ]; then
            probe_row=$(printf '%s\t%s' "$probe_row" "$probe_generation_field")
        fi
        if ! printf '%s\n' "$probe_row" >> "$probe_file" 2>/dev/null; then
            : > "$SPOOL/probes.truncated"
            probe_record_saved=0
        else
            chmod 600 "$probe_file" 2>/dev/null || :
            probe_trim_file "$probe_file" "$SPOOL/probes.truncated" || :
            probe_record_saved=1
        fi
    fi
    [ "$probe_lock_owned" = 1 ] || probe_lock_release
    return 0
}

probe_trim_file() {
    probe_trim_path="$1"
    probe_trim_marker="$2"
    [ -f "$probe_trim_path" ] || return 0
    probe_rows=$(wc -l < "$probe_trim_path" 2>/dev/null)
    probe_bytes=$(wc -c < "$probe_trim_path" 2>/dev/null)
    probe_rows=$((probe_rows + 0))
    probe_bytes=$((probe_bytes + 0))
    if [ "$probe_rows" -gt 128 ] || [ "$probe_bytes" -gt 16384 ]; then
        : > "$probe_trim_marker"
        chmod 600 "$probe_trim_marker" 2>/dev/null || :
        tail -n 96 "$probe_trim_path" > "$probe_trim_path.tmp.$$" 2>/dev/null \
            && chmod 600 "$probe_trim_path.tmp.$$" 2>/dev/null \
            && mv "$probe_trim_path.tmp.$$" "$probe_trim_path" 2>/dev/null || {
                rm -f "$probe_trim_path.tmp.$$" 2>/dev/null
                return 1
            }
    fi
}

probe_phase_for_start() {
    probe_phase=pre
    [ -f "$SPOOL/event.meta" ] && [ ! -e "$SPOOL/probes.closed" ] || return 0
    probe_event_started=$(sed -n 's/^started_mono=//p' "$SPOOL/event.meta" 2>/dev/null | head -n 1)
    if [ -n "$probe_event_started" ] && awk -v sample="$1" -v started="$probe_event_started" \
        'BEGIN { exit !(sample + 0 < started + 0) }'; then
        return 0
    fi
    probe_phase=during
    grep -q '"state":"recovering"' "$WSTATUS" 2>/dev/null && probe_phase=recovering
}

probe_lock_acquire() {
    exec 9>>"$WDIR/probe-record.lock" || return 1
    if [ "${1:-}" = nonblocking ]; then
        flock -n -x 9 2>/dev/null
    else
        flock -x 9 2>/dev/null
    fi
    lock_rc=$?
    [ "$lock_rc" = 0 ] || exec 9>&-
    return "$lock_rc"
}

probe_lock_release() {
    flock -u 9 2>/dev/null || :
    exec 9>&-
}

probe_generation_start() {
    probe_lock_acquire || return 1
    probe_generation_tmp=$(mktemp "$WDIR/watch.generation.XXXXXX") || {
        probe_lock_release
        return 1
    }
    DEVMON_WATCH_GENERATION=${probe_generation_tmp##*/}
    if ! printf '%s\n' "$DEVMON_WATCH_GENERATION" > "$probe_generation_tmp" \
        || ! mv -f "$probe_generation_tmp" "$WDIR/watch.generation"; then
        rm -f "$probe_generation_tmp"
        probe_lock_release
        return 1
    fi
    rm -f "$WDIR/probe-dns.stop"
    probe_lock_release
    export DEVMON_WATCH_GENERATION
}

probe_dns_generation_current() {
    [ -n "${DEVMON_WATCH_GENERATION:-}" ] \
        && [ "$(cat "$WDIR/watch.generation" 2>/dev/null)" = "$DEVMON_WATCH_GENERATION" ]
}

probe_dns_stop_requested() {
    [ "${watch_stopping:-0}" = 1 ] && return 0
    [ -n "${DEVMON_WATCH_GENERATION:-}" ] \
        && [ "$(cat "$WDIR/probe-dns.stop" 2>/dev/null)" = "$DEVMON_WATCH_GENERATION" ]
}

probe_dns_marker_sequence() {
    case "$1" in
        *:*) probe_marker_generation=${1%%:*}; probe_marker_sequence=${1#*:}
            case "$probe_marker_generation" in
                watch.generation.[A-Za-z0-9]*) : ;;
                *) return 1 ;;
            esac
            ;;
        *) probe_marker_sequence=$1 ;;
    esac
    case "$probe_marker_sequence" in
        ''|*[!0-9]*) return 1 ;;
    esac
    printf '%s\n' "$probe_marker_sequence"
}

probe_dns_worker_running() {
    # The exclusive lease is released by the kernel when its owning shell exits,
    # including when the parent has not yet reaped that shell.
    exec 7>>"$WDIR/probe-dns.worker.lock" || return 0
    if flock -n -x 7 2>/dev/null; then
        flock -u 7 2>/dev/null || :
        exec 7>&-
        return 1
    fi
    exec 7>&-
    return 0
}

probe_dns_inherit_pending() {
    [ -s "$WDIR/probe-dns.pending" ] || return 0
    probe_dns_pending_marker=$(cat "$WDIR/probe-dns.pending" 2>/dev/null)
    case "$probe_dns_pending_marker" in
        "$DEVMON_WATCH_GENERATION":*)
            if probe_dns_worker_running; then
                if ! cp "$WDIR/probe-dns.pending" "$SPOOL/probe-dns.pending"; then
                    : > "$SPOOL/probes.truncated"
                fi
                return 0
            fi
            ;;
    esac
    rm -f "$WDIR/probe-dns.pending" 2>/dev/null || :
}

probe_dns_request_stop() {
    [ -n "${DEVMON_WATCH_GENERATION:-}" ] || return 0
    probe_dns_stop_tmp="$WDIR/probe-dns.stop.tmp.$$"
    if printf '%s\n' "$DEVMON_WATCH_GENERATION" > "$probe_dns_stop_tmp" \
        && mv -f "$probe_dns_stop_tmp" "$WDIR/probe-dns.stop"; then
        return 0
    fi
    rm -f "$probe_dns_stop_tmp"
    return 1
}

probe_dns_worker_pause() {
    probe_dns_pause_left=${http_interval:-1}
    case "$probe_dns_pause_left" in ''|*[!0-9]*|0) probe_dns_pause_left=1 ;; esac
    while [ "$probe_dns_pause_left" -gt 0 ]; do
        probe_dns_generation_current || return 1
        probe_dns_stop_requested && return 1
        sleep 1 7>&-
        probe_dns_pause_left=$((probe_dns_pause_left - 1))
    done
    return 0
}

capture_work_cleanup() {
    capture_work_root="$WDIR/capture-work"
    [ -d "$capture_work_root" ] || return 0
    for capture_work_dir in "$capture_work_root"/*; do
        [ -d "$capture_work_dir" ] || continue
        if ! (
            exec 9>>"$capture_work_dir/lease.lock"
            if flock -n -x 9 2>/dev/null; then
                if ! rm -rf "$capture_work_dir"; then
                    flock -u 9 2>/dev/null || :
                    exit 1
                fi
                flock -u 9 2>/dev/null || :
            fi
        ); then
            echo 'devmon-watch: could not open or remove an inactive WAN capture work directory' >&2
            return 1
        fi
    done
}

probe_timing_value() {
    case "$1" in
        ''|*[!0-9.]*|*.*.*|.*|*.) printf '%s' "-" ;;
        *)
            case "$1" in *[1-9]*) printf '%s' "$1" ;; *) printf '%s' "-" ;; esac
            ;;
    esac
}

dns_answer_tokens() {
    dns_tokens_file="$1"
    awk '
        function valid_ipv4(value, parts, count, i) {
            count = split(value, parts, ".")
            if (count != 4) return 0
            for (i = 1; i <= 4; i++) {
                if (parts[i] !~ /^[0-9]+$/ || length(parts[i]) > 3 || parts[i] + 0 > 255) return 0
            }
            return 1
        }
        function valid_answer(value) {
            if (valid_ipv4(value)) return 1
            return value ~ /:/ && value ~ /^[0-9A-Fa-f:.]+$/
        }
        tolower($1) == "name:" { answer_section = 1; next }
        {
            address_field = tolower($1)
            sub(/:$/, "", address_field)
        }
        answer_section && address_field == "address" {
            for (i = 2; i <= NF; i++) {
                value = $i
                sub(/^[0-9]+:/, "", value)
                if (valid_answer(value)) print value
            }
        }
    ' "$dns_tokens_file" 2>/dev/null | sort -u | head -n 10
}

dns_answer_count() {
    dns_count_file="$1"
    if ! grep -Eiq '^[[:space:]]*Name:' "$dns_count_file" 2>/dev/null; then
        printf '%s' "-"
        return 0
    fi
    dns_count=$(dns_answer_tokens "$dns_count_file" | awk 'NF { n++ } END { print n+0 }')
    case "$dns_count" in ''|*[!0-9]*) dns_count=0 ;; esac
    [ "$dns_count" -le 9 ] || dns_count=9
    printf '%s' "$dns_count"
}

dns_answers_match() {
    dns_compare_local_count="$1"
    dns_compare_upstream_count="$2"
    dns_compare_local_tokens="$3"
    dns_compare_upstream_tokens="$4"
    [ "$dns_compare_local_count" != "-" ] && [ "$dns_compare_upstream_count" != "-" ] || {
        printf '%s' unknown
        return 0
    }
    dns_compare_local_n=$(printf '%s\n' "$dns_compare_local_tokens" | awk 'NF { n++ } END { print n+0 }')
    dns_compare_upstream_n=$(printf '%s\n' "$dns_compare_upstream_tokens" | awk 'NF { n++ } END { print n+0 }')
    if [ "$dns_compare_local_n" -ge 10 ] || [ "$dns_compare_upstream_n" -ge 10 ]; then
        printf '%s' unknown
    elif [ "$dns_compare_local_tokens" = "$dns_compare_upstream_tokens" ]; then
        printf '%s' match
    else
        printf '%s' different
    fi
}

dns_error_category() {
    dns_error_file="$1"
    dns_error_rc="$2"
    dns_error_answers="$3"
    if [ "$dns_error_rc" -eq 124 ] \
        || grep -Eiq 'timed out|timeout|no servers could be reached' "$dns_error_file" 2>/dev/null; then
        printf '%s' timeout
    elif grep -Eiq 'nxdomain|non-existent domain' "$dns_error_file" 2>/dev/null; then
        printf '%s' nxdomain
    elif grep -Eiq 'no answer|no records|has no [[:alnum:]]* records' \
        "$dns_error_file" 2>/dev/null || { [ "$dns_error_rc" -eq 0 ] && [ "$dns_error_answers" = 0 ]; }; then
        printf '%s' no-answer
    elif [ "$dns_error_rc" -eq 0 ] && [ "$dns_error_answers" != "-" ] \
        && [ "$dns_error_answers" -gt 0 ]; then
        printf '%s' success
    else
        printf '%s' resolver-error
    fi
}

curl_error_category() {
    curl_category_rc="$1"
    curl_category_code="$2"
    curl_category_kind="$3"
    curl_category_url="$4"
    curl_category_name="$5"
    curl_category_connect="$6"
    curl_category_appconnect="$7"
    curl_category_first="$8"
    case "$curl_category_rc" in
        0) [ "$curl_category_code" -ge 100 ] && [ "$curl_category_code" -lt 600 ] \
            && printf '%s' http-response || printf '%s' no-http-response ;;
        6) printf '%s' dns-resolution ;;
        7) printf '%s' tcp-connect ;;
        28)
            if [ "$curl_category_kind" = ip-http ]; then
                [ "$curl_category_connect" = "-" ] && printf '%s' tcp-connect-timeout \
                    || { [ "$curl_category_first" = "-" ] && printf '%s' http-response-timeout \
                        || printf '%s' transfer-timeout; }
            elif [ "$curl_category_name" = "-" ]; then
                printf '%s' dns-timeout
            elif [ "$curl_category_connect" = "-" ]; then
                printf '%s' tcp-connect-timeout
            elif [ "${curl_category_url#https://}" != "$curl_category_url" ] \
                && [ "$curl_category_appconnect" = "-" ]; then
                printf '%s' tls-timeout
            elif [ "$curl_category_first" = "-" ]; then
                printf '%s' http-response-timeout
            else
                printf '%s' transfer-timeout
            fi
            ;;
        35|51|58|59|64|66|77|80|83|90|91) printf '%s' tls-error ;;
        52) printf '%s' no-http-response ;;
        *) printf '%s' transfer-error ;;
    esac
}

fingerprint_cache_load() {
    [ -r "$FINGERPRINT_CACHE" ] || return 1
    IFS="$(printf '\t')" read -r fingerprint_refreshed fingerprint_ua2f_enabled \
        fingerprint_process_count fingerprint_nfqueue fingerprint_custom_ua \
        fingerprint_ua_match fingerprint_ttl_state fingerprint_ttl_value \
        fingerprint_flow_offloading fingerprint_flow_offloading_hw \
        fingerprint_hnat fingerprint_summary fingerprint_hint \
        fingerprint_coverage < "$FINGERPRINT_CACHE"
    case "$fingerprint_refreshed" in ''|*[!0-9]*) return 1 ;; esac
    case "$fingerprint_ua2f_enabled" in 0|1|unknown) : ;; *) return 1 ;; esac
    case "$fingerprint_process_count" in unknown) : ;; ''|*[!0-9]*) return 1 ;; esac
    case "$fingerprint_nfqueue" in present|absent|unknown) : ;; *) return 1 ;; esac
    # A released configured-UA cache cannot describe an omitted probe after
    # upgrade/restart, and an omitted-UA cache cannot certify a new override.
    case "$HTTP_UA_STATE:$fingerprint_ua_match" in
        omitted:omitted|configured:true|configured:false|configured:unknown) : ;;
        *) return 1 ;;
    esac
    case "$fingerprint_ttl_state" in active|inactive|unknown) : ;; *) return 1 ;; esac
    case "$fingerprint_ttl_value" in unknown) : ;; ''|*[!0-9]*) return 1 ;; esac
    case "$fingerprint_hnat" in present|absent|unknown) : ;; *) return 1 ;; esac
    case "$fingerprint_summary" in aligned|probe-ua-omitted|ua-mismatch|ua2f-unavailable|ttl-unavailable|unknown) : ;; *) return 1 ;; esac
    case "$fingerprint_hint" in lower-bound|none|unknown) : ;; *) return 1 ;; esac
    case "$fingerprint_coverage" in lower-bound|no-offload-detected|unknown) : ;; *) return 1 ;; esac
    fingerprint_custom_ua=$(printf '%s' "$fingerprint_custom_ua" \
        | tr -cd 'A-Za-z0-9 ./();:_+-' | cut -c1-128)
    fingerprint_flow_offloading=$(printf '%s' "$fingerprint_flow_offloading" \
        | tr -cd 'A-Za-z0-9_.+-' | cut -c1-32)
    fingerprint_flow_offloading_hw=$(printf '%s' "$fingerprint_flow_offloading_hw" \
        | tr -cd 'A-Za-z0-9_.+-' | cut -c1-32)
    [ -n "$fingerprint_custom_ua" ] || fingerprint_custom_ua=unknown
    [ -n "$fingerprint_flow_offloading" ] || fingerprint_flow_offloading=unknown
    [ -n "$fingerprint_flow_offloading_hw" ] || fingerprint_flow_offloading_hw=unknown
    fingerprint_loaded=1
    return 0
}

fingerprint_read_uci() {
    fingerprint_uci_key=$1
    fingerprint_uci_value=""
    if fingerprint_uci_value=$("$UCI_CMD" -q get "$fingerprint_uci_key" 2>/dev/null); then
        fingerprint_uci_value=$(printf '%s' "$fingerprint_uci_value" | tr -d '\r')
        [ -n "$fingerprint_uci_value" ] && return 0
    fi
    fingerprint_uci_value=""
    return 1
}

fingerprint_safe_ua() {
    fingerprint_safe_raw=$1
    [ "${#fingerprint_safe_raw}" -le 128 ] || return 1
    fingerprint_safe_value=$(printf '%s' "$fingerprint_safe_raw" \
        | tr -cd 'A-Za-z0-9 ./();:_+-' | cut -c1-128)
    [ "$fingerprint_safe_value" = "$fingerprint_safe_raw" ] \
        && [ -n "$fingerprint_safe_value" ]
}

fingerprint_bounded_run() {
    fingerprint_limit=$1
    fingerprint_output=$2
    shift 2
    (
        umask 077
        : > "$fingerprint_output" || exit 1
        ulimit -f 256 2>/dev/null || :
        bounded_run "$fingerprint_limit" "$fingerprint_output" "$@"
    )
}

fingerprint_refresh() {
    fingerprint_now=$(now_mono_int)
    if [ "${fingerprint_loaded:-0}" != 1 ]; then
        fingerprint_cache_load || fingerprint_loaded=0
    fi
    if [ "$fingerprint_loaded" = 1 ] \
        && [ "$fingerprint_now" -ge "$fingerprint_refreshed" ] \
        && [ $((fingerprint_now - fingerprint_refreshed)) -lt "$FINGERPRINT_CACHE_SECONDS" ]; then
        return 0
    fi

    fingerprint_refreshed=$fingerprint_now
    fingerprint_ua2f_enabled=unknown
    fingerprint_process_count=unknown
    fingerprint_nfqueue=unknown
    fingerprint_custom_ua=unknown
    fingerprint_ua_match=unknown
    [ "$HTTP_UA_STATE" != omitted ] || fingerprint_ua_match=omitted
    fingerprint_ttl_state=unknown
    fingerprint_ttl_value=unknown
    fingerprint_flow_offloading=unknown
    fingerprint_flow_offloading_hw=unknown
    fingerprint_hnat=unknown

    if fingerprint_read_uci ua2f.enabled.enabled; then
        case "$fingerprint_uci_value" in
            0|1) fingerprint_ua2f_enabled=$fingerprint_uci_value ;;
        esac
    fi
    ua2f_custom_ok=0; ua2f_custom_raw=""
    if fingerprint_read_uci ua2f.main.custom_ua; then
        ua2f_custom_raw=$fingerprint_uci_value
        ua2f_custom_ok=1
    fi
    autoua2f_custom_ok=0; autoua2f_custom_raw=""
    if fingerprint_read_uci autoua2f.config.Custom_UA; then
        autoua2f_custom_raw=$fingerprint_uci_value
        autoua2f_custom_ok=1
    fi
    if [ "$ua2f_custom_ok" = 1 ] && [ "$autoua2f_custom_ok" = 1 ]; then
        [ "$ua2f_custom_raw" = "$autoua2f_custom_raw" ] \
            && fingerprint_effective_ua=$ua2f_custom_raw \
            || fingerprint_effective_ua=""
    elif [ "$ua2f_custom_ok" = 1 ]; then
        fingerprint_effective_ua=$ua2f_custom_raw
    elif [ "$autoua2f_custom_ok" = 1 ]; then
        fingerprint_effective_ua=$autoua2f_custom_raw
    else
        fingerprint_effective_ua=""
    fi
    if [ -n "$fingerprint_effective_ua" ] \
        && fingerprint_safe_ua "$fingerprint_effective_ua"; then
        fingerprint_custom_ua=$fingerprint_safe_value
        if fingerprint_safe_ua "$HTTP_USER_AGENT"; then
            if [ "$fingerprint_effective_ua" = "$HTTP_USER_AGENT" ]; then
                fingerprint_ua_match=true
            else
                fingerprint_ua_match=false
            fi
        fi
    fi

    if has_cmd "$PS_CMD" \
        && fingerprint_bounded_run 2 "$WDIR/.fingerprint-ps.$$" "$PS_CMD" w; then
        fingerprint_process_count=$(awk '
            NR == 1 {
                for (field = 1; field <= NF; field++) {
                    if ($field == "COMMAND" || $field == "CMD")
                        command_column = field
                }
                next
            }
            command_column > 0 {
                executable = $command_column
                sub(/^.*\//, "", executable)
                if (executable == "ua2f") count++
            }
            END { print (command_column > 0 ? count + 0 : "unknown") }
        ' "$WDIR/.fingerprint-ps.$$" 2>/dev/null)
        case "$fingerprint_process_count" in ''|*[!0-9]*) fingerprint_process_count=unknown ;; esac
    fi
    rm -f "$WDIR/.fingerprint-ps.$$" 2>/dev/null

    fingerprint_rules_ok=0
    if has_cmd "$IPTABLES_SAVE_CMD" \
        && fingerprint_bounded_run 2 "$WDIR/.fingerprint-rules.$$" "$IPTABLES_SAVE_CMD" -t mangle; then
        fingerprint_rules_ok=1
        fingerprint_rule_fields=$(awk '
            {
                line = tolower($0)
                # iptables-save quotes comment/string arguments. Their text
                # must not be interpreted as another target or option.
                gsub(/"([^"\\]|\\.)*"/, "", line)
                if (line ~ /^-a[ \t]/ && line ~ /-j[ \t]+nfqueue([ \t]|$)/ &&
                    line ~ /--queue-num[ \t]+10010([ \t]|$)/)
                    nfqueue = 1
                if (line ~ /^-a[ \t]/ && line ~ /-j[ \t]+ttl([ \t]|$)/) {
                    ttl = 1
                    rule_fields = split(line, rule_tokens)
                    for (i = 1; i < rule_fields; i++) {
                        if (rule_tokens[i] == "--ttl-set" && rule_tokens[i + 1] ~ /^[0-9]+$/)
                            value = rule_tokens[i + 1]
                    }
                }
            }
            END {
                printf "%s\t%s\t%s", nfqueue ? "present" : "absent",
                    ttl ? "active" : "inactive", value == "" ? "unknown" : value
            }
        ' "$WDIR/.fingerprint-rules.$$" 2>/dev/null)
        IFS="$(printf '\t')" read -r fingerprint_nfqueue fingerprint_ttl_state \
            fingerprint_ttl_value <<EOF
$fingerprint_rule_fields
EOF
        case "$fingerprint_nfqueue" in present|absent) : ;; *) fingerprint_nfqueue=unknown ;; esac
        case "$fingerprint_ttl_state" in active|inactive) : ;; *) fingerprint_ttl_state=unknown ;; esac
        case "$fingerprint_ttl_value" in unknown|*[!0-9]*) fingerprint_ttl_value=unknown ;; esac
    fi
    rm -f "$WDIR/.fingerprint-rules.$$" 2>/dev/null
    [ "$fingerprint_rules_ok" = 1 ] || {
        fingerprint_nfqueue=unknown
        fingerprint_ttl_state=unknown
        fingerprint_ttl_value=unknown
    }

    if fingerprint_read_uci 'firewall.@defaults[0].flow_offloading'; then
        fingerprint_flow_offloading=$(printf '%s' "$fingerprint_uci_value" \
            | tr -cd 'A-Za-z0-9_.+-' | cut -c1-32)
        [ -n "$fingerprint_flow_offloading" ] || fingerprint_flow_offloading=unknown
    fi
    if fingerprint_read_uci 'firewall.@defaults[0].flow_offloading_hw'; then
        fingerprint_flow_offloading_hw=$(printf '%s' "$fingerprint_uci_value" \
            | tr -cd 'A-Za-z0-9_.+-' | cut -c1-32)
        [ -n "$fingerprint_flow_offloading_hw" ] || fingerprint_flow_offloading_hw=unknown
    fi

    if [ -e "$HNAT_PATH" ]; then
        fingerprint_hnat=present
    elif has_cmd "$LSMOD_CMD" \
        && fingerprint_bounded_run 2 "$WDIR/.fingerprint-lsmod.$$" "$LSMOD_CMD"; then
        if awk '$1 == "mtkhnat" || $1 == "mtk_ppe" { found=1 }
            END { exit !found }' "$WDIR/.fingerprint-lsmod.$$" 2>/dev/null; then
            fingerprint_hnat=present
        else
            fingerprint_hnat=absent
        fi
    fi
    rm -f "$WDIR/.fingerprint-lsmod.$$" 2>/dev/null

    fingerprint_hint=none
    fingerprint_coverage=no-offload-detected
    case "$fingerprint_hnat" in
        present)
            fingerprint_hint=lower-bound
            fingerprint_coverage=lower-bound
            ;;
        unknown)
            fingerprint_hint=unknown
            fingerprint_coverage=unknown
            ;;
        absent)
            case "$fingerprint_flow_offloading:$fingerprint_flow_offloading_hw" in
                1:*|true:*|yes:*|on:*|*:1|*:true|*:yes|*:on)
                    fingerprint_hint=lower-bound
                    fingerprint_coverage=lower-bound
                    ;;
                *:unknown*|unknown:*)
                    fingerprint_hint=unknown
                    fingerprint_coverage=unknown
                    ;;
            esac
            ;;
    esac

    fingerprint_summary=unknown
    if [ "$fingerprint_ua2f_enabled" = 0 ] \
        || [ "$fingerprint_process_count" = 0 ] \
        || [ "$fingerprint_nfqueue" = absent ]; then
        fingerprint_summary=ua2f-unavailable
    elif [ "$fingerprint_ua_match" = false ]; then
        fingerprint_summary=ua-mismatch
    elif [ "$fingerprint_ttl_state" = inactive ] \
        || { [ "$fingerprint_ttl_state" = active ] \
            && [ "$fingerprint_ttl_value" = unknown ]; }; then
        fingerprint_summary=ttl-unavailable
    elif [ "$fingerprint_ua2f_enabled" = 1 ] \
        && [ "$fingerprint_process_count" != unknown ] \
        && [ "$fingerprint_process_count" -gt 0 ] \
        && [ "$fingerprint_nfqueue" = present ] \
        && { [ "$fingerprint_ua_match" = true ] || [ "$fingerprint_ua_match" = omitted ]; } \
        && [ "$fingerprint_ttl_state" = active ] \
        && [ "$fingerprint_ttl_value" != unknown ] \
        && [ "$fingerprint_flow_offloading" != unknown ] \
        && [ "$fingerprint_flow_offloading_hw" != unknown ] \
        && [ "$fingerprint_hnat" != unknown ]; then
        fingerprint_summary=aligned
        [ "$fingerprint_ua_match" != omitted ] || fingerprint_summary=probe-ua-omitted
    fi

    fingerprint_tmp="$FINGERPRINT_CACHE.$$"
    printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
        "$fingerprint_refreshed" "$fingerprint_ua2f_enabled" \
        "$fingerprint_process_count" "$fingerprint_nfqueue" "$fingerprint_custom_ua" \
        "$fingerprint_ua_match" "$fingerprint_ttl_state" "$fingerprint_ttl_value" \
        "$fingerprint_flow_offloading" "$fingerprint_flow_offloading_hw" \
        "$fingerprint_hnat" "$fingerprint_summary" "$fingerprint_hint" \
        "$fingerprint_coverage" > "$fingerprint_tmp" 2>/dev/null \
        && chmod 600 "$fingerprint_tmp" 2>/dev/null \
        && mv "$fingerprint_tmp" "$FINGERPRINT_CACHE" 2>/dev/null
    rm -f "$fingerprint_tmp" 2>/dev/null
    fingerprint_loaded=1
    return 0
}

# Upstream-path evidence is deliberately ICMP-only and event-bounded. Each
# record is one target at one stage; multiple rows with the same stage form one
# probe round. This never claims forwarding failed: "no-reply" means only that
# the target sent no ICMP reply within the timeout.
upstream_record() {
    # upstream_record <stage> <target> <rc> <elapsed_ms> <state> <rtt_ms>
    up_file="${UPSTREAM_RECORD_FILE:-$SPOOL/upstream.tsv}"
    printf '%s\t%s\t%s\t%d\t%d\t%s\t%d\n' \
        "${UPSTREAM_ROUND_TS:-$(date +%s)}" "$1" "$2" "$3" "$4" "$5" "$6" \
        >> "$up_file" 2>/dev/null
}

upstream_ping_one() {
    [ "${watch_stopping:-0}" = 0 ] || return 1
    # Sets up_rc, up_rtt, up_elapsed_ms and up_state; target is pre-validated.
    up_rc=1; up_rtt=""; up_state="no-reply"; up_elapsed_ms=0
    if [ "$CAP_PING" != "1" ]; then
        up_rc=-1; up_state="unavailable"
        return 0
    fi
    up_ping_start=$(now_mono)
    up_out=$("$PING_CMD" -c 1 -W "$upstream_probe_timeout" -s 8 "$1" 2>/dev/null)
    up_rc=$?
    up_ping_end=$(now_mono)
    up_elapsed_ms=$(awk -v a="$up_ping_start" -v b="$up_ping_end" \
        'BEGIN{printf "%d", (b-a)*1000}')
    if [ "$up_rc" -eq 0 ]; then
        up_rtt=$(printf '%s\n' "$up_out" | awk '/time=/ { for (i=1;i<=NF;i++) if ($i ~ /^time=/) { v=substr($i,6); sub(/ms$/, "", v); print v; exit } }')
        case "$up_rtt" in ''|*[!0-9.]*) up_rtt="" ;; esac
        if [ -n "$up_rtt" ]; then
            # busybox printf "%d" prints "invalid number" and emits 0 when the
            # argument still carries a decimal point (ping reports 3.995 ms).
            # Round here, exactly like pub_probe's peak RTT.
            up_rtt=$(awk -v r="$up_rtt" 'BEGIN{printf "%d", r + 0}')
        fi
        up_state="ok"
    fi
    return 0
}

upstream_build_expected_set() {
    upstream_expected_targets=""
    upstream_expected_target_count=0
    upstream_expected_probe_total=0
    [ -n "$UPSTREAM_TARGETS" ] || return 0
    if [ "$gw_ip" != "-" ]; then
        upstream_expected_targets="$gw_ip"
        upstream_expected_target_count=1
        upstream_expected_probe_total=1
    fi
    upstream_expected_seen=""
    for upstream_expected_target in $UPSTREAM_TARGETS; do
        [ "$upstream_expected_target" = "$gw_ip" ] && continue
        case ",$upstream_expected_seen," in
            *",$upstream_expected_target,"*) continue ;;
        esac
        upstream_expected_seen="${upstream_expected_seen:+$upstream_expected_seen,}$upstream_expected_target"
        [ "$upstream_expected_probe_total" -lt 4 ] || break
        upstream_expected_targets="${upstream_expected_targets:+$upstream_expected_targets }$upstream_expected_target"
        upstream_expected_target_count=$((upstream_expected_target_count + 1))
        upstream_expected_probe_total=$((upstream_expected_probe_total + 1))
    done
}

upstream_probe_once() {
    # Probe the live gateway plus at most four fixed upstream targets. These
    # reads happen at event boundaries, event rechecks, and while refreshing a
    # healthy baseline. They stay bounded by ping's own timeout.
    up_stage="$1"
    if [ -z "$UPSTREAM_TARGETS" ]; then
        upstream_ok=0; upstream_total=0; upstream_elapsed=0
        upstream_state="unconfigured"; upstream_detail=""
        last_upstream_probe_mono=0
        upstream_expected_targets=""
        upstream_expected_target_count=0
        upstream_expected_probe_total=0
        return 0
    fi
    upstream_build_expected_set
    up_start_mono=$(now_mono)
    # One round token for every target: a probe that crosses a second boundary
    # must still group as one round in the exported timeline.
    UPSTREAM_ROUND_TS=$("$CLOCK_DATE_CMD" +%s)
    last_upstream_probe_mono="$up_start_mono"
    upstream_ok=0; upstream_total=0; upstream_detail=""

    if [ "$gw_ip" = "-" ]; then
        # Keep this diagnostic in event timelines. It is not an ICMP target,
        # so it must not become a baseline row or target in completeness checks.
        [ "$up_stage" = "baseline" ] \
            || upstream_record "$up_stage" "-" -1 0 "no-gateway" 0
    else
        upstream_ping_one "$gw_ip"
        upstream_record "$up_stage" "$gw_ip" "$up_rc" "${up_elapsed_ms:-0}" "$up_state" "${up_rtt:-0}"
        upstream_total=$((upstream_total + 1))
        if [ "$up_state" = "ok" ]; then
            upstream_ok=$((upstream_ok + 1))
            upstream_detail="${upstream_detail}${upstream_detail:+,}${gw_ip}:ok"
        else
            upstream_detail="${upstream_detail}${upstream_detail:+,}${gw_ip}:${up_state}"
        fi
    fi

    up_seen=""
    for up_target in $UPSTREAM_TARGETS; do
        [ "$up_target" = "$gw_ip" ] && continue
        case ",$up_seen," in
            *",$up_target,"*) continue ;;
        esac
        up_seen="${up_seen:+$up_seen,}$up_target"
        [ "$upstream_total" -lt 4 ] || break
        upstream_ping_one "$up_target"
        upstream_record "$up_stage" "$up_target" "$up_rc" "${up_elapsed_ms:-0}" "$up_state" "${up_rtt:-0}"
        upstream_total=$((upstream_total + 1))
        if [ "$up_state" = "ok" ]; then
            upstream_ok=$((upstream_ok + 1))
            upstream_detail="${upstream_detail}${upstream_detail:+,}${up_target}:ok"
        else
            upstream_detail="${upstream_detail}${upstream_detail:+,}${up_target}:${up_state}"
        fi
    done

    up_end_mono=$(now_mono)
    upstream_elapsed=$(awk -v a="$up_start_mono" -v b="$up_end_mono" \
        'BEGIN{printf "%d", (b-a)*1000}')
    if [ "$upstream_total" -eq 0 ]; then
        upstream_state="unavailable"
    elif [ "$upstream_ok" -eq "$upstream_total" ]; then
        upstream_state="ok"
    elif [ "$upstream_ok" -gt 0 ]; then
        upstream_state="partial"
    else
        upstream_state="no-reply"
    fi
    return 0
}

upstream_baseline_snapshot_valid() {
    # The reserved metadata row has an empty second field, which the existing
    # Lua event reader skips. Probe rows retain their existing seven columns.
    # A supplied target list additionally verifies the complete requested set.
    [ "$#" -ge 1 ] || return 1
    [ -f "$1" ] || return 1
    awk -F '\t' -v required_count="${2:-0}" -v required_targets="${3:-}" '
        NR == 1 {
            if (NF != 4 || $1 != "meta" || $2 != "" ||
                $3 !~ /^[0-9]+$/ || $4 !~ /^[0-9]+$/ || $4 < 1) {
                invalid = 1
                next
            }
            saved_mono = $3 + 0
            expected_count = $4 + 0
            if (expected_count != required_count) invalid = 1
            if (required_targets != "") {
                required_target_count = split(required_targets, required_target, " ")
                if (required_target_count != expected_count) invalid = 1
                for (i = 1; i <= required_target_count; i++) wanted[required_target[i]] = 1
            }
            next
        }
        {
            if (NF != 7 || $1 !~ /^[0-9]+$/ || $2 != "baseline" ||
                $3 == "" || $4 !~ /^-?[0-9]+$/ || $5 !~ /^[0-9]+$/ ||
                $6 !~ /^(ok|no-reply|unavailable|no-gateway)$/ ||
                $7 !~ /^[0-9]+$/ || seen[$3]++) {
                invalid = 1
                next
            }
            rows++
            if (required_targets != "" && !wanted[$3]) invalid = 1
            present[$3] = 1
        }
        END {
            if (NR < 2 || invalid || rows != expected_count) exit 1
            if (required_targets != "") {
                for (target in wanted) if (!present[target]) exit 1
            }
            exit 0
        }
    ' "$1" 2>/dev/null
}

upstream_probe_capture_complete() {
    [ "$#" -ge 2 ] || return 1
    upstream_probe_capture_rows=$(awk 'END { print NR + 0 }' "$1" 2>/dev/null)
    [ "$upstream_probe_capture_rows" -eq "$2" ] || return 1
    upstream_probe_capture_targets=$(awk -F '\t' '
        NF == 7 && $2 == "baseline" { print $3 }
    ' "$1" 2>/dev/null | sort | tr '\n' ' ')
    upstream_probe_expected_targets=$(printf '%s\n' "$3" | awk '{
        count = split($0, targets, /[[:space:]]+/)
        for (i = 1; i <= count; i++) if (targets[i] != "") print targets[i]
    }' | sort | tr '\n' ' ')
    [ "$upstream_probe_capture_targets" = "$upstream_probe_expected_targets" ] || return 1
    upstream_baseline_snapshot_valid "$4" "$2" "$3"
}

upstream_baseline_is_fresh() {
    [ -s "$WDIR/upstream.baseline.tsv" ] || return 1
    upstream_build_expected_set
    upstream_baseline_snapshot_valid "$WDIR/upstream.baseline.tsv" \
        "$upstream_expected_target_count" "$upstream_expected_targets" || return 1
    upstream_baseline_saved_mono=$(awk -F '\t' \
        'NR == 1 && NF == 4 && $1 == "meta" && $2 == "" { print $3; exit }' \
        "$WDIR/upstream.baseline.tsv" 2>/dev/null)
    case "$upstream_baseline_saved_mono" in
        ''|*[!0-9]*) return 1 ;;
    esac
    upstream_baseline_now_mono=$(now_mono_int)
    case "$upstream_baseline_now_mono" in
        ''|*[!0-9]*) return 1 ;;
    esac
    awk -v now="$upstream_baseline_now_mono" \
        -v saved="$upstream_baseline_saved_mono" \
        -v max_age="$UPSTREAM_BASELINE_MAX_AGE" \
        'BEGIN { age = now - saved; exit !(age >= 0 && age <= max_age) }'
}

# Network-portal evidence is deliberately a low-frequency, read-only probe.
# It runs only when an outage event opens, periodically while the incident is
# active, and once after recovery. It never sends credentials, follows a login
# action, or calls the authenticated ePortal API. The raw body/header files are
# temporary classification inputs and are never copied into evidence.
portal_url_host() {
    puh_value=$1
    case "$puh_value" in
        http://*) puh_rest=${puh_value#http://}; puh_port=80 ;;
        https://*) puh_rest=${puh_value#https://}; puh_port=443 ;;
        *) return 1 ;;
    esac
    puh_host=${puh_rest%%[/?#]*}
    puh_host=${puh_host%:$puh_port}
    printf '%s' "$puh_host"
}

portal_url_path() {
    ppath_value=$1
    case "$ppath_value" in
        http://*|https://*)
            ppath_rest=${ppath_value#*://}
            ppath_path=/${ppath_rest#*/}
            ;;
        *) return 1 ;;
    esac
    ppath_path=${ppath_path%%\?*}; ppath_path=${ppath_path%%\#*}
    printf '%s' "$ppath_path"
}

portal_location_type() {
    pl_value=$(printf '%s' "$1" | tr -d '\r')
    pl_root=$(portal_url_host "$PORTAL_PROBE_URL" 2>/dev/null || printf '')
    pl_success=$(portal_url_host "$PORTAL_SUCCESS_URL" 2>/dev/null || printf '')
    pl_success_path=$(portal_url_path "$PORTAL_SUCCESS_URL" 2>/dev/null || printf '')
    case "$pl_value" in
        '') printf ''; return ;;
    esac
    case "$pl_value" in
        http://*|https://*)
            pl_host=$(portal_url_host "$pl_value")
            if [ "$pl_host" != "$pl_root" ] && [ "$pl_host" != "$pl_success" ]; then
                printf 'external-or-unknown'; return
            fi
            pl_rest=${pl_value#*://}
            pl_path=/${pl_rest#*/}
            ;;
        //*) printf 'external-or-unknown'; return ;;
        /*)
            pl_source_host=$(portal_url_host "$2")
            if [ "$pl_source_host" != "$pl_root" ] && [ "$pl_source_host" != "$pl_success" ]; then
                printf 'external-or-unknown'; return
            fi
            pl_path="$pl_value"
            ;;
        *) printf 'external-or-unknown'; return ;;
    esac
    # Match the actual path, never a query parameter that merely mentions it.
    pl_path=${pl_path%%\?*}; pl_path=${pl_path%%\#*}
    if [ -n "$pl_success_path" ] && [ "$pl_path" = "$pl_success_path" ]; then
        printf 'success-redirect'
        return
    fi
    case "$pl_path" in
        /eportal/redirectortosuccess.jsp) printf 'redirect-success' ;;
        /eportal/success.jsp) printf 'success-page' ;;
        /eportal/index.jsp) printf 'login-page' ;;
        /eportal/*) printf 'portal-page' ;;
        *) printf 'external-or-unknown' ;;
    esac
}

portal_body_type() {
    body_file="$1"
    [ -s "$body_file" ] || { printf ''; return 0; }
    # Login pages often carry success URLs and login functions in scripts.
    # Require a visible success heading or a form with a {{password}} input.
    awk '
        function strip_rawtext(text, open_tag, close_tag, prefix, tail) {
            while (match(text, open_tag)) {
                prefix = substr(text, 1, RSTART - 1)
                tail = substr(text, RSTART)
                if (!match(tail, close_tag)) return prefix
                text = prefix substr(tail, RSTART + RLENGTH)
            }
            return text
        }
        { html = html $0 " " }
        END {
        # Remove each script/style block independently. A greedy .* match can
        # erase visible portal text between separate blocks. Match HTML tags
        # case-insensitively while leaving UTF-8 body text untouched.
        html = strip_rawtext(html,
            "<[Ss][Cc][Rr][Ii][Pp][Tt]([[:space:]]|>)",
            "</[Ss][Cc][Rr][Ii][Pp][Tt][[:space:]]*>")
        html = strip_rawtext(html,
            "<[Ss][Tt][Yy][Ll][Ee]([[:space:]]|>)",
            "</[Ss][Tt][Yy][Ll][Ee][[:space:]]*>")
        visible = html
        gsub(/<[^>]*>/, "", visible)
        gsub(/[[:space:]]/, "", visible)
        # A historical warning alone does not establish a current ban. Ignore
        # script templates; only classify the explicit restriction in the body.
        if (index(visible, "您之前存在代理上网行为") > 0 &&
            index(visible, "已被禁止上网") > 0)
            printf "proxy-ban"
        else if (index(html, "禁止共享网络") > 0 &&
            index(html, "您的网络连接已被限制") > 0)
            printf "policy-restriction"
        else if (html ~ /<([Tt][Ii][Tt][Ll][Ee]|[Hh][1-6])[^>]*>[[:space:]]*(登录成功|认证成功)[[:space:]]*<\//)
            printf "success"
        else if (html ~ /<[Ff][Oo][Rr][Mm]([[:space:]]|>)/ &&
                 html ~ /<[Ii][Nn][Pp][Uu][Tt][^>]*([Tt][Yy][Pp][Ee]|[Nn][Aa][Mm][Ee])[[:space:]]*=[[:space:]]*[\047\042]?[Pp][Aa][Ss][Ss][Ww][Oo][Rr][Dd]([\047\042[:space:]]|>)/)
            printf "login"
    }' "$body_file" 2>/dev/null
}

portal_classify() {
    # portal_classify <curl_rc> <http_code> <location_type> <body_type>
    p_rc="$1"; p_code="$2"; p_loc="$3"; p_body="$4"
    if [ "$p_rc" = 0 ]; then
        case "$p_body" in
            policy-restriction|proxy-ban) printf 'policy-restriction'; return ;;
        esac
    fi
    case "$p_rc" in
        0)
            case "$p_code" in
                5??) printf 'server-error'; return ;;
                2??|3??) : ;;
                *) printf 'unexpected'; return ;;
            esac
            case "$p_loc" in
                redirect-success|success-page|success-redirect) printf 'success' ;;
                login-page) printf 'login' ;;
                *)
                    case "$p_body" in
                        success) printf 'success' ;;
                        login) printf 'login' ;;
                        *)
                            case "$p_code" in
                                204) printf 'reachable-empty' ;;
                                2??) printf 'reachable-page' ;;
                                3??) printf 'portal-redirect' ;;
                                5??) printf 'server-error' ;;
                                *)   printf 'unexpected' ;;
                            esac
                            ;;
                    esac
                    ;;
            esac
            ;;
        28|124) printf 'timeout' ;;
        6|7) printf 'unreachable' ;;
        *) printf 'probe-error' ;;
    esac
}

portal_record() {
    stage="$1"
    [ -d "$SPOOL" ] || return 0
    if [ "$CAP_CURL" != "1" ]; then
        portal_probe=0; portal_code=0; portal_rc=-1; portal_elapsed=0
        portal_state="unavailable"; portal_kind="no-curl"
        portal_location=""; last_portal_probe_mono=$(now_mono)
    fi
    printf '%s\t%s\t%d\t%d\t%d\t%s\t%s\t%s\n' \
        "$(date +%s)" "$stage" "$portal_code" "$portal_rc" \
        "$portal_elapsed" "$portal_state" "$portal_kind" "$portal_location" \
        >> "$SPOOL/portal.tsv" 2>/dev/null
}

portal_tmp_remove() {
    rm -f "$WDIR/portal.headers" "$WDIR/portal-success.headers" \
        "$WDIR/portal.body" "$WDIR/portal.out" "$WDIR/portal-success.out" \
        "$WDIR/portal.pid" "$WDIR/portal.timeout" \
        "$WDIR"/portal*.out.*.tmp 2>/dev/null
    for portal_tmp in "$WDIR/portal.headers" "$WDIR/portal-success.headers" \
        "$WDIR/portal.body" "$WDIR/portal.out" "$WDIR/portal-success.out" \
        "$WDIR/portal.pid" "$WDIR/portal.timeout"; do
        [ -e "$portal_tmp" ] && return 1
    done
    for portal_tmp in "$WDIR"/portal*.out.*.tmp; do
        [ -e "$portal_tmp" ] && return 1
    done
    return 0
}

portal_fetch_terminate() {
    portal_term_pid="$1"
    case "$portal_term_pid" in ''|*[!0-9]*) return 0 ;; esac
    # curl normally honours TERM immediately. The delayed KILL is a fallback
    # for a wedged fetch and also lets the MSYS compatibility process release
    # its redirected result file before cleanup starts.
    kill -TERM "$portal_term_pid" 2>/dev/null
    sleep 1
    kill -9 "$portal_term_pid" 2>/dev/null
}

portal_tmp_cleanup() {
    if [ -n "${portal_fetch_pid:-}" ]; then
        portal_fetch_terminate "$portal_fetch_pid"
        wait_child_exit "$portal_fetch_pid"
        portal_fetch_pid=""
    fi
    if [ -n "${portal_guard_pid:-}" ]; then
        kill "$portal_guard_pid" 2>/dev/null
        wait "$portal_guard_pid" 2>/dev/null
        portal_guard_pid=""
    fi
    # A killed native process can release file handles shortly after wait()
    # reports it gone on the Windows compatibility runtime. Retry only while a
    # known temporary path still exists; a normal router cleanup is immediate.
    portal_cleanup_try=0
    while [ "$portal_cleanup_try" -lt 5 ]; do
        portal_tmp_remove && break
        portal_cleanup_try=$((portal_cleanup_try + 1))
        [ "$portal_cleanup_try" -ge 5 ] || sleep 1
    done
}

# ash wait returns 128+signal when a trap interrupts it, before the child exits.
# These children already have their own deadlines/watchdogs; retain their PID
# and wait through interrupted waits before deleting files or exporting evidence.
wait_child_exit() {
    local child_pid=$1 child_rc
    while :; do
        wait "$child_pid" 2>/dev/null
        child_rc=$?
        if [ "$child_rc" -gt 128 ] && kill -0 "$child_pid" 2>/dev/null; then
            continue
        fi
        return "$child_rc"
    done
}

portal_guard_start() {
    # Vendor ash keeps a finished background curl visible to kill -0 until
    # wait reaps it, and vendor sleep accepts only whole seconds. Wait for curl
    # directly; this single guard covers both GETs without a polling loop.
    (
        trap - EXIT TERM INT HUP
        sleep "$portal_timeout" &
        pg_sleep=$!
        trap 'kill "$pg_sleep" 2>/dev/null; wait "$pg_sleep" 2>/dev/null; exit 0' TERM INT HUP
        wait "$pg_sleep" 2>/dev/null
        : > "$WDIR/portal.timeout"
        pg_fetch=$(cat "$WDIR/portal.pid" 2>/dev/null)
        portal_fetch_terminate "$pg_fetch"
    ) &
    portal_guard_pid=$!
}

portal_fetch() {
    # Both literal GETs share one monotonic deadline. A stuck curl is killed
    # without extending the main heartbeat by a second full timeout.
    # Publish empty bounded files before the deadline check: if the first GET
    # consumed the shared budget, the caller must still be able to read an
    # honest empty result instead of emitting a shell redirection error.
    : > "$2" 2>/dev/null
    : > "$4" 2>/dev/null
    pf_remaining=$(awk -v now="$(now_mono)" -v start="$portal_start_mono" \
        -v limit="$portal_timeout" 'BEGIN { r=limit-(now-start); if (r>0) printf "%.2f", r; else print 0 }')
    [ "$pf_remaining" != "0" ] || return 124
    [ ! -f "$WDIR/portal.timeout" ] || return 124
    pf_code_tmp="$4.$$.tmp"
    (
        trap - EXIT TERM INT HUP
        # The file limit also bounds chunked bodies and response headers when
        # an old curl cannot enforce max-filesize without Content-Length.
        ulimit -f 128 2>/dev/null || :
        exec "$CURL_CMD" -q -sS --noproxy '*' \
            --connect-timeout "$pf_remaining" --max-time "$pf_remaining" \
            --max-filesize 65536 -A "$HTTP_USER_AGENT" \
            -D "$2" -o "$3" -w '%{http_code}' "$1" 2>/dev/null
    ) > "$pf_code_tmp" &
    portal_fetch_pid=$!
    printf '%s\n' "$portal_fetch_pid" > "$WDIR/portal.pid"
    if [ -f "$WDIR/portal.timeout" ]; then
        portal_fetch_terminate "$portal_fetch_pid"
    fi
    wait_child_exit "$portal_fetch_pid"
    pf_rc=$?
    portal_fetch_pid=""
    rm -f "$WDIR/portal.pid" 2>/dev/null
    # The HTTP code lives in a private temporary file until curl has actually
    # exited. A stuck/killed curl can therefore never retain an open handle to
    # the public result file that the cleanup trap is trying to remove.
    if [ -f "$pf_code_tmp" ]; then
        mv "$pf_code_tmp" "$4" 2>/dev/null || :
    fi
    [ ! -f "$WDIR/portal.timeout" ] || return 124
    return "$pf_rc"
}

portal_probe_once() {
    if [ -z "$PORTAL_PROBE_URL" ] || [ -z "$PORTAL_SUCCESS_URL" ]; then
        portal_probe=0; portal_code=0; portal_rc=-1; portal_elapsed=0
        portal_state="unconfigured"; portal_kind="not-configured"; portal_location=""
        last_portal_probe_mono=0
        return 0
    fi
    [ "${watch_stopping:-0}" = 0 ] || return 0
    stage="$1"
    portal_probe=1
    portal_code=0; portal_rc=-1; portal_elapsed=0
    portal_state="unknown"; portal_kind=""; portal_location=""
    last_portal_probe_mono=$(now_mono)

    if [ "$CAP_CURL" != "1" ]; then
        portal_probe=0
        portal_state="unavailable"; portal_kind="no-curl"
        portal_record "$stage"
        return 0
    fi

    portal_tmp_cleanup

    portal_start_mono=$(now_mono)
    portal_guard_start
    portal_fetch "$PORTAL_PROBE_URL" "$WDIR/portal.headers" \
        "$WDIR/portal.body" "$WDIR/portal.out"
    portal_rc=$?
    portal_code=$(tr -cd '0-9' < "$WDIR/portal.out" 2>/dev/null | cut -c1-3)
    case "$portal_code" in ''|*[!0-9]*) portal_code=0 ;; esac
    portal_location=$(awk 'tolower($1)=="location:" { sub(/^[^:]*:[[:space:]]*/, ""); loc=$0 } END { print loc }' "$WDIR/portal.headers" 2>/dev/null)
    portal_location=$(portal_location_type "$portal_location" "$PORTAL_PROBE_URL")
    portal_body_kind=$(portal_body_type "$WDIR/portal.body")
    portal_state=$(portal_classify "$portal_rc" "$portal_code" "$portal_location" "$portal_body_kind")
    portal_kind="$portal_body_kind"
    case "$portal_kind" in
        policy-restriction|proxy-ban)
            [ "$portal_state" = "policy-restriction" ] || portal_kind="" ;;
    esac

    # Probe the success endpoint only when the root proves nothing. A root
    # redirect to the success page already identifies the session; requesting
    # the second page there adds latency during the very outage we are
    # measuring. Empty, unknown and generic portal redirects still get the
    # second read-only check.
    case "$portal_state" in
        reachable-empty|reachable-page|portal-redirect|unexpected)
            portal_fetch "$PORTAL_SUCCESS_URL" "$WDIR/portal-success.headers" \
                /dev/null "$WDIR/portal-success.out"
            p2_rc=$?
            p2_code=$(tr -cd '0-9' < "$WDIR/portal-success.out" 2>/dev/null | cut -c1-3)
            case "$p2_code" in ''|*[!0-9]*) p2_code=0 ;; esac
            p2_loc=$(awk 'tolower($1)=="location:" { sub(/^[^:]*:[[:space:]]*/, ""); loc=$0 } END { print loc }' "$WDIR/portal-success.headers" 2>/dev/null)
            p2_type=$(portal_location_type "$p2_loc" "$PORTAL_SUCCESS_URL")
            p2_state=$(portal_classify "$p2_rc" "$p2_code" "$p2_type" "")
            case "$p2_state" in
                success|login)
                    portal_state="${p2_state}-literal"; portal_location="$p2_type"
                    portal_code="$p2_code"; portal_rc="$p2_rc"; portal_kind=""
                    ;;
            esac
            ;;
    esac

    portal_end_mono=$(now_mono)
    portal_elapsed=$(awk -v a="$portal_start_mono" -v b="$portal_end_mono" \
        'BEGIN{printf "%d", (b-a)*1000}')
    portal_record "$stage"
    portal_tmp_cleanup
}

# Publish one probe result atomically (tmp + rename, per-pid tmp name).
publish_result() {
    # publish_result <result_file> <json>
    result_file="$1"; result_json="$2"
    [ "${watch_stopping:-0}" = 0 ] || return 0
    printf '%s\n' "$result_json" > "$result_file.$$" 2>/dev/null && \
        mv "$result_file.$$" "$result_file" 2>/dev/null
    return 0
}

# Background probe workers keep slow lookups off the 5-second heartbeat.
# Generation checks prevent an old DNS worker from publishing after restart.
dns_worker_loop() {
    watch_stopping=0
    [ -n "${DEVMON_WATCH_GENERATION:-}" ] || return 1
    exec 7>>"$WDIR/probe-dns.worker.lock" || return 1
    flock -x 7 2>/dev/null || { exec 7>&-; return 1; }
    probe_dns_generation_current || return 0
    trap 'watch_stopping=1' TERM INT HUP
    dns_seq=0
    while [ "$watch_stopping" = 0 ]; do
        probe_dns_generation_current || return 0
        probe_dns_stop_requested && return 0
        [ "$dns_configured" = "1" ] || return 0
        dns_seq=$((dns_seq + 1))
        dns_marker="$DEVMON_WATCH_GENERATION:$dns_seq"
        dns_started_mono=$(now_mono)
        dns_start_ts=$(date +%s)
        dns_local_started_mono=$(now_mono)
        probe_lock_acquire || {
            : > "$WDIR/probe-ring.truncated"
            [ ! -f "$SPOOL/event.meta" ] || : > "$SPOOL/probes.truncated"
            echo 'devmon-watch: could not lock probe files before local DNS query' >&2
            return 1
        }
        probe_dns_generation_current && ! probe_dns_stop_requested || {
            probe_lock_release
            return 0
        }
        if ! printf '%s\n' "$dns_marker" > "$WDIR/probe-dns.pending"; then
            [ ! -f "$SPOOL/event.meta" ] || : > "$SPOOL/probes.truncated"
            probe_lock_release
            echo 'devmon-watch: could not record a pending local DNS query' >&2
            return 1
        fi
        if [ -f "$SPOOL/event.meta" ] && [ ! -e "$SPOOL/probes.closed" ]; then
            if ! cp "$WDIR/probe-dns.pending" "$SPOOL/probe-dns.pending"; then
                rm -f "$WDIR/probe-dns.pending"
                : > "$SPOOL/probes.truncated" || :
                probe_lock_release
                echo 'devmon-watch: could not associate the pending DNS query with its event' >&2
                return 1
            fi
        else
            rm -f "$WDIR/probe-dns.pending"
        fi
        probe_lock_release
        dns_bounded_run "$dns_timeout" "$WDIR/dns.local.out" "$NSLOOKUP_CMD" "$DNS_HOST" 127.0.0.1
        dns_local_rc=$?
        dns_local_probe_mono=$(now_mono)
        dns_local_probe_ts=$(date +%s)
        dns_local_probe_elapsed=$(awk -v a="$dns_local_started_mono" -v b="$dns_local_probe_mono" 'BEGIN{printf "%d", (b-a)*1000}')
        dns_local_answers=$(dns_answer_count "$WDIR/dns.local.out")
        dns_local_tokens=$(dns_answer_tokens "$WDIR/dns.local.out")
        dns_local_category=$(dns_error_category "$WDIR/dns.local.out" "$dns_local_rc" "$dns_local_answers")
        rm -f "$WDIR/dns.local.out"
        # The generation check is repeated under the probe lock before publishing.
        probe_lock_acquire || {
            : > "$WDIR/probe-ring.truncated"
            [ ! -f "$SPOOL/event.meta" ] || : > "$SPOOL/probes.truncated"
            echo 'devmon-watch: could not lock probe files to commit local DNS result' >&2
            return 1
        }
        probe_dns_generation_current || { probe_lock_release; return 0; }
        probe_record "$dns_local_probe_ts" "$dns_local_started_mono" \
            "$dns_local_probe_elapsed" dns-local 1 "$dns_local_rc" - \
            "$dns_local_category" "$dns_local_answers" unknown - - - - - "$dns_seq" - lock-held
        if [ "$probe_record_saved" != 1 ]; then
            if [ -f "$SPOOL/event.meta" ] \
                && ! : > "$SPOOL/probes.truncated"; then
                probe_lock_release
                echo 'devmon-watch: could not record a failed local DNS evidence write' >&2
                return 1
            fi
            : > "$WDIR/probe-ring.truncated"
        fi
        probe_event_pending_seq=$(cat "$SPOOL/probe-dns.pending" 2>/dev/null)
        if [ "$probe_event_pending_seq" = "$dns_marker" ]; then
            if ! rm -f "$SPOOL/probe-dns.pending"; then
                probe_lock_release
                echo 'devmon-watch: could not clear the completed local DNS marker' >&2
                return 1
            fi
        fi
        if [ -n "$probe_event_pending_seq" ] \
            && [ "$probe_event_pending_seq" != "$dns_marker" ] \
            && ! : > "$SPOOL/probes.truncated"; then
            probe_lock_release
            echo 'devmon-watch: could not record a superseded local DNS probe' >&2
            return 1
        fi
        if [ "$(cat "$WDIR/probe-dns.pending" 2>/dev/null)" = "$dns_marker" ] \
            && ! rm -f "$WDIR/probe-dns.pending"; then
            [ ! -f "$SPOOL/event.meta" ] || : > "$SPOOL/probes.truncated"
            probe_lock_release
            echo 'devmon-watch: could not clear the completed local DNS marker' >&2
            return 1
        fi
        probe_lock_release
        probe_dns_stop_requested && return 0
        dns_upstream_started_mono=$(now_mono)
        dns_bounded_run "$dns_timeout" "$WDIR/dns.upstream.out" "$NSLOOKUP_CMD" "$DNS_HOST" "$DNS_SERVER"
        dns_upstream_rc=$?
        dns_upstream_probe_mono=$(now_mono)
        dns_upstream_probe_ts=$(date +%s)
        dns_upstream_probe_elapsed=$(awk -v a="$dns_upstream_started_mono" -v b="$dns_upstream_probe_mono" 'BEGIN{printf "%d", (b-a)*1000}')
        dns_upstream_answers=$(dns_answer_count "$WDIR/dns.upstream.out")
        dns_upstream_tokens=$(dns_answer_tokens "$WDIR/dns.upstream.out")
        dns_upstream_category=$(dns_error_category "$WDIR/dns.upstream.out" "$dns_upstream_rc" "$dns_upstream_answers")
        dns_match=$(dns_answers_match "$dns_local_answers" "$dns_upstream_answers" \
            "$dns_local_tokens" "$dns_upstream_tokens")
        dns_record_match=$dns_match
        [ "$dns_record_match" != "match" ] || dns_record_match=same
        dns_local_state_rc=$dns_local_rc
        dns_upstream_state_rc=$dns_upstream_rc
        [ "$dns_local_category" = success ] || dns_local_state_rc=1
        [ "$dns_upstream_category" = success ] || dns_upstream_state_rc=1
        rm -f "$WDIR/dns.upstream.out"
        probe_lock_acquire || {
            : > "$WDIR/probe-ring.truncated"
            [ ! -f "$SPOOL/event.meta" ] || : > "$SPOOL/probes.truncated"
            echo 'devmon-watch: could not lock probe files to commit upstream DNS result' >&2
            return 1
        }
        probe_dns_generation_current || { probe_lock_release; return 0; }
        probe_record "$dns_upstream_probe_ts" "$dns_upstream_started_mono" \
            "$dns_upstream_probe_elapsed" dns-upstream 1 "$dns_upstream_rc" - \
            "$dns_upstream_category" "$dns_upstream_answers" "$dns_record_match" - - - - - "$dns_seq" - lock-held
        probe_lock_release
        dns_local_tokens=""; dns_upstream_tokens=""; dns_match=""
        probe_dns_stop_requested && return 0
        dns_end_mono=$(now_mono)
        dns_elapsed_ms=$(awk -v a="$dns_started_mono" -v b="$dns_end_mono" 'BEGIN{printf "%d", (b-a)*1000}')
        probe_lock_acquire || return 1
        if probe_dns_generation_current; then
            publish_result "$WDIR/dns.result" "$(printf '{"ts":%s,"mono":%s,"elapsed_ms":%d,"local_rc":%d,"upstream_rc":%d,"local_state_rc":%d,"upstream_state_rc":%d,"seq":%d}' "$dns_start_ts" "${dns_end_mono:-0}" "$dns_elapsed_ms" "$dns_local_rc" "$dns_upstream_rc" "$dns_local_state_rc" "$dns_upstream_state_rc" "$dns_seq")"
        fi
        probe_lock_release
        probe_dns_worker_pause || return 0
    done
}
ip_probe_due() {
    # ip_probe_due <now_epoch> <next_epoch> <fast>
    [ "$3" = "1" ] || [ "$1" -ge "$2" ]
}

http_probe_once() {
    # Reuse the existing request. curl resolves Location without following it;
    # the raw URL and temporary response body stay local and only login/policy
    # counts are saved.
    [ "${watch_stopping:-0}" = 0 ] || return 1
    http_body_tmp="$WDIR/http.body.$$"
    rm -f "$http_body_tmp" 2>/dev/null || :
    (umask 077 && : > "$http_body_tmp" 2>/dev/null)
    chmod 600 "$http_body_tmp" 2>/dev/null || :
    http_response=$(
        ulimit -f 128 2>/dev/null || :
        exec "$CURL_CMD" -q -s --noproxy '*' --proxy '' \
            --connect-timeout "$http_timeout" --max-time "$http_timeout" \
            --max-filesize 65536 -A "$HTTP_USER_AGENT" \
            -o "$http_body_tmp" \
            -w '%{http_code}\n%{redirect_url}\n%{time_namelookup}\t%{time_connect}\t%{time_appconnect}\t%{time_starttransfer}\t%{time_total}' \
            "$1" 2>/dev/null
    )
    http_probe_rc=$?
    http_probe_code=${http_response%%'
'*}
    case "$http_probe_code" in *"$http_cr") http_probe_code=${http_probe_code%"$http_cr"} ;; esac
    case "$http_probe_code" in *[!0-9]*|"") http_probe_code=0 ;; esac
    http_response_rest=${http_response#*'
'}
    if [ "$http_response_rest" = "$http_response" ]; then
        http_redirect=""
        http_timing=""
    else
        http_redirect=${http_response_rest%%'
'*}
        case "$http_response_rest" in
            *'
'*) http_timing=${http_response_rest#*'
'} ;;
            *) http_timing="" ;;
        esac
    fi
    http_time_namelookup="-"
    http_time_connect="-"
    http_time_appconnect="-"
    http_time_starttransfer="-"
    http_time_total="-"
    IFS="$(printf '\t')" read -r http_time_name_raw http_time_connect_raw \
        http_time_appconnect_raw http_time_starttransfer_raw http_time_total_raw <<EOF
$http_timing
EOF
    http_time_namelookup=$(probe_timing_value "${http_time_name_raw:-}")
    http_time_connect=$(probe_timing_value "${http_time_connect_raw:-}")
    http_time_appconnect=$(probe_timing_value "${http_time_appconnect_raw:-}")
    http_time_starttransfer=$(probe_timing_value "${http_time_starttransfer_raw:-}")
    http_time_total=$(probe_timing_value "${http_time_total_raw:-}")
    http_probe_login=0
    http_probe_policy=0
    http_probe_proxy_ban=0
    if [ "$http_probe_rc" -eq 0 ] && [ -s "$http_body_tmp" ]; then
        case "$(portal_body_type "$http_body_tmp")" in
            policy-restriction) http_probe_policy=1 ;;
            proxy-ban) http_probe_policy=1; http_probe_proxy_ban=1 ;;
        esac
    fi
    rm -f "$http_body_tmp" 2>/dev/null || :
    case "$http_probe_rc:$http_probe_code" in
        0:301|0:302|0:303|0:307|0:308)
            if [ "$(portal_location_type "$http_redirect" "$1")" = login-page ]; then
                http_probe_login=1
            fi
            ;;
    esac
    http_probe_ts=$(date +%s)
    http_probe_mono=$(now_mono)
    http_probe_elapsed=$(awk -v a="$5" -v b="$http_probe_mono" \
        'BEGIN{printf "%d", (b-a)*1000}')
    http_probe_status=$http_probe_code
    [ "$http_probe_status" -gt 0 ] || http_probe_status="-"
    http_probe_category=$(curl_error_category "$http_probe_rc" "$http_probe_code" \
        "$2" "$1" "$http_time_namelookup" "$http_time_connect" \
        "$http_time_appconnect" "$http_time_starttransfer")
    probe_record "$http_probe_ts" "$5" "$http_probe_elapsed" "$2" "$3" \
        "$http_probe_rc" "$http_probe_status" "$http_probe_category" - - \
        "$http_time_namelookup" "$http_time_connect" "$http_time_appconnect" \
        "$http_time_starttransfer" "$http_time_total" "$4"
    http_response=""; http_redirect=""
}

http_worker_loop() {
    watch_stopping=0
    watch_sleep_pid=""
    http_seq=0
    ip_seq=0
    ip_next_epoch=0
    http_cr=$(printf '\r')
    trap 'rm -f "$WDIR/http.body.$$" 2>/dev/null' EXIT
    trap 'watch_stopping=1; [ -z "$watch_sleep_pid" ] || kill "$watch_sleep_pid" 2>/dev/null' TERM INT HUP
    while [ "$watch_stopping" = 0 ]; do
        # Same caveat as the dns worker: pid file + inherited env pid.
        [ "$DEVMON_WATCH_MAIN_PID" = "$(cat "$WDIR/watch.pid" 2>/dev/null)" ] || exit 0
        kill -0 "$DEVMON_WATCH_MAIN_PID" 2>/dev/null || exit 0
        http_seq=$((http_seq + 1))
        # Publish the independent path before DNS-dependent requests, so a
        # resolver timeout cannot delay this result behind the domain checks.
        #
        # These targets are literal-IP HTTP endpoints and commonly drop port
        # 80 while ordinary web traffic remains healthy. Re-probing two
        # blackholed sockets every 12 seconds kept one curl process in D-state
        # almost continuously on constrained targets and inflated load without improving
        # the 5-second ICMP detection. In a normal state the IP cross-check now
        # runs at ip_probe_interval (default 30s); once devmon enters
        # suspect/outage/recovering it runs on every worker round so TCP/DNS
        # evidence catches up during the event that actually matters.
        ip_now_epoch=$(date +%s)
        ip_probe_fast=0
        grep -Eq '"state":"(suspect|outage|recovering)"' "$WSTATUS" 2>/dev/null \
            && ip_probe_fast=1
        if ip_probe_due "$ip_now_epoch" "$ip_next_epoch" "$ip_probe_fast"; then
            ip_next_epoch=$((ip_now_epoch + ip_probe_interval))
            ip_seq=$((ip_seq + 1))
            ip_started_mono=$(now_mono)
            ip_start_ts=$(date +%s)
            ip_ok_n=0; ip_total_n=0; ip_codes_n=""; ip_login_n=0; ip_policy_n=0; ip_proxy_n=0
            ip_slot=0
            for ip_url in $IP_TARGETS; do
                [ "$watch_stopping" = 0 ] || return 0
                ip_slot=$((ip_slot + 1))
                ip_total_n=$((ip_total_n + 1))
                ip_target_started_mono=$(now_mono)
                http_probe_once "$ip_url" ip-http "$ip_slot" "$ip_seq" \
                    "$ip_target_started_mono"
                ip_code=$http_probe_code; ip_rc=$http_probe_rc
                ip_login_n=$((ip_login_n + http_probe_login))
                ip_policy_n=$((ip_policy_n + http_probe_policy))
                ip_proxy_n=$((ip_proxy_n + http_probe_proxy_ban))
                # 403/404/302 also prove an HTTP responder was reached. They do
                # not establish that arbitrary Internet destinations are usable.
                if [ "$http_probe_policy" -eq 0 ] && [ "$ip_rc" -eq 0 ] && [ "$ip_code" -ge 100 ] && [ "$ip_code" -lt 600 ]; then
                    ip_ok_n=$((ip_ok_n + 1))
                fi
                ip_codes_n="${ip_codes_n}${ip_codes_n:+,}${ip_code}.${ip_rc}"
            done
            ip_end_mono=$(now_mono)
            [ "$watch_stopping" = 0 ] || return 0
            ip_elapsed_ms=$(awk -v a="$ip_started_mono" -v b="$ip_end_mono" 'BEGIN{printf "%d", (b-a)*1000}')
            publish_result "$WDIR/ip.result" "$(printf '{"ts":%s,"mono":%s,"elapsed_ms":%d,"ok":%d,"total":%d,"codes":"%s","seq":%d,"login_redirects":%d,"policy_restrictions":%d,"proxy_bans":%d}' "$ip_start_ts" "${ip_end_mono:-0}" "$ip_elapsed_ms" "$ip_ok_n" "$ip_total_n" "$ip_codes_n" "$ip_seq" "$ip_login_n" "$ip_policy_n" "$ip_proxy_n")"
        fi
        http_started_mono=$(now_mono)
        http_start_ts=$(date +%s)
        http_ok_n=0; http_total_n=0; http_codes_n=""; http_login_n=0; http_policy_n=0; http_proxy_n=0
        [ "$CAP_CURL" = "1" ] || http_codes_n="nocurl"
        if [ "$CAP_CURL" = "1" ]; then
            http_slot=0
            for u in $HTTP_TARGETS; do
                [ "$watch_stopping" = 0 ] || return 0
                http_slot=$((http_slot + 1))
                http_total_n=$((http_total_n + 1))
                http_target_started_mono=$(now_mono)
                http_probe_once "$u" http "$http_slot" "$http_seq" \
                    "$http_target_started_mono"
                code=$http_probe_code; hrc=$http_probe_rc
                http_login_n=$((http_login_n + http_probe_login))
                http_policy_n=$((http_policy_n + http_probe_policy))
                http_proxy_n=$((http_proxy_n + http_probe_proxy_ban))
                if [ "$http_probe_policy" -eq 0 ] && [ "$hrc" -eq 0 ] && [ "$code" -ge 200 ] && [ "$code" -lt 300 ]; then
                    http_ok_n=$((http_ok_n + 1))
                fi
                http_codes_n="${http_codes_n}${http_codes_n:+,}${code}.${hrc}"
            done
        fi
        http_end_mono=$(now_mono)
        [ "$watch_stopping" = 0 ] || return 0
        http_elapsed_ms=$(awk -v a="$http_started_mono" -v b="$http_end_mono" 'BEGIN{printf "%d", (b-a)*1000}')
        publish_result "$WDIR/http.result" "$(printf '{"ts":%s,"mono":%s,"elapsed_ms":%d,"ok":%d,"total":%d,"codes":"%s","seq":%d,"login_redirects":%d,"policy_restrictions":%d,"proxy_bans":%d}' "$http_start_ts" "${http_end_mono:-0}" "$http_elapsed_ms" "$http_ok_n" "$http_total_n" "$http_codes_n" "$http_seq" "$http_login_n" "$http_policy_n" "$http_proxy_n")"
        [ "${DEVMON_HTTP_TEST_ONCE:-0}" = "1" ] && return 0
        sleep "$http_interval" & watch_sleep_pid=$!
        [ "$watch_stopping" = 0 ] || kill "$watch_sleep_pid" 2>/dev/null
        wait "$watch_sleep_pid" 2>/dev/null || :
        watch_sleep_pid=""
    done
}

watch_enable=$(cfg_get watch_enable 1)
[ "$watch_enable" = "1" ] || exit 0

probe_interval=$(clamp_int "$(cfg_get probe_interval 5)" 1 60)
http_interval=$(clamp_int "$(cfg_get http_interval 12)" 5 120)
ip_probe_interval=$(clamp_int "$(cfg_get ip_probe_interval 30)" 5 300)
confirm_fail=$(clamp_int "$(cfg_get confirm_fail 3)" 1 30)
recover_ok_n=$(clamp_int "$(cfg_get recover_ok 2)" 1 30)
tail_seconds=$(clamp_int "$(cfg_get tail_seconds 120)" 0 600)
http_timeout=$(clamp_int "$(cfg_get http_timeout 5)" 1 15)
ping_timeout=$(clamp_int "$(cfg_get ping_timeout 2)" 1 10)
dns_timeout=$(clamp_int "$(cfg_get dns_timeout 5)" 1 15)
portal_timeout=$(clamp_int "$(cfg_get portal_probe_timeout 2)" 1 8)
portal_recheck_seconds=$(clamp_int "$(cfg_get portal_recheck_seconds 60)" 30 600)
upstream_probe_timeout=$(clamp_int "$(cfg_get upstream_probe_timeout 1)" 1 3)
UPSTREAM_BASELINE_MAX_AGE=300
ram_bytes=$(clamp_int "$(cfg_get ram_history_bytes 524288)" 65536 2097152)
ram_seconds=$(clamp_int "$(cfg_get ram_history_seconds 600)" 60 3600)
event_max=$(clamp_int "$(cfg_get event_max_bytes 262144)" 32768 1048576)
event_max_count=$(clamp_int "$(cfg_get event_max_count 48)" 1 128)
persist_quota=$(clamp_int "$(cfg_get persist_quota_bytes 8388608)" 262144 8388608)
write_budget=$(clamp_int "$(cfg_get write_budget_24h 2097152)" 262144 8388608)
EVDIR=$(cfg_get evidence_dir "/etc/devmon/evidence")
# The target routers use POSIX absolute paths. Accept a drive-qualified path as
# well so the native-Lua/BusyBox workstation harness resolves the same
# directory instead of silently falling back to /etc. The character allowlist
# still excludes spaces and shell metacharacters.
EVDIR=$(printf '%s' "$EVDIR" | tr -cd 'a-zA-Z0-9.:/_-')
case "$EVDIR" in
    /*|[A-Za-z]:/*) : ;;
    *) EVDIR="/etc/devmon/evidence" ;;
esac

# Probe lists are administrator-controlled. Empty or missing values leave that
# layer unconfigured rather than sending traffic to a project-specific endpoint.
PUB_TARGETS=$(cfg_get pub_target "")
HTTP_TARGETS=""
for http_candidate in $(cfg_get http_target ""); do
    http_target_valid "$http_candidate" || continue
    HTTP_TARGETS="${HTTP_TARGETS:+$HTTP_TARGETS }$http_candidate"
done
IP_TARGETS=""; ip_target_count=0
for ip_candidate in $(cfg_get ip_target ""); do
    ip_http_target_valid "$ip_candidate" || continue
    case " $IP_TARGETS " in *" $ip_candidate "*) continue ;; esac
    IP_TARGETS="${IP_TARGETS:+$IP_TARGETS }$ip_candidate"
    ip_target_count=$((ip_target_count + 1))
    [ "$ip_target_count" -lt 2 ] || break
done
# Allow a complete worker round plus scheduling slack. Old results never
# become fresh evidence of either an outage or a recovered path.
probe_result_max_age=$((ip_probe_interval + 4 * http_timeout + 2 * dns_timeout + 2 * probe_interval))
DNS_HOST=$(san "$(cfg_get dns_host "")")
DNS_SERVER=$(san "$(cfg_get dns_server "")")
PORTAL_PROBE_URL=$(san "$(cfg_get portal_probe_url "")")
PORTAL_SUCCESS_URL=$(san "$(cfg_get portal_success_url "")")
# Keep -A on every curl request: an empty argument suppresses curl's default
# User-Agent. An explicitly empty test override also wins over a stored value.
HTTP_USER_AGENT="${DEVMON_HTTP_USER_AGENT-$(cfg_get http_user_agent '')}"
HTTP_USER_AGENT=$(printf '%s' "$HTTP_USER_AGENT" | tr -d '\r\n')
HTTP_UA_STATE=omitted
[ -z "$HTTP_USER_AGENT" ] || HTTP_UA_STATE=configured
UPSTREAM_TARGETS=""
for upstream_candidate in $(cfg_get upstream_target ""); do
    upstream_candidate=$(printf '%s' "$upstream_candidate" | tr -cd '0-9.')
    upstream_target_valid "$upstream_candidate" || continue
    case ",$UPSTREAM_TARGETS," in
        *",$upstream_candidate,"*) continue ;;
    esac
    case ",$UPSTREAM_TARGETS," in
        ,,) UPSTREAM_TARGETS="$upstream_candidate" ;;
        *) UPSTREAM_TARGETS="$UPSTREAM_TARGETS $upstream_candidate" ;;
    esac
done
case "$PORTAL_PROBE_URL" in "") : ;; http://*|https://*) : ;; *) PORTAL_PROBE_URL="" ;; esac
case "$PORTAL_SUCCESS_URL" in "") : ;; http://*|https://*) : ;; *) PORTAL_SUCCESS_URL="" ;; esac
BUDGET_FILE="$EVDIR/.budget"

mkdir -p "$WDIR" "$MARKS" "$SPOOL" "$OVERFLOW" "$EVDIR" 2>/dev/null

has_cmd() { command -v "$1" >/dev/null 2>&1; }
CAP_PING=0; has_cmd "$PING_CMD" && CAP_PING=1
CAP_CURL=0; has_cmd "$CURL_CMD" && CAP_CURL=1
CAP_NSLOOKUP=0; has_cmd "$NSLOOKUP_CMD" && CAP_NSLOOKUP=1
CAP_TIMEOUT=0; has_cmd "$TIMEOUT_CMD" && CAP_TIMEOUT=1
CAP_LUA=0; has_cmd "$LUA_BIN" && CAP_LUA=1

# Deterministic policy tests can exercise one portal classification without
# starting the state machine. Production never sets this variable.
if [ "${DEVMON_PORTAL_TEST_ONCE:-0}" = "1" ]; then
    trap 'portal_tmp_cleanup' EXIT
    trap 'exit 0' TERM INT HUP
    : > "$SPOOL/portal.tsv"
    portal_probe_once "${DEVMON_PORTAL_TEST_STAGE:-test}"
    cat "$SPOOL/portal.tsv"
    exit 0
fi

if [ "${DEVMON_HTTP_TEST_ONCE:-0}" = "1" ]; then
    DEVMON_WATCH_MAIN_PID=$$
    printf '%s\n' "$$" > "$WDIR/watch.pid"
    http_worker_loop
    exit 0
fi
if [ "${DEVMON_DNS_TEST_ONCE:-0}" = "1" ]; then
    DEVMON_WATCH_MAIN_PID=$$
    printf '%s\n' "$DEVMON_WATCH_MAIN_PID" > "$WDIR/watch.pid"
    probe_generation_start || exit 1
    dns_configured=1
    dns_worker_loop
    exit 0
fi

degraded=""
degr_add() {
    case ",$degraded," in
        *",$1,"*) : ;;
        *) degraded="${degraded:+$degraded,}$1" ;;
    esac
}
degr_del() {
    new=""
    for d in $(printf '%s' "$degraded" | tr ',' ' '); do
        [ "$d" = "$1" ] && continue
        new="${new:+$new,}$d"
    done
    degraded="$new"
}
[ "$CAP_PING" = "1" ] || degr_add "no-ping"
[ "$CAP_CURL" = "1" ] || degr_add "no-curl"
[ "$CAP_NSLOOKUP" = "1" ] || degr_add "no-nslookup"
[ "$CAP_LUA" = "1" ] || degr_add "no-lua-export"

log_rotate() {
    [ -f "$LOG_FILE" ] || return 0
    sz=$(wc -c < "$LOG_FILE" 2>/dev/null)
    sz=$((sz + 0))
    [ "$sz" -le 32768 ] || : > "$LOG_FILE"
    return 0
}

boot_now=$(tr -cd 'a-zA-Z0-9-' < "$BOOT_FILE" 2>/dev/null | cut -c1-64)
[ -n "$boot_now" ] || boot_now="unknown"
boot_prev=$(cat "$WDIR/.boot" 2>/dev/null)
if [ "$boot_prev" != "$boot_now" ]; then
    printf '%s\n' "$boot_now" > "$WDIR/.boot"
    printf '0\t0\t-\t-\t0\t0\t0\t0\t0\t0\t0\t0\t0\t0\t0\t0\t0\tboot-restart\n' >> "$RING"
fi

pub_configured=0; list_configured "$PUB_TARGETS" && pub_configured=1
dns_configured=0; [ -n "$DNS_HOST" ] && [ -n "$DNS_SERVER" ] && dns_configured=1
http_configured=0; list_configured "$HTTP_TARGETS" && http_configured=1
ip_configured=0; list_configured "$IP_TARGETS" && ip_configured=1
    upstream_configured=0; list_configured "$UPSTREAM_TARGETS" && upstream_configured=1
state="unknown"
state_since_mono=0
wan_up=-1; wan_ip="-"; wan_route=-1
pub_ok=0; pub_total=0; pub_detail=""
dns_local=3; dns_upstream=3
http_ok=0; http_total=0; http_codes="pending"
http_login_redirects=0; http_policy_restrictions=0; http_proxy_bans=0; http_result_seq=0
ip_ok=0; ip_total=0; ip_codes="pending"; ip_elapsed=0; ip_age=-1
ip_login_redirects=0; ip_policy_restrictions=0; ip_proxy_bans=0; ip_result_seq=0
ip_result_state="pending"
dns_elapsed=0; http_elapsed=0
dns_age=-1; http_age=-1
pub_rtt_ms=0; pub_rtt_max_ms=0
ct_cur=0; ct_max=0; st_entries=0; st_drop=0; st_early=0; st_insf=0
load=0; mem_avail=0; soft_drop=0
nfq_queue_full=0; nfq_delivery_failed=0; nfq_drop=0
prev_st_drop=""; prev_soft_drop=""
prev_nfq_queue_full=""; prev_nfq_delivery_failed=""
window_ct_drop=0; window_ct_early_drop=0; window_ct_insert_failed=0
window_softnet_drop=0
window_nfq_queue_full=0; window_nfq_delivery_failed=0
endpoint_fail_total=0; endpoint_fail_streak=0; endpoint_fail_layers=0
pub_fails=0
pub_oks=0
# Consecutive rounds with a reachable path, including HTTP while ICMP is down.
path_oks=0
wan_fails=0
wan_oks=0
auth_pending=0; auth_confirmed=0
http_auth_pending=0; ip_auth_pending=0
http_policy_pending=0; ip_policy_pending=0
http_auth_recover=0; ip_auth_recover=0
http_auth_fails=0; ip_auth_fails=0
http_auth_last_seq=0; ip_auth_last_seq=0
auth_state="unknown"
active_event=""
event_started_utc=""
event_layers=""
event_marks=""
portal_probe=0; portal_code=0; portal_rc=-1; portal_elapsed=0
portal_state="unknown"; portal_kind=""; portal_location=""
last_portal_probe_mono=0
upstream_ok=0; upstream_total=0; upstream_elapsed=0
upstream_state="unknown"; upstream_detail=""
last_upstream_probe_mono=0
upstream_expected_targets=""; upstream_expected_target_count=0
upstream_expected_probe_total=0
upstream_baseline_ready=0
if [ -z "$PORTAL_PROBE_URL" ] || [ -z "$PORTAL_SUCCESS_URL" ]; then
    portal_state="unconfigured"; portal_kind="not-configured"
fi
if [ "$upstream_configured" != "1" ]; then
    upstream_state="unconfigured"
fi
gw_ip="-"; gw_ping=-1
gateway_next_epoch=0
snap_round=0
last_wall_mono_delta=""
clock_ok_rounds=0
degraded_clock=0

ring_trim() {
    cutoff=$(awk -v m="$(now_mono)" -v s="$ram_seconds" 'BEGIN{printf "%d", m - s}')
    awk -v cut="$cutoff" -F'\t' '$1 + 0 >= cut' "$RING" > "$WDIR/ram.tmp" 2>/dev/null && mv "$WDIR/ram.tmp" "$RING"
    sz=$(wc -c < "$RING" 2>/dev/null)
    sz=$((sz + 0))
    guard=0
    while [ "$sz" -gt "$ram_bytes" ] && [ "$guard" -lt 3000 ]; do
        tail -n +2 "$RING" > "$WDIR/ram.tmp" 2>/dev/null && mv "$WDIR/ram.tmp" "$RING"
        sz=$(wc -c < "$RING" 2>/dev/null); sz=$((sz + 0)); guard=$((guard + 1))
    done
}

ring_appends=0
ring_append() {
    printf '%s\n' "$1" >> "$RING" 2>/dev/null
    ring_appends=$((ring_appends + 1))
    # The heartbeat rows are small and bounded. Trim once every six ticks (30
    # seconds in production) instead of scanning the whole ring every five
    # seconds; the extra rows remain inside the same evidence window.
    [ $((ring_appends % 6)) -ne 0 ] || ring_trim
}

wan_probe() {
    wan_up=-1; wan_ip="-"; wan_route=-1
    old_gw_ip=$gw_ip
    wan_status=$("$UBUS_CMD" call network.interface.wan status 2>/dev/null)
    wan_status_rc=$?
    if [ "$wan_status_rc" -eq 0 ]; then
        wan_root_type=$(printf '%s\n' "$wan_status" \
            | "$JSONFILTER_CMD" -t '@' 2>/dev/null) || wan_root_type=""
        wan_up_type=$(printf '%s\n' "$wan_status" \
            | "$JSONFILTER_CMD" -t '@.up' 2>/dev/null) || wan_up_type=""
        if [ "$wan_root_type" = object ] && [ "$wan_up_type" = boolean ]; then
            wan_up_value=$(printf '%s\n' "$wan_status" \
                | "$JSONFILTER_CMD" -e '@.up' 2>/dev/null) || wan_up_value=""
            case "$wan_up_value" in
                1|true) wan_up=1 ;;
                0|false) wan_up=0 ;;
            esac
            wan_ip=$(printf '%s\n' "$wan_status" \
                | "$JSONFILTER_CMD" -e '@["ipv4-address"][0].address' 2>/dev/null) \
                || wan_ip="-"
            case "$wan_ip" in ''|*[!0-9.]*) wan_ip="-" ;; esac
        fi
    fi
    case "$wan_up" in -1|0|1) : ;; *) wan_up=-1 ;; esac
    [ -n "$wan_ip" ] || wan_ip="-"
    route_output=$("$IP_CMD" -4 route show default 2>/dev/null)
    route_rc=$?
    route_has_output=$(printf '%s\n' "$route_output" | awk 'NF { print 1; exit }')
    default_route=$(printf '%s\n' "$route_output" | head -n1)
    if [ "$route_rc" -ne 0 ]; then
        wan_route=-1
    elif [ -z "$route_has_output" ]; then
        wan_route=0
    elif [ "${default_route%% *}" = default ]; then
        wan_route=1
    else
        wan_route=-1
    fi
    [ "$wan_route" = "1" ] || default_route=""
    wan_capture_dev=""
    set -- $default_route
    while [ "$#" -gt 1 ]; do
        if [ "$1" = dev ]; then wan_capture_dev=$2; break; fi
        shift
    done
    # Gateway reachability is a layer-separation signal, never part of the
    # pub vote: when the break is beyond the ISP gateway the gateway still
    # answers, and counting it in pub_ok would hide exactly those outages.
    # pub all-fail + gateway answering = upstream break;
    # pub all-fail + gateway silent = last-mile or routing problem.
    probe_gw_ip=$(printf '%s\n' "$default_route" | awk '
        {
            for (i=1; i<NF; i++) if ($i == "via" && $(i+1) ~ /^[0-9.]+$/) {
                print $(i+1)
                exit
            }
        }')
    [ -n "$probe_gw_ip" ] || probe_gw_ip="-"
    # Keep the last known reachability result between the 30-second probes.
    # Resetting it on every five-second heartbeat made status and event rows
    # alternate between 1 and -1 even though the gateway did not change.
    if [ "$probe_gw_ip" != "$old_gw_ip" ]; then
        gw_ping=-1
        gateway_next_epoch=0
    fi
    gw_ip=$probe_gw_ip
}

gateway_probe() {
    [ "${watch_stopping:-0}" = 0 ] || return 0
    if [ "$gw_ip" != "-" ] && [ "$CAP_PING" = "1" ]; then
        if "$PING_CMD" -c 1 -W "$ping_timeout" -s 8 "$gw_ip" >/dev/null 2>&1; then
            gw_ping=1
        else
            gw_ping=0
        fi
    fi
}

pub_probe() {
    # Bounded by ping -W; also parses per-target RTT so quality, not only
    # success/failure, is visible (ICMP loss ratio is NOT app packet loss).
    pub_ok=0; pub_total=0; pub_detail=""; pub_rtt_ms=0; pub_rtt_max_ms=0
    [ "$pub_configured" = "1" ] || return 0
    for t in $PUB_TARGETS; do
        [ "${watch_stopping:-0}" = 0 ] || return 0
        pub_total=$((pub_total + 1))
        rc=1; rtt=""
        if [ "$CAP_PING" = "1" ]; then
            ping_out=$("$PING_CMD" -c 1 -W "$ping_timeout" -s 8 "$t" 2>/dev/null)
            rc=$?
            if [ "$rc" -eq 0 ]; then
                rtt=$(printf '%s\n' "$ping_out" | awk '/time=/ { for (i=1;i<=NF;i++) if ($i ~ /^time=/) { v=substr($i,6); sub(/ms$/, "", v); print v; exit } }')
                case "$rtt" in ''|*[!0-9.]*) rtt="" ;; esac
            fi
        fi
        if [ "$rc" -eq 0 ]; then
            pub_ok=$((pub_ok + 1))
            pub_detail="${pub_detail}${pub_detail:+,}${t}:0:${rtt:-0}"
            if [ -n "$rtt" ]; then
                # BusyBox printf "%d" rejects a non-integer argument (it prints
                # "invalid number" and emits 0), and status_write formats
                # rtt_max_ms with %d. Round here so a fractional ping RTT
                # (e.g. time=36.550 ms) cannot silently collapse the peak to 0.
                cmp_rtt=$(awk -v a="$rtt" -v m="$pub_rtt_max_ms" 'BEGIN{printf "%d", (a>m)?a:m}')
                pub_rtt_max_ms=$cmp_rtt
                pub_rtt_ms=$(awk -v a="$rtt" -v s="$pub_rtt_ms" 'BEGIN{printf "%.1f", s+a}')
            fi
        else
            pub_detail="${pub_detail}${pub_detail:+,}${t}:1:-"
        fi
    done
    [ "$pub_total" -gt 0 ] || return 0
    if [ "$pub_ok" -gt 0 ]; then
        pub_rtt_ms=$(awk -v s="$pub_rtt_ms" -v n="$pub_ok" 'BEGIN{printf "%d", s/n}')
    else
        pub_rtt_ms=0
    fi
    return 0
}

# read_bg_results: pick up the latest completed DNS/HTTP worker results.
# While a first result is still pending the values stay 3 (waiting), which the
# UI renders distinctly from failure; ages make cached results honest.
read_bg_results() {
    # Parse both worker files with one awk process per heartbeat. The previous
    # path spawned several cat/awk pipelines for each file every five seconds.
    dns_file=/dev/null
    http_file=/dev/null
    [ -f "$WDIR/dns.result" ] && dns_file="$WDIR/dns.result"
    [ -f "$WDIR/http.result" ] && http_file="$WDIR/http.result"
    if [ "$dns_file" != /dev/null ] || [ "$http_file" != /dev/null ]; then
        bg_fields=$(awk '
            function number(key, v) {
                v=record
                if (v !~ "\\\"" key "\\\":") return ""
                sub(".*\\\"" key "\\\":[[:space:]]*", "", v)
                sub(/[,}].*/, "", v)
                return v
            }
            FILENAME==ARGV[1] {
                record=$0
                dlocal=number("local_state_rc")
                if (dlocal == "") dlocal=number("local_rc")
                dupstream=number("upstream_state_rc")
                if (dupstream == "") dupstream=number("upstream_rc")
                dmono=number("mono")
                delapsed=number("elapsed_ms")
                next
            }
            FILENAME==ARGV[2] {
                record=$0
                hok=number("ok")
                htotal=number("total")
                hmono=number("mono")
                helapsed=number("elapsed_ms")
                hlogin=number("login_redirects")
                hpolicy=number("policy_restrictions")
                hproxy=number("proxy_bans")
                hseq=number("seq")
                hcodes=$0
                if (hcodes ~ /"codes":"/) {
                    sub(/.*"codes":"/, "", hcodes)
                    sub(/".*/, "", hcodes)
                } else {
                    hcodes=""
                }
            }
            END {
                printf "%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s", \
                    dlocal, dupstream, dmono, delapsed, \
                    hok, htotal, hcodes, hmono, helapsed, hlogin, hseq, hpolicy, hproxy
            }' "$dns_file" "$http_file")
        IFS='|' read -r dns_local dns_upstream dns_mono_bg dns_elapsed \
            http_ok http_total http_codes http_mono_bg http_elapsed http_login_redirects http_result_seq http_policy_restrictions http_proxy_bans <<EOF
$bg_fields
EOF
        case "$dns_local" in ''|*[!0-9]*) dns_local=2 ;; esac
        case "$dns_upstream" in ''|*[!0-9]*) dns_upstream=2 ;; esac
        # now_mono() reads /proc/uptime's first field, which ALWAYS carries a
        # fraction ("622254.59"). A digits-only guard rejected the decimal
        # point and zeroed the baseline, so the age below became now-0, i.e.
        # the entire uptime: a probe that finished 11s earlier was published
        # as "172 hours ago". Digits plus at most one dot are accepted now;
        # anything else still zeroes, and a zeroed baseline is treated as
        # unknown rather than turned into a bogus age.
        case "$dns_mono_bg" in ''|.|*[!0-9.]*|*.*.*) dns_mono_bg=0 ;; esac
        case "$dns_elapsed" in ''|*[!0-9]*) dns_elapsed=0 ;; esac
        if [ "${dns_mono_bg%%.*}" -gt 0 ] 2>/dev/null; then
            dns_age=$(awk -v m="$(now_mono)" -v r="$dns_mono_bg" 'BEGIN{d=m-r; if(d<0)d=0; printf "%d", d}')
        fi
        case "$http_ok" in ''|*[!0-9]*) http_ok=0 ;; esac
        case "$http_total" in ''|*[!0-9]*) http_total=0 ;; esac
        # Existing deployed worker files predate login_redirects. Missing means
        # no such observation, rather than treating every 302 as a login.
        case "$http_login_redirects" in ''|*[!0-9]*) http_login_redirects=0 ;; esac
        case "$http_policy_restrictions" in ''|*[!0-9]*) http_policy_restrictions=0 ;; esac
        case "$http_proxy_bans" in ''|*[!0-9]*) http_proxy_bans=0 ;; esac
        case "$http_result_seq" in ''|*[!0-9]*) http_result_seq=0 ;; esac
        # Same decimal-baseline bug as the dns branch above.
        case "$http_mono_bg" in ''|.|*[!0-9.]*|*.*.*) http_mono_bg=0 ;; esac
        case "$http_elapsed" in ''|*[!0-9]*) http_elapsed=0 ;; esac
        if [ "${http_mono_bg%%.*}" -gt 0 ] 2>/dev/null; then
            http_age=$(awk -v m="$(now_mono)" -v r="$http_mono_bg" 'BEGIN{d=m-r; if(d<0)d=0; printf "%d", d}')
        fi
    fi
    ip_ok=0; ip_total=0; ip_age=-1; ip_elapsed=0; ip_codes="pending"
    ip_login_redirects=0; ip_policy_restrictions=0; ip_proxy_bans=0; ip_result_seq=0
    ip_result_state="pending"
    [ "$CAP_CURL" = "1" ] || ip_result_state="unavailable"
    if [ -f "$WDIR/ip.result" ]; then
        # One awk process per tick for the whole result, rather than a process
        # per field on the small target CPU.
        ip_fields_bg=$(awk '
            function number(key, v) {
                v=$0
                if (v !~ "\\\"" key "\\\":") return ""
                sub(".*\\\"" key "\\\":", "", v)
                sub(/[,}].*/, "", v)
                return v
            }
            {
                codes=$0
                if (codes ~ /"codes":"/) { sub(/.*"codes":"/, "", codes); sub(/".*/, "", codes) }
                else codes=""
                printf "%s|%s|%s|%s|%s|%s|%s|%s|%s", number("ok"), number("total"), number("mono"), number("elapsed_ms"), codes, number("login_redirects"), number("seq"), number("policy_restrictions"), number("proxy_bans")
            }' "$WDIR/ip.result" 2>/dev/null)
        IFS='|' read -r ip_ok ip_total ip_mono_bg ip_elapsed ip_codes ip_login_redirects ip_result_seq ip_policy_restrictions ip_proxy_bans <<EOF
$ip_fields_bg
EOF
        case "$ip_ok" in ''|*[!0-9]*) ip_ok=0 ;; esac
        case "$ip_total" in ''|*[!0-9]*) ip_total=0 ;; esac
        case "$ip_login_redirects" in ''|*[!0-9]*) ip_login_redirects=0 ;; esac
        case "$ip_policy_restrictions" in ''|*[!0-9]*) ip_policy_restrictions=0 ;; esac
        case "$ip_proxy_bans" in ''|*[!0-9]*) ip_proxy_bans=0 ;; esac
        case "$ip_result_seq" in ''|*[!0-9]*) ip_result_seq=0 ;; esac
        case "$ip_elapsed" in ''|*[!0-9]*) ip_elapsed=0 ;; esac
        case "$ip_mono_bg" in ''|.|*[!0-9.]*|*.*.*) ip_mono_bg=0 ;; esac
        if [ "${ip_mono_bg%%.*}" -gt 0 ] 2>/dev/null; then
            ip_age=$(awk -v m="$(now_mono)" -v r="$ip_mono_bg" 'BEGIN{d=m-r; if(d<0)d=0; printf "%d", d}')
        fi
        ip_result_state="ready"
        if [ "$ip_total" -le 0 ] || [ "$ip_total" -gt 2 ] || [ "$ip_ok" -gt "$ip_total" ] || [ "$ip_age" -lt 0 ]; then
            ip_result_state="unavailable"; ip_ok=0; ip_total=0
        elif [ "$ip_age" -gt "$probe_result_max_age" ]; then
            ip_result_state="stale"; ip_ok=0; ip_total=0
        fi
    fi
    [ "$dns_configured" = "1" ] || {
        dns_local=3; dns_upstream=3; dns_elapsed=0; dns_age=-1
    }
    [ "$http_configured" = "1" ] || {
        http_ok=0; http_total=0; http_codes="pending"; http_elapsed=0; http_age=-1
        http_login_redirects=0; http_policy_restrictions=0
        http_proxy_bans=0; http_result_seq=0
    }
    [ "$ip_configured" = "1" ] || {
        ip_ok=0; ip_total=0; ip_codes="pending"; ip_elapsed=0; ip_age=-1
        ip_login_redirects=0; ip_policy_restrictions=0
        ip_proxy_bans=0; ip_result_seq=0; ip_result_state="pending"
    }
    return 0
}

auth_observe() {
    # HTTP and IP are produced by one worker, but the IP result arrives first
    # and has a slower cadence. Each source votes only once per fresh sequence.
    http_policy_now=${http_policy_restrictions:-0}
    ip_policy_now=${ip_policy_restrictions:-0}
    http_policy_pending=${http_policy_pending:-0}
    ip_policy_pending=${ip_policy_pending:-0}
    if [ "$http_known" = 1 ] && [ "$http_result_seq" -gt 0 ]; then
        if [ "$http_result_seq" != "$http_auth_last_seq" ]; then
            if [ "$http_auth_last_seq" -gt 0 ] \
                && [ "$http_result_seq" -ne $((http_auth_last_seq + 1)) ]; then
                http_auth_fails=0; http_auth_recover=0
            fi
            http_auth_last_seq=$http_result_seq
            if [ "$http_login_redirects" -gt 0 ] || [ "$http_policy_now" -gt 0 ]; then
                http_auth_fails=$((http_auth_fails + 1))
                http_auth_pending=1; http_auth_recover=0
                [ "$http_policy_now" -gt 0 ] && http_policy_pending=1
            else
                http_auth_fails=0
                if [ "$http_auth_pending" = 1 ] && [ "$http_total" -gt 0 ] && [ "$http_ok" -eq "$http_total" ]; then
                    http_auth_recover=$((http_auth_recover + 1))
                    if [ "$http_auth_recover" -ge "$recover_ok_n" ]; then
                        http_auth_pending=0; http_auth_recover=0; http_policy_pending=0
                    fi
                else
                    http_auth_recover=0
                fi
            fi
        fi
    else
        http_auth_fails=0; http_auth_recover=0
    fi
    if [ "$ip_known" = 1 ] && [ "$ip_result_seq" -gt 0 ]; then
        if [ "$ip_result_seq" != "$ip_auth_last_seq" ]; then
            if [ "$ip_auth_last_seq" -gt 0 ] \
                && [ "$ip_result_seq" -ne $((ip_auth_last_seq + 1)) ]; then
                ip_auth_fails=0; ip_auth_recover=0
            fi
            ip_auth_last_seq=$ip_result_seq
            if [ "$ip_login_redirects" -gt 0 ] || [ "$ip_policy_now" -gt 0 ]; then
                ip_auth_fails=$((ip_auth_fails + 1))
                ip_auth_pending=1; ip_auth_recover=0
                [ "$ip_policy_now" -gt 0 ] && ip_policy_pending=1
            else
                ip_auth_fails=0
                ip_auth_recovery_ok=0
                if [ "$ip_total" -gt 0 ] && [ "$ip_ok" -eq "$ip_total" ]; then
                    case "$ip_codes" in
                        3??.*|*,3??.*) : ;;
                        *) ip_auth_recovery_ok=1 ;;
                    esac
                fi
                if [ "$ip_auth_pending" = 1 ] && [ "$ip_auth_recovery_ok" = 1 ]; then
                    ip_auth_recover=$((ip_auth_recover + 1))
                    if [ "$ip_auth_recover" -ge "$recover_ok_n" ]; then
                        ip_auth_pending=0; ip_auth_recover=0; ip_policy_pending=0
                    fi
                else
                    ip_auth_recover=0
                fi
            fi
        fi
    else
        ip_auth_fails=0; ip_auth_recover=0
    fi
    if [ "$http_auth_fails" -ge "$confirm_fail" ] || [ "$ip_auth_fails" -ge "$confirm_fail" ]; then
        auth_confirmed=1
    fi
    # A walled garden can let domain probes succeed while IP probes still go
    # to the login page. Each source that saw a login needs its own fresh
    # successful responses; ICMP or another source cannot clear that evidence.
    auth_pending=0
    if [ "$http_auth_pending" = 1 ] || [ "$ip_auth_pending" = 1 ]; then
        auth_pending=1
    else
        auth_confirmed=0
        http_policy_pending=0
        ip_policy_pending=0
    fi
    auth_state=unknown
    if [ "$auth_pending" = 1 ]; then
        if [ "$http_policy_pending" = 1 ] || [ "$ip_policy_pending" = 1 ]; then
            auth_state=policy-suspect
            [ "$auth_confirmed" != 1 ] || auth_state=policy-restriction
        else
            auth_state=suspect
            [ "$auth_confirmed" != 1 ] || auth_state=login-required
        fi
    elif [ "$http_known" = 1 ] && [ "$http_ok" -gt 0 ]; then
        auth_state=no-login-redirect
    fi
}

sys_probe() {
    ct_cur=$(cat "$CT_COUNT_FILE" 2>/dev/null)
    ct_max=$(cat "$CT_MAX_FILE" 2>/dev/null)
    case "$ct_cur" in ''|*[!0-9]*) ct_cur=0 ;; esac
    case "$ct_max" in ''|*[!0-9]*) ct_max=0 ;; esac
    # /proc/net/stat/nf_conntrack is hexadecimal, and column positions can
    # differ across kernels. Decode by header name with an explicit parser:
    # BusyBox awk has no strtonum(), and "$field + 0" silently truncates at the
    # first a-f digit (for example 1a -> 1).
    read_stats=$(awk '
        function hex2dec(h,    i, c, v) {
            v = 0
            h = tolower(h)
            for (i = 1; i <= length(h); i++) {
                c = index("0123456789abcdef", substr(h, i, 1))
                if (c <= 0) return 0
                v = v * 16 + c - 1
            }
            return v
        }
        NR == 1 {
            for (i = 1; i <= NF; i++) col[$i] = i
            next
        }
        NR == 2 {
            # "entries" is the global count repeated on every per-CPU row:
            # take the first data row, never the sum.
            entries = col["entries"] ? hex2dec($col["entries"]) : 0
        }
        {
            di = col["drop"]; ei = col["early_drop"]; ii = col["insert_failed"]
            if (di) drop += hex2dec($di)
            if (ei) early += hex2dec($ei)
            if (ii) insf += hex2dec($ii)
        }
        END { printf "%.0f %.0f %.0f %.0f", entries, drop, early, insf }
    ' "$CT_STAT_FILE" 2>/dev/null)
    [ -n "$read_stats" ] || read_stats="0 0 0 0"
    st_entries=${read_stats%% *}
    rest=${read_stats#* }
    st_drop=${rest%% *}
    rest=${rest#* }
    st_early=${rest%% *}
    st_insf=${rest##* }
    load=$(cut -d' ' -f1 "$LOADAVG" 2>/dev/null); case "$load" in ''|*[!0-9.]*) load=0 ;; esac
    mem_avail=$(awk '/^MemAvailable:/{print $2}' "$MEMINFO" 2>/dev/null)
    case "$mem_avail" in ''|*[!0-9]*) mem_avail=0 ;; esac
    # softnet_stat: per-CPU rows, hex. col2 = dropped, col3 = time_squeeze.
    soft_drop=$(awk '{
        h = $2; v = 0
        for (i = 1; i <= length(h); i++) {
            c = index("0123456789abcdef", tolower(substr(h, i, 1)))
            if (c > 0) v = v * 16 + c - 1
        }
        d += v
    } END { printf "%.0f", d }' "$SOFTNET" 2>/dev/null)
    [ -n "$soft_drop" ] || soft_drop=0
    nfq_queue_full=0; nfq_delivery_failed=0; nfq_drop=0
    if [ -f "$NFQUEUE" ]; then
        # Linux reports two independent loss counters: column 6 is a packet
        # dropped because the userspace queue was full, while column 7 is a
        # delivery/user-space failure. Keep both visible and retain nfq_drop as
        # their compatibility sum.
        nfq_read=$(awk '{ q += $6 + 0; u += $7 + 0 }
            END { printf "%.0f %.0f", q, u }' "$NFQUEUE" 2>/dev/null)
        [ -n "$nfq_read" ] || nfq_read="0 0"
        nfq_queue_full=${nfq_read%% *}
        nfq_delivery_failed=${nfq_read##* }
        nfq_drop=$(awk -v q="$nfq_queue_full" -v u="$nfq_delivery_failed" \
            'BEGIN{printf "%.0f", q + u}')
    fi

    # Every published counter has two honest views: the absolute value since
    # boot, and the positive delta since this watcher's previous sample. A
    # reset (service restart or kernel counter rollover) starts a new window at
    # zero instead of manufacturing a huge negative or forward jump.
    counter_delta() {
        awk -v current="$1" -v previous="$2" 'BEGIN {
            if (previous == "") { print 0; exit }
            d = current - previous
            if (d < 0) d = 0
            printf "%.0f", d
        }'
    }
    window_ct_drop=$(counter_delta "$st_drop" "$prev_st_drop")
    window_ct_early_drop=$(counter_delta "$st_early" "$prev_st_early")
    window_ct_insert_failed=$(counter_delta "$st_insf" "$prev_st_insf")
    window_softnet_drop=$(counter_delta "$soft_drop" "$prev_soft_drop")
    window_nfq_queue_full=$(counter_delta "$nfq_queue_full" "$prev_nfq_queue_full")
    window_nfq_delivery_failed=$(counter_delta "$nfq_delivery_failed" "$prev_nfq_delivery_failed")
    prev_st_drop=$st_drop; prev_st_early=$st_early; prev_st_insf=$st_insf
    prev_soft_drop=$soft_drop
    prev_nfq_queue_full=$nfq_queue_full
    prev_nfq_delivery_failed=$nfq_delivery_failed
}

sample_loss_fields() {
    # Append-only evidence schema: both cumulative and window loss survive an
    # event export. These values were already sampled; no extra kernel scans.
    sample_http_login=0; sample_ip_login=0
    sample_http_policy=0; sample_ip_policy=0
    sample_http_proxy=0; sample_ip_proxy=0
    [ "$http_known" != 1 ] || sample_http_login=$http_login_redirects
    [ "$ip_known" != 1 ] || sample_ip_login=$ip_login_redirects
    [ "$http_known" != 1 ] || sample_http_policy=$http_policy_restrictions
    [ "$ip_known" != 1 ] || sample_ip_policy=$ip_policy_restrictions
    [ "$http_known" != 1 ] || sample_http_proxy=$http_proxy_bans
    [ "$ip_known" != 1 ] || sample_ip_proxy=$ip_proxy_bans
    printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s' \
        "$1" "$soft_drop" "$nfq_queue_full" "$nfq_delivery_failed" \
        "$window_ct_drop" "$window_ct_early_drop" "$window_ct_insert_failed" \
        "$window_softnet_drop" "$window_nfq_queue_full" "$window_nfq_delivery_failed" \
        "$endpoint_fail_layers" "$endpoint_fail_total" "$endpoint_fail_streak" \
        "$([ -r "$NFQUEUE" ] && echo 1 || echo 0)" \
        "$sample_http_login" "$sample_ip_login" "$sample_http_policy" "$sample_ip_policy" \
        "$sample_http_proxy" "$sample_ip_proxy"
}

event_id_new() {
    event_base=$(date -u +%Y%m%dT%H%M%S | tr -cd 'A-Za-z0-9T')
    event_suffix=$(( $(date +%s) % 1000 ))
    event_try=0
    while [ "$event_try" -lt 1000 ]; do
        event_candidate=$(printf 'E%s-%03d' "$event_base" "$event_suffix" \
            | tr -cd 'A-Za-z0-9T-')
        if [ "$event_candidate" != "${active_event:-}" ] \
            && [ ! -e "$EVDIR/$event_candidate.json" ] \
            && [ ! -e "$EVDIR/.$event_candidate.tmp" ] \
            && [ ! -e "$OVERFLOW/$event_candidate" ]; then
            printf '%s' "$event_candidate"
            return 0
        fi
        event_suffix=$(( (event_suffix + 1) % 1000 ))
        event_try=$((event_try + 1))
    done
    return 1
}

snapshot_take() {
    [ -d "$SPOOL" ] || return 0
    snap_dir="$SPOOL/snapshots"
    mkdir -p "$snap_dir" 2>/dev/null
    snap_n=$((snap_n + 1))
    out="$snap_dir/snap_$(printf '%03d' "$snap_n").txt"
    {
        echo "utc=$(date -u +%Y-%m-%dT%H:%M:%SZ) mono=$(now_mono)"
        # Whitelisted failure metadata only; its original timestamp prevents a
        # much older helper error from being mistaken for this event's cause.
        awk -F '\t' 'NF == 3 && $1 ~ /^[0-9]+$/ && $2 ~ /^[0-9]+$/ &&
            $3 ~ /^(unavailable|socket|nonce|nonce-length|id|clock|clock-jump|poll-limit|poll|recv|packet-limit|rtt|uptime|internal|unknown)$/ {
                print "fast-rtt-error\t" $0; exit
            }' "$FAST_RTT_ERROR" 2>/dev/null
        echo "# top sources (original direction, first src= per entry)"
        awk '{ s=""; for (i=1;i<=NF;i++) if ($i ~ /^src=/) { s=substr($i,5); break }
               if (s != "") c[s]++ } END { for (k in c) print c[k], k }' "$CT_FILE" 2>/dev/null | sort -rn | head -n 8
        echo "# tcp states"
        awk '$3=="tcp"{print $6}' "$CT_FILE" 2>/dev/null | sort | uniq -c | sort -rn | head -n 10
        echo "# top original dports"
        awk '{ s=""; si=0; for (i=1;i<=NF;i++) if ($i ~ /^src=/) { s=substr($i,5); si=i; break }
               for (j=si+1;j<=NF;j++) if ($j ~ /^dport=/) { print substr($j,7); break } }' "$CT_FILE" 2>/dev/null | \
            sort | uniq -c | sort -rn | head -n 12
        echo "# recent system log (filtered)"
        "$LOGREAD_CMD" -l 40 2>/dev/null \
            | grep -viE 'passwd|{{password}}|psk|secret|token|authorization|credential|api[_-]?key' \
            | tail -n 40
    } > "$out" 2>/dev/null
}

fingerprint_snapshot_take() {
    [ -d "$SPOOL" ] || return 0
    fingerprint_snapshot="$SPOOL/snapshots/fingerprint_001.txt"
    mkdir -p "$SPOOL/snapshots" 2>/dev/null
    {
        printf 'meta\tfingerprint-summary\t%s\t%s\n' \
            "$fingerprint_summary" "$fingerprint_hint"
        printf 'cache\tmono=%s\tage_s=%s\trefresh_s=%s\n' \
            "$fingerprint_refreshed" "$(( $(now_mono_int) - fingerprint_refreshed ))" \
            "$FINGERPRINT_CACHE_SECONDS"
        printf 'ua2f\tenabled=%s\tprocesses=%s\tnfqueue=%s\tcustom_ua=%s\thttp_ua_match=%s\n' \
            "$fingerprint_ua2f_enabled" "$fingerprint_process_count" \
            "$fingerprint_nfqueue" "$fingerprint_custom_ua" "$fingerprint_ua_match"
        printf 'http\tua_state=%s\n' "$HTTP_UA_STATE"
        printf 'ttl\tstate=%s\tvalue=%s\n' \
            "$fingerprint_ttl_state" "$fingerprint_ttl_value"
        printf 'offload\tflow=%s\thw=%s\thnat=%s\tcoverage=%s\n' \
            "$fingerprint_flow_offloading" "$fingerprint_flow_offloading_hw" \
            "$fingerprint_hnat" "$fingerprint_coverage"
    } > "$fingerprint_snapshot" 2>/dev/null
    chmod 600 "$fingerprint_snapshot" 2>/dev/null
}

# Event-only LAN-side evidence. These counters are captured only after an
# outage event opens, exactly twice: at the opening boundary and two
# heartbeats later. Normal state never scans bridge/wireless state or ARP.
#
# No address or hardware identifier is written: ARP is grouped by interface
# and flag, bridge FDB by port/state, and Wi-Fi by aggregate station counters.
network_snapshot_delta() {
    # network_snapshot_delta <first snapshot> <second snapshot>
    awk -F '\t' '
        BEGIN {
            split("RX_bytes RX_packets RX_errs RX_drop RX_fifo RX_frame RX_compressed RX_multicast TX_bytes TX_packets TX_errs TX_drop TX_fifo TX_colls TX_carrier TX_compressed", n, " ")
        }
        FILENAME == ARGV[1] {
            if ($1 == "net" && NF >= 18) {
                key = $2
                for (i = 3; i <= 18; i++) old_net[key, i] = $i
                seen_net[key] = 1
            } else if ($1 == "softnet" && NF >= 5) {
                old_soft[$2] = $3 " " $4 " " $5
                seen_soft[$2] = 1
            } else if ($1 == "arp" && NF >= 4) {
                key = $2 " " $3
                old_arp[key] = $4
                seen_arp[key] = 1
            } else if ($1 == "fdb" && NF >= 5) {
                key = $2 " " $3 " " $4
                old_fdb[key] = $5
                seen_fdb[key] = 1
            } else if ($1 == "wifi" && NF >= 9) {
                key = $2
                old_wifi[key, 0] = $3
                old_wifi[key, 1] = $4
                old_wifi[key, 2] = $5
                old_wifi[key, 3] = $6
                old_wifi[key, 4] = $7
                old_wifi[key, 5] = (NF >= 11 && $11 == "complete")
                seen_wifi[key] = 1
            } else if ($1 == "wifistation" && NF >= 5) {
                key = $2 " " $3
                old_station[key] = $4 " " $5
                seen_station[key] = 1
            }
            next
        }
        {
            if ($1 == "net" && NF >= 18 && seen_net[$2]) {
                for (i = 3; i <= 18; i++) {
                    d = ($i + 0) - (old_net[$2, i] + 0)
                    if (d != 0) printf "delta\tnet\t%s\t%s\t%.0f\n", $2, n[i-2], d
                }
            } else if ($1 == "softnet" && NF >= 5 && seen_soft[$2]) {
                split(old_soft[$2], p, " ")
                d = ($3 + 0) - (p[1] + 0)
                if (d != 0) printf "delta\tsoftnet\t%s\tprocessed\t%.0f\n", $2, d
                d = ($4 + 0) - (p[2] + 0)
                if (d != 0) printf "delta\tsoftnet\t%s\tdropped\t%.0f\n", $2, d
                d = ($5 + 0) - (p[3] + 0)
                if (d != 0) printf "delta\tsoftnet\t%s\ttime_squeeze\t%.0f\n", $2, d
            } else if ($1 == "arp" && NF >= 4 && seen_arp[$2 " " $3]) {
                d = ($4 + 0) - (old_arp[$2 " " $3] + 0)
                if (d != 0) printf "delta\tarp\t%s\t%s\t%.0f\n", $2, $3, d
            } else if ($1 == "fdb" && NF >= 5 && seen_fdb[$2 " " $3 " " $4]) {
                key = $2 " " $3 " " $4
                d = ($5 + 0) - (old_fdb[key] + 0)
                if (d != 0) printf "delta\tfdb\t%s\t%s\t%s\t%.0f\n", $2, $3, $4, d
            } else if ($1 == "wifi" && NF >= 9 && seen_wifi[$2]) {
                new_wifi[$2] = 1
                current_wifi[$2, 0] = $3
                for (i = 1; i <= 4; i++) current_wifi[$2, i] = $(i + 3)
                current_wifi[$2, 5] = (NF >= 11 && $11 == "complete")
                current_wifi_seen[$2] = 1
            } else if ($1 == "wifistation" && NF >= 5) {
                key = $2 " " $3
                new_station[key] = $4 " " $5
                seen_station[key] = 1
            }
        }
        END {
            split("tx_retries tx_failed rx_bytes tx_bytes", wn, " ")
            for (iface in current_wifi_seen) {
                set_changed = (current_wifi[iface, 0] + 0) != (old_wifi[iface, 0] + 0)
                for (key in old_station) {
                    split(key, station_key, " ")
                    if (station_key[1] == iface && !(key in new_station))
                        set_changed = 1
                }
                for (key in new_station) {
                    split(key, station_key, " ")
                    if (station_key[1] == iface && !(key in old_station))
                        set_changed = 1
                }
                if (old_wifi[iface, 5] && current_wifi[iface, 5] && set_changed) {
                    printf "wifi-set\t%s\t%.0f\t%.0f\n", iface,
                        old_wifi[iface, 0] + 0, current_wifi[iface, 0] + 0
                } else if (old_wifi[iface, 5] && current_wifi[iface, 5]) {
                    for (i = 1; i <= 4; i++) {
                        d = (current_wifi[iface, i] + 0) -
                            (old_wifi[iface, i] + 0)
                        if (d < 0)
                            printf "wifi-counter-reset\t%s\t%s\n", iface, wn[i]
                        else if (d > 0)
                            printf "delta\twifi\t%s\t%s\t%.0f\n", iface, wn[i], d
                    }
                    for (key in seen_station) {
                        split(key, station_key, " ")
                        if (station_key[1] != iface || !(key in old_station))
                            continue
                        split(old_station[key], previous_station, " ")
                        split(new_station[key], current_station, " ")
                        inactive_delta = (current_station[1] + 0) -
                            (previous_station[1] + 0)
                        signal_delta = (current_station[2] + 0) -
                            (previous_station[2] + 0)
                        if (inactive_delta < 0)
                            printf "station-counter-reset\t%s\t%s\tinactive\n",
                                station_key[1], station_key[2]
                        else if (inactive_delta > 0)
                            printf "station-delta\t%s\t%s\tinactive\t%.0f\n",
                                station_key[1], station_key[2], inactive_delta
                        if (signal_delta != 0)
                            printf "station-delta\t%s\t%s\tsignal\t%.0f\n",
                                station_key[1], station_key[2], signal_delta
                    }
                }
            }
            for (key in seen_station) {
                split(key, station_key, " ")
                if (old_wifi[station_key[1], 5] &&
                    current_wifi[station_key[1], 5] &&
                    !(key in old_station)) {
                    printf "station-join\t%s\t%s\n", station_key[1], station_key[2]
                }
            }
            for (key in old_station) {
                if (key in new_station) continue
                split(key, station_key, " ")
                # An unreadable station list is missing evidence, not an empty
                # station set. Only report departures for interfaces whose
                # current numeric aggregate was actually collected.
                if (!(station_key[1] in new_wifi) ||
                    !old_wifi[station_key[1], 5] ||
                    !current_wifi[station_key[1], 5]) continue
                printf "station-leave\t%s\t%s\n",
                    station_key[1], station_key[2]
            }
        }
    ' "$1" "$2" 2>/dev/null
}

network_snapshot_take() {
    # Bounded and event-scoped: two snapshots, no background process.
    [ -d "$SPOOL" ] || return 0
    [ "$net_snap_n" -lt 2 ] || return 0
    net_snap_dir="$SPOOL/snapshots"
    mkdir -p "$net_snap_dir" 2>/dev/null
    net_snap_n=$((net_snap_n + 1))
    net_snap_out="$net_snap_dir/l2_$(printf '%03d' "$net_snap_n").txt"
    net_snap_tmp="$net_snap_dir/.l2_$(printf '%03d' "$net_snap_n").$$.tmp"
    net_snap_cmd_tmp="$SPOOL/.l2-command.$$"

    {
        printf 'meta\tl2-snapshot\t%d\t%s\t%s\trouter-lan-not-upstream network-wan\n' \
            "$net_snap_n" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$(now_mono)"

        if [ -r "$NETDEV_FILE" ]; then
            awk '
                NR > 2 {
                    line = $0
                    sub(/^[ \t]+/, "", line)
                    p = index(line, ":")
                    if (p <= 1) next
                    name = substr(line, 1, p - 1)
                    data = substr(line, p + 1)
                    sub(/^[ \t]+/, "", data)
                    sub(/[ \t]+$/, "", data)
                    n = split(data, v, /[ \t]+/)
                    if (n >= 16)
                        printf "net\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
                            name, v[1], v[2], v[3], v[4], v[5], v[6], v[7], v[8],
                            v[9], v[10], v[11], v[12], v[13], v[14], v[15], v[16]
                }
            ' "$NETDEV_FILE" 2>/dev/null
        else
            printf 'net\tunavailable\n'
        fi

        if [ -r "$SOFTNET" ]; then
            # /proc/net/softnet_stat fields are hexadecimal. BusyBox awk has
            # no strtonum(), and "$1 + 0" silently stops at a-f, so parse the
            # fields explicitly. Decimal evidence also makes the delta parser
            # independent of the source's representation.
            awk '
                function hex2dec(s, i, c, digit, value) {
                    s = tolower(s)
                    value = 0
                    for (i = 1; i <= length(s); i++) {
                        c = substr(s, i, 1)
                        digit = index("0123456789abcdef", c) - 1
                        if (digit < 0) return 0
                        value = value * 16 + digit
                    }
                    return value
                }
                NF >= 3 {
                    printf "softnet\t%d\t%.0f\t%.0f\t%.0f\n",
                        NR - 1, hex2dec($1), hex2dec($2), hex2dec($3)
                }
            ' \
                "$SOFTNET" 2>/dev/null
        else
            printf 'softnet\tunavailable\n'
        fi

        if [ -r "$ARP_FILE" ]; then
            awk '
                NR > 1 && NF >= 6 { c[$6 "\t" tolower($3)]++ }
                END {
                    if (length(c) == 0) print "arp\t-\tnone\t0"
                    for (k in c) print "arp\t" k "\t" c[k]
                }
            ' "$ARP_FILE" 2>/dev/null
        else
            printf 'arp\tunavailable\n'
        fi

        : > "$net_snap_cmd_tmp"
        if has_cmd "$BRIDGE_CMD" \
            && bounded_run 2 "$net_snap_cmd_tmp" "$BRIDGE_CMD" fdb show br br-lan; then
            fdb_rows=$(awk '
                {
                    dev = ""; state = "unknown"; scope = "other"
                    for (i = 1; i <= NF; i++) {
                        if ($i == "dev") dev = $(i + 1)
                        else if ($i == "state") state = $(i + 1)
                        else if ($i == "self") scope = "self"
                        else if ($i == "master") scope = "master"
                    }
                    if (dev != "") c[scope "\t" dev "\t" state]++
                }
                END {
                    for (k in c) print "fdb\t" k "\t" c[k]
                }
            ' "$net_snap_cmd_tmp" 2>/dev/null)
            if [ -n "$fdb_rows" ]; then
                printf '%s\n' "$fdb_rows"
            else
                printf 'fdb\tempty\n'
            fi
        elif has_cmd "$BRCTL_CMD" \
            && bounded_run 2 "$net_snap_cmd_tmp" "$BRCTL_CMD" showmacs br-lan; then
            # Older OpenWrt-compatible and several 24.10 builds ship brctl but not the
            # iproute2 "bridge" binary. brctl columns are:
            # port, MAC, is-local, ageing timer. Only aggregates are emitted.
            fdb_rows=$(awk '
                NR > 1 && NF >= 4 {
                    port = $1
                    scope = ($3 == "yes") ? "local" : "dynamic"
                    c[port "\t" scope]++
                    if ($3 != "yes" && ($4 + 0) <= 2) fresh[port]++
                }
                END {
                    for (k in c) {
                        split(k, kp, "\t")
                        print "fdb\tbrctl\tport" kp[1] "\t" kp[2] "\t" c[k]
                    }
                    for (p in fresh) print "fdb\tbrctl\tport" p "\tfresh\t" fresh[p]
                }
            ' "$net_snap_cmd_tmp" 2>/dev/null)
            if [ -n "$fdb_rows" ]; then
                printf '%s\n' "$fdb_rows"
            else
                printf 'fdb\tempty\n'
            fi
        else
            printf 'fdb\tunavailable\n'
        fi
        : > "$net_snap_cmd_tmp"

        wifi_seen=0
        wifi_list="$SPOOL/.l2-wifi-list.$$"
        : > "$wifi_list"
        # mac80211 exposes either "<if>/wireless" (older) or "<if>/phy80211"
        # (current). Vendor drivers such as the MIPS target RTWIFI used by OpenWrt-compatible
        # expose neither, so fall back to iwconfig's own device list.
        for wireless_mark in "$WIRELESS_ROOT"/*/wireless "$WIRELESS_ROOT"/*/phy80211; do
            [ -e "$wireless_mark" ] || continue
            wifi_if=${wireless_mark%/*}
            wifi_if=${wifi_if##*/}
            [ -n "$wifi_if" ] && printf '%s\n' "$wifi_if" >> "$wifi_list"
        done
        if [ ! -s "$wifi_list" ] && has_cmd "$IWCONFIG_CMD"; then
            : > "$net_snap_cmd_tmp"
            if bounded_run 2 "$net_snap_cmd_tmp" "$IWCONFIG_CMD"; then
                awk '/^[^ \t]/ && /(Mode:Master|SoftAP)/ && /ESSID:"[^"]+"/ { print $1 }' \
                    "$net_snap_cmd_tmp" >> "$wifi_list" 2>/dev/null
            fi
        fi
        if [ -s "$wifi_list" ]; then
            sort -u "$wifi_list" > "$wifi_list.sorted" 2>/dev/null \
                && mv "$wifi_list.sorted" "$wifi_list" 2>/dev/null
            rm -f "$wifi_list.sorted" 2>/dev/null
        fi
        while IFS= read -r wifi_if; do
            [ -n "$wifi_if" ] || continue
            wifi_seen=1
            : > "$net_snap_cmd_tmp"
            if has_cmd "$IW_CMD" \
                && bounded_run 2 "$net_snap_cmd_tmp" "$IW_CMD" dev "$wifi_if" station dump; then
                awk -v ifname="$wifi_if" '
                    BEGIN {
                        stations = 0; retries = 0; failed = 0
                        rx_bytes = 0; tx_bytes = 0
                        signal_sum = 0; signal_n = 0; signal_min = 0
                        inactive_max = 0; complete = 1
                    }
                    function hex_value(c) {
                        c = tolower(c)
                        return index("0123456789abcdef", c) - 1
                    }
                    $1 == "Station" {
                        current = $2
                        if (tolower($2) !~ /^([[:xdigit:]][[:xdigit:]]:){5}[[:xdigit:]][[:xdigit:]]$/)
                            complete = 0
                        stations++
                        station_order[stations] = current
                        station_inactive[current] = 0
                        station_signal[current] = 0
                        next
                    }
                    $1 == "signal:" && $2 ~ /^-?[0-9]+$/ {
                        signal_sum += $2 + 0; signal_n++
                        if (signal_n == 1 || ($2 + 0) < signal_min) signal_min = $2 + 0
                        if (current != "") station_signal[current] = $2 + 0
                    }
                    $1 == "rx" && $2 == "bytes:" && $3 ~ /^[0-9]+$/ { rx_bytes += $3 + 0 }
                    $1 == "tx" && $2 == "bytes:" && $3 ~ /^[0-9]+$/ { tx_bytes += $3 + 0 }
                    $1 == "tx" && $2 == "retries:" && $3 ~ /^[0-9]+$/ { retries += $3 + 0 }
                    $1 == "tx" && $2 == "failed:" && $3 ~ /^[0-9]+$/ { failed += $3 + 0 }
                    $1 == "inactive" && $2 == "time:" && $3 ~ /^[0-9]+$/ {
                        if (($3 + 0) > inactive_max) inactive_max = $3 + 0
                        if (current != "") station_inactive[current] = $3 + 0
                    }
                    END {
                        signal_avg = signal_n > 0 ? signal_sum / signal_n : 0
                        for (i = 1; i <= stations; i++) {
                            mac = station_order[i]
                            printf "wifistation\t%s\t%s\t%.0f\t%.0f\n",
                                ifname, tolower(mac),
                                station_inactive[mac], station_signal[mac]
                        }
                        printf "wifi\t%s\t%d\t%.0f\t%.0f\t%.0f\t%.0f\t%.0f\t%d\t%d\t%s\n",
                            ifname, stations, retries, failed, rx_bytes, tx_bytes,
                            signal_avg, signal_min, inactive_max,
                            (complete ? "complete" : "incomplete")
                    }
                ' "$net_snap_cmd_tmp" 2>/dev/null
            else
                printf 'wifi\t%s\tunavailable\n' "$wifi_if"
            fi
        done < "$wifi_list"
        rm -f "$wifi_list" 2>/dev/null
        [ "$wifi_seen" = "1" ] || printf 'wifi\t-\tno-wireless\n'
    } > "$net_snap_tmp" 2>/dev/null
    rm -f "$net_snap_cmd_tmp" 2>/dev/null

    if [ "$net_snap_n" -eq 1 ]; then
        net_snap_first="$net_snap_tmp"
    elif [ -n "$net_snap_first" ] && [ -f "$net_snap_first" ]; then
        network_snapshot_delta "$net_snap_first" "$net_snap_tmp" >> "$net_snap_tmp" 2>/dev/null
    fi
    chmod 600 "$net_snap_tmp" 2>/dev/null
    mv "$net_snap_tmp" "$net_snap_out" 2>/dev/null
    [ "$net_snap_n" -eq 1 ] && net_snap_first="$net_snap_out"
}

activity_snapshot_take() {
    # Import bounded aggregate and per-device history only at event boundaries
    # and watcher heartbeats. The collector's live devices.json is not needed.
    activity_file="$SPOOL/activity.tsv"
    [ -d "$SPOOL" ] || return 0
    activity_now_mono=$(now_mono)
    activity_now=$(awk -v value="$activity_now_mono" 'BEGIN { printf "%.0f", value }')
    activity_device_snapshot_take "$activity_now_mono" "$activity_now"
    activity_lease_capture_snapshot || :
    activity_lease_snapshot_take "$activity_now_mono"
    activity_wifi_snapshot_take "$activity_now_mono"
    activity_source_available=1
    if [ ! -r "$ACTIVITY_SOURCE" ]; then
        : > "$SPOOL/activity.missing"
        activity_source_available=0
    fi
    [ "$activity_source_available" = "1" ] || return 0
    activity_validation=$(awk -F '\t' '
        {
            if (NF != 7 || $1 !~ /^[0-9]+([.][0-9]+)?$/ \
                || $2 !~ /^[0-9]+$/ || $3 !~ /^[0-9]+$/ \
                || $4 !~ /^[0-9]+$/ || $5 !~ /^[0-9]+$/ \
                || $6 !~ /^[0-9]+$/ || $7 !~ /^[0-9]+$/) {
                invalid = 1
                next
            }
            if (previous != "" && $1 + 0 < previous + 0) invalid = 1
            if (previous_seq != "" && $2 + 0 <= previous_seq + 0) invalid = 1
            previous = $1
            previous_seq = $2
            latest = $1
            count++
        }
        END {
            printf "%d\t%s\t%d\n", invalid + 0,
                (latest == "" ? "-" : latest), count + 0
        }
    ' "$ACTIVITY_SOURCE" 2>/dev/null)
    IFS="$(printf '\t')" read -r activity_invalid activity_latest_mono activity_count <<EOF
$activity_validation
EOF
    case "$activity_invalid:$activity_count" in
        *[!0-9:]*|:*) : > "$SPOOL/activity.missing"; return 0 ;;
    esac
    if [ "$activity_invalid" -ne 0 ] || [ "$activity_count" -gt 600 ]; then
        : > "$SPOOL/activity.truncated"
        : > "$SPOOL/activity.missing"
        return 0
    fi
    if [ "$activity_latest_mono" = "-" ]; then
        : > "$SPOOL/activity.missing"
        return 0
    fi
    activity_age=$(awk -v now="$activity_now_mono" -v last="$activity_latest_mono" \
        'BEGIN { age = now - last; if (age < 0) age = 0; printf "%.0f", age }')
    if [ "$activity_age" -gt 180 ]; then
        : > "$SPOOL/activity.stale"
    else
        rm -f "$SPOOL/activity.stale"
    fi
    activity_last_seq=0
    activity_previous_online=""
    if [ -s "$activity_file" ]; then
        activity_cursor=$(tail -n 1 "$activity_file" | awk -F '\t' '
            NF == 10 && $5 ~ /^[0-9]+$/ && $10 ~ /^[0-9]+$/ {
                print $5 "\t" $10
            }')
        IFS="$(printf '\t')" read -r activity_previous_online activity_last_seq <<EOF
$activity_cursor
EOF
        case "$activity_last_seq" in ''|*[!0-9]*) activity_last_seq=0 ;; esac
    fi
    activity_rows=$(awk -F '\t' -v last_seq="$activity_last_seq" \
        -v previous_online="$activity_previous_online" \
        -v event_started_mono="$event_started_mono" \
        -v recovery_started_mono="${state_since_mono:-0}" -v state="$state" '
        BEGIN {
            if (previous_online ~ /^[0-9]+$/) have_previous = 1
        }
        NF == 7 && $1 ~ /^[0-9]+([.][0-9]+)?$/ \
            && $2 ~ /^[0-9]+$/ && $3 ~ /^[0-9]+$/ \
            && $4 ~ /^[0-9]+$/ && $5 ~ /^[0-9]+$/ \
            && $6 ~ /^[0-9]+$/ && $7 ~ /^[0-9]+$/ \
            && $2 + 0 > last_seq {
                mono = $1 + 0
                if (mono < event_started_mono)
                    phase = "pre"
                else if (state == "recovering" && mono >= recovery_started_mono)
                    phase = "recovering"
                else
                    phase = "during"
                increase = decrease = 0
                if (have_previous) {
                    difference = $5 - previous_online
                    if (difference > 0) increase = difference
                    else if (difference < 0) decrease = -difference
                }
                rows[++count] = sprintf("%.0f\t%s\t%d\t%d\t%d\t%d\t%d\t%d\t%d\t%d",
                    (mono - event_started_mono) * 1000, phase, $3, $4, $5,
                    $6, $7, increase, decrease, $2)
                previous_online = $5
                have_previous = 1
            }
        END {
            for (i = 1; i <= count; i++) print rows[i]
        }
    ' "$ACTIVITY_SOURCE" 2>/dev/null)
    activity_rc=$?
    if [ "$activity_rc" -ne 0 ]; then
        : > "$SPOOL/activity.missing"
        return 0
    fi
    if [ -n "$activity_rows" ]; then
        if ! printf '%s\n' "$activity_rows" >> "$activity_file" 2>/dev/null; then
            : > "$SPOOL/activity.missing"
            return 0
        fi
        chmod 600 "$activity_file" 2>/dev/null || :
    fi
    activity_bytes=$(wc -c < "$activity_file" 2>/dev/null)
    case "$activity_bytes" in ''|*[!0-9]*) activity_bytes=0 ;; esac
    activity_lines=$(wc -l < "$activity_file" 2>/dev/null)
    case "$activity_lines" in ''|*[!0-9]*) activity_lines=0 ;; esac
    if [ "$activity_bytes" -gt 65536 ] || [ "$activity_lines" -gt 600 ]; then
        : > "$SPOOL/activity.truncated"
        {
            head -n 1 "$activity_file"
            tail -n 599 "$activity_file"
        } > "$activity_file.tmp" 2>/dev/null \
            && chmod 600 "$activity_file.tmp" 2>/dev/null \
            && mv "$activity_file.tmp" "$activity_file" 2>/dev/null || {
                rm -f "$activity_file.tmp" 2>/dev/null
                return 1
            }
    fi
    return 0
}

activity_lease_snapshot_take() {
    activity_lease_now="$1"
    activity_lease_file="$SPOOL/activity-leases.tsv"
    [ -d "$SPOOL" ] || return 0
    if [ -e "$SPOOL/activity-leases.capture.missing" ]; then
        printf '1\n' > "$SPOOL/activity-leases.missing"
    else
        activity_lease_capture_state=$(cat "$SPOOL/activity-leases.capture" 2>/dev/null)
        case "$activity_lease_capture_state" in
            configured)
                ;;
            absent|unavailable|conflict|unknown|'')
                printf '1\n' > "$SPOOL/activity-leases.missing"
                ;;
            *)
                printf '1\n' > "$SPOOL/activity-leases.missing"
                printf '1\n' > "$SPOOL/activity-leases.truncated"
                ;;
        esac
    fi
    for activity_lease_flag in missing truncated; do
        if [ -r "$ACTIVITY_LEASE_SOURCE.$activity_lease_flag" ]; then
            activity_lease_loss=$(cat "$ACTIVITY_LEASE_SOURCE.$activity_lease_flag")
            if awk -v loss="$activity_lease_loss" -v now="$activity_lease_now" \
                -v started="$event_started_mono" 'BEGIN {
                    exit !(loss ~ /^[0-9]+([.][0-9]+)?$/ && loss >= started-600 && loss <= now)
                }'; then
                printf '1\n' > "$SPOOL/activity-leases.$activity_lease_flag"
            fi
        fi
    done
    # Absence is normal for old installs or a boot with no DHCP notifications.
    [ -r "$ACTIVITY_LEASE_SOURCE" ] || return 0
    activity_lease_input="$activity_lease_file.input"
    head -n 129 "$ACTIVITY_LEASE_SOURCE" > "$activity_lease_input" || {
        printf '1\n' > "$SPOOL/activity-leases.missing"
        rm -f "$activity_lease_input"
        return 1
    }
    if [ ! -f "$activity_lease_file" ]; then
        (umask 077; : > "$activity_lease_file") || {
            printf '1\n' > "$SPOOL/activity-leases.missing"
            rm -f "$activity_lease_input"
            return 1
        }
    fi
    awk -F '\t' -v now="$activity_lease_now" -v started="$event_started_mono" \
        -v recovery="${state_since_mono:-0}" -v state="$state" \
        -v marker="$SPOOL/activity-leases.truncated" '
        function ipv4(value, parts, i) {
            if (split(value, parts, ".") != 4) return 0
            for (i=1; i<=4; i++)
                if (parts[i] !~ /^[0-9]+$/ || length(parts[i])>3 || parts[i]+0>255) return 0
            return 1
        }
        function valid_mac(value, parts, i) {
            if (length(value)!=17 || split(value, parts, ":")!=6) return 0
            for (i=1; i<=6; i++)
                if (parts[i] !~ /^[[:xdigit:]][[:xdigit:]]$/) return 0
            return 1
        }
        FILENAME == ARGV[1] {
            if (NF != 13 || $1 != "lease" || $2 != "1" ||
                $11 !~ /^[0-9a-fA-F-]+$/ || $12 !~ /^[0-9]+$/ ||
                $13 !~ /^(pre|during|recovering)$/) {
                print "1" > marker
                next
            }
            old_boots[$11]=1
            if ($12+0 > old_max[$11]) old_max[$11]=$12+0
            old_rows[++old_count]=$0
            next
        }
        FILENAME == ARGV[2] && FNR == 1 {
            if (NF != 4 || $1 != "queue" || $2 != "1" ||
                $3 !~ /^[0-9a-fA-F-]+$/ || $4 !~ /^[0-9]+$/) {
                print "1" > marker
                invalid_queue=1
                next
            }
            boot=$3
            cursor=old_max[boot]+0
            next
        }
        FILENAME == ARGV[2] && $1 == "queue" {
            print "1" > marker
            invalid_queue=1
            next
        }
        {
            if (invalid_queue) next
            if (NF!=12 || $1!="lease" || $2!="1" || $11 != boot ||
                $12 !~ /^[0-9]+$/ ||
                $3 !~ /^[0-9]+([.][0-9]+)?$/ || $4 !~ /^[0-9]+$/ ||
                $5 !~ /^(add|old|del)$/ || !ipv4($6) || !valid_mac(tolower($7)) ||
                length($8)>64 || $8 !~ /^[[:print:]]+$/ || index($8, "\"") || index($8, "\\") ||
                ($9!="-" && !ipv4($9)) || ($10!="-" && !valid_mac(tolower($10)))) {
                print "1" > marker; next
            }
            if ($3+0 < started-600 || $3+0 > now) next
            if ($12+0 <= cursor) next
            offset=sprintf("%.0f", ($3-started)*1000)
            phase=$3+0 < started ? "pre" : "during"
            if (state=="recovering" && $3+0 >= recovery && $3+0 >= started) phase="recovering"
            new_rows[++new_count]="lease" FS "1" FS offset FS $4 FS $5 FS $6 FS \
                tolower($7) FS $8 FS $9 FS tolower($10) FS boot FS $12 FS phase
            cursor=$12+0
        }
        END {
            for (i=1; i<=old_count; i++) rows[++count]=old_rows[i]
            for (i=1; i<=new_count; i++) rows[++count]=new_rows[i]
            if (count>128) print "1" > marker
            first=count>128 ? count-127 : 1
            for (i=first; i<=count; i++) print rows[i]
        }
    ' "$activity_lease_file" "$activity_lease_input" > "$activity_lease_file.tmp" \
        && chmod 600 "$activity_lease_file.tmp" \
        && mv "$activity_lease_file.tmp" "$activity_lease_file" \
        || {
            printf '1\n' > "$SPOOL/activity-leases.missing"
            rm -f "$activity_lease_input" "$activity_lease_file.tmp"
            return 1
        }
    rm -f "$activity_lease_input"
}

activity_lease_capture_snapshot() {
    if ! activity_lease_config=$("$UCI_CMD" -q show dhcp 2>/dev/null); then
        activity_lease_capture_state="unknown"
    else
        activity_lease_capture_state=$(printf '%s\n' "$activity_lease_config" |
            awk -F= -v identity="/usr/bin/devmon-identity.sh" '
                $1 ~ /\.dhcpscript$/ {
                    value = substr($0, index($0, "=") + 1)
                    if (value ~ /^'\''.*'\''$/) value = substr(value, 2, length(value) - 2)
                    if (value == "") next
                    if (value == identity) devmon = 1
                    else other = 1
                }
                END {
                    if (other) print "conflict"
                    else if (devmon) print "configured"
                    else print "absent"
                }
            ')
    fi
    unset activity_lease_config
    activity_lease_capture_tmp="$SPOOL/activity-leases.capture.tmp.$$"
    if ! printf '%s\n' "$activity_lease_capture_state" \
        > "$activity_lease_capture_tmp" \
        || ! chmod 600 "$activity_lease_capture_tmp" \
        || ! mv "$activity_lease_capture_tmp" "$SPOOL/activity-leases.capture"; then
        rm -f "$activity_lease_capture_tmp"
        : > "$SPOOL/activity-leases.capture.missing"
        return 1
    fi
}

activity_wifi_snapshot_take() {
    activity_wifi_now="$1"
    activity_wifi_file="$SPOOL/activity-wifi.tsv"
    activity_wifi_cursor_file="$SPOOL/activity-wifi.cursor"
    [ -d "$SPOOL" ] || return 0
    [ -r "$ACTIVITY_WIFI_SOURCE" ] || {
        : > "$SPOOL/activity-wifi.missing"
        : > "$SPOOL/activity-wifi.gap"
        return 0
    }
    activity_wifi_input="$activity_wifi_file.input"
    activity_wifi_old="$activity_wifi_file.old"
    head -n 1301 "$ACTIVITY_WIFI_SOURCE" > "$activity_wifi_input" || {
        : > "$SPOOL/activity-wifi.missing"
        : > "$SPOOL/activity-wifi.gap"
        rm -f "$activity_wifi_input"
        return 0
    }
    if [ -e "$ACTIVITY_WIFI_SOURCE.missing" ] \
        || [ -e "$ACTIVITY_WIFI_SOURCE.truncated" ]; then
        : > "$SPOOL/activity-wifi.missing"
        : > "$SPOOL/activity-wifi.gap"
    fi
    if [ -f "$activity_wifi_file" ]; then
        cp "$activity_wifi_file" "$activity_wifi_old" 2>/dev/null || {
            : > "$SPOOL/activity-wifi.missing"
            : > "$SPOOL/activity-wifi.gap"
            rm -f "$activity_wifi_input" "$activity_wifi_old"
            return 0
        }
    else
        (umask 077; : > "$activity_wifi_old") || {
            : > "$SPOOL/activity-wifi.missing"
            : > "$SPOOL/activity-wifi.gap"
            rm -f "$activity_wifi_input" "$activity_wifi_old"
            return 0
        }
    fi
    activity_wifi_cursor=$(cat "$activity_wifi_cursor_file" 2>/dev/null || :)
    if [ -n "$activity_wifi_cursor" ]; then
        case "$activity_wifi_cursor" in
            *[!0-9.]*|*.*.*|.)
                : > "$SPOOL/activity-wifi.missing"
                : > "$SPOOL/activity-wifi.gap"
                rm -f "$activity_wifi_input" "$activity_wifi_old"
                return 0
                ;;
        esac
    else
        activity_wifi_cursor=0
    fi
    activity_wifi_gap=0
    [ -e "$SPOOL/activity-wifi.gap" ] && activity_wifi_gap=1
    activity_wifi_gap_tmp="$activity_wifi_file.gap.$$"
    activity_wifi_cursor_tmp="$activity_wifi_cursor_file.tmp.$$"
    (umask 077; : > "$activity_wifi_cursor_tmp") || {
        : > "$SPOOL/activity-wifi.missing"
        : > "$SPOOL/activity-wifi.gap"
        rm -f "$activity_wifi_input" "$activity_wifi_old" "$activity_wifi_cursor_tmp"
        return 0
    }
    awk -F '\t' -v now="$activity_wifi_now" -v started="$event_started_mono" \
        -v cursor="$activity_wifi_cursor" \
        -v recovery="${state_since_mono:-0}" -v state="$state" \
        -v gap="$activity_wifi_gap" \
        -v gap_out="$activity_wifi_gap_tmp" \
        -v marker="$SPOOL/activity-wifi.truncated" \
        -v cursor_out="$activity_wifi_cursor_tmp" '
        function valid_mac(value, parts, i) {
            if (length(value) != 17 || split(value, parts, ":") != 6) return 0
            for (i=1; i<=6; i++)
                if (parts[i] !~ /^[[:xdigit:]][[:xdigit:]]$/) return 0
            return 1
        }
        function mark_truncated() {
            print "1" > marker
        }
        function finish_sample(    i, phase) {
            if (!have_sample) return
            if (source_dropped != 0) gap=1
            if (!sample_valid || station_count != expected_stations) {
                mark_truncated()
                if (sample_mono > cursor) gap=1
                have_sample=0
                return
            }
            if (sample_mono <= now && sample_mono > newest)
                newest=sample_mono
            if (sample_mono > cursor && sample_mono >= started-600 &&
                sample_mono <= now) {
                phase=sample_mono < started ? "pre" : "during"
                if (state == "recovering" && recovery > 0 &&
                    sample_mono >= started && sample_mono >= recovery)
                    phase="recovering"
                printf "sample\t1\t%.0f\t%s\t%s\t%d\t%d\n",
                    (sample_mono-started)*1000, sample_epoch, phase,
                    station_count, gap
                for (i=1; i<=station_count; i++)
                    printf "station\t1\t%.0f\t%s\t%s\t%s\t%s\t%s\n",
                        (sample_mono-started)*1000, sample_epoch, phase,
                        station_if[i], station_mac[i], station_inactive[i]
                gap=0
            }
            have_sample=0
        }
        FILENAME == ARGV[1] {
            if ($1 == "sample") {
                finish_sample()
                if (NF != 7 || $2 != "1" ||
                    $3 !~ /^[0-9]+([.][0-9]+)?$/ || $4 !~ /^[0-9]+$/ ||
                    $5 != "1" || $6 !~ /^[0-9]+$/ || $6+0 > 64 ||
                    ($7 != "0" && $7 != "1")) {
                    mark_truncated()
                    gap=1
                    next
                }
                sample_mono=$3+0
                sample_epoch=$4
                expected_stations=$6+0
                source_dropped=$7+0
                station_count=0
                sample_valid=1
                delete station_seen
                if (previous_sample_mono != "" &&
                    sample_mono < previous_sample_mono) {
                    sample_valid=0
                    mark_truncated()
                    gap=1
                }
                previous_sample_mono=sample_mono
                have_sample=1
                next
            }
            if (!have_sample || $1 != "station" || NF != 7 ||
                $2 != "1" ||
                $3 !~ /^[0-9]+([.][0-9]+)?$/ || $4 !~ /^[0-9]+$/ ||
                ($3+0) != sample_mono || $4 != sample_epoch ||
                length($5) > 32 || $5 !~ /^[a-zA-Z0-9.@_-]+$/ ||
                !valid_mac(tolower($6)) || $7 !~ /^[0-9]+$/ ||
                $7+0 > 86400000 || station_count >= 64 ||
                station_seen[$5 SUBSEP tolower($6)]++) {
                mark_truncated()
                sample_valid=0
                gap=1
                next
            }
            station_count++
            station_if[station_count]=$5
            station_mac[station_count]=tolower($6)
            station_inactive[station_count]=$7
            next
        }
        END {
            finish_sample()
            if (newest > cursor) printf "%.3f\n", newest > cursor_out
            print gap > gap_out
        }
    ' "$activity_wifi_input" > "$activity_wifi_file.tmp.new" || {
        : > "$SPOOL/activity-wifi.missing"
        : > "$SPOOL/activity-wifi.gap"
        rm -f "$activity_wifi_input" "$activity_wifi_old" "$activity_wifi_cursor_tmp" \
            "$activity_wifi_gap_tmp" "$activity_wifi_file.tmp.new" "$activity_wifi_file.tmp.append" \
            "$activity_wifi_file.tmp"
        return 0
    }
    activity_wifi_rows="$activity_wifi_file.tmp.append"
    cat "$activity_wifi_old" "$activity_wifi_file.tmp.new" > "$activity_wifi_rows" || {
        : > "$SPOOL/activity-wifi.missing"
        : > "$SPOOL/activity-wifi.gap"
        rm -f "$activity_wifi_input" "$activity_wifi_old" "$activity_wifi_cursor_tmp" \
            "$activity_wifi_gap_tmp" "$activity_wifi_file.tmp.new" "$activity_wifi_rows" \
            "$activity_wifi_file.tmp"
        return 0
    }
    awk -F '\t' -v marker="$SPOOL/activity-wifi.truncated" '
        function valid_mac(value, parts, i) {
            if (length(value) != 17 || split(value, parts, ":") != 6) return 0
            for (i=1; i<=6; i++)
                if (parts[i] !~ /^[[:xdigit:]][[:xdigit:]]$/) return 0
            return 1
        }
        function mark_truncated() { print "1" > marker }
        function finish_group(    i, key) {
            if (!have_group) return
            if (group_valid && station_count == expected_count &&
                station_count <= 64) {
                group_count++
                headers[group_count]=group_header
                counts[group_count]=station_count
                for (i=1; i<=station_count; i++) {
                    key=group_count SUBSEP i
                    stations[key]=group_station[i]
                }
            } else {
                mark_truncated()
            }
            have_group=0
        }
        $1 == "sample" {
            finish_group()
            if (NF != 7 || $2 != "1" || $3 !~ /^-?[0-9]+$/ ||
                $4 !~ /^[0-9]+$/ ||
                length($5) > 10 ||
                ($5 != "pre" && $5 != "during" && $5 != "recovering") ||
                $6 !~ /^[0-9]+$/ || $6+0 > 64 ||
                ($7 != "0" && $7 != "1")) {
                mark_truncated()
                next
            }
            group_header=$0
            group_offset=$3
            group_epoch=$4
            group_phase=$5
            expected_count=$6+0
            group_valid=1
            station_count=0
            have_group=1
            next
        }
        {
            if (!have_group || $1 != "station" || NF != 8 ||
                $2 != "1" || $3 != group_offset || $4 != group_epoch ||
                $5 != group_phase || $6 !~ /^[a-zA-Z0-9.@_-]+$/ ||
                length($6) > 32 || !valid_mac(tolower($7)) || $7 == "-" ||
                $8 !~ /^[0-9]+$/ || $8+0 > 86400000 ||
                station_count >= 64) {
                mark_truncated()
                group_valid=0
                next
            }
            station_count++
            group_station[station_count]=$0
            next
        }
        END {
            finish_group()
            selected_groups=0
            selected_stations=0
            stopped=0
            for (group=group_count; group>=1; group--) {
                if (stopped) continue
                if (selected_groups >= 256 ||
                    selected_stations + counts[group] > 256) {
                    mark_truncated()
                    stopped=1
                    continue
                }
                keep[group]=1
                selected_groups++
                selected_stations+=counts[group]
            }
            for (group=1; group<=group_count; group++) {
                if (!keep[group]) continue
                print headers[group]
                for (i=1; i<=counts[group]; i++)
                    print stations[group SUBSEP i]
            }
        }
    ' "$activity_wifi_rows" > "$activity_wifi_file.tmp" || {
        : > "$SPOOL/activity-wifi.missing"
        : > "$SPOOL/activity-wifi.gap"
        rm -f "$activity_wifi_input" "$activity_wifi_old" "$activity_wifi_cursor_tmp" \
            "$activity_wifi_gap_tmp" "$activity_wifi_file.tmp.new" "$activity_wifi_rows" \
            "$activity_wifi_file.tmp"
        return 0
    }
    chmod 600 "$activity_wifi_file.tmp" \
        && mv "$activity_wifi_file.tmp" "$activity_wifi_file" || {
        : > "$SPOOL/activity-wifi.missing"
        : > "$SPOOL/activity-wifi.gap"
        rm -f "$activity_wifi_input" "$activity_wifi_old" "$activity_wifi_cursor_tmp" \
            "$activity_wifi_gap_tmp" "$activity_wifi_file.tmp.new" "$activity_wifi_file.tmp.append" \
            "$activity_wifi_file.tmp"
        return 0
    }
    if [ -s "$activity_wifi_cursor_tmp" ]; then
        chmod 600 "$activity_wifi_cursor_tmp" \
            && mv "$activity_wifi_cursor_tmp" "$activity_wifi_cursor_file" || {
            : > "$SPOOL/activity-wifi.missing"
            : > "$SPOOL/activity-wifi.gap"
            activity_wifi_rollback="$activity_wifi_file.rollback.$$"
            if cp "$activity_wifi_old" "$activity_wifi_rollback" 2>/dev/null \
                && mv "$activity_wifi_rollback" "$activity_wifi_file" 2>/dev/null; then
                :
            else
                rm -f "$activity_wifi_rollback"
            fi
            rm -f "$activity_wifi_input" "$activity_wifi_old" "$activity_wifi_cursor_tmp" \
                "$activity_wifi_file.tmp.new" "$activity_wifi_rows" \
                "$activity_wifi_file.tmp"
            return 0
        }
    else
        rm -f "$activity_wifi_cursor_tmp"
    fi
    if [ "$(cat "$activity_wifi_gap_tmp" 2>/dev/null)" = "1" ]; then
        : > "$SPOOL/activity-wifi.gap"
    else
        rm -f "$SPOOL/activity-wifi.gap"
    fi
    rm -f "$activity_wifi_input" "$activity_wifi_old" "$activity_wifi_file.tmp.new" \
        "$activity_wifi_rows" "$activity_wifi_file.tmp" "$activity_wifi_gap_tmp"
}

activity_device_snapshot_take() {
    activity_device_file="$SPOOL/activity-devices.tsv"
    [ -d "$SPOOL" ] || return 0
    activity_device_now="$1"
    activity_device_epoch="$2"
    if [ ! -r "$ACTIVITY_DEVICE_SOURCE" ]; then
        : > "$SPOOL/activity-devices.missing"
    fi
    if [ -f "${ACTIVITY_DEVICE_SOURCE%/*}/activity-devices.truncated" ]; then
        : > "$SPOOL/activity-devices.truncated"
    fi

    activity_device_previous_seq=0
    if [ -s "$activity_device_file" ]; then
        activity_device_previous_seq=$(awk -F '\t' \
            '$1 == "sample" && NF == 10 { seq=$5 } END { print seq+0 }' \
            "$activity_device_file")
        case "$activity_device_previous_seq" in
            ''|*[!0-9]*) activity_device_previous_seq=0 ;;
        esac
    fi
    for activity_device_input in "$ACTIVITY_DEVICE_PREVIOUS" "$ACTIVITY_DEVICE_SOURCE"; do
        [ -r "$activity_device_input" ] || continue
        activity_device_validation=$(awk -F '\t' -v now="$activity_device_now" \
            -v started="$event_started_mono" -v recovery="${state_since_mono:-0}" \
            -v state="$state" '
        function valid_ipv4(value, parts, count, i) {
            count = split(value, parts, ".")
            if (count != 4) return 0
            for (i = 1; i <= 4; i++)
                if (parts[i] !~ /^[0-9]+$/ || length(parts[i]) > 3 ||
                    parts[i] + 0 > 255) return 0
            return 1
        }
        function valid_mac(value, parts, count, i) {
            if (value == "-") return 1
            if (length(value) != 17 || split(value, parts, ":") != 6) return 0
            for (i = 1; i <= 6; i++)
                if (length(parts[i]) != 2 ||
                    parts[i] !~ /^[[:xdigit:]][[:xdigit:]]$/) return 0
            return 1
        }
        function valid_integer(value) {
            return value ~ /^[0-9]+$/
        }
        NR == 1 {
            if (NF != 8 || $1 != "sample" || $2 != "1" ||
                $3 !~ /^[0-9]+([.][0-9]+)?$/ || $4 !~ /^[0-9]+$/ ||
                !valid_integer($5) || $5 + 0 < 1 || !valid_integer($6) ||
                !valid_integer($7) || $7 + 0 > 64 ||
                ($8 != "0" && $8 != "1")) {
                invalid = 1
                next
            }
            mono=$3+0; ts=$4; seq=$5; observed=$6; captured=$7; dropped=$8
            next
        }
        {
            if (NF != 10 || $1 != "device" || $2 != "1" ||
                !valid_ipv4($3) || !valid_mac(tolower($4)) ||
                length($5) > 64 || $5 !~ /^[[:print:]]+$/ ||
                index($5, "\"") || index($5, "\\") ||
                ($6 != "0" && $6 != "1") ||
                $7 !~ /^(none|reachable|stale|delay|probe|permanent|unknown)$/ ||
                ($8 != "0" && $8 != "1") || !valid_integer($9) ||
                $9 + 0 > 1000000 ||
                $10 != seq || seen[$3]++) {
                invalid = 1
                next
            }
            rows[++count] = $0
        }
        END {
            if (invalid || seq == "" || count != captured + 0) {
                print "invalid"
                exit
            }
            age = now - mono
            if (age < 0) age = 0
            if (age > 180) stale = 1
            if (mono < started) phase = "pre"
            else if (state == "recovering" && mono >= recovery) phase = "recovering"
            else phase = "during"
            printf "sample\t1\t%.0f\t%s\t%s\t%s\t%s\t%s\t%s\t%d\n",
                (mono-started)*1000, ts, seq, phase, observed, captured,
                (dropped == "1" ? "0" : "1"), stale
            for (i=1; i<=count; i++) {
                split(rows[i], fields, "\t")
                printf "device\t1\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
                    seq, fields[3], tolower(fields[4]), fields[5], fields[6],
                    fields[7], fields[8], fields[9]
            }
        }
        ' "$activity_device_input" 2>/dev/null)
        case "$activity_device_validation" in
            invalid|"")
                : > "$SPOOL/activity-devices.missing"
                continue
                ;;
        esac

        activity_device_current_seq=$(printf '%s\n' "$activity_device_validation" \
            | awk -F '\t' '$1 == "sample" { print $5; exit }')
        activity_device_age=$(printf '%s\n' "$activity_device_validation" \
            | awk -F '\t' 'NR == 1 { print $10+0 }')
        [ "$activity_device_age" -le 180 ] || : > "$SPOOL/activity-devices.stale"
        if [ "$activity_device_current_seq" -le "$activity_device_previous_seq" ]; then
            continue
        fi
        if [ -s "$activity_device_file" ]; then
            activity_device_previous_mono=$(awk -F '\t' \
                '$1 == "sample" && NF == 10 { mono=$3 } END { print mono+0 }' \
                "$activity_device_file")
            activity_device_current_mono=$(printf '%s\n' "$activity_device_validation" \
                | awk -F '\t' 'NR == 1 { print $3+0 }')
            if awk -v previous="$activity_device_previous_mono" \
                -v current="$activity_device_current_mono" \
                'BEGIN { exit !((current - previous) > 60000) }'; then
                : > "$SPOOL/activity-devices.missing"
            fi
        fi
        printf '%s\n' "$activity_device_validation" >> "$activity_device_file" || {
            : > "$SPOOL/activity-devices.missing"
            return 0
        }
        activity_device_previous_seq="$activity_device_current_seq"
    done
    chmod 600 "$activity_device_file" 2>/dev/null || :

    activity_device_bytes=$(wc -c < "$activity_device_file" 2>/dev/null)
    case "$activity_device_bytes" in ''|*[!0-9]*) activity_device_bytes=0 ;; esac
    activity_device_lines=$(wc -l < "$activity_device_file" 2>/dev/null)
    case "$activity_device_lines" in ''|*[!0-9]*) activity_device_lines=0 ;; esac
    if [ "$activity_device_bytes" -gt 20000 ] || [ "$activity_device_lines" -gt 130 ]; then
        : > "$SPOOL/activity-devices.truncated"
        activity_device_trim="$activity_device_file.trim"
        awk -F '\t' '
            $1 == "sample" && NF == 10 {
                sample_count++
                headers[sample_count] = $0
                next
            }
            $1 == "device" && NF == 10 && sample_count > 0 {
                device = ++device_count[sample_count]
                devices[sample_count, device] = $0
            }
            END {
                if (sample_count == 0) exit
                print headers[1]
                for (device = 1; device <= device_count[1]; device++)
                    print devices[1, device]
                if (sample_count > 1) {
                    print headers[sample_count]
                    for (device = 1; device <= device_count[sample_count]; device++)
                        print devices[sample_count, device]
                }
            }
        ' "$activity_device_file" > "$activity_device_trim" \
            && chmod 600 "$activity_device_trim" 2>/dev/null \
            && mv "$activity_device_trim" "$activity_device_file" 2>/dev/null || {
                rm -f "$activity_device_trim"
                return 1
            }
    fi
}

activity_phase_record() {
    [ -n "$active_event" ] || return 1
    phase_mono=$1
    phase_name=$2
    case "$phase_mono" in
        ''|*[!0-9.]*|*.*.*) return 1 ;;
    esac
    case "$phase_name" in during|recovering) : ;; *) return 1 ;; esac
    last_phase_mono=$(tail -n 1 "$SPOOL/activity-phases.tsv" 2>/dev/null | cut -f1)
    case "$last_phase_mono" in
        ''|*[!0-9.]*|*.*.*) return 1 ;;
    esac
    if ! awk -v previous="$last_phase_mono" -v candidate="$phase_mono" \
        'BEGIN { exit !(candidate + 0 > previous + 0) }'; then
        return 1
    fi
    if ! {
        printf '%s\t%s\n' "$phase_mono" "$phase_name" >> "$SPOOL/activity-phases.tsv" \
            && chmod 600 "$SPOOL/activity-phases.tsv"
    } 2>/dev/null; then
        : > "$SPOOL/activity-phase-history.missing"
        degr_add "activity-phase-history-write-failed"
        echo 'devmon-watch: failed to record or protect activity phase history' >&2
        return 1
    fi
}

event_start() {
    [ -z "$active_event" ] || return 1
    active_event=$(event_id_new)
    event_started_utc=$(date -u +%Y-%m-%dT%H:%M:%SZ)
    event_started_mono=$(now_mono)
    event_layers="$1"
    snap_n=0
    net_snap_n=0
    net_snap_first=""
    net_snap_wait_ticks=2
    net_snap_start_round="$round"
    mkdir -p "$SPOOL" 2>/dev/null
    probe_event_lock=0
    probe_lock_acquire && probe_event_lock=1
    # Snapshot isolation: this event's snapshots must never mix with a
    # previous event's leftovers.
    rm -rf "$SPOOL/snapshots" 2>/dev/null
    cp "$RING" "$SPOOL/pre.tsv" 2>/dev/null
    : > "$SPOOL/during.tsv"
    : > "$SPOOL/recover.tsv"
    : > "$SPOOL/portal.tsv"
    : > "$SPOOL/probe-dns.tsv"
    : > "$SPOOL/probe-http.tsv"
    : > "$SPOOL/activity.tsv"
    : > "$SPOOL/activity-devices.tsv"
    rm -f "$SPOOL/activity-leases.tsv" "$SPOOL/activity-leases.missing" \
        "$SPOOL/activity-leases.truncated" "$SPOOL/activity-leases.capture" \
        "$SPOOL/activity-leases.capture.missing"
    rm -f "$SPOOL/activity-wifi.tsv" "$SPOOL/activity-wifi.missing" \
        "$SPOOL/activity-wifi.truncated" "$SPOOL/activity-wifi.cursor" \
        "$SPOOL/activity-wifi.cursor.tmp" "$SPOOL/activity-wifi.gap"
    rm -f "$SPOOL/probes.truncated" "$SPOOL/probes.closed" \
        "$SPOOL/probe-dns.pending" \
        "$SPOOL/activity.missing" "$SPOOL/activity.stale" "$SPOOL/activity.truncated" \
        "$SPOOL/activity-devices.missing" "$SPOOL/activity-devices.stale" \
        "$SPOOL/activity-devices.truncated" "$SPOOL/activity-phases.tsv" \
        "$SPOOL/activity-phase-history.missing"
    # Keep only a recent healthy comparison before this event. A baseline from
    # an earlier normal period must not be presented as the pre-event path.
    if [ "$upstream_baseline_ready" = "1" ] && upstream_baseline_is_fresh \
        && cp "$WDIR/upstream.baseline.tsv" "$SPOOL/upstream.tsv.tmp.$$" 2>/dev/null \
        && mv "$SPOOL/upstream.tsv.tmp.$$" "$SPOOL/upstream.tsv" 2>/dev/null; then
        :
    else
        rm -f "$SPOOL/upstream.tsv.tmp.$$"
        upstream_baseline_ready=0
        : > "$SPOOL/upstream.tsv"
    fi
    {
        printf 'id=%s\nstarted_utc=%s\nstarted_mono=%s\nlayers=%s\n' \
            "$active_event" "$event_started_utc" "$event_started_mono" "$event_layers"
        # Keep portal metadata compact enough that list_events() can read the
        # whole header with one bounded 2048-byte read. A long boot id pushed
        # portal_state past that boundary and made the UI silently show
        # "未记录" even though the evidence JSON contained the portal result.
        printf 'boot=%s\n' "$(printf '%s' "$boot_now" | cut -c1-64)"
        printf 'probe_interval=%s\nconfirm_fail=%s\nrecover_ok=%s\ntail_seconds=%s\n' \
            "$probe_interval" "$confirm_fail" "$recover_ok_n" "$tail_seconds"
    } > "$SPOOL/event.meta"
    chmod 600 "$SPOOL/event.meta" 2>/dev/null || :
    probe_dns_inherit_pending
    if ! printf '%s\tduring\n' "$event_started_mono" > "$SPOOL/activity-phases.tsv" \
        || ! chmod 600 "$SPOOL/activity-phases.tsv" 2>/dev/null; then
        : > "$SPOOL/activity-phase-history.missing"
        degr_add "activity-phase-history-write-failed"
        echo 'devmon-watch: failed to initialize activity phase history' >&2
    fi
    if [ "$probe_event_lock" = 1 ]; then
        for probe_ring_file in "$WDIR/probe-dns.ring.tsv" "$WDIR/probe-http.ring.tsv"; do
            [ -f "$probe_ring_file" ] || continue
            probe_event_file="$SPOOL/probe-http.tsv"
            case "$probe_ring_file" in *probe-dns.ring.tsv) probe_event_file="$SPOOL/probe-dns.tsv" ;; esac
            cat "$probe_ring_file" >> "$probe_event_file" 2>/dev/null || : > "$SPOOL/probes.truncated"
            : > "$probe_ring_file"
        done
        [ -f "$WDIR/probe-ring.truncated" ] && : > "$SPOOL/probes.truncated"
        : > "$WDIR/probe-ring.truncated"
        probe_lock_release
        probe_event_lock=0
    else
        : > "$SPOOL/probes.truncated"
        if [ "$probe_event_lock" = 1 ]; then
            probe_lock_release
            probe_event_lock=0
        fi
    fi
    chmod 600 "$SPOOL/probe-dns.tsv" "$SPOOL/probe-http.tsv" "$SPOOL/probes.truncated" 2>/dev/null || :
    activity_snapshot_take
    fingerprint_snapshot_take
    network_snapshot_take "start"
    portal_probe_once "start"
    # Start after the potentially slow portal read, alongside the existing
    # gateway/upstream probes. Manual marks close immediately and must not
    # stall the heartbeat while waiting for a passive capture window.
    mkdir -p "$SPOOL/snapshots"
    capture_skip=""
    if [ "$event_layers" = manual-mark ]; then capture_skip=manual-no-window
    elif [ "$skip_heavy" = 1 ]; then capture_skip=memory-pressure
    elif [ ! -r "$WAN_CAPTURE_SCRIPT" ]; then capture_skip=helper-unavailable
    fi
    if [ -n "$capture_skip" ]; then
        printf 'wan-capture\tstate=%s\n' "$capture_skip" > "$SPOOL/snapshots/00-wan-capture.txt"
        chmod 600 "$SPOOL/snapshots/00-wan-capture.txt" 2>/dev/null
    elif [ "${watch_stopping:-0}" = 0 ]; then
        DEVMON_RUNTIME_CMD="$RUNTIME_CMD" sh "$WAN_CAPTURE_SCRIPT" \
            "$SPOOL/snapshots" "$wan_capture_dev" "$wan_ip" \
            "$gw_ip $UPSTREAM_TARGETS $PUB_TARGETS" 12 "$WDIR" \
            "$DEVMON_WATCH_GENERATION" "$active_event" >/dev/null 2>&1 &
        wan_capture_pid=$!
    fi
    upstream_probe_once "start"
    snapshot_take
}

event_final_bytes() {
    sz=0
    [ -f "$SPOOL/pre.tsv" ] && sz=$((sz + $(wc -c < "$SPOOL/pre.tsv")))
    [ -f "$SPOOL/during.tsv" ] && sz=$((sz + $(wc -c < "$SPOOL/during.tsv")))
    [ -f "$SPOOL/recover.tsv" ] && sz=$((sz + $(wc -c < "$SPOOL/recover.tsv")))
    [ -f "$SPOOL/portal.tsv" ] && sz=$((sz + $(wc -c < "$SPOOL/portal.tsv")))
    [ -f "$SPOOL/upstream.tsv" ] && sz=$((sz + $(wc -c < "$SPOOL/upstream.tsv")))
    [ -f "$SPOOL/probe-dns.tsv" ] && sz=$((sz + $(wc -c < "$SPOOL/probe-dns.tsv")))
    [ -f "$SPOOL/probe-http.tsv" ] && sz=$((sz + $(wc -c < "$SPOOL/probe-http.tsv")))
    [ -f "$SPOOL/activity-devices.tsv" ] && sz=$((sz + $(wc -c < "$SPOOL/activity-devices.tsv")))
    [ -f "$SPOOL/activity-devices.missing" ] && sz=$((sz + $(wc -c < "$SPOOL/activity-devices.missing")))
    [ -f "$SPOOL/activity-devices.stale" ] && sz=$((sz + $(wc -c < "$SPOOL/activity-devices.stale")))
    [ -f "$SPOOL/activity-devices.truncated" ] && sz=$((sz + $(wc -c < "$SPOOL/activity-devices.truncated")))
    [ -f "$SPOOL/activity-leases.tsv" ] && sz=$((sz + $(wc -c < "$SPOOL/activity-leases.tsv")))
    [ -f "$SPOOL/activity-leases.missing" ] && sz=$((sz + $(wc -c < "$SPOOL/activity-leases.missing")))
    [ -f "$SPOOL/activity-leases.truncated" ] && sz=$((sz + $(wc -c < "$SPOOL/activity-leases.truncated")))
    [ -f "$SPOOL/activity-leases.capture" ] && sz=$((sz + $(wc -c < "$SPOOL/activity-leases.capture")))
    [ -f "$SPOOL/activity-leases.capture.missing" ] && sz=$((sz + $(wc -c < "$SPOOL/activity-leases.capture.missing")))
    [ -f "$SPOOL/activity-wifi.tsv" ] && sz=$((sz + $(wc -c < "$SPOOL/activity-wifi.tsv")))
    [ -f "$SPOOL/activity-wifi.missing" ] && sz=$((sz + $(wc -c < "$SPOOL/activity-wifi.missing")))
    [ -f "$SPOOL/activity-wifi.truncated" ] && sz=$((sz + $(wc -c < "$SPOOL/activity-wifi.truncated")))
    [ -f "$SPOOL/activity-wifi.gap" ] && sz=$((sz + $(wc -c < "$SPOOL/activity-wifi.gap")))
    [ -f "$SPOOL/probes.truncated" ] && sz=$((sz + $(wc -c < "$SPOOL/probes.truncated")))
    [ -f "$SPOOL/activity.tsv" ] && sz=$((sz + $(wc -c < "$SPOOL/activity.tsv")))
    [ -f "$SPOOL/activity.missing" ] && sz=$((sz + $(wc -c < "$SPOOL/activity.missing")))
    [ -f "$SPOOL/activity.stale" ] && sz=$((sz + $(wc -c < "$SPOOL/activity.stale")))
    [ -f "$SPOOL/activity.truncated" ] && sz=$((sz + $(wc -c < "$SPOOL/activity.truncated")))
    [ -f "$SPOOL/activity-phases.tsv" ] && sz=$((sz + $(wc -c < "$SPOOL/activity-phases.tsv")))
    [ -f "$SPOOL/activity-phase-history.missing" ] \
        && sz=$((sz + $(wc -c < "$SPOOL/activity-phase-history.missing")))
    [ -f "$SPOOL/event.meta" ] && sz=$((sz + $(wc -c < "$SPOOL/event.meta")))
    for final_file in "$SPOOL"/snapshots/*; do
        [ -f "$final_file" ] && sz=$((sz + $(wc -c < "$final_file")))
    done
    printf '%d' "$sz"
}

event_close() {
    [ -n "$active_event" ] || return 0
    if [ -n "$wan_capture_pid" ]; then
        # Normally finished long before recovery; early/manual closes still
        # include the result rather than racing export against the helper.
        wait_child_exit "$wan_capture_pid" || :
        wan_capture_pid=""
    fi
    [ "${2:-}" = "tick-complete" ] || activity_snapshot_take
    # A window that only ever saw partial probe failures is a partial degrade,
    # not a full false alarm; the UI explains both labels explicitly.
    close_state="$1"
    if [ "$close_state" = "false-alarm" ]; then
        partial_rounds=$(awk -F'\t' '$5 > 0 && $5 < $6 { n++ } END { print n+0 }' "$SPOOL/during.tsv" 2>/dev/null)
        case "$partial_rounds" in ''|*[!0-9]*) partial_rounds=0 ;; esac
        [ "$partial_rounds" -gt 0 ] && close_state="degraded"
    fi
    if [ "$close_state" = interrupted ] || [ "${3:-}" = nonblocking ]; then
        probe_lock_acquire nonblocking
    else
        probe_lock_acquire
    fi || {
        degr_add "probe-record-lock-timeout"
        return 1
    }
    if [ "${watch_worker_stop_failed:-0}" = 1 ]; then
        probe_lock_release
        echo 'devmon-watch: worker stop timed out; active spool retained for retry' >&2
        return 1
    fi
    pending_dns_wait=0
    pending_dns_limit=$((dns_timeout + 1))
    closed_dns_marker=$(cat "$SPOOL/probe-dns.pending" 2>/dev/null)
    running_dns_marker=$(cat "$WDIR/probe-dns.pending" 2>/dev/null)
    pending_dns_worker_stopped=0
    case "$running_dns_marker" in
        *:*)
            [ "${running_dns_marker%%:*}" = "$DEVMON_WATCH_GENERATION" ] \
                || pending_dns_worker_stopped=1
            ;;
    esac
    if [ "$close_state" = interrupted ] || [ "${3:-}" = nonblocking ]; then
        pending_dns_worker_stopped=1
    fi
    while [ "$pending_dns_worker_stopped" != 1 ] \
        && [ -n "$closed_dns_marker" ] \
        && [ "$running_dns_marker" = "$closed_dns_marker" ] \
        && [ "$pending_dns_wait" -lt "$pending_dns_limit" ]; do
        probe_lock_release
        sleep 1
        pending_dns_wait=$((pending_dns_wait + 1))
        probe_lock_acquire || {
            degr_add "probe-record-lock-timeout"
            return 1
        }
        closed_dns_marker=$(cat "$SPOOL/probe-dns.pending" 2>/dev/null)
        running_dns_marker=$(cat "$WDIR/probe-dns.pending" 2>/dev/null)
    done
    if [ -e "$SPOOL/probe-dns.pending" ] || [ -e "$WDIR/probe-dns.pending" ]; then
        pending_dns_missing=0
        pending_dns_markers_match=0
        pending_dns_worker_saved=0
        if [ -e "$SPOOL/probe-dns.pending" ] && [ -z "$closed_dns_marker" ]; then
            pending_dns_missing=1
        fi
        if [ -e "$WDIR/probe-dns.pending" ] && [ -z "$running_dns_marker" ]; then
            pending_dns_missing=1
        fi
        if [ -e "$SPOOL/probe-dns.pending" ] \
            && [ -e "$WDIR/probe-dns.pending" ] \
            && [ "$running_dns_marker" = "$closed_dns_marker" ]; then
            pending_dns_markers_match=1
        fi
        for pending_dns_marker in "$closed_dns_marker" "$running_dns_marker"; do
            [ -n "$pending_dns_marker" ] || continue
            pending_dns_sequence=$(probe_dns_marker_sequence "$pending_dns_marker") || {
                pending_dns_missing=1
                continue
            }
            case "$pending_dns_marker" in
                *:*) pending_dns_generation=${pending_dns_marker%%:*} ;;
                *) pending_dns_generation="" ;;
            esac
            if awk -F '\t' -v generation="$pending_dns_generation" \
                -v seq="$pending_dns_sequence" \
                '$4 == "dns-local" && $16 == seq && $18 == generation { found=1 }
                END { exit !found }' \
                "$SPOOL/probe-dns.tsv" 2>/dev/null; then
                if [ "$pending_dns_marker" = "$running_dns_marker" ]; then
                    pending_dns_worker_saved=1
                fi
            else
                pending_dns_missing=1
            fi
        done
        if [ "$pending_dns_missing" = 1 ] \
            && ! : > "$SPOOL/probes.truncated"; then
            probe_lock_release
            degr_add "event-close-failed"
            echo 'devmon-watch: could not record an interrupted DNS probe; evidence retained in spool' >&2
            return 1
        fi
        if [ -e "$SPOOL/probe-dns.pending" ] \
            && ! rm -f "$SPOOL/probe-dns.pending"; then
            probe_lock_release
            degr_add "event-close-failed"
            echo 'devmon-watch: could not clear the interrupted DNS event marker; evidence retained in spool' >&2
            return 1
        fi
        if [ -e "$WDIR/probe-dns.pending" ] \
            && { [ "$pending_dns_worker_stopped" = 1 ] \
                || [ "$pending_dns_markers_match" = 1 ] \
                || [ "$pending_dns_worker_saved" = 1 ]; } \
            && ! rm -f "$WDIR/probe-dns.pending"; then
            probe_lock_release
            degr_add "event-close-failed"
            echo 'devmon-watch: could not clear the interrupted DNS worker marker; evidence retained in spool' >&2
            return 1
        fi
    fi
    existing_end_state=$(sed -n 's/^end_state=//p' "$SPOOL/event.meta" 2>/dev/null | head -n 1)
    if [ -z "$existing_end_state" ]; then
        event_meta_tmp="$SPOOL/event.meta.tmp.$$"
        if ! { cat "$SPOOL/event.meta" &&
            printf 'closed_utc=%s\nend_state=%s\nmarks=%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$close_state" "$event_marks"
        } > "$event_meta_tmp" || ! chmod 600 "$event_meta_tmp" \
            || ! mv "$event_meta_tmp" "$SPOOL/event.meta"; then
            rm -f "$event_meta_tmp"
            probe_lock_release
            degr_add "event-close-failed"
            echo 'devmon-watch: could not close event metadata; evidence retained in spool' >&2
            return 1
        fi
    fi
    if ! : > "$SPOOL/probes.closed"; then
        probe_lock_release
        return 1
    fi
    probe_lock_release
    event_persisted=0
    if [ "$CAP_LUA" = "1" ]; then
        budget_epoch=$(cat "$BUDGET_FILE" 2>/dev/null | cut -d' ' -f1)
        budget_bytes=$(cat "$BUDGET_FILE" 2>/dev/null | cut -d' ' -f2)
        now_epoch=$(date +%s)
        case "$budget_bytes" in ''|*[!0-9]*) budget_bytes=0 ;; esac
        case "$budget_epoch" in ''|*[!0-9]*) budget_epoch="$now_epoch" ;; esac
        budget_dt=$(( now_epoch - budget_epoch ))
        if [ "$budget_dt" -lt 0 ]; then budget_dt=0; fi
        if [ "$budget_dt" -ge 86400 ]; then
            budget_bytes=0
        else
            # Approximate a rolling 24h window: decay prior bytes linearly.
            budget_bytes=$(awk -v b="$budget_bytes" -v t="$budget_dt" 'BEGIN{printf "%d", b * (86400 - t) / 86400}')
        fi
        budget_epoch="$now_epoch"
        sz=$(event_final_bytes)
        sz_kb=$((sz / 1024 + 1))
        persist_ok=1
        if [ $((budget_bytes + sz)) -gt "$write_budget" ]; then
            degr_add "write-budget-exceeded"
            persist_ok=0
        fi
        avail_kb=$(df -k "$EVDIR" 2>/dev/null | awk 'NR==2{print $4}')
        case "$avail_kb" in ''|*[!0-9]*) avail_kb=0 ;; esac
        if [ "$avail_kb" -lt $((sz_kb + 64)) ]; then
            degr_add "persistent-space-low"
            persist_ok=0
        fi
        used_kb=$(du -sk "$EVDIR" 2>/dev/null | awk '{print $1}')
        case "$used_kb" in ''|*[!0-9]*) used_kb=0 ;; esac
        quota_kb=$((persist_quota / 1024))
        if [ $((used_kb + sz_kb)) -gt "$quota_kb" ]; then
            degr_add "persist-quota-exceeded"
            persist_ok=0
        fi
        if [ "$persist_ok" = "1" ]; then
            out="$EVDIR/$active_event.json"
            tmpout="$EVDIR/.$active_event.tmp"
            if "$LUA_BIN" "$LUA_SCRIPT" export-event "$SPOOL" "$event_max" > "$tmpout" 2>>"$LOG_FILE" \
                && [ -s "$tmpout" ] && mv "$tmpout" "$out"; then
                event_persisted=1
                chmod 600 "$out" 2>/dev/null
                printf '%s %d\n' "$budget_epoch" $((budget_bytes + sz)) > "$BUDGET_FILE"
                n_files=$(ls -1 "$EVDIR" 2>/dev/null | grep -c '\.json$')
                while [ "$n_files" -gt "$event_max_count" ]; do
                    oldest=$(ls -1t "$EVDIR"/*.json 2>/dev/null | tail -n1)
                    [ -n "$oldest" ] && rm -f "$oldest"
                    n_files=$((n_files - 1))
                done
            else
                degr_add "export-failed"
            fi
        fi
    fi
    if [ "$event_persisted" = 0 ]; then
        if [ -e "$OVERFLOW/$active_event" ] || ! mv "$SPOOL" "$OVERFLOW/$active_event"; then
            degr_add "event-persist-failed"
            echo 'devmon-watch: could not persist closed event; evidence retained in spool' >&2
            return 1
        fi
    fi
    # Hard caps: overflow dirs and processed mark files cannot grow forever.
    ov_max=$((event_max_count + 4))
    ov_n=$(ls -1 "$OVERFLOW" 2>/dev/null | wc -l)
    ov_n=$((ov_n + 0))
    if [ "$ov_n" -gt "$ov_max" ]; then
        ls -1t "$OVERFLOW" 2>/dev/null | tail -n $((ov_n - ov_max)) | while IFS= read -r old_ov; do
            [ -n "$old_ov" ] && rm -rf "$OVERFLOW/$old_ov" 2>/dev/null
        done
    fi
    done_n=$(ls -1 "$MARKS" 2>/dev/null | grep -c '\.done$')
    done_n=$((done_n + 0))
    if [ "$done_n" -gt 40 ]; then
        ls -1t "$MARKS"/*.done 2>/dev/null | tail -n $((done_n - 40)) | while IFS= read -r old_done; do
            [ -n "$old_done" ] && rm -f "$old_done" 2>/dev/null
        done
    fi
    active_event=""
    event_layers=""
    event_marks=""
}

recover_unclosed_event() {
    if [ ! -f "$SPOOL/event.meta" ]; then
        rm -f "$WDIR/probe-dns.pending" || {
            echo 'devmon-watch: could not clear a stale DNS probe marker' >&2
            return 1
        }
        return 0
    fi
    recover_event_id=$(sed -n 's/^id=//p' "$SPOOL/event.meta" 2>/dev/null | head -n 1)
    case "$recover_event_id" in
        ''|*[!A-Za-z0-9-]*)
            echo 'devmon-watch: invalid event id; evidence retained in spool' >&2
            return 1
            ;;
    esac
    recover_end_state=$(sed -n 's/^end_state=//p' "$SPOOL/event.meta" 2>/dev/null | head -n 1)
    if [ -n "$recover_end_state" ] \
        && { [ -s "$EVDIR/$recover_event_id.json" ] || [ -f "$OVERFLOW/$recover_event_id/event.meta" ]; }; then
        rm -f "$WDIR/probe-dns.pending" || {
            echo 'devmon-watch: could not clear a stale DNS probe marker' >&2
            return 1
        }
        return 0
    fi
    active_event="$recover_event_id"
    event_started_utc=$(sed -n 's/^started_utc=//p' "$SPOOL/event.meta" 2>/dev/null | head -n 1)
    event_started_mono=$(sed -n 's/^started_mono=//p' "$SPOOL/event.meta" 2>/dev/null | head -n 1)
    event_layers=$(sed -n 's/^layers=//p' "$SPOOL/event.meta" 2>/dev/null | head -n 1)
    event_marks=$(sed -n 's/^marks=//p' "$SPOOL/event.meta" 2>/dev/null | head -n 1)
    # Persist the recorded window before a new event can reuse this spool.
    if ! event_close "${recover_end_state:-interrupted}" "tick-complete" nonblocking; then
        return 1
    fi
    rm -f "$WDIR/probe-dns.pending" || {
        echo 'devmon-watch: could not clear a recovered DNS probe marker' >&2
        return 1
    }
}

marks_process() {
    for f in "$MARKS"/*.req; do
        [ -f "$f" ] || continue
        mts=$(date -u +%Y-%m-%dT%H:%M:%SZ)
        event_marks="${event_marks}${event_marks:+,}$mts"
        if [ -z "$active_event" ]; then
            event_start "manual-mark"
            printf '%s\n' "manual mark $mts" >> "$SPOOL/during.tsv"
            event_close "manual"
        else
            printf '%s\n' "manual mark $mts" >> "$SPOOL/during.tsv"
        fi
        mv "$f" "$f.done" 2>/dev/null
    done
}

status_write() {
    ev_count=0; ev_bytes=0
    if [ -d "$EVDIR" ]; then
        ev_count=$(ls -1 "$EVDIR" 2>/dev/null | grep -c '\.json$')
        ev_bytes=$(du -sk "$EVDIR" 2>/dev/null | awk '{print $1 * 1024}')
        case "$ev_bytes" in ''|*[!0-9]*) ev_bytes=0 ;; esac
    fi
    ov_count=0
    [ -d "$OVERFLOW" ] && ov_count=$(ls -1 "$OVERFLOW" 2>/dev/null | wc -l)
    ts=$(date +%s)
    mono=$(now_mono)
    ev_json="null"
    if [ -n "$active_event" ]; then
        ev_json="{\"id\":\"$active_event\",\"started\":\"$event_started_utc\",\"layers\":\"$event_layers\",\"suspect_mono\":$state_since_mono}"
    fi
    deg_json=""
    for d in $(printf '%s' "$degraded" | tr ',' ' '); do
        deg_json="${deg_json}${deg_json:+,}\"$d\""
    done
    {
        printf '{"ts":%d,"mono":%s,"boot":"%s","state":"%s","state_since_mono":' \
            "$ts" "${mono:-0}" "$boot_now" "$state"
        state_since_int=$(awk -v m="$state_since_mono" 'BEGIN{printf "%d", m + 0}')
        printf '%d,' "$state_since_int"
        printf '"cycle":{"target_ms":%d,"actual_ms":%d,"work_ms":%d,"previous_ms":%d},' \
            "$cycle_target_ms" "$cycle_actual_ms" "$cycle_round_ms" \
            "$cycle_previous_ms"
        printf '"wan":{"up":%d,"ip":"%s","route":%d,"gw_ip":"%s","gw_ping":%d},' \
            "$wan_up" "$wan_ip" "$wan_route" "$gw_ip" "${gw_ping:--1}"
        printf '"pub":{"ok":%d,"total":%d,"detail":"%s","rtt_ms":%d,"rtt_max_ms":%d},' \
            "$pub_ok" "$pub_total" "$pub_detail" "${pub_rtt_ms:-0}" "${pub_rtt_max_ms:-0}"
        printf '"dns":{"local":%d,"upstream":%d,"elapsed_ms":%d,"age":%d},"http":{"ok":%d,"total":%d,"codes":"%s","elapsed_ms":%d,"age":%d},' \
            "$dns_local" "$dns_upstream" "${dns_elapsed:-0}" "${dns_age:--1}" "$http_ok" "$http_total" "$http_codes" "${http_elapsed:-0}" "${http_age:--1}"
        printf '"ip":{"ok":%d,"total":%d,"codes":"%s","elapsed_ms":%d,"age":%d,"state":"%s"},' \
            "$ip_ok" "$ip_total" "$ip_codes" "$ip_elapsed" "$ip_age" "$ip_result_state"
        printf '"auth":{"state":"%s","http_login_redirects":%d,"ip_login_redirects":%d,"http_policy_restrictions":%d,"ip_policy_restrictions":%d,"http_proxy_bans":%d,"ip_proxy_bans":%d,"http_fail_rounds":%d,"ip_fail_rounds":%d,"http_recover_rounds":%d,"ip_recover_rounds":%d},' \
            "$auth_state" "$http_login_redirects" "$ip_login_redirects" \
            "$http_policy_restrictions" "$ip_policy_restrictions" \
            "$http_proxy_bans" "$ip_proxy_bans" \
            "$http_auth_fails" "$ip_auth_fails" "$http_auth_recover" "$ip_auth_recover"
        printf '"sys":{"ct_cur":%d,"ct_max":%d,"ct_entries":%s,"ct_drop":%s,"ct_early_drop":%s,"ct_insert_failed":%s,"load":%s,"mem_avail":%d,"softnet_drop":%s,"nfq_queue_full":%s,"nfq_delivery_failed":%s,"nfq_drop":%s,' \
            "$ct_cur" "$ct_max" "$st_entries" "$st_drop" "$st_early" "$st_insf" "$load" "$mem_avail" "$soft_drop" "$nfq_queue_full" "$nfq_delivery_failed" "$nfq_drop"
        printf '"endpoint_fail_rounds":%d,"endpoint_fail_streak":%d,"endpoint_fail_layers":%d,' \
            "$endpoint_fail_total" "$endpoint_fail_streak" "$endpoint_fail_layers"
        printf '"window":{"ct_drop":%s,"ct_early_drop":%s,"ct_insert_failed":%s,"softnet_drop":%s,"nfq_queue_full":%s,"nfq_delivery_failed":%s}},' \
            "$window_ct_drop" "$window_ct_early_drop" "$window_ct_insert_failed" "$window_softnet_drop" \
            "$window_nfq_queue_full" "$window_nfq_delivery_failed"
        printf '"caps":{"ping":%d,"curl":%d,"nslookup":%d,"timeout":%d,"lua":%d},' \
            "$CAP_PING" "$CAP_CURL" "$CAP_NSLOOKUP" "$CAP_TIMEOUT" "$CAP_LUA"
        portal_age=$(awk -v now="$(now_mono)" -v last="$last_portal_probe_mono" \
            'BEGIN{if (last > 0) printf "%d", now-last; else printf "%d", -1}')
        printf '"portal":{"probe":%d,"code":%d,"rc":%d,"elapsed_ms":%d,"state":"%s","kind":"%s","location_type":"%s","age":%d},' \
            "$portal_probe" "$portal_code" "$portal_rc" "${portal_elapsed:-0}" \
            "$portal_state" "$portal_kind" "$portal_location" "$portal_age"
        upstream_age=$(awk -v now="$(now_mono)" -v last="$last_upstream_probe_mono" \
            'BEGIN{if (last > 0) printf "%d", now-last; else printf "%d", -1}')
        printf '"upstream":{"ok":%d,"total":%d,"state":"%s","detail":"%s","elapsed_ms":%d,"age":%d,"baseline":%d},' \
            "$upstream_ok" "$upstream_total" "$upstream_state" "$upstream_detail" \
            "${upstream_elapsed:-0}" "$upstream_age" "$upstream_baseline_ready"
        fingerprint_age=$(awk -v now="$(now_mono_int)" -v last="$fingerprint_refreshed" \
            'BEGIN{d=now-last; if(d<0)d=-1; printf "%d", d}')
        case "$fingerprint_ua_match" in
            true) fingerprint_match_json=true ;;
            false) fingerprint_match_json=false ;;
            *) fingerprint_match_json=null ;;
        esac
        case "$fingerprint_ttl_state" in
            active) fingerprint_ttl_json=true ;;
            inactive) fingerprint_ttl_json=false ;;
            *) fingerprint_ttl_json=null ;;
        esac
        printf '"fingerprint":{"summary":"%s","hint":"%s","coverage":"%s","age_s":%d,"refresh_s":%d,"http_ua_state":"%s",' \
            "$fingerprint_summary" "$fingerprint_hint" "$fingerprint_coverage" \
            "$fingerprint_age" "$FINGERPRINT_CACHE_SECONDS" "$HTTP_UA_STATE"
        printf '"ua2f":{"enabled":"%s","process_count":"%s","nfqueue":"%s","custom_ua":"%s","http_ua_match":%s},' \
            "$fingerprint_ua2f_enabled" "$fingerprint_process_count" \
            "$fingerprint_nfqueue" "$fingerprint_custom_ua" "$fingerprint_match_json"
        printf '"ttl":{"active":%s,"value":"%s"},' \
            "$fingerprint_ttl_json" "$fingerprint_ttl_value"
        printf '"flow_offloading":"%s","flow_offloading_hw":"%s","hnat":"%s"},' \
            "$fingerprint_flow_offloading" "$fingerprint_flow_offloading_hw" "$fingerprint_hnat"
        printf '"degraded":[%s],"event":%s,"evidence":{"count":%d,"bytes":%d,"overflow":%d}}\n' \
            "$deg_json" "$ev_json" "$ev_count" "$ev_bytes" "$ov_count"
    } > "$WSTATUS_TMP"
    mv "$WSTATUS_TMP" "$WSTATUS"
}

clock_guard() {
    wall=$("$CLOCK_DATE_CMD" +%s 2>/dev/null || echo 0)
    case "$wall" in ''|*[!0-9]*) wall=0 ;; esac
    mono=$(now_mono)
    cur_delta=$(awk -v w="$wall" -v m="$mono" 'BEGIN{printf "%d", w - m}')
    if [ -n "$last_wall_mono_delta" ]; then
        diff=$(awk -v a="$cur_delta" -v b="$last_wall_mono_delta" 'BEGIN{d=a-b; if(d<0)d=-d; printf "%d", d}')
        if [ "$diff" -gt 120 ]; then
            degraded_clock=1
            clock_ok_rounds=0
            degr_add "clock-jump"
        fi
    fi
    if [ "$degraded_clock" = "1" ]; then
        clock_ok_rounds=$((clock_ok_rounds + 1))
        if [ "$clock_ok_rounds" -ge "$CLOCK_RECOVER_ROUNDS" ]; then
            degraded_clock=0
            degr_del "clock-jump"
        fi
    fi
    last_wall_mono_delta="$cur_delta"
}

# Worker lifecycle. DNS uses a kernel-managed lease and a stop marker, then
# checks its generation while holding the probe lock before publishing.
sweep_scan() {
    for proc_dir in /proc/[0-9]*; do
        stale_pid=${proc_dir#/proc/}
        [ "$stale_pid" = "$$" ] && continue
        stale_cmd=$(tr '\0' ' ' < "$proc_dir/cmdline" 2>/dev/null)
        case "$stale_cmd" in
            *"/usr/bin/devmon-watch.sh"*) kill "$stale_pid" 2>/dev/null || : ;;
        esac
    done
}
sweep_stale_instances() {
    [ "${DEVMON_WATCH_SWEEP:-1}" = "0" ] && return 0
    sweep_scan >/dev/null 2>&1
    return 0
}
exec 8>"${DEVMON_SERVICE_LOCK:-/var/lock/devmon-service.lock}" || exit 1
flock -s 8 || exit 1
watch_stopping=0
watch_main_sleep_pid=""
trap 'watch_stopping=1; [ -z "$watch_main_sleep_pid" ] || kill "$watch_main_sleep_pid" 2>/dev/null' TERM INT HUP
sweep_stale_instances
printf '%s\n' "$$" > "$WDIR/watch.pid"
probe_generation_start || {
    echo 'devmon-watch: could not publish a new probe generation' >&2
    exit 1
}
if ! capture_work_cleanup; then
    echo 'devmon-watch: continuing startup; inactive WAN capture cleanup will be retried' >&2
fi

dns_worker_pid=""; http_worker_pid=""
DEVMON_WATCH_MAIN_PID=$$
export DEVMON_WATCH_MAIN_PID

finish_watch_workers() {
    local worker tries worker_failed=0
    if [ -n "$dns_worker_pid" ] && ! probe_dns_request_stop; then
        worker_failed=1
        echo 'devmon-watch: could not request DNS worker shutdown' >&2
    fi
    tries=0
    for worker in $http_worker_pid; do
        kill "$worker" 2>/dev/null || :
    done
    for worker in $http_worker_pid; do
        while kill -0 "$worker" 2>/dev/null; do
            if [ -r "/proc/$worker/stat" ]; then
                read -r worker_stat < "/proc/$worker/stat" || break
                worker_stat=${worker_stat##*) }
                case "$worker_stat" in Z\ *) break ;; esac
            fi
            [ "$tries" -lt 25 ] || { worker_failed=1; break; }
            tries=$((tries + 1))
            sleep 1
        done
        if [ "$tries" -lt 25 ]; then
            wait "$worker" 2>/dev/null || :
        fi
    done
    if [ "$worker_failed" != 0 ]; then
        echo 'devmon-watch: HTTP worker stop timed out' >&2
        for worker in $http_worker_pid; do
            kill -9 "$worker" 2>/dev/null || :
        done
        http_worker_pid=""
    fi
    if [ -n "$wan_capture_pid" ]; then
        # The native capture supervisor bounds tcpdump without signaling a
        # stored capture PID, which may have been reaped and reused.
        wait "$wan_capture_pid" 2>/dev/null || :
        wan_capture_pid=""
    fi
    if [ -n "$dns_worker_pid" ] && [ "$worker_failed" = 0 ]; then
        wait "$dns_worker_pid" 2>/dev/null || :
        dns_worker_pid=""
        if [ "$(cat "$WDIR/probe-dns.stop" 2>/dev/null)" = "$DEVMON_WATCH_GENERATION" ]; then
            rm -f "$WDIR/probe-dns.stop"
        fi
    fi
    [ "$worker_failed" = 0 ] || echo 'devmon-watch: worker stop timed out' >&2
    return "$worker_failed"
}

recover_unclosed_event || exit 1
rm -f "$WDIR/dns.result"
[ "$CAP_NSLOOKUP" = "1" ] && [ "$dns_configured" = "1" ] \
    && { dns_worker_loop & dns_worker_pid=$!; }
if [ "$CAP_CURL" = "1" ]; then
    # A restart can retain /tmp. Previous-generation results are not this
    # worker's first observation, even if their timestamp is recent.
    rm -f "$WDIR/http.result" "$WDIR/ip.result"
    if [ "$http_configured" = "1" ] || [ "$ip_configured" = "1" ]; then
        http_worker_loop & http_worker_pid=$!
    fi
fi
trap 'portal_tmp_cleanup' EXIT

round=0
last_tick_mono=0
last_cycle_actual_ms=0
cycle_target_ms=$((probe_interval * 1000))
cycle_actual_ms=0
cycle_previous_ms=0
cycle_round_ms=0
while [ "$watch_stopping" = 0 ]; do
    round=$((round + 1))
    log_rotate
    tick_start_mono=$(now_mono)
    cycle_actual_ms=0
    cycle_previous_ms=$last_cycle_actual_ms
    if awk -v m="$last_tick_mono" 'BEGIN{exit !(m > 0)}'; then
        cycle_actual_ms=$(awk -v now="$tick_start_mono" \
            -v previous="$last_tick_mono" \
            'BEGIN{printf "%d", (now - previous) * 1000}')
        last_cycle_actual_ms=$cycle_actual_ms
    fi

    # Sampling-gap detection: a missed heartbeat is recorded, never backfilled.
    # busybox test -gt only accepts integers, while /proc/uptime yields a
    # float; compare through awk so the whole seconds never trip it.
    if awk -v m="$last_tick_mono" 'BEGIN{exit !(m > 0)}' 2>/dev/null; then
        tick_delta=$(awk -v a="$tick_start_mono" -v b="$last_tick_mono" 'BEGIN{printf "%d", a-b}')
        gap_limit=$(awk -v iv="$probe_interval" 'BEGIN{printf "%d", iv*3}')
        if [ "$tick_delta" -gt "$gap_limit" ]; then
            degr_add "sampling-gap"
        else
            degr_del "sampling-gap"
        fi
    fi
    last_tick_mono=$tick_start_mono

    mem_avail_check=$(awk '/^MemAvailable:/{print $2}' "$MEMINFO" 2>/dev/null)
    case "$mem_avail_check" in ''|*[!0-9]*) mem_avail_check=65536 ;; esac
    skip_heavy=0
    if [ "$mem_avail_check" -lt 4096 ]; then
        skip_heavy=1
        degr_add "memory-pressure"
    else
        # The label must track the current condition. It used to be add-only,
        # so one 5-second dip left "memory-pressure" in the UI forever while
        # MemAvailable had long since recovered.
        degr_del "memory-pressure"
    fi

    wan_probe
    [ "$watch_stopping" = 0 ] || break
    pub_probe
    [ "$watch_stopping" = 0 ] || break
    # Gateway reachability is diagnostic, not part of the public-target vote.
    # During a confirmed public outage it runs every heartbeat; in a healthy
    # interval the result is already established and checking it six times per
    # minute only creates another short-lived process on the MIPS target.
    gateway_now_epoch=$(date +%s)
    if { [ "$pub_configured" = "1" ] && [ "$pub_ok" -eq 0 ]; } \
        || [ "$gateway_next_epoch" -eq 0 ] \
        || [ "$gateway_now_epoch" -ge "$gateway_next_epoch" ]; then
        gateway_probe
        gateway_next_epoch=$((gateway_now_epoch + 30))
    fi
    read_bg_results
    sys_probe
    [ "$watch_stopping" = 0 ] || break
    fingerprint_refresh
    clock_guard

    if [ "$wan_up" = "1" ] && [ "$wan_route" = "1" ]; then
        wan_ok=1
    elif [ "$wan_up" = "0" ] || [ "$wan_route" = "0" ]; then
        wan_ok=0
    else
        wan_ok=-1
    fi

    if [ "$pub_configured" != "1" ]; then
        pub_fails=0; pub_oks=0
    elif [ "$pub_ok" -eq 0 ]; then
        pub_fails=$((pub_fails + 1)); pub_oks=0
    else
        pub_oks=$((pub_oks + 1)); pub_fails=0
    fi
    http_known=0; dns_known=0; ip_known=0; http_path_ok=0
    [ "$http_configured" = "1" ] && [ "$http_total" -gt 0 ] \
        && [ "$http_age" -ge 0 ] && [ "$http_age" -le "$probe_result_max_age" ] && http_known=1
    [ "$dns_configured" = "1" ] && [ "$dns_age" -ge 0 ] \
        && [ "$dns_age" -le "$probe_result_max_age" ] \
        && [ "$dns_upstream" -ne 3 ] && dns_known=1
    [ "$ip_configured" = "1" ] && [ "$ip_result_state" = "ready" ] && ip_known=1
    # Keep live status counters and age visible, but do not copy an unmeasured
    # or expired worker result into durable samples. The existing sentinel 3
    # already means "not observed" to the event classifier.
    sample_dns_local=$dns_local
    sample_dns_upstream=$dns_upstream
    sample_http_ok=$http_ok
    sample_http_total=$http_total
    sample_http_codes=$http_codes
    if [ "$dns_known" != "1" ]; then
        sample_dns_local=3
        sample_dns_upstream=3
    fi
    if [ "$http_known" != "1" ]; then
        sample_http_ok=0
        sample_http_total=0
        sample_http_codes="pending"
    fi
    auth_observe
    if { [ "$http_known" = "1" ] && [ "$http_ok" -gt 0 ]; } \
        || { [ "$ip_known" = "1" ] && [ "$ip_ok" -gt 0 ]; }; then
        http_path_ok=1
    fi
    if [ "$auth_pending" = 0 ] \
        && { [ "$pub_ok" -gt 0 ] || [ "$http_path_ok" = "1" ] \
            || { [ "$pub_configured" = "0" ] && [ "$http_configured" = "0" ] \
                && [ "$ip_configured" = "0" ]; }; }; then
        path_oks=$((path_oks + 1))
    else
        path_oks=0
    fi
    if [ "$pub_configured" = "1" ] && [ "$pub_ok" -eq 0 ] \
        && [ "$http_path_ok" = "1" ]; then
        degr_add "pub-only-loss"
    else
        degr_del "pub-only-loss"
    fi
    if [ "$dns_configured" = "1" ] && [ "$dns_known" = "1" ] \
        && [ "$dns_upstream" -ne 0 ] && [ "$http_path_ok" = "1" ]; then
        degr_add "dns-degraded"
    else
        degr_del "dns-degraded"
    fi
    if [ "$ip_configured" = "1" ] && [ "$CAP_CURL" = "1" ] \
        && [ "$ip_known" = "0" ]; then
        degr_add "ip-probe-unavailable"
    else
        degr_del "ip-probe-unavailable"
    fi
    endpoint_fail_layers=0
    [ "$pub_configured" = "1" ] && [ "$pub_ok" -eq 0 ] \
        && endpoint_fail_layers=$((endpoint_fail_layers + 1))
    [ "$dns_configured" = "1" ] && [ "$dns_known" = "1" ] \
        && [ "$dns_upstream" -ne 0 ] \
        && endpoint_fail_layers=$((endpoint_fail_layers + 1))
    [ "$http_configured" = "1" ] && [ "$http_known" = "1" ] \
        && [ "$http_ok" -eq 0 ] \
        && endpoint_fail_layers=$((endpoint_fail_layers + 1))
    [ "$ip_configured" = "1" ] && [ "$ip_known" = "1" ] \
        && [ "$ip_ok" -eq 0 ] \
        && endpoint_fail_layers=$((endpoint_fail_layers + 1))
    if [ "$endpoint_fail_layers" -gt 0 ]; then
        endpoint_fail_total=$((endpoint_fail_total + 1))
        endpoint_fail_streak=$((endpoint_fail_streak + 1))
    else
        endpoint_fail_streak=0
    fi
    if [ "$wan_ok" = "1" ]; then
        wan_oks=$((wan_oks + 1)); wan_fails=0
    elif [ "$wan_ok" = "0" ]; then
        wan_fails=$((wan_fails + 1)); wan_oks=0
    else
        wan_fails=0; wan_oks=0
    fi

    # Manual "mark now" requests from the UI are handled inside the state
    # machine tick so evidence ordering stays consistent with probe samples.
    marks_process

    pub_down_confirmed=0; wan_down_confirmed=0
    [ "$pub_fails" -ge "$confirm_fail" ] && pub_down_confirmed=1
    [ "$wan_fails" -ge "$confirm_fail" ] && wan_down_confirmed=1

    # Domain HTTP shares DNS's failure mode. Require an independent literal-IP
    # HTTP failure too. Waiting/stale results cannot vote for an outage.
    pub_biz_down=0
    if [ "$pub_configured" = "1" ] && [ "$dns_configured" = "1" ] \
        && [ "$pub_down_confirmed" = "1" ] && [ "$dns_known" = "1" ] \
        && [ "$dns_upstream" -ne 0 ]; then
        if [ "$http_known" = "1" ] && [ "$http_ok" -eq 0 ] \
            && [ "$ip_known" = "1" ] && [ "$ip_ok" -eq 0 ]; then
            pub_biz_down=1
        elif [ "$CAP_CURL" = "0" ] \
            && { [ "$http_configured" = "1" ] || [ "$ip_configured" = "1" ]; } \
            && [ "$http_total" -eq 0 ] && [ "$ip_total" -eq 0 ]; then
            # Reduced evidence on systems without curl; surfaced as no-curl.
            pub_biz_down=1
        fi
    fi

    layers_now=""
    [ "$pub_biz_down" = "1" ] && layers_now="pub"
    [ "$wan_down_confirmed" = "1" ] && layers_now="${layers_now:+$layers_now+}wan"
    auth_layer_name="portal"
    if [ "$http_policy_pending" = 1 ] || [ "$ip_policy_pending" = 1 ]; then auth_layer_name="policy"; fi
    [ "$auth_confirmed" = 1 ] && layers_now="${layers_now:+$layers_now+}$auth_layer_name"

    event_close_pending=0
    event_close_reason=""
    event_close_phase=""
    case "$state" in
        unknown|normal)
            if [ -n "$layers_now" ]; then
                state="suspect"
                state_since_mono=$(now_mono_int)
                event_start "$layers_now"
            elif [ "$auth_pending" = 1 ]; then
                state="suspect"
                state_since_mono=$(now_mono_int)
                event_start "$auth_layer_name"
            elif [ "$wan_ok" = "0" ] && [ "$wan_fails" -ge 1 ]; then
                state="suspect"
                state_since_mono=$(now_mono_int)
                event_start "wan"
            elif [ "$pub_fails" -ge 1 ]; then
                # No consensus: expose each layer without claiming total loss.
                state="normal"
            else
                state="normal"
            fi
            ;;
        suspect)
            if [ -n "$layers_now" ] && [ -n "$active_event" ]; then
                state="outage"
                state_since_mono=$(now_mono_int)
                event_layers="$layers_now"
            elif [ "$wan_oks" -ge "$recover_ok_n" ] && [ "$path_oks" -ge "$recover_ok_n" ]; then
                event_close_pending=1
                event_close_reason="false-alarm"
                event_close_phase="during"
            fi
            ;;
        outage)
            if [ "$path_oks" -ge "$recover_ok_n" ] && [ "$wan_oks" -ge "$recover_ok_n" ]; then
                activity_phase_record "$(now_mono)" recovering || :
                state="recovering"
                state_since_mono=$(now_mono)
            fi
            ;;
        recovering)
            # Do not bounce back to outage on an ICMP-only failure. The
            # business-layer consensus is what turned this into an event.
            if [ "$pub_biz_down" = "1" ] || [ "$wan_down_confirmed" = "1" ] || [ "$auth_confirmed" = 1 ]; then
                activity_phase_record "$(now_mono)" during || :
                state="outage"
            else
                elapsed=$(awk -v a="$(now_mono)" -v b="$state_since_mono" 'BEGIN{printf "%d", a - b}')
                if [ "$elapsed" -ge "$tail_seconds" ] && [ "$path_oks" -ge "$recover_ok_n" ]; then
                    [ -n "$active_event" ] && portal_probe_once "recovering"
                    [ -n "$active_event" ] && upstream_probe_once "recovering"
                    event_close_pending=1
                    event_close_reason="recovered"
                    event_close_phase="recovering"
                fi
            fi
            ;;
    esac

    # Refresh a complete healthy comparison when none exists or its monotonic
    # age exceeds five minutes. A single TSV rename keeps metadata and rows
    # synchronized, and failed captures leave any prior snapshot untouched.
    if [ "$upstream_baseline_ready" = "1" ] && ! upstream_baseline_is_fresh; then
        upstream_baseline_ready=0
    fi
    if [ "$upstream_baseline_ready" = "0" ] && [ -z "$active_event" ] \
        && [ "$state" = "normal" ] && [ "$CAP_PING" = "1" ] \
        && [ "$pub_oks" -ge "$recover_ok_n" ] && [ "$wan_oks" -ge "$recover_ok_n" ] \
        && [ "$upstream_configured" = "1" ] \
        && [ "$dns_configured" = "1" ] && [ "$dns_upstream" -eq 0 ] \
        && [ "$http_path_ok" = "1" ]; then
        upstream_baseline_rows_tmp="$WDIR/upstream.baseline.rows.tmp.$$"
        upstream_baseline_tmp="$WDIR/upstream.baseline.tsv.tmp.$$"
        rm -f "$upstream_baseline_rows_tmp" "$upstream_baseline_tmp"
        saved_upstream_ok=$upstream_ok
        saved_upstream_total=$upstream_total
        saved_upstream_elapsed=$upstream_elapsed
        saved_upstream_state=$upstream_state
        saved_upstream_detail=$upstream_detail
        saved_last_upstream_probe_mono=$last_upstream_probe_mono
        saved_upstream_expected_targets=$upstream_expected_targets
        saved_upstream_expected_target_count=$upstream_expected_target_count
        saved_upstream_expected_probe_total=$upstream_expected_probe_total
        UPSTREAM_RECORD_FILE="$upstream_baseline_rows_tmp"
        upstream_probe_once "baseline"
        UPSTREAM_RECORD_FILE=""
        upstream_baseline_expected_count=$upstream_expected_target_count
        if [ "$upstream_baseline_expected_count" -gt 0 ] \
            && [ -s "$upstream_baseline_rows_tmp" ] \
            && [ "$upstream_ok" -eq "$upstream_total" ] \
            && [ "$upstream_total" -eq "$upstream_baseline_expected_count" ]; then
            upstream_baseline_completed_mono=$(now_mono_int)
            if {
                printf 'meta\t\t%s\t%s\n' "$upstream_baseline_completed_mono" \
                    "$upstream_baseline_expected_count"
                cat "$upstream_baseline_rows_tmp"
            } > "$upstream_baseline_tmp" 2>/dev/null \
                && upstream_probe_capture_complete "$upstream_baseline_rows_tmp" \
                    "$upstream_baseline_expected_count" "$upstream_expected_targets" \
                    "$upstream_baseline_tmp" \
                && mv "$upstream_baseline_tmp" "$WDIR/upstream.baseline.tsv" 2>/dev/null; then
                upstream_baseline_ready=1
            else
                upstream_baseline_ready=0
            fi
        else
            upstream_baseline_ready=0
        fi
        upstream_ok=$saved_upstream_ok
        upstream_total=$saved_upstream_total
        upstream_elapsed=$saved_upstream_elapsed
        upstream_state=$saved_upstream_state
        upstream_detail=$saved_upstream_detail
        last_upstream_probe_mono=$saved_last_upstream_probe_mono
        upstream_expected_targets=$saved_upstream_expected_targets
        upstream_expected_target_count=$saved_upstream_expected_target_count
        upstream_expected_probe_total=$saved_upstream_expected_probe_total
        rm -f "$upstream_baseline_rows_tmp" "$upstream_baseline_tmp"
    fi

    if [ -n "$active_event" ]; then
        portal_age_now=$(awk -v now="$(now_mono)" -v last="$last_portal_probe_mono" \
            'BEGIN{if (last > 0) printf "%d", now-last; else printf "%d", 999999}')
        if [ "$portal_age_now" -ge "$portal_recheck_seconds" ] \
            && [ "$event_close_pending" != "1" ]; then
            if [ "$state" = "recovering" ]; then
                portal_probe_once "recovering"
                upstream_probe_once "recovering"
            else
                portal_probe_once "during"
                upstream_probe_once "during"
            fi
        fi
        line=$(printf '%s\t%s\t%d\t%s\t%d\t%d\t%d\t%d\t%d\t%d\t%d\t%d\t%d\t%d\t%d\t%s\t%d\t%s\t%d\t%d\t%d\t%d\t%s\t%d\t%s' \
            "$(now_mono)" "$(date +%s)" "$wan_up" "$wan_ip" "$pub_ok" "$pub_total" \
            "$sample_dns_local" "$sample_dns_upstream" "$sample_http_ok" "$sample_http_total" \
            "$ct_cur" "$ct_max" "$st_drop" "$st_early" "$st_insf" "$load" "$mem_avail" "event" \
            "${dns_elapsed:-0}" "${http_elapsed:-0}" "${pub_rtt_ms:-0}" \
            "$wan_route" "$gw_ip" "${gw_ping:--1}" "$sample_http_codes")
        line=$(printf '%s\t%d\t%d' "$line" "$ip_ok" "$ip_total")
        line=$(sample_loss_fields "$line")
        case "${event_close_phase:-$state}" in
            suspect|outage|during) printf '%s\n' "$line" >> "$SPOOL/during.tsv" ;;
            recovering)            printf '%s\n' "$line" >> "$SPOOL/recover.tsv" ;;
        esac
        activity_snapshot_take
        snap_round=$((snap_round + 1))
        [ "$snap_round" -ge 12 ] && { snapshot_take; snap_round=0; }
        if [ "$net_snap_n" -eq 1 ] && [ "$round" -gt "$net_snap_start_round" ]; then
            net_snap_wait_ticks=$((net_snap_wait_ticks - 1))
            [ "$net_snap_wait_ticks" -le 0 ] && network_snapshot_take "after-2-heartbeats"
        fi
    fi
    if [ "$event_close_pending" = "1" ]; then
        event_close "$event_close_reason" "tick-complete"
        [ -z "$active_event" ] && state="normal"
    fi

    ring_line=$(printf '%s\t%s\t%d\t%s\t%d\t%d\t%d\t%d\t%d\t%d\t%d\t%d\t%d\t%d\t%d\t%s\t%d\t%s\t%d\t%d\t%d\t%d\t%s\t%d\t%s' \
        "$(now_mono)" "$(date +%s)" "$wan_up" "$wan_ip" "$pub_ok" "$pub_total" \
        "$sample_dns_local" "$sample_dns_upstream" "$sample_http_ok" "$sample_http_total" \
        "$ct_cur" "$ct_max" "$st_drop" "$st_early" "$st_insf" "$load" "$mem_avail" "-" \
        "${dns_elapsed:-0}" "${http_elapsed:-0}" "${pub_rtt_ms:-0}" \
        "$wan_route" "$gw_ip" "${gw_ping:--1}" "$sample_http_codes")
    ring_line=$(printf '%s\t%d\t%d' "$ring_line" "$ip_ok" "$ip_total")
    ring_line=$(sample_loss_fields "$ring_line")
    ring_append "$ring_line"

    cycle_status_mono=$(now_mono)
    cycle_round_ms=$(awk -v start="$tick_start_mono" \
        -v now="$cycle_status_mono" \
        'BEGIN{printf "%d", (now - start) * 1000}')
    if ! capture_work_cleanup; then
        echo 'devmon-watch: continuing heartbeat; inactive WAN capture cleanup will be retried' >&2
    fi
    status_write

    # Heartbeat pacing: one completed tick about every probe_interval. Work
    # performed by this tick is part of the interval, and an overrun skips
    # missed windows instead of producing a burst of catch-up probes.
    tick_end_mono=$(now_mono)
    set -- $(awk -v start="$tick_start_mono" -v now="$tick_end_mono" \
        -v iv="$probe_interval" '
        BEGIN {
            period_ms = iv * 1000
            start_ms = start * 1000
            now_ms = now * 1000
            if (period_ms < 1) period_ms = 1000
            elapsed_ms = now_ms - start_ms
            if (elapsed_ms < period_ms) {
                deadline = start_ms + period_ms
            } else {
                windows = int(elapsed_ms / period_ms) + 1
                deadline = start_ms + windows * period_ms
            }
            printf "%.0f %.0f\n", deadline, deadline - now_ms
        }')
    next_deadline_ms=${1:-0}
    sleep_remaining_ms=${2:-0}
    [ "$watch_stopping" = 0 ] || break
    sleep_for_ms "$sleep_remaining_ms" & watch_main_sleep_pid=$!
    [ "$watch_stopping" = 0 ] || kill "$watch_main_sleep_pid" 2>/dev/null
    wait "$watch_main_sleep_pid" 2>/dev/null || :
    if [ "$watch_stopping" = 1 ]; then
        kill "$watch_main_sleep_pid" 2>/dev/null || :
        wait "$watch_main_sleep_pid" 2>/dev/null || :
    fi
    watch_main_sleep_pid=""
done
finish_watch_workers
worker_stop_rc=$?
if [ "$worker_stop_rc" != 0 ]; then
    watch_worker_stop_failed=1
else
    watch_worker_stop_failed=0
fi
event_close interrupted "tick-complete"
event_close_rc=$?
[ "$worker_stop_rc" = 0 ] && [ "$event_close_rc" = 0 ] || exit 1

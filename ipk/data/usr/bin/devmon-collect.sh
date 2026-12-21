#!/bin/sh
# luci-app-devmon collector: per-device realtime connection count + up/down rates.
# Busybox ash + awk only. State lives under /tmp/devmon (tmpfs) unless overridden.
#
# Sources are overridable through environment variables so behavior tests can
# inject fixtures instead of touching the real machine (used by tests/ and CI):
#   DEVMON_STATE_DIR  DEVMON_CONNTRACK  DEVMON_PROC_NET_DEV  DEVMON_UPTIME
#   DEVMON_BOOT_FILE  DEVMON_LEASES  DEVMON_CT_COUNT_FILE  DEVMON_CT_MAX_FILE
#
# Usage:
#   devmon-collect.sh            run the collection loop (used by procd)
#   devmon-collect.sh cleanup    remove this plugin's iptables artifacts and exit
#   devmon-collect.sh test-read  one strictly read-only round, JSON on stdout

STATUS_DIR="${DEVMON_STATE_DIR:-/tmp/devmon}"
CT_FILE="${DEVMON_CONNTRACK:-/proc/net/nf_conntrack}"
PNETDEV_FILE="${DEVMON_PROC_NET_DEV:-/proc/net/dev}"
UPTIME_FILE="${DEVMON_UPTIME:-/proc/uptime}"
BOOT_FILE="${DEVMON_BOOT_FILE:-/proc/sys/kernel/random/boot_id}"
LEASES_FILE="${DEVMON_LEASES:-/tmp/dhcp.leases}"
CT_COUNT_FILE="${DEVMON_CT_COUNT_FILE:-/proc/sys/net/netfilter/nf_conntrack_count}"
CT_MAX_FILE="${DEVMON_CT_MAX_FILE:-/proc/sys/net/netfilter/nf_conntrack_max}"
NOW_MONO_CMD="${DEVMON_NOW_MONO_CMD:-}"
SLEEP_CMD="${DEVMON_SLEEP_CMD:-sleep}"
RUNTIME_CMD="${DEVMON_RUNTIME_CMD:-/usr/libexec/devmon/devmon-runtime}"
CONFIG_HELPER="${DEVMON_CONFIG_HELPER:-/lib/functions.sh}"
MAX_ROUNDS="${DEVMON_COLLECTOR_MAX_ROUNDS:-0}"
case "$MAX_ROUNDS" in ''|*[!0-9]*) MAX_ROUNDS=0 ;; esac

if [ -r "$CONFIG_HELPER" ]; then
    # shellcheck disable=SC1090
    . "$CONFIG_HELPER"
fi

# Command overrides (tests inject stubs without relying on PATH).
UCI_CMD="${DEVMON_UCI_CMD:-uci}"
IP_CMD="${DEVMON_IP_CMD:-ip}"
IW_CMD="${DEVMON_IW_CMD:-iw}"
IWCONFIG_CMD="${DEVMON_IWCONFIG_CMD:-iwconfig}"
WIRELESS_ROOT="${DEVMON_WIRELESS_ROOT:-/sys/class/net}"
WIFI_TIMEOUT_CMD="${DEVMON_WIFI_TIMEOUT_CMD:-timeout}"
IPTABLES_CMD="${DEVMON_IPTABLES_CMD:-iptables}"
CAPACITY_CMD="${DEVMON_CAPACITY_CMD:-/usr/bin/devmon-capacity.sh}"
# Per-device byte counters. The tc backend (devmon-stats.sh) is preferred when
# the unified engine is active: the vendor HNAT forwards bulk flows past
# netfilter, so the DEVMON chain only ever saw a few percent of them, while the
# qdisc layer sees every byte. The chain stays as the fallback backend.
STATS_CMD="${DEVMON_STATS_CMD:-/usr/bin/devmon-stats.sh}"
STATS_DIR="${DEVMON_STATS_DIR:-$STATUS_DIR/stats}"
STATS_COUNTERS="$STATS_DIR/counters.tsv"
DPI_DIR="${DEVMON_DPI_DIR:-$STATS_DIR/dpi}"
HNAT_DIR="${DEVMON_HNAT_DIR:-/sys/kernel/debug/hnat}"
DPI_CMD="${DEVMON_DPI_CMD:-/usr/bin/devmon-dpi.sh}"
DEVMON_STATS_DIR="$STATS_DIR"
DEVMON_DPI_DIR="$DPI_DIR"
export DEVMON_STATS_DIR DEVMON_DPI_DIR

# Every iptables call in this script resolves to this wrapper, so a lock held
# by another netfilter user (an fw3 reload, nlbwmon's periodic accounting
# refresh) is waited out instead of aborting the call. A lost race used to
# blank a whole sampling round and surfaced in the log as "Another app is
# currently holding the xtables lock", which showed up in the UI as missing
# per-device rates. An explicit DEVMON_IPTABLES_CMD override still wins, since
# an absolute command path is not named "iptables" and is not intercepted.
iptables() {
    command iptables -w 5 "$@"
}

STATUS_JSON="$STATUS_DIR/status.json"
JSON_TMP="$STATUS_DIR/status.json.tmp"
DEV_JSON="$STATUS_DIR/devices.json"
CONNS_NOW="$STATUS_DIR/conns.now"
CONNS_PREV="$STATUS_DIR/conns.prev"
CT_GLOBAL="$STATUS_DIR/ct.global"
CT_STATES="$STATUS_DIR/ct.states"
META_TSV="$STATUS_DIR/meta.tsv"
LEASES_TSV="$STATUS_DIR/leases.tsv"
NEIGH_ONLINE="$STATUS_DIR/neigh.online"
CIDRS_TSV="$STATUS_DIR/cidrs.tsv"
ROUTER_ADDRS="$STATUS_DIR/router.addrs"
RULES_NOW="$STATUS_DIR/rules.now"
RULE_WANTED="$STATUS_DIR/rules.wanted"
CHAIN_DUMP="$STATUS_DIR/chain.dump"
DEV_LIST="$STATUS_DIR/devices.merged"
COUNT_PREV="$STATUS_DIR/counters.prev"
COUNT_CUR="$STATUS_DIR/counters.cur"
COUNT_DELTA="$STATUS_DIR/counters.delta"
COUNT_RESET="$STATUS_DIR/counters.reset"
RATE_META="$STATUS_DIR/rate.meta"
COUNT_BACKEND="$STATUS_DIR/counters.backend"
COUNT_PENDING="$STATUS_DIR/counters.pending"
COUNT_FOLD="$STATUS_DIR/counters.fold"
WAN_PREV="$STATUS_DIR/wan.prev"
SAMPLE_SEQ="$STATUS_DIR/sample.seq"
SAMPLE_BOOT="$STATUS_DIR/sample.boot"
ROUND_METRICS="$STATUS_DIR/round.metrics"
ACTIVITY_HISTORY="$STATUS_DIR/activity.tsv"
ACTIVITY_DEVICE_HISTORY="$STATUS_DIR/activity-devices.tsv"
ACTIVITY_DEVICE_SOURCE="$STATUS_DIR/activity-devices.tsv"
ACTIVITY_DEVICE_PREVIOUS="$STATUS_DIR/activity-devices.previous.tsv"
ACTIVITY_DEVICE_LAST="$STATUS_DIR/activity-devices.sampled"
ACTIVITY_DEVICE_TRUNCATED="$STATUS_DIR/activity-devices.truncated"
ACTIVITY_WIFI_HISTORY="$STATUS_DIR/activity-wifi.tsv"
ACTIVITY_WIFI_LAST="$STATUS_DIR/activity-wifi.sampled"
ACTIVITY_WIFI_MISSING="$STATUS_DIR/activity-wifi.missing"
LOG_FILE="$STATUS_DIR/collect.log"

readonly_mode=0
errors_count=0

error_note() {
    # Record up to 4 short, fixed-ASCII reasons; they are published in meta.errors.
    error_index=1
    while [ "$error_index" -le "$errors_count" ]; do
        eval "error_existing=\$error_${error_index}"
        [ "$error_existing" != "$1" ] || return 0
        error_index=$((error_index + 1))
    done
    [ "$errors_count" -lt 4 ] || return 0
    errors_count=$((errors_count + 1))
    eval "error_${errors_count}=\$1"
}

checked_call() {
    # Fixed public reason codes keep JSON small. Retain the command's actual
    # stderr locally so a failed boundary remains diagnosable after the round.
    checked_reason=$1
    shift
    checked_stderr="$STATUS_DIR/command.stderr.$$"
    if "$@" 2> "$checked_stderr"; then
        rm -f "$checked_stderr"
        return 0
    else
        checked_rc=$?
    fi
    printf '%s exit=%s\n' "$checked_reason" "$checked_rc" >> "$LOG_FILE"
    cat "$checked_stderr" >> "$LOG_FILE"
    rm -f "$checked_stderr"
    error_note "$checked_reason"
    return 1
}

write_state_line() {
    # Keep the redirection inside checked_call, including open/write errors.
    state_line_path=$1
    shift
    printf '%s\n' "$*" > "$state_line_path"
}

empty_state_file() {
    : > "$1"
}

copy_state_file() {
    # cp accepts a directory target by copying inside it. A staged baseline
    # must instead be the exact file later renamed by the commit.
    [ ! -d "$2" ] || { printf 'state target is a directory: %s\n' "$2" >&2; return 1; }
    cp "$1" "$2"
}

cfg_get() {
    value=$("$UCI_CMD" -q get "devmon.main.$1" 2>/dev/null)
    [ -n "$value" ] || value="$2"
    printf '%s' "$value"
}

clamp_int() {
    # clamp_int <value> <min> <max>. All callers use non-negative integers;
    # keeping this in the shell avoids five awk forks per configuration round.
    clamp_value=${1:-}
    clamp_low=$2
    clamp_high=$3
    case "$clamp_value" in
        ''|*[!0-9]*) clamp_value=$clamp_low ;;
    esac
    [ "$clamp_value" -ge "$clamp_low" ] || clamp_value=$clamp_low
    [ "$clamp_value" -le "$clamp_high" ] || clamp_value=$clamp_high
    printf '%s' "$clamp_value"
}

load_main_config() {
    if command -v config_load >/dev/null 2>&1 \
        && command -v config_get >/dev/null 2>&1; then
        config_load devmon
        config_get interval main interval 3
        config_get enable_rates main enable_rates 1
        config_get threshold_conn main threshold_conn 300
        config_get max_rules main max_rules 64
        config_get lan_device main lan_device br-lan
        config_get wan_if main wan_if ""
        config_get engine main engine legacy
        config_get stats_enable main stats_enable 1
        config_get stats_backend main stats_backend auto
        config_get stats_protocol_enabled main stats_protocol_enabled 0
        config_get stats_domain_history main stats_domain_history 1
        config_get stats_detail_topn main stats_detail_topn 50
        config_get stats_detail_flush_interval main \
            stats_detail_flush_interval 3600
        config_get stats_detail_retention_days main \
            stats_detail_retention_days 90
        config_get stats_flush_interval main stats_flush_interval 900
        config_get usage_retention_days main usage_retention_days 90
    else
        error_note "uci-batch-unavailable"
        interval=$(cfg_get interval 3)
        enable_rates=$(cfg_get enable_rates 1)
        threshold_conn=$(cfg_get threshold_conn 300)
        max_rules=$(cfg_get max_rules 64)
        lan_device=$(cfg_get lan_device "br-lan")
        wan_if=$(cfg_get wan_if "")
        engine=$(cfg_get engine legacy)
        stats_enable=$(cfg_get stats_enable 1)
        stats_backend=$(cfg_get stats_backend auto)
        stats_protocol_enabled=$(cfg_get stats_protocol_enabled 0)
        stats_domain_history=$(cfg_get stats_domain_history 1)
        stats_detail_topn=$(cfg_get stats_detail_topn 50)
        stats_detail_flush_interval=$(cfg_get stats_detail_flush_interval 3600)
        stats_detail_retention_days=$(cfg_get stats_detail_retention_days 90)
        stats_flush_interval=$(cfg_get stats_flush_interval 900)
        usage_retention_days=$(cfg_get usage_retention_days 90)
    fi
}

accel_cache_value=""
accel_cache_mono=""
has_accelerated_forwarding() {
    read -r accel_now _ < "$UPTIME_FILE" 2>/dev/null
    accel_now=${accel_now%%.*}
    case "$accel_now" in ''|*[!0-9]*) accel_now=0 ;; esac
    case "$accel_cache_mono" in ''|*[!0-9]*) accel_cache_mono=0 ;; esac
    if [ -n "$accel_cache_value" ] \
        && [ $((accel_now - accel_cache_mono)) -lt 60 ]; then
        [ "$accel_cache_value" = "1" ]
        return $?
    fi

    accelerated=0
    # The DEVMON netfilter chain sees every forwarded byte only when no
    # hardware/vendor flow accelerator bypasses it. MediaTek's mtkhnat exposes
    # this debugfs interface; nf_flow_table_hw is the equivalent hook used by
    # other targets. If either exists, keep the tc backend because the cheaper
    # netfilter counters are known to under-count accelerated bulk flows.
    if [ -e "$HNAT_DIR/hnat_entry" ]; then
        accelerated=1
    elif lsmod 2>/dev/null | awk '
        $1 ~ /^(mtkhnat|mtk_ppe)$/ { found = 1 }
        END { exit !found }
    '; then
        accelerated=1
    else
        # Offload modules may be loaded even while both firewall switches are 0.
        # Treat that as software forwarding. This matters on UA2F routers, where
        # offload must stay disabled so every request reaches NFQUEUE. Only an
        # enabled UCI switch proves the flow-table bypass is live.
        offload=$("$UCI_CMD" -q get firewall.@defaults[0].flow_offloading 2>/dev/null)
        offload_hw=$("$UCI_CMD" -q get firewall.@defaults[0].flow_offloading_hw 2>/dev/null)
        case "$offload:$offload_hw" in
            1:*|*:1|true:*|*:true|yes:*|*:yes|on:*|*:on)
                if lsmod 2>/dev/null | awk '
                    $1 ~ /^(nf_flow_table_hw|nft_flow_offload|xt_FLOWOFFLOAD)$/ { found = 1 }
                    END { exit !found }
                '; then
                    accelerated=1
                fi
                ;;
        esac
    fi
    accel_cache_value="$accelerated"
    accel_cache_mono="$accel_now"
    [ "$accelerated" = "1" ]
}

now_mono() {
    if [ -n "$NOW_MONO_CMD" ]; then
        "$NOW_MONO_CMD" 2>/dev/null
    else
        cut -d' ' -f1 "$UPTIME_FILE" 2>/dev/null
    fi
}

sleep_for_ms() {
    sleep_target_ms=${1:-0}
    case "$sleep_target_ms" in ''|*[!0-9]*) sleep_target_ms=0 ;; esac
    [ "$sleep_target_ms" -gt 0 ] || return 0
    if [ "${collect_stopping+x}" = x ]; then
        [ "$collect_stopping" = 0 ] || return 0
        # Sleep in a tracked child so TERM interrupts even a 360-second idle
        # interval without aborting an in-progress collection transaction.
        sleep_whole=$((sleep_target_ms / 1000))
        sleep_fraction=$((sleep_target_ms % 1000))
        if [ "$sleep_fraction" -eq 0 ]; then
            "$SLEEP_CMD" "$sleep_whole" &
        else
            sleep_decimal=$(printf '%s.%03d' "$sleep_whole" "$sleep_fraction")
            "$SLEEP_CMD" "$sleep_decimal" &
        fi
        collect_sleep_pid=$!
        [ "$collect_stopping" = 0 ] || kill "$collect_sleep_pid" 2>/dev/null
        wait "$collect_sleep_pid" 2>/dev/null
        collect_sleep_rc=$?
        if [ "$collect_stopping" = 1 ]; then
            kill "$collect_sleep_pid" 2>/dev/null || :
            wait "$collect_sleep_pid" 2>/dev/null || :
            collect_sleep_pid=""
            return 0
        fi
        collect_sleep_pid=""
        [ "$collect_sleep_rc" = 0 ] && return 0
        [ "$collect_stopping" = 0 ] || return 0
        "$SLEEP_CMD" "$((sleep_target_ms / 1000 + 1))" &
        collect_sleep_pid=$!
        [ "$collect_stopping" = 0 ] || kill "$collect_sleep_pid" 2>/dev/null
        wait "$collect_sleep_pid" 2>/dev/null || :
        if [ "$collect_stopping" = 1 ]; then
            kill "$collect_sleep_pid" 2>/dev/null || :
            wait "$collect_sleep_pid" 2>/dev/null || :
        fi
        collect_sleep_pid=""
        return 0
    fi
    if [ -x "$RUNTIME_CMD" ]; then
        "$RUNTIME_CMD" sleep-ms "$sleep_target_ms" 2>/dev/null && return 0
    fi
    sleep_whole=$((sleep_target_ms / 1000))
    sleep_fraction=$((sleep_target_ms % 1000))
    if [ "$sleep_fraction" -eq 0 ]; then
        "$SLEEP_CMD" "$sleep_whole"
        return
    fi
    sleep_decimal=$(printf '%s.%03d' "$sleep_whole" "$sleep_fraction")
    "$SLEEP_CMD" "$sleep_decimal" 2>/dev/null \
        || "$SLEEP_CMD" "$((sleep_whole + 1))"
}

adaptive_interval() {
    # The configured interval is a floor. Reading a large conntrack table can
    # take a significant part of a collection round, so scale the interval to
    # keep the scan duty cycle bounded. Network outage detection remains on its
    # independent heartbeat; this interval controls only conntrack/rate
    # collection.
    awk -v base="$1" -v ms="$2" 'BEGIN {
        base += 0; ms += 0
        if (base < 1) base = 1
        if (base > 60) base = 60
        if (ms < 0) ms = 0
        want = int((ms * 7 + 999) / 1000)
        if (want <= 0) want = base
        cap = base * 6
        if (want > cap) want = cap
        if (want < base) want = base
        printf "%d", want
    }'
}

do_cleanup() {
    mkdir -p "$STATUS_DIR" || return 1
    recover_counter_baseline || return 1
    cleanup_failed=0
    rules_off_once || cleanup_failed=1
    # The tc counter objects have their own owner; it removes only what its
    # state file records, so the shaper's own ingress qdisc is never touched.
    checked_call "stats-cleanup-failed" /bin/sh "$STATS_CMD" cleanup >/dev/null || cleanup_failed=1
    checked_call "dpi-cleanup-failed" /bin/sh "$DPI_CMD" cleanup >/dev/null || cleanup_failed=1
    [ "$cleanup_failed" = "0" ] || return 1
    checked_call "counters-cleanup-failed" rm -f "$COUNT_PREV" "$COUNT_CUR" "$COUNT_DELTA" \
        "$COUNT_RESET" "$RATE_META" "$COUNT_BACKEND" "$WAN_PREV"
}

rules_off_once() {
    # After enable_rates=0, remove our accounting artifacts but keep sampling baselines.
    rules_cleanup_failed=0
    checked_call "iptables-cleanup-failed" "$IPTABLES_CMD" -S > "$STATUS_DIR/cleanup.rules" || return 1
    cleanup_jumps=$(awk '$1=="-A" && $2=="FORWARD" && $3=="-j" && $4=="DEVMON" && NF==4 {n++} END {print n+0}' "$STATUS_DIR/cleanup.rules")
    while [ "$cleanup_jumps" -gt 0 ]; do
        checked_call "iptables-cleanup-failed" "$IPTABLES_CMD" -D FORWARD -j DEVMON \
            || rules_cleanup_failed=1
        cleanup_jumps=$((cleanup_jumps - 1))
    done
    if grep -q '^\-N DEVMON$' "$STATUS_DIR/cleanup.rules"; then
        checked_call "iptables-cleanup-failed" "$IPTABLES_CMD" -F DEVMON || rules_cleanup_failed=1
        checked_call "iptables-cleanup-failed" "$IPTABLES_CMD" -X DEVMON || rules_cleanup_failed=1
    fi
    [ "$rules_cleanup_failed" = "0" ]
}

dpi_off_once() {
    [ "$dpi_cleanup_attempted" = "0" ] || return "$dpi_cleanup_rc"
    dpi_cleanup_attempted=1
    dpi_cleanup_rc=0
    [ -d "$DPI_DIR" ] || return 0
    checked_call "dpi-cleanup-failed" /bin/sh "$DPI_CMD" cleanup >/dev/null || dpi_cleanup_rc=1
    return "$dpi_cleanup_rc"
}

stats_off_once() {
    # After enable_rates=0, release the tc counters once. Cleanup is idempotent
    # and exits immediately when nothing was ever applied, so this is a no-op on
    # every round after the first.
    stats_cleanup_failed=0
    if [ -f "$STATS_DIR/applied.tsv" ] || [ -f "$STATS_DIR/qdiscs.tsv" ] \
        || [ -f "$STATS_DIR/owned.ifb" ] || [ -f "$STATS_DIR/ifb.root" ] \
        || [ -f "$STATS_DIR/ifb.parent" ] || [ -f "$STATS_DIR/wan.redirect.tsv" ]; then
        checked_call "stats-cleanup-failed" /bin/sh "$STATS_CMD" cleanup >/dev/null || stats_cleanup_failed=1
    fi
    dpi_off_once || stats_cleanup_failed=1
    [ "$stats_cleanup_failed" = "0" ]
}

log_rotate() {
    [ -f "$LOG_FILE" ] || return 0
    log_size=$(wc -c < "$LOG_FILE")
    log_size=$((log_size + 0))
    [ "$log_size" -le 65536 ] || : > "$LOG_FILE"
    return 0
}

ensure_chain() {
    # Self-healing: fw3 reloads flush FORWARD, so re-check the jump every round.
    # Restart races have been observed leaving several identical jumps behind:
    # every extra copy makes each forwarded packet traverse the chain once
    # more and multiplies the per-rule byte counters, so the count is forced
    # back to exactly one before anything else is decided.
    checked_call "iptables-unavailable" "$IPTABLES_CMD" -S FORWARD > "$STATUS_DIR/forward.dump" || return 1
    devmon_jump_copies=$(grep -c -- ' -j DEVMON$' "$STATUS_DIR/forward.dump")
    case "$devmon_jump_copies" in ''|*[!0-9]*) devmon_jump_copies=0 ;; esac
    while [ "$devmon_jump_copies" -gt 1 ]; do
        checked_call "iptables-rules-failed" "$IPTABLES_CMD" -D FORWARD -j DEVMON || return 1
        devmon_jump_copies=$((devmon_jump_copies - 1))
    done
    if [ "$devmon_jump_copies" -ge 1 ]; then
        return 0
    fi
    if ! "$IPTABLES_CMD" -L DEVMON -n >/dev/null 2>&1; then
        checked_call "iptables-unavailable" "$IPTABLES_CMD" -N DEVMON || return 1
    fi
    checked_call "iptables-unavailable" "$IPTABLES_CMD" -I FORWARD 1 -j DEVMON || return 1
    return 0
}

dump_chain() {
    # One authoritative snapshot of the accounting chain per round. Listing the
    # chain is by far the most expensive syscall path in a round, so it must
    # happen exactly once; every reader below parses this file instead of
    # shelling out to iptables again. Returns iptables' own exit status.
    checked_call "iptables-dump-failed" "$IPTABLES_CMD" -L DEVMON -v -n -x > "$CHAIN_DUMP"
}

parse_present() {
    # Which per-ip -s / -d rules already exist, read from the snapshot only.
    awk '
        $1 ~ /^[0-9]+$/ && $2 ~ /^[0-9]+$/ {
            src = $(NF-1); dst = $NF;
            if (src != "" && src != "0.0.0.0/0")      print "s", src;
            else if (dst != "" && dst != "0.0.0.0/0") print "d", dst;
        }' "$CHAIN_DUMP"
}

parse_counters() {
    # Per-ip byte counters, read from the same snapshot (no extra iptables call).
    # Duplicate rules for the same ip+direction are possible (see maintain_rules);
    # every copy is a non-terminating rule, so all copies advance by the same
    # amount and only their creation-time baselines differ. Emitting just the
    # first occurrence keeps one stable baseline per key, so a change in the
    # number of copies can no longer make a delta jump or go negative.
    awk '
        $1 ~ /^[0-9]+$/ && $2 ~ /^[0-9]+$/ {
            src = $(NF-1); dst = $NF; ip = ""; dir = "";
            if (src != "" && src != "0.0.0.0/0")      { ip = src; dir = "tx" }
            else if (dst != "" && dst != "0.0.0.0/0") { ip = dst; dir = "rx" }
            if (ip == "") next
            key = ip " " dir
            if (key in emitted) next
            emitted[key] = 1
            print ip, dir, $2
        }' "$CHAIN_DUMP"
}

build_devices() {
    activity_sources_valid=1
    if ! checked_call "leases-read-failed" awk '{
        mac=$2; ip=$3; host=$4;
        for (i=5; i<NF; i++) host=host"_"$i;
        gsub(/"/, "", host); gsub(/\\/, "", host); gsub(/ /, "_", host);
        if (host == "" || host == "*") host = "(unnamed)";
        print mac"\t"ip"\t"host;
    }' "$LEASES_FILE" > "$LEASES_TSV"; then
        activity_sources_valid=0
        : > "$LEASES_TSV"
    fi

    # Preserve neighbor state so event evidence can distinguish a stale cache
    # entry from a recently reachable address.
    if checked_call "neighbors-read-failed" "$IP_CMD" -4 neigh show > "$STATUS_DIR/neigh.raw" \
        && checked_call "neighbors-read-failed" awk '{
        ip=$1; st=$NF; mac="";
        if ($(NF-1) ~ /^[0-9a-fA-F][0-9a-fA-F:]*$/) mac=$(NF-1);
        if (st=="REACHABLE" || st=="STALE" || st=="DELAY" || st=="PROBE" || st=="PERMANENT")
            print ip"\t"mac"\t"tolower(st);
    }' "$STATUS_DIR/neigh.raw" > "$NEIGH_ONLINE"; then
        :
    else
        activity_sources_valid=0
        : > "$NEIGH_ONLINE"
    fi

    # One address dump serves both purposes. The old path invoked `ip addr`
    # once for every LAN member plus a separate all-interface call, every round.
    # Parse once and emit router-owned addresses and managed LAN prefixes.
    "$IP_CMD" -4 -o addr show 2>/dev/null > "$STATUS_DIR/ip.addr"
    : > "$ROUTER_ADDRS"
    : > "$CIDRS_TSV"
    awk -v lan="$lan_devices" -v outr="$ROUTER_ADDRS" -v outc="$CIDRS_TSV" '
        BEGIN {
            n=split(lan, f, " ")
            for (i=1; i<=n; i++)
                if (f[i] ~ /^[a-zA-Z0-9.@_-]+$/) lan_if[f[i]]=1
        }
        {
            iface=$2
            for (i=1; i<=NF; i++) {
                if ($i != "inet") continue
                split($(i+1), a, "/")
                if (a[1] == "") continue
                router[a[1]]=1
                if ((iface in lan_if) && a[2] != "") cidr[a[1]" "a[2]]=1
                break
            }
        }
        END {
            for (k in router) print k > outr
            for (k in cidr) print k > outc
        }' "$STATUS_DIR/ip.addr"
    [ -s "$CIDRS_TSV" ] || error_note "no-lan-prefix"

    # One conntrack pass aggregates: per-src total, global protocol counts and
    # global tcp states.
    checked_call "conntrack-read-failed" empty_state_file "$CONNS_NOW.tmp" || return 1
    checked_call "conntrack-read-failed" empty_state_file "$CT_GLOBAL.tmp" || return 1
    checked_call "conntrack-read-failed" empty_state_file "$CT_STATES.tmp" || return 1
    checked_call "conntrack-read-failed" awk -v outc="$CONNS_NOW.tmp" -v outg="$CT_GLOBAL.tmp" -v outs="$CT_STATES.tmp" '
        {
            # Whole-line C string scans only. Referencing ANY field ($3, $NF,
            # a field loop...) makes busybox awk split all ~16 columns of every
            # conntrack line, and that splitting - not the read, not the state
            # match - was the single dominant cost of a round (isolated bench:
            # ~1000ms of ~2000ms at ~1800 lines, growing linearly with the
            # table, i.e. worst exactly during an outage when SYN floods balloon
            # it and the load average spikes along with it). Working on $0 with
            # index() alone skips field splitting entirely. Verified on live
            # tables to produce byte-identical total/tcp/udp/other/syn counts.
            p = index($0, "src=")
            if (p == 0) next
            s = substr($0, p + 4)
            sp = index(s, " ")
            if (sp > 0) s = substr(s, 1, sp - 1)
            total++; src[s]++
            # "pre" is "ipvX N <proto> <ttl> " ahead of src=; the spaces around
            # the token keep " udp " from matching udplite and vice versa.
            pre = substr($0, 1, p - 1)
            if (index(pre, " tcp ")) {
                tcp++
                # SYN_SENT only ever appears as the state token, never inside an
                # address or port, so a whole-line search is safe and cheap.
                if (index($0, "SYN_SENT")) syn++
            } else if (index(pre, " udp ")) {
                udp++
            } else {
                oth++
            }
        }
        END {
            for (k in src) print k, src[k]+0 > outc
            printf "tcp %d\nudp %d\nother %d\ntotal %d\n", tcp+0, udp+0, oth+0, total+0 > outg
            # Only SYN_SENT is consumed downstream (status.json + evidence);
            # emitting just it keeps the reader contract and drops dead work.
            printf "SYN_SENT %d\n", syn+0 > outs
        }' "$CT_FILE" || return 1
}

merge_devices() {
    # Join leases + neigh + conns into rows: ip, mac, hostname, online, conns, known.
    # Managed space = configured LAN prefixes; router-owned addresses are never
    # device rows, and leases outside the prefixes are ignored.
    awk -v outmeta="$META_TSV" '
        function ip2num(ip, n,a,i,v) {
            n=split(ip,a,"."); v=0
            for (i=1;i<=4;i++) v=v*256+(a[i]+0)
            return v
        }
        # Integer-safe prefix mask: halve instead of 2^k (portable across awks).
        function mask_top(num, bits,   t) {
            t = num + 0
            bits = 32 - (bits + 0)
            while (bits > 0) { t = int(t / 2); bits-- }
            return t
        }
        function in_local(ip,   i) {
            for (i=1;i<=ncidr;i++) {
                if (mask_top(ip2num(ip), cidr_len[i]) == mask_top(ip2num(cidr_net[i]), cidr_len[i])) return 1
            }
            return 0
        }
        FILENAME==ARGV[1]{ split($0,f,"\t"); lease_mac[f[2]]=f[1]; host[f[2]]=f[3]; order[++n]=f[2]; next }
        FILENAME==ARGV[2]{ if ($1 != "") { neigh_mac[$1]=$2; online[$1]=1; neigh_state[$1]=$3 } next }
        FILENAME==ARGV[3]{ conn[$1]=$2; total+=$2; next }
        FILENAME==ARGV[4]{ ncidr++; cidr_net[ncidr]=$1; cidr_len[ncidr]=$2; next }
        FILENAME==ARGV[5]{ router_addr[$1]=1; next }
        FILENAME==ARGV[6]{ if ($1=="total") ct_total=$2+0; next }
        END {
            sum_shown=0
            for (i=1;i<=n;i++) {
                ip=order[i]
                if (ip=="" || ip in seen) continue
                if (ip in router_addr) continue
                if (!in_local(ip)) continue
                seen[ip]=1
                c=(ip in conn)?conn[ip]:0
                m=lease_mac[ip]; if (m==""||m=="*") m=(ip in neigh_mac && neigh_mac[ip]!="")?neigh_mac[ip]:"-"
                o=(ip in online)?1:0
                state=(ip in neigh_state)?neigh_state[ip]:"none"
                printf "%s\t%s\t%s\t%d\t%d\t1\t%s\t%d\n", ip, m, host[ip], o, c, state, (ip in conn ? 1 : 0)
                sum_shown+=c
            }
            for (k in conn) {
                if (!(k in seen) && !(k in router_addr) && in_local(k) && conn[k]>0) {
                    printf "%s\t-\t(unknown)\t0\t%d\t0\tnone\t1\n", k, conn[k]
                    seen[k]=1; sum_shown+=conn[k]
                }
            }
            printf "%d %d\n", ct_total, ct_total-sum_shown > outmeta
        }' "$LEASES_TSV" "$NEIGH_ONLINE" "$CONNS_NOW.tmp" "$CIDRS_TSV" \
            "$ROUTER_ADDRS" "$CT_GLOBAL.tmp" > "$DEV_LIST"
}

build_rule_wanted() {
    awk -F'\t' '$6=="1" && !seen[$1]++ { print $1 }' "$DEV_LIST" > "$RULE_WANTED"
    awk -F'\t' '$6=="0" && $5 > 0 { print $5"\t"$1 }' "$DEV_LIST" | sort -rn | \
        awk '{ print $2 }' >> "$RULE_WANTED"
    tmp="$RULE_WANTED.head"
    awk -v max="$max_rules" '!seen[$1]++ && n < max { print $1; n++ }' "$RULE_WANTED" > "$tmp" \
        && mv "$tmp" "$RULE_WANTED"
}

maintain_rules() {
    # Reconcile wanted-vs-present as a set difference over the chain snapshot.
    # The previous path ran `iptables -C` twice per candidate ip on every round
    # (dozens of full table dumps under the xtables lock) only to confirm rules
    # it had already installed - the dominant cost of a collection round. Diffing
    # the snapshot means iptables is invoked ONLY for real additions/removals, so
    # a steady LAN makes zero rule calls. Each wanted ip needs both an -s and a
    # -d rule; anything present but no longer wanted is removed in both
    # directions (a missing direction just fails silently, as before).
    #
    # Present rules are COUNTED, not collapsed into a set. An earlier set-based
    # reconcile could not tell one copy from four, so duplicates left behind by
    # a failed snapshot (dump_chain returning empty makes the whole chain look
    # absent, and every ip gets re-added) were invisible and never reclaimed:
    # a test environment was found carrying 200 rules where 50 were wanted. Extra
    # copies are not merely wasted memory - each one is a non-terminating rule
    # that every forwarded packet must still traverse.
    parse_present > "$RULES_NOW" || return 1
    awk '
        FILENAME==ARGV[1]{ if ($1 != "") { want[$1]=1; wl[++nw]=$1 } next }
        FILENAME==ARGV[2]{ if ($1=="s") count_s[$2]++; else if ($1=="d") count_d[$2]++; if ($2 != "") seen[$2]=1 }
        END{
            for (i=1;i<=nw;i++){ ip=wl[i]
                # Converge on exactly one rule per ip and direction.
                if (!(ip in count_s)) print "A", "-s", ip
                else for (extra=count_s[ip]; extra > 1; extra--) print "D", "-s", ip
                if (!(ip in count_d)) print "A", "-d", ip
                else for (extra=count_d[ip]; extra > 1; extra--) print "D", "-d", ip
            }
            for (ip in seen){ if (!(ip in want)){
                for (extra=count_s[ip]+0; extra > 0; extra--) print "D", "-s", ip
                for (extra=count_d[ip]+0; extra > 0; extra--) print "D", "-d", ip
            } }
        }' "$RULE_WANTED" "$RULES_NOW" > "$STATUS_DIR/rules.changes" || return 1
    rules_failed=0
    while read -r op flag ip; do
        [ -n "$ip" ] || continue
        "$IPTABLES_CMD" "-$op" DEVMON "$flag" "$ip" || rules_failed=1
    done < "$STATUS_DIR/rules.changes"
    [ "$rules_failed" = "0" ]
}

compute_rates() {
    # Deltas use the real monotonic elapsed time; counter resets are flagged,
    # not hidden. COUNT_CUR is already populated by whichever backend ran this
    # round (the netfilter chain dump, or the tc counters).
    [ -f "$COUNT_CUR" ] || { error_note "counters-read-failed"; return 1; }
    prev_mono=$(cat "$RATE_META" 2>/dev/null)
    cur_mono=$(now_mono)
    : > "$COUNT_DELTA"; : > "$COUNT_RESET"
    if [ "$prev_backend" = "$rates_backend" ] && [ -f "$COUNT_PREV" ] && [ -n "$prev_mono" ]; then
        first_sample=0
        elapsed=$(awk -v c="$cur_mono" -v p="$prev_mono" 'BEGIN{d=c-p; if(d<0)d=0; printf "%.3f", d}')
        awk -v outd="$COUNT_DELTA" -v outr="$COUNT_RESET" '
            FILENAME==ARGV[1]{ prev[$1" "$2]=$3; next }
            FILENAME==ARGV[2]{ cur[$1" "$2]=$3; next }
            END{
                for (k in cur) {
                    # A key with no previous value (a device that just received
                    # counters, or a partial read) starts a fresh baseline
                    # instead of emitting its whole absolute counter as one
                    # delta; that spike would otherwise land in the usage ledger.
                    if (!(k in prev)) { print k, 0 >> outd; continue }
                    d=cur[k]-prev[k]; r=0
                    if (d<0) { d=0; r=1 }
                    print k, d >> outd
                    if (r) print k >> outr
                }
            }' "$COUNT_PREV" "$COUNT_CUR" || { error_note "counters-delta-failed"; return 1; }
        rates_valid=1
    else
        first_sample=1
    fi
    # Keep COUNT_CUR: the JSON builder reads current totals from it after this.
    checked_call "counters-baseline-failed" copy_state_file "$COUNT_CUR" "$COUNT_PREV.tmp" || return 1
    checked_call "counters-baseline-failed" write_state_line "$RATE_META.tmp" "$cur_mono" || return 1
    checked_call "counters-baseline-failed" write_state_line "$COUNT_BACKEND.tmp" "$rates_backend" || return 1
    for baseline_file in "$COUNT_PREV" "$RATE_META" "$COUNT_BACKEND"; do
        checked_call "counters-baseline-failed" rm -f "$baseline_file.rollback" || return 1
        if [ -e "$baseline_file" ]; then
            checked_call "counters-baseline-failed" copy_state_file "$baseline_file" "$baseline_file.rollback" || return 1
        fi
    done
    baseline_committed=0
    checked_call "counters-baseline-failed" rm -f "$COUNT_FOLD.before" "$COUNT_FOLD.after" "$COUNT_FOLD.day" || return 1
    mark_counter_pending "baseline:0" || return 1
    for baseline_file in "$COUNT_PREV" "$RATE_META" "$COUNT_BACKEND"; do
        baseline_committed=$((baseline_committed + 1))
        # Record the possibly replaced file before rename. Restoring an unchanged
        # file is safe too, including when the rename itself fails.
        mark_counter_pending "baseline:$baseline_committed" || { counter_rollback_failed=1; return 1; }
        if ! checked_call "counters-baseline-failed" mv "$baseline_file.tmp" "$baseline_file"; then
            recover_counter_baseline || counter_rollback_failed=1
            return 1
        fi
    done
    # Keep rollback until stats.fold reports whether this delta was consumed.
    return 0
}

rollback_counter_baseline() {
    baseline_restore_count=0
    baseline_restore_failed=0
    for baseline_restore in "$COUNT_PREV" "$RATE_META" "$COUNT_BACKEND"; do
        [ "$baseline_restore_count" -lt "$baseline_committed" ] || break
        if [ -f "$baseline_restore.rollback" ]; then
            # Retain originals until every restore succeeds, so retry is safe
            # after an EIO on any one of the three files.
            checked_call "counters-baseline-rollback-failed" copy_state_file "$baseline_restore.rollback" "$baseline_restore.rollback.tmp" \
                && checked_call "counters-baseline-rollback-failed" mv "$baseline_restore.rollback.tmp" "$baseline_restore" \
                || baseline_restore_failed=1
        else
            checked_call "counters-baseline-rollback-failed" rm -f "$baseline_restore" \
                || baseline_restore_failed=1
        fi
        baseline_restore_count=$((baseline_restore_count + 1))
    done
    [ "$baseline_restore_failed" = 0 ]
}

finish_counter_baseline() {
    checked_call "counters-baseline-failed" rm -f "$COUNT_PENDING" || return 1
    checked_call "counters-baseline-failed" rm -f "$COUNT_PREV.rollback" "$RATE_META.rollback" "$COUNT_BACKEND.rollback" \
        "$COUNT_FOLD.before" "$COUNT_FOLD.after" "$COUNT_FOLD.day"
}

mark_counter_pending() {
    checked_call "counters-baseline-failed" write_state_line "$COUNT_PENDING.tmp" "$1" \
        && checked_call "counters-baseline-failed" mv "$COUNT_PENDING.tmp" "$COUNT_PENDING"
}

recover_counter_baseline() {
    [ -f "$COUNT_PENDING" ] || return 0
    pending_state=$(checked_call "counters-baseline-failed" cat "$COUNT_PENDING") || return 1
    case "$pending_state" in
        baseline:[0-3]|fold:3|consumed:3) baseline_committed=${pending_state##*:} ;;
        *) error_note "counters-pending-invalid"; return 1 ;;
    esac
    if [ "$pending_state" = fold:3 ] && [ -f "$COUNT_FOLD.day" ]; then
        fold_day=$(checked_call "stats-fold-result-unknown" cat "$COUNT_FOLD.day") || return 1
        live_day=$(checked_call "stats-fold-result-unknown" cat "$STATS_DIR/today.day") || return 1
        [ "$fold_day" = "$live_day" ] \
            && [ -f "$COUNT_FOLD.before" ] && [ -f "$COUNT_FOLD.after" ] \
            || { error_note "stats-fold-result-unknown"; return 1; }
        if cmp -s "$STATS_DIR/today.tsv" "$COUNT_FOLD.after"; then
            pending_state=consumed:3
        elif ! cmp -s "$STATS_DIR/today.tsv" "$COUNT_FOLD.before"; then
            error_note "stats-fold-result-unknown"
            return 1
        fi
    fi
    if [ "$pending_state" != consumed:3 ]; then
        rollback_counter_baseline || return 1
    fi
    finish_counter_baseline
}

build_devices_json() {
    # Fields: ip mac host online conns known | conns_net | rx/tx rates + totals
    delta_file="$1"; [ -f "$delta_file" ] || delta_file=/dev/null
    reset_file="$2"; [ -f "$reset_file" ] || reset_file=/dev/null
    cur_file="$3"; [ -f "$cur_file" ] || cur_file=/dev/null
    prev_file="$4"; [ -f "$prev_file" ] || prev_file=/dev/null
    rule_file="$5"; [ -f "$rule_file" ] || rule_file=/dev/null
    awk -v prev_ok="$prev_conns_valid" -v rates_valid="$rates_valid" -v elapsed="$elapsed" '
        FILENAME==ARGV[1]{ d[$1" "$2]=$3; next }
        FILENAME==ARGV[2]{ r[$1]++; next }
        FILENAME==ARGV[3]{ c[$1" "$2]=$3; next }
        FILENAME==ARGV[4]{ pv[$1]=$2; next }
        FILENAME==ARGV[5]{ split($0,f,"\t"); rows[++n]=$0; next }
        FILENAME==ARGV[6]{ total=$1; other=$2; next }
        FILENAME==ARGV[7]{ rule[$1]++; next }
        function jesc(s) {
            gsub(/\\/, "\\\\", s); gsub(/"/, "\\\"", s)
            gsub(/\r/, "", s); gsub(/\n/, "", s)
            return s
        }
        BEGIN{ out=""; first=1 }
        END{
            for (i=1;i<=n;i++) {
                split(rows[i], f, "\t")
                ip=f[1]; mac=f[2]; host=jesc(f[3]); on=f[4]; cn=f[5]+0; known=f[6]
                if (!(ip in pv) || !prev_ok) net="null"
                else { net=cn-pv[ip]; net=net+0 }
                # Rates are only claimed valid when this device actually has
                # accounting rules and a positive measurement window.
                txr=0; rxr=0; txt=0; rxt=0
                dev_valid=0
                if (rates_valid && (ip in rule) && (elapsed+0) > 0) {
                    dev_valid=1
                    txr=int((d[ip" tx"]+0)/elapsed)
                    rxr=int((d[ip" rx"]+0)/elapsed)
                    txt=c[ip" tx"]+0; rxt=c[ip" rx"]+0
                }
                dev_reset=(ip in r)?1:0
                if (!first) out=out","
                first=0
                # `known` distinguishes "has a DHCP lease" from "only seen as an
                # active address". Omitting it made every offline device look
                # unidentified in the UI, so it is part of the contract.
                # Totals use %f-style widths: this awk is 32-bit and `%d`
                # clamps at 2147483647, which silently froze the displayed
                # total of every heavy device at 2 GiB (measured an earlier fixture).
                out=out sprintf("{\"ip\":\"%s\",\"mac\":\"%s\",\"hostname\":\"%s\",\"online\":%s,\"known\":%s,\"conns\":%d,\"conns_net\":%s,\"rate_valid\":%s,\"rate_reset\":%s,\"rx_bps\":%d,\"tx_bps\":%d,\"rx_total\":%.0f,\"tx_total\":%.0f}",
                    ip, mac, host, (on=="1"?"true":"false"), (known=="1"?"true":"false"), cn, net, (dev_valid?"true":"false"), (dev_reset?"true":"false"), rxr, txr, rxt, txt)
            }
            printf "%s", out
        }' "$delta_file" "$reset_file" "$cur_file" "$prev_file" "$DEV_LIST" "$META_TSV" "$rule_file"
}

do_round() {
    round_start=$(now_mono)
    errors_count=0
    dpi_cleanup_attempted=0
    dpi_cleanup_rc=0
    counters_ready=0
    cleanup_ok=1
    counter_rollback_failed=0
    # Resolve the previous subprocess's consumption before reading or replacing
    # any counter evidence for this round.
    [ "$readonly_mode" = 1 ] || recover_counter_baseline || return 1
    load_main_config
    interval=$(clamp_int "$interval" 1 60)
    threshold=$(clamp_int "$threshold_conn" 1 100000)
    max_rules=$(clamp_int "$max_rules" 0 512)
    lan_devices=$lan_device
    wan_if_cfg=$wan_if
    stats_detail_topn=$(clamp_int "$stats_detail_topn" 1 500)
    stats_detail_flush=$(clamp_int "$stats_detail_flush_interval" 60 86400)
    stats_detail_days=$(clamp_int "$stats_detail_retention_days" 1 3650)
    stats_flush=$(clamp_int "$stats_flush_interval" 60 86400)
    usage_days=$(clamp_int "$usage_retention_days" 1 3650)
    ts=$(date +%s)
    if [ "$readonly_mode" != "1" ] && [ "$stats_protocol_enabled" != "1" ] \
        && [ -d "$DPI_DIR" ]; then
        dpi_off_once || cleanup_ok=0
    fi
    boot=$(tr -cd 'a-zA-Z0-9-' < "$BOOT_FILE" 2>/dev/null | cut -c1-64)
    [ -n "$boot" ] || boot="unknown"

    prev_boot=$(cat "$SAMPLE_BOOT" 2>/dev/null)
    if [ "$readonly_mode" != "1" ] && [ "$prev_boot" = "$boot" ] && [ -f "$CONNS_NOW" ]; then
        checked_call "sample-baseline-failed" copy_state_file "$CONNS_NOW" "$CONNS_PREV.tmp" || return 1
    else
        checked_call "sample-baseline-failed" empty_state_file "$CONNS_PREV.tmp" || return 1
    fi
    prev_conns_valid=1
    [ -s "$CONNS_PREV.tmp" ] || prev_conns_valid=0
    [ "$readonly_mode" = "1" ] && prev_conns_valid=0

    build_devices || return 1
    checked_call "devices-merge-failed" merge_devices || return 1

    rates_valid=0; first_sample=0; elapsed=0; rates_backend="none"
    if [ "$enable_rates" = "1" ]; then
        rates_enabled="true"
        if [ "$readonly_mode" = "1" ]; then
            error_note "rates-skipped-in-readonly"
        else
            build_rule_wanted
            prev_backend=$(cat "$COUNT_BACKEND" 2>/dev/null)
            rates_backend="netfilter"
            netfilter_by_design=0
            if [ "$engine" != "net" ] || [ "$stats_enable" != "1" ] \
                || [ "$stats_backend" = "disabled" ]; then
                netfilter_by_design=1
            fi
            if [ "$stats_backend" = "auto" ] && ! has_accelerated_forwarding; then
                # The ARM target disables flow offload because UA2F must see every
                # connection. On such a host the FORWARD accounting chain is
                # complete; tc WAN-ingress filters cannot match a LAN /32 before
                # DNAT and would publish a confident zero.
                netfilter_by_design=1
            fi
            # The unified engine already keeps an ifb on the WAN path, and the
            # qdisc layer sees the bulk flows netfilter cannot: prefer the tc
            # counters whenever the engine is net and this host supports them,
            # and fall back to the chain for the round when it does not.
            if [ "$engine" = "net" ] && [ "$stats_enable" = "1" ] \
                && [ "$stats_backend" != "disabled" ] \
                && [ "$netfilter_by_design" = "0" ]; then
                if DEVMON_STATS_FLUSH_INTERVAL="$stats_flush" \
                    DEVMON_STATS_RETENTION_DAYS="$usage_days" \
                    checked_call "stats-tc-unavailable" /bin/sh "$STATS_CMD" poll "$RULE_WANTED" >/dev/null; then
                    if checked_call "stats-counter-copy-failed" cp "$STATS_COUNTERS" "$COUNT_CUR.tmp" \
                        && checked_call "stats-counter-copy-failed" mv "$COUNT_CUR.tmp" "$COUNT_CUR"; then
                        rates_backend="tc"
                        counters_ready=1
                    else
                        rates_backend="none"
                        rates_enabled="false"
                    fi
                    # The chain is pure per-packet overhead once tc counts, so
                    # drop it on the transition only, never every round.
                    if [ "$rates_backend" = "tc" ] && [ "$prev_backend" != "tc" ]; then
                        rules_off_once || cleanup_ok=0
                    fi
                fi
            fi
            if [ "$rates_backend" = "netfilter" ]; then
                # A deliberate switch away from the tc backend (engine=legacy
                # or stats_enable=0, or a software-forwarding host where only
                # netfilter can see the post-DNAT LAN address) must release tc
                # counters it left behind. A transient tc poll failure above
                # deliberately keeps those objects so the next round can resume.
                if [ "$netfilter_by_design" = "1" ]; then
                    stats_off_once || cleanup_ok=0
                fi
                if ensure_chain; then
                    if dump_chain; then
                        if checked_call "iptables-rules-failed" maintain_rules \
                            && checked_call "counters-parse-failed" parse_counters > "$COUNT_CUR.tmp" \
                            && checked_call "counters-copy-failed" mv "$COUNT_CUR.tmp" "$COUNT_CUR"; then
                            counters_ready=1
                        fi
                    fi
                else
                    error_note "iptables-unavailable"
                    rates_enabled="false"
                fi
            fi
            # Absolute counters are not comparable across backends: switching
            # starts a fresh baseline instead of publishing a bogus rate.
            if [ "$counters_ready" = "1" ] && [ "$cleanup_ok" = "1" ] \
                && [ "$rates_enabled" = "true" ]; then
                if [ "$counters_ready" = "1" ] && compute_rates; then
                if [ "$rates_backend" = "tc" ] || [ "$rates_backend" = "netfilter" ]; then
                    fold_rc=1
                    # /bin/sh itself returns 2 for a missing script. That is
                    # not the stats command's consumed-but-storage-failed code.
                    if [ -f "$STATS_CMD" ] && [ -r "$STATS_CMD" ]; then
                        mark_counter_pending "fold:3" || return 1
                        fold_rc=0
                        DEVMON_STATS_FOLD_RECEIPT="$COUNT_FOLD" \
                        DEVMON_STATS_FLUSH_INTERVAL="$stats_flush" \
                        DEVMON_STATS_RETENTION_DAYS="$usage_days" \
                            checked_call "stats-storage-failed" /bin/sh "$STATS_CMD" fold "$ts" "$COUNT_DELTA" >/dev/null \
                            || fold_rc=$checked_rc
                    else
                        printf 'stats-storage-failed: fold script unavailable\n' >> "$LOG_FILE"
                        error_note "stats-storage-failed"
                    fi
                    case "$fold_rc" in
                        0|2)
                            # Successful RAM consumption survives a later flash
                            # or status failure; retry must not charge it twice.
                            mark_counter_pending "consumed:3" || return 1
                            finish_counter_baseline || return 1 ;;
                        1)
                            mark_counter_pending "baseline:3" || return 1
                            recover_counter_baseline || return 1
                            counters_ready=0; rates_valid=0 ;;
                        *)
                            # An abnormal process result does not prove which
                            # side of TODAY rename ran. Retain rollback evidence.
                            error_note "stats-fold-result-unknown"
                            return 1 ;;
                    esac
                    if [ "$counters_ready" = "1" ] && [ "$rates_backend" = "tc" ] \
                        && [ "$stats_protocol_enabled" = "1" ]; then
                        if DEVMON_STATS_TODAY="$STATS_DIR/today.tsv" \
                        DEVMON_DPI_CIDRS_FILE="$CIDRS_TSV" \
                        DEVMON_DPI_ROUTER_ADDRS="$ROUTER_ADDRS" \
                        DEVMON_DPI_TOP_N="$stats_detail_topn" \
                        DEVMON_DPI_FLUSH_INTERVAL="$stats_detail_flush" \
                        DEVMON_DPI_RETENTION_DAYS="$stats_detail_days" \
                        DEVMON_DPI_DOMAIN_HISTORY="$stats_domain_history" \
                            /bin/sh "$DPI_CMD" poll "$RULE_WANTED" >/dev/null 2>"$STATUS_DIR/dpi.stderr"; then
                            rm -f "$STATUS_DIR/dpi.stderr"
                        else
                            printf 'dpi-poll-failed\n' >> "$LOG_FILE"
                            cat "$STATUS_DIR/dpi.stderr" >> "$LOG_FILE"
                            dpi_reason=$(sed -n 's/^devmon-dpi: \([a-z-]*\)$/\1/p' "$STATUS_DIR/dpi.stderr" | tail -n1)
                            case "$dpi_reason" in
                                snapshot-failed|service-fold-failed|domain-fold-failed|fold-commit-failed|flush-failed|status-failed|day-flush-failed|detail-archive-invalid|domain-archive-invalid|unknown-live-day|bad-day)
                                    error_note "dpi-$dpi_reason" ;;
                                *) error_note "dpi-poll-failed" ;;
                            esac
                        fi
                    fi
                fi
                else
                    [ "$counter_rollback_failed" = 0 ] || return 1
                    counters_ready=0
                    rates_valid=0
                fi
            else
                rates_valid=0
            fi
        fi
    else
        rates_enabled="false"
        # Never touch firewall artifacts during a strictly read-only round.
        if [ "$readonly_mode" != "1" ]; then
            rules_off_once || cleanup_ok=0
            stats_off_once || cleanup_ok=0
        fi
    fi

    # WAN totals + rates; baseline is bound to interface identity.
    wan_if="none"
    if [ -n "$wan_if_cfg" ]; then
        case "$wan_if_cfg" in
            *[!a-zA-Z0-9.@_-]*) error_note "bad-wan-if-config" ;;
            *) wan_if="$wan_if_cfg" ;;
        esac
    else
        wan_if=$("$IP_CMD" -4 route show 2>/dev/null | awk '/^default/ { for (i=1;i<=NF;i++) if ($i=="dev") { print $(i+1); exit } }' | tr -cd 'a-zA-Z0-9.@_-')
        [ -n "$wan_if" ] || error_note "no-default-route"
    fi
    wan_rx=0; wan_tx=0; wan_valid=0; wan_reset=0; wan_first=0
    if [ "$wan_if" != "none" ]; then
        wan_read=$(awk -v i="$wan_if" '{
            line=$0; sub(/^[ \t]+/, "", line)
            n=index(line, ":"); if (n < 2) next
            if (substr(line, 1, n-1) != i) next
            split(substr(line, n+1), f, " ")
            print f[1]+0, f[9]+0
        }' "$PNETDEV_FILE" 2>/dev/null)
        if [ -n "$wan_read" ]; then
            wan_rx=${wan_read%% *}
            wan_tx=${wan_read##* }
            wan_valid=1
        else
            error_note "wan-dev-missing"
        fi
    fi
    wan_rx_bps=0; wan_tx_bps=0
    if [ "$wan_valid" = "1" ] && [ "$readonly_mode" != "1" ]; then
        wan_mono=$(now_mono)
        if [ -f "$WAN_PREV" ]; then
            read -r pif prx ptx pmono < "$WAN_PREV"
            if [ "$pif" = "$wan_if" ]; then
                pdt=$(awk -v c="$wan_mono" -v p="$pmono" 'BEGIN{d=c-p; if(d<0)d=0; printf "%.3f", d}')
                if awk -v dt="$pdt" 'BEGIN{exit !(dt > 0)}'; then
                    if [ "$wan_rx" -ge "$prx" ] && [ "$wan_tx" -ge "$ptx" ]; then
                        wan_rx_bps=$(awk -v d="$wan_rx" -v p="$prx" -v t="$pdt" 'BEGIN{printf "%d", (d-p)/t}')
                        wan_tx_bps=$(awk -v d="$wan_tx" -v p="$ptx" -v t="$pdt" 'BEGIN{printf "%d", (d-p)/t}')
                        wan_valid=2
                    else
                        wan_reset=1
                    fi
                fi
            else
                wan_reset=1
            fi
        else
            wan_first=1
        fi
        if ! checked_call "wan-baseline-failed" write_state_line "$WAN_PREV.tmp" "$wan_if $wan_rx $wan_tx $wan_mono" \
            || ! checked_call "wan-baseline-failed" mv "$WAN_PREV.tmp" "$WAN_PREV"; then
            wan_valid=0
            wan_rx_bps=0; wan_tx_bps=0
        fi
    fi

    # Fold every valid WAN rate sample into the passive hourly capacity ledger
    # (devmon-capacity.sh owns the state files and the flash budget). The
    # read-only mode never writes here: test-read must stay side-effect free.
    if [ "$wan_valid" = "2" ] && [ "$readonly_mode" != "1" ]; then
        /bin/sh "$CAPACITY_CMD" tick "$ts" \
            "$((wan_rx_bps * 8 / 1000))" "$((wan_tx_bps * 8 / 1000))" \
            >/dev/null 2>&1
    fi

    ct_cur=$(cat "$CT_COUNT_FILE" 2>/dev/null)
    ct_max=$(cat "$CT_MAX_FILE" 2>/dev/null)
    case "$ct_cur" in ''|*[!0-9]*) ct_cur=0; error_note "conntrack-count-unreadable" ;; esac
    case "$ct_max" in ''|*[!0-9]*) ct_max=0; error_note "conntrack-max-unreadable" ;; esac

    read -r ct_total other_conns < "$META_TSV" 2>/dev/null || { ct_total=0; other_conns=0; }
    tcp_conns=$(awk '$1=="tcp"{print $2+0}' "$CT_GLOBAL.tmp" 2>/dev/null)
    udp_conns=$(awk '$1=="udp"{print $2+0}' "$CT_GLOBAL.tmp" 2>/dev/null)
    [ -n "$tcp_conns" ] || tcp_conns=0
    [ -n "$udp_conns" ] || udp_conns=0
    syn_sent=$(awk '$1=="SYN_SENT"{print $2+0}' "$CT_STATES.tmp" 2>/dev/null)
    [ -n "$syn_sent" ] || syn_sent=0

    if [ "$readonly_mode" != "1" ]; then
        if [ -e "$SAMPLE_SEQ" ]; then
            seq=$(checked_call "sample-baseline-failed" cat "$SAMPLE_SEQ") \
                || { error_note "sample-baseline-failed"; return 1; }
        else
            seq=0
        fi
        case "$seq" in ''|*[!0-9]*) error_note "sample-sequence-invalid"; return 1 ;; esac
        seq=$((seq + 1))
        checked_call "sample-baseline-failed" write_state_line "$SAMPLE_SEQ.tmp" "$seq" || return 1
        checked_call "sample-baseline-failed" write_state_line "$SAMPLE_BOOT.tmp" "$boot" || return 1
    else
        seq=0
    fi

    if [ "$counters_ready" = "1" ] && [ "$cleanup_ok" = "1" ]; then
        devices_json=$(checked_call "devices-json-failed" build_devices_json "$COUNT_DELTA" "$COUNT_RESET" "$COUNT_CUR" "$CONNS_PREV.tmp" "$RULE_WANTED") \
            || { error_note "devices-json-failed"; return 1; }
    else
        devices_json=$(checked_call "devices-json-failed" build_devices_json /dev/null /dev/null /dev/null "$CONNS_PREV.tmp" "$RULE_WANTED") \
            || { error_note "devices-json-failed"; return 1; }
    fi

    errors_json=""
    err_i=1
    while [ "$err_i" -le "$errors_count" ]; do
        eval "err_v=\$error_${err_i}"
        errors_json="${errors_json}${errors_json:+,}\"${err_v}\""
        err_i=$((err_i + 1))
    done

    scan_end=$(now_mono)
    previous_round_ms=0
    previous_publish_ms=0
    if [ -r "$ROUND_METRICS" ]; then
        read -r previous_round_ms previous_publish_ms _rest \
            < "$ROUND_METRICS" 2>/dev/null || true
    fi
    case "$previous_round_ms" in ''|*[!0-9]*) previous_round_ms=0 ;; esac
    case "$previous_publish_ms" in ''|*[!0-9]*) previous_publish_ms=0 ;; esac

    scan_ms=$(awk -v a="$round_start" -v b="$scan_end" \
        'BEGIN{printf "%d", (b-a)*1000}')
    collect_ms=$scan_ms
    # A status file cannot include the cost of writing itself. Publish the
    # previous complete round/publish costs and choose this round's period from
    # the larger of the current scan and previous full round. This keeps the
    # adaptive duty-cycle honest without fabricating a self-referential value.
    schedule_cost_ms=$scan_ms
    [ "$previous_round_ms" -le "$schedule_cost_ms" ] \
        || schedule_cost_ms=$previous_round_ms
    effective_interval=$(adaptive_interval "$interval" "$schedule_cost_ms")
    checked_call "status-write-failed" stage_status || return 1

    if [ "$readonly_mode" = "1" ]; then
        checked_call "status-read-failed" cat "$JSON_TMP" || return 1
        rm -f "$JSON_TMP"
    else
        # Connection identity belongs to the published sample. Counter and WAN
        # baselines have already consumed their windows: never roll those back
        # after fold, including a fold whose RAM update preceded a flush error.
        publish_sample || return 1
        publish_activity_sample || :
    fi
    complete_end=$(now_mono)
    complete_publish_ms=$(awk -v a="$scan_end" -v b="$complete_end" \
        'BEGIN{printf "%d", (b-a)*1000}')
    complete_round_ms=$(awk -v a="$round_start" -v b="$complete_end" \
        'BEGIN{printf "%d", (b-a)*1000}')
    checked_call "metrics-write-failed" write_state_line "$ROUND_METRICS.tmp" \
        "$complete_round_ms $complete_publish_ms $scan_ms ${scan_end:-0}" \
        && checked_call "metrics-write-failed" mv "$ROUND_METRICS.tmp" "$ROUND_METRICS"
}

stage_status() {
    {
        printf '{"meta":{"ts":%d,"mono":%s,"seq":%d,"boot":"%s","interval":%d,"effective_interval":%d,"threshold_conn":%d,"rates_enabled":%s,"rates_backend":"%s","rates_valid":%d,"first_sample":%d,"collect_ms":%d,"scan_ms":%d,"publish_ms":%d,"round_ms":%d,"readonly":%s,"errors":[%s]},' \
            "$ts" "${scan_end:-0}" "$seq" "$boot" "$interval" "$effective_interval" "$threshold" "$rates_enabled" "$rates_backend" "$rates_valid" "$first_sample" "$scan_ms" "$scan_ms" "$previous_publish_ms" "$previous_round_ms" \
            "$([ "$readonly_mode" = "1" ] && echo true || echo false)" "$errors_json" || return 1
        printf '"global":{"conntrack":{"cur":%d,"max":%d,"other":%d,"tcp":%d,"udp":%d,"syn_sent":%d,"lan_total":%d},"wan":{"if":"%s","rx_bps":%d,"tx_bps":%d,"valid":%d,"reset":%d,"first":%d}},' \
            "$ct_cur" "$ct_max" "${other_conns:-0}" "$tcp_conns" "$udp_conns" "$syn_sent" "$(( ${ct_total:-0} - ${other_conns:-0} ))" \
            "$wan_if" "$wan_rx_bps" "$wan_tx_bps" "$wan_valid" "$wan_reset" "$wan_first" || return 1
        printf '"devices":[' || return 1
        printf '%s' "$devices_json" || return 1
        printf ']}\n' || return 1
    } > "$JSON_TMP"
}

publish_sample() {
    for sample_file in "$CONNS_NOW" "$CONNS_PREV" "$CT_GLOBAL" "$CT_STATES" "$SAMPLE_SEQ" "$SAMPLE_BOOT"; do
        checked_call "sample-baseline-failed" rm -f "$sample_file.rollback" || return 1
        if [ -e "$sample_file" ]; then
            checked_call "sample-baseline-failed" copy_state_file "$sample_file" "$sample_file.rollback" || return 1
        fi
    done
    sample_committed=0
    for sample_file in "$CONNS_NOW" "$CONNS_PREV" "$CT_GLOBAL" "$CT_STATES" "$SAMPLE_SEQ" "$SAMPLE_BOOT" "$STATUS_JSON"; do
        if [ "$sample_file" = "$STATUS_JSON" ]; then
            sample_reason="status-publish-failed"
        else
            sample_reason="sample-baseline-failed"
        fi
        if ! checked_call "$sample_reason" mv "$sample_file.tmp" "$sample_file"; then
            sample_restore_count=0
            for sample_restore in "$CONNS_NOW" "$CONNS_PREV" "$CT_GLOBAL" "$CT_STATES" "$SAMPLE_SEQ" "$SAMPLE_BOOT"; do
                [ "$sample_restore_count" -lt "$sample_committed" ] || break
                if [ -f "$sample_restore.rollback" ]; then
                    checked_call "sample-baseline-rollback-failed" mv "$sample_restore.rollback" "$sample_restore"
                else
                    checked_call "sample-baseline-rollback-failed" rm -f "$sample_restore"
                fi
                sample_restore_count=$((sample_restore_count + 1))
            done
            return 1
        fi
        sample_committed=$((sample_committed + 1))
    done
    for sample_file in "$CONNS_NOW" "$CONNS_PREV" "$CT_GLOBAL" "$CT_STATES" "$SAMPLE_SEQ" "$SAMPLE_BOOT"; do
        rm -f "$sample_file.rollback"
    done
}

publish_activity_sample() {
    activity_mono=$(now_mono)
    activity_row=$(awk -F '\t' -v mono="$activity_mono" -v seq="$seq" '
        {
            observed++
            if ($6 == "1") known++
            if ($4 == "1") online++
            if (($5 + 0) > 0) active++
            connections += $5 + 0
        }
        END {
            printf "%.3f\t%d\t%d\t%d\t%d\t%d\t%.0f\n",
                mono, seq, observed + 0, known + 0, online + 0,
                active + 0, connections + 0
        }
    ' "$DEV_LIST") || return 1
    [ -n "$activity_row" ] || return 1

    activity_cutoff=$(awk -v value="$activity_mono" 'BEGIN { printf "%.0f", value - 600 }')
    activity_tmp="$ACTIVITY_HISTORY.tmp.$$"
    {
        if [ -r "$ACTIVITY_HISTORY" ]; then
            awk -F '\t' -v cutoff="$activity_cutoff" '
                NF == 7 && $1 ~ /^[0-9]+([.][0-9]+)?$/ \
                    && $2 ~ /^[0-9]+$/ && $3 ~ /^[0-9]+$/ \
                    && $4 ~ /^[0-9]+$/ && $5 ~ /^[0-9]+$/ \
                    && $6 ~ /^[0-9]+$/ && $7 ~ /^[0-9]+$/ \
                    && $1 + 0 >= cutoff {
                        rows[++count] = $0
                    }
                END {
                    first = count > 599 ? count - 598 : 1
                    for (line = first; line <= count; line++) print rows[line]
                }
            ' "$ACTIVITY_HISTORY"
        fi
        printf '%s' "$activity_row"
    } > "$activity_tmp" || {
        rm -f "$activity_tmp"
        return 1
    }
    chmod 600 "$activity_tmp" 2>/dev/null || :
    mv "$activity_tmp" "$ACTIVITY_HISTORY"
    activity_bytes=$(wc -c < "$ACTIVITY_HISTORY" 2>/dev/null)
    case "$activity_bytes" in ''|*[!0-9]*) activity_bytes=0 ;; esac
    if [ "$activity_bytes" -gt 65536 ]; then
        activity_trim="$ACTIVITY_HISTORY.trim.$$"
        tail -n 600 "$ACTIVITY_HISTORY" > "$activity_trim" 2>/dev/null || {
            rm -f "$activity_trim"
            return 1
        }
        chmod 600 "$activity_trim" 2>/dev/null || :
        mv "$activity_trim" "$ACTIVITY_HISTORY" || return 1
    fi

    publish_activity_device_sample "$activity_mono" "$ts" "$seq" || return 1
    if ! publish_activity_wifi_sample "$activity_mono" "$ts"; then
        error_note "wifi-activity-write-failed" || :
    fi
}

publish_activity_device_sample() {
    activity_mono="$1"
    activity_epoch="$2"
    activity_seq="$3"
    activity_last=$(cat "$ACTIVITY_DEVICE_LAST" 2>/dev/null)
    case "$activity_last" in ''|*[!0-9.]*) activity_last=0 ;; esac
    activity_due=$(awk -v now="$activity_mono" -v last="$activity_last" \
        'BEGIN { if (now - last >= 30 || now < last) print 1; else print 0 }')
    [ "$activity_due" = "1" ] || return 0

    activity_tmp="$ACTIVITY_DEVICE_SOURCE.tmp.$$"
    activity_previous_tmp="$ACTIVITY_DEVICE_PREVIOUS.tmp.$$"
    awk -F '\t' -v mono="$activity_mono" -v ts="$activity_epoch" -v seq="$activity_seq" \
        -v sources_valid="${activity_sources_valid:-0}" '
        BEGIN { if (sources_valid != "1") dropped=1 }
        function valid_ipv4(value, parts, count, i) {
            count = split(value, parts, ".")
            if (count != 4) return 0
            for (i = 1; i <= 4; i++)
                if (parts[i] !~ /^[0-9]+$/ || length(parts[i]) > 3 || parts[i] + 0 > 255)
                    return 0
            return 1
        }
        function valid_mac(value, parts, count, i) {
            if (value == "-") return 1
            if (length(value) != 17 || split(value, parts, ":") != 6) return 0
            for (i = 1; i <= 6; i++)
                if (length(parts[i]) != 2 || parts[i] !~ /^[[:xdigit:]][[:xdigit:]]$/)
                    return 0
            return 1
        }
        {
            ip = $1
            mac = tolower($2)
            host = $3
            connections = $5
            lease = $6
            neighbor = tolower($7)
            conn_seen = $8
            if (!valid_ipv4(ip)) next
            observed++
            if (!valid_mac(mac)) mac = "-"
            gsub(/[[:space:]]/, "_", host)
            if (host == "") host = "(unnamed)"
            host = substr(host, 1, 64)
            if (lease != "0" && lease != "1") lease = "0"
            if (neighbor !~ /^(none|reachable|stale|delay|probe|permanent)$/)
                neighbor = "unknown"
            if (conn_seen != "0" && conn_seen != "1") conn_seen = "0"
            if (connections !~ /^[0-9]+$/) connections = 0
            if (connections + 0 > 1000000) connections = 1000000
            if (captured < 64) {
                rows[++captured] = sprintf("device\t1\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%d",
                    ip, mac, host, lease, neighbor, conn_seen, connections, seq)
            } else {
                dropped = 1
            }
        }
        END {
            printf "sample\t1\t%s\t%s\t%d\t%d\t%d\t%d\n",
                mono, ts, seq, observed + 0, captured + 0, dropped + 0
            for (i = 1; i <= captured; i++) print rows[i]
        }
    ' "$DEV_LIST" > "$activity_tmp" 2>/dev/null || {
        rm -f "$activity_tmp" "$activity_previous_tmp"
        return 1
    }
    [ -s "$activity_tmp" ] || { rm -f "$activity_tmp" "$activity_previous_tmp"; return 1; }
    activity_size=$(wc -c < "$activity_tmp" 2>/dev/null)
    case "$activity_size" in ''|*[!0-9]*) activity_size=0 ;; esac
    if [ "$activity_size" -gt 16384 ]; then
        rm -f "$activity_tmp" "$activity_previous_tmp"
        : > "$ACTIVITY_DEVICE_TRUNCATED"
        return 0
    fi
    chmod 600 "$activity_tmp" 2>/dev/null || :
    if [ -f "$ACTIVITY_DEVICE_SOURCE" ]; then
        cp "$ACTIVITY_DEVICE_SOURCE" "$activity_previous_tmp" || {
            rm -f "$activity_tmp" "$activity_previous_tmp"
            return 1
        }
        chmod 600 "$activity_previous_tmp" 2>/dev/null || :
        mv "$activity_previous_tmp" "$ACTIVITY_DEVICE_PREVIOUS" || {
            rm -f "$activity_tmp" "$activity_previous_tmp"
            return 1
        }
    fi
    mv "$activity_tmp" "$ACTIVITY_DEVICE_SOURCE" || {
        rm -f "$activity_tmp"
        return 1
    }
    rm -f "$ACTIVITY_DEVICE_TRUNCATED"
    printf '%s\n' "$activity_mono" > "$ACTIVITY_DEVICE_LAST.tmp.$$" || return 1
    mv "$ACTIVITY_DEVICE_LAST.tmp.$$" "$ACTIVITY_DEVICE_LAST" || return 1
}

publish_activity_wifi_sample() {
    activity_mono="$1"
    activity_epoch="$2"
    activity_last=0
    activity_wifi_previous_period=0
    activity_wifi_pending_gap=0
    if [ -f "$ACTIVITY_WIFI_LAST" ]; then
        read -r activity_last activity_wifi_previous_period < "$ACTIVITY_WIFI_LAST" || return 1
        [ -n "$activity_wifi_previous_period" ] || activity_wifi_pending_gap=1
    fi
    case "$activity_last" in ''|*[!0-9.]*) activity_last=0 ;; esac
    case "$activity_wifi_previous_period" in
        '') activity_wifi_pending_gap=1; activity_wifi_previous_period=0 ;;
        *[!0-9]*) return 1 ;;
        *) [ "$activity_wifi_previous_period" -le 360 ] || return 1 ;;
    esac
    activity_wifi_period=${effective_interval:-${interval:-3}}
    case "$activity_wifi_period" in ''|*[!0-9]*) return 1 ;; esac
    [ "$activity_wifi_period" -ge 1 ] && [ "$activity_wifi_period" -le 360 ] || return 1
    if [ "$activity_wifi_period" -le 30 ]; then
        activity_wifi_expected_period=$(((30 + activity_wifi_period - 1) / activity_wifi_period \
            * activity_wifi_period))
    else
        activity_wifi_expected_period=$activity_wifi_period
    fi
    if [ "$activity_wifi_previous_period" -gt 0 ]; then
        activity_wifi_gap_threshold=$((activity_wifi_previous_period \
            + activity_wifi_expected_period))
        activity_wifi_gap_due=$(awk -v now="$activity_mono" -v last="$activity_last" \
            -v threshold="$activity_wifi_gap_threshold" \
            'BEGIN { if (now < last || now - last >= threshold) print 1; else print 0 }')
        [ "$activity_wifi_gap_due" = "1" ] && activity_wifi_pending_gap=1
    fi
    activity_due=$(awk -v now="$activity_mono" -v last="$activity_last" \
        'BEGIN { if (now - last >= 30 || now < last) print 1; else print 0 }')
    [ "$activity_due" = "1" ] || return 0

    activity_wifi_tmp="$ACTIVITY_WIFI_HISTORY.tmp.$$"
    activity_wifi_raw="$STATUS_DIR/activity-wifi.raw.$$"
    activity_wifi_interfaces="$STATUS_DIR/activity-wifi.interfaces.$$"
    activity_wifi_dump="$STATUS_DIR/activity-wifi.dump.$$"
    activity_wifi_reason=""
    if [ ! -d "$WIRELESS_ROOT" ] || [ ! -r "$WIRELESS_ROOT" ]; then
        activity_wifi_reason="wireless-interface-list-unreadable"
    fi
    if ! : > "$activity_wifi_interfaces"; then
        rm -f "$activity_wifi_tmp" "$activity_wifi_raw" "$activity_wifi_interfaces" \
            "$activity_wifi_dump"
        return 1
    fi
    for activity_wifi_mark in "$WIRELESS_ROOT"/*/wireless "$WIRELESS_ROOT"/*/phy80211; do
        [ -e "$activity_wifi_mark" ] || continue
        activity_wifi_if=${activity_wifi_mark%/*}
        activity_wifi_if=${activity_wifi_if##*/}
        case "$activity_wifi_if" in
            ''|*[!a-zA-Z0-9.@_-]*) continue ;;
        esac
        printf '%s\n' "$activity_wifi_if" >> "$activity_wifi_interfaces"
    done
    if [ -z "$activity_wifi_reason" ] && [ ! -s "$activity_wifi_interfaces" ] \
        && command -v "$IWCONFIG_CMD" >/dev/null 2>&1; then
        activity_wifi_iwconfig_available=1
        if ! "$IWCONFIG_CMD" > "$activity_wifi_dump" 2>/dev/null; then
            activity_wifi_reason="wireless-interface-discovery-failed"
        else
            awk '
                /^[^[:space:]]/ && /(Mode:Master|SoftAP)/ && /ESSID:"[^"]+"/ {
                    if ($1 ~ /^[a-zA-Z0-9.@_-]+$/) print $1
                }' "$activity_wifi_dump" > "$activity_wifi_interfaces" || {
                    rm -f "$activity_wifi_tmp" "$activity_wifi_raw" "$activity_wifi_interfaces" \
                        "$activity_wifi_dump"
                    return 1
                }
        fi
    elif [ -z "$activity_wifi_reason" ]; then
        activity_wifi_iwconfig_available=0
    fi
    sort -u "$activity_wifi_interfaces" -o "$activity_wifi_interfaces" || {
        rm -f "$activity_wifi_tmp" "$activity_wifi_raw" "$activity_wifi_interfaces" \
            "$activity_wifi_dump"
        return 1
    }
    if [ -s "$activity_wifi_interfaces" ] && {
        ! command -v "$IW_CMD" >/dev/null 2>&1 ||
        ! command -v "$WIFI_TIMEOUT_CMD" >/dev/null 2>&1
    }; then
        activity_wifi_reason="station-reader-unavailable"
    fi
    activity_wifi_interfaces_count=$(wc -l < "$activity_wifi_interfaces") || {
        rm -f "$activity_wifi_tmp" "$activity_wifi_raw" "$activity_wifi_interfaces" \
            "$activity_wifi_dump"
        return 1
    }
    activity_wifi_ok=0
    if ! : > "$activity_wifi_raw"; then
        rm -f "$activity_wifi_tmp" "$activity_wifi_raw" "$activity_wifi_interfaces" \
            "$activity_wifi_dump"
        return 1
    fi
    if [ -z "$activity_wifi_reason" ]; then
      while IFS= read -r activity_wifi_if; do
        [ -n "$activity_wifi_if" ] || continue
        if "$WIFI_TIMEOUT_CMD" 2 "$IW_CMD" dev "$activity_wifi_if" station dump \
            > "$activity_wifi_dump" 2>/dev/null; then
            activity_wifi_rc=0
        else
            activity_wifi_rc=$?
        fi
        if [ "$activity_wifi_rc" -ne 0 ]; then
            activity_wifi_reason="station-read-failed"
            rm -f "$activity_wifi_dump"
            continue
        fi
        if ! awk -v ifname="$activity_wifi_if" '
                $1 == "Station" && $2 ~ /^[0-9a-fA-F][0-9a-fA-F]:[0-9a-fA-F][0-9a-fA-F]:[0-9a-fA-F][0-9a-fA-F]:[0-9a-fA-F][0-9a-fA-F]:[0-9a-fA-F][0-9a-fA-F]:[0-9a-fA-F][0-9a-fA-F]$/ {
                    if (mac != "") printf "station\t%s\t%s\t%d\n",
                        ifname, mac, inactive
                    mac=tolower($2); inactive=0; signal=0; next
                }
                $1 == "inactive" && $2 == "time:" && $3 ~ /^[0-9]+$/ {
                    inactive=$3; next
                }
                $1 == "signal:" && $2 ~ /^-?[0-9]+$/ {
                    signal=$2; next
                }
                END {
                    if (mac != "") printf "station\t%s\t%s\t%d\n",
                        ifname, mac, inactive
                }' "$activity_wifi_dump" >> "$activity_wifi_raw"; then
            rm -f "$activity_wifi_tmp" "$activity_wifi_raw" "$activity_wifi_interfaces" \
                "$activity_wifi_dump"
            return 1
        fi
        activity_wifi_ok=$((activity_wifi_ok + 1))
        rm -f "$activity_wifi_dump"
      done < "$activity_wifi_interfaces"
    fi
    if [ -n "$activity_wifi_reason" ] || [ "$activity_wifi_ok" -ne "$activity_wifi_interfaces_count" ]; then
        if [ -n "$activity_wifi_reason" ]; then
            mark_activity_wifi_missing || {
                rm -f "$activity_wifi_tmp" "$activity_wifi_raw" "$activity_wifi_interfaces" \
                    "$activity_wifi_dump"
                return 1
            }
            printf '%s %s\n' "$activity_mono" "$activity_wifi_expected_period" \
                > "$ACTIVITY_WIFI_LAST.tmp.$$" \
                && mv "$ACTIVITY_WIFI_LAST.tmp.$$" "$ACTIVITY_WIFI_LAST" || {
                    rm -f "$ACTIVITY_WIFI_LAST.tmp.$$" "$activity_wifi_tmp" "$activity_wifi_raw" \
                        "$activity_wifi_interfaces" "$activity_wifi_dump"
                    return 1
                }
            rm -f "$activity_wifi_tmp" "$activity_wifi_raw" "$activity_wifi_interfaces" \
                "$activity_wifi_dump"
            return 0
        fi
        mark_activity_wifi_missing || {
            rm -f "$activity_wifi_tmp" "$activity_wifi_raw" "$activity_wifi_interfaces" \
                "$activity_wifi_dump"
            return 1
        }
        printf '%s %s\n' "$activity_mono" "$activity_wifi_expected_period" \
            > "$ACTIVITY_WIFI_LAST.tmp.$$" \
            && mv "$ACTIVITY_WIFI_LAST.tmp.$$" "$ACTIVITY_WIFI_LAST" || {
                rm -f "$ACTIVITY_WIFI_LAST.tmp.$$" "$activity_wifi_tmp" "$activity_wifi_raw" \
                    "$activity_wifi_interfaces" "$activity_wifi_dump"
                return 1
            }
        rm -f "$activity_wifi_tmp" "$activity_wifi_raw" "$activity_wifi_interfaces" "$activity_wifi_dump"
        return 0
    fi
    [ ! -e "$ACTIVITY_WIFI_MISSING" ] || activity_wifi_pending_gap=1
    activity_wifi_gap_before=$activity_wifi_pending_gap
    activity_wifi_mono=$(printf '%.3f' "$activity_mono")
    activity_wifi_station_count=$(wc -l < "$activity_wifi_raw") || {
        rm -f "$activity_wifi_tmp" "$activity_wifi_raw" "$activity_wifi_interfaces" \
            "$activity_wifi_dump"
        return 1
    }
    activity_wifi_last_tmp="$ACTIVITY_WIFI_LAST.tmp.$$"
    activity_wifi_last_backup="$ACTIVITY_WIFI_LAST.rollback.$$"
    activity_wifi_backup="$ACTIVITY_WIFI_HISTORY.rollback.$$"
    activity_wifi_missing_backup="$ACTIVITY_WIFI_MISSING.rollback.$$"
    if [ -e "$ACTIVITY_WIFI_LAST" ] && [ ! -f "$ACTIVITY_WIFI_LAST" ]; then
        rm -f "$activity_wifi_tmp" "$activity_wifi_last_tmp" "$activity_wifi_raw" \
            "$activity_wifi_interfaces" "$activity_wifi_dump"
        return 1
    fi
    if [ -f "$ACTIVITY_WIFI_LAST" ]; then
        cp "$ACTIVITY_WIFI_LAST" "$activity_wifi_last_backup" || {
            rm -f "$activity_wifi_tmp" "$activity_wifi_last_tmp" "$activity_wifi_last_backup" \
                "$activity_wifi_raw" "$activity_wifi_interfaces" "$activity_wifi_dump"
            return 1
        }
        chmod 600 "$activity_wifi_last_backup" 2>/dev/null || {
            rm -f "$activity_wifi_tmp" "$activity_wifi_last_tmp" "$activity_wifi_last_backup" \
                "$activity_wifi_raw" "$activity_wifi_interfaces" "$activity_wifi_dump"
            return 1
        }
    fi
    if ! printf '%s %s\n' "$activity_mono" "$activity_wifi_expected_period" > "$activity_wifi_last_tmp"; then
        rm -f "$activity_wifi_tmp" "$activity_wifi_last_tmp" "$activity_wifi_last_backup" \
            "$activity_wifi_raw" \
            "$activity_wifi_interfaces" "$activity_wifi_dump"
        return 1
    fi
    chmod 600 "$activity_wifi_last_tmp" 2>/dev/null || {
        rm -f "$activity_wifi_tmp" "$activity_wifi_last_tmp" "$activity_wifi_last_backup" \
            "$activity_wifi_raw" \
            "$activity_wifi_interfaces" "$activity_wifi_dump"
        return 1
    }
    if [ -f "$ACTIVITY_WIFI_HISTORY" ]; then
        [ ! -d "$activity_wifi_backup" ] || {
            rm -f "$activity_wifi_tmp" "$activity_wifi_last_tmp" "$activity_wifi_raw" \
                "$activity_wifi_interfaces" "$activity_wifi_dump"
            return 1
        }
        cp "$ACTIVITY_WIFI_HISTORY" "$activity_wifi_backup" || {
            rm -f "$activity_wifi_tmp" "$activity_wifi_last_tmp" "$activity_wifi_backup" \
                "$activity_wifi_raw" "$activity_wifi_interfaces" "$activity_wifi_dump"
            return 1
        }
        chmod 600 "$activity_wifi_backup" 2>/dev/null || {
            rm -f "$activity_wifi_tmp" "$activity_wifi_last_tmp" "$activity_wifi_backup" \
                "$activity_wifi_raw" "$activity_wifi_interfaces" "$activity_wifi_dump"
            return 1
        }
    fi
    if [ -e "$ACTIVITY_WIFI_MISSING" ]; then
        [ ! -d "$activity_wifi_missing_backup" ] || {
            rm -f "$activity_wifi_tmp" "$activity_wifi_last_tmp" "$activity_wifi_backup" \
                "$activity_wifi_raw" "$activity_wifi_interfaces" "$activity_wifi_dump"
            return 1
        }
        cp "$ACTIVITY_WIFI_MISSING" "$activity_wifi_missing_backup" || {
            rm -f "$activity_wifi_tmp" "$activity_wifi_last_tmp" "$activity_wifi_backup" \
                "$activity_wifi_missing_backup" "$activity_wifi_raw" \
                "$activity_wifi_interfaces" "$activity_wifi_dump"
            return 1
        }
        chmod 600 "$activity_wifi_missing_backup" 2>/dev/null || {
            rm -f "$activity_wifi_tmp" "$activity_wifi_last_tmp" "$activity_wifi_backup" \
                "$activity_wifi_missing_backup" "$activity_wifi_raw" \
                "$activity_wifi_interfaces" "$activity_wifi_dump"
            return 1
        }
    fi
    {
        if [ -e "$ACTIVITY_WIFI_HISTORY" ] && [ ! -f "$ACTIVITY_WIFI_HISTORY" ]; then
            rm -f "$activity_wifi_tmp" "$activity_wifi_last_tmp" "$activity_wifi_backup" \
                "$activity_wifi_raw" "$activity_wifi_interfaces" "$activity_wifi_dump"
            return 1
        fi
        if [ -f "$ACTIVITY_WIFI_HISTORY" ]; then
            awk -F '\t' -v cutoff="$activity_mono" '
                {
                    keep = ($1 == "sample" && NF == 7) ||
                        ($1 == "station" && NF == 7)
                    if (keep && $2 == "1" && $3 ~ /^[0-9]+([.][0-9]+)?$/ &&
                        $3 + 0 >= cutoff - 600 && !seen[$0]++) rows[++count] = $0
                }
                END {
                    first = count > 1200 ? count - 1199 : 1
                    for (i = first; i <= count; i++) print rows[i]
                }
            ' "$ACTIVITY_WIFI_HISTORY" || {
                rm -f "$activity_wifi_tmp" "$activity_wifi_last_tmp" "$activity_wifi_backup" \
                    "$activity_wifi_raw" "$activity_wifi_interfaces" "$activity_wifi_dump"
                return 1
            }
        fi
        printf 'sample\t1\t%s\t%s\t1\t%s\t%s\n' "$activity_wifi_mono" "$activity_epoch" \
            "$activity_wifi_station_count" "$activity_wifi_gap_before" || {
                rm -f "$activity_wifi_tmp" "$activity_wifi_last_tmp" "$activity_wifi_backup" \
                    "$activity_wifi_raw" "$activity_wifi_interfaces" "$activity_wifi_dump"
                return 1
            }
        awk -F '\t' -v mono="$activity_wifi_mono" -v epoch="$activity_epoch" '
            NF == 4 && $1 == "station" &&
                $2 ~ /^[a-zA-Z0-9.@_-]+$/ &&
                $3 ~ /^[0-9a-f][0-9a-f]:[0-9a-f][0-9a-f]:[0-9a-f][0-9a-f]:[0-9a-f][0-9a-f]:[0-9a-f][0-9a-f]:[0-9a-f][0-9a-f]$/ &&
                $4 ~ /^[0-9]+$/ {
                printf "station\t1\t%s\t%s\t%s\t%s\t%s\n",
                    mono, epoch, $2, tolower($3), $4
            }' "$activity_wifi_raw" || {
                rm -f "$activity_wifi_tmp" "$activity_wifi_last_tmp" "$activity_wifi_backup" \
                    "$activity_wifi_raw" "$activity_wifi_interfaces" "$activity_wifi_dump"
                return 1
            }
    } > "$activity_wifi_tmp" || {
        rm -f "$activity_wifi_tmp" "$activity_wifi_last_tmp" "$activity_wifi_backup" \
            "$activity_wifi_raw" "$activity_wifi_interfaces" "$activity_wifi_dump"
        return 1
    }
    chmod 600 "$activity_wifi_tmp" 2>/dev/null || {
        rm -f "$activity_wifi_tmp" "$activity_wifi_last_tmp" "$activity_wifi_backup" \
            "$activity_wifi_raw" "$activity_wifi_interfaces" "$activity_wifi_dump"
        return 1
    }
    mv "$activity_wifi_tmp" "$ACTIVITY_WIFI_HISTORY" || {
        rm -f "$activity_wifi_tmp" "$activity_wifi_last_tmp" "$activity_wifi_backup" \
            "$activity_wifi_raw" "$activity_wifi_interfaces" "$activity_wifi_dump"
        return 1
    }
    if ! mv "$activity_wifi_last_tmp" "$ACTIVITY_WIFI_LAST"; then
        if [ -f "$activity_wifi_last_backup" ]; then
            mv "$activity_wifi_last_backup" "$ACTIVITY_WIFI_LAST" || :
        fi
        if [ -f "$activity_wifi_missing_backup" ]; then
            mv "$activity_wifi_missing_backup" "$ACTIVITY_WIFI_MISSING" || :
        fi
        if [ -f "$activity_wifi_backup" ]; then
            mv "$activity_wifi_backup" "$ACTIVITY_WIFI_HISTORY" || :
        else
            rm -f "$ACTIVITY_WIFI_HISTORY"
        fi
        rm -f "$activity_wifi_last_tmp" "$activity_wifi_last_backup" "$activity_wifi_backup" \
            "$activity_wifi_missing_backup" "$activity_wifi_raw" "$activity_wifi_interfaces" \
            "$activity_wifi_dump"
        return 1
    fi
    if ! rm -f "$ACTIVITY_WIFI_MISSING"; then
        rm -f "$activity_wifi_raw" "$activity_wifi_interfaces" "$activity_wifi_dump"
        if [ -f "$activity_wifi_backup" ]; then
            mv "$activity_wifi_backup" "$ACTIVITY_WIFI_HISTORY" || :
        else
            rm -f "$ACTIVITY_WIFI_HISTORY"
        fi
        if [ -f "$activity_wifi_last_backup" ]; then
            mv "$activity_wifi_last_backup" "$ACTIVITY_WIFI_LAST" || :
        else
            rm -f "$ACTIVITY_WIFI_LAST"
        fi
        if [ -f "$activity_wifi_missing_backup" ]; then
            mv "$activity_wifi_missing_backup" "$ACTIVITY_WIFI_MISSING" || :
        fi
        rm -f "$activity_wifi_last_backup" "$activity_wifi_backup" \
            "$activity_wifi_missing_backup"
        return 1
    fi
    rm -f "$activity_wifi_last_backup"
    rm -f "$activity_wifi_backup"
    rm -f "$activity_wifi_raw" "$activity_wifi_interfaces" "$activity_wifi_dump"
}

mark_activity_wifi_missing() {
    [ -f "$ACTIVITY_WIFI_MISSING" ] && return 0
    [ ! -e "$ACTIVITY_WIFI_MISSING" ] || return 1
    activity_wifi_missing_tmp="$ACTIVITY_WIFI_MISSING.tmp.$$"
    printf '1\n' > "$activity_wifi_missing_tmp" || {
        rm -f "$activity_wifi_missing_tmp"
        return 1
    }
    chmod 600 "$activity_wifi_missing_tmp" 2>/dev/null || {
        rm -f "$activity_wifi_missing_tmp"
        return 1
    }
    mv "$activity_wifi_missing_tmp" "$ACTIVITY_WIFI_MISSING" || {
        rm -f "$activity_wifi_missing_tmp"
        return 1
    }
}

with_writer_lock() {
    # Keep the lock inode outside the state directory cleaned by helpers.
    command -v flock >/dev/null 2>&1 || { echo 'devmon-collect: flock unavailable' >&2; return 1; }
    mkdir -p "$(dirname "$STATUS_DIR")" || return 1
    exec 7>"${STATUS_DIR}.writer.lock" || return 1
    lock_waited=0
    until flock -n 7; do
        [ "$lock_waited" -lt 35 ] || {
            echo 'devmon-collect: writer lock timed out' >&2
            exec 7>&-
            return 1
        }
        [ "${collect_stopping:-0}" = 0 ] || { exec 7>&-; return 1; }
        lock_waited=$((lock_waited + 1))
        sleep 1
    done
    "$@"
    writer_rc=$?
    exec 7>&-
    return "$writer_rc"
}

case "$1" in
    cleanup)
        with_writer_lock do_cleanup
        exit $?
        ;;
    test-read)
        # Strictly read-only: private state dir, no rule maintenance, no shared
        # file rotation; JSON goes to stdout and the private dir is removed.
        readonly_mode=1
        STATUS_DIR="$STATUS_DIR/testread.$$"
        STATUS_JSON="$STATUS_DIR/status.json"
        JSON_TMP="$STATUS_DIR/status.json.tmp"
        DEV_JSON="$STATUS_DIR/devices.json"
        CONNS_NOW="$STATUS_DIR/conns.now"
        CONNS_PREV="$STATUS_DIR/conns.prev"
        CONNS_EXT="$STATUS_DIR/conns.ext"
        CT_GLOBAL="$STATUS_DIR/ct.global"
        CT_STATES="$STATUS_DIR/ct.states"
        META_TSV="$STATUS_DIR/meta.tsv"
        LEASES_TSV="$STATUS_DIR/leases.tsv"
        NEIGH_ONLINE="$STATUS_DIR/neigh.online"
        CIDRS_TSV="$STATUS_DIR/cidrs.tsv"
        ROUTER_ADDRS="$STATUS_DIR/router.addrs"
        RULES_NOW="$STATUS_DIR/rules.now"
        RULE_WANTED="$STATUS_DIR/rules.wanted"
        DEV_LIST="$STATUS_DIR/devices.merged"
        COUNT_PREV="$STATUS_DIR/counters.prev"
        COUNT_CUR="$STATUS_DIR/counters.cur"
        COUNT_DELTA="$STATUS_DIR/counters.delta"
        COUNT_RESET="$STATUS_DIR/counters.reset"
        RATE_META="$STATUS_DIR/rate.meta"
        WAN_PREV="$STATUS_DIR/wan.prev"
        SAMPLE_SEQ="$STATUS_DIR/sample.seq"
        SAMPLE_BOOT="$STATUS_DIR/sample.boot"
        ROUND_METRICS="$STATUS_DIR/round.metrics"
        LOG_FILE="$STATUS_DIR/collect.log"
        mkdir -p "$STATUS_DIR" 2>/dev/null || exit 1
        do_round
        round_rc=$?
        rm -rf "$STATUS_DIR" 2>/dev/null
        exit "$round_rc"
        ;;
    once)
# Single collection round then exit (used by tests and manual debugging).
        exec 8>"${DEVMON_SERVICE_LOCK:-/var/lock/devmon-service.lock}" || exit 1
        flock -s 8 || exit 1
        mkdir -p "$STATUS_DIR" || exit 1
        with_writer_lock do_round
        exit $?
        ;;
esac

exec 8>"${DEVMON_SERVICE_LOCK:-/var/lock/devmon-service.lock}" || exit 1
flock -s 8 || exit 1
collect_stopping=0
collect_sleep_pid=""
trap 'collect_stopping=1; [ -z "$collect_sleep_pid" ] || kill "$collect_sleep_pid" 2>/dev/null' TERM INT HUP
mkdir -p "$STATUS_DIR"
rounds_done=0
while [ "$collect_stopping" = 0 ]; do
    log_rotate
    round_mono=$(now_mono)
    with_writer_lock do_round >> "$LOG_FILE" 2>&1
    [ "$collect_stopping" = 0 ] || break
    rounds_done=$((rounds_done + 1))
    # Schedule from the start of this round, not from the end of the previous
    # sleep. Processing time is part of the period. If a very slow round
    # consumed its target, skip missed windows instead of bursting through
    # catch-up rounds.
    period_s=${effective_interval:-${interval:-3}}
    set -- $(awk -v start="$round_mono" -v now="$(now_mono)" -v iv="$period_s" '
        BEGIN {
            start_ms = start * 1000
            now_ms = now * 1000
            period_ms = iv * 1000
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
    remaining_ms=${2:-0}
    sleep_for_ms "$remaining_ms"
    [ "$MAX_ROUNDS" -le 0 ] || [ "$rounds_done" -lt "$MAX_ROUNDS" ] || exit 0
done

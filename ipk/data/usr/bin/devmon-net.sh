#!/bin/sh
# luci-app-devmon unified network engine (v0.9.0): one reconcile loop owns
# total-bandwidth shaping, stateless internet blocking, hardware download
# groups, and killing the established flows of a blocked device.
#
# Why this exists: the 0.7.x/0.8.x design ran two independent engines, and the
# blocking one could only reject NEW connections. Established hardware-offloaded
# flows could keep running after a block, and per-device download caps had no
# enforcement path. This engine coordinates the kernel rules and hardware queue
# assignments needed to handle both:
#
#   * Established-flow kill. When a block becomes active, the engine first
#     installs the REJECT chain (so retries cannot re-establish) and then
#     deletes the HNAT entries of every blocked address. The next packet of
#     each dead flow falls back to netfilter and hits REJECT. A single entry
#     delete takes effect immediately and re-binds only when the flow remains
#     allowed to pass.
#
#   * Per-group download caps. The MTK QDMA block derives a hardware TX queue
#     (qid) from skb->mark & 0xF when a flow is bound. Marking the LAN-bound
#     packets with a qid and writing qdma_txq<qid>'s max rate caps every flow
#     of that device in hardware, at zero CPU cost, ~1 second to take effect.
#     A queue cap is shared by all flows of the device. Upload caps are
#     structurally impossible on
#     this hardware (upload entries carry fqos=0 and never enter the QoS
#     port), so policy.lua refuses them with upload-cap-unsupported instead of
#     pretending. This engine never assigns qid 0: unmarked traffic stays
#     unlimited on the default queue. The pool is qid 6-15 (the ten queues that
#     read back as factory zero); qid 1-5 are the PPPQ port queues, whose resv
#     field the driver's own HQoS disable path rewrites, so a cap parked there
#     could be reset behind our back.
#
#   * Total shaping, unchanged in mechanism from devmon-sqm.sh: WAN ingress is
#     redirected into one ifb whose egress carries a single HTB + fq_codel for
#     the whole downlink; the WAN egress carries the uplink shaper. This is
#     what keeps game/voice/proxy latency bounded while someone saturates the
#     link, and it is unaffected by the fact that HNAT bypasses netfilter for
#     forwarding decisions: the qdisc layer sees every byte.
#
#   * Blocking, unchanged in mechanism from devmon-policy.sh: one private
#     DEVMON_BLOCK chain hooked before the established-accept (forwarding_rule
#     on fw3, FORWARD on fw4), scoped to the WAN device so LAN traffic, DHCP,
#     DNS to the router and the admin pages keep working.
#
# Ownership and rollback: engine=net is opt-in through `devmon.main.engine`.
# The init script starts this loop only under that setting and stops the two
# legacy engines first; switching back releases every object this engine owns.
# Nothing here touches UA2F's NFQUEUE, the firewall's flow-offloading switches,
# the collector's accounting chain, or nlbwmon.
#
# Semantics that are deliberate and documented rather than surprising:
#   * Rate groups are enforced whenever engine=net, independent of the block
#     and shaping switches: engine=net is itself the opt-in for the new
#     capability, and the planner refuses upload caps with their own reason.
#   * Reassigning which rule owns a qid (the rule set changed) re-points the
#     QUEUE's rate within ~1 second for every flow bound to it, but a flow
#     already bound keeps its binding until it is re-established. Blocking
#     does not have this caveat: it kills flows explicitly.
#   * One status file is authoritative (/tmp/devmon/net/status.json). The two
#     legacy-shaped files are compatibility views written from the same
#     reconcile pass so the existing UI merge keeps working.
#
# Usage:
#   devmon-net.sh loop     reconcile loop (procd, engine=net only)
#   devmon-net.sh apply    reconcile once and exit
#   devmon-net.sh plan     print the computed plan, touch nothing
#   devmon-net.sh kick     re-kill the established flows of blocked addresses
#   devmon-net.sh setrate  safely change the already-owned live downlink class
#   devmon-net.sh stop     remove every kernel object this engine owns
#   devmon-net.sh status   print the published unified status JSON

set -u

STATE_DIR="${DEVMON_NET_DIR:-/tmp/devmon/net}"
UCI_CMD="${DEVMON_UCI_CMD:-uci}"
IP_CMD="${DEVMON_IP_CMD:-ip}"
TC_CMD="${DEVMON_TC_CMD:-tc}"
IPTABLES_CMD="${DEVMON_IPTABLES_CMD:-iptables}"
SLEEP_CMD="${DEVMON_SLEEP_CMD:-sleep}"
RUNTIME_CMD="${DEVMON_RUNTIME_CMD:-/usr/libexec/devmon/devmon-runtime}"
PROC_NET_DEV_FILE="${DEVMON_PROC_NET_DEV:-/proc/net/dev}"
MEMINFO_FILE="${DEVMON_MEMINFO:-/proc/meminfo}"
UPTIME_FILE="${DEVMON_UPTIME:-/proc/uptime}"
NOW_MONO_CMD="${DEVMON_NOW_MONO_CMD:-}"
JSON_AWK_CMD="${DEVMON_JSON_AWK_CMD:-awk}"
# Overridable so tests can point at a fixture tree; the router default is the
# vendor HNAT debugfs mount.
HNAT_DIR="${DEVMON_HNAT_DIR:-/sys/kernel/debug/hnat}"

LUA_BIN="${DEVMON_LUA_BIN:-lua}"
LUA_SCRIPT="${DEVMON_POLICY_LUA:-/usr/lib/lua/devmon/policy.lua}"
DATE_CMD="${DEVMON_DATE_CMD:-date}"
IDENTITY_SCRIPT="${DEVMON_IDENTITY_SCRIPT:-/usr/bin/devmon-identity.sh}"
# Reads of the HNAT debugfs tree go through this override because BusyBox ash
# resolves applets before PATH: a harness that shims `cat` on PATH is still
# bypassed by the busybox cat applet, which can make a workstation-only
# test pass while the target runtime reads a different file.
CAT_CMD="${DEVMON_CAT_CMD:-cat}"

STATUS_JSON="$STATE_DIR/status.json"
STATUS_TMP="$STATE_DIR/status.json.tmp"
LOG_FILE="$STATE_DIR/net.log"
WAKE_FILE="$STATE_DIR/wake"
PLAN_FILE="$STATE_DIR/plan.tsv"
PLAN_INPUT="$STATE_DIR/plan.in"
PLAN_APPLIED_FILE="$STATE_DIR/plan.applied.tsv"
APPLIED_FILE="$STATE_DIR/applied.tsv"
LOG_BOUNDED=32768

DEVICE_IDS_FILE="$STATE_DIR/device-ids.txt"
RESOLVE_FILE="$STATE_DIR/resolved.tsv"
BLOCK_TARGET_FILE="$STATE_DIR/block.target"
MARK_MODE_FILE="$STATE_DIR/mark.mode"
BLOCKED_SET_FILE="$STATE_DIR/blocked.set"
KICK_INDEX_FILE="$STATE_DIR/kick.idx"
KICK_PENDING_FILE="$STATE_DIR/kick.pending"
QOS_EXPECTED_FILE="$STATE_DIR/qos.expected"
QOS_APPLIED_FILE="$STATE_DIR/qos.applied"
SQM_STATE_FILE="$STATE_DIR/sqm.applied"
SHAPING_PENDING_FILE="$STATE_DIR/shaping.pending"
STATS_REDIRECT_FILE="${DEVMON_STATS_REDIRECT_FILE:-/tmp/devmon/stats/wan.redirect.tsv}"

# Adaptive shaper rate (v0.11.0). The decision lives in its own script so it can
# be exercised offline; this engine is the only writer. Three files, all on
# tmpfs: the decision's memory, the rate this engine last installed, and the
# two upstream signals the decision reads.
AUTORATE_SCRIPT="${DEVMON_AUTORATE_SCRIPT:-/usr/bin/devmon-autorate.sh}"
AUTORATE_STATE_FILE="$STATE_DIR/autorate.state"
AUTORATE_RATE_FILE="$STATE_DIR/autorate.rate"
RATE_LOCK_FILE="${STATE_DIR}.writer.lock"
# Persist across direct stop/apply in the same boot, outside cleaned state.
# Only a new loop lifecycle or stop advances this; manual apply and steady
# reconcile join the current lifecycle without restarting its controller.
LIFECYCLE_FILE="${STATE_DIR}.generation"
net_generation=""
FAST_RTT_SCRIPT="${DEVMON_FAST_RTT_SCRIPT:-/usr/bin/devmon-fast-rtt.sh}"
FAST_RTT_STATUS="$STATE_DIR/fast-rtt.json"
FAST_RTT_ERROR="$STATE_DIR/fast-rtt-error.tsv"
COLLECT_STATUS_JSON="${DEVMON_COLLECT_STATUS:-/tmp/devmon/status.json}"
WATCH_STATUS_JSON="${DEVMON_WATCH_STATUS:-/tmp/devmon/watch/status.json}"
# A signal older than this is not trusted: acting on a stopped collector's last
# reading would move the ceiling based on nothing.
AUTORATE_SIGNAL_MAX_AGE=120
FAST_SIGNAL_MAX_AGE=10
FAST_START_LOAD_PCT="${DEVMON_FAST_START_LOAD_PCT:-5}"
FAST_MIN_KBIT="${DEVMON_FAST_MIN_KBIT:-1000}"
FAST_HOLD_SECONDS="${DEVMON_FAST_HOLD_SECONDS:-60}"
FAST_INTERVAL_MS="${DEVMON_FAST_INTERVAL_MS:-500}"
FAST_RTT_TIMEOUT="${DEVMON_FAST_RTT_TIMEOUT:-1}"

autorate_enabled=0
autorate_min_kbit=20000
autorate_max_kbit=150000
autorate_rtt_threshold_ms=15
autorate_refractory_s=60

# Values produced by prepare_autorate() for one reconcile pass and published in
# status.json. effective_down_kbit is the rate the kernel is expected to hold:
# the static UCI value normally, or the last confirmed adaptive value when
# autorate is enabled. The static value stays untouched so switching autorate
# off is always a one-cycle return to the administrator's configured ceiling.
effective_down_kbit=0
autorate_action="disabled"
autorate_reason="disabled"
autorate_rtt_ms=0
autorate_load_pct=0
autorate_signal_ts=0
autorate_detail=""
autorate_attempted=0
autorate_file_before=0
autorate_quick_mode=0
autorate_quick_source=""
autorate_quick_probe_ms=0
autorate_quick_last_epoch=0
last_autorate_observation_id=0
quick_last_rx_bytes=""
quick_last_rx_mono=0
quick_busy_until=0
quick_last_probe_mono=0
quick_status_published=-1
quick_gate_external=0
quick_gate_previous=0
quick_external_adopted=0
quick_external_from=0
quick_external_to=0
quick_rx_kbit=0
quick_signal_ts=0
quick_signal_applied=0
quick_ok=0
quick_total=0
quick_rtt_ms=0
quick_rtt_max_ms=0
quick_detail=""
quick_fast_state="inactive"
quick_helper_unavailable=0
quick_next_retry_epoch=0
quick_last_action="disabled"
quick_memory_available_kib=0
quick_wait_target_ms=0
quick_wait_actual_ms=0
quick_wait_helper="none"
quick_cycle_start_cs=0
pub_targets=""

# The two legacy-shaped compatibility views. They exist only so the current
# UI merge (block page badges + shaping card) keeps working unchanged; the
# unified status.json above is the authoritative record.
BLOCK_VIEW_DIR="${DEVMON_BLOCK_DIR:-/tmp/devmon/block}"
POLICY_VIEW_DIR="${DEVMON_SQM_DIR:-/tmp/devmon/policy}"

BLOCK_CHAIN="DEVMON_BLOCK"
QOS_CHAIN="DEVMON_QOS"
PROBE_CHAIN="DEVMON_PROBE"
BLOCK_HOOK=""

HTB_HANDLE="1:"
DEFAULT_CLASS="1:30"
DEFAULT_MINOR="30"
LEAF_HANDLE="110:"
IFB_NAME="${DEVMON_SQM_IFB:-ifb-wan}"

apply_errors=""
apply_error_count=0
kernel_write_failed=0

# Every iptables call in this script resolves to this wrapper, so a lock held
# by another netfilter user (an fw3 reload, the collector's accounting chain
# refresh, nlbwmon) is waited out instead of aborting the call.
iptables() {
    command iptables -w 5 "$@"
}

log_line() {
    [ -d "$STATE_DIR" ] || return 0
    if [ -f "$LOG_FILE" ]; then
        log_size=$(wc -c < "$LOG_FILE" 2>/dev/null || echo 0)
        [ "$((log_size + 0))" -le "$LOG_BOUNDED" ] || : > "$LOG_FILE"
    fi
    printf '%s %s\n' "$($DATE_CMD '+%H:%M:%S' 2>/dev/null || echo '??')" "$1" >> "$LOG_FILE" 2>/dev/null
    return 0
}

note_error() {
    apply_error_count=$((apply_error_count + 1))
    [ "$apply_error_count" -le 6 ] || return 0
    if [ -z "$apply_errors" ]; then
        apply_errors="$1"
    else
        apply_errors="$apply_errors,$1"
    fi
}

# A failed kernel write additionally invalidates the caches that describe the
# kernel (block target and mark mode may no longer match what this kernel
# accepts), so the next cycle re-probes instead of retrying a dead form.
note_kernel_error() {
    kernel_write_failed=1
    rm -f "$BLOCK_TARGET_FILE" "$MARK_MODE_FILE" 2>/dev/null
    note_error "$1"
}

cfg_get() {
    value=$("$UCI_CMD" -q get "devmon.$1" 2>/dev/null)
    [ -n "$value" ] || value="$2"
    printf '%s' "$value"
}
list_configured() {
    case "$1" in
        *[![:space:]]*) return 0 ;;
        *) return 1 ;;
    esac
}

load_config() {
    engine=$(cfg_get main.engine legacy)
    block_enabled=$(cfg_get block.enabled 0)
    shaping_enabled=$(cfg_get policy.enabled 0)
    total_down_kbit=$(cfg_get policy.total_down_kbit 0)
    total_up_kbit=$(cfg_get policy.total_up_kbit 0)
    reconcile_interval=$(cfg_get block.interval 20)

    # Adaptive shaping rate. Off by default and deliberately independent of the
    # shaping switch: turning the shaper on must not also turn on a controller
    # that rewrites its rate unattended.
    autorate_enabled=$(cfg_get policy.autorate_enabled 0)
    autorate_min_kbit=$(cfg_get policy.autorate_min_kbit 20000)
    autorate_max_kbit=$(cfg_get policy.autorate_max_kbit 150000)
    autorate_rtt_threshold_ms=$(cfg_get policy.autorate_rtt_threshold_ms 15)
    autorate_refractory_s=$(cfg_get policy.autorate_refractory_s 60)
    pub_targets=$(cfg_get main.pub_target "")

    case "$total_down_kbit" in ''|*[!0-9]*) total_down_kbit=0 ;; esac
    case "$total_up_kbit" in ''|*[!0-9]*) total_up_kbit=0 ;; esac
    case "$reconcile_interval" in ''|*[!0-9]*) reconcile_interval=20 ;; esac
    [ "$reconcile_interval" -ge 5 ] || reconcile_interval=5

    case "$autorate_enabled" in 0|1) ;; *) autorate_enabled=0 ;; esac
    for autorate_var in autorate_min_kbit autorate_max_kbit \
        autorate_rtt_threshold_ms autorate_refractory_s; do
        eval "autorate_val=\${$autorate_var}"
        case "$autorate_val" in ''|*[!0-9]*) eval "$autorate_var=0" ;; esac
    done
    # A min above max would make the clamp chain nonsense (raise clamps to max,
    # lower clamps to min, and the two disagree). Refuse the pair instead of
    # picking a winner silently: the switch reports the error.
    if [ "$autorate_min_kbit" -lt 1000 ] \
        || [ "$autorate_min_kbit" -gt 1000000 ] \
        || [ "$autorate_max_kbit" -le "$autorate_min_kbit" ] \
        || [ "$autorate_max_kbit" -gt 1000000 ]; then
        autorate_min_kbit=20000
        autorate_max_kbit=150000
    fi
    [ "$autorate_rtt_threshold_ms" -ge 5 ] \
        && [ "$autorate_rtt_threshold_ms" -le 1000 ] \
        || autorate_rtt_threshold_ms=15
    [ "$autorate_refractory_s" -ge 10 ] \
        && [ "$autorate_refractory_s" -le 3600 ] \
        || autorate_refractory_s=60
    case "$FAST_START_LOAD_PCT" in ''|*[!0-9]*) FAST_START_LOAD_PCT=5 ;; esac
    [ "$FAST_START_LOAD_PCT" -ge 1 ] && [ "$FAST_START_LOAD_PCT" -le 95 ] \
        || FAST_START_LOAD_PCT=5
    case "$FAST_MIN_KBIT" in ''|*[!0-9]*) FAST_MIN_KBIT=1000 ;; esac
    [ "$FAST_MIN_KBIT" -ge 64 ] || FAST_MIN_KBIT=1000
    case "$FAST_HOLD_SECONDS" in ''|*[!0-9]*) FAST_HOLD_SECONDS=60 ;; esac
    [ "$FAST_HOLD_SECONDS" -ge 10 ] || FAST_HOLD_SECONDS=60
    case "$FAST_INTERVAL_MS" in ''|*[!0-9]*) FAST_INTERVAL_MS=500 ;; esac
    [ "$FAST_INTERVAL_MS" -ge 250 ] || FAST_INTERVAL_MS=500
    case "$FAST_RTT_TIMEOUT" in ''|*[!0-9]*) FAST_RTT_TIMEOUT=1 ;; esac
    [ "$FAST_RTT_TIMEOUT" -ge 1 ] && [ "$FAST_RTT_TIMEOUT" -le 5 ] \
        || FAST_RTT_TIMEOUT=1

    # The WAN device is read from the shaping section when set (both engines
    # historically inherited it from there) and resolved from the default
    # route otherwise; a wrong guess would scope the block to the wrong device.
    wan_device=$(cfg_get policy.wan_device "")
    if [ -z "$wan_device" ]; then
        wan_device=$("$IP_CMD" -4 route show default 2>/dev/null | awk '/dev/ { for (i=1;i<=NF;i++) if ($i=="dev") { print $(i+1); exit } }')
    fi
    case "$wan_device" in
        ''|*[!a-zA-Z0-9._-]*) wan_device="" ;;
    esac

    # Hardware queue probe. Several queue groups may exist and only one of them
    # is ours to own, so the pool is probed as a list rather than "everything
    # readable":
    #
    #   qid 0    the default queue every unmarked packet uses. Never assigned.
    #   qid 1-5  the PPPQ port queues. Their resv field is owned by the driver
    #            and its HQoS disable path can rewrite it, so a cap installed
    #            there could be reset unexpectedly.
    #   qid 6-15 the ten queues that read back as factory zero. This is the pool,
    #            in ascending order so the same rule set always lands on the
    #            same queues.
    qid_list=""
    if [ -d "$HNAT_DIR" ] && [ -r "$HNAT_DIR/qdma_txq0" ]; then
        queue_index=6
        while [ "$queue_index" -le 15 ]; do
            [ -r "$HNAT_DIR/qdma_txq$queue_index" ] && qid_list="$qid_list $queue_index"
            queue_index=$((queue_index + 1))
        done
        qid_list=$(printf '%s' "$qid_list" | awk '{ $1=$1; print }')
    fi
    qid_pool=0
    for queue_index in $qid_list; do
        qid_pool=$((qid_pool + 1))
    done
    # load_config is also called at the start of planning and after every loop
    # pass. Until prepare_autorate() has a usable live signal, the safe ceiling
    # is the administrator's static setting.
    effective_down_kbit=$total_down_kbit
    return 0
}

# ------------------------------------------------------------- autorate I/O ---

# Read a numeric field from the portion of a status document before "devices".
# collector/watch are deliberately flat JSON documents, but both repeat field
# names inside the device array. Restricting the search to the preamble avoids
# interpreting one client's rate as the WAN rate or one sample's timestamp as
# the document timestamp. awk is used instead of jq/Python because neither is
# present on the routers.
json_number_before_devices() (
    json_file=$1
    json_key=$2
    [ -r "$json_file" ] || { printf '0'; return 0; }
    "$JSON_AWK_CMD" -v needle="\"$json_key\":" '
        {
            line = $0
            cut = index(line, "\"devices\":")
            if (cut > 0) line = substr(line, 1, cut - 1)
            pos = index(line, needle)
            if (pos == 0) { print 0; exit }
            rest = substr(line, pos + length(needle))
            if (match(rest, /^-?[0-9]+/))
                print substr(rest, RSTART, RLENGTH)
            else
                print 0
        }
    ' "$json_file" 2>/dev/null
)

json_text_before_devices() (
    json_file=$1
    json_key=$2
    [ -r "$json_file" ] || { printf ''; return 0; }
    "$JSON_AWK_CMD" -v needle="\"$json_key\":\"" '
        {
            line = $0
            cut = index(line, "\"devices\":")
            if (cut > 0) line = substr(line, 1, cut - 1)
            pos = index(line, needle)
            if (pos == 0) { print ""; exit }
            rest = substr(line, pos + length(needle))
            if (match(rest, /^[A-Za-z0-9._:,-]+/))
                print substr(rest, RSTART, RLENGTH)
        }
    ' "$json_file" 2>/dev/null
)

json_array_has_before_devices() (
    json_file=$1
    wanted=$2
    [ -r "$json_file" ] || exit 1
    "$JSON_AWK_CMD" -v needle="\"$wanted\"" '
        {
            line = $0
            cut = index(line, "\"devices\":")
            if (cut > 0) line = substr(line, 1, cut - 1)
            if (index(line, needle)) found = 1
        }
        END { exit(found ? 0 : 1) }
    ' "$json_file" 2>/dev/null
)

# Fast RTT sampling is an in-process extension of the reconcile loop. It does
# not start a daemon: an idle link only gets the existing once-per-second wake,
# while sustained WAN receive traffic opens a short window of parallel probes.
# Monotonic values are centiseconds so one second is 100 and 500 ms is 50. That
# keeps arithmetic below the 32-bit limits seen on the older router for far
# longer than milliseconds would.
now_mono_centis() {
    read_mono_centis || quick_mono_now=0
    printf '%s' "$quick_mono_now"
}

# One observation id is shared by the slow reconcile and the sub-second quick
# loop. /proc/uptime is monotonic across both paths and resets with state on a
# reboot; the in-process floor also prevents two reads in one centisecond from
# being mistaken for the same sample.
next_autorate_observation_id() {
    read_mono_centis || quick_mono_now=0
    observation_now=$quick_mono_now
    case "$observation_now" in ''|*[!0-9]*) observation_now=0 ;; esac
    if [ "$last_autorate_observation_id" -le 0 ] \
        && [ -f "$AUTORATE_STATE_FILE" ]; then
        observation_saved=$(awk '$1 == "o" { print $2; exit }' \
            "$AUTORATE_STATE_FILE" 2>/dev/null)
        case "${observation_saved:-}" in
            ''|*[!0-9]*) observation_saved=0 ;;
        esac
        [ "$observation_saved" -le 0 ] \
            || last_autorate_observation_id=$observation_saved
    fi
    [ "$observation_now" -gt "$last_autorate_observation_id" ] \
        || observation_now=$((last_autorate_observation_id + 1))
    last_autorate_observation_id=$observation_now
    printf '%s' "$observation_now"
}

# These two readers deliberately run in the current shell. The inactive fast
# loop calls them once per second, so spawning awk (or any other helper) merely
# to decide that the link is idle would recreate the cost this mode avoids.
read_wan_rx_bytes() {
    [ -n "${wan_device:-}" ] && [ -r "$PROC_NET_DEV_FILE" ] || return 1
    quick_rx_now=""
    while read -r quick_dev quick_rx_value _rest; do
        [ "${quick_dev%:}" = "$wan_device" ] || continue
        quick_rx_now=$quick_rx_value
        break
    done < "$PROC_NET_DEV_FILE"
    case "${quick_rx_now:-}" in
        ''|*[!0-9]*) return 1 ;;
    esac
    return 0
}

read_mono_centis() {
    if [ -n "$NOW_MONO_CMD" ]; then
        quick_mono_now=$("$NOW_MONO_CMD" 2>/dev/null || echo 0)
    else
        quick_mono_now=""
        [ -r "$UPTIME_FILE" ] || return 1
        read -r quick_uptime _rest < "$UPTIME_FILE" 2>/dev/null || return 1
        case "${quick_uptime:-}" in
            ''|*[!0-9.]*|.*|*.*.*) return 1 ;;
        esac
        quick_uptime_whole=${quick_uptime%%.*}
        case "$quick_uptime" in
            *.*) quick_uptime_frac=${quick_uptime#*.} ;;
            *) quick_uptime_frac=00 ;;
        esac
        # Parse the first two fractional digits separately. Feeding "09"
        # directly to POSIX shell arithmetic can be interpreted as an invalid
        # octal literal on some ash builds.
        quick_frac_first=${quick_uptime_frac%"${quick_uptime_frac#?}"}
        quick_frac_rest=${quick_uptime_frac#?}
        quick_frac_second=${quick_frac_rest%"${quick_frac_rest#?}"}
        case "${quick_frac_first:-0}:${quick_frac_second:-0}" in
            [0-9]:[0-9]) ;;
            *) return 1 ;;
        esac
        quick_mono_now=$((quick_uptime_whole * 100 \
            + ${quick_frac_first:-0} * 10 + ${quick_frac_second:-0}))
    fi
    case "${quick_mono_now:-}" in
        ''|*[!0-9]*) return 1 ;;
    esac
    return 0
}

# Every kernel transaction, including stop, shares this stable inode. Children
# inherit the descriptor, so killing an apply parent cannot release its lock
# while a tc/iptables child is still writing. Close rather than unlock: an
# inherited child must keep excluding the next transaction until it exits.
rate_lock_acquire() {
    if [ "${rlock_depth:-0}" -gt 0 ]; then
        rlock_depth=$((rlock_depth + 1))
        return 0
    fi
    mkdir -p "$(dirname "$STATE_DIR")" || return 1
    exec 7>"$RATE_LOCK_FILE" || return 1
    rlock_tries=0
    while ! flock -n 7; do
        rlock_tries=$((rlock_tries + 1))
        [ "$rlock_tries" -lt 50 ] || { exec 7>&-; return 1; }
        "$SLEEP_CMD" 0.1 2>/dev/null || "$SLEEP_CMD" 1 2>/dev/null || true
    done
    rlock_depth=1
    return 0
}

rate_lock_release() {
    if [ "${rlock_depth:-0}" -gt 1 ]; then
        rlock_depth=$((rlock_depth - 1))
        return 0
    fi
    [ "${rlock_depth:-0}" -gt 0 ] || return 0
    exec 7>&-
    rlock_depth=0
    return 0
}

read_net_generation() {
    lifecycle_generation=0
    [ -e "$LIFECYCLE_FILE" ] || return 0
    if ! IFS= read -r lifecycle_generation < "$LIFECYCLE_FILE"; then
        printf 'devmon-net: lifecycle generation read failed\n' >&2
        return 1
    fi
    case "$lifecycle_generation" in
        ''|*[!0-9]*)
            printf 'devmon-net: invalid lifecycle generation\n' >&2
            return 1 ;;
    esac
}

advance_net_generation() {
    read_net_generation || return 1
    lifecycle_generation=$((lifecycle_generation + 1))
    if ! printf '%s\n' "$lifecycle_generation" > "$LIFECYCLE_FILE.$$.tmp" \
        || ! mv "$LIFECYCLE_FILE.$$.tmp" "$LIFECYCLE_FILE"; then
        printf 'devmon-net: lifecycle generation publication failed\n' >&2
        rm -f "$LIFECYCLE_FILE.$$.tmp"
        return 1
    fi
}

current_net_generation() {
    read_net_generation || return 1
    if [ -n "$net_generation" ] && [ "$lifecycle_generation" != "$net_generation" ]; then
        discard_quick_lifecycle
        return 1
    fi
    return 0
}

discard_quick_lifecycle() {
    # No publication or log write: the new lifecycle owns all visible state.
    net_stopping=1
    autorate_quick_mode=0
    quick_signal_ts=0
    quick_signal_applied=0
}

# Record an operator-confirmed rate in the in-memory controller without
# letting a stale quick sample persist its old value afterwards.
set_external_rate_state() {
    quick_external_from=$1
    quick_external_to=$2
    quick_external_adopted=1
    quick_gate_external=1
    quick_gate_current=$quick_external_to
    effective_down_kbit=$quick_external_to
    quick_signal_ts=0
    quick_signal_applied=0
    quick_last_action="hold"
    autorate_action="hold"
    autorate_reason="external-rate"
    autorate_detail="external-rate ${quick_external_from}->${quick_external_to}kbit"
    quick_detail=$autorate_detail
    quick_fast_state="external-rate"
    autorate_quick_source="external-rate"
}

adopt_external_rate_if_changed() {
    external_expected=$1
    external_saved=$(read_last_autorate_rate "$external_expected")
    case "$external_saved" in ''|*[!0-9]*) external_saved=$external_expected ;; esac
    if [ "$external_saved" -gt 0 ] && [ "$external_saved" != "$external_expected" ]; then
        set_external_rate_state "$external_expected" "$external_saved"
        return 0
    fi
    return 1
}

read_memory_available() {
    quick_memory_available_kib=0
    [ -r "$MEMINFO_FILE" ] || return 0
    while read -r mem_key mem_value _rest; do
        [ "$mem_key" = "MemAvailable:" ] || continue
        case "$mem_value" in
            ''|*[!0-9]*) ;;
            *) quick_memory_available_kib=$mem_value ;;
        esac
        break
    done < "$MEMINFO_FILE"
}

quick_poll_interval_ms() (
    quick_mem="$1"
    case "$quick_mem" in ''|*[!0-9]*) quick_mem=0 ;; esac
    # Zero means both "exhausted" and "MemAvailable unavailable". In either
    # case the fastest cadence is unsafe, so fall back to the slow interval.
    if [ "$quick_mem" -le 0 ] || [ "$quick_mem" -lt 4096 ]; then
        printf '2000'
    elif [ "$quick_mem" -gt 0 ] && [ "$quick_mem" -lt 8192 ]; then
        printf '1000'
    else
        printf '%s' "$FAST_INTERVAL_MS"
    fi
)

quick_threshold_kbit() (
    quick_cur="$1"
    quick_threshold=$((quick_cur * FAST_START_LOAD_PCT / 100))
    # Five percent of a 150M ceiling misses a real 5M download. Keep the
    # existing floor for slow links, but cap the percentage trigger at the
    # smallest sustained flow this controller is allowed to infer from.
    [ "$quick_threshold" -le 2000 ] || quick_threshold=2000
    [ "$quick_threshold" -ge "$FAST_MIN_KBIT" ] || quick_threshold=$FAST_MIN_KBIT
    printf '%s' "$quick_threshold"
)

# Returns success only when a byte delta exists. The first observation merely
# establishes a baseline; no timer, ping, or status file is created for it.
observe_wan_load() {
    quick_rx_kbit=0
    if ! read_wan_rx_bytes || ! read_mono_centis; then
        quick_last_rx_bytes=""
        quick_last_rx_mono=0
        return 2
    fi
    if [ -z "$quick_last_rx_bytes" ] || [ "$quick_last_rx_mono" -le 0 ] \
        || [ "$quick_mono_now" -le "$quick_last_rx_mono" ] \
        || [ "$quick_rx_now" -lt "$quick_last_rx_bytes" ]; then
        quick_last_rx_bytes=$quick_rx_now
        quick_last_rx_mono=$quick_mono_now
        quick_rx_kbit=0
        return 1
    fi
    quick_elapsed_cs=$((quick_mono_now - quick_last_rx_mono))
    quick_delta_bytes=$((quick_rx_now - quick_last_rx_bytes))
    quick_last_rx_bytes=$quick_rx_now
    quick_last_rx_mono=$quick_mono_now
    [ "$quick_elapsed_cs" -gt 0 ] || return 1
    # bytes / (elapsed_cs * 0.01 s) * 8 bit / 1000 == delta*8/(elapsed_cs*10)
    quick_rx_kbit=$((quick_delta_bytes * 8 / quick_elapsed_cs / 10))
    return 0
}

# Cheap prerequisites are checked before /proc/net/dev is sampled. In
# particular, an installation with autorate or shaping disabled should not pay
# even the single file read on every loop wake.
quick_static_gate() {
    quick_gate_reason="ok"
    quick_gate_current=0
    list_configured "${pub_targets:-}" || {
        quick_gate_reason="no-public-target"
        return 1
    }
    if [ "$autorate_enabled" != "1" ] || [ "$shaping_enabled" != "1" ]; then
        quick_gate_reason="disabled"
        return 1
    fi
    if [ "$quick_helper_unavailable" = "1" ]; then
        quick_gate_reason="helper-unavailable"
        return 1
    fi
    if [ ! -r "$FAST_RTT_SCRIPT" ]; then
        quick_helper_unavailable=1
        quick_gate_reason="helper-missing"
        return 1
    fi
    [ -n "${wan_device:-}" ] || { quick_gate_reason="no-wan"; return 1; }
    # The current reconcile already resolved the live rate before entering its
    # wait loop. Reusing that value avoids another subshell and file read on
    # every one-second idle wake.
    quick_gate_current=${effective_down_kbit:-0}
    case "$quick_gate_current" in ''|*[!0-9]*) quick_gate_current=0 ;; esac
    quick_gate_previous=$quick_gate_current
    # A manual `devmon-net.sh setrate` runs in a separate process and can land
    # between two quick ticks. Only an active quick window needs the extra read:
    # adopt the externally confirmed rate before deciding, otherwise a stale
    # in-memory value would be written back through record_autorate_success and
    # the next slow reconcile would revert the operator's change.
    quick_gate_external=0
    if [ "$autorate_quick_mode" = "1" ] && [ "$quick_gate_current" -gt 0 ]; then
        quick_saved_rate=$(read_last_autorate_rate "$quick_gate_current")
        case "$quick_saved_rate" in
            ''|*[!0-9]*) quick_saved_rate=$quick_gate_current ;;
        esac
        if [ "$quick_saved_rate" -gt 0 ] \
            && [ "$quick_saved_rate" != "$quick_gate_current" ]; then
            set_external_rate_state "$quick_gate_current" "$quick_saved_rate"
        fi
    fi
    [ "$quick_gate_current" -gt 0 ] || { quick_gate_reason="no-live-rate"; return 1; }
    return 0
}

# The complete gate is deliberately stricter than the slow controller. A quick
# sample can never bypass the outage state machine, a disabled shaper, or a
# static zero ceiling, and it never runs without a real collector/watch signal.
quick_gate() {
    quick_static_gate || return 1
    quick_gate_now=$($DATE_CMD '+%s' 2>/dev/null || echo 0)
    case "$quick_gate_now" in ''|*[!0-9]*) quick_gate_now=0 ;; esac
    if [ "$quick_gate_now" -gt 0 ] && [ "$quick_next_retry_epoch" -gt "$quick_gate_now" ]; then
        quick_gate_reason="retry-wait"
        return 1
    fi
    # Read the same atomic watcher snapshot once rather than spawning five awk
    # processes per quick tick. Keep the existing tag priority and ignore the
    # device array, whose nested fields must not become whole-router signals.
    quick_gate_snapshot=$("$JSON_AWK_CMD" '
        {
            line = $0
            cut = index(line, "\"devices\":")
            if (cut > 0) line = substr(line, 1, cut - 1)
            ts = 0; state = "-"; bad = "-"
            pos = index(line, "\"ts\":")
            if (pos > 0) {
                rest = substr(line, pos + 5)
                if (match(rest, /^-?[0-9]+/)) ts = substr(rest, RSTART, RLENGTH)
            }
            pos = index(line, "\"state\":\"")
            if (pos > 0) {
                rest = substr(line, pos + 9)
                if (match(rest, /^[A-Za-z0-9._:,-]+/)) state = substr(rest, RSTART, RLENGTH)
            }
            if (index(line, "\"sampling-gap\"")) bad = "sampling-gap"
            else if (index(line, "\"clock-jump\"")) bad = "clock-jump"
            else if (index(line, "\"memory-pressure\"")) bad = "memory-pressure"
            print ts, state, bad
            exit
        }
    ' "$WATCH_STATUS_JSON" 2>/dev/null)
    # shellcheck disable=SC2086  # only numeric/whitelisted fields from awk
    set -- $quick_gate_snapshot
    quick_gate_watch_ts=${1:-0}
    quick_gate_watch_state=${2:--}
    quick_gate_bad=${3:--}
    case "$quick_gate_watch_ts" in ''|*[!0-9]*) quick_gate_watch_ts=0 ;; esac
    if [ "$quick_gate_watch_ts" -le 0 ] || [ "$quick_gate_now" -le 0 ] \
        || [ "$quick_gate_watch_ts" -gt $((quick_gate_now + 5)) ] \
        || [ $((quick_gate_now - quick_gate_watch_ts)) -gt "$FAST_SIGNAL_MAX_AGE" ]; then
        quick_gate_reason="watch-stale"
        return 1
    fi
    if [ "$quick_gate_watch_state" != "normal" ]; then
        quick_gate_reason="watch-not-normal"
        return 1
    fi
    if [ "$quick_gate_bad" != "-" ]; then
        quick_gate_reason="watch-$quick_gate_bad"
        return 1
    fi
    return 0
}

write_fast_rtt_status() {
    fast_state=$1
    fast_interval=$2
    fast_ts=$($DATE_CMD '+%s' 2>/dev/null || echo 0)
    case "$fast_ts" in ''|*[!0-9]*) fast_ts=0 ;; esac
    fast_source="idle"
    [ "$autorate_quick_mode" = "1" ] && fast_source="wan-load"
    json_escape_field "${quick_detail:-}"
    fast_detail_json=$json_escaped
    json_escape_field "$fast_state"
    fast_state_json=$json_escaped
    mkdir -p "$STATE_DIR" 2>/dev/null
    {
        printf '{"ts":%s,"state":"%s","active":%s,"source":"%s"' \
            "$fast_ts" "$fast_state_json" \
            "$autorate_quick_mode" "$fast_source"
        printf ',"ok":%s,"total":%s,"rtt_ms":%s,"rtt_max_ms":%s' \
            "${quick_ok:-0}" "${quick_total:-0}" "${quick_rtt_ms:-0}" "${quick_rtt_max_ms:-0}"
        printf ',"rx_kbit":%s,"probe_ms":%s,"interval_ms":%s' \
            "${quick_rx_kbit:-0}" "${autorate_quick_probe_ms:-0}" "$fast_interval"
        printf ',"memory_available_kib":%s,"busy_until":%s,"detail":"%s","helper_rc":%s,"helper_error":"%s"}\n' \
            "${quick_memory_available_kib:-0}" "${quick_busy_until:-0}" "$fast_detail_json" \
            "${quick_probe_rc:-0}" "${quick_helper_error:-none}"
    } > "$FAST_RTT_STATUS.tmp" 2>/dev/null
    mv "$FAST_RTT_STATUS.tmp" "$FAST_RTT_STATUS" 2>/dev/null
}

quick_enter() {
    autorate_quick_mode=1
    autorate_quick_source="wan-load"
    autorate_quick_last_epoch=$($DATE_CMD '+%s' 2>/dev/null || echo 0)
    quick_last_probe_mono=0
    log_line "fast-rtt window opened rx=${quick_rx_kbit}kbit"
}

quick_exit() {
    quick_exit_reason=${1:-idle}
    if ! rate_lock_acquire; then
        autorate_reason="rate-lock-timeout"
        quick_fast_state="rate-lock-timeout"
        return 1
    fi
    quick_exit_was_active=$autorate_quick_mode
    autorate_quick_mode=0
    autorate_quick_source="$quick_exit_reason"
    quick_fast_state="$quick_exit_reason"
    read_memory_available
    write_fast_rtt_status "$quick_exit_reason" "$(quick_poll_interval_ms "$quick_memory_available_kib")"
    if [ "$quick_exit_was_active" = "1" ]; then
        log_line "fast-rtt window closed: $quick_exit_reason"
        [ "$quick_exit_reason" != "helper-error" ] || \
            log_line "fast-rtt helper rc=${quick_probe_rc:-0} reason=${quick_helper_error:-unknown}"
    fi
    publish_status "active"
    quick_exit_rc=$?
    rate_lock_release
    return "$quick_exit_rc"
}

quick_probe() {
    quick_probe_begin=$(now_mono_centis)
    quick_helper_error=none
    quick_ok=0
    quick_total=0
    quick_rtt_ms=0
    quick_rtt_max_ms=0
    quick_detail=""
    quick_fast_state="helper-invalid"
    quick_probe_line=$(sh "$FAST_RTT_SCRIPT" sample "$pub_targets" "$FAST_RTT_TIMEOUT" 2>&1)
    quick_probe_rc=$?
    quick_probe_end=$(now_mono_centis)
    case "$quick_probe_begin:$quick_probe_end" in
        *[!0-9:]*|:*) autorate_quick_probe_ms=0 ;;
        *)
            [ "$quick_probe_end" -ge "$quick_probe_begin" ] || quick_probe_end=$quick_probe_begin
            autorate_quick_probe_ms=$(((quick_probe_end - quick_probe_begin) * 10))
            ;;
    esac
    if [ "$quick_probe_rc" -ne 0 ]; then
        quick_helper_error=${quick_probe_line#devmon-rtt-error:}
        case "$quick_helper_error" in
            unavailable|socket|nonce|nonce-length|id|clock|clock-jump|poll-limit|poll|recv|packet-limit|rtt|uptime|internal) ;;
            *) quick_helper_error=unknown ;;
        esac
        quick_ok=0
        quick_total=0
        quick_rtt_ms=0
        quick_rtt_max_ms=0
        quick_detail=""
        quick_fast_state="helper-error"
        return 1
    fi
    # shellcheck disable=SC2086  # fixed five-field helper contract, no spaces
    set -- $quick_probe_line
    [ "$#" -eq 5 ] || {
        quick_ok=0
        quick_total=0
        quick_rtt_ms=0
        quick_rtt_max_ms=0
        quick_detail=""
        quick_fast_state="helper-invalid"
        return 1
    }
    case "$1:$2:$3:$4" in *[!0-9:]*) return 1 ;; esac
    quick_ok=$1
    quick_total=$2
    quick_rtt_ms=$3
    quick_rtt_max_ms=$4
    quick_detail=$5
    [ "$quick_ok" -gt 0 ] || {
        quick_fast_state="no-targets"
        return 1
    }
    quick_fast_state="normal"
    return 0
}

record_quick_probe_error() {
    # Called only after the returned probe still belongs to this lifecycle.
    # Keep one bounded row on tmpfs for the next event, including after recovery.
    quick_error_ts=$($DATE_CMD '+%s' 2>/dev/null || echo 0)
    case "$quick_error_ts" in ''|*[!0-9]*) quick_error_ts=0 ;; esac
    printf '%s\t%s\t%s\n' "$quick_error_ts" "$quick_probe_rc" "$quick_helper_error" \
        > "$FAST_RTT_ERROR.$$.tmp" 2>/dev/null \
        && mv "$FAST_RTT_ERROR.$$.tmp" "$FAST_RTT_ERROR" 2>/dev/null
}

restore_quick_autorate_state() (
    saved_state=$1
    if [ -n "$saved_state" ]; then
        printf '%s\n' "$saved_state" > "$AUTORATE_STATE_FILE" 2>/dev/null
    else
        rm -f "$AUTORATE_STATE_FILE" 2>/dev/null
    fi
)

quick_decide_locked() {
    quick_old_rate=$1
    quick_now_epoch=$($DATE_CMD '+%s' 2>/dev/null || echo 0)
    case "$quick_now_epoch" in ''|*[!0-9]*) quick_now_epoch=0 ;; esac
    quick_load_pct=$((quick_rx_kbit * 100 / quick_old_rate))
    quick_detail_decision=$quick_detail
    next_autorate_observation_id >/dev/null
    quick_observation_id=$last_autorate_observation_id
    quick_state_before=""
    [ -f "$AUTORATE_STATE_FILE" ] \
        && quick_state_before=$(cat "$AUTORATE_STATE_FILE" 2>/dev/null)

    quick_decision=$(sh "$AUTORATE_SCRIPT" decide "$quick_now_epoch" "$quick_old_rate" \
        "$autorate_min_kbit" "$autorate_max_kbit" "$quick_load_pct" "$quick_rtt_ms" \
        "$autorate_rtt_threshold_ms" "$autorate_refractory_s" "$quick_detail_decision" \
        "$quick_observation_id" "$quick_rx_kbit" 2>/dev/null) \
        || {
        restore_quick_autorate_state "$quick_state_before"
        autorate_reason="quick-decision-failed"
        quick_fast_state="decision-failed"
        return 1
    }
    # shellcheck disable=SC2086  # fixed two-field decision contract
    set -- $quick_decision
    [ "$#" -eq 2 ] || {
        restore_quick_autorate_state "$quick_state_before"
        autorate_reason="quick-decision-invalid"
        quick_fast_state="decision-invalid"
        return 1
    }
    quick_next_rate=$1
    quick_action=$2
    case "$quick_next_rate" in ''|*[!0-9]*) quick_next_rate=0 ;; esac
    case "$quick_action" in init|hold|raise|lower) ;; *)
        restore_quick_autorate_state "$quick_state_before"
        autorate_reason="quick-decision-invalid"
        quick_fast_state="decision-invalid"
        return 1
        ;;
    esac
    [ "$quick_next_rate" -ge "$autorate_min_kbit" ] || quick_next_rate=$autorate_min_kbit
    [ "$quick_next_rate" -le "$autorate_max_kbit" ] || quick_next_rate=$autorate_max_kbit
    if [ "$quick_action" = "hold" ] || [ "$quick_action" = "init" ]; then
        [ "$quick_next_rate" = "$quick_old_rate" ] || {
            restore_quick_autorate_state "$quick_state_before"
            autorate_reason="quick-decision-inconsistent"
            quick_fast_state="decision-invalid"
            return 1
        }
    fi
    quick_delta=$((quick_next_rate - quick_old_rate))
    [ "$quick_delta" -ge 0 ] || quick_delta=$((-quick_delta))
    if [ "$quick_next_rate" -ne "$quick_old_rate" ] \
        && [ "$quick_delta" -gt $((quick_old_rate / 2)) ]; then
        restore_quick_autorate_state "$quick_state_before"
        autorate_reason="quick-step-too-large"
        quick_fast_state="decision-invalid"
        return 1
    fi

    if [ "$quick_next_rate" -ne "$quick_old_rate" ]; then
        if ! set_live_down_rate "$quick_old_rate" "$quick_next_rate"; then
            restore_quick_autorate_state "$quick_state_before"
            effective_down_kbit=$quick_old_rate
            autorate_action="hold"
            autorate_rtt_ms=$quick_rtt_ms
            autorate_load_pct=$quick_load_pct
            autorate_detail=$quick_detail
            autorate_signal_ts=$quick_now_epoch
            autorate_reason="quick-rate-write-failed"
            quick_fast_state="write-failed"
            : > "$WAKE_FILE" 2>/dev/null
            return 1
        fi
    else
        effective_down_kbit=$quick_old_rate
    fi

    autorate_action=$quick_action
    autorate_rtt_ms=$quick_rtt_ms
    autorate_load_pct=$quick_load_pct
    autorate_detail=$quick_detail
    autorate_signal_ts=$quick_now_epoch
    autorate_reason="ok"
    autorate_quick_last_epoch=$quick_now_epoch
    quick_signal_ts=$quick_now_epoch
    # The quick loop has just completed a decision and, when necessary, changed
    # the live class. Persist it through the normal success path and mark this
    # sample as consumed so the next reconcile cannot feed the identical sample
    # into devmon-autorate.sh a second time (which would count strikes twice).
    autorate_attempted=1
    quick_signal_applied=1
    # A direct writer outside setrate could still replace the file. Re-check
    # under the same lock before publishing the stale sample as authoritative.
    adopt_external_rate_if_changed "$quick_old_rate" && return 0
    if ! record_autorate_success; then
        if [ "$quick_next_rate" != "$quick_old_rate" ]; then
            rollback_live_down_rate "$quick_old_rate" || :
        fi
        restore_quick_autorate_state "$quick_state_before" \
            || note_kernel_error "autorate-state-rollback"
        autorate_action="hold"
        autorate_reason="quick-rate-state-failed"
        quick_fast_state="state-failed"
        quick_signal_applied=0
        return 1
    fi
    return 0
}

quick_decide() {
    quick_decide_old_rate=$1
    quick_external_adopted=0
    if ! rate_lock_acquire; then
        autorate_reason="rate-lock-timeout"
        quick_fast_state="rate-lock-timeout"
        return 1
    fi
    if adopt_external_rate_if_changed "$quick_decide_old_rate"; then
        rate_lock_release
        return 0
    fi
    quick_decide_locked "$quick_decide_old_rate"
    quick_decide_rc=$?
    rate_lock_release
    return "$quick_decide_rc"
}

publish_external_rate_notice() {
    if ! rate_lock_acquire; then
        autorate_reason="rate-lock-timeout"
        quick_fast_state="rate-lock-timeout"
        return 1
    fi
    external_notice_now=$($DATE_CMD '+%s' 2>/dev/null || echo 0)
    case "$external_notice_now" in ''|*[!0-9]*) external_notice_now=0 ;; esac
    read_memory_available
    quick_fast_state="external-rate"
    write_fast_rtt_status "$quick_fast_state" "$(quick_poll_interval_ms "$quick_memory_available_kib")"
    publish_status "active"
    quick_notice_rc=$?
    quick_status_published=$external_notice_now
    rate_lock_release
    return "$quick_notice_rc"
}

interrupt_quick_observation() {
    rate_lock_acquire || { autorate_reason="rate-lock-timeout"; return 1; }
    next_autorate_observation_id >/dev/null
    # Explicit failed detail clears its targets. A missing helper detail still
    # records an empty observation, clearing every old vote and flow duration.
    sh "$AUTORATE_SCRIPT" decide "$quick_tick_now" "$quick_gate_current" \
        "$autorate_min_kbit" "$autorate_max_kbit" 0 0 \
        "$autorate_rtt_threshold_ms" "$autorate_refractory_s" \
        "${quick_detail:--}" "$last_autorate_observation_id" 0 >/dev/null
    interrupt_rc=$?
    rate_lock_release
    quick_signal_ts=0
    quick_signal_applied=0
    [ "$interrupt_rc" -eq 0 ] || { autorate_reason="quick-decision-failed"; return 1; }
    return 0
}

quick_tick() {
    quick_tick_observe=${1:-1}
    if ! rate_lock_acquire; then
        autorate_reason="rate-lock-timeout"
        quick_fast_state="rate-lock-timeout"
        return 1
    fi
    if ! current_net_generation; then
        rate_lock_release
        return 1
    fi
    quick_probe_generation=$lifecycle_generation
    if ! quick_gate; then
        [ "$autorate_quick_mode" = "1" ] && quick_exit "$quick_gate_reason"
        rate_lock_release
        return 1
    fi
    if [ "$quick_gate_external" = "1" ]; then
        publish_external_rate_notice
        rate_lock_release
        return 0
    fi
    if [ "$quick_tick_observe" = "1" ]; then
        observe_wan_load
        if [ "$?" -eq 2 ]; then
            quick_exit "wan-sample-unavailable"
            rate_lock_release
            return 1
        fi
    fi
    quick_tick_now=$($DATE_CMD '+%s' 2>/dev/null || echo 0)
    case "$quick_tick_now" in ''|*[!0-9]*) quick_tick_now=0 ;; esac
    quick_tick_threshold=$(quick_threshold_kbit "$quick_gate_current")
    if [ "$quick_rx_kbit" -ge "$quick_tick_threshold" ]; then
        quick_busy_until=$((quick_tick_now + FAST_HOLD_SECONDS))
    fi
    if [ "$quick_tick_now" -ge "$quick_busy_until" ]; then
        quick_exit "idle"
        rate_lock_release
        return 1
    fi
    quick_last_epoch=$quick_tick_now
    # Do not hold the writer while waiting for RTT. A manual setrate can win
    # here, but stop/restart invalidates the sample before ANY subsequent write.
    rate_lock_release
    quick_probe
    quick_tick_probe_rc=$?
    if ! rate_lock_acquire; then
        autorate_reason="rate-lock-timeout"
        quick_fast_state="rate-lock-timeout"
        return 1
    fi
    if ! current_net_generation; then
        rate_lock_release
        return 1
    fi
    if [ "$lifecycle_generation" != "$quick_probe_generation" ]; then
        discard_quick_lifecycle
        rate_lock_release
        return 1
    fi
    if [ "$quick_tick_probe_rc" -ne 0 ]; then
        [ "$quick_fast_state" != "helper-error" ] || record_quick_probe_error
        interrupt_quick_observation || note_error "$autorate_reason"
        if [ "$quick_fast_state" = "no-targets" ] \
            || [ "$quick_fast_state" = "helper-error" ] \
            || [ "$quick_fast_state" = "helper-invalid" ]; then
            quick_next_retry_epoch=$((quick_tick_now + 10))
            quick_exit "$quick_fast_state"
        else
            write_fast_rtt_status "$quick_fast_state" "$(quick_poll_interval_ms "$quick_memory_available_kib")"
        fi
        rate_lock_release
        return 1
    fi
    if ! quick_decide "$quick_gate_current"; then
        write_fast_rtt_status "$quick_fast_state" "$(quick_poll_interval_ms "$quick_memory_available_kib")"
        quick_next_retry_epoch=$((quick_tick_now + 10))
        quick_exit "$quick_fast_state"
        rate_lock_release
        return 1
    fi
    if [ "$quick_external_adopted" = "1" ]; then
        publish_external_rate_notice
        rate_lock_release
        return 0
    fi
    read_memory_available
    write_fast_rtt_status "normal" "$(quick_poll_interval_ms "$quick_memory_available_kib")"
    if [ "$autorate_action" != "$quick_last_action" ] \
        || [ "$quick_status_published" -lt 0 ] \
        || [ $((quick_tick_now - quick_status_published)) -ge 5 ]; then
        publish_status "active"
        quick_status_published=$quick_tick_now
    fi
    quick_last_action=$autorate_action
    rate_lock_release
    return 0
}

enter_quick_if_busy() {
    quick_static_gate || return 1
    # Idle is the overwhelmingly common path. Sample only the two procfs
    # counters here; the full watch JSON and degraded checks run after a
    # real WAN byte rate proves that a subsecond probe could be useful.
    observe_wan_load || return 1
    quick_entry_threshold=$(quick_threshold_kbit "$quick_gate_current")
    [ "$quick_rx_kbit" -ge "$quick_entry_threshold" ] || return 1
    rate_lock_acquire || return 1
    if ! current_net_generation || ! quick_gate; then
        rate_lock_release
        return 1
    fi
    quick_entry_now=$($DATE_CMD '+%s' 2>/dev/null || echo 0)
    case "$quick_entry_now" in ''|*[!0-9]*) quick_entry_now=0 ;; esac
    quick_busy_until=$((quick_entry_now + FAST_HOLD_SECONDS))
    quick_enter
    rate_lock_release
    quick_tick 0
}

read_last_autorate_rate() (
    fallback=$1
    [ -f "$AUTORATE_RATE_FILE" ] || { printf '%s' "$fallback"; return 0; }
    read -r saved_rate saved_epoch _rest < "$AUTORATE_RATE_FILE" 2>/dev/null || true
    case "${saved_rate:-}" in
        ''|*[!0-9]*) printf '%s' "$fallback" ;;
        *) printf '%s' "$saved_rate" ;;
    esac
)

# Build the effective rate for this pass. This function never writes tc itself:
# a changed value reaches the kernel through apply_shaping(), after the shared
# steady-state comparison has proved a write is needed.
prepare_autorate() {
    effective_down_kbit=$total_down_kbit
    autorate_action="disabled"
    autorate_reason="disabled"
    autorate_rtt_ms=0
    autorate_load_pct=0
    autorate_signal_ts=0
    autorate_detail=""
    autorate_attempted=0
    autorate_file_before=0

    [ "$autorate_enabled" = "1" ] || return 0

    autorate_action="hold"
    if [ "$shaping_enabled" != "1" ]; then
        autorate_reason="shaping-disabled"
        return 0
    fi
    if [ "$total_down_kbit" -le 0 ] 2>/dev/null; then
        autorate_reason="no-static-rate"
        return 0
    fi
    if ! list_configured "$pub_targets"; then
        autorate_reason="no-public-target"
        return 0
    fi
    autorate_attempted=1

    ar_current=$(read_last_autorate_rate "$total_down_kbit")
    autorate_file_before=$ar_current
    [ "$ar_current" -ge "$autorate_min_kbit" ] || ar_current=$autorate_min_kbit
    [ "$ar_current" -le "$autorate_max_kbit" ] || ar_current=$autorate_max_kbit
    effective_down_kbit=$ar_current
    if [ "$ar_current" != "$autorate_file_before" ]; then
        autorate_reason="range-changed"
        return 0
    fi

    ar_now=$($DATE_CMD '+%s' 2>/dev/null || echo 0)
    case "$ar_now" in ''|*[!0-9]*) ar_now=0 ;; esac
    if [ "$autorate_quick_mode" = "1" ] && [ "${quick_signal_ts:-0}" -gt 0 ]; then
        if [ "${quick_signal_applied:-0}" = "1" ]; then
            # quick_tick() is the narrow, subsecond decision path. By the time a
            # slow reconcile resumes it has already consumed the freshest WAN
            # byte delta and per-target RTT sample. Re-running the decision here
            # against the same timestamp would double-count late-target strikes.
            effective_down_kbit=$ar_current
            autorate_action=${quick_last_action:-hold}
            autorate_rtt_ms=${quick_rtt_ms:-0}
            autorate_load_pct=$((${quick_rx_kbit:-0} * 100 / ar_current))
            autorate_detail=${quick_detail:-}
            autorate_signal_ts=$quick_signal_ts
            autorate_reason="quick-consumed"
            return 0
        fi
        # A fresh quick round is already a complete signal: direct WAN byte
        # delta plus per-target RTT. It supersedes the slower collector/watch
        # snapshot for this reconcile, which may be up to 20 seconds old.
        ar_collect_ts=$quick_signal_ts
        ar_collect_valid=1
        ar_wan_valid=1
        ar_rx_bps=$((quick_rx_kbit * 125))
        ar_watch_ts=$quick_signal_ts
        ar_watch_state="normal"
        ar_rtt=$quick_rtt_ms
        ar_rtt_max=$quick_rtt_max_ms
        ar_detail=$quick_detail
    else
        ar_collect_ts=$(json_number_before_devices "$COLLECT_STATUS_JSON" ts)
        ar_collect_valid=$(json_number_before_devices "$COLLECT_STATUS_JSON" rates_valid)
        ar_wan_valid=$(json_number_before_devices "$COLLECT_STATUS_JSON" valid)
        ar_rx_bps=$(json_number_before_devices "$COLLECT_STATUS_JSON" rx_bps)
        ar_watch_ts=$(json_number_before_devices "$WATCH_STATUS_JSON" ts)
        ar_watch_state=$(json_text_before_devices "$WATCH_STATUS_JSON" state)
        ar_rtt=$(json_number_before_devices "$WATCH_STATUS_JSON" rtt_ms)
        ar_rtt_max=$(json_number_before_devices "$WATCH_STATUS_JSON" rtt_max_ms)
        ar_detail=$(json_text_before_devices "$WATCH_STATUS_JSON" detail)
    fi

    case "$ar_collect_ts" in ''|*[!0-9]*) ar_collect_ts=0 ;; esac
    case "$ar_collect_valid" in ''|*[!0-9]*) ar_collect_valid=0 ;; esac
    case "$ar_wan_valid" in ''|*[!0-9]*) ar_wan_valid=0 ;; esac
    case "$ar_rx_bps" in ''|*[!0-9]*) ar_rx_bps=0 ;; esac
    case "$ar_watch_ts" in ''|*[!0-9]*) ar_watch_ts=0 ;; esac
    case "$ar_rtt" in ''|*[!0-9]*) ar_rtt=0 ;; esac
    case "$ar_rtt_max" in ''|*[!0-9]*) ar_rtt_max=0 ;; esac
    [ "$ar_rtt" -gt 0 ] || ar_rtt=$ar_rtt_max
    autorate_signal_ts=$ar_collect_ts

    # A stale file is worse than no file: a stopped collector leaves its last
    # non-zero rate behind, and acting on that would move the ceiling forever.
    # A five-second future tolerance avoids treating harmless clock rounding as
    # stale, while a real clock jump still fails closed.
    if [ "$ar_now" -le 0 ] || [ "$ar_collect_ts" -le 0 ] \
        || [ "$ar_collect_ts" -gt $((ar_now + 5)) ] \
        || [ $((ar_now - ar_collect_ts)) -gt "$AUTORATE_SIGNAL_MAX_AGE" ]; then
        autorate_reason="stale-collector"
        return 0
    fi
    if [ "$ar_collect_valid" -le 0 ] || [ "$ar_wan_valid" -le 0 ]; then
        autorate_reason="collector-invalid"
        return 0
    fi
    if [ "$ar_watch_ts" -le 0 ] \
        || [ "$ar_watch_ts" -gt $((ar_now + 5)) ] \
        || [ $((ar_now - ar_watch_ts)) -gt "$AUTORATE_SIGNAL_MAX_AGE" ]; then
        autorate_reason="stale-watch"
        return 0
    fi
    if [ "$ar_watch_state" != "normal" ]; then
        autorate_reason="watch-not-normal"
        return 0
    fi
    for ar_bad in sampling-gap clock-jump memory-pressure; do
        if json_array_has_before_devices "$WATCH_STATUS_JSON" "$ar_bad"; then
            autorate_reason="watch-$ar_bad"
            return 0
        fi
    done
    if [ "$ar_rtt" -le 0 ]; then
        autorate_reason="no-rtt"
        return 0
    fi

    # WAN rx is bytes/second. Converting it to kbit/s and then to a percentage
    # compares the live load with the rate currently active. When upstream network limits
    # us below the local ceiling, this remains below 100% while RTT rises, which
    # is exactly the second congestion case the decision script must handle.
    # bytes/s / 125 == kbit/s. Dividing first avoids overflowing a 32-bit
    # BusyBox ash at rates above roughly 268 Mbit/s on routers with 32-bit
    # arithmetic; the worst-case rounding loss is under one kbit/s.
    ar_rx_kbit=$((ar_rx_bps / 125))
    ar_load=$((ar_rx_kbit * 100 / ar_current))

    next_autorate_observation_id >/dev/null
    ar_observation_id=$last_autorate_observation_id
    ar_result=$(sh "$AUTORATE_SCRIPT" decide "$ar_now" "$ar_current" \
        "$autorate_min_kbit" "$autorate_max_kbit" "$ar_load" "$ar_rtt" \
        "$autorate_rtt_threshold_ms" "$autorate_refractory_s" \
        "$ar_detail" "$ar_observation_id" "$ar_rx_kbit" 2>/dev/null) || {
        autorate_reason="decision-failed"
        return 0
    }
    # shellcheck disable=SC2086  # the decision has a fixed two-field contract
    set -- $ar_result
    [ "$#" -ge 2 ] || { autorate_reason="decision-invalid"; return 0; }
    ar_next=$1
    ar_action=$2
    case "$ar_next" in ''|*[!0-9]*) autorate_reason="decision-invalid"; return 0 ;; esac
    case "$ar_action" in init|hold|raise|lower) ;; *)
        autorate_reason="decision-invalid"
        return 0
        ;;
    esac
    [ "$ar_next" -ge "$autorate_min_kbit" ] || ar_next=$autorate_min_kbit
    [ "$ar_next" -le "$autorate_max_kbit" ] || ar_next=$autorate_max_kbit

    effective_down_kbit=$ar_next
    autorate_action=$ar_action
    autorate_rtt_ms=$ar_rtt
    autorate_load_pct=$ar_load
    autorate_detail=$ar_detail
    autorate_reason="ok"
    return 0
}

# Persist the rate only after the kernel readback for this pass has succeeded.
# The second field is the last time the effective value changed; steady-state
# reconciles therefore do not rewrite the tmpfs file every 20 seconds.
record_autorate_success() {
    if [ "$autorate_enabled" != "1" ] || [ "$autorate_attempted" != "1" ] \
        || [ "$total_down_kbit" -le 0 ]; then
        rm -f "$AUTORATE_RATE_FILE" "$AUTORATE_STATE_FILE" 2>/dev/null \
            || { note_kernel_error "autorate-rate-release"; return 1; }
        return 0
    fi
    [ "$effective_down_kbit" -gt 0 ] 2>/dev/null || return 0
    ar_record_now=$($DATE_CMD '+%s' 2>/dev/null || echo 0)
    case "$ar_record_now" in ''|*[!0-9]*) ar_record_now=0 ;; esac
    ar_record_epoch=$ar_record_now
    if [ -f "$AUTORATE_RATE_FILE" ]; then
        read -r ar_old_rate ar_old_epoch _rest < "$AUTORATE_RATE_FILE" 2>/dev/null || true
        case "${ar_old_rate:-}" in
            ''|*[!0-9]*) ;;
            *) [ "$ar_old_rate" = "$effective_down_kbit" ] && ar_record_epoch=${ar_old_epoch:-0} ;;
        esac
    fi
    ar_record_line="$effective_down_kbit $ar_record_epoch"
    if [ "$(cat "$AUTORATE_RATE_FILE" 2>/dev/null)" != "$ar_record_line" ]; then
        if ! printf '%s\n' "$ar_record_line" > "$AUTORATE_RATE_FILE.tmp.$$" 2>/dev/null \
            || ! mv "$AUTORATE_RATE_FILE.tmp.$$" "$AUTORATE_RATE_FILE" 2>/dev/null; then
            rm -f "$AUTORATE_RATE_FILE.tmp.$$" 2>/dev/null
            note_kernel_error "autorate-rate-state"
            return 1
        fi
    fi
    return 0
}

# --------------------------------------------------------------- planning ---

resolve_rule_devices() {
    : > "$RESOLVE_FILE"
    [ -s "$DEVICE_IDS_FILE" ] || return 0
    [ -x "$IDENTITY_SCRIPT" ] || {
        note_error "no-identity-script"
        return 1
    }
    resolve_args=""
    while IFS= read -r device_id; do
        [ -n "$device_id" ] || continue
        resolve_args="$resolve_args $device_id"
    done < "$DEVICE_IDS_FILE"
    [ -n "$resolve_args" ] || return 0

    # shellcheck disable=SC2086  # deliberate word splitting of validated tokens
    "$IDENTITY_SCRIPT" resolve $resolve_args 2>/dev/null | awk -F'\t' '
        $1 == "OK"  { print $2 "\t" $3 "\t" $4 "\t" $5 }
        $1 == "ERR" { print $2 "\t-\t-\t" $3 }
    ' > "$RESOLVE_FILE"
    return 0
}

lookup_resolved_field() {
    awk -F'\t' -v want="$1" -v field="$2" '
        $1 == want { print $field; found = 1; exit }
        END { if (!found) print "" }
    ' "$RESOLVE_FILE" 2>/dev/null
}

build_plan_input() {
    : > "$PLAN_INPUT"
    : > "$DEVICE_IDS_FILE"
    now_minutes=$($DATE_CMD '+%H %M' 2>/dev/null | awk '{ print ($1 + 0) * 60 + ($2 + 0) }')
    weekday=$($DATE_CMD '+%u' 2>/dev/null)
    case "$now_minutes" in ''|*[!0-9]*) now_minutes=0 ;; esac
    case "$weekday" in ''|*[!0-9]*) weekday=1 ;; esac

    rule_index=0
    while : ; do
        section="devmon.@rule[$rule_index]"
        "$UCI_CMD" -q get "$section" >/dev/null 2>&1 || break
        candidate_id=$("$UCI_CMD" -q get "$section.device_id" 2>/dev/null)
        case "$candidate_id" in
            "") : ;;
            *[!a-zA-Z0-9:._-]*) : ;;
            *) printf '%s\n' "$candidate_id" >> "$DEVICE_IDS_FILE" ;;
        esac
        rule_index=$((rule_index + 1))
        [ "$rule_index" -lt 64 ] || break
    done
    if [ -s "$DEVICE_IDS_FILE" ]; then
        sort -u "$DEVICE_IDS_FILE" -o "$DEVICE_IDS_FILE" 2>/dev/null
        resolve_rule_devices
    else
        : > "$RESOLVE_FILE"
    fi

    printf 'T\t%s\t%s\n' "$now_minutes" "$weekday" >> "$PLAN_INPUT"

    rule_index=0
    while : ; do
        section="devmon.@rule[$rule_index]"
        if ! "$UCI_CMD" -q get "$section" >/dev/null 2>&1; then
            break
        fi
        enable=$("$UCI_CMD" -q get "$section.enable" 2>/dev/null)
        target=$("$UCI_CMD" -q get "$section.target" 2>/dev/null)
        device_id=$("$UCI_CMD" -q get "$section.device_id" 2>/dev/null)
        down_kbit=$("$UCI_CMD" -q get "$section.down_kbit" 2>/dev/null)
        up_kbit=$("$UCI_CMD" -q get "$section.up_kbit" 2>/dev/null)
        block=$("$UCI_CMD" -q get "$section.block" 2>/dev/null)
        time_start=$("$UCI_CMD" -q get "$section.time_start" 2>/dev/null)
        time_end=$("$UCI_CMD" -q get "$section.time_end" 2>/dev/null)
        days=$("$UCI_CMD" -q get "$section.days" 2>/dev/null)
        name=$("$UCI_CMD" -q get "$section.name" 2>/dev/null)

        resolved_ip=""
        resolved_mac=""
        resolve_error=""
        if [ -n "$device_id" ]; then
            resolved_ip=$(lookup_resolved_field "$device_id" 2)
            resolved_mac=$(lookup_resolved_field "$device_id" 3)
            case "$resolved_ip" in
                ""|"-")
                    resolved_ip=""
                    resolve_error=$(lookup_resolved_field "$device_id" 4)
                    [ -n "$resolve_error" ] || resolve_error="device-unresolved"
                    ;;
            esac
            [ "$resolved_mac" != "-" ] || resolved_mac=""
        fi

        name=$(printf '%s' "$name" | tr -d '\t\n\r')
        device_id=$(printf '%s' "$device_id" | tr -d '\t\n\r')

        printf 'R\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
            "$rule_index" "${enable:-0}" "${target:-}" "${down_kbit:-0}" \
            "${up_kbit:-0}" "${block:-0}" "${time_start:-00:00}" \
            "${time_end:-00:00}" "${days:-0}" "${name:-}" \
            "${device_id:-}" "${resolved_ip:-}" "${resolved_mac:-}" \
            "${resolve_error:-}" >> "$PLAN_INPUT"
        rule_index=$((rule_index + 1))
        [ "$rule_index" -lt 64 ] || break
    done
}

# compute_plan runs the shared planner in net mode with the probed queue pool.
# A rule the planner refuses still reaches the status as rule<idx>-<reason>,
# which the UI translates to readable text (upload-cap-unsupported,
# rate-no-hardware, rate-queue-exhausted).
compute_plan() {
    build_plan_input
    if [ ! -x "$(command -v "$LUA_BIN" 2>/dev/null)" ] && ! command -v "$LUA_BIN" >/dev/null 2>&1; then
        note_error "no-lua"
        : > "$PLAN_FILE"
        return 1
    fi
    # The probed queue list, not a count: the planner emits the real hardware
    # queue ids, so the plan, the MARK rules and the qdma_txq writes all name
    # the same numbers with no translation layer in between.
    if ! "$LUA_BIN" "$LUA_SCRIPT" plan-net "$qid_list" < "$PLAN_INPUT" > "$PLAN_FILE" 2>/dev/null; then
        note_error "plan-failed"
        : > "$PLAN_FILE"
        return 1
    fi
    # Rule-level refusals are reported, not fatal: an upload cap in one rule
    # must not take a block in another rule down with it.
    while IFS="$(printf '\t')" read -r kind field2 field3; do
        [ "$kind" = "E" ] || continue
        note_error "rule$field2-$field3"
    done < "$PLAN_FILE"
    return 0
}

count_plan_lines() {
    awk -F'\t' -v kind="$1" '$1 == kind {
        if(kind != "B" || !seen[$3 "\t" tolower($4)]++) n++
    } END { print n + 0 }' "$PLAN_FILE" 2>/dev/null
}

plan_total=$(echo 0)
plan_active=$(echo 0)
plan_summary() {
    plan_total=$(awk -F'\t' '$1 == "S" { print $2 + 0 }' "$PLAN_FILE" 2>/dev/null)
    plan_active=$(awk -F'\t' '$1 == "S" { print $3 + 0 }' "$PLAN_FILE" 2>/dev/null)
    case "$plan_total" in ''|*[!0-9]*) plan_total=0 ;; esac
    case "$plan_active" in ''|*[!0-9]*) plan_active=0 ;; esac
}

# ------------------------------------------------------------- block chain ---

resolve_block_hook() {
    if "$IPTABLES_CMD" -S forwarding_rule >/dev/null 2>&1; then
        BLOCK_HOOK=forwarding_rule
    else
        BLOCK_HOOK=FORWARD
    fi
    return 0
}

ensure_block_chain() {
    if ! "$IPTABLES_CMD" -L "$BLOCK_CHAIN" -n >/dev/null 2>&1; then
        "$IPTABLES_CMD" -N "$BLOCK_CHAIN" 2>/dev/null || {
            note_error "block-chain-create"
            return 1
        }
    fi
    resolve_block_hook
    block_hook_copies=$("$IPTABLES_CMD" -S "$BLOCK_HOOK" 2>/dev/null \
        | grep -c -- " -j ${BLOCK_CHAIN}\$")
    case "$block_hook_copies" in ''|*[!0-9]*) block_hook_copies=0 ;; esac
    while [ "$block_hook_copies" -gt 1 ]; do
        "$IPTABLES_CMD" -D "$BLOCK_HOOK" -j "$BLOCK_CHAIN" 2>/dev/null || {
            note_kernel_error "block-hook-delete"
            return 1
        }
        block_hook_copies=$((block_hook_copies - 1))
    done
    if [ "$block_hook_copies" -ge 1 ]; then
        return 0
    fi
    if ! "$IPTABLES_CMD" -C "$BLOCK_HOOK" -j "$BLOCK_CHAIN" 2>/dev/null; then
        "$IPTABLES_CMD" -I "$BLOCK_HOOK" 1 -j "$BLOCK_CHAIN" 2>/dev/null || {
            note_error "block-chain-hook"
            return 1
        }
    fi
    return 0
}

remove_block_chain() {
    resolve_block_hook
    while "$IPTABLES_CMD" -C "$BLOCK_HOOK" -j "$BLOCK_CHAIN" 2>/dev/null; do
        "$IPTABLES_CMD" -D "$BLOCK_HOOK" -j "$BLOCK_CHAIN" 2>/dev/null || {
            note_kernel_error "block-hook-delete"
            return 1
        }
    done
    if "$IPTABLES_CMD" -L "$BLOCK_CHAIN" -n >/dev/null 2>&1; then
        "$IPTABLES_CMD" -F "$BLOCK_CHAIN" 2>/dev/null \
            && "$IPTABLES_CMD" -X "$BLOCK_CHAIN" 2>/dev/null || {
            note_kernel_error "block-delete"
            return 1
        }
    fi
    return 0
}

# REJECT is preferred because the client sees "no network" immediately; it is
# an extension target, so availability is established by inserting into a
# private probe chain rather than assumed. Cached between cycles so a steady
# state performs zero writes; invalidated on any kernel write failure.
BLOCK_TARGET=""
detect_block_target() {
    [ -z "$BLOCK_TARGET" ] || return 0
    if [ -f "$BLOCK_TARGET_FILE" ]; then
        cached=$(cat "$BLOCK_TARGET_FILE" 2>/dev/null)
        case "$cached" in
            REJECT|DROP) BLOCK_TARGET="$cached"; return 0 ;;
        esac
    fi
    "$IPTABLES_CMD" -N "$PROBE_CHAIN" 2>/dev/null
    if "$IPTABLES_CMD" -L "$PROBE_CHAIN" -n >/dev/null 2>&1; then
        if "$IPTABLES_CMD" -A "$PROBE_CHAIN" -s 127.0.0.1 -j REJECT 2>/dev/null; then
            BLOCK_TARGET="REJECT"
        else
            BLOCK_TARGET="DROP"
        fi
        "$IPTABLES_CMD" -F "$PROBE_CHAIN" 2>/dev/null
        "$IPTABLES_CMD" -X "$PROBE_CHAIN" 2>/dev/null
    else
        BLOCK_TARGET="DROP"
    fi
    printf '%s' "$BLOCK_TARGET" > "$BLOCK_TARGET_FILE" 2>/dev/null
    log_line "block target: $BLOCK_TARGET"
    return 0
}

ensure_block_rule() {
    # Ash has no `local`, so every name here is global and the caller's
    # variables are at risk: the apply loop below reads its plan row into
    # $kind/$index/$cidr/$mac, and an earlier draft of this function
    # overwrote $mac with "" on the way out. The record written to
    # APPLIED_FILE then lost its MAC column, prune_unwanted_blocks could not
    # match the rule it had just installed, and the block chain was emptied
    # immediately after being filled. Distinct names are the fix.
    block_cidr="$1"
    block_mac="${2:-}"
    [ "$block_mac" != "-" ] || block_mac=""
    [ -n "$wan_device" ] || { note_error "block-no-wan"; return 1; }
    detect_block_target

    if [ -n "$block_mac" ]; then
        if "$IPTABLES_CMD" -C "$BLOCK_CHAIN" -s "$block_cidr" -m mac --mac-source "$block_mac" \
            -o "$wan_device" -j "$BLOCK_TARGET" 2>/dev/null; then
            return 0
        fi
        if "$IPTABLES_CMD" -A "$BLOCK_CHAIN" -s "$block_cidr" -m mac --mac-source "$block_mac" \
            -o "$wan_device" -j "$BLOCK_TARGET" 2>/dev/null; then
            return 0
        fi
        note_kernel_error "block-mac-unavailable"
        return 1
    fi

    if "$IPTABLES_CMD" -C "$BLOCK_CHAIN" -s "$block_cidr" -o "$wan_device" \
        -j "$BLOCK_TARGET" 2>/dev/null; then
        return 0
    fi
    "$IPTABLES_CMD" -A "$BLOCK_CHAIN" -s "$block_cidr" -o "$wan_device" \
        -j "$BLOCK_TARGET" 2>/dev/null || {
        note_kernel_error "block-add"
        return 1
    }
    return 0
}

parse_block_rules() {
    awk '
        $1 == "-A" {
            row++; cidr="-"; mac="-"; out="-"; jump="-"; extra=""; module=0; reject=0
            source_count=0; mac_count=0; out_count=0; jump_count=0
            for(i=3;i<=NF;i++) {
                if($i=="!" && i+2<=NF) {
                    extra=extra (extra=="" ? "" : " ") $i " " $(i+1) " " $(i+2)
                    i+=2; continue
                }
                if($i=="-s" && i<NF) {
                    value=$(++i); if(source_count++) extra=extra (extra=="" ? "" : " ") "-s " value; else cidr=value
                    continue
                }
                if($i=="-o" && i<NF) {
                    value=$(++i); if(out_count++) extra=extra (extra=="" ? "" : " ") "-o " value; else out=value
                    continue
                }
                if($i=="-j" && i<NF) {
                    value=$(++i); if(jump_count++) extra=extra (extra=="" ? "" : " ") "-j " value; else jump=value
                    continue
                }
                if($i=="-m" && $(i+1)=="mac" && !module) {module=1; i++; continue}
                if($i=="--mac-source" && i<NF) {mac_count++; mac=tolower($(++i)); continue}
                if($i=="--reject-with" && i<NF && !reject) {reject=1; reject_value=$(++i); continue}
                extra=extra (extra=="" ? "" : " ") $i
            }
            full=extra=="" && source_count==1 && out_count==1 && jump_count==1 &&
                mac_count<=1 && module==mac_count && (jump=="REJECT" || jump=="DROP") &&
                (!reject || (jump=="REJECT" && reject_value ~ /^(icmp-[a-z-]+|tcp-reset)$/))
            if(!full && extra=="") extra="non-canonical selector"
            print row "\t" cidr "\t" mac "\t" out "\t" jump "\t" (full ? 1 : 0) "\t" (extra=="" ? "-" : extra)
        }
    '
}

prune_unwanted_blocks() {
    detect_block_target
    if "$IPTABLES_CMD" -L "$BLOCK_CHAIN" -n >/dev/null 2>&1; then
        "$IPTABLES_CMD" -S "$BLOCK_CHAIN" > "$STATE_DIR/blocks.readback" 2>/dev/null \
            || { note_kernel_error "block-readback"; return 1; }
        parse_block_rules < "$STATE_DIR/blocks.readback" > "$STATE_DIR/blocks.parsed" || return 1
        awk -F'\t' -v wan="$wan_device" -v target="$BLOCK_TARGET" '
            FILENAME==ARGV[1] {if($1=="block") want[$5 "\t" tolower($6)]=1; next}
            {key=$2 "\t" $3; if($6!=1 || !(key in want) || $4!=wan || $5!=target || seen[key]++) drop[++n]=$1}
            END {for(i=n;i>0;i--) print drop[i]}
        ' "$APPLIED_FILE" "$STATE_DIR/blocks.parsed" > "$STATE_DIR/blocks.delete" || return 1
        # Descending numbers delete the exact observed rule with all its matches.
        while read -r block_delete_number; do
            block_delete_expected=$(awk -v row="$block_delete_number" '$1=="-A" && ++n==row {print; exit}' "$STATE_DIR/blocks.readback")
            block_delete_current=$("$IPTABLES_CMD" -S "$BLOCK_CHAIN" 2>/dev/null) \
                || { note_kernel_error "block-readback"; return 1; }
            block_delete_current=$(printf '%s\n' "$block_delete_current" | awk -v row="$block_delete_number" '$1=="-A" && ++n==row {print; exit}')
            [ "$block_delete_current" = "$block_delete_expected" ] \
                || { note_kernel_error "block-delete-drift"; return 1; }
            "$IPTABLES_CMD" -D "$BLOCK_CHAIN" "$block_delete_number" 2>/dev/null \
                || { note_kernel_error "block-delete"; return 1; }
        done < "$STATE_DIR/blocks.delete"
    fi
    return 0
}

block_hook_copies_now() {
    resolve_block_hook
    copies=$("$IPTABLES_CMD" -S "$BLOCK_HOOK" 2>/dev/null \
        | grep -c -- " -j ${BLOCK_CHAIN}\$")
    case "$copies" in ''|*[!0-9]*) copies=0 ;; esac
    printf '%s' "$copies"
}

# Is any block object of ours still in the kernel? Same purpose as
# shaping_present: a switch that is already off must cost zero writes.
block_present() {
    "$IPTABLES_CMD" -L "$BLOCK_CHAIN" -n >/dev/null 2>&1 && return 0
    [ "$(block_hook_copies_now)" != "0" ] && return 0
    return 1
}

installed_block_count() {
    count=$("$IPTABLES_CMD" -S "$BLOCK_CHAIN" 2>/dev/null \
        | awk '$1 == "-A" { n++ } END { print n + 0 }')
    case "$count" in ''|*[!0-9]*) count=0 ;; esac
    printf '%s' "$count"
}

block_selectors_match() {
    detect_block_target
    "$IPTABLES_CMD" -S "$BLOCK_CHAIN" > "$STATE_DIR/blocks.readback" 2>/dev/null || return 1
    parse_block_rules < "$STATE_DIR/blocks.readback" > "$STATE_DIR/blocks.parsed" || return 1
    awk -F '\t' -v wan="$wan_device" -v target="$BLOCK_TARGET" '
        FILENAME==ARGV[1] {if($1=="B") want[$3 "\t" tolower($4)]=1; next}
        {
            key=$2 "\t" $3
            if($6!=1 || !(key in want) || seen[key]++ || $4!=wan || $5!=target) bad=1
        }
        END {for(key in want) if(!(key in seen)) bad=1; exit bad}
    ' "$PLAN_FILE" "$STATE_DIR/blocks.parsed"
}

# --------------------------------------------------------------- shaping ----

applied_signature() {
    printf '%s %s %s %s' "$shaping_enabled" "$wan_device" "$effective_down_kbit" "$total_up_kbit"
}

# tc normalises 60000kbit to 60Mbit. Compare the semantic rate, not the
# spelling, or an otherwise steady tree would look different on every pass.
rate_to_kbit() (
    awk -v raw="$1" '
        BEGIN {
            unit = raw
            sub(/^[0-9.]+/, "", unit)
            number = raw
            sub(/[A-Za-z].*$/, "", number)
            factor = 1
            if (unit == "Mbit" || unit == "mbit") factor = 1000
            else if (unit == "Gbit" || unit == "gbit") factor = 1000000
            else if (unit != "kbit" && unit != "Kbit" && unit != "") exit 1
            printf "%.0f", number * factor
        }
    '
)

class_rate_kbit() (
    class_device=$1
    class_id=$2
    class_line=$("$TC_CMD" class show dev "$class_device" classid "$class_id" 2>/dev/null) \
        || return 1
    class_rate=$(printf '%s\n' "$class_line" | awk '
        {
            for (i = 1; i < NF; i++)
                if ($i == "rate") { print $(i + 1); exit }
        }
    ')
    [ -n "$class_rate" ] || return 1
    rate_to_kbit "$class_rate"
)

class_rate_matches() {
    class_snapshot=$("$TC_CMD" class show dev "$1" classid "$2" 2>/dev/null) || return 1
    printf '%s\n' "$class_snapshot" | awk -v id="$2" -v expected="$3" -v root="$HTB_HANDLE" '
        function kbit(raw,    unit, number, factor) {
            if (raw !~ /^[0-9]+([.][0-9]+)?([kKMG]bit)?$/) return -1
            unit = raw; sub(/^[0-9.]+/, "", unit)
            number = raw + 0
            factor = unit == "Mbit" ? 1000 : unit == "Gbit" ? 1000000 : 1
            return int(number * factor + 0.5)
        }
        $1 == "class" && $2 == "htb" && $3 == id {
            rate = -1; ceil = -1; parent_ok = 0
            for (i = 4; i < NF; i++) {
                if ($i == "root" || ($i == "parent" && $(i + 1) == root)) parent_ok = 1
                if ($i == "rate") rate = kbit($(i + 1))
                if ($i == "ceil") ceil = kbit($(i + 1))
            }
            found = parent_ok && rate == expected && ceil == expected
            exit
        }
        END { exit !found }
    '
}

read_shaper_qdiscs() {
    shaper_root_present=0
    shaper_root_found=0
    shaper_leaf_present=0
    shaper_leaf_parent=""
    shaper_qdisc_snapshot=$("$TC_CMD" qdisc show dev "$1" 2>/dev/null) || return 1
    while read -r kind type handle relation parent _rest; do
        [ "$kind" = "qdisc" ] || continue
        if [ "$handle" = "$LEAF_HANDLE" ] && [ "$relation" = "parent" ]; then
            shaper_leaf_parent=$parent
        fi
        if [ "$type" = "htb" ] && [ "$handle" = "$HTB_HANDLE" ] \
            && [ "$relation" = "root" ]; then
            shaper_root_found=1
            if printf '%s\n' "$parent $_rest" | awk -v minor="$DEFAULT_MINOR" '
                { for (i = 1; i < NF; i++)
                    if ($i == "default" && ($(i + 1) == minor || $(i + 1) == "0x" minor)) ok = 1 }
                END { exit !ok }
            '; then
                shaper_root_present=1
            fi
        elif [ "$type" = "fq_codel" ] && [ "$handle" = "$LEAF_HANDLE" ] \
            && [ "$relation" = "parent" ] && [ "$parent" = "$DEFAULT_CLASS" ]; then
            shaper_leaf_present=1
        fi
    done <<EOF
$shaper_qdisc_snapshot
EOF
    return 0
}

shaper_matches_kernel() {
    read_shaper_qdiscs "$1" || return 1
    [ "$shaper_root_present" = "1" ] && [ "$shaper_leaf_present" = "1" ] || return 1
    class_rate_matches "$1" "$DEFAULT_CLASS" "$2"
}

shaping_matches_kernel() {
    [ -f "$SQM_STATE_FILE" ] || return 1
    [ "$(cat "$SQM_STATE_FILE" 2>/dev/null)" = "$(applied_signature)" ] || return 1
    [ -n "$wan_device" ] || return 1

    if [ "$total_up_kbit" -gt 0 ] 2>/dev/null; then
        shaper_matches_kernel "$wan_device" "$total_up_kbit" || return 1
    else
        "$TC_CMD" qdisc show dev "$wan_device" 2>/dev/null | grep -q "htb 1:" && return 1
    fi

    if [ "$effective_down_kbit" -gt 0 ] 2>/dev/null; then
        "$IP_CMD" link show "$IFB_NAME" >/dev/null 2>&1 || return 1
        shaper_matches_kernel "$IFB_NAME" "$effective_down_kbit" || return 1
        "$TC_CMD" qdisc show dev "$wan_device" ingress 2>/dev/null | grep -q ingress || return 1
        shaping_redirect_present || return 1
    else
        shaping_redirect_present && return 1
    fi
    return 0
}

# Change only the class that has already been proven to belong to this engine.
# This is the quick-controller write path: it never installs a qdisc, adds a
# filter, creates a class, or changes the uplink. A failed read-back restores
# the old rate before returning, and any ownership mismatch mutates nothing.
set_live_down_rate() {
    live_old_rate=$1
    live_new_rate=$2
    case "$live_old_rate:$live_new_rate" in *[!0-9:]*) return 1 ;; esac
    [ "$shaping_enabled" = "1" ] || { note_error "quick-rate-shaping-disabled"; return 1; }
    [ "${effective_down_kbit:-0}" = "$live_old_rate" ] \
        || { note_error "quick-rate-old-mismatch"; return 1; }
    [ "$live_new_rate" -ge "$autorate_min_kbit" ] \
        && [ "$live_new_rate" -le "$autorate_max_kbit" ] \
        || { note_error "quick-rate-out-of-range"; return 1; }
    if [ "$live_new_rate" -eq "$live_old_rate" ]; then
        return 0
    fi
    live_delta=$((live_new_rate - live_old_rate))
    [ "$live_delta" -ge 0 ] || live_delta=$((-live_delta))
    [ "$live_delta" -le $((live_old_rate / 2)) ] \
        || { note_error "quick-rate-step-too-large"; return 1; }

    shaping_matches_kernel \
        || { note_error "quick-rate-ownership"; return 1; }
    class_rate_matches "$IFB_NAME" "$DEFAULT_CLASS" "$live_old_rate" \
        || { note_error "quick-rate-live-mismatch"; return 1; }

    "$TC_CMD" class change dev "$IFB_NAME" parent "$HTB_HANDLE" \
        classid "$DEFAULT_CLASS" htb rate "${live_new_rate}kbit" \
        ceil "${live_new_rate}kbit" 2>/dev/null \
        || { note_error "quick-rate-write"; return 1; }

    if ! class_rate_matches "$IFB_NAME" "$DEFAULT_CLASS" "$live_new_rate"; then
        note_error "quick-rate-readback"
        "$TC_CMD" class change dev "$IFB_NAME" parent "$HTB_HANDLE" \
            classid "$DEFAULT_CLASS" htb rate "${live_old_rate}kbit" \
            ceil "${live_old_rate}kbit" 2>/dev/null
        class_rate_matches "$IFB_NAME" "$DEFAULT_CLASS" "$live_old_rate" \
            || note_error "quick-rate-rollback-failed"
        effective_down_kbit=$live_old_rate
        return 1
    fi

    effective_down_kbit=$live_new_rate
    if ! printf '%s' "$(applied_signature)" > "$SQM_STATE_FILE.tmp" 2>/dev/null \
        || ! mv "$SQM_STATE_FILE.tmp" "$SQM_STATE_FILE" 2>/dev/null; then
        note_error "quick-rate-state"
        rm -f "$SQM_STATE_FILE.tmp" 2>/dev/null
        "$TC_CMD" class change dev "$IFB_NAME" parent "$HTB_HANDLE" \
            classid "$DEFAULT_CLASS" htb rate "${live_old_rate}kbit" \
            ceil "${live_old_rate}kbit" 2>/dev/null
        class_rate_matches "$IFB_NAME" "$DEFAULT_CLASS" "$live_old_rate" \
            || note_error "quick-rate-rollback-failed"
        effective_down_kbit=$live_old_rate
        return 1
    fi
    log_line "fast-rtt rate ${live_old_rate}->${live_new_rate}kbit"
    return 0
}

rollback_live_down_rate() {
    rollback_rate=$1
    if ! "$TC_CMD" class change dev "$IFB_NAME" parent "$HTB_HANDLE" \
        classid "$DEFAULT_CLASS" htb rate "${rollback_rate}kbit" \
        ceil "${rollback_rate}kbit" 2>/dev/null \
        || ! class_rate_matches "$IFB_NAME" "$DEFAULT_CLASS" "$rollback_rate"; then
        note_kernel_error "quick-rate-rollback-failed"
        return 1
    fi
    effective_down_kbit=$rollback_rate
    if ! printf '%s' "$(applied_signature)" > "$SQM_STATE_FILE.tmp" 2>/dev/null \
        || ! mv "$SQM_STATE_FILE.tmp" "$SQM_STATE_FILE" 2>/dev/null; then
        note_kernel_error "quick-rate-state-rollback-failed"
        return 1
    fi
    return 0
}

redirect_handles() {
    awk -v wanted_prio="$1" -v wanted_ifb="$2" '
        function valid_handle(value,    parts) {
            if(value !~ /^[0-9a-fA-F]+:[0-9a-fA-F]*:[0-9a-fA-F]+$/) return 0
            split(value, parts, ":")
            return length(parts[1])<=3 && length(parts[2])<=2 && length(parts[3])<=3 && parts[3]~/[1-9a-fA-F]/
        }
        function finish() {
            if(active && !bad && matches==1 && actions==1 && target==wanted_ifb) print handle
        }
        $1=="filter" {
            finish(); active=0; bad=0; matches=0; actions=0; target=""; handle=""
            prio=""; protocol=""; type=0; chain=0
            for(i=2;i<=NF;i++) {
                if($i=="pref" || $i=="prio") prio=$(i+1)
                if($i=="protocol") protocol=$(i+1)
                if($i=="u32") type=1
                if($i=="chain" && $(i+1)!=0) chain=1
                if($i=="fh" && valid_handle($(i+1))) handle=$(i+1)
            }
            active=prio==wanted_prio && handle!=""
            if(active && (protocol!="all" || !type || chain || $0 !~ / terminal([[:space:]]|$)/)) bad=1
            next
        }
        active && $1=="match" {
            matches++
            if(NF!=4 || $2!="00000000/00000000" || $3!="at" || $4!=0) bad=1
            next
        }
        active && /action/ {
            actions++
            if(NF!=10 || $1!="action" || $2!="order" || $3!="1:" || $4!="mirred" ||
                $5!="(Egress" || $6!="Redirect" || $7!="to" || $8!="device" || $10!="stolen" || $9!~/[)]$/) bad=1
            target=$9; sub(/[)]$/, "", target)
            next
        }
        active && NF && $1!="index" && $1!="Sent" && $1!="backlog" && $1!="used" && $1!="installed" {bad=1}
        END {finish()}
    '
}

shaping_redirect_present() {
    [ -n "${wan_device:-}" ] || return 1
    redirect_dump=$("$TC_CMD" filter show dev "$wan_device" parent ffff: 2>/dev/null) || return 1
    shaping_redirect_handle=$(printf '%s\n' "$redirect_dump" | redirect_handles 10 "$IFB_NAME")
    [ "$(printf '%s\n' "$shaping_redirect_handle" | awk 'NF {n++} END {print n+0}')" = 1 ]
}

# The statistics engine records its own priority-60 redirect in a marker file.
# Accept that one known object as transferable; an unmarked priority-60 filter
# remains foreign and makes shaping fail closed.
stats_redirect_owned() {
    [ -s "$STATS_REDIRECT_FILE" ] || return 1
    read -r marked_wan marked_ifb < "$STATS_REDIRECT_FILE" 2>/dev/null || return 1
    [ "$marked_wan" = "$wan_device" ] && [ "$marked_ifb" = "devmon-stats" ] \
        || return 1
    redirect_dump=$("$TC_CMD" filter show dev "$wan_device" parent ffff: 2>/dev/null) || return 1
    stats_redirect_handle=$(printf '%s\n' "$redirect_dump" | redirect_handles 60 "$marked_ifb")
    [ "$(printf '%s\n' "$stats_redirect_handle" | awk 'NF {n++} END {print n+0}')" = 1 ]
}

record_pending_shaping() {
    pending_line="$1 $2 ${3:--}"
    grep -Fqx "$pending_line" "$SHAPING_PENDING_FILE" 2>/dev/null && return 0
    if [ -f "$SHAPING_PENDING_FILE" ]; then
        cat "$SHAPING_PENDING_FILE" > "$SHAPING_PENDING_FILE.tmp" || return 1
    else
        : > "$SHAPING_PENDING_FILE.tmp" || return 1
    fi
    printf '%s\n' "$pending_line" >> "$SHAPING_PENDING_FILE.tmp" \
        && mv "$SHAPING_PENDING_FILE.tmp" "$SHAPING_PENDING_FILE" \
        || { note_kernel_error "shaping-pending-state"; return 1; }
}

pending_shaping_has() {
    grep -Fqx "$1 $2 ${3:--}" "$SHAPING_PENDING_FILE" 2>/dev/null
}

forget_pending_shaping() {
    [ -f "$SHAPING_PENDING_FILE" ] || return 0
    awk -v wanted="$1 $2 ${3:--}" '$0!=wanted' "$SHAPING_PENDING_FILE" > "$SHAPING_PENDING_FILE.tmp" \
        && mv "$SHAPING_PENDING_FILE.tmp" "$SHAPING_PENDING_FILE" \
        || { note_kernel_error "shaping-pending-state"; return 1; }
    [ -s "$SHAPING_PENDING_FILE" ] || rm -f "$SHAPING_PENDING_FILE"
    return 0
}

pending_shaper_rate_matches() {
    rate_owner_device=$1
    while read -r rate_owner_kind rate_owner_dev rate_owner_pair; do
        [ "$rate_owner_kind" = rate ] && [ "$rate_owner_dev" = "$rate_owner_device" ] || continue
        case "$rate_owner_pair" in *[!0-9:]*|:*|*:) return 1 ;; esac
        rate_owner_old=${rate_owner_pair%%:*}
        rate_owner_new=${rate_owner_pair#*:}
        case "$rate_owner_new" in *:*) return 1 ;; esac
        class_rate_matches "$rate_owner_device" "$DEFAULT_CLASS" "$rate_owner_old" \
            || class_rate_matches "$rate_owner_device" "$DEFAULT_CLASS" "$rate_owner_new"
        return $?
    done < "$SHAPING_PENDING_FILE"
    return 1
}

reserve_shaper_rate_update() {
    # A live class changes before the confirmed tuple can be published. Keep
    # both recognizable rates in the existing journal before that write.
    pending_shaping_has root "$1" && return 0
    [ -s "$SQM_STATE_FILE" ] || return 0
    read -r rate_enabled rate_wan rate_down rate_up < "$SQM_STATE_FILE" || :
    [ "$rate_enabled" = 1 ] && [ "$rate_wan" = "$wan_device" ] || return 0
    rate_previous=$rate_down
    [ "$1" != "$rate_wan" ] || rate_previous=$rate_up
    case "$rate_previous" in ''|*[!0-9]*) return 1 ;; esac
    [ "$rate_previous" -gt 0 ] || return 0
    [ "$rate_previous" != "$2" ] || return 0
    record_pending_shaping rate "$1" "$rate_previous:$2"
}

# Kernel objects can survive a service restart while /tmp does not. A saved
# signature may recover ownership in that case, but a merely same-named foreign
# object must never be claimed or deleted.
shaping_marker_owned_wan() {
    [ -s "$SQM_STATE_FILE" ] || return 1
    set -- $(cat "$SQM_STATE_FILE" 2>/dev/null)
    [ "$#" -eq 4 ] || return 1
    [ "$1" = "1" ] && [ "$2" = "$wan_device" ] || return 1
    case "$4" in ''|*[!0-9]*) return 1 ;; esac
    [ "$4" -gt 0 ] || return 1
    marked_up_rate=$4
    read_shaper_qdiscs "$wan_device" || return 1
    [ "$shaper_root_present" = "1" ] || return 1
    class_rate_matches "$wan_device" "$DEFAULT_CLASS" "$marked_up_rate" \
        || { [ -s "$SHAPING_PENDING_FILE" ] && pending_shaper_rate_matches "$wan_device"; }
}

shaping_marker_owned_ifb() {
    [ -s "$SQM_STATE_FILE" ] || return 1
    set -- $(cat "$SQM_STATE_FILE" 2>/dev/null)
    [ "$#" -eq 4 ] || return 1
    [ "$1" = "1" ] && [ "$2" = "$wan_device" ] || return 1
    case "$3" in ''|*[!0-9]*) return 1 ;; esac
    [ "$3" -gt 0 ] || return 1
    "$IP_CMD" link show "$IFB_NAME" >/dev/null 2>&1 || return 1
    marked_down_rate=$3
    read_shaper_qdiscs "$IFB_NAME" || return 1
    [ "$shaper_root_present" = "1" ] || return 1
    class_rate_matches "$IFB_NAME" "$DEFAULT_CLASS" "$marked_down_rate" \
        || { [ -s "$SHAPING_PENDING_FILE" ] && pending_shaper_rate_matches "$IFB_NAME"; }
}

# Is any shaper object of ours still in the kernel? Used to decide whether a
# disabled switch has anything left to release, so "off" costs zero writes.
shaping_present() {
    [ ! -s "$SHAPING_PENDING_FILE" ] || return 0
    [ ! -s "$SQM_STATE_FILE" ] || return 0
    if [ -n "${wan_device:-}" ]; then
        shaping_redirect_present && return 0
        shaping_marker_owned_wan && return 0
        shaping_marker_owned_ifb && return 0
    fi
    return 1
}

# One HTB root with one fq_codel leaf; rate 0 means AQM-only. The root is only
# built when missing or foreign: this vendor kernel rejects qdisc replace on a
# live htb root that carries a child (EINVAL), so
# the rate must always travel through the class operation, which it supports.
ensure_shaper() {
    device="$1"
    rate_kbit="$2"
    [ -n "$device" ] || return 1

    if [ "$rate_kbit" -gt 0 ] 2>/dev/null; then
        read_shaper_qdiscs "$device" || return 1
        if [ "$shaper_root_present" != "1" ]; then
            if [ "$shaper_root_found" = "1" ]; then
                note_kernel_error "shaping-root-default-drift-$device"
                log_line "HTB default drift on $device; restore default $DEFAULT_MINOR before retrying"
                return 1
            fi
            record_pending_shaping root "$device" || return 1
            "$TC_CMD" qdisc replace dev "$device" root handle "$HTB_HANDLE" htb default "$DEFAULT_MINOR" 2>/dev/null || {
                log_line "htb-add-failed-$device"
                return 1
            }
            shaper_leaf_present=0
        fi
        if ! class_rate_matches "$device" "$DEFAULT_CLASS" "$rate_kbit"; then
            reserve_shaper_rate_update "$device" "$rate_kbit" || return 1
            "$TC_CMD" class replace dev "$device" parent "$HTB_HANDLE" classid "$DEFAULT_CLASS" \
                htb rate "${rate_kbit}kbit" ceil "${rate_kbit}kbit" 2>/dev/null || {
                log_line "class-add-failed-$device"
                return 1
            }
        fi
        if [ "$shaper_leaf_present" != "1" ]; then
            if [ -n "$shaper_leaf_parent" ] && [ "$shaper_leaf_parent" != "$DEFAULT_CLASS" ]; then
                "$TC_CMD" qdisc del dev "$device" parent "$shaper_leaf_parent" \
                    handle "$LEAF_HANDLE" 2>/dev/null || return 1
            fi
            "$TC_CMD" qdisc replace dev "$device" parent "$DEFAULT_CLASS" \
                handle "$LEAF_HANDLE" fq_codel 2>/dev/null || {
                log_line "leaf-add-failed-$device"
                return 1
            }
        fi
        shaper_matches_kernel "$device" "$rate_kbit" || {
            log_line "shaper-readback-failed-$device"
            return 1
        }
    else
        if "$TC_CMD" qdisc show dev "$device" 2>/dev/null | grep -q .; then
            "$TC_CMD" qdisc del dev "$device" root 2>/dev/null
        fi
        "$TC_CMD" qdisc replace dev "$device" root handle "$LEAF_HANDLE" fq_codel 2>/dev/null || {
            log_line "fq-codel-add-failed-$device"
            return 1
        }
    fi
    return 0
}

ensure_ifb_redirect() {
    ifb_existed=0
    if ! "$IP_CMD" link show "$IFB_NAME" >/dev/null 2>&1; then
        record_pending_shaping ifb "$IFB_NAME" || return 1
        "$IP_CMD" link add "$IFB_NAME" type ifb 2>/dev/null || {
            log_line "ifb-add-failed"
            return 1
        }
    else
        ifb_existed=1
        # A fixed interface name is shared namespace, not an ownership token.
        # Adopt it only when our exact redirect or surviving signature proves
        # that its queue belongs to devmon.
        if ! shaping_redirect_present && ! shaping_marker_owned_ifb \
            && ! pending_shaping_has ifb "$IFB_NAME"; then
            log_line "ifb-foreign"
            return 1
        fi
    fi
    "$IP_CMD" link set "$IFB_NAME" up 2>/dev/null
    if ! "$TC_CMD" qdisc show dev "$wan_device" ingress 2>/dev/null | grep -q ingress; then
        record_pending_shaping ingress "$wan_device" || return 1
        "$TC_CMD" qdisc add dev "$wan_device" handle ffff: ingress 2>/dev/null || {
            log_line "ingress-add-failed"
            return 1
        }
    fi
    if ! shaping_redirect_present; then
        redirect_dump=$("$TC_CMD" filter show dev "$wan_device" parent ffff: 2>/dev/null)
        redirect_priorities=$(printf '%s\n' "$redirect_dump" | awk '
            $1 == "filter" {
                for (i = 2; i < NF; i++) {
                    if ($i == "pref" || $i == "prio") {
                        p = $(i + 1)
                        gsub(/[^0-9]/, "", p)
                        if (p != "") seen[p] = 1
                        break
                    }
                }
            }
            END {
                for (p in seen) printf "%s\n", p
            }
        ')
        foreign_priority=""
        for redirect_prio in $redirect_priorities; do
            case "$redirect_prio" in
                60) stats_redirect_owned || foreign_priority=$redirect_prio ;;
                *) foreign_priority=$redirect_prio ;;
            esac
            [ -z "$foreign_priority" ] || break
        done
        if [ -n "$foreign_priority" ]; then
            log_line "mirred-busy"
            if [ "$ifb_existed" = 0 ]; then
                "$IP_CMD" link del dev "$IFB_NAME" 2>/dev/null \
                    || { note_kernel_error "shaping-ifb-delete"; return 1; }
                "$IP_CMD" link show "$IFB_NAME" >/dev/null 2>&1 \
                    && { note_kernel_error "shaping-ifb-release-readback"; return 1; }
                forget_pending_shaping ifb "$IFB_NAME" || return 1
            fi
            return 1
        fi
        # The statistics engine may own the known private redirect at priority
        # 60. One mirred action consumes the packet, so shaping replaces that
        # exact object. Any other priority, including the failed v0.12.3 direct
        # counter at 20, is foreign here and makes shaping fail closed.
        if [ -n "${stats_redirect_handle:-}" ] && stats_redirect_owned; then
            "$TC_CMD" filter del dev "$wan_device" parent ffff: protocol all prio 60 \
                handle "$stats_redirect_handle" u32 2>/dev/null \
                || { note_kernel_error "stats-redirect-delete"; return 1; }
            stats_redirect_owned && { note_kernel_error "stats-redirect-release-readback"; return 1; }
        fi
        record_pending_shaping redirect "$wan_device" 800::10 || return 1
        "$TC_CMD" filter add dev "$wan_device" parent ffff: protocol all prio 10 handle 800::10 u32 \
            match u32 0 0 action mirred egress redirect dev "$IFB_NAME" 2>/dev/null || {
            log_line "mirred-add-failed"
            return 1
        }
    fi
    return 0
}

apply_shaping() {
    if [ -s "$SHAPING_PENDING_FILE" ]; then
        teardown_shaping || { note_kernel_error "shaping-pending-release"; return 1; }
    fi
    if [ -s "$SQM_STATE_FILE" ]; then
        read -r previous_enabled previous_wan previous_down previous_up < "$SQM_STATE_FILE" || :
        if [ "$previous_enabled" = 1 ] && [ "$previous_wan" != "$wan_device" ]; then
            teardown_shaping || return 1
        fi
    fi
    if [ "$shaping_enabled" != "1" ]; then
        # Release the shaper only when something of ours is actually there.
        # Calling teardown unconditionally would issue tc/ip writes on every
        # reconcile of a box that never enabled shaping, which is the same
        # "disabled is not free" churn the block path is guarded against.
        shaping_present || return 0
        teardown_shaping
        return $?
    fi
    [ -n "$wan_device" ] || { note_error "shaping-no-wan"; return 1; }
    if shaping_matches_kernel; then
        return 0
    fi

    if [ "$effective_down_kbit" -gt 0 ] 2>/dev/null; then
        ensure_ifb_redirect || return 1
        ensure_shaper "$IFB_NAME" "$effective_down_kbit" || return 1
    else
        # Effective downlink rate zero means this engine owns no downlink
        # shaper. A separate per-device statistics redirect may legitimately
        # occupy the same ingress hook, so release only our priority/device.
        release_down_shaping || return 1
    fi

    if [ "$total_up_kbit" -gt 0 ] 2>/dev/null; then
        if "$TC_CMD" qdisc show dev "$wan_device" 2>/dev/null \
            | grep -q "htb $HTB_HANDLE" \
            && ! shaping_marker_owned_wan && ! pending_shaping_has root "$wan_device"; then
            note_error "shaping-foreign-up"
            return 1
        fi
        ensure_shaper "$wan_device" "$total_up_kbit" || return 1
    else
        release_up_shaping || return 1
    fi

    printf '%s' "$(applied_signature)" > "$SQM_STATE_FILE" 2>/dev/null \
        || { note_kernel_error "shaping-state"; return 1; }
    rm -f "$SHAPING_PENDING_FILE" || { note_kernel_error "shaping-pending-release"; return 1; }
    log_line "shaping applied down=${effective_down_kbit}kbit up=${total_up_kbit}kbit on $wan_device"
    return 0
}

release_up_shaping() {
    release_up_dump=$("$TC_CMD" qdisc show dev "$wan_device" 2>/dev/null) \
        || { note_kernel_error "shaping-up-readback"; return 1; }
    if ! shaping_marker_owned_wan; then
        if [ -s "$SQM_STATE_FILE" ]; then
            read -r release_enabled release_wan release_down release_up < "$SQM_STATE_FILE" || :
            if [ "$release_enabled" = 1 ] && [ "$release_wan" = "$wan_device" ] \
                && [ "${release_up:-0}" -gt 0 ] 2>/dev/null \
                && printf '%s\n' "$release_up_dump" | grep -q "htb $HTB_HANDLE"; then
                note_kernel_error "shaping-up-release-ownership-drift"
                return 1
            fi
        fi
        return 0
    fi
    "$TC_CMD" qdisc del dev "$wan_device" root handle "$HTB_HANDLE" 2>/dev/null \
        || { note_kernel_error "shaping-up-delete"; return 1; }
    release_up_dump=$("$TC_CMD" qdisc show dev "$wan_device" 2>/dev/null) \
        || { note_kernel_error "shaping-up-readback"; return 1; }
    if printf '%s\n' "$release_up_dump" | grep -q "htb $HTB_HANDLE"; then
        note_kernel_error "shaping-up-release-readback"
        return 1
    fi
    return 0
}

release_down_shaping() {
    release_filter_dump=$("$TC_CMD" filter show dev "$wan_device" parent ffff: 2>/dev/null) \
        || { note_kernel_error "shaping-filter-readback"; return 1; }
    owned_redirect=0
    owned_ifb=0
    shaping_redirect_present && owned_redirect=1
    shaping_marker_owned_ifb && owned_ifb=1
    if [ "$owned_ifb" = 0 ] && [ -s "$SQM_STATE_FILE" ] \
        && "$IP_CMD" link show "$IFB_NAME" >/dev/null 2>&1; then
        read -r release_enabled release_wan release_down release_up < "$SQM_STATE_FILE" || :
        if [ "$release_enabled" = 1 ] && [ "$release_wan" = "$wan_device" ] \
            && [ "${release_down:-0}" -gt 0 ] 2>/dev/null; then
            note_kernel_error "shaping-down-release-ownership-drift"
            return 1
        fi
    fi
    if [ "$owned_ifb" = 0 ] && grep -q "^rate $IFB_NAME " "$SHAPING_PENDING_FILE" 2>/dev/null \
        && "$IP_CMD" link show "$IFB_NAME" >/dev/null 2>&1; then
        note_kernel_error "shaping-down-release-ownership-drift"
        return 1
    fi
    [ "$owned_redirect" = "1" ] || [ "$owned_ifb" = "1" ] || return 0
    if [ "$owned_redirect" = "1" ]; then
        "$TC_CMD" filter del dev "$wan_device" parent ffff: protocol all prio 10 \
            handle "$shaping_redirect_handle" u32 2>/dev/null \
            || { note_kernel_error "shaping-redirect-delete"; return 1; }
        shaping_redirect_present \
            && { note_kernel_error "shaping-redirect-release-readback"; return 1; }
    fi
    release_filter_dump=$("$TC_CMD" filter show dev "$wan_device" parent ffff: 2>/dev/null) \
        || { note_kernel_error "shaping-filter-readback"; return 1; }
    if printf '%s\n' "$release_filter_dump" | awk -v ifb="$IFB_NAME" '
        {for(i=1;i<=NF;i++) if($i=="device" || $i=="dev") {value=$(i+1); sub(/[)]$/, "", value); if(value==ifb) found=1}}
        END {exit !found}
    '; then
        note_kernel_error "shaping-ifb-foreign-reference"
        return 1
    fi
    release_ingress_dump=$("$TC_CMD" qdisc show dev "$wan_device" ingress 2>/dev/null) \
        || { note_kernel_error "shaping-ingress-readback"; return 1; }
    if ! printf '%s\n' "$release_filter_dump" | grep -q '^filter ' \
        && printf '%s\n' "$release_ingress_dump" | grep -q ingress; then
        "$TC_CMD" qdisc del dev "$wan_device" ingress 2>/dev/null \
            || { note_kernel_error "shaping-ingress-delete"; return 1; }
        release_ingress_dump=$("$TC_CMD" qdisc show dev "$wan_device" ingress 2>/dev/null) \
            || { note_kernel_error "shaping-ingress-readback"; return 1; }
        if printf '%s\n' "$release_ingress_dump" | grep -q ingress; then
            note_kernel_error "shaping-ingress-release-readback"
            return 1
        fi
    fi
    # Deleting the owned IFB releases its root and link together. Keeping the
    # root until that operation succeeds preserves the ownership readback for
    # a retry after an ip failure.
    if "$IP_CMD" link show "$IFB_NAME" >/dev/null 2>&1; then
        "$IP_CMD" link del dev "$IFB_NAME" 2>/dev/null \
            || { note_kernel_error "shaping-ifb-delete"; return 1; }
        if "$IP_CMD" link show "$IFB_NAME" >/dev/null 2>&1; then
            note_kernel_error "shaping-ifb-release-readback"
            return 1
        fi
    fi
    return 0
}

teardown_shaping() {
    teardown_current_wan=$wan_device
    release_shaping_rc=0
    if [ -s "$SQM_STATE_FILE" ]; then
        read -r teardown_enabled teardown_wan teardown_down teardown_up < "$SQM_STATE_FILE" || :
        case "$teardown_wan" in ''|*[!a-zA-Z0-9._-]*) note_kernel_error "shaping-owner-invalid"; return 1 ;; esac
        [ "$teardown_enabled" != 1 ] || wan_device=$teardown_wan
    fi
    if [ -n "${wan_device:-}" ] \
        && { [ -s "$SQM_STATE_FILE" ] || [ ! -s "$SHAPING_PENDING_FILE" ]; }; then
        release_down_shaping || release_shaping_rc=1
        release_up_shaping || release_shaping_rc=1
    fi
    wan_device=$teardown_current_wan
    if [ "$release_shaping_rc" = 0 ] && [ -s "$SHAPING_PENDING_FILE" ]; then
        release_pending_shaping || release_shaping_rc=1
    fi
    [ "$release_shaping_rc" = "0" ] || return 1
    : > "$SQM_STATE_FILE" 2>/dev/null
    rm -f "$AUTORATE_RATE_FILE" "$AUTORATE_STATE_FILE" 2>/dev/null
    return 0
}

release_pending_shaping() {
    # Keep the entire journal until every known object is absent. Successfully
    # removed objects are harmless on retry and failed objects keep their source.
    for pending_kind in redirect root ingress ifb; do
        while read -r pending_type pending_device pending_handle; do
            [ "$pending_type" = "$pending_kind" ] || continue
            case "$pending_device" in ''|*[!a-zA-Z0-9._-]*) note_kernel_error "shaping-owner-invalid"; return 1 ;; esac
            case "$pending_type" in
                redirect)
                    pending_dump=$("$TC_CMD" filter show dev "$pending_device" parent ffff: 2>/dev/null) || return 1
                    if printf '%s\n' "$pending_dump" | grep -Fq "fh $pending_handle "; then
                        pending_owned=$(printf '%s\n' "$pending_dump" | redirect_handles 10 "$IFB_NAME")
                        [ "$pending_owned" = "$pending_handle" ] \
                            || { note_kernel_error "shaping-pending-redirect-drift"; return 1; }
                        "$TC_CMD" filter del dev "$pending_device" parent ffff: protocol all prio 10 \
                            handle "$pending_handle" u32 2>/dev/null || return 1
                        pending_dump=$("$TC_CMD" filter show dev "$pending_device" parent ffff: 2>/dev/null) || return 1
                        printf '%s\n' "$pending_dump" | grep -Fq "fh $pending_handle " && return 1
                    fi
                    ;;
                root)
                    if [ "$pending_device" = "$IFB_NAME" ] \
                        && ! "$IP_CMD" link show "$pending_device" >/dev/null 2>&1; then
                        continue
                    fi
                    read_shaper_qdiscs "$pending_device" || return 1
                    if [ "$shaper_root_found" = 1 ]; then
                        [ "$shaper_root_present" = 1 ] || return 1
                        "$TC_CMD" qdisc del dev "$pending_device" root handle "$HTB_HANDLE" 2>/dev/null || return 1
                        read_shaper_qdiscs "$pending_device" || return 1
                        [ "$shaper_root_found" = 0 ] || return 1
                    fi
                    ;;
                ingress)
                    pending_dump=$("$TC_CMD" filter show dev "$pending_device" parent ffff: 2>/dev/null) || return 1
                    if ! printf '%s\n' "$pending_dump" | grep -q '^filter '; then
                        pending_ingress=$("$TC_CMD" qdisc show dev "$pending_device" ingress 2>/dev/null) || return 1
                        if printf '%s\n' "$pending_ingress" | grep -q ingress; then
                            "$TC_CMD" qdisc del dev "$pending_device" ingress 2>/dev/null || return 1
                        fi
                    fi
                    ;;
                ifb)
                    pending_wans=$(awk '$1=="redirect" {print $2}' "$SHAPING_PENDING_FILE")
                    for pending_wan in $pending_wans; do
                        pending_dump=$("$TC_CMD" filter show dev "$pending_wan" parent ffff: 2>/dev/null) || return 1
                        if printf '%s\n' "$pending_dump" | grep -Fq "device $pending_device)"; then
                            note_kernel_error "shaping-pending-ifb-reference"
                            return 1
                        fi
                    done
                    if "$IP_CMD" link show "$pending_device" >/dev/null 2>&1; then
                        "$IP_CMD" link del dev "$pending_device" 2>/dev/null || return 1
                        "$IP_CMD" link show "$pending_device" >/dev/null 2>&1 && return 1
                    fi
                    ;;
            esac
        done < "$SHAPING_PENDING_FILE"
    done
    rm -f "$SHAPING_PENDING_FILE" || return 1
}

# ------------------------------------------------------------- qdma/hqos ---

# Write-line form of one qdma_txq dump:
#   <scheduler> <min_en> <min_kbps> <max_en> <max_kbps> <weight> <resv>
# The driver parses exactly these seven integers; a line whose fields landed
# in the wrong order would silently install the wrong shaper, so every write
# goes through check_txq_line first.
txq_line() {
    "$CAT_CMD" "$HNAT_DIR/qdma_txq$1" 2>/dev/null | awk '
        /^scheduler:/ { s = $2 }
        /^hw resv:/   { r = $3 }
        /^max /       { men = $2; mrate = $3; weight = $4 }
        /^min /       { nen = $2; nrate = $3 }
        END {
            if (s == "" || men == "" || r == "" || nen == "")
                exit 1
            printf "%d %d %d %d %d %d %d\n", s, nen, nrate, men, mrate, weight, r
        }
    '
}

check_txq_line() {
    printf '%s\n' "$1" | awk '
        NF != 7 { exit 1 }
        { for (i = 1; i <= NF; i++) if ($i !~ /^[0-9]+$/) exit 1 }
        { ok = 1 }
        END { exit ok ? 0 : 1 }
    '
}

# The driver resolves rates as mantissa(<=127) x 10^exp, so comparisons must
# use the quantised readback value, not the raw request.
#
# Avoid exponentiation here because some BusyBox awk builds omit math support.
# Repeated multiplication also keeps the conversion easy to inspect.
quantise_rate() {
    awk -v r="$1" 'BEGIN {
        e = 0
        while (r > 127) { r = int(r / 10); e++ }
        p = 1
        while (e > 0) { p = p * 10; e-- }
        printf "%d", r * p
    }'
}

save_txq_baseline() {
    qid="$1"
    # Written once and never overwritten: a run that starts from an
    # already-modified queue must not turn that state into "original".
    if [ -f "$STATE_DIR/txq$qid.baseline" ]; then
        check_txq_line "$(cat "$STATE_DIR/txq$qid.baseline" 2>/dev/null)"
        return $?
    fi
    [ ! -e "$STATE_DIR/txq$qid.baseline" ] || return 1
    line=$(txq_line "$qid") || return 1
    check_txq_line "$line" || return 1
    if ! printf '%s' "$line" > "$STATE_DIR/txq$qid.baseline.tmp" 2>/dev/null \
        || ! mv "$STATE_DIR/txq$qid.baseline.tmp" "$STATE_DIR/txq$qid.baseline" 2>/dev/null; then
        rm -f "$STATE_DIR/txq$qid.baseline.tmp" 2>/dev/null
        return 1
    fi
    return 0
}

write_txq() {
    qid="$1"
    line="$2"
    check_txq_line "$line" || {
        note_error "txq-malformed-$qid"
        return 1
    }
    printf '%s\n' "$line" > "$HNAT_DIR/qdma_txq$qid" 2>/dev/null || {
        note_kernel_error "txq-write-$qid"
        return 1
    }
    return 0
}

# Capped: keep scheduler/min/resv from the live readback, add the max rate
# with weight 4 (the value MTK's own shaper enable uses). Uncapped: restore
# the saved pristine baseline verbatim; synthesising "no cap" instead would
# leave our own weight/resv edits behind.
rate_line() {
    qid="$1"
    want="$2"
    if [ "$want" -le 0 ]; then
        [ -f "$STATE_DIR/txq$qid.baseline" ] || return 1
        cat "$STATE_DIR/txq$qid.baseline"
        return 0
    fi
    base=$(txq_line "$qid")
    [ -n "$base" ] || return 1
    set -- $base
    # Field order is the driver's: <scheduler> <min_en> <min_kbit> <max_en>
    # <max_kbit> <weight> <resv>. The scheduler must travel through verbatim
    # from the live readback ($1); writing the qid there instead would silently
    # re-program which scheduler feeds the queue, which is how the first draft
    # of this function differed from the validated probe.
    printf '%s %s %s 1 %s 4 %s\n' "$1" "$2" "$3" "$want" "$7"
}

capped_matches() {
    qid="$1"
    want="$2"
    line=$(txq_line "$qid") || return 1
    set -- $line
    [ "$4" = "1" ] || return 1
    [ "$5" = "$(quantise_rate "$want")" ] || return 1
    return 0
}

qos_state() {
    # The debugfs read handler prints the value to the kernel log; trigger it
    # with a cat, then read it back out of dmesg. Called only on transitions,
    # never from the steady-state predicate (it would spam the kernel log).
    [ -r "$HNAT_DIR/qos_toggle" ] || { printf '0'; return 0; }
    qos_readback=$("$CAT_CMD" "$HNAT_DIR/qos_toggle" 2>/dev/null) || return 1
    case "$qos_readback" in 0|1|2) printf '%s' "$qos_readback"; return 0 ;; esac
    dmesg 2>/dev/null | grep -E "value=[0-9]+, H?[Qq]oS" | tail -1 | sed -n 's/.*value=\([0-9]*\).*/\1/p'
}

# Which MARK form this kernel accepts. --set-xmark touches only the low four
# bits and is preferred so unrelated mark users keep their bits; --set-mark
# clobbers the whole mark and is the fallback. Probed once into a
# private mangle chain (nothing traverses it) and cached.
MARK_MODE=""
detect_mark_mode() {
    [ -z "$MARK_MODE" ] || return 0
    if [ -f "$MARK_MODE_FILE" ]; then
        cached=$(cat "$MARK_MODE_FILE" 2>/dev/null)
        case "$cached" in
            xmark|mark) MARK_MODE="$cached"; return 0 ;;
        esac
    fi
    "$IPTABLES_CMD" -t mangle -N "$PROBE_CHAIN" 2>/dev/null
    if "$IPTABLES_CMD" -t mangle -L "$PROBE_CHAIN" -n >/dev/null 2>&1; then
        if "$IPTABLES_CMD" -t mangle -A "$PROBE_CHAIN" -d 127.0.0.1 -j MARK --set-xmark 1/0xf 2>/dev/null; then
            MARK_MODE="xmark"
        else
            MARK_MODE="mark"
        fi
        "$IPTABLES_CMD" -t mangle -F "$PROBE_CHAIN" 2>/dev/null
        "$IPTABLES_CMD" -t mangle -X "$PROBE_CHAIN" 2>/dev/null
    else
        MARK_MODE="mark"
    fi
    printf '%s' "$MARK_MODE" > "$MARK_MODE_FILE" 2>/dev/null
    log_line "mark mode: $MARK_MODE"
    return 0
}

mark_arg_for() {
    if [ "$MARK_MODE" = "xmark" ]; then
        printf '%s' "--set-xmark"
    else
        printf '%s' "--set-mark"
    fi
}

mark_value_for() {
    if [ "$MARK_MODE" = "xmark" ]; then
        printf '%s/0xf' "$1"
    else
        printf '%s' "$1"
    fi
}

# ----------------------------------------------------------- blocks + kick ---

# Emit "cidr\tmac" only for blocks confirmed in the kernel.
# It feeds the manual kick subcommand and the apply path: every full apply
# re-reads the HNAT table against the currently blocked addresses. That read
# costs one pass over a debugfs text file, and once the first kill has landed
# it finds nothing to delete, so a steady block never writes to the table.
blocked_set_from_applied() {
    awk -F'\t' '$1 == "block" { print $5 "\t" $6 }' "$APPLIED_FILE" 2>/dev/null | sort -u
}

# Delete the HNAT (PPE0) entries whose tuples contain any blocked address.
# Supported kernel interface: `echo "3 <entry_idx>" > hnat_entry` deletes one
# entry immediately; only BIND entries matter (partial entries cannot carry
# traffic yet). Bounded to 128 deletes per pass so a pathological table cannot
# spin this loop.
kick_flows() {
    set_file="$1"
    [ -s "$set_file" ] || return 0
    [ -d "$HNAT_DIR" ] || return 0
    kick_count=0
    : > "$KICK_PENDING_FILE" || { note_kernel_error "kick-pending-state"; return 1; }
    [ -f "$HNAT_DIR/all_entry" ] && [ -r "$HNAT_DIR/all_entry" ] \
        || { note_kernel_error "kick-entry-read"; return 1; }

    awk -F'\t' -v entry_file="$HNAT_DIR/all_entry" '
        # Every loop variable is declared as an extra function parameter: awk
        # has no block scope, and a bare `i` inside ipnum() would overwrite the
        # caller'"'"'s `i`. That bug made the address loop exit after one
        # iteration, so no entry ever matched and the kick silently did
        # nothing.
        function ipnum(s,   o, i) {
            if (s !~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/) return -1
            split(s, o, ".")
            for (i = 1; i <= 4; i++) if ((o[i] + 0) > 255) return -1
            return ((o[1] * 256 + o[2]) * 256 + o[3]) * 256 + o[4]
        }
        BEGIN {
            c = 0
            while ((set_read = getline line < ARGV[1]) > 0) {
                split(line, f, "\t")
                split(f[1], p, "/")
                first = ipnum(p[1])
                if (first < 0) continue
                bits = (p[2] == "" ? 32 : p[2] + 0)
                if (bits < 0 || bits > 32) continue
                # Host bits by repeated doubling because some BusyBox awk builds
                # omit exponentiation support.
                size = 1
                bitn = 32 - bits
                while (bitn > 0) { size = size * 2; bitn-- }
                c++
                cidr_first[c] = first - (first % size)
                cidr_last[c] = cidr_first[c] + size - 1
            }
            if (set_read < 0) exit 1
            ARGV[1] = ""
            # Re-point the real input: the caller passed the entry file as the
            # second argument through -v, so read it explicitly instead.
            deleted = 0
            while ((entry_read = getline row < entry_file) > 0) {
                if (row !~ /state=BIND/) continue
                # Real all_entry lines look like
                #   index=1070 state=BIND 192.0.2.10:18507->203.0.113.8:443
                # Match the numeric index token used by the debugfs output.
                if (row !~ /index=[0-9]+/) continue
                split(row, all, /[^0-9.]+/)
                hit = 0
                for (i = 1; i <= length(all) && !hit; i++) {
                    v = ipnum(all[i])
                    if (v < 0) continue
                    for (j = 1; j <= c; j++) {
                        if (v >= cidr_first[j] && v <= cidr_last[j]) { hit = 1; break }
                    }
                }
                if (!hit) continue
                idx = ""
                if (match(row, /index=[0-9]+/)) {
                    idx = substr(row, RSTART + 6, RLENGTH - 6)
                }
                if (idx == "") continue
                print idx
                deleted++
                if (deleted > 128) { print "more"; break }
            }
            if (entry_read < 0) exit 1
        }
    ' "$set_file" > "$KICK_INDEX_FILE.tmp" 2>/dev/null \
        && mv "$KICK_INDEX_FILE.tmp" "$KICK_INDEX_FILE" \
        || { note_kernel_error "kick-entry-read"; return 1; }

    kick_count=0
    while IFS= read -r entry_index; do
        [ -n "$entry_index" ] || continue
        if [ "$entry_index" = more ] || [ "$kick_count" -ge 128 ]; then
            note_kernel_error "kick-budget-pending"
            return 1
        fi
        printf '3 %s\n' "$entry_index" > "$HNAT_DIR/hnat_entry" 2>/dev/null \
            || { note_kernel_error "kick-entry-write"; return 1; }
        kick_count=$((kick_count + 1))
    done < "$KICK_INDEX_FILE"
    rm -f "$KICK_PENDING_FILE" || { note_kernel_error "kick-pending-release"; return 1; }
    return 0
}

run_kick_for_set() {
    set_file="$1"
    kick_count=0
    kick_flows "$set_file"
    kick_rc=$?
    kick_epoch=$($DATE_CMD '+%s' 2>/dev/null || echo 0)
    if [ "${kick_count:-0}" -gt 0 ]; then
        log_line "kicked ${kick_count} established flow(s) for blocked address(es)"
    fi
    printf '%s' "$kick_count" > "$STATE_DIR/kick.count" 2>/dev/null \
        && printf '%s' "$kick_epoch" > "$STATE_DIR/kick.epoch" 2>/dev/null \
        || { note_kernel_error "kick-result-state"; return 1; }
    return "$kick_rc"
}

# --------------------------------------------------------- qos enforcement ---

ensure_qos_chain() {
    if ! "$IPTABLES_CMD" -t mangle -L "$QOS_CHAIN" -n >/dev/null 2>&1; then
        "$IPTABLES_CMD" -t mangle -N "$QOS_CHAIN" 2>/dev/null || {
            note_error "qos-chain-create"
            return 1
        }
    fi
    "$IPTABLES_CMD" -t mangle -F "$QOS_CHAIN" 2>/dev/null \
        || { note_kernel_error "qos-chain-flush"; return 1; }

    qos_hook_copies=$("$IPTABLES_CMD" -t mangle -S FORWARD 2>/dev/null \
        | grep -c -- " -j ${QOS_CHAIN}\$")
    case "$qos_hook_copies" in ''|*[!0-9]*) qos_hook_copies=0 ;; esac
    while [ "$qos_hook_copies" -gt 1 ]; do
        "$IPTABLES_CMD" -t mangle -D FORWARD -j "$QOS_CHAIN" 2>/dev/null \
            || { note_kernel_error "qos-hook-delete"; return 1; }
        qos_hook_copies=$((qos_hook_copies - 1))
    done
    if [ "$qos_hook_copies" -lt 1 ]; then
        # Appended using the supported probe layout; one hook only.
        "$IPTABLES_CMD" -t mangle -A FORWARD -j "$QOS_CHAIN" 2>/dev/null || {
            note_error "qos-chain-hook"
            return 1
        }
    fi
    return 0
}

remove_qos_chain() {
    while "$IPTABLES_CMD" -t mangle -C FORWARD -j "$QOS_CHAIN" 2>/dev/null; do
        qos_hook_before=$("$IPTABLES_CMD" -t mangle -S FORWARD 2>/dev/null) \
            || { note_kernel_error "qos-hook-readback"; return 1; }
        "$IPTABLES_CMD" -t mangle -D FORWARD -j "$QOS_CHAIN" 2>/dev/null \
            || { note_kernel_error "qos-hook-delete"; return 1; }
        qos_hook_after=$("$IPTABLES_CMD" -t mangle -S FORWARD 2>/dev/null) \
            || { note_kernel_error "qos-hook-readback"; return 1; }
        if [ "$qos_hook_after" = "$qos_hook_before" ]; then
            note_kernel_error "qos-hook-release-readback"
            return 1
        fi
    done
    if "$IPTABLES_CMD" -t mangle -L "$QOS_CHAIN" -n >/dev/null 2>&1; then
        "$IPTABLES_CMD" -t mangle -F "$QOS_CHAIN" 2>/dev/null \
            && "$IPTABLES_CMD" -t mangle -X "$QOS_CHAIN" 2>/dev/null \
            || { note_kernel_error "qos-chain-delete"; return 1; }
        if "$IPTABLES_CMD" -t mangle -L "$QOS_CHAIN" -n >/dev/null 2>&1; then
            note_kernel_error "qos-chain-release-readback"
            return 1
        fi
    fi
    return 0
}

# Restore every queue this engine capped, from its saved pristine baseline.
restore_capped_queues() {
    [ -f "$QOS_APPLIED_FILE" ] || return 0
    restore_qos_rc=0
    : > "$QOS_APPLIED_FILE.tmp" \
        || { note_kernel_error "qos-release-state"; return 1; }
    while IFS="$(printf '\t')" read -r qid _rate; do
        [ -n "$qid" ] || continue
        if [ "${1:-}" = "keep-expected" ] \
            && grep -q "^$qid$(printf '\t')" "$QOS_EXPECTED_FILE" 2>/dev/null; then
            printf '%s\t%s\n' "$qid" "$_rate" >> "$QOS_APPLIED_FILE.tmp" || return 1
            continue
        fi
        line=$(rate_line "$qid" 0 2>/dev/null)
        if ! check_txq_line "$line" \
            || ! write_txq "$qid" "$line" \
            || [ "$(txq_line "$qid")" != "$line" ]; then
            note_kernel_error "txq-restore-$qid"
            printf '%s\t%s\n' "$qid" "$_rate" >> "$QOS_APPLIED_FILE.tmp" || return 1
            restore_qos_rc=1
        fi
    done < "$QOS_APPLIED_FILE"
    mv "$QOS_APPLIED_FILE.tmp" "$QOS_APPLIED_FILE" 2>/dev/null \
        || { note_kernel_error "qos-release-state"; return 1; }
    [ -s "$QOS_APPLIED_FILE" ] || rm -f "$QOS_APPLIED_FILE" 2>/dev/null
    return "$restore_qos_rc"
}

disable_qos_toggle() {
    # Only touch the toggle when this engine actually enabled it: writing 0
    # unconditionally on every stop would clobber a value another tool set.
    [ -f "$STATE_DIR/qos.prev" ] || return 0
    prev=$(cat "$STATE_DIR/qos.prev" 2>/dev/null)
    case "$prev" in
        0|1|2) ;;
        *) note_kernel_error "qos-toggle-baseline"; return 1 ;;
    esac
    if ! printf '%s\n' "$prev" > "$HNAT_DIR/qos_toggle" 2>/dev/null \
        || [ "$(qos_state)" != "$prev" ]; then
        note_kernel_error "qos-toggle-release"
        return 1
    fi
    rm -f "$STATE_DIR/qos.prev" 2>/dev/null
    return 0
}

# Apply the Q lines: one queue cap per distinct qid, one MARK rule per
# expanded address block. The chain is rebuilt only when the plan changed or
# drifted, so a steady state performs zero writes here, like everywhere else.
apply_qos() {
    wanted_q=$(count_plan_lines Q)
    if [ "$wanted_q" -eq 0 ]; then
        if [ -f "$QOS_APPLIED_FILE" ] || [ -f "$STATE_DIR/qos.prev" ] \
            || "$IPTABLES_CMD" -t mangle -L "$QOS_CHAIN" -n >/dev/null 2>&1; then
            remove_qos_chain || return 1
            restore_capped_queues || return 1
            disable_qos_toggle || return 1
            log_line "qos groups released (no active caps)"
        fi
        : > "$QOS_EXPECTED_FILE" 2>/dev/null
        return 0
    fi

    [ "$qid_pool" -gt 0 ] || { note_error "qos-no-hardware"; return 1; }
    detect_mark_mode
    ensure_qos_chain || return 1

    if [ ! -f "$STATE_DIR/qos.prev" ]; then
        qos_previous=$(qos_state)
        case "$qos_previous" in 0|1|2) ;; *) note_kernel_error "qos-toggle-baseline"; return 1 ;; esac
        printf '%s\n' "$qos_previous" > "$STATE_DIR/qos.prev" 2>/dev/null \
            || { note_kernel_error "qos-toggle-baseline"; return 1; }
    fi
    if ! printf '1\n' > "$HNAT_DIR/qos_toggle" 2>/dev/null \
        || [ "$(qos_state)" != "1" ]; then
        note_kernel_error "qos-toggle-write"
        return 1
    fi

    : > "$QOS_EXPECTED_FILE"
    while IFS="$(printf '\t')" read -r kind _index qid rate cidr _mac; do
        [ "$kind" = "Q" ] || continue
        [ -n "$qid" ] || continue
        grep -q "^$qid$(printf '\t')" "$QOS_EXPECTED_FILE" 2>/dev/null || \
            printf '%s\t%s\n' "$qid" "$rate" >> "$QOS_EXPECTED_FILE"

        save_txq_baseline "$qid" || { note_kernel_error "txq-baseline-$qid"; continue; }
        # Record possible ownership before the first hardware write, so a later
        # readback/MARK failure still has a baseline and queue entry to release.
        if ! grep -q "^$qid$(printf '\t')" "$QOS_APPLIED_FILE" 2>/dev/null; then
            printf '%s\t%s\n' "$qid" "$rate" >> "$QOS_APPLIED_FILE" 2>/dev/null \
                || { note_kernel_error "qos-cap-state-$qid"; continue; }
        fi
        if ! capped_matches "$qid" "$rate"; then
            line=$(rate_line "$qid" "$rate") || { note_error "txq-line-$qid"; continue; }
            write_txq "$qid" "$line" || continue
            if ! capped_matches "$qid" "$rate"; then
                # One retry: the first write can race a driver reset.
                write_txq "$qid" "$line" || continue
                capped_matches "$qid" "$rate" \
                    || { note_kernel_error "txq-cap-readback-$qid"; continue; }
            fi
        fi

        mark_val=$(mark_value_for "$qid")
        mark_arg=$(mark_arg_for)
        "$IPTABLES_CMD" -t mangle -A "$QOS_CHAIN" -d "$cidr" \
            -j MARK "$mark_arg" "$mark_val" 2>/dev/null || {
            note_kernel_error "qos-mark-$cidr"
            continue
        }
    done < "$PLAN_FILE"

    # Anything we capped in a previous plan that is no longer wanted goes back
    # to its baseline, so a removed rule releases its queue immediately.
    restore_capped_queues keep-expected || return 1
    qos_matches_kernel || { note_kernel_error "qos-readback"; return 1; }
    [ "$kernel_write_failed" = "0" ]
}

qos_matches_kernel() {
    wanted_q=$(count_plan_lines Q)
    if [ "$wanted_q" -eq 0 ]; then
        "$IPTABLES_CMD" -t mangle -L "$QOS_CHAIN" -n >/dev/null 2>&1 && return 1
        [ ! -s "$QOS_APPLIED_FILE" ] && [ ! -f "$STATE_DIR/qos.prev" ] || return 1
        return 0
    fi
    "$IPTABLES_CMD" -t mangle -L "$QOS_CHAIN" -n >/dev/null 2>&1 || return 1
    qos_rules=$("$IPTABLES_CMD" -t mangle -S "$QOS_CHAIN" 2>/dev/null) || return 1
    qos_mode=$(cat "$MARK_MODE_FILE" 2>/dev/null)
    printf '%s\n' "$qos_rules" | awk -v chain="$QOS_CHAIN" -v mode="$qos_mode" '
        function number(raw,    n, i, digit) {
            if (raw ~ /^[0-9]+$/) return raw + 0
            if (raw !~ /^0x[0-9a-fA-F]+$/) return -1
            n = 0
            for (i = 3; i <= length(raw); i++) {
                digit = index("0123456789abcdef", tolower(substr(raw, i, 1))) - 1
                n = n * 16 + digit
            }
            return n
        }
        FILENAME != "-" { split($0, plan, "\t"); if (plan[1] == "Q") { want[plan[5]]=plan[3]+0; count++ } next }
        $1 == "-A" {
            split($8, mark, "/")
            mask = mark[2] == "" ? 4294967295 : number(mark[2])
            expected_mask = mode == "xmark" ? 15 : 4294967295
            if (NF != 8 || $2 != chain || $3 != "-d" || $5 != "-j" || $6 != "MARK" ||
                ($7 != "--set-xmark" && $7 != "--set-mark") || !($4 in want) || seen[$4]++ ||
                number(mark[1]) != want[$4] || mask != expected_mask) bad=1
            installed++
        }
        END { exit bad || installed != count }
    ' "$PLAN_FILE" - || return 1
    qos_hooks=$("$IPTABLES_CMD" -t mangle -S FORWARD 2>/dev/null) || return 1
    printf '%s\n' "$qos_hooks" | awk -v chain="$QOS_CHAIN" '
        { for (i=1; i<NF; i++) if ($i == "-j" && $(i+1) == chain) {
            count++; if (NF != 4 || $1 != "-A" || $2 != "FORWARD" || $3 != "-j") bad=1
        } }
        END { exit bad || count != 1 }
    ' || return 1
    # Every queue cap this plan wants must still read back as capped at the
    # quantised rate. This costs one debugfs read per active group; typical
    # rule sets have one to three.
    [ -f "$QOS_EXPECTED_FILE" ] || return 1
    while IFS="$(printf '\t')" read -r qid rate; do
        [ -n "$qid" ] || continue
        capped_matches "$qid" "$rate" || return 1
    done < "$QOS_EXPECTED_FILE"
    return 0
}

# ------------------------------------------------------------ steady state ---

net_matches_kernel() {
    [ ! -f "$KICK_PENDING_FILE" ] || return 1
    [ -f "$PLAN_APPLIED_FILE" ] || return 1
    [ "$(cat "$PLAN_FILE" 2>/dev/null)" = "$(cat "$PLAN_APPLIED_FILE" 2>/dev/null)" ] || return 1

    # The predicate has to be symmetric. Checking only the enabled half means a
    # switch turned OFF can never reach the release path: the plan still
    # matches its cache, the enabled checks are skipped, and apply returns
    # "steady" with the chain (or the queues) still in the kernel. That is how
    # a switch that says "off" keeps enforcing.
    if [ "$block_enabled" = "1" ]; then
        wanted_blocks=$(count_plan_lines B)
        [ "$(installed_block_count)" = "$wanted_blocks" ] || return 1
        # The hook requirement depends on whether anything is being blocked.
        # Requiring a hook while zero rules are active would never be
        # satisfiable (the apply path removes the chain in that case), and an
        # unsatisfiable predicate is a reconcile loop that re-runs every
        # interval forever: the churn class this engine exists to avoid.
        if [ "$wanted_blocks" -gt 0 ]; then
            [ "$(block_hook_copies_now)" = "1" ] || return 1
            block_selectors_match || return 1
        else
            [ "$(block_hook_copies_now)" = "0" ] || return 1
        fi
    else
        block_present && return 1
    fi

    if [ "$shaping_enabled" = "1" ]; then
        shaping_matches_kernel || return 1
    else
        shaping_present && return 1
    fi

    qos_matches_kernel || return 1
    return 0
}

# -------------------------------------------------------------- reconcile ---

apply_net() {
    if ! rate_lock_acquire; then
        printf 'devmon-net: writer lock timed out\n' >&2
        return 1
    fi
    if [ "${net_starting:-0}" = 1 ]; then
        if ! advance_net_generation; then
            rate_lock_release
            return 1
        fi
        net_generation=$lifecycle_generation
        net_starting=0
    elif [ -z "$net_generation" ]; then
        if ! read_net_generation; then
            rate_lock_release
            return 1
        fi
        net_generation=$lifecycle_generation
    elif ! current_net_generation; then
        rate_lock_release
        return 1
    fi
    apply_net_locked
    local apply_rc=$?
    rate_lock_release
    return "$apply_rc"
}

apply_net_locked() {
    load_config

    if [ "$engine" != "net" ] && [ "${DEVMON_NET_FORCE:-0}" != "1" ]; then
        # Never enforce under engine=legacy: the legacy engines own those
        # objects, and two writers means whichever reconciles second deletes
        # the other's queues. stop/status/plan stay reachable for rollback.
        log_line "refusing apply: engine=$engine (set devmon.main.engine=net)"
        publish_status "disabled"
        return 1
    fi

    compute_plan || { publish_status "error"; return 1; }
    plan_summary
    apply_autorate_state_before=$(cat "$AUTORATE_STATE_FILE" 2>/dev/null)
    prepare_autorate
    rate_state_locked=0
    if [ "$autorate_enabled" = "1" ] && [ "$shaping_enabled" = "1" ]; then
        if ! rate_lock_acquire; then
            note_error "rate-lock-timeout"
            publish_status "error"
            return 1
        fi
        rate_state_locked=1
        # A manual setrate may have completed while planning decoded the rule
        # set. Adopt that explicitly confirmed value before comparing the kernel
        # or applying a stale adaptive decision.
        if [ "$total_down_kbit" -gt 0 ]; then
            adopt_external_rate_if_changed "$autorate_file_before" || :
        fi
        # Range edits and an external setrate are serialized by the same lock.
        # Compare the raw saved rate above, then enforce the current range.
        if [ "$total_down_kbit" -gt 0 ]; then
            [ "$effective_down_kbit" -ge "$autorate_min_kbit" ] \
                || effective_down_kbit=$autorate_min_kbit
            [ "$effective_down_kbit" -le "$autorate_max_kbit" ] \
                || effective_down_kbit=$autorate_max_kbit
        fi
    fi

    if net_matches_kernel; then
        if ! record_autorate_success; then
            restore_quick_autorate_state "$apply_autorate_state_before" \
                || note_kernel_error "autorate-state-rollback"
            [ "$rate_state_locked" = "0" ] || rate_lock_release
            publish_status "error"
            return 1
        fi
        [ "$rate_state_locked" = "0" ] || rate_lock_release
        publish_status "active"
        return $?
    fi

    # Order matters: REJECT before kick (a killed flow must not be able to
    # re-establish), shaping before groups (the total ceiling exists first),
    # and everything before the plan is recorded as applied.
    #
    # A shaping failure must not abort the rest of the pass. Blocking a device
    # is an enforcement action with its own switch, so a broken ifb/qdisc would
    # otherwise silently stop enforcing it. The failure still sets the kernel
    # write flag, which keeps this plan out of the applied cache (so the next
    # pass retries) and surfaces "shaping-failed" in status.json.
    if ! apply_shaping; then
        kernel_write_failed=1
        note_error "shaping-failed"
    fi
    if [ "$block_enabled" = "1" ]; then
        if [ "$(count_plan_lines B)" -gt 0 ]; then
            ensure_block_chain || {
                [ "$rate_state_locked" = "0" ] || rate_lock_release
                publish_status "error"
                return 1
            }
            : > "$APPLIED_FILE"
            while IFS="$(printf '\t')" read -r kind index cidr mac; do
                [ "$kind" = "B" ] || continue
                ensure_block_rule "$cidr" "$mac" \
                    && printf 'block\t-\t%s\t-\t%s\t%s\n' "$index" "$cidr" "$mac" >> "$APPLIED_FILE"
            done < "$PLAN_FILE"
            prune_unwanted_blocks || kernel_write_failed=1
            block_selectors_match || { note_kernel_error "block-selector-readback"; }
        else
            # Nothing active: release the chain, but only if it is there.
            # Unconditionally issuing -D/-F/-X on a box that never enabled
            # blocking would be a kernel write on every reconcile cycle.
            block_present && remove_block_chain
            : > "$APPLIED_FILE"
        fi
    else
        block_present && remove_block_chain
        : > "$APPLIED_FILE"
    fi

    apply_qos || kernel_write_failed=1

    # Kill the established flows of every blocked address. This runs on each
    # full apply (never in steady state), which closes two gaps at once: a
    # device that was just blocked loses its running download, and a flow that
    # was established while the chain had been wiped by a firewall reload is
    # killed too. After the first pass no matching BIND entry is left, so the
    # read finds nothing and writes nothing.
    blocked_set_from_applied > "$BLOCKED_SET_FILE"
    if [ "$block_enabled" = "1" ] && [ -s "$BLOCKED_SET_FILE" ]; then
        run_kick_for_set "$BLOCKED_SET_FILE" || kernel_write_failed=1
    else
        rm -f "$KICK_PENDING_FILE" || note_kernel_error "kick-pending-release"
    fi

    if [ "$kernel_write_failed" -eq 0 ]; then
        if ! record_autorate_success; then
            if [ "$autorate_file_before" -gt 0 ] \
                && [ "$effective_down_kbit" != "$autorate_file_before" ]; then
                rollback_live_down_rate "$autorate_file_before" || :
            fi
            restore_quick_autorate_state "$apply_autorate_state_before" \
                || note_kernel_error "autorate-state-rollback"
            : > "$PLAN_APPLIED_FILE" 2>/dev/null
        else
            cat "$PLAN_FILE" > "$PLAN_APPLIED_FILE" 2>/dev/null
            log_line "applied: blocks=$(count_plan_lines B) groups=$(count_plan_lines Q) shaping=$shaping_enabled"
        fi
    else
        : > "$PLAN_APPLIED_FILE" 2>/dev/null
    fi
    [ "$rate_state_locked" = "0" ] || rate_lock_release
    publish_status "active" || return 1
    [ "$kernel_write_failed" = "0" ]
}

teardown_all() {
    load_config
    teardown_rc=0
    if remove_qos_chain; then
        if restore_capped_queues; then
            disable_qos_toggle || teardown_rc=1
        else
            teardown_rc=1
        fi
    else
        teardown_rc=1
    fi
    remove_block_chain || teardown_rc=1
    teardown_shaping || teardown_rc=1
    [ "$teardown_rc" = "0" ] || return 1
    : > "$PLAN_APPLIED_FILE" 2>/dev/null
    : > "$APPLIED_FILE" 2>/dev/null
    : > "$QOS_EXPECTED_FILE" 2>/dev/null
    : > "$BLOCKED_SET_FILE" 2>/dev/null
    rm -f "$STATE_DIR/kick.idx" 2>/dev/null
    rm -f "$AUTORATE_RATE_FILE" "$AUTORATE_STATE_FILE" 2>/dev/null
    return 0
}

# ------------------------------------------------------------------ status ---

json_escape_field() {
    # Return in the current shell: status publication used to fork a pipeline
    # for every field, including duplicates in the two compatibility views.
    json_rest=$1
    json_escaped=""
    while :; do
        case "$json_rest" in
            *\\*)
                json_escaped="$json_escaped${json_rest%%\\*}\\\\"
                json_rest=${json_rest#*\\}
                ;;
            *) json_escaped="$json_escaped$json_rest"; break ;;
        esac
    done
    json_rest=$json_escaped
    json_escaped=""
    while :; do
        case "$json_rest" in
            *\"*)
                json_escaped="$json_escaped${json_rest%%\"*}\\\""
                json_rest=${json_rest#*\"}
                ;;
            *) json_escaped="$json_escaped$json_rest"; break ;;
        esac
    done
}

read_aqm_stats() (
    aqm_device=$1
    [ -n "$aqm_device" ] || { printf '0 0 0'; return 0; }
    "$TC_CMD" -s qdisc show dev "$aqm_device" 2>/dev/null | awk '
        /^qdisc fq_codel / { active = 1; next }
        /^qdisc / { active = 0 }
        active && $1 == "Sent" {
            sent = $2 + 0
            packets = $4 + 0
            copy = $0
            gsub(/[(),]/, " ", copy)
            n = split(copy, f, /[[:space:]]+/)
            for (i = 1; i < n; i++)
                if (f[i] == "dropped") dropped += f[i + 1] + 0
        }
        active && $1 == "drops" { dropped += $2 + 0 }
        END { printf "%.0f %.0f %.0f", sent, packets, dropped }
    '
)

publish_status() {
    state="$1"
    now_epoch=$($DATE_CMD '+%s' 2>/dev/null || echo 0)

    block_state="disabled"
    wanted_blocks=0
    if [ "${block_enabled:-0}" = "1" ]; then
        wanted_blocks=$(count_plan_lines B)
        if [ "$wanted_blocks" -gt 0 ]; then block_state="active"; else block_state="idle"; fi
    fi
    installed_blocks=0
    observed_blocks_json=""
    block_readback_error=false
    block_status_snapshot=""
    if "$IPTABLES_CMD" -L "$BLOCK_CHAIN" -n >/dev/null 2>&1; then
        block_status_snapshot=$("$IPTABLES_CMD" -S "$BLOCK_CHAIN" 2>/dev/null) \
            || block_readback_error=true
    else
        # A failed chain read is only confirmed absence when the table itself
        # can be read and contains no declaration of that chain.
        block_table_snapshot=$("$IPTABLES_CMD" -S 2>/dev/null) || block_readback_error=true
        if printf '%s\n' "$block_table_snapshot" | grep -q "^-N $BLOCK_CHAIN\$"; then
            block_readback_error=true
        fi
    fi
    resolve_block_hook
    block_hook_snapshot=$("$IPTABLES_CMD" -S "$BLOCK_HOOK" 2>/dev/null) \
        || block_readback_error=true
    block_hook_copies=$(printf '%s\n' "$block_hook_snapshot" | awk -v chain="$BLOCK_CHAIN" '
        $1 == "-A" && NF == 4 && $3 == "-j" && $4 == chain { count++ }
        END { print count+0 }
    ')
    if [ "$block_readback_error" = false ]; then
        installed_blocks=$(printf '%s\n' "$block_status_snapshot" | awk '$1 == "-A" {n++} END {print n+0}')
        if ! parse_block_rules > "$STATE_DIR/blocks.observed" <<EOF
$block_status_snapshot
EOF
        then
            note_error "block-status-observation-write"
            printf 'devmon-net: block-status-observation-write\n' >&2
            return 1
        fi
        observed_rows=$(cat "$STATE_DIR/blocks.observed" 2>/dev/null) || {
            note_error "block-status-observation-read"
            printf 'devmon-net: block-status-observation-read\n' >&2
            return 1
        }
        observed_partial=0
        while IFS="$(printf '\t')" read -r observed_number observed_cidr observed_mac observed_wan observed_target observed_full observed_extra; do
            [ -n "$observed_number" ] || continue
            [ "$observed_full" = 1 ] || observed_partial=1
            observed_full_json=false
            [ "$observed_full" != 1 ] || observed_full_json=true
            [ "$observed_extra" != - ] || observed_extra=""
            json_escape_field "$observed_cidr"; observed_cidr_json=$json_escaped
            json_escape_field "$observed_mac"; observed_mac_json=$json_escaped
            json_escape_field "$observed_wan"; observed_wan_json=$json_escaped
            json_escape_field "$observed_target"; observed_target_json=$json_escaped
            json_escape_field "$observed_extra"; observed_extra_json=$json_escaped
            [ -z "$observed_blocks_json" ] || observed_blocks_json="$observed_blocks_json,"
            observed_blocks_json="$observed_blocks_json{\"detail\":\"$observed_cidr_json\",\"mac\":\"$observed_mac_json\",\"wan_dev\":\"$observed_wan_json\",\"target\":\"$observed_target_json\",\"full_scope\":$observed_full_json,\"extra_matches\":\"$observed_extra_json\"}"
        done <<EOF
$observed_rows
EOF
    fi
    if [ "$block_readback_error" = true ] || [ "$installed_blocks" != "$wanted_blocks" ] \
        || [ "${observed_partial:-0}" != 0 ]; then
        block_state="error"
    elif [ "$wanted_blocks" -gt 0 ] && [ "$block_hook_copies" != "1" ]; then
        block_state="error"
    fi
    if [ "$kernel_write_failed" != "0" ] \
        && { [ "$installed_blocks" -gt 0 ] || [ "$block_hook_copies" -gt 0 ]; }; then
        block_state="error"
    fi

    shaping_state="disabled"
    down_aqm_sent=0; down_aqm_packets=0; down_aqm_dropped=0
    up_aqm_sent=0; up_aqm_packets=0; up_aqm_dropped=0
    if [ "${shaping_enabled:-0}" = "1" ]; then
        if [ "${effective_down_kbit:-0}" -le 0 ] 2>/dev/null \
            && [ "${total_up_kbit:-0}" -le 0 ] 2>/dev/null; then
            shaping_state="enabled-zero-rate"
        elif shaping_matches_kernel; then
            shaping_state="active"
        else
            shaping_state="error"
        fi
    fi
    if [ "$kernel_write_failed" != "0" ] && shaping_present; then
        shaping_state="error"
    fi
    if [ "$shaping_state" = "active" ] \
        && [ "${effective_down_kbit:-0}" -gt 0 ] 2>/dev/null; then
        down_shaper="$IFB_NAME"
        down_aqm=$(read_aqm_stats "$IFB_NAME")
        [ -n "$down_aqm" ] || down_aqm="0 0 0"
        down_aqm_sent=${down_aqm%% *}
        down_aqm_rest=${down_aqm#* }
        down_aqm_packets=${down_aqm_rest%% *}
        down_aqm_dropped=${down_aqm_rest##* }
    else
        down_shaper="-"
    fi
    if [ "$shaping_state" = "active" ] \
        && [ "${total_up_kbit:-0}" -gt 0 ] 2>/dev/null; then
        up_aqm=$(read_aqm_stats "$wan_device")
        [ -n "$up_aqm" ] || up_aqm="0 0 0"
        up_aqm_sent=${up_aqm%% *}
        up_aqm_rest=${up_aqm#* }
        up_aqm_packets=${up_aqm_rest%% *}
        up_aqm_dropped=${up_aqm_rest##* }
    fi
    autorate_rate_epoch=0
    if [ -f "$AUTORATE_RATE_FILE" ]; then
        read -r _ar_published_rate autorate_rate_epoch _rest < "$AUTORATE_RATE_FILE" 2>/dev/null || true
    fi
    case "${autorate_rate_epoch:-}" in ''|*[!0-9]*) autorate_rate_epoch=0 ;; esac

    # The top-level state answers "is anything this engine is configured to do
    # actually in force": active, idle (configured but nothing active yet),
    # disabled (nothing configured), or the explicit error/stopped states.
    groups_active=$(count_plan_lines Q)
    case "$groups_active" in ''|*[!0-9]*) groups_active=0 ;; esac
    if [ "$state" = "stopped" ]; then
        block_state="stopped"
        shaping_state="stopped"
        if [ "$kernel_write_failed" -ne 0 ]; then
            state="error"
            block_state="error"
        fi
    elif [ "$state" = "active" ]; then
        if [ "$shaping_state" = "error" ] || [ "$block_state" = "error" ] \
            || [ "$kernel_write_failed" -ne 0 ]; then
            state="error"
        elif [ "$block_state" = "active" ] || [ "$shaping_state" = "active" ] \
            || [ "$groups_active" -gt 0 ]; then
            state="active"
        elif [ "${block_enabled:-0}" = "1" ] \
            || [ "$shaping_state" = "enabled-zero-rate" ]; then
            state="idle"
        else
            state="disabled"
        fi
    fi

    groups_json=$(awk -F'\t' '
        $1 == "Q" {
            key = $3
            if (!(key in seen)) {
                seen[key] = 1
                order[++n] = key
                rate[key] = $4
            }
            cidrs[key] = (cidrs[key] == "" ? $5 : cidrs[key] " " $5)
        }
        END {
            out = ""
            for (i = 1; i <= n; i++) {
                k = order[i]
                if (out != "") out = out ","
                out = out "{\"qid\":" (k + 0) ",\"down_kbit\":" (rate[k] + 0) \
                    ",\"cidrs\":\"" cidrs[k] "\"}"
            }
            print out
        }
    ' "$PLAN_FILE" 2>/dev/null)

    rules_json=""
    if [ -f "$APPLIED_FILE" ]; then
        rules_json=$(awk -F'\t' '
            BEGIN { out = "" }
            {
                if (out != "") out = out ","
                out = out "{\"kind\":\"" $1 "\",\"dir\":\"" $2 "\",\"rule\":" ($3 + 0) \
                    ",\"minor\":\"" $4 "\",\"detail\":\"" $5 "\",\"mac\":\"" $6 "\"}"
            }
            END { print out }
        ' "$APPLIED_FILE" 2>/dev/null)
    fi

    errors_json=""
    if [ -n "$apply_errors" ]; then
        errors_json=$(printf '%s' "$apply_errors" | awk -F',' '
            BEGIN { out = "" }
            {
                for (i = 1; i <= NF; i++) {
                    if (out != "") out = out ","
                    out = out "\"" $i "\""
                }
            }
            END { print out }
        ')
    fi

    registry_count=0
    if [ -f "/etc/devmon/registry.tsv" ]; then
        registry_count=$(wc -l < "/etc/devmon/registry.tsv" 2>/dev/null || echo 0)
    fi
    case "$registry_count" in ''|*[!0-9]*) registry_count=0 ;; esac

    kick_epoch=$(cat "$STATE_DIR/kick.epoch" 2>/dev/null || echo 0)
    kick_count=$(cat "$STATE_DIR/kick.count" 2>/dev/null || echo 0)
    case "$kick_epoch" in ''|*[!0-9]*) kick_epoch=0 ;; esac
    case "$kick_count" in ''|*[!0-9]*) kick_count=0 ;; esac

    json_escape_field "${BLOCK_TARGET:-unknown}"; block_target_json=$json_escaped
    json_escape_field "${BLOCK_HOOK:-}"; hook_json=$json_escaped
    json_escape_field "$state"; state_json=$json_escaped
    json_escape_field "${wan_device:-}"; wan_json=$json_escaped
    json_escape_field "$down_shaper"; down_json=$json_escaped
    json_escape_field "${autorate_action:-disabled}"; action_json=$json_escaped
    json_escape_field "${autorate_reason:-disabled}"; reason_json=$json_escaped
    json_escape_field "${autorate_detail:-}"; detail_json=$json_escaped
    json_escape_field "${quick_fast_state:-inactive}"; quick_state_json=$json_escaped
    json_escape_field "${autorate_quick_source:-}"; quick_source_json=$json_escaped
    json_escape_field "${quick_wait_helper:-none}"; quick_wait_helper_json=$json_escaped
    status_interval_ms=$(quick_poll_interval_ms "$quick_memory_available_kib")

    mkdir -p "$STATE_DIR" 2>/dev/null || {
        note_error "status-directory"
        printf 'devmon-net: status-directory\n' >&2
        return 1
    }
    {
        printf '{"ts":%s,"engine":"net","state":"%s","wan_dev":"%s"' \
            "$now_epoch" "$state_json" "$wan_json" &&
        printf ',"block":{"enabled":%s,"state":"%s","rules_total":%s,"rules_active":%s,"installed":%s,"target":"%s","hook":"%s"}' \
            "${block_enabled:-0}" "$block_state" "${plan_total:-0}" "${plan_active:-0}" \
            "$installed_blocks" "$block_target_json" "$hook_json" &&
        printf ',"shaping":{"enabled":%s,"state":"%s","down_kbit":%s,"effective_down_kbit":%s,"up_kbit":%s,"down_dev":"%s","aqm":{"down":{"sent_bytes":%s,"sent_packets":%s,"dropped":%s},"up":{"sent_bytes":%s,"sent_packets":%s,"dropped":%s}}}' \
            "${shaping_enabled:-0}" "$shaping_state" "${total_down_kbit:-0}" \
            "${effective_down_kbit:-0}" "${total_up_kbit:-0}" \
            "$down_json" \
            "$down_aqm_sent" "$down_aqm_packets" "$down_aqm_dropped" \
            "$up_aqm_sent" "$up_aqm_packets" "$up_aqm_dropped" &&
        printf ',"autorate":{"enabled":%s,"action":"%s","reason":"%s","min_kbit":%s,"max_kbit":%s,"rtt_threshold_ms":%s,"refractory_s":%s,"rtt_ms":%s,"load_pct":%s,"signal_ts":%s,"detail":"%s","rate_updated_ts":%s,"quick":{"active":%s,"state":"%s","source":"%s","interval_ms":%s,"target_interval_ms":%s,"actual_interval_ms":%s,"wait_helper":"%s","rx_kbit":%s,"busy_until":%s,"last_probe_ts":%s,"probe_ms":%s,"ok":%s,"total":%s,"rtt_ms":%s,"rtt_max_ms":%s,"memory_available_kib":%s}}' \
            "${autorate_enabled:-0}" \
            "$action_json" "$reason_json" \
            "$autorate_min_kbit" "$autorate_max_kbit" "$autorate_rtt_threshold_ms" \
            "$autorate_refractory_s" "${autorate_rtt_ms:-0}" \
            "${autorate_load_pct:-0}" "${autorate_signal_ts:-0}" \
            "$detail_json" "$autorate_rate_epoch" \
            "${autorate_quick_mode:-0}" \
            "$quick_state_json" "$quick_source_json" "$status_interval_ms" \
            "$status_interval_ms" "${quick_wait_actual_ms:-0}" "$quick_wait_helper_json" \
            "${quick_rx_kbit:-0}" "${quick_busy_until:-0}" "${quick_signal_ts:-0}" \
            "${autorate_quick_probe_ms:-0}" "${quick_ok:-0}" "${quick_total:-0}" \
            "${quick_rtt_ms:-0}" "${quick_rtt_max_ms:-0}" \
            "${quick_memory_available_kib:-0}" &&
        printf ',"qos":{"available":%s,"pool":%s,"groups":[%s]}' \
            "$([ "${qid_pool:-0}" -gt 0 ] && echo 1 || echo 0)" "${qid_pool:-0}" "$groups_json" &&
        printf ',"kick":{"last_epoch":%s,"deleted":%s}' "$kick_epoch" "$kick_count" &&
        printf ',"registry_entries":%s' "$registry_count" &&
        printf ',"applied":[%s]' "$rules_json" &&
        printf ',"observed_blocks":[%s],"block_hook_copies":%s,"block_readback_error":%s' \
            "$observed_blocks_json" "$block_hook_copies" "$block_readback_error" &&
        printf ',"errors":[%s]}' "$errors_json"
    } > "$STATUS_TMP" 2>/dev/null && mv "$STATUS_TMP" "$STATUS_JSON" 2>/dev/null || {
        note_error "status-publication"
        printf 'devmon-net: status-publication\n' >&2
        return 1
    }

    # Compatibility views for the existing UI merge: block-shaped and
    # shaping-shaped, written from the same reconcile pass.
    mkdir -p "$BLOCK_VIEW_DIR" "$POLICY_VIEW_DIR" 2>/dev/null || {
        note_error "status-view-directory"
        printf 'devmon-net: status-view-directory\n' >&2
        return 1
    }
    {
        printf '{"ts":%s,"state":"%s","wan_dev":"%s"' \
            "$now_epoch" "$block_state" "$wan_json" &&
        printf ',"rules_total":%s,"rules_active":%s' "${plan_total:-0}" "${plan_active:-0}" &&
        printf ',"verified":{"classes":0,"filters":0,"blocks":%s}' "$installed_blocks" &&
        printf ',"block_target":"%s","registry_entries":%s' "$block_target_json" "$registry_count" &&
        printf ',"applied":[%s]' "$rules_json" &&
        printf ',"observed_blocks":[%s],"block_hook_copies":%s,"block_readback_error":%s' \
            "$observed_blocks_json" "$block_hook_copies" "$block_readback_error" &&
        printf ',"devices":[],"errors":[%s]}' "$errors_json"
    } > "$BLOCK_VIEW_DIR/status.json.tmp" 2>/dev/null \
        && mv "$BLOCK_VIEW_DIR/status.json.tmp" "$BLOCK_VIEW_DIR/status.json" 2>/dev/null || {
        note_error "block-status-publication"
        printf 'devmon-net: block-status-publication\n' >&2
        return 1
    }
    {
        printf '{"ts":%s,"state":"%s"' "$now_epoch" "$shaping_state" &&
        printf ',"enabled":%s,"down_kbit":%s,"effective_down_kbit":%s,"up_kbit":%s' \
            "${shaping_enabled:-0}" "${total_down_kbit:-0}" \
            "${effective_down_kbit:-0}" "${total_up_kbit:-0}" &&
        printf ',"lan_dev":"%s","wan_dev":"%s"' \
            "$down_json" "$wan_json" &&
        printf ',"autorate":{"enabled":%s,"action":"%s","reason":"%s","min_kbit":%s,"max_kbit":%s,"rtt_threshold_ms":%s,"refractory_s":%s,"rtt_ms":%s,"load_pct":%s,"signal_ts":%s,"rate_updated_ts":%s,"quick":{"active":%s,"state":"%s","source":"%s","interval_ms":%s,"target_interval_ms":%s,"actual_interval_ms":%s,"wait_helper":"%s","probe_ms":%s}}' \
            "${autorate_enabled:-0}" \
            "$action_json" "$reason_json" \
            "$autorate_min_kbit" "$autorate_max_kbit" "$autorate_rtt_threshold_ms" \
            "$autorate_refractory_s" "${autorate_rtt_ms:-0}" \
            "${autorate_load_pct:-0}" "${autorate_signal_ts:-0}" "$autorate_rate_epoch" \
            "${autorate_quick_mode:-0}" \
            "$quick_state_json" "$quick_source_json" "$status_interval_ms" \
            "$status_interval_ms" "${quick_wait_actual_ms:-0}" "$quick_wait_helper_json" \
            "${autorate_quick_probe_ms:-0}" &&
        if [ "$shaping_state" = "active" ]; then
            printf ',"devices":[{"dev":"%s","classes":1,"filters":0},{"dev":"%s","classes":1,"filters":0}]' \
                "$IFB_NAME" "${wan_device:-eth1}"
        else
            printf ',"devices":[]'
        fi &&
        printf ',"errors":[%s]}' "$errors_json"
    } > "$POLICY_VIEW_DIR/status.json.tmp" 2>/dev/null \
        && mv "$POLICY_VIEW_DIR/status.json.tmp" "$POLICY_VIEW_DIR/status.json" 2>/dev/null || {
        note_error "policy-status-publication"
        printf 'devmon-net: policy-status-publication\n' >&2
        return 1
    }
    return 0
}

# Wait only the remainder of the caller's deadline. Whole-second waits retain
# BusyBox sleep; fractional waits prefer the shipped native runtime helper.
sleep_for_ms() {
    sleep_ms_value=$1
    quick_wait_helper="shell"
    sleep_whole=$((sleep_ms_value / 1000))
    sleep_fraction=$((sleep_ms_value % 1000))
    if [ "$sleep_fraction" -eq 0 ]; then
        "$SLEEP_CMD" "$sleep_whole" 2>/dev/null || :
    elif [ -x "$RUNTIME_CMD" ] \
        && "$RUNTIME_CMD" sleep-ms "$sleep_ms_value" 2>/dev/null; then
        quick_wait_helper="runtime"
    else
        sleep_arg=$(printf '%s.%03d' "$sleep_whole" "$sleep_fraction")
        if ! "$SLEEP_CMD" "$sleep_arg" 2>/dev/null; then
            "$SLEEP_CMD" "$((sleep_whole + 1))" 2>/dev/null || :
            quick_wait_helper="shell-rounded"
        fi
    fi
}

# The original reconcile loop already woke once per second to notice an
# interface event. Reuse that wake to inspect only /proc/net/dev. Ping processes
# appear only after the receive rate crosses the configured percentage of the
# live rate; after FAST_HOLD_SECONDS without enough traffic the loop returns to
# the ping-free cadence.
wait_for_reconcile() {
    wait_cycle_start_cs=${1:-}
    wait_steps=0
    wait_limit_ms=$((reconcile_interval * 1000))
    wait_start_cs=$wait_cycle_start_cs
    [ -n "$wait_start_cs" ] || wait_start_cs=$(now_mono_centis)
    wait_clock_valid=1
    [ "$wait_start_cs" -gt 0 ] || wait_clock_valid=0
    wait_elapsed_ms=0
    if [ "$wait_clock_valid" = "1" ]; then
        wait_now_cs=$(now_mono_centis)
        if [ "$wait_now_cs" -gt 0 ]; then
            wait_elapsed_ms=$(((wait_now_cs - wait_start_cs) * 10))
            [ "$wait_elapsed_ms" -ge 0 ] || wait_elapsed_ms=0
            wait_deadline_ms=$((wait_start_cs * 10 + wait_limit_ms))
            if [ "$wait_elapsed_ms" -ge "$wait_limit_ms" ]; then
                wait_windows=$((wait_elapsed_ms / wait_limit_ms + 1))
                wait_deadline_ms=$((wait_start_cs * 10 \
                    + wait_windows * wait_limit_ms))
            fi
        else
            wait_clock_valid=0
        fi
    fi
    if [ "$wait_clock_valid" = "0" ]; then
        wait_deadline_ms=0
    fi
    while :; do
        [ "${net_stopping:-0}" = 0 ] || return 0
        if [ -e "$WAKE_FILE" ]; then
            rm -f "$WAKE_FILE" 2>/dev/null
            log_line "woke early: interface event"
            return 0
        fi

        wait_now_cs=$(now_mono_centis)
        if [ "$wait_clock_valid" = "1" ] && [ "$wait_now_cs" -gt 0 ]; then
            wait_remaining_ms=$((wait_deadline_ms - wait_now_cs * 10))
        else
            wait_clock_valid=0
            wait_remaining_ms=$((wait_limit_ms - wait_elapsed_ms))
        fi
        [ "$wait_remaining_ms" -gt 0 ] || break

        # Measure start-to-start, including probe, decision, publication and a
        # slow reconcile between quick windows. Clock reads use a substitution
        # so they cannot overwrite the WAN byte sampler's own timestamp.
        quick_wait_actual_ms=0
        if [ "$wait_clock_valid" = "1" ]; then
            if [ "$quick_cycle_start_cs" -gt 0 ] \
                && [ "$wait_now_cs" -ge "$quick_cycle_start_cs" ]; then
                quick_wait_actual_ms=$(((wait_now_cs - quick_cycle_start_cs) * 10))
            fi
            quick_cycle_start_cs=$wait_now_cs
        else
            quick_cycle_start_cs=0
        fi
        wait_tick_start_cs=$wait_now_cs
        wait_step_ms=1000
        if [ "$autorate_quick_mode" = "1" ]; then
            if quick_tick 1; then
                wait_step_ms=$(quick_poll_interval_ms "$quick_memory_available_kib")
            fi
        else
            if enter_quick_if_busy; then
                wait_step_ms=$(quick_poll_interval_ms "$quick_memory_available_kib")
            fi
        fi

        [ "${net_stopping:-0}" = 0 ] || return 0
        quick_wait_target_ms=$wait_step_ms
        if [ "$wait_clock_valid" = "1" ]; then
            wait_work_end_cs=$(now_mono_centis)
            if [ "$wait_work_end_cs" -ge "$wait_tick_start_cs" ]; then
                wait_work_ms=$(((wait_work_end_cs - wait_tick_start_cs) * 10))
                wait_tick_windows=$((wait_work_ms / wait_step_ms + 1))
                wait_tick_deadline_ms=$((wait_tick_start_cs * 10 \
                    + wait_tick_windows * wait_step_ms))
                [ "$wait_tick_deadline_ms" -le "$wait_deadline_ms" ] \
                    || wait_tick_deadline_ms=$wait_deadline_ms
                wait_sleep_ms=$((wait_tick_deadline_ms - wait_work_end_cs * 10))
            else
                wait_clock_valid=0
                quick_cycle_start_cs=0
                wait_sleep_ms=$wait_step_ms
            fi
        else
            wait_sleep_ms=$wait_step_ms
            [ "$wait_sleep_ms" -le "$wait_remaining_ms" ] \
                || wait_sleep_ms=$wait_remaining_ms
        fi
        [ "$wait_sleep_ms" -gt 0 ] || break
        wait_steps=$((wait_steps + 1))
        sleep_for_ms "$wait_sleep_ms"
        if [ -n "${net_max_wait_steps:-}" ] && [ "$net_max_wait_steps" -gt 0 ] \
            && [ "$wait_steps" -ge "$net_max_wait_steps" ]; then
            break
        fi
        if [ "$wait_clock_valid" = "0" ]; then
            wait_elapsed_ms=$((wait_elapsed_ms + wait_sleep_ms))
        fi
    done
    rm -f "$WAKE_FILE" 2>/dev/null
}

# -------------------------------------------------------------------- main ---

mkdir -p "$STATE_DIR" 2>/dev/null

net_max_wait_steps="${DEVMON_NET_MAX_WAIT_STEPS:-}"
case "$net_max_wait_steps" in ''|*[!0-9]*) net_max_wait_steps="" ;; esac
net_max_apply_passes="${DEVMON_NET_MAX_APPLY_PASSES:-}"
case "$net_max_apply_passes" in ''|*[!0-9]*) net_max_apply_passes="" ;; esac

case "${1:-loop}" in
    apply|kick|setrate)
        exec 8>"${DEVMON_SERVICE_LOCK:-/var/lock/devmon-service.lock}" || exit 1
        flock -s 8 || exit 1
        ;;
esac

case "${1:-loop}" in
    apply)
        apply_errors=""
        apply_error_count=0
        kernel_write_failed=0
        apply_net
        ;;
    plan)
        load_config
        compute_plan && cat "$PLAN_FILE"
        ;;
    kick)
        load_config
        rate_lock_acquire || { printf 'devmon-net: writer lock timed out\n' >&2; exit 1; }
        if [ -s "$BLOCKED_SET_FILE" ]; then
            run_kick_for_set "$BLOCKED_SET_FILE"
            kick_rc=$?
        else
            kick_rc=0
        fi
        rate_lock_release
        exit "$kick_rc"
        ;;
    setrate)
        load_config
        setrate_new="${2:-}"
        case "$setrate_new" in ''|*[!0-9]*) printf 'usage: %s setrate <kbit>\n' "$0" >&2; exit 1 ;; esac
        if ! rate_lock_acquire; then
            printf 'devmon-net: writer lock timed out\n' >&2
            exit 1
        fi
        setrate_old=$(read_last_autorate_rate "$total_down_kbit")
        effective_down_kbit=$setrate_old
        set_live_down_rate "$setrate_old" "$setrate_new" || {
            publish_status "active"
            rate_lock_release
            exit 1
        }
        effective_down_kbit=$setrate_new
        autorate_attempted=1
        if ! record_autorate_success; then
            [ "$setrate_new" = "$setrate_old" ] || rollback_live_down_rate "$setrate_old" || :
            autorate_action="hold"
            autorate_reason="manual-setrate-state-failed"
            publish_status "error"
            rate_lock_release
            exit 1
        fi
        autorate_action="hold"
        autorate_reason="manual-setrate"
        publish_status "active"
        setrate_rc=$?
        rate_lock_release
        exit "$setrate_rc"
        ;;
    stop)
        rate_lock_acquire || { printf 'devmon-net: writer lock timed out\n' >&2; exit 1; }
        advance_net_generation || { rate_lock_release; exit 1; }
        if teardown_all; then
            publish_status "stopped"
            stop_rc=$?
        else
            publish_status "error"
            stop_rc=1
        fi
        rate_lock_release
        exit "$stop_rc"
        ;;
    status)
        [ -f "$STATUS_JSON" ] && cat "$STATUS_JSON" || printf '{"state":"unknown"}\n'
        ;;
    loop)
        exec 8>"${DEVMON_SERVICE_LOCK:-/var/lock/devmon-service.lock}" || exit 1
        flock -s 8 || exit 1
        net_stopping=0
        net_starting=1
        trap 'net_stopping=1' TERM INT HUP
        loop_passes=0
        while [ "$net_stopping" = 0 ]; do
            apply_errors=""
            apply_error_count=0
            kernel_write_failed=0
            cycle_start_cs=$(now_mono_centis)
            apply_net
            [ "$net_stopping" = 0 ] || break
            loop_passes=$((loop_passes + 1))
            if [ -n "$net_max_apply_passes" ] \
                && [ "$loop_passes" -ge "$net_max_apply_passes" ]; then
                break
            fi
            wait_for_reconcile "$cycle_start_cs"
            [ -n "$net_max_wait_steps" ] && break
        done
        ;;
    *)
        printf 'usage: %s {apply|plan|kick|setrate <kbit>|stop|status|loop}\n' "$0" >&2
        exit 1
        ;;
esac

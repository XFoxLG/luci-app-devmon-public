#!/bin/sh
# luci-app-devmon SQM engine: total-bandwidth shaping with flow-level fairness.
#
# Why this exists: hardware offload can forward established flows through the
# fast path, bypassing netfilter. Per-device classification cannot cover every
# bulk flow in that mode, so shaping lives at the tc layer as total-bandwidth
# shaping. Per-flow fairness inside fq_codel keeps latency-sensitive traffic
# responsive while another flow saturates the link.
#
# Topology (the classic SQM shape):
#   downlink: eth1 ingress -mirred-> ifb-wan (one HTB + fq_codel)
#   uplink:   eth1 egress  HTB + fq_codel
# The LAN bridge members carry no qdisc at all.
#
# Constraints honored:
#   * UA2F (mangle NFQUEUE 10010) untouched: this script never writes to
#     mangle/nat and never uses conntrack marks.
#   * The firewall-level flow_offloading switches stay off; HNAT untouched.
#   * Ownership: only our own handles/chains/ifb names are removed.
#
# Usage:
#   devmon-sqm.sh loop     reconcile loop (procd)
#   devmon-sqm.sh apply    reconcile once and exit
#   devmon-sqm.sh stop     remove everything this script owns
#   devmon-sqm.sh status   print the published status JSON

set -u

STATE_DIR="${DEVMON_SQM_DIR:-/tmp/devmon/policy}"
IP_CMD="${DEVMON_IP_CMD:-ip}"
TC_CMD="${DEVMON_TC_CMD:-tc}"
UCI_CMD="${DEVMON_UCI_CMD:-uci}"
DATE_CMD="${DEVMON_DATE_CMD:-date}"

STATUS_JSON="$STATE_DIR/status.json"
STATUS_TMP="$STATE_DIR/status.json.tmp"
LOG_FILE="$STATE_DIR/sqm.log"
# Touched by the hotplug hook when the WAN device or a bridge member appears,
# so a new interface is reconciled within a second instead of at the end of the
# interval.
WAKE_FILE="$STATE_DIR/wake"

HTB_HANDLE="1:"
DEFAULT_CLASS="1:30"
DEFAULT_MINOR="30"
LEAF_HANDLE="110:"
IFB_NAME="${DEVMON_SQM_IFB:-ifb-wan}"
STATE_FILE="$STATE_DIR/sqm.applied"
PENDING_FILE="$STATE_FILE.pending"
NET_ROOT="${DEVMON_SQM_NET_ROOT:-/sys/class/net}"
sqm_errors=""

note_error() {
    [ -n "$sqm_errors" ] && sqm_errors="$sqm_errors,$1" || sqm_errors="$1"
    log_line "$1"
    printf 'devmon-sqm: %s\n' "$1" >&2
}

read_marker() {
    marked_enabled=""; marked_wan=""; marked_down=""; marked_up=""
    [ -s "$1" ] || return 1
    read -r marked_enabled marked_wan marked_down marked_up marked_extra < "$1"
    [ "$marked_enabled" = 1 ] || { note_error "invalid-marker"; return 2; }
    case "$marked_wan" in ''|*[!a-zA-Z0-9._-]*) note_error "invalid-marker-wan"; return 2 ;; esac
    case "$marked_down:$marked_up" in *[!0-9:]*|:*) note_error "invalid-marker-rate"; return 2 ;; esac
    [ -n "$marked_down" ] && [ -n "$marked_up" ] && [ -z "${marked_extra:-}" ] \
        || { note_error "invalid-marker-rate"; return 2; }
    return 0
}

read_qdiscs() {
    if ! "$TC_CMD" qdisc show dev "$1" > "$STATE_DIR/qdiscs.read" 2>/dev/null; then
        "$IP_CMD" link show > "$STATE_DIR/links.read" 2>/dev/null \
            || { note_error "qdisc-read-$1"; return 1; }
        awk -v dev="$1" '$2==dev ":" {found=1} END {exit found}' "$STATE_DIR/links.read" \
            || { note_error "qdisc-read-$1"; return 1; }
        : > "$STATE_DIR/qdiscs.read"
    fi
}

root_present() {
    awk '$1=="qdisc" {
        if($3=="0:" && ($2=="noqueue" || $2=="pfifo_fast" || $2=="fq" || $2=="mq")) next
        for(i=4;i<=NF;i++) if($i=="root") found=1
    } END {exit !found}' "$STATE_DIR/qdiscs.read"
}

root_signature() {
    awk '$1=="qdisc" && $2=="htb" && $3=="1:" {
        root=0; def=""; for(i=4;i<=NF;i++) {if($i=="root") root=1; if($i=="default") def=$(i+1)}
        if(root && (def=="30" || def=="0x30")) found=1
    } END {exit !found}' "$STATE_DIR/qdiscs.read"
}

shaper_structure() {
    device=$1
    read_qdiscs "$device" && root_signature || return 1
    "$TC_CMD" class show dev "$device" > "$STATE_DIR/classes.read" 2>/dev/null \
        || { note_error "class-read-$device"; return 1; }
    awk '$1=="class" && $2=="htb" && $3=="1:30" && $4=="root" {found=1}
        END {exit !found}' "$STATE_DIR/classes.read" || return 1
    awk '$1=="qdisc" && $2=="fq_codel" && $3=="110:" {
        for(i=4;i<NF;i++) if($i=="parent" && $(i+1)=="1:30") found=1
    } END {exit !found}' "$STATE_DIR/qdiscs.read"
}

class_rate_matches() {
    awk -v rate="$1" '
        function kbit(s) {
            if(s ~ /Kbit$/) {sub(/Kbit$/, "",s); return s+0}
            if(s ~ /kbit$/) {sub(/kbit$/, "",s); return s+0}
            if(s ~ /Mbit$/) {sub(/Mbit$/, "",s); return s*1000}
            if(s ~ /Gbit$/) {sub(/Gbit$/, "",s); return s*1000000}
            if(s ~ /bit$/) {sub(/bit$/, "",s); return s/1000}
            return -1
        }
        $1=="class" && $2=="htb" && $3=="1:30" && $4=="root" {
            r=-1; c=-1
            for(i=5;i<NF;i++) {if($i=="rate") r=kbit($(i+1)); if($i=="ceil") c=kbit($(i+1))}
            if(r==rate && c==rate) found=1
        } END {exit !found}
    ' "$STATE_DIR/classes.read"
}

marker_owns_device() {
    owner_dev=$1
    for owner_file in "$STATE_FILE" "$PENDING_FILE"; do
        read_marker "$owner_file" || continue
        if [ "$owner_dev" = "$marked_wan" ] && [ "$marked_up" -gt 0 ]; then return 0; fi
        if [ "$owner_dev" = "$IFB_NAME" ] && [ "$marked_down" -gt 0 ]; then return 0; fi
    done
    return 1
}

validate_owned_tree() {
    tree_dev=$1
    marker_owns_device "$tree_dev" || return 1
    read_qdiscs "$tree_dev" && root_signature || return 1
    "$TC_CMD" class show dev "$tree_dev" > "$STATE_DIR/classes.read" 2>/dev/null \
        || { note_error "class-read-$tree_dev"; return 1; }
    # A partial first build can have no class yet. Every class that is present
    # must still have the published root parent and identifier.
    awk '$1=="class" && !($2=="htb" && $3=="1:30" && $4=="root") {bad=1}
        END {exit bad}' "$STATE_DIR/classes.read" || return 1
    awk '$1=="qdisc" && $4=="parent" && $2!="ingress" {
        if(!($2=="fq_codel" && $3=="110:" && $5=="1:30")) bad=1
    } END {exit bad}' "$STATE_DIR/qdiscs.read" || return 1
    if ! grep -q '^class ' "$STATE_DIR/classes.read"; then
        [ -s "$PENDING_FILE" ]
        return $?
    fi
    for tree_file in "$STATE_FILE" "$PENDING_FILE"; do
        read_marker "$tree_file" || continue
        tree_rate=$marked_down
        [ "$tree_dev" != "$marked_wan" ] || tree_rate=$marked_up
        [ "$tree_rate" -gt 0 ] && class_rate_matches "$tree_rate" && return 0
    done
    return 1
}

read_redirects() {
    "$TC_CMD" filter show dev "$1" parent ffff: > "$STATE_DIR/filters.read" 2>/dev/null \
        || { note_error "filter-read-$1"; return 1; }
    awk -v twin="$2" '
        function valid_handle(value,    parts) {
            if(value !~ /^[0-9a-fA-F]+:[0-9a-fA-F]*:[0-9a-fA-F]+$/) return 0
            split(value, parts, ":")
            return length(parts[1])<=3 && length(parts[2])<=2 && length(parts[3])<=3 && parts[3]~/[1-9a-fA-F]/
        }
        function emit() {
            if(prio==10 && target==twin) {
                if(node_bad || !terminal || !u32 || !valid_handle(handle) || protocol!="all" || matches!=1 || actions!=1) bad=1
                else print handle
            }
        }
        $1=="filter" {
            emit(); prio=""; handle=""; target=""; protocol=""; node_bad=0; terminal=0; u32=0; matches=0; actions=0
            for(i=2;i<=NF;i++) {
                if($i=="pref" || $i=="prio") prio=$(i+1)
                if($i=="fh") handle=$(i+1)
                if($i=="protocol") protocol=$(i+1)
                if($i=="u32") u32=1
                if($i=="terminal") terminal=1
                if($i=="chain" && $(i+1)!=0) node_bad=1
            }
            next
        }
        $1=="match" {
            matches++
            if(NF!=4 || $2!="00000000/00000000" || $3!="at" || $4!=0) node_bad=1
            next
        }
        /action/ {
            actions++
            for(i=1;i<NF;i++) if($i=="device" || $i=="dev") {target=$(i+1); sub(/[)]$/, "",target)}
            if(NF!=10 || $1!="action" || $2!="order" || $3!="1:" || $4!="mirred" ||
                $5!="(Egress" || $6!="Redirect" || $7!="to" || $8!="device" || $10!="stolen" || $9!~/[)]$/) node_bad=1
            next
        }
        NF && $1!="index" && $1!="Sent" && $1!="backlog" && $1!="used" && $1!="installed" {node_bad=1}
        END {emit(); if(bad) exit 1}
    ' "$STATE_DIR/filters.read" > "$STATE_DIR/redirects.read" \
        || { note_error "redirect-owner-$1"; return 1; }
}

release_redirects() {
    redirect_dev=$1; redirect_twin=$2
    read_redirects "$redirect_dev" "$redirect_twin" || return 1
    while read -r redirect_handle; do
        "$TC_CMD" filter del dev "$redirect_dev" parent ffff: protocol all prio 10 \
            handle "$redirect_handle" u32 2>/dev/null \
            || { note_error "redirect-delete-$redirect_dev"; return 1; }
    done < "$STATE_DIR/redirects.read"
    read_redirects "$redirect_dev" "$redirect_twin" || return 1
    [ ! -s "$STATE_DIR/redirects.read" ] || { note_error "redirect-remains-$redirect_dev"; return 1; }
    awk -v twin="$redirect_twin" '
        {for(i=1;i<NF;i++) if($i=="device" || $i=="dev") {target=$(i+1); sub(/[)]$/, "",target); if(target==twin) found=1}}
        END {exit found}
    ' "$STATE_DIR/filters.read" || { note_error "redirect-shared-$redirect_dev"; return 1; }
    if ! grep -q '^filter ' "$STATE_DIR/filters.read"; then
        read_qdiscs "$redirect_dev" || return 1
        if grep -q '^qdisc ingress ' "$STATE_DIR/qdiscs.read"; then
            "$TC_CMD" qdisc del dev "$redirect_dev" ingress 2>/dev/null \
                || { note_error "ingress-delete-$redirect_dev"; return 1; }
        fi
    fi
}

release_root() {
    release_dev=$1
    read_qdiscs "$release_dev" || return 1
    root_present || return 0
    validate_owned_tree "$release_dev" || { note_error "root-owner-$release_dev"; return 1; }
    "$TC_CMD" filter show dev "$release_dev" parent 1: > "$STATE_DIR/root.filters" 2>/dev/null \
        || { note_error "filter-read-$release_dev"; return 1; }
    grep -q '^filter ' "$STATE_DIR/root.filters" \
        && { note_error "root-shared-$release_dev"; return 1; }
    "$TC_CMD" qdisc del dev "$release_dev" root handle "$HTB_HANDLE" 2>/dev/null \
        || { note_error "root-delete-$release_dev"; return 1; }
}

release_downlink() {
    down_wan=$1
    # Validate the twin before disconnecting it, so unknown or shared objects
    # retain their forwarding path and ownership evidence on failure.
    if "$IP_CMD" link show "$IFB_NAME" >/dev/null 2>&1; then
        read_qdiscs "$IFB_NAME" || return 1
        if root_present; then
            validate_owned_tree "$IFB_NAME" || { note_error "ifb-owner-$IFB_NAME"; return 1; }
        fi
        for down_parent in 1: ffff: ffff:fff3; do
            "$TC_CMD" filter show dev "$IFB_NAME" parent "$down_parent" > "$STATE_DIR/ifb.filters" 2>/dev/null \
                || { note_error "filter-read-$IFB_NAME"; return 1; }
            grep -q '^filter ' "$STATE_DIR/ifb.filters" \
                && { note_error "ifb-shared-$IFB_NAME"; return 1; }
        done
        release_redirects "$down_wan" "$IFB_NAME" || return 1
        "$IP_CMD" link del "$IFB_NAME" 2>/dev/null \
            || { note_error "ifb-delete-$IFB_NAME"; return 1; }
    else
        "$IP_CMD" link show > "$STATE_DIR/links.read" 2>/dev/null \
            || { note_error "ifb-read-$IFB_NAME"; return 1; }
        awk -v dev="$IFB_NAME" '$2==dev ":" {found=1} END {exit found}' "$STATE_DIR/links.read" \
            || { note_error "ifb-read-$IFB_NAME"; return 1; }
        release_redirects "$down_wan" "$IFB_NAME"
    fi
}

log_line() {
    [ -d "$STATE_DIR" ] || return 0
    if [ -f "$LOG_FILE" ]; then
        log_size=$(wc -c < "$LOG_FILE" 2>/dev/null || echo 0)
        [ "$((log_size + 0))" -le 16384 ] || : > "$LOG_FILE"
    fi
    printf '%s %s\n' "$($DATE_CMD '+%H:%M:%S' 2>/dev/null || echo '??')" "$1" >> "$LOG_FILE" 2>/dev/null
    return 0
}

load_config() {
    sqm_enabled=$("$UCI_CMD" -q get devmon.policy.enabled 2>/dev/null)
    sqm_enabled=${sqm_enabled:-0}
    wan_device=$("$UCI_CMD" -q get devmon.policy.wan_device 2>/dev/null)
    if [ -z "$wan_device" ]; then
        wan_device=$("$IP_CMD" -4 route show default 2>/dev/null | awk '/dev/ { for (i=1;i<=NF;i++) if ($i=="dev") { print $(i+1); exit } }')
    fi
    case "$wan_device" in
        ''|*[!a-zA-Z0-9._-]*) wan_device="" ;;
    esac
    total_down_kbit=$("$UCI_CMD" -q get devmon.policy.total_down_kbit 2>/dev/null)
    total_down_kbit=${total_down_kbit:-0}
    case "$total_down_kbit" in ''|*[!0-9]*) total_down_kbit=0 ;; esac
    total_up_kbit=$("$UCI_CMD" -q get devmon.policy.total_up_kbit 2>/dev/null)
    total_up_kbit=${total_up_kbit:-0}
    case "$total_up_kbit" in ''|*[!0-9]*) total_up_kbit=0 ;; esac
    reconcile_interval=$("$UCI_CMD" -q get devmon.policy.interval 2>/dev/null)
    reconcile_interval=${reconcile_interval:-20}
    case "$reconcile_interval" in ''|*[!0-9]*) reconcile_interval=20 ;; esac
    [ "$reconcile_interval" -ge 5 ] || reconcile_interval=5
    return 0
}

# The applied-state record: what the kernel was last built to match. Any of
# these changing means the kernel must be rebuilt; comparing this is what
# keeps a steady state free of tc writes.
applied_signature() {
    printf '%s %s %s %s' "$sqm_enabled" "$wan_device" "$total_down_kbit" "$total_up_kbit"
}

sqm_matches_kernel() {
    [ ! -s "$PENDING_FILE" ] || return 1
    [ -f "$STATE_FILE" ] || return 1
    [ "$(cat "$STATE_FILE" 2>/dev/null)" = "$(applied_signature)" ] || return 1

    # The predicate must mirror apply_sqm() exactly: apply installs the objects
    # the configured rates ask for and removes the ones a rate no longer asks
    # for. A predicate that still demands an object the apply path deliberately
    # removed — an upload rate of 0, for example — fails forever, so every
    # cycle rewrites the kernel and reports work that should be a no-op. That
    # rewrite drops live queues, which is the behavior this file exists to
    # avoid.
    [ -n "$wan_device" ] || return 1

    if [ "$total_up_kbit" -gt 0 ] 2>/dev/null; then
        validate_owned_tree "$wan_device" && shaper_structure "$wan_device" && class_rate_matches "$total_up_kbit" || return 1
    fi

    if [ "$total_down_kbit" -gt 0 ] 2>/dev/null; then
        "$IP_CMD" link show "$IFB_NAME" >/dev/null 2>&1 || return 1
        validate_owned_tree "$IFB_NAME" && shaper_structure "$IFB_NAME" && class_rate_matches "$total_down_kbit" || return 1
        read_qdiscs "$wan_device" || return 1
        grep -q '^qdisc ingress ' "$STATE_DIR/qdiscs.read" || return 1
        read_redirects "$wan_device" "$IFB_NAME" || return 1
        [ "$(wc -l < "$STATE_DIR/redirects.read")" -eq 1 ] || return 1
    fi
    return 0
}

# One HTB root with one fq_codel leaf. Rate 0 means "no shaper, just the AQM":
# fq_codel alone still bounds the queue and keeps per-flow fairness, but the
# bottleneck stays wherever it is (the upstream network port), so real latency
# protection only works with a rate below the link's true capacity.
#
# A live tree is only ever changed at the class level. Some target kernels
# reject qdisc changes when an HTB root still has a child qdisc. Update the
# owned class in place instead, and rebuild the root only when it is missing or
# foreign.
ensure_shaper() {
    device="$1"
    rate_kbit="$2"
    [ -n "$device" ] || return 1

    read_qdiscs "$device" || return 1
    if root_present; then
        validate_owned_tree "$device" \
            || { note_error "root-owner-$device"; return 1; }
    else
            "$TC_CMD" qdisc replace dev "$device" root handle "$HTB_HANDLE" htb default "$DEFAULT_MINOR" 2>/dev/null || {
                note_error "htb-add-failed-$device"
                return 1
            }
    fi
        "$TC_CMD" class replace dev "$device" parent "$HTB_HANDLE" classid "$DEFAULT_CLASS" \
            htb rate "${rate_kbit}kbit" ceil "${rate_kbit}kbit" 2>/dev/null || {
            note_error "class-add-failed-$device"
            return 1
        }
        # `replace` rather than `add`: when the root qdisc above was changed
        # instead of replaced, its leaf can still be there, and an `add` then
        # fails with EEXIST — reporting error for a device that is, in fact,
        # correctly shaped, and never writing the state file, so the same
        # rebuild repeats on every cycle.
        if ! awk '$1=="qdisc" && $2=="fq_codel" && $3=="110:" && $4=="parent" && $5=="1:30" {found=1}
            END {exit !found}' "$STATE_DIR/qdiscs.read"; then
            "$TC_CMD" qdisc replace dev "$device" parent "$DEFAULT_CLASS" handle "$LEAF_HANDLE" fq_codel 2>/dev/null || {
                note_error "leaf-add-failed-$device"
                return 1
            }
        fi
    shaper_structure "$device" && class_rate_matches "$rate_kbit" \
        || { note_error "shaper-readback-$device"; return 1; }
}

# The eth1 ingress to ifb redirect carries all downlink bytes into the one
# shaper. Refreshed by delete-then-add because a stale duplicate redirect
# would copy every packet (the failure mode documented in the policy engine).
ensure_ifb_redirect() {
    if "$IP_CMD" link show "$IFB_NAME" >/dev/null 2>&1; then
        marker_owns_device "$IFB_NAME" || { note_error "ifb-owner-$IFB_NAME"; return 1; }
    else
        "$IP_CMD" link add "$IFB_NAME" type ifb 2>/dev/null || {
            note_error "ifb-add-failed"
            return 1
        }
    fi
    "$IP_CMD" link set "$IFB_NAME" up 2>/dev/null || { note_error "ifb-up-failed"; return 1; }
    read_qdiscs "$wan_device" || return 1
    if ! grep -q '^qdisc ingress ' "$STATE_DIR/qdiscs.read"; then
        "$TC_CMD" qdisc add dev "$wan_device" handle ffff: ingress 2>/dev/null || {
            note_error "ingress-add-failed"
            return 1
        }
    fi
    read_redirects "$wan_device" "$IFB_NAME" || return 1
    if [ "$(wc -l < "$STATE_DIR/redirects.read")" -eq 1 ]; then return 0; fi
    while read -r redirect_handle; do
        "$TC_CMD" filter del dev "$wan_device" parent ffff: protocol all prio 10 \
            handle "$redirect_handle" u32 2>/dev/null || { note_error "redirect-delete-$wan_device"; return 1; }
    done < "$STATE_DIR/redirects.read"
    "$TC_CMD" filter add dev "$wan_device" parent ffff: protocol all prio 10 u32 \
        match u32 0 0 action mirred egress redirect dev "$IFB_NAME" 2>/dev/null || {
        note_error "mirred-add-failed"
        return 1
    }
    read_redirects "$wan_device" "$IFB_NAME" || return 1
    [ "$(wc -l < "$STATE_DIR/redirects.read")" -eq 1 ] || { note_error "redirect-readback-$wan_device"; return 1; }
}

remove_legacy_shaping() {
    # One-time migration cleanup: the per-member HTB+cake scaffold and the
    # three per-member ifb twins from the pre-SQM design. Only objects we own
    # by handle/name are removed; a foreign shaper is left alone.
    bridge_members=""
    for member_path in "$NET_ROOT"/br-lan/brif/*; do
        [ -e "$member_path" ] || continue
        member_name=$(basename "$member_path" 2>/dev/null)
        case "$member_name" in
            ''|*[!a-zA-Z0-9._-]*) continue ;;
        esac
        bridge_members="$bridge_members $member_name"
    done
    for member in $bridge_members; do
        legacy_ifb=$(printf 'ifb-%s' "$member" | cut -c1-15)
        if legacy_scaffold "$member"; then
            "$TC_CMD" qdisc del dev "$member" root handle 1: 2>/dev/null \
                || { note_error "legacy-root-delete-$member"; return 1; }
        fi
        [ -z "$sqm_errors" ] || return 1
        legacy_twin_owned=0
        legacy_scaffold "$legacy_ifb" && legacy_twin_owned=1
        [ -z "$sqm_errors" ] || return 1
        read_redirects "$member" "$legacy_ifb" || return 1
        if [ "$legacy_twin_owned" = 1 ] || [ -s "$STATE_DIR/redirects.read" ]; then
            release_redirects "$member" "$legacy_ifb" || return 1
        fi
        if [ "$legacy_twin_owned" = 1 ] && [ "$legacy_ifb" != "$IFB_NAME" ]; then
            "$IP_CMD" link del "$legacy_ifb" 2>/dev/null \
                || { note_error "legacy-ifb-delete-$legacy_ifb"; return 1; }
        fi
    done
    # The WAN device is deliberately not cleaned here. The very first design
    # shaped upload on eth1 under handle 1:, and this engine uses the same
    # handle for the same purpose, so "an htb 1: on the WAN device" is now our
    # own live uplink queue rather than a leftover: deleting it would drop the
    # queues of every active upload on each rebuild. A configuration with no
    # upload rate removes it in apply_sqm()'s own else-branch, and a live rate
    # has ensure_shaper replace it in place.
    return 0
}

legacy_scaffold() {
    legacy_dev=$1
    read_qdiscs "$legacy_dev" || return 1
    awk '$1=="qdisc" && $2=="htb" && $3=="1:" && $4=="root" {
        for(i=5;i<NF;i++) if($i=="default" && ($(i+1)=="2" || $(i+1)=="0x2")) found=1
    }
        END {exit !found}' "$STATE_DIR/qdiscs.read" || return 1
    "$TC_CMD" class show dev "$legacy_dev" > "$STATE_DIR/legacy.classes" 2>/dev/null \
        || { note_error "legacy-class-read-$legacy_dev"; return 1; }
    awk '$1=="class" && $2=="htb" {
        if($3=="1:1" && $4=="root") root=1
        if($3=="1:2" && $4=="parent" && $5=="1:1") def=1
    } END {exit !(root && def)}' "$STATE_DIR/legacy.classes" \
        || { note_error "legacy-root-owner-$legacy_dev"; return 1; }
}

release_marker() {
    release_file=$1
    read_marker "$release_file"
    marker_rc=$?
    [ "$marker_rc" != 1 ] || return 0
    [ "$marker_rc" = 0 ] || return 1
    release_wan=$marked_wan; release_down=$marked_down; release_up=$marked_up
    marker_failed=0
    if [ "$release_down" -gt 0 ]; then release_downlink "$release_wan" || marker_failed=1; fi
    if [ "$release_up" -gt 0 ]; then release_root "$release_wan" || marker_failed=1; fi
    [ "$marker_failed" = 0 ] || return 1
    rm -f "$release_file" || { note_error "marker-remove"; return 1; }
}

preflight_device() {
    preflight_dev=$1
    read_qdiscs "$preflight_dev" || return 1
    root_present || return 0
    validate_owned_tree "$preflight_dev" \
        || { note_error "root-owner-$preflight_dev"; return 1; }
}

reserve_apply() {
    # Kernel writes change class rates before the successful signature moves.
    # Keep the requested tuple beside the previous published tuple so retry can
    # identify either side of an interrupted class update.
    printf '%s' "$(applied_signature)" > "$PENDING_FILE.tmp" && mv "$PENDING_FILE.tmp" "$PENDING_FILE" \
        || { note_error "marker-write"; return 1; }
}

with_sqm_writer() {
    mkdir -p "$(dirname "$STATE_DIR")" || return 1
    exec 7>"${STATE_DIR}.writer.lock" || return 1
    local lock_attempt=0 writer_rc
    until flock -n 7; do
        [ "$lock_attempt" -lt 35 ] || {
            printf 'devmon-sqm: writer lock timed out\n' >&2
            exec 7>&-
            return 1
        }
        lock_attempt=$((lock_attempt + 1))
        sleep 1
    done
    "$@"
    writer_rc=$?
    exec 7>&-
    return "$writer_rc"
}

apply_sqm() {
    with_sqm_writer apply_sqm_locked
}

apply_sqm_locked() {
    sqm_errors=""
    load_config

    if [ "$sqm_enabled" != "1" ]; then
        teardown_locked || { publish_status "error"; return 1; }
        publish_status "disabled"
        return $?
    fi
    if [ -z "$wan_device" ]; then
        note_error "no-wan-device"
        publish_status "error"
        return 1
    fi

    if sqm_matches_kernel; then
        publish_status "active"
        return $?
    fi
    [ -z "$sqm_errors" ] || { publish_status "error"; return 1; }

    remove_legacy_shaping || { publish_status "error"; return 1; }

    # Release the old interface recorded by the published marker, even when
    # current UCI already names a replacement WAN.
    for old_file in "$STATE_FILE" "$PENDING_FILE"; do
        read_marker "$old_file"
        old_rc=$?
        [ "$old_rc" != 2 ] || { publish_status "error"; return 1; }
        [ "$old_rc" = 0 ] || continue
        if [ "$marked_wan" != "$wan_device" ] \
            || { [ "$old_file" = "$PENDING_FILE" ] && [ "$(cat "$old_file")" != "$(applied_signature)" ]; }; then
            release_marker "$old_file" || { publish_status "error"; return 1; }
        else
            if [ "$total_down_kbit" = 0 ] && [ "$marked_down" -gt 0 ]; then
                release_downlink "$marked_wan" || { publish_status "error"; return 1; }
            fi
            if [ "$total_up_kbit" = 0 ] && [ "$marked_up" -gt 0 ]; then
                release_root "$marked_wan" || { publish_status "error"; return 1; }
            fi
        fi
    done

    if [ "$total_up_kbit" -gt 0 ]; then
        preflight_device "$wan_device" || { publish_status "error"; return 1; }
    fi
    if [ "$total_down_kbit" -gt 0 ]; then
        preflight_device "$IFB_NAME" || { publish_status "error"; return 1; }
        if "$IP_CMD" link show "$IFB_NAME" >/dev/null 2>&1; then
            marker_owns_device "$IFB_NAME" || { note_error "ifb-owner-$IFB_NAME"; publish_status "error"; return 1; }
        else
            "$IP_CMD" link show > "$STATE_DIR/links.read" 2>/dev/null \
                || { note_error "ifb-read-$IFB_NAME"; publish_status "error"; return 1; }
            awk -v dev="$IFB_NAME" '$2==dev ":" {found=1} END {exit found}' "$STATE_DIR/links.read" \
                || { note_error "ifb-read-$IFB_NAME"; publish_status "error"; return 1; }
        fi
        read_redirects "$wan_device" "$IFB_NAME" || { publish_status "error"; return 1; }
        awk -v twin="$IFB_NAME" '
            $1=="filter" {prio=""; for(i=2;i<NF;i++) if($i=="pref" || $i=="prio") prio=$(i+1)}
            prio==10 && /Redirect to device/ {for(i=1;i<NF;i++) if($i=="device") {target=$(i+1); sub(/\)$/, "",target); if(target!=twin) bad=1}}
            prio==10 && /redirect dev/ {for(i=1;i<NF;i++) if($i=="dev" && $(i+1)!=twin) bad=1}
            END {exit bad}
        ' "$STATE_DIR/filters.read" || { note_error "redirect-shared-$wan_device"; publish_status "error"; return 1; }
    fi
    reserve_apply || { publish_status "error"; return 1; }

    if [ "$total_down_kbit" -gt 0 ] 2>/dev/null; then
        ensure_ifb_redirect || { publish_status "error"; return 1; }
        ensure_shaper "$IFB_NAME" "$total_down_kbit" || { publish_status "error"; return 1; }
    fi

    if [ "$total_up_kbit" -gt 0 ] 2>/dev/null; then
        ensure_shaper "$wan_device" "$total_up_kbit" || { publish_status "error"; return 1; }
    fi

    mv "$PENDING_FILE" "$STATE_FILE" || { note_error "marker-publish"; publish_status "error"; return 1; }
    log_line "applied down=${total_down_kbit}kbit up=${total_up_kbit}kbit on $wan_device"
    publish_status "active"
    return $?
}

stop_sqm() {
    with_sqm_writer stop_sqm_locked
}

stop_sqm_locked() {
    local stop_failed=0
    teardown_locked || stop_failed=1
    if [ "$stop_failed" = 0 ]; then publish_status "stopped"; else publish_status "error"; fi || stop_failed=1
    return "$stop_failed"
}

teardown_locked() {
    load_config
    teardown_failed=0
    release_marker "$PENDING_FILE" || teardown_failed=1
    release_marker "$STATE_FILE" || teardown_failed=1
    remove_legacy_shaping || teardown_failed=1
    return "$teardown_failed"
}

publish_status() {
    state="$1"
    now_epoch=$("$DATE_CMD" '+%s' 2>/dev/null || echo 0)
    # Only fields this engine owns. The blocking engine publishes its own
    # counts to /tmp/devmon/block/status.json; borrowing those names here made
    # the UI display a block count and a registry size that were constants
    # written into this file, not read back from anything.
    if [ "${total_down_kbit:-0}" -gt 0 ] 2>/dev/null; then
        down_shaper="$IFB_NAME"
    else
        down_shaper="-"
    fi
    down_classes=0; up_classes=0
    if [ "$state" = active ]; then
        [ "${total_down_kbit:-0}" = 0 ] || down_classes=1
        [ "${total_up_kbit:-0}" = 0 ] || up_classes=1
    fi
    errors_json=$(printf '%s' "$sqm_errors" | awk -F, '{for(i=1;i<=NF;i++) if($i!="") {if(n++) printf ","; printf "\"%s\"",$i}}') || return 1
    {
        printf '{"ts":%s,"state":"%s"' "$now_epoch" "$state" &&
        printf ',"lan_dev":"%s","wan_dev":"%s"' "$down_shaper" "${wan_device:-}" &&
        printf ',"devices":[{"dev":"%s","classes":%s,"filters":0},{"dev":"%s","classes":%s,"filters":0}]' \
            "$IFB_NAME" "$down_classes" "${wan_device:-}" "$up_classes" &&
        printf ',"errors":[%s]}' "$errors_json"
    } > "$STATUS_TMP" 2>/dev/null && mv "$STATUS_TMP" "$STATUS_JSON" 2>/dev/null || {
        note_error "status-publication"
        printf 'devmon-sqm: status-publication\n' >&2
        return 1
    }
    return 0
}

mkdir -p "$STATE_DIR" 2>/dev/null

case "${1:-loop}" in
    apply)
        exec 8>"${DEVMON_SERVICE_LOCK:-/var/lock/devmon-service.lock}" || exit 1
        flock -s 8 || exit 1
        ;;
esac

case "${1:-loop}" in
    apply)
        apply_sqm
        ;;
    stop)
        stop_sqm
        ;;
    status)
        [ -f "$STATUS_JSON" ] && cat "$STATUS_JSON" || printf '{"state":"unknown"}\n'
        ;;
    loop)
        exec 8>"${DEVMON_SERVICE_LOCK:-/var/lock/devmon-service.lock}" || exit 1
        flock -s 8 || exit 1
        sqm_stopping=0
        trap 'sqm_stopping=1' TERM INT HUP
        while [ "$sqm_stopping" = 0 ]; do
            apply_sqm
            [ "$sqm_stopping" = 0 ] || break
            load_config
            # Sleep in one-second slices so the wake file can interrupt the
            # wait. The hotplug hook touches it when the WAN device or a bridge
            # member appears, which is what closes the boot window where an
            # interface exists but the shaper has not attached to it yet.
            slept=0
            while [ "$slept" -lt "$reconcile_interval" ]; do
                [ "$sqm_stopping" = 0 ] || break
                if [ -e "$WAKE_FILE" ]; then
                    rm -f "$WAKE_FILE" 2>/dev/null
                    log_line "woke early: interface event"
                    break
                fi
                sleep 1
                slept=$((slept + 1))
            done
            rm -f "$WAKE_FILE" 2>/dev/null
        done
        ;;
    *)
        printf 'usage: %s {apply|stop|status|loop}\n' "$0" >&2
        exit 1
        ;;
esac

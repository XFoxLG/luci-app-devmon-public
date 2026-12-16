#!/bin/sh
# luci-app-devmon blocking engine: per-device and per-group internet blocking.
# BusyBox ash + awk + the iptables command only; no bc, no bash.
#
# "iptables" here means the iptables command on either firewall generation:
# fw3 runs it on the legacy iptables stack, fw4 ships xtables-nft as the
# `iptables` front end, and the blocking rules below use only syntax both
# accept. The one place the generations differ is which chain carries the
# hook, which resolve_block_hook() decides at run time.
#
# Scope: this engine owns exactly one family of kernel objects, the
# DEVMON_BLOCK chain and its single jump from forwarding_rule (fw3) or FORWARD
# (fw4). It does not touch tc. That separation is deliberate:
# total-bandwidth shaping belongs to devmon-sqm.sh, which installs its own HTB
# on the WAN device under the handle this script used to use as well. Two
# engines writing the same handle means whichever reconciles second deletes
# the other's queue, and the failure is invisible until traffic is unshaped in
# the middle of an evening.
#
# Design constraints are explicit and independent of any particular router:
#
#   * Ownership. Teardown only removes objects this script created, identified
#     by a private iptables chain. It never scans for "any interface with HTB"
#     and never deletes a root qdisc it did not add, so a second shaper on the
#     box survives our start/stop. The WAN device is never touched at all.
#   * Blocking is a separate action, never rate 0. A zero rate means no cap in
#     that direction and can never be confused with loss of internet access.
#     The rate half of a rule is not enforced by this engine (see below).
#   * One time predicate. Window evaluation lives in policy.lua and is used by
#     both this daemon and the UI, so an active window cannot be interpreted
#     two different ways.
#   * Verification. After applying, the kernel is read back and the result is
#     published. A running process is never reported as a working rule.
#
# The retired per-member shaping machinery was removed in v0.9.0: the unified
# engine (devmon-net.sh) supersedes it with hardware queue caps. What remains
# of it here is the one-time teardown. stop, and every start, still delete the
# member qdiscs and ifb twins a pre-0.9.0 install could have left behind,
# because a rate limit stranded on a member port is an invisible cap nobody can
# see or undo. Nothing else in this file touches tc on a running system.
#
# Usage:
#   devmon-policy.sh         run the reconcile loop (procd, legacy generation)
#   devmon-policy.sh apply   reconcile the block chain once and exit
#   devmon-policy.sh stop    remove the block chain and any member-port
#                            shaping left behind by the retired design
#   devmon-policy.sh status  print the published status JSON
#   devmon-policy.sh plan    print the computed plan without touching the
#                            kernel (safe to run any time)

set -u

STATE_DIR="${DEVMON_BLOCK_DIR:-/tmp/devmon/block}"
UCI_CMD="${DEVMON_UCI_CMD:-uci}"
IP_CMD="${DEVMON_IP_CMD:-ip}"
TC_CMD="${DEVMON_TC_CMD:-tc}"
IPTABLES_CMD="${DEVMON_IPTABLES_CMD:-iptables}"

# Every iptables call in this script resolves to this wrapper, so a lock held
# by another netfilter user (an fw3 reload, the collector's accounting chain
# refresh, nlbwmon) is waited out instead of aborting the call. Without it a
# lost race makes a block install look failed and the next cycle retries the
# whole plan. An explicit DEVMON_IPTABLES_CMD override still wins, since an
# absolute command path is not named "iptables" and is not intercepted.
iptables() {
    command iptables -w 5 "$@"
}

LUA_BIN="${DEVMON_LUA_BIN:-lua}"
LUA_SCRIPT="${DEVMON_POLICY_LUA:-/usr/lib/lua/devmon/policy.lua}"
DATE_CMD="${DEVMON_DATE_CMD:-date}"

STATUS_JSON="$STATE_DIR/status.json"
STATUS_TMP="$STATE_DIR/status.json.tmp"
PLAN_FILE="$STATE_DIR/plan.tsv"
PLAN_INPUT="$STATE_DIR/plan.in"
# The plan that was last successfully written to the kernel. Comparing against
# it is what keeps a steady state completely free of kernel writes.
PLAN_APPLIED_FILE="$STATE_DIR/plan.applied.tsv"
APPLIED_FILE="$STATE_DIR/applied.tsv"
VERIFY_FILE="$STATE_DIR/verify.tsv"
LOG_FILE="$STATE_DIR/policy.log"
# device_ids referenced by rules, and what each currently resolves to. Rebuilt
# every cycle: that re-resolution is what makes a rule follow a device whose MAC
# and IP have changed.
DEVICE_IDS_FILE="$STATE_DIR/device-ids.txt"
RESOLVE_FILE="$STATE_DIR/resolved.tsv"
# Touched by devmon-identity.sh when a lease event changed something, so a
# rotation is picked up in seconds instead of at the end of the interval.
WAKE_FILE="$STATE_DIR/wake"
IDENTITY_SCRIPT="${DEVMON_IDENTITY_SCRIPT:-/usr/bin/devmon-identity.sh}"

# Fixed identifiers. Everything this script owns carries one of these, which is
# what makes ownership-scoped teardown possible.
QDISC_HANDLE="1:"
# Reserved minors the retired design used; the migration teardown skips them so
# it can never delete the fixed scaffold of a still-running foreign tree.
DEFAULT_MINOR="2"
EXEMPT_MINOR="99"
BLOCK_CHAIN="DEVMON_BLOCK"
# Set by resolve_block_hook(): "forwarding_rule" on fw3, "FORWARD" on fw4.
BLOCK_HOOK=""
# Priority of the per-rule filters the retired design installed; still needed
# by the teardown that clears them from a pre-0.9.0 install.
FILTER_PRIO="10"
# Bridge members carry an ifb twin for upload shaping; the name must stay within
# the 15-character interface limit (ifb-rai0 is 8).
IFB_PREFIX="ifb-"

apply_errors=""
apply_error_count=0
# Set when a kernel write fails, so a failed apply is never recorded as the
# successfully applied plan and the next cycle retries instead of skipping.
kernel_write_failed=0

note_error() {
    apply_error_count=$((apply_error_count + 1))
    [ "$apply_error_count" -le 6 ] || return 0
    if [ -z "$apply_errors" ]; then
        apply_errors="$1"
    else
        apply_errors="$apply_errors,$1"
    fi
}

# A failed kernel write additionally invalidates the applied-plan cache.
note_kernel_error() {
    kernel_write_failed=1
    # A failed write is the one signal that the cached block target may no
    # longer describe this kernel (a module appearing or disappearing changes
    # which -j the current firewall accepts), so the next cycle re-probes instead of
    # retrying the same target forever.
    rm -f "$BLOCK_TARGET_FILE" 2>/dev/null
    note_error "$1"
}

log_line() {
    # Bounded log; a policy engine must not be able to fill /tmp.
    [ -d "$STATE_DIR" ] || return 0
    if [ -f "$LOG_FILE" ]; then
        log_size=$(wc -c < "$LOG_FILE" 2>/dev/null || echo 0)
        [ "$((log_size + 0))" -le 32768 ] || : > "$LOG_FILE"
    fi
    printf '%s %s\n' "$($DATE_CMD '+%H:%M:%S' 2>/dev/null || echo '??')" "$1" >> "$LOG_FILE" 2>/dev/null
    return 0
}

cfg_get() {
    # cfg_get <option> <default> [legacy-section]
    #
    # The blocking switch lives in its own UCI section. It deliberately does
    # NOT fall back to devmon.policy.enabled: that switch means "shape total
    # bandwidth", and an install that turned shaping on must not silently start
    # blocking devices too. Only the WAN device name is inherited, because
    # resolving it twice could disagree between the two engines.
    value=$("$UCI_CMD" -q get "devmon.block.$1" 2>/dev/null)
    if [ -z "$value" ] && [ -n "${3:-}" ]; then
        value=$("$UCI_CMD" -q get "devmon.$3.$1" 2>/dev/null)
    fi
    [ -n "$value" ] || value="$2"
    printf '%s' "$value"
}

load_config() {
    block_enabled=$(cfg_get enabled 0)
    reconcile_interval=$(cfg_get interval 20)
    # Scoping the block to the WAN device is what keeps "no internet" from
    # meaning "cannot reach the router that is blocking me", so a rule with no
    # resolvable WAN device is refused rather than installed unscoped.
    wan_device=$(cfg_get wan_device "" policy)

    # Read for one purpose: the migration teardown that removes member-port
    # qdiscs left behind by a pre-0.9.0 install. Nothing else here uses it.
    lan_device=$(cfg_get lan_device br-lan policy)

    case "$reconcile_interval" in
        ''|*[!0-9]*) reconcile_interval=20 ;;
    esac
    [ "$reconcile_interval" -ge 5 ] || reconcile_interval=5

    # An unset WAN device is resolved from the default route rather than
    # guessed, and a wrong guess would shape the wrong direction.
    if [ -z "$wan_device" ]; then
        wan_device=$("$IP_CMD" -4 route show default 2>/dev/null | awk '/dev/ { for (i=1;i<=NF;i++) if ($i=="dev") { print $(i+1); exit } }')
    fi

    # Reject anything that is not a plain interface name before it can reach a
    # command line.
    case "$lan_device" in
        ''|*[!a-zA-Z0-9._-]*) lan_device="" ;;
    esac
    case "$wan_device" in
        ''|*[!a-zA-Z0-9._-]*) wan_device="" ;;
    esac
}

# ----------------------------------------------------------- shape devices ---

# Enumerate the interfaces the retired per-member design could have shaped on.
# The migration teardown walks exactly these, mirroring how a pre-0.9.0 install
# attached its queues: "auto"/"br-lan" enumerates live bridge members, any other
# value is an explicit interface list.
SHAPE_DEVICES=""
resolve_shape_devices() {
    SHAPE_DEVICES=""
    case "$lan_device" in
        ""|auto|br-lan)
            bridge_name="br-lan"
            [ "$lan_device" = "auto" ] || [ "$lan_device" = "" ] || bridge_name="$lan_device"
            for member_path in /sys/class/net/"$bridge_name"/brif/*; do
                [ -e "$member_path" ] || continue
                member_name=$(basename "$member_path" 2>/dev/null)
                case "$member_name" in
                    ''|*[!a-zA-Z0-9._-]*) continue ;;
                esac
                SHAPE_DEVICES="$SHAPE_DEVICES $member_name"
            done
            ;;
        *)
            # Explicit list: space or comma separated, each token validated.
            for member_name in $(printf '%s' "$lan_device" | tr ',' ' '); do
                case "$member_name" in
                    ''|*[!a-zA-Z0-9._-]*) continue ;;
                esac
                SHAPE_DEVICES="$SHAPE_DEVICES $member_name"
            done
            ;;
    esac
    SHAPE_DEVICES=$(printf '%s' "$SHAPE_DEVICES" | awk '{ $1=$1; print }')
}

# The ifb twin carrying one member's upload shaping. Names stay within the
# 15-character interface limit: "ifb-" + "rai0" is 8, "ifb-" + "eth0" is 8.
# A member whose name would overflow is truncated deterministically so the same
# member always maps to the same ifb.
ifb_name_for() {
    member_name="$1"
    candidate="${IFB_PREFIX}${member_name}"
    if [ "${#candidate}" -le 15 ]; then
        printf '%s' "$candidate"
    else
        printf '%s' "$(printf '%s' "$candidate" | cut -c1-15)"
    fi
}

# ---------------------------------------------------------------- planning ---

# Resolve every device_id used by a rule to the address it currently occupies.
# Produces "<device_id>\t<ip>\t<mac>\t<source>" lines, or
# "<device_id>\t-\t-\t<reason>" when the device cannot be located.
#
# This runs before planning on every cycle, which is what makes a rule follow a
# device across a MAC and IP rotation. It is also why the hook is an
# optimisation rather than a dependency: without it the same resolution still
# happens, just one interval later.
resolve_rule_devices() {
    : > "$RESOLVE_FILE"
    [ -s "$DEVICE_IDS_FILE" ] || return 0
    [ -x "$IDENTITY_SCRIPT" ] || {
        note_error "no-identity-script"
        return 1
    }
    # xargs would re-split on whitespace; device_ids are single tokens by
    # construction, but reading them one per line keeps that guarantee local.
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
    # lookup_resolved_field <device_id> <field-number>
    awk -F'\t' -v want="$1" -v field="$2" '
        $1 == want { print $field; found = 1; exit }
        END { if (!found) print "" }
    ' "$RESOLVE_FILE" 2>/dev/null
}

build_plan_input() {
    : > "$PLAN_INPUT"
    : > "$DEVICE_IDS_FILE"
    now_minutes=$("$DATE_CMD" '+%H %M' 2>/dev/null | awk '{ print ($1 + 0) * 60 + ($2 + 0) }')
    weekday=$("$DATE_CMD" '+%u' 2>/dev/null)
    case "$now_minutes" in ''|*[!0-9]*) now_minutes=0 ;; esac
    case "$weekday" in ''|*[!0-9]*) weekday=1 ;; esac

    # Two passes over the rules: collect the device_ids first so resolution is
    # one call instead of one per rule, then emit the plan input.
    rule_index=0
    while : ; do
        section="devmon.@rule[$rule_index]"
        "$UCI_CMD" -q get "$section" >/dev/null 2>&1 || break
        candidate_id=$("$UCI_CMD" -q get "$section.device_id" 2>/dev/null)
        # Only well-formed ids reach a command line; anything else is left for
        # the planner to reject with a reason.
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

        # Tabs and newlines would corrupt the TSV contract with policy.lua.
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

compute_plan() {
    build_plan_input
    if [ ! -x "$(command -v "$LUA_BIN" 2>/dev/null)" ] && ! command -v "$LUA_BIN" >/dev/null 2>&1; then
        note_error "no-lua"
        : > "$PLAN_FILE"
        return 1
    fi
    if ! "$LUA_BIN" "$LUA_SCRIPT" plan < "$PLAN_INPUT" > "$PLAN_FILE" 2>/dev/null; then
        note_error "plan-failed"
        : > "$PLAN_FILE"
        return 1
    fi
    return 0
}

# ------------------------------------------------------------- enforcement ---

# The ownership check below must decide whether a qdisc line describes the
# ROOT qdisc. The position of that marker is not fixed: `tc qdisc show dev X`
# prints "qdisc htb 1: root refcnt 2", while a global `tc qdisc show` inserts
# "dev <name>" first. Scanning for the token instead of indexing a field keeps
# both forms correct; a wrong index here silently disables the whole
# foreign-owner guard, which is the failure mode that makes a shaper delete
# another application's queue.
AWK_IS_ROOT='
function is_root_line(   i) {
    if ($1 != "qdisc") return 0
    for (i = 3; i <= NF; i++) {
        if ($i == "root") return 1
        if ($i == "parent") return 0
    }
    return 0
}
'

# Does the root qdisc on $1 belong to us? True only when the handle matches the
# one we install, which is what keeps another shaper's queue untouched.
owns_root_qdisc() {
    device="$1"
    [ -n "$device" ] || return 1
    "$TC_CMD" qdisc show dev "$device" 2>/dev/null | awk -v want="$QDISC_HANDLE" "$AWK_IS_ROOT"'
        is_root_line() && $2 == "htb" && $3 == want { found = 1 }
        END { exit(found ? 0 : 1) }
    '
}

owns_legacy_root() {
    legacy_dev="$1"
    if ! "$TC_CMD" qdisc show dev "$legacy_dev" > "$STATE_DIR/legacy.qdiscs" 2>/dev/null; then
        "$IP_CMD" link show > "$STATE_DIR/legacy.links" 2>/dev/null \
            || { note_kernel_error "legacy-qdisc-read-$legacy_dev"; return 1; }
        if awk -v dev="$legacy_dev" '$2==dev ":" {found=1} END {exit !found}' "$STATE_DIR/legacy.links"; then
            note_kernel_error "legacy-qdisc-read-$legacy_dev"
        fi
        return 1
    fi
    awk -v want="$QDISC_HANDLE" "$AWK_IS_ROOT"'
        is_root_line() && $2=="htb" && $3==want {found=1}
        END {exit !found}
    ' "$STATE_DIR/legacy.qdiscs" || return 1
    "$TC_CMD" class show dev "$legacy_dev" > "$STATE_DIR/legacy.classes" 2>/dev/null \
        || { note_kernel_error "legacy-class-read-$legacy_dev"; return 1; }
    # The published member tree used root 1:1 and default 1:2. A handle shared
    # with another HTB owner does not identify that retired scaffold.
    awk '$1=="class" && $2=="htb" {
        if($3=="1:1" && $4=="root") root=1
        if($3=="1:2" && $4=="parent" && $5=="1:1") def=1
    } END {exit !(root && def)}' "$STATE_DIR/legacy.classes" \
        || { note_kernel_error "legacy-root-owner-$legacy_dev"; return 1; }
}

# Tear down one member's ifb upload path: remove the ingress redirect, the
# ingress qdisc, and the ifb device itself. Only touches objects named by our
# own ifb convention, so a foreign ifb on the box is left alone.
remove_ifb_upload() {
    member="$1"
    ifb_dev=$(ifb_name_for "$member")
    # A live ingress container can belong to stats or another service. The
    # retired upload path is identified by its named twin AND that twin's HTB
    # root, or by an exact priority-10 redirect to it during a partial install.
    "$TC_CMD" filter show dev "$member" parent ffff: > "$STATE_DIR/member.filters" 2>/dev/null \
        || { note_kernel_error "legacy-filter-read-$member"; return 1; }
    awk -v twin="$ifb_dev" '
        function emit() { if(prio==10 && redirect==twin) {if(handle=="") bad=1; else print handle} }
        $1=="filter" {
            emit(); prio=""; handle=""; redirect=""
            for(i=2;i<NF;i++) {
                if($i=="pref" || $i=="prio") prio=$(i+1)
                if($i=="fh") handle=$(i+1)
            }
            next
        }
        /Redirect to device/ {for(i=1;i<NF;i++) if($i=="device") {redirect=$(i+1); sub(/\)$/, "",redirect)}}
        /redirect dev/ {for(i=1;i<NF;i++) if($i=="dev") redirect=$(i+1)}
        END {emit(); if(bad) exit 1}
    ' "$STATE_DIR/member.filters" > "$STATE_DIR/member.redirects" \
        || { note_kernel_error "legacy-filter-owner-$member"; return 1; }
    twin_root=0
    owns_legacy_root "$ifb_dev" && twin_root=1
    [ "$kernel_write_failed" = 0 ] || return 1
    [ "$twin_root" = 1 ] || [ -s "$STATE_DIR/member.redirects" ] || return 0
    while read -r redirect_handle; do
        "$TC_CMD" filter del dev "$member" parent ffff: protocol all prio 10 \
            handle "$redirect_handle" u32 2>/dev/null \
            || { note_kernel_error "legacy-redirect-delete-$member"; return 1; }
    done < "$STATE_DIR/member.redirects"
    "$TC_CMD" filter show dev "$member" parent ffff: > "$STATE_DIR/member.filters" 2>/dev/null \
        || { note_kernel_error "legacy-filter-read-$member"; return 1; }
    if ! grep -q '^filter ' "$STATE_DIR/member.filters"; then
        "$TC_CMD" qdisc show dev "$member" > "$STATE_DIR/member.qdiscs" 2>/dev/null \
            || { note_kernel_error "legacy-qdisc-read-$member"; return 1; }
        if grep -q '^qdisc ingress ' "$STATE_DIR/member.qdiscs"; then
            "$TC_CMD" qdisc del dev "$member" ingress 2>/dev/null \
                || { note_kernel_error "legacy-ingress-delete-$member"; return 1; }
        fi
    fi
    if [ "$twin_root" = 1 ]; then
        # Deleting the twin removes its root too. Keep that ownership evidence
        # intact when link deletion fails, so the next stop can retry it.
        "$IP_CMD" link del "$ifb_dev" 2>/dev/null \
            || { note_kernel_error "legacy-ifb-delete-$ifb_dev"; return 1; }
    fi
    return 0
}

# Remove only the leaf classes and filters we own, leaving root/default intact.
clear_owned_leaves() {
    device="$1"
    [ -n "$device" ] || return 0
    owns_root_qdisc "$device" || return 0

    "$TC_CMD" filter del dev "$device" parent "$QDISC_HANDLE" prio "$FILTER_PRIO" 2>/dev/null

    # The exempt class (minor 99) is part of the fixed scaffold like root and
    # default, so it is skipped here: only per-rule leaf classes are removed.
    "$TC_CMD" class show dev "$device" 2>/dev/null | awk -v handle="$QDISC_HANDLE" -v skip="$DEFAULT_MINOR" -v exempt="$EXEMPT_MINOR" '
        $1 == "class" && $2 == "htb" {
            split($3, parts, ":")
            if (parts[1] ":" == handle && parts[2] != "1" && parts[2] != skip && parts[2] != exempt) print parts[2]
        }
    ' | while IFS= read -r minor; do
        [ -n "$minor" ] || continue
        "$TC_CMD" qdisc del dev "$device" parent "$QDISC_HANDLE$minor" 2>/dev/null
        "$TC_CMD" class del dev "$device" classid "$QDISC_HANDLE$minor" 2>/dev/null
    done
}

# The chain the block hook is inserted into, resolved once per install or
# read-back.
#
# fw3 (iptables) keeps its forwarding rules in a `forwarding_rule` chain and
# places the RELATED,ESTABLISHED accept inside it, so the hook goes there and
# runs before that accept. fw4 has no such chain — its rules live in an
# nftables `inet fw4` table — so the hook goes directly into FORWARD, which is
# still evaluated for every forwarded packet (an accept verdict in another
# table does not skip this one; only a terminal verdict stops the hook walk).
#
# Install, steady-state read-back and teardown must all agree on the same
# chain: a read-back that looked at the other chain would see zero copies and
# reinstall the hook every cycle, the churn class of bug this engine is built
# to avoid.
resolve_block_hook() {
    if "$IPTABLES_CMD" -S forwarding_rule > "$STATE_DIR/hooks.readback" 2>/dev/null; then
        BLOCK_HOOK=forwarding_rule
    else
        "$IPTABLES_CMD" -S > "$STATE_DIR/chains.readback" 2>/dev/null || return 1
        # Failed reads are distinct from a proved-absent fw3 chain.
        grep -Eq '^-[NP] forwarding_rule( |$)' "$STATE_DIR/chains.readback" && return 1
        BLOCK_HOOK=FORWARD
        "$IPTABLES_CMD" -S "$BLOCK_HOOK" > "$STATE_DIR/hooks.readback" 2>/dev/null || return 1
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
    resolve_block_hook || { note_kernel_error "block-hook-read"; return 1; }
    # Duplicate hooks survive restart races exactly like the collector's
    # FORWARD jump; each extra copy runs the block chain an extra time per
    # packet, so the hook count is forced back to one.
    block_hook_copies=$(grep -c -- "^-A ${BLOCK_HOOK} -j ${BLOCK_CHAIN}\$" "$STATE_DIR/hooks.readback")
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
    verify_blocks || { note_kernel_error "block-cleanup-read"; block_snapshot_ready=0; return 1; }
    block_snapshot_ready=0
    resolve_block_hook || { note_kernel_error "block-hook-read"; return 1; }
    while "$IPTABLES_CMD" -C "$BLOCK_HOOK" -j "$BLOCK_CHAIN" 2>/dev/null; do
        "$IPTABLES_CMD" -D "$BLOCK_HOOK" -j "$BLOCK_CHAIN" 2>/dev/null || {
            note_kernel_error "block-hook-delete"
            return 1
        }
    done
    if [ "$block_chain_present" = 1 ]; then
        "$IPTABLES_CMD" -F "$BLOCK_CHAIN" 2>/dev/null \
            && "$IPTABLES_CMD" -X "$BLOCK_CHAIN" 2>/dev/null || {
            note_kernel_error "block-delete"
            return 1
        }
    fi
    return 0
}

# Which target actually terminates blocked traffic. REJECT is preferred because
# the client sees "no network" immediately instead of waiting for timeouts, but
# it is an iptables extension and may be absent. Availability is established by
# inserting a rule into a private probe chain and seeing whether the insert
# succeeds.
#
# Deciding this by probe rather than by assumption is the difference between a
# block that works and a block that silently fails to install.
BLOCK_TARGET=""
PROBE_CHAIN="DEVMON_PROBE"
# The detected target is cached here between cycles. Without the cache every
# reconcile would create, fill and destroy the probe chain — four kernel writes
# on a cycle that otherwise has nothing to do, which is exactly the "steady
# state performs zero writes" property this engine is built around. The cache is
# discarded whenever a write to the block chain fails, so a kernel that gained
# or lost libipt_REJECT is re-probed instead of trusted.
BLOCK_TARGET_FILE="$STATE_DIR/block.target"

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
        # The probe chain has no jump into any hook, so nothing can traverse it
        # and no packet is affected while this test runs.
        if "$IPTABLES_CMD" -A "$PROBE_CHAIN" -s 127.0.0.1 -j REJECT 2>/dev/null; then
            BLOCK_TARGET="REJECT"
        else
            BLOCK_TARGET="DROP"
        fi
        "$IPTABLES_CMD" -F "$PROBE_CHAIN" 2>/dev/null
        "$IPTABLES_CMD" -X "$PROBE_CHAIN" 2>/dev/null
    else
        # Cannot even create a chain: fall back to the built-in target, which
        # needs no extension module.
        BLOCK_TARGET="DROP"
    fi
    mkdir -p "$STATE_DIR" 2>/dev/null
    printf '%s' "$BLOCK_TARGET" > "$BLOCK_TARGET_FILE" 2>/dev/null
    log_line "block target: $BLOCK_TARGET"
    return 0
}

# Block LAN->WAN forwarding for one prefix, optionally pinned to a MAC.
#
# Scoped to the WAN device so LAN-to-LAN traffic, DHCP, DNS and router
# administration keep working: "no internet" should not mean "cannot reach the
# router that is blocking me".
#
# The MAC pairing is what makes a device rule precise across rotation. Without
# it, a rule written for one device keeps applying to the address after another
# device inherits it from the DHCP pool. When no MAC is known the rule still
# installs on the address alone, and the status reports the reduced precision
# rather than implying the pairing is in place.
ensure_block_rule() {
    cidr="$1"
    mac="${2:-}"
    [ "$mac" != "-" ] || mac=""
    [ -n "$wan_device" ] || { note_error "block-no-wan"; return 1; }
    detect_block_target

    if [ -n "$mac" ]; then
        if "$IPTABLES_CMD" -C "$BLOCK_CHAIN" -s "$cidr" -m mac --mac-source "$mac" \
            -o "$wan_device" -j "$BLOCK_TARGET" 2>/dev/null; then
            return 0
        fi
        if "$IPTABLES_CMD" -A "$BLOCK_CHAIN" -s "$cidr" -m mac --mac-source "$mac" \
            -o "$wan_device" -j "$BLOCK_TARGET" 2>/dev/null; then
            return 0
        fi
        # Keep the requested selector precise if this kernel rejects -m mac.
        note_kernel_error "block-mac-unavailable"
        return 1
    fi

    if "$IPTABLES_CMD" -C "$BLOCK_CHAIN" -s "$cidr" -o "$wan_device" \
        -j "$BLOCK_TARGET" 2>/dev/null; then
        return 0
    fi
    "$IPTABLES_CMD" -A "$BLOCK_CHAIN" -s "$cidr" -o "$wan_device" \
        -j "$BLOCK_TARGET" 2>/dev/null || {
        note_kernel_error "block-add"
        return 1
    }
    return 0
}

# Remove block rules the current plan no longer wants. Removal must try both
# forms because a rule may be pinned to a MAC (from a device rule) or
# address-only; deleting only one form would leave a stale block behind after
# the plan changed.
#
# The target must be detected here too, not only when installing: a cycle with
# no block lines never calls detect_block_target, and deleting with an empty -j
# would fail silently and strand the rule in the kernel.
prune_unwanted_blocks() {
    detect_block_target
    verify_blocks || { note_kernel_error "block-prune-read"; block_snapshot_ready=0; return 1; }
    if [ "$block_chain_present" = 1 ]; then
        awk -F'\t' -v wan="$wan_device" -v target="$BLOCK_TARGET" '
            FILENAME==ARGV[1] {if($1=="block") want[$5 "\t" tolower($6)]=1; next}
            $5!="true" || !(($1 "\t" $2) in want) || $3!=wan || $4!=target {print $7}
        ' "$APPLIED_FILE" "$STATE_DIR/observed.blocks" | sort -rn > "$STATE_DIR/blocks.prune"
        # Numbered deletion preserves the exact rule, including quoted matches
        # and negation. Descending indices keep the snapshot positions valid.
        while read -r rule_number; do
            "$IPTABLES_CMD" -D "$BLOCK_CHAIN" "$rule_number" 2>/dev/null \
                || { note_kernel_error "block-delete"; block_snapshot_ready=0; return 1; }
        done < "$STATE_DIR/blocks.prune"
    fi
    block_snapshot_ready=0
    return 0
}

count_plan_lines() {
    awk -F'\t' -v kind="$1" '
        $1==kind {if(kind!="B" || !seen[$3 "\t" tolower($4)]++) n++}
        END {print n+0}
    ' "$PLAN_FILE" 2>/dev/null
}

record_applied_plan() {
    if [ "$kernel_write_failed" -eq 0 ]; then
        cat "$PLAN_FILE" > "$PLAN_APPLIED_FILE" 2>/dev/null
    else
        # A partially applied plan must not be cached as applied, or the next
        # cycle would skip the retry and leave the gap in place.
        : > "$PLAN_APPLIED_FILE" 2>/dev/null
    fi
}

# True when the freshly computed plan is byte-identical to the one already in
# the kernel AND the kernel still actually holds it. Both halves matter: the
# first avoids pointless rewrites, the second catches an fw3 reload or a
# manual flush that removed our chain behind our back. Trusting the cache alone
# would leave rules silently unenforced.
blocks_match_kernel() {
    [ -f "$PLAN_APPLIED_FILE" ] || return 1
    [ "$(cat "$PLAN_FILE" 2>/dev/null)" = "$(cat "$PLAN_APPLIED_FILE" 2>/dev/null)" ] || return 1

    wanted_blocks=$(count_plan_lines B)
    verify_blocks || return 1
    installed_blocks=$verify_block_count
    [ "$wanted_blocks" = "$installed_blocks" ] || return 1
    if [ "$wanted_blocks" -gt 0 ]; then
        detect_block_target
        awk -F '\t' -v wan="$wan_device" -v target="$BLOCK_TARGET" '
            FILENAME==ARGV[1] {if($1=="B") want[$3 "\t" tolower($4)]=1; next}
            {key=$1 "\t" $2; if(!(key in want) || seen[key]++ || $3!=wan || $4!=target || $5!="true") bad=1}
            END {for(key in want) if(!(key in seen)) bad=1; exit bad}
        ' "$PLAN_FILE" "$STATE_DIR/observed.blocks" || return 1
    fi

    # The hook must be present exactly once. Two copies would run the chain
    # twice per packet, which is what the duplication guard in
    # ensure_block_chain exists to prevent; zero copies means the block is not
    # on any path. The hook chain is resolved the same way install did it
    # (forwarding_rule on fw3, FORWARD on fw4).
    hook_copies=$block_hook_copies
    if [ "$wanted_blocks" -gt 0 ]; then
        [ "$hook_copies" = "1" ] || return 1
    else
        [ "$hook_copies" = "0" ] || return 1
    fi

    return 0
}

# Reconcile: the block chain and nothing else.
#
# Every call in here is either an iptables call or a read. There is deliberately
# no path from this function to tc, which is what makes it safe to run beside
# devmon-sqm.sh: the shaper owns the WAN device's queue, this engine owns the
# block chain, and neither can delete the other's objects.
with_policy_writer() {
    mkdir -p "$(dirname "$STATE_DIR")" || return 1
    exec 7>"${STATE_DIR}.writer.lock" || return 1
    local lock_attempt=0 writer_rc
    until flock -n 7; do
        [ "$lock_attempt" -lt 35 ] || {
            printf 'devmon-policy: writer lock timed out\n' >&2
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

apply_blocks() {
    with_policy_writer apply_blocks_locked
}

apply_blocks_locked() {
    kernel_write_failed=0
    block_snapshot_ready=0
    load_config

    if [ "$block_enabled" != "1" ]; then
        teardown_blocks || { publish_status "error" 0 0; return 1; }
        publish_status "disabled" 0 0
        return $?
    fi
    # Without a WAN device the rule cannot be scoped to the internet direction,
    # and an unscoped block would also cut LAN traffic off from the router.
    if [ -z "$wan_device" ]; then
        note_error "block-no-wan"
        publish_status "error" 0 0
        return 1
    fi

    compute_plan || { publish_status "error" 0 0; return 1; }

    plan_total=$(awk -F'\t' '$1 == "S" { print $2 + 0 }' "$PLAN_FILE" 2>/dev/null)
    plan_active=$(awk -F'\t' '$1 == "S" { print $3 + 0 }' "$PLAN_FILE" 2>/dev/null)
    case "$plan_total" in ''|*[!0-9]*) plan_total=0 ;; esac
    case "$plan_active" in ''|*[!0-9]*) plan_active=0 ;; esac

    while IFS="$(printf '\t')" read -r kind field2 field3; do
        [ "$kind" = "E" ] || continue
        note_error "rule$field2-$field3"
    done < "$PLAN_FILE"

    # Steady state: the plan is unchanged and the chain still holds it, so there
    # is nothing to do. Returning here keeps a live network undisturbed between
    # cycles; every path below writes to the kernel.
    if blocks_match_kernel; then
        detect_block_target
        if [ "$plan_active" -eq 0 ]; then
            publish_status "idle" "$plan_total" 0
        else
            publish_status "active" "$plan_total" "$plan_active"
        fi
        return $?
    fi
    block_snapshot_ready=0

    # Nothing active: release the chain rather than leaving a rule installed
    # that the configuration no longer asks for.
    if [ "$plan_active" -eq 0 ]; then
        remove_block_chain || { publish_status "error" "$plan_total" 0; return 1; }
        record_applied_plan
        detect_block_target
        publish_status "idle" "$plan_total" 0
        return $?
    fi

    if ! ensure_block_chain; then
        record_applied_plan
        publish_status "error" "$plan_total" "$plan_active"
        return 1
    fi
    : > "$APPLIED_FILE"

    while IFS="$(printf '\t')" read -r kind field2 field3 field4; do
        # B <index> <cidr> <mac|->. The MAC pins the rule to the device; "-"
        # means address-only, and the precision actually achieved is recorded
        # rather than assumed.
        [ "$kind" = "B" ] || continue
        ensure_block_rule "$field3" "$field4" \
            && printf 'block\t-\t%s\t-\t%s\t%s\n' "$field2" "$field3" "$field4" >> "$APPLIED_FILE"
    done < "$PLAN_FILE"

    prune_unwanted_blocks

    record_applied_plan
    if [ "$kernel_write_failed" -ne 0 ]; then
        publish_status "error" "$plan_total" "$plan_active"
        return 1
    fi
    publish_status "active" "$plan_total" "$plan_active"
    return $?
}

# Read the block chain back so the UI can report what is actually installed
# rather than what we intended to install. Class and filter counts are fixed at
# zero here because this engine installs neither; publishing zeros is the
# truthful answer, not a placeholder.
verify_blocks() {
    : > "$VERIFY_FILE"
    verify_class_count=0
    verify_filter_count=0
    block_readback_error=false
    block_hook_copies=0
    block_chain_present=1
    : > "$STATE_DIR/observed.blocks"
    if ! "$IPTABLES_CMD" -S "$BLOCK_CHAIN" > "$STATE_DIR/blocks.readback" 2>/dev/null; then
        block_chain_present=0
        if ! "$IPTABLES_CMD" -S > "$STATE_DIR/chains.readback" 2>/dev/null \
            || grep -Eq "^-[NP] ${BLOCK_CHAIN}( |\$)" "$STATE_DIR/chains.readback"; then
            block_readback_error=true
            note_error "block-chain-read"
        fi
        : > "$STATE_DIR/blocks.readback"
    fi
    awk '
        function esc(s,   i,c,out) {
            out=""
            for(i=1;i<=length(s);i++) {
                c=substr(s,i,1)
                if(c=="\\" || c=="\"") out=out "\\" c
                else if(c in controls) out=out controls[c]
                else out=out c
            }
            return out
        }
        function tokens(s,   i,c,quote,word,text,n) {
            for(i in value) delete value[i]
            for(i in raw) delete raw[i]
            quote=""; word=""; text=""; n=0
            for(i=1;i<=length(s);i++) {
                c=substr(s,i,1)
                if(quote=="" && c ~ /[ \t]/) {
                    if(text!="") {value[++n]=word; raw[n]=text; word=""; text=""}
                } else {
                    text=text c
                    if(c=="\\" && quote!="\047") {
                        if(i==length(s)) malformed=1
                        c=substr(s,++i,1); text=text c; word=word c
                    } else if(c==quote) quote=""
                    else if(quote=="" && (c=="\"" || c=="\047")) quote=c
                    else word=word c
                }
            }
            if(text!="") {value[++n]=word; raw[n]=text}
            if(quote!="") malformed=1
            return n
        }
        function extra(s) {extras=extras (extras=="" ? "" : " ") s; full=0}
        BEGIN {for(i=1;i<32;i++) controls[sprintf("%c",i)]=sprintf("\\u%04x",i)}
        $1=="-A" {
            row++; malformed=0; n=tokens($0)
            cidr=""; mac="-"; out=""; target=""; full=1; extras=""
            sources=0; outputs=0; jumps=0; modules=0; macs=0; rejects=0; negated=0
            for(i=3;i<=n;i++) {
                option=value[i]; argument=value[i+1]
                if(raw[i]!=option) {extra(raw[i]); negated=0; continue}
                if(option=="!") {extra(raw[i]); negated=1; continue}
                if(option=="-s" && argument!="" && argument!="!") {
                    cidr=argument; if(sources++ || negated) extra(raw[i] " " raw[i+1]); i++
                } else if(option=="-o" && argument!="" && argument!="!") {
                    out=argument; if(outputs++ || negated) extra(raw[i] " " raw[i+1]); i++
                } else if(option=="-j" && argument!="" && argument!="!") {
                    target=argument; if(jumps++ || negated) extra(raw[i] " " raw[i+1]); i++
                } else if(option=="-m" && argument=="mac") {
                    if(modules++ || negated) extra(raw[i] " " raw[i+1]); i++
                } else if(option=="--mac-source" && argument!="" && argument!="!") {
                    mac=tolower(argument); if(macs++ || negated) extra(raw[i] " " raw[i+1]); i++
                } else if(option=="--reject-with" && argument!="" && argument!="!") {
                    if(rejects++ || negated) extra(raw[i] " " raw[i+1]); i++
                } else extra(raw[i])
                negated=0
            }
            if(sources!=1 || outputs!=1 || jumps!=1 || modules!=macs || (rejects && target!="REJECT") || malformed) full=0
            print cidr "\t" mac "\t" out "\t" target "\t" (full ? "true" : "false") "\t" esc(extras) "\t" row
        }
    ' "$STATE_DIR/blocks.readback" > "$STATE_DIR/observed.blocks"
    verify_block_count=$(awk 'END {print NR+0}' "$STATE_DIR/observed.blocks")
    if ! resolve_block_hook; then
        block_readback_error=true
        note_error "block-hook-read"
    else
        block_hook_copies=$(grep -c -- "^-A ${BLOCK_HOOK} -j ${BLOCK_CHAIN}\$" "$STATE_DIR/hooks.readback")
    fi
    block_snapshot_ready=1
    [ "$block_readback_error" = false ]
}

# Remove our root qdisc from every bridge member, plus each member's ifb twin.
#
# This is the one piece of the retired design that still runs on stop. An
# install upgraded from 0.5.x can carry per-member queues, and a rate limit left
# behind after the service stops is an invisible cap nobody can see or undo.
#
# The WAN device is deliberately NOT in this list. Its qdisc belongs to
# devmon-sqm.sh now, and both engines used handle 1:, so deleting "our" WAN root
# here would delete the shaper's queue — the exact collision this split removes.
teardown_member_shaping() {
    resolve_shape_devices
    member_cleanup_failed=0
    for member in $SHAPE_DEVICES; do
        [ -n "$member" ] || continue
        # Only our own handle is ever deleted; a foreign qdisc is left alone.
        if owns_legacy_root "$member"; then
            "$TC_CMD" qdisc del dev "$member" root handle "$QDISC_HANDLE" 2>/dev/null \
                || { note_kernel_error "legacy-root-delete-$member"; member_cleanup_failed=1; continue; }
            log_line "removed our root qdisc from $member"
        fi
        [ "$kernel_write_failed" = 0 ] || { member_cleanup_failed=1; continue; }
        remove_ifb_upload "$member" || member_cleanup_failed=1
    done
    return "$member_cleanup_failed"
}

# Release the block chain and forget the applied-plan cache. This is the path a
# disabled configuration takes on every reconcile cycle, so it is deliberately
# free of tc calls: a daily no-op must not spawn a dozen processes every
# interval just to find nothing to clean.
teardown_blocks() {
    remove_block_chain || return 1
    : > "$APPLIED_FILE" 2>/dev/null
    : > "$VERIFY_FILE" 2>/dev/null
}

stop_policy() {
    with_policy_writer stop_policy_locked
}

stop_policy_locked() {
    local stop_failed=0
    teardown_locked || stop_failed=1
    publish_status "stopped" 0 0 || stop_failed=1
    return "$stop_failed"
}

teardown_locked() {
    load_config
    teardown_member_shaping || return 1
    teardown_blocks
}

# ------------------------------------------------------------------ status ---

json_escape_field() {
    printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g'
}

publish_status() {
    state="$1"
    if [ "${block_snapshot_ready:-0}" != 1 ]; then verify_blocks || state=error; fi
    [ "${block_readback_error:-false}" = false ] || state=error
    [ "$kernel_write_failed" -eq 0 ] || state="error"
    total_rules="$2"
    active_rules="$3"
    now_epoch=$("$DATE_CMD" '+%s' 2>/dev/null || echo 0)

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

    verify_json=""
    if [ -f "$VERIFY_FILE" ]; then
        verify_json=$(awk -F'\t' '
            BEGIN { out = "" }
            {
                if (out != "") out = out ","
                out = out "{\"dev\":\"" $1 "\",\"classes\":" ($2 + 0) ",\"filters\":" ($3 + 0) "}"
            }
            END { print out }
        ' "$VERIFY_FILE" 2>/dev/null)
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

    # Which target is actually in use, published so the UI can show the real
    # block behavior instead of the intended one.
    block_target_json="$(json_escape_field "${BLOCK_TARGET:-unknown}")"
    # The redirect is guarded because a bare `wc < missing-file` makes the shell
    # itself print to stderr, which would surface as noise on a fresh install
    # where the registry has not been seeded yet.
    registry_count=0
    if [ -f "/etc/devmon/registry.tsv" ]; then
        registry_count=$(wc -l < "/etc/devmon/registry.tsv" 2>/dev/null || echo 0)
    fi
    case "$registry_count" in ''|*[!0-9]*) registry_count=0 ;; esac

    observed_json=$(awk -F'\t' '
        function esc(s) {gsub(/\\/, "\\\\",s); gsub(/"/, "\\\"",s); return s}
        {if(NR>1) printf ","; printf "{\"detail\":\"%s\",\"mac\":\"%s\",\"wan_dev\":\"%s\",\"target\":\"%s\",\"full_scope\":%s,\"extra_matches\":\"%s\"}",esc($1),esc($2),esc($3),esc($4),$5,$6}
    ' "$STATE_DIR/observed.blocks") || return 1
    mkdir -p "$STATE_DIR" 2>/dev/null || return 1
    {
        # lan_dev is not published here: the only interface this engine cares
        # about is the WAN device it scopes the block to, and the "download
        # shaping interface" chip belongs to the SQM engine's status file.
        printf '{"ts":%s,"state":"%s","wan_dev":"%s"' \
            "$now_epoch" "$(json_escape_field "$state")" \
            "$(json_escape_field "${wan_device:-}")" &&
        printf ',"rules_total":%s,"rules_active":%s' "${total_rules:-0}" "${active_rules:-0}" &&
        printf ',"verified":{"classes":%s,"filters":%s,"blocks":%s}' \
            "${verify_class_count:-0}" "${verify_filter_count:-0}" "${verify_block_count:-0}" &&
        printf ',"block_target":"%s","registry_entries":%s' \
            "$block_target_json" "$registry_count" &&
        printf ',"applied":[%s]' "$rules_json" &&
        printf ',"observed_blocks":[%s],"block_hook_copies":%s,"block_readback_error":%s' \
            "$observed_json" "${block_hook_copies:-0}" "${block_readback_error:-true}" &&
        printf ',"devices":[%s]' "$verify_json" &&
        printf ',"errors":[%s]}' "$errors_json"
    } > "$STATUS_TMP" 2>/dev/null && mv "$STATUS_TMP" "$STATUS_JSON" 2>/dev/null || {
        note_error "status-publication"
        printf 'devmon-policy: status-publication\n' >&2
        return 1
    }
    [ "$state" != error ]
}

# -------------------------------------------------------------------- main ---

mkdir -p "$STATE_DIR" 2>/dev/null

case "${1:-loop}" in
    apply)
        exec 8>"${DEVMON_SERVICE_LOCK:-/var/lock/devmon-service.lock}" || exit 1
        flock -s 8 || exit 1
        ;;
esac

case "${1:-loop}" in
    apply)
        apply_blocks
        ;;
    stop)
        stop_policy
        ;;
    status)
        [ -f "$STATUS_JSON" ] && cat "$STATUS_JSON" || printf '{"state":"unknown"}\n'
        ;;
    plan)
        # Read-only: computes and prints the plan, never touches the kernel.
        load_config
        compute_plan && cat "$PLAN_FILE"
        ;;
    loop)
        exec 8>"${DEVMON_SERVICE_LOCK:-/var/lock/devmon-service.lock}" || exit 1
        flock -s 8 || exit 1
        policy_stopping=0
        trap 'policy_stopping=1' TERM INT HUP
        load_config
        while [ "$policy_stopping" = 0 ]; do
            apply_errors=""
            apply_error_count=0
            apply_blocks
            [ "$policy_stopping" = 0 ] || break
            load_config
            # Sleep in one-second slices so a wake file can interrupt the wait.
            # dnsmasq touches the file when a lease event changed an identity,
            # which is how a rotation gets enforced in seconds instead of at the
            # end of a full interval.
            waited=0
            while [ "$waited" -lt "$reconcile_interval" ]; do
                [ "$policy_stopping" = 0 ] || break
                if [ -e "$WAKE_FILE" ]; then
                    rm -f "$WAKE_FILE" 2>/dev/null
                    log_line "woke early: lease event"
                    break
                fi
                sleep 1
                waited=$((waited + 1))
            done
            rm -f "$WAKE_FILE" 2>/dev/null
        done
        ;;
    *)
        printf 'usage: %s {apply|stop|status|plan|loop}\n' "$0" >&2
        exit 1
        ;;
esac

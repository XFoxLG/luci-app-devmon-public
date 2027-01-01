#!/bin/sh
# luci-app-devmon identity tracker: keeps a durable record of which physical
# device currently holds which address.
#
# Why this exists: clients may present randomized MAC addresses and change
# their address while retaining a stable hostname. A policy keyed only by IP
# can then stop matching the intended client. This script maintains a registry
# that lets enforcement follow supported identity anchors across observations.
#
# It is invoked two ways:
#
#   1) As dnsmasq's --dhcp-script, which calls it as
#        <action> <mac> <ip> [hostname]
#      on every lease add/old/del. That path is what makes a rotation visible
#      within seconds instead of at the next reconcile.
#
#   2) Directly, for a full refresh from the lease file:
#        devmon-identity.sh sync      rebuild the registry from all leases
#        devmon-identity.sh dump      print the registry (read-only)
#        devmon-identity.sh resolve <device_id>...  print current addresses
#
# Being a dhcp-script imposes hard constraints, and violating them breaks DHCP
# for the whole network rather than just this feature:
#   * it must exit quickly and it must exit 0, whatever happens internally
#   * it must never block waiting on another process
#   * it runs on every lease event, so it cannot rewrite the overlay each time
#     for an observation that changed nothing

set -u

REGISTRY_DIR="${DEVMON_REGISTRY_DIR:-/etc/devmon}"
REGISTRY_FILE="$REGISTRY_DIR/registry.tsv"
REGISTRY_TMP="$REGISTRY_FILE.tmp"
STATE_DIR="${DEVMON_BLOCK_DIR:-/tmp/devmon/block}"
# Touched when an observation changed something. devmon-policy.sh watches for it
# and reconciles immediately instead of waiting out its interval.
WAKE_FILE="$STATE_DIR/wake"
LOCK_DIR="${DEVMON_IDENTITY_LOCK:-/tmp/devmon/identity.lock}"
LOG_FILE="${DEVMON_IDENTITY_LOG:-/tmp/devmon/identity.log}"

LEASES_FILE="${DEVMON_LEASES:-/tmp/dhcp.leases}"
LUA_BIN="${DEVMON_LUA_BIN:-lua}"
LUA_SCRIPT="${DEVMON_IDENTITY_LUA:-/usr/lib/lua/devmon/identity.lua}"
DATE_CMD="${DEVMON_DATE_CMD:-date}"
ACTIVITY_QUEUE="${DEVMON_ACTIVITY_LEASE_PATH:-${DEVMON_STATE_DIR:-/tmp/devmon}/activity-leases.tsv}"
UPTIME_FILE="${DEVMON_UPTIME:-/proc/uptime}"
BOOT_FILE="${DEVMON_BOOT_FILE:-/proc/sys/kernel/random/boot_id}"
dhcp_hook=0

queue_activity_lease() (
    # This RAM queue has its own open file description, including on the full
    # queue path. A DHCP callback never waits for either evidence or registry.
    umask 077
    mkdir -p "${ACTIVITY_QUEUE%/*}" || return 1
    exec 9>"$ACTIVITY_QUEUE.lock" || return 1
    flock -n 9 || return 1
    activity_mono=$(awk 'NR == 1 { print $1; exit }' "$UPTIME_FILE") || return 1
    activity_epoch=$("$DATE_CMD" '+%s') || return 1
    activity_tmp="$ACTIVITY_QUEUE.tmp.$$"
    activity_input="$ACTIVITY_QUEUE.input.$$"
    activity_boot=$(cat "$BOOT_FILE") || return 1
    case "$activity_boot" in ''|*[!0-9a-fA-F-]*) return 1 ;; esac
    trap 'rm -f "$activity_tmp" "$activity_input"' EXIT HUP INT TERM
    activity_registry=/dev/null
    if [ -r "$REGISTRY_FILE" ]; then
        head -n 512 "$REGISTRY_FILE" > "$activity_input" || return 1
        activity_registry="$activity_input"
    fi
    activity_row=$(awk -F '\t' -v action="$1" -v mac="${2:-}" -v ip="${3:-}" \
        -v host="${4:-(unnamed)}" -v mono="$activity_mono" -v epoch="$activity_epoch" '
        function ipv4(value, parts, i) {
            if (split(value, parts, ".") != 4) return 0
            for (i=1; i<=4; i++)
                if (parts[i] !~ /^[0-9]+$/ || length(parts[i]) > 3 || parts[i]+0 > 255) return 0
            return 1
        }
        function valid_mac(value, parts, i) {
            if (length(value) != 17 || split(value, parts, ":") != 6) return 0
            for (i=1; i<=6; i++)
                if (parts[i] !~ /^[[:xdigit:]][[:xdigit:]]$/) return 0
            return 1
        }
        BEGIN {
            mac=tolower(mac)
            if (host == "*" || host == "") host="(unnamed)"
            valid=ipv4(ip) && valid_mac(mac) && length(host)<=64 &&
                host ~ /^[[:print:]]+$/ && !index(host, "\"") && !index(host, "\\") &&
                mono ~ /^[0-9]+([.][0-9]+)?$/ && epoch ~ /^[0-9]+$/
        }
        NF == 9 && ipv4($5) && valid_mac(tolower($4)) {
            if (tolower($4) == mac) { prior_ip=$5; prior_mac=tolower($4); prior_host=$6; matched=1 }
            if (host != "(unnamed)" && tolower($6) == tolower(host)) {
                host_count++; host_ip=$5; host_mac=tolower($4); host_name=$6
            }
        }
        END {
            if (!valid || (action != "add" && action != "old" && action != "del")) exit
            if (!matched && host_count == 1) { prior_ip=host_ip; prior_mac=host_mac; prior_host=host_name }
            if (host == "(unnamed)" && matched && prior_host != "-" &&
                length(prior_host)<=64 && prior_host ~ /^[[:print:]]+$/ &&
                !index(prior_host, "\"") && !index(prior_host, "\\")) host=prior_host
            if (action == "old" && prior_ip == ip && prior_mac == mac && prior_host == host) exit
            if (prior_ip == "") { prior_ip="-"; prior_mac="-" }
            printf "lease\t1\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
                mono, epoch, action, ip, mac, host, prior_ip, prior_mac
        }
        ' "$activity_registry") || return 1
    [ -n "$activity_row" ] || return 0
    activity_sequence=0
    if [ -r "$ACTIVITY_QUEUE" ]; then
        IFS="$(printf '\t')" read -r activity_queue_type activity_queue_version \
            activity_queue_boot activity_queue_sequence < "$ACTIVITY_QUEUE"
        case "$activity_queue_sequence" in ''|*[!0-9]*) activity_queue_sequence=0 ;; esac
        if [ "$activity_queue_type" = queue ] && [ "$activity_queue_version" = 1 ] \
            && [ "$activity_queue_boot" = "$activity_boot" ]; then
            activity_sequence="$activity_queue_sequence"
        fi
    fi
    activity_sequence=$((activity_sequence + 1))
    activity_row="$activity_row$(printf '\t%s\t%s' "$activity_boot" "$activity_sequence")"
    # Retain at most 128 notifications and ten minutes. The watcher copies
    # matching notifications into each event without consuming this queue.
    if [ -f "$ACTIVITY_QUEUE" ]; then
        head -n 129 "$ACTIVITY_QUEUE" > "$activity_input" || return 1
        awk -F '\t' -v now="$activity_mono" -v boot="$activity_boot" \
            -v sequence="$activity_sequence" -v marker="$ACTIVITY_QUEUE.truncated" '
            FNR == 1 {
                old_queue = $1 == "queue" && $2 == "1" && $3 == boot &&
                    $4 ~ /^[0-9]+$/
                next
            }
            NF == 12 && old_queue && $1 == "lease" && $2 == "1" &&
                $11 == boot && $12 ~ /^[0-9]+$/ &&
                $3+0 >= now-600 && $3+0 <= now {
                rows[++count]=$0
            }
            END {
                if (count > 127) print now > marker
                first=count>127 ? count-126 : 1
                printf "queue\t1\t%s\t%d\n", boot, sequence
                for (i=first; i<=count; i++) print rows[i]
            }
        ' "$activity_input" > "$activity_tmp" || return 1
    else
        printf 'queue\t1\t%s\t%d\n' "$activity_boot" "$activity_sequence" > "$activity_tmp" || return 1
    fi
    printf '%s\n' "$activity_row" >> "$activity_tmp" && mv "$activity_tmp" "$ACTIVITY_QUEUE"
)

activity_queue_missing() {
    # Loss reporting also remains bounded when another callback owns the lock.
    activity_missing_tmp="$ACTIVITY_QUEUE.missing.$$"
    awk 'NR == 1 { print $1; exit }' "$UPTIME_FILE" > "$activity_missing_tmp" \
        && mv "$activity_missing_tmp" "$ACTIVITY_QUEUE.missing"
    rm -f "$activity_missing_tmp"
}

log_line() {
    # Bounded log: a script that runs on every lease event must not be able to
    # fill /tmp.
    if [ -f "$LOG_FILE" ]; then
        log_size=$(wc -c < "$LOG_FILE" 2>/dev/null || echo 0)
        [ "$((log_size + 0))" -le 32768 ] || : > "$LOG_FILE"
    fi
    printf '%s %s\n' "$("$DATE_CMD" '+%H:%M:%S' 2>/dev/null || echo '??')" "$1" \
        >> "$LOG_FILE" 2>/dev/null
    return 0
}

# mkdir is atomic on every filesystem here, which makes it a usable lock without
# needing flock. Concurrent lease events would otherwise interleave a read and a
# rewrite of the registry and lose entries.
acquire_lock() {
    attempt=0
    while [ "$attempt" -lt 20 ]; do
        if mkdir "$LOCK_DIR" 2>/dev/null; then
            return 0
        fi
        [ "$dhcp_hook" = 0 ] || return 1
        # Break a lock left behind by a killed run rather than blocking forever.
        if [ -d "$LOCK_DIR" ]; then
            lock_age_ok=$(find "$LOCK_DIR" -maxdepth 0 -mmin +2 2>/dev/null | wc -l)
            if [ "$((lock_age_ok + 0))" -gt 0 ]; then
                rmdir "$LOCK_DIR" 2>/dev/null
                continue
            fi
        fi
        attempt=$((attempt + 1))
        # No sub-second sleep in busybox ash; a short spin is enough because the
        # critical section is a single small file rewrite.
        sleep 1
    done
    return 1
}

release_lock() {
    rmdir "$LOCK_DIR" 2>/dev/null
    return 0
}

have_lua() {
    command -v "$LUA_BIN" >/dev/null 2>&1 && [ -f "$LUA_SCRIPT" ]
}

# Build the tagged stdin that identity.lua's `update` mode consumes: current
# time, every lease line, and the existing registry rows.
build_update_input() {
    printf 'N %s\n' "$("$DATE_CMD" '+%s' 2>/dev/null || echo 0)"
    if [ -f "$LEASES_FILE" ]; then
        # Cap the input: a lease file far larger than the address space would
        # mean something is wrong, and reading it unbounded is a memory risk.
        head -n 512 "$LEASES_FILE" 2>/dev/null | while IFS= read -r lease_line; do
            [ -n "$lease_line" ] || continue
            printf 'L %s\n' "$lease_line"
        done
    fi
    if [ -f "$REGISTRY_FILE" ]; then
        head -n 512 "$REGISTRY_FILE" 2>/dev/null | while IFS= read -r registry_row; do
            [ -n "$registry_row" ] || continue
            printf 'R %s\n' "$registry_row"
        done
    fi
}

# Rebuild the registry from the lease file. The write is skipped when the result
# is byte-identical to what is already stored, because this runs on every lease
# event and the registry lives on flash.
sync_registry() {
    have_lua || { log_line "sync skipped: lua unavailable"; return 1; }

    mkdir -p "$REGISTRY_DIR" 2>/dev/null
    mkdir -p "$STATE_DIR" 2>/dev/null

    acquire_lock || { log_line "sync skipped: lock busy"; return 1; }

    output=$(build_update_input | "$LUA_BIN" "$LUA_SCRIPT" update 2>/dev/null)
    if [ -z "$output" ]; then
        release_lock
        log_line "sync failed: planner produced nothing"
        return 1
    fi

    changed=$(printf '%s\n' "$output" | awk -F'\t' '$1 == "CHANGED" { print $2 + 0; exit }')
    case "$changed" in ''|*[!0-9]*) changed=0 ;; esac

    printf '%s\n' "$output" | grep -v '^CHANGED' > "$REGISTRY_TMP" 2>/dev/null

    if [ ! -s "$REGISTRY_TMP" ]; then
        rm -f "$REGISTRY_TMP"
        release_lock
        log_line "sync produced empty registry, keeping previous"
        return 1
    fi

    if [ -f "$REGISTRY_FILE" ] && cmp -s "$REGISTRY_TMP" "$REGISTRY_FILE" 2>/dev/null; then
        rm -f "$REGISTRY_TMP"
        release_lock
        return 0
    fi

    mv "$REGISTRY_TMP" "$REGISTRY_FILE" 2>/dev/null || {
        rm -f "$REGISTRY_TMP"
        release_lock
        log_line "sync failed: could not replace registry"
        return 1
    }
    release_lock

    entry_count=$(wc -l < "$REGISTRY_FILE" 2>/dev/null || echo 0)
    log_line "registry updated: $((entry_count + 0)) entries, $changed changed"

    # Only signal enforcement when something actually moved. Waking the policy
    # engine on every lease renewal would make it rewrite kernel state for no
    # reason, which is the behavior this project treats as a defect.
    if [ "$changed" -gt 0 ]; then
        : > "$WAKE_FILE" 2>/dev/null
    fi
    return 0
}

resolve_devices() {
    have_lua || return 1
    {
        for device_id in "$@"; do
            [ -n "$device_id" ] || continue
            printf 'D %s\n' "$device_id"
        done
        if [ -f "$LEASES_FILE" ]; then
            head -n 512 "$LEASES_FILE" 2>/dev/null | while IFS= read -r lease_line; do
                [ -n "$lease_line" ] || continue
                printf 'L %s\n' "$lease_line"
            done
        fi
        if [ -f "$REGISTRY_FILE" ]; then
            head -n 512 "$REGISTRY_FILE" 2>/dev/null | while IFS= read -r registry_row; do
                [ -n "$registry_row" ] || continue
                printf 'R %s\n' "$registry_row"
            done
        fi
    } | "$LUA_BIN" "$LUA_SCRIPT" resolve 2>/dev/null
}

case "${1:-sync}" in
    # dnsmasq lease hook. The action names come from dnsmasq itself; anything
    # else is ignored rather than guessed at.
    add|old|del)
        dhcp_hook=1
        queue_activity_lease "$@" || activity_queue_missing
        # A full sync is correct here and cheap enough: the lease file is
        # already the authority, and rebuilding from it avoids trusting the
        # single event's arguments to be complete.
        sync_registry
        # Always succeed: a non-zero exit from a dhcp-script is logged by
        # dnsmasq on every lease event and offers no recovery path.
        exit 0
        ;;
    sync)
        sync_registry
        exit 0
        ;;
    dump)
        [ -f "$REGISTRY_FILE" ] && cat "$REGISTRY_FILE"
        exit 0
        ;;
    resolve)
        shift
        resolve_devices "$@"
        exit 0
        ;;
    *)
        # tftp/arp-* and any future dnsmasq action land here and must be a no-op.
        exit 0
        ;;
esac

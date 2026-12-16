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

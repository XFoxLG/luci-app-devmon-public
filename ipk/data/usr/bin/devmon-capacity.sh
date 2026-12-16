#!/bin/sh
# devmon-capacity.sh: passive hourly capacity ledger for the upstream network uplink.
#
# The upstream network rate limit moves through the day, so one static shaper rate can
# never represent it (see docs/configured capacity history). This
# helper folds the WAN byte counters that devmon-collect.sh already samples
# every round (default 3s) into an hourly peak ledger, so the UI can answer
# "how fast has the link actually been lately" without probing anything.
#
# Storage:
#   /tmp/devmon/capacity.cur   in-progress hour: "<hour> <down> <up> <samples>"
#     (tmpfs; lost on reboot, and that only costs the current partial hour)
#   /etc/devmon/capacity.tsv   finished hours, append-only:
#     <hour_epoch> <down_peak_kbit> <up_peak_kbit> <samples> passive
#
# Flash discipline: one ~40 byte append per finished hour (~1 KiB/day) plus a
# single atomic full-file trim once the ledger outgrows the retention window
# (336 rows = 14 days, ~15 KiB per trim). Both stay far below the package's
# 2 MiB/24h write budget. Corrupt lines are dropped by the trim pass instead
# of failing the whole ledger.
#
# Usage:
#   devmon-capacity.sh tick <epoch> <down_kbit> <up_kbit>   fold one sample
#   devmon-capacity.sh dump                                  raw ledger
#   devmon-capacity.sh status                                one-line summary
#
# Test overrides: DEVMON_CAPACITY_CUR, DEVMON_CAPACITY_TSV.

CAP_CUR="${DEVMON_CAPACITY_CUR:-/tmp/devmon/capacity.cur}"
CAP_TSV="${DEVMON_CAPACITY_TSV:-/etc/devmon/capacity.tsv}"
RETENTION_HOURS=336
TRIM_MARGIN_HOURS=24

is_num() {
    case "$1" in
        ''|*[!0-9]*) return 1 ;;
    esac
    return 0
}

ensure_dir() {
    path=$1
    dir=${path%/*}
    [ -n "$dir" ] && [ "$dir" != "$path" ] || return 0
    mkdir -p "$dir" 2>/dev/null
}

flush_hour() {
    # flush_hour <hour_epoch> <down_kbit> <up_kbit> <samples>
    ensure_dir "$CAP_TSV"
    printf '%s %s %s %s passive\n' "$1" "$2" "$3" "$4" >> "$CAP_TSV" 2>/dev/null || return 0

    lines=$(wc -l < "$CAP_TSV" 2>/dev/null)
    is_num "$lines" || lines=0
    [ "$lines" -gt $((RETENTION_HOURS + TRIM_MARGIN_HOURS)) ] || return 0

    # Rewrite surviving rows atomically (tmp + mv); a reader never sees a
    # partial file. Rows outside the window and malformed rows are dropped.
    cutoff=$(( $1 - RETENTION_HOURS * 3600 ))
    tmp="$CAP_TSV.tmp"
    if awk -v c="$cutoff" \
        '$1 ~ /^[0-9]+$/ && ($1 + 0) >= c && NF >= 5 { print $1, $2, $3, $4, $5 }' \
        "$CAP_TSV" > "$tmp" 2>/dev/null; then
        mv "$tmp" "$CAP_TSV" 2>/dev/null || rm -f "$tmp" 2>/dev/null
    else
        rm -f "$tmp" 2>/dev/null
    fi
    return 0
}

cmd_tick() {
    epoch=$1
    down=$2
    up=$3

    is_num "$epoch" || return 0
    is_num "$down" || down=0
    is_num "$up" || up=0
    hour=$(( epoch / 3600 * 3600 ))

    cur_hour=0; cur_down=0; cur_up=0; cur_n=0
    if [ -f "$CAP_CUR" ]; then
        read -r cur_hour cur_down cur_up cur_n < "$CAP_CUR" 2>/dev/null
        is_num "$cur_hour" || cur_hour=0
        is_num "$cur_down" || cur_down=0
        is_num "$cur_up" || cur_up=0
        is_num "$cur_n" || cur_n=0
    fi

    if [ "$cur_hour" != "$hour" ]; then
        if [ "$cur_hour" -gt 0 ] && [ "$cur_n" -gt 0 ]; then
            flush_hour "$cur_hour" "$cur_down" "$cur_up" "$cur_n"
        fi
        cur_hour=$hour
        cur_down=0
        cur_up=0
        cur_n=0
    fi

    [ "$down" -gt "$cur_down" ] && cur_down=$down
    [ "$up" -gt "$cur_up" ] && cur_up=$up
    cur_n=$((cur_n + 1))

    ensure_dir "$CAP_CUR"
    printf '%s %s %s %s\n' "$cur_hour" "$cur_down" "$cur_up" "$cur_n" > "$CAP_CUR" 2>/dev/null
}

cmd_dump() {
    [ -f "$CAP_TSV" ] && cat "$CAP_TSV"
    return 0
}

cmd_status() {
    cur="none"
    [ -f "$CAP_CUR" ] && cur=$(cat "$CAP_CUR" 2>/dev/null)
    rows=$(wc -l < "$CAP_TSV" 2>/dev/null)
    is_num "$rows" || rows=0
    bytes=$(wc -c < "$CAP_TSV" 2>/dev/null)
    is_num "$bytes" || bytes=0
    printf 'cur=%s rows=%s bytes=%s\n' "${cur:-none}" "$rows" "$bytes"
}

case "${1:-}" in
    tick)
        shift
        cmd_tick "$@"
        ;;
    dump)
        cmd_dump
        ;;
    status)
        cmd_status
        ;;
    *)
        printf 'usage: %s {tick <epoch> <down_kbit> <up_kbit>|dump|status}\n' "$0" >&2
        exit 1
        ;;
esac

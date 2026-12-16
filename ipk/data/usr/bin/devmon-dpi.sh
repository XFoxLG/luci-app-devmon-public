#!/bin/sh
# devmon-dpi.sh: bounded protocol/application accounting for devmon.
#
# The tc ledger remains authoritative for per-device byte totals. This helper
# classifies the flows still visible in conntrack and publishes its coverage
# against that tc ledger. HNAT can move established flows past conntrack, so a
# low coverage ratio must be shown as low instead of filling missing bytes with
# guesses. The exact tc/eBPF backend can replace this later without changing
# the ledger or UI formats.
#
# Confidence values are deliberate:
#   exact     a trusted local classifier supplied the domain
#   observed  L4 protocol and destination port came directly from conntrack
#   inferred  a well-known application port was mapped to a product name
#   unknown   no defensible application label is available

umask 077

STATE_DIR="${DEVMON_DPI_DIR:-/tmp/devmon/stats/dpi}"
USAGE_DAY="${DEVMON_STATS_TODAY:-/tmp/devmon/stats/today.tsv}"
DETAIL_DIR="${DEVMON_DETAIL_DIR:-/etc/devmon/usage-detail}"
DOMAIN_DIR="${DEVMON_DOMAIN_DIR:-/etc/devmon/usage-domains}"
SUMMARY_DIR="${DEVMON_SUMMARY_DIR:-/etc/devmon/usage-summary}"
DOMAIN_SUMMARY_DIR="${DEVMON_DOMAIN_SUMMARY_DIR:-/etc/devmon/usage-domain-summary}"
CONNTRACK="${DEVMON_CONNTRACK:-/proc/net/nf_conntrack}"
DOMAIN_SOURCE="${DEVMON_DOMAIN_SOURCE:-/tmp/devmon/stats/domains.source.tsv}"
DNS_MAP="${DEVMON_DNS_MAP:-/tmp/devmon/stats/dns.map.tsv}"
TOP_N="${DEVMON_DPI_TOP_N:-50}"
FLUSH_INTERVAL="${DEVMON_DPI_FLUSH_INTERVAL:-3600}"
RETENTION_DAYS="${DEVMON_DPI_RETENTION_DAYS:-90}"
DOMAIN_HISTORY="${DEVMON_DPI_DOMAIN_HISTORY:-1}"
INCLUDE_IPV6="${DEVMON_DPI_INCLUDE_IPV6:-1}"
POLL_INTERVAL="${DEVMON_DPI_INTERVAL:-30}"
MAX_DETAIL_BYTES="${DEVMON_DPI_MAX_DETAIL_BYTES:-524288}"
MIN_FREE_KB="${DEVMON_DPI_MIN_FREE_KB:-4096}"
MAX_DAILY_WRITE_BYTES="${DEVMON_DPI_DAILY_WRITE_BUDGET:-1572864}"
DETAIL_TOTAL_BYTES="${DEVMON_DPI_DETAIL_TOTAL_BUDGET:-16777216}"
DOMAIN_TOTAL_BYTES="${DEVMON_DPI_DOMAIN_TOTAL_BUDGET:-8388608}"
BUDGET_FILE="${DEVMON_DPI_BUDGET_FILE:-/etc/devmon/.usage-detail-budget}"
LUA_BIN="${DEVMON_LUA_BIN:-lua}"
LUA_SCRIPT="${DEVMON_DPI_LUA:-/usr/lib/lua/devmon/dpi.lua}"

NOW_FLOWS="$STATE_DIR/flows.now.tsv"
PREV_FLOWS="$STATE_DIR/flows.prev.tsv"
SERVICES="$STATE_DIR/services.tsv"
DOMAINS="$STATE_DIR/domains.tsv"
PROTOCOLS="$STATE_DIR/protocols.tsv"
CLASSIFICATION="$STATE_DIR/classification.tsv"
TODAY_DAY="$STATE_DIR/today.day"
LAST_FLUSH="$STATE_DIR/lastflush"
LAST_POLL="$STATE_DIR/lastpoll"
LAST_COST="$STATE_DIR/lastcost"
SHADOW_START="$STATE_DIR/shadow.start"
ENGINE_JSON="$STATE_DIR/engine.json"

is_num() {
    case "${1:-}" in ''|*[!0-9]*) return 1 ;; esac
    return 0
}

clamp_num() {
    v=${1:-}; d=${2:-0}; lo=${3:-0}; hi=${4:-2147483647}
    is_num "$v" || v=$d
    [ "$v" -ge "$lo" ] 2>/dev/null || v=$lo
    [ "$v" -le "$hi" ] 2>/dev/null || v=$hi
    printf '%s' "$v"
}

now_mono() {
    cut -d' ' -f1 /proc/uptime 2>/dev/null
}

line_count() {
    count=$(grep -c . "$1" 2>/dev/null)
    is_num "$count" || count=0
    printf '%s' "$count"
}

TOP_N=$(clamp_num "$TOP_N" 50 1 500)
FLUSH_INTERVAL=$(clamp_num "$FLUSH_INTERVAL" 3600 60 86400)
RETENTION_DAYS=$(clamp_num "$RETENTION_DAYS" 90 1 3650)
DOMAIN_HISTORY=$(clamp_num "$DOMAIN_HISTORY" 1 0 1)
POLL_INTERVAL=$(clamp_num "$POLL_INTERVAL" 30 5 3600)
MAX_DETAIL_BYTES=$(clamp_num "$MAX_DETAIL_BYTES" 524288 65536 1048576)
MIN_FREE_KB=$(clamp_num "$MIN_FREE_KB" 4096 0 1048576)
MAX_DAILY_WRITE_BYTES=$(clamp_num "$MAX_DAILY_WRITE_BYTES" 1572864 65536 2097152)
DETAIL_TOTAL_BYTES=$(clamp_num "$DETAIL_TOTAL_BYTES" 16777216 1048576 67108864)
DOMAIN_TOTAL_BYTES=$(clamp_num "$DOMAIN_TOTAL_BYTES" 8388608 1048576 33554432)

day_of() {
    date -d "@$1" +%Y-%m-%d 2>/dev/null
}

# Published detail archives have five or six TSV columns. v0.12.0-v0.13.13
# wrote some counts inside the confidence field; recover those
# explicit integers without rewriting the original history on read. Legacy
# Other rows with zero counts remain zero: their lost bytes cannot be guessed.
AWK_DETAIL_ARCHIVE='
    function detail_row(    n,a) {
        if(NF==5) {ip=$1; family="ipv4"; app=$2; d=$3; u=$4; conf=$5}
        else if(NF==6) {ip=$1; family=$2; app=$3; d=$4; u=$5; conf=$6}
        else return 0
        if(d !~ /^[0-9]+$/ || u !~ /^[0-9]+$/) return 0
        if(conf ~ /^(exact|observed|inferred|unknown)$/) return 1
        if(d==0 && u==0) {
            n=split(conf,a," ")
            if(n==3 && a[1] ~ /^(exact|observed|inferred|unknown)$/ &&
                a[2] ~ /^[0-9]+$/ && a[3] ~ /^[0-9]+$/) {
                conf=a[1]; d=a[2]; u=a[3]; return 1
            }
            if(conf==" 0 0") {conf="unknown"; return 1}
        }
        return 0
    }
'

snapshot_flows() {
    wanted=${1:-}
    [ -n "$wanted" ] && [ -f "$wanted" ] || wanted=/dev/null
    [ -f "$DNS_MAP" ] || DNS_MAP=/dev/null
    mkdir -p "$STATE_DIR" 2>/dev/null || return 1
    "$LUA_BIN" "$LUA_SCRIPT" snapshot "$STATE_DIR" "$wanted" "$DNS_MAP" "$CONNTRACK" "$INCLUDE_IPV6"

}

dpi_error() {
    printf 'devmon-dpi: %s\n' "$1" >&2
    return 1
}

prepare_day() {
    cday=$(day_of "$1")
    case "$cday" in [0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]) ;; *) dpi_error bad-day; return 1 ;; esac
    # A published date completes the pending transition even if deleting its
    # receipt failed. Never release those already-published new-day rows again.
    if [ -f "$TODAY_DAY.pending" ] && [ -f "$TODAY_DAY" ]; then
        rm -f "$TODAY_DAY.pending" || { dpi_error day-receipt-delete-failed; return 1; }
    fi
    oldday=$(cat "$TODAY_DAY" 2>/dev/null)
    if [ -n "$oldday" ] && [ "$oldday" != "$cday" ]; then
        # Refuse a rollover until all old-day publications succeed. Conntrack's
        # previous snapshot stays untouched so the next poll can retry its delta.
        flush "$oldday" || { dpi_error day-flush-failed; return 1; }
        [ ! -d "$TODAY_DAY.pending" ] || { dpi_error day-receipt-conflict; return 1; }
        # Withdraw the date while live files change. Readers checking the date
        # before/after a read cannot label the old aggregate as the new day.
        mv "$TODAY_DAY" "$TODAY_DAY.pending" || { dpi_error day-withdraw-failed; return 1; }
    fi
    if [ -z "$oldday" ] && [ ! -f "$TODAY_DAY.pending" ]; then
        if [ -s "$SERVICES" ] || [ -s "$DOMAINS" ]; then
            dpi_error unknown-live-day; return 1
        fi
        : > "$TODAY_DAY.pending" || { dpi_error day-receipt-write-failed; return 1; }
    fi
    if [ -f "$TODAY_DAY.pending" ]; then
        # Old bytes are already archived. A failed release/seed/publication can
        # retry from that archive without flushing partially seeded new rows as
        # the old date or consuming another conntrack observation.
        rm -f "$SERVICES" "$DOMAINS" "$STATE_DIR/services.compacted" \
            || { dpi_error day-release-failed; return 1; }
        : > "$STATE_DIR/aggregate.dirty" || return 1
    fi
    if [ ! -f "$SERVICES" ]; then
        : > "$SERVICES.tmp" || return 1
        archive="$DETAIL_DIR/$cday.tsv"
        if [ -f "$SUMMARY_DIR/$cday.carry.tsv" ]; then
            "$LUA_BIN" "$LUA_SCRIPT" restore "$STATE_DIR" detail "$cday" "$SUMMARY_DIR/$cday.carry.tsv" \
                || { dpi_error detail-carry-restore-failed; return 1; }
            present=$(cat "$STATE_DIR/restore.present") || return 1
            [ "$present" != 1 ] || archive="$STATE_DIR/restore.tsv"
        fi
        if [ -f "$archive" ]; then
            # Published archives contain application aggregates, including Other.
            # Preserve only that granularity after reboot, with unknown protocol
            # and port 0. Legacy five-column archives explicitly describe IPv4.
            awk -F '\t' "$AWK_DETAIL_ARCHIVE"'
                {
                    if(!detail_row()) {bad=1; next}
                    if(d+0>0) printf "%s|down|%s|unknown|0|%s|%s|%s|0\n",ip,family,app,conf,d
                    if(u+0>0) printf "%s|up|%s|unknown|0|%s|%s|0|%s\n",ip,family,app,conf,u
                }
                END {if(bad) exit 1}
            ' "$archive" > "$SERVICES.tmp" || { dpi_error detail-archive-invalid; return 1; }
        fi
        mv "$SERVICES.tmp" "$SERVICES" || return 1
    fi
    if [ ! -f "$DOMAINS" ]; then
        : > "$DOMAINS.tmp" || return 1
        archive="$DOMAIN_DIR/$cday.tsv"
        if [ -f "$DOMAIN_SUMMARY_DIR/$cday.carry.tsv" ]; then
            "$LUA_BIN" "$LUA_SCRIPT" restore "$STATE_DIR" domain "$cday" "$DOMAIN_SUMMARY_DIR/$cday.carry.tsv" \
                || { dpi_error domain-carry-restore-failed; return 1; }
            present=$(cat "$STATE_DIR/restore.present") || return 1
            [ "$present" != 1 ] || archive="$STATE_DIR/restore.tsv"
        fi
        if [ -f "$archive" ]; then
            awk -F '\t' '
                NF!=4 || $3 !~ /^[0-9]+$/ || $4 !~ /^[0-9]+$/ {bad=1; next}
                {printf "%s|%s %.0f %.0f\n",$1,$2,$3,$4}
                END {if(bad) exit 1}
            ' "$archive" > "$DOMAINS.tmp" || { dpi_error domain-archive-invalid; return 1; }
        fi
        mv "$DOMAINS.tmp" "$DOMAINS" || return 1
    fi
    if [ -f "$TODAY_DAY.pending" ]; then
        refresh_aggregate || { dpi_error day-aggregate-failed; return 1; }
        [ ! -d "$TODAY_DAY.tmp" ] && [ ! -d "$TODAY_DAY" ] \
            || { dpi_error day-target-conflict; return 1; }
        printf '%s\n' "$cday" > "$TODAY_DAY.tmp" && mv "$TODAY_DAY.tmp" "$TODAY_DAY" \
            || { dpi_error day-publish-failed; return 1; }
        rm -f "$TODAY_DAY.pending" || { dpi_error day-receipt-delete-failed; return 1; }
    fi
}

fold_services() {
    # Preserve every nonzero row. An empty delta reuses the same-day aggregate
    # after the one-time removal of zero rows left by older published versions.
    aggregate_current=0
    [ "$(cat "$STATE_DIR/services.compacted" 2>/dev/null)" != ordered ] || aggregate_current=1
    if [ ! -s "$STATE_DIR/services.delta.tsv" ] && [ "$aggregate_current" = 1 ] \
        && [ ! -f "$STATE_DIR/aggregate.dirty" ] && [ -f "$PROTOCOLS" ] \
        && [ -f "$CLASSIFICATION" ] && [ -f "$STATE_DIR/aggregate.meta" ]; then
        return 0
    fi
    if [ "$aggregate_current" = 1 ] && [ ! -f "$STATE_DIR/aggregate.dirty" ] && [ -f "$PROTOCOLS" ] \
        && [ -f "$CLASSIFICATION" ] && [ -f "$STATE_DIR/aggregate.meta" ]; then
        "$LUA_BIN" "$LUA_SCRIPT" fold "$STATE_DIR" incremental
    else
        "$LUA_BIN" "$LUA_SCRIPT" fold "$STATE_DIR" \
            && "$LUA_BIN" "$LUA_SCRIPT" aggregate "$STATE_DIR" "$SERVICES.tmp"
    fi
}

fold_domains() {
    [ "$DOMAIN_HISTORY" = "1" ] || return 0
    source_tmp="$STATE_DIR/domains.source.processing"
    if [ -f "$source_tmp" ]; then
        :
    elif [ -s "$DOMAIN_SOURCE" ]; then
        mv "$DOMAIN_SOURCE" "$source_tmp" || return 1
    else
        return 0
    fi
    awk '
        FILENAME==ARGV[1] {
            n=split($1,a,"|")
            if(NF!=3 || n!=2 || $2 !~ /^[0-9]+$/ || $3 !~ /^[0-9]+$/) {bad=1; next}
            down[$1]+=$2; up[$1]+=$3; next
        }
        {
            if(NF!=4 || $3 !~ /^[A-Za-z0-9._:-]+$/ || $4 !~ /^[0-9]+$/ || ($2!="up" && $2!="down")) {bad=1; next}
            key=$1 "|" $3
            if($2=="down") down[key]+=$4
            else up[key]+=$4
        }
        END {
            for(k in down) if(down[k]>0 || up[k]>0) printf "%s %.0f %.0f\n",k,down[k],up[k]
            for(k in up) if(!(k in down) && up[k]>0) printf "%s 0 %.0f\n",k,up[k]
            if(bad) exit 1
        }
    ' "$DOMAINS" "$source_tmp" > "$DOMAINS.tmp" || { dpi_error domain-fold-invalid; return 1; }
}

finish_fold() {
    # An interrupted multi-file fold resumes its remaining renames before a new
    # snapshot. Each staged file is consumed once, so retry cannot re-add bytes.
    [ -f "$STATE_DIR/poll.commit/ready" ] || return 0
    aggregate_commit=0
    if [ -f "$STATE_DIR/poll.commit/aggregate-dirty" ]; then
        aggregate_commit=1
        : > "$STATE_DIR/aggregate.dirty" || { dpi_error fold-dirty-write-failed; return 1; }
    fi
    for name in services.tsv domains.tsv flows.prev.tsv protocols.tsv classification.tsv aggregate.meta; do
        if [ -f "$STATE_DIR/poll.commit/$name" ]; then
            [ ! -d "$STATE_DIR/$name" ] || { dpi_error "fold-target-conflict:$name"; return 1; }
            mv "$STATE_DIR/poll.commit/$name" "$STATE_DIR/$name" || { dpi_error "fold-rename-failed:$name"; return 1; }
        fi
    done
    if [ -f "$STATE_DIR/poll.commit/domain-batch" ]; then
        rm -f "$STATE_DIR/domains.source.processing" || { dpi_error fold-domain-batch-delete-failed; return 1; }
    fi
    printf 'ordered\n' > "$STATE_DIR/services.compacted" || { dpi_error fold-compacted-write-failed; return 1; }
    [ "$aggregate_commit" != 1 ] || rm -f "$STATE_DIR/aggregate.dirty" \
        || { dpi_error fold-dirty-delete-failed; return 1; }
    # Keep both receipts while cleaning the consumed batch and clearing dirty.
    rm -f "$STATE_DIR/poll.commit/domain-batch" || { dpi_error fold-stage-delete-failed; return 1; }
    if ! rm -f "$STATE_DIR/poll.commit/aggregate-dirty" "$STATE_DIR/poll.commit/ready" \
        || ! rmdir "$STATE_DIR/poll.commit"; then
        : > "$STATE_DIR/poll.commit/ready" || return 1
        [ "$aggregate_commit" != 1 ] || : > "$STATE_DIR/poll.commit/aggregate-dirty" || return 1
        dpi_error fold-stage-delete-failed; return 1
    fi
}

commit_fold() {
    mkdir -p "$STATE_DIR/poll.commit" || { dpi_error fold-stage-mkdir-failed; return 1; }
    if [ -f "$SERVICES.tmp" ]; then
        mv "$SERVICES.tmp" "$STATE_DIR/poll.commit/services.tsv" || { dpi_error fold-service-stage-failed; return 1; }
        for name in protocols.tsv classification.tsv aggregate.meta; do
            mv "$STATE_DIR/$name.tmp" "$STATE_DIR/poll.commit/$name" \
                || { dpi_error "fold-aggregate-stage-failed:$name"; return 1; }
        done
        : > "$STATE_DIR/poll.commit/aggregate-dirty" || { dpi_error fold-dirty-stage-failed; return 1; }
    fi
    [ ! -f "$DOMAINS.tmp" ] || mv "$DOMAINS.tmp" "$STATE_DIR/poll.commit/domains.tsv" \
        || { dpi_error fold-domain-stage-failed; return 1; }
    cp "$NOW_FLOWS" "$STATE_DIR/poll.commit/flows.prev.tsv" || { dpi_error fold-flow-stage-failed; return 1; }
    if [ "$DOMAIN_HISTORY" = "1" ] && [ -f "$STATE_DIR/domains.source.processing" ]; then
        : > "$STATE_DIR/poll.commit/domain-batch" || { dpi_error fold-domain-marker-failed; return 1; }
    fi
    : > "$STATE_DIR/poll.commit/ready" || { dpi_error fold-ready-write-failed; return 1; }
    finish_fold
}

day_file_filter() {
    dir=$1; day=$2
    file="$dir/$day.tsv"
    [ -f "$file" ] && printf '%s\n' "$file"
}

budget_used() {
    budget_now=${1:-$(date +%s)}
    [ -f "$BUDGET_FILE" ] || { printf '0'; return 0; }
    awk -v now="$budget_now" '
        NF!=2 || $1 !~ /^[0-9]+$/ || $2 !~ /^[0-9]+$/ {bad=1; next}
        $1 >= now-86400 {n+=$2}
        END {if(bad) exit 1; printf "%.0f",n+0}
    ' "$BUDGET_FILE"
}

publish_file() (
    # Generate on tmpfs, reserve the write budget, then atomically publish.
    source=$1; target=$2
    [ -f "$source" ] || { dpi_error publish-source-missing; return 1; }
    if [ -f "$target" ] && cmp -s "$source" "$target"; then return 0; fi
    bytes=$(wc -c < "$source")
    is_num "$bytes" && [ "$bytes" -le "$MAX_DETAIL_BYTES" ] || { dpi_error archive-capacity; return 1; }
    mkdir -p "$(dirname "$target")" "$(dirname "$BUDGET_FILE")" || return 1
    [ ! -d "$target" ] && [ ! -d "$target.tmp" ] && [ ! -d "$BUDGET_FILE.tmp" ] \
        || { dpi_error publish-target-conflict; return 1; }
    used=$(budget_used) || { dpi_error budget-invalid; return 1; }
    # Replacing the bounded budget log writes its retained rows too. Reserve
    # those bytes, not only the new line, so the advertised flash budget holds.
    budget_log_bytes=0
    [ ! -f "$BUDGET_FILE" ] || budget_log_bytes=$(wc -c < "$BUDGET_FILE")
    charge=$((bytes+budget_log_bytes+64))
    [ $((used+charge)) -le "$MAX_DAILY_WRITE_BYTES" ] || { dpi_error budget-exhausted; return 1; }
    free_kb=$(df -Pk "$(dirname "$target")" 2>/dev/null | awk 'NR==2 && $4 ~ /^[0-9]+$/ {print $4}')
    is_num "$free_kb" && [ "$free_kb" -ge "$MIN_FREE_KB" ] || { dpi_error space-low; return 1; }
    budget_source=/dev/null; [ ! -f "$BUDGET_FILE" ] || budget_source=$BUDGET_FILE
    awk -v now="$(date +%s)" '$1>=now-86400 {print}' "$budget_source" > "$STATE_DIR/budget.tmp" || return 1
    printf '%s %s\n' "$(date +%s)" "$charge" >> "$STATE_DIR/budget.tmp" || return 1
    cp "$STATE_DIR/budget.tmp" "$BUDGET_FILE.tmp" && mv "$BUDGET_FILE.tmp" "$BUDGET_FILE" \
        || { dpi_error budget-write-failed; return 1; }
    if ! cp "$source" "$target.tmp" || ! cmp -s "$source" "$target.tmp" || ! mv "$target.tmp" "$target"; then
        rm -f "$target.tmp"
        dpi_error archive-write-failed; return 1
    fi
)

write_archive_month() (
    kind=$1; dir=$2; summary=$3; month=${4%-*}
    : > "$STATE_DIR/month.files" || { dpi_error month-list-write-failed; return 1; }
    for file in "$dir"/"$month"-*.tsv; do
        [ ! -f "$file" ] || printf '%s\n' "${file##*/}" >> "$STATE_DIR/month.files" \
            || { dpi_error month-list-write-failed; return 1; }
    done
    for file in "$summary"/"$month"-*.carry.tsv; do
        name=${file##*/}; name=${name%.carry.tsv}
        [ ! -f "$file" ] || printf '%s.tsv\n' "$name" >> "$STATE_DIR/month.files" \
            || { dpi_error month-list-write-failed; return 1; }
    done
    [ -s "$STATE_DIR/month.files" ] || return 0
    sort -u "$STATE_DIR/month.files" > "$STATE_DIR/month.files.sorted" || { dpi_error month-list-sort-failed; return 1; }
    "$LUA_BIN" "$LUA_SCRIPT" month "$STATE_DIR" "$kind" "$month" "$summary" "$STATE_DIR/month.files.sorted" "$dir" \
        || { dpi_error "$kind-month-invalid"; return 1; }
    bytes=$(wc -c < "$STATE_DIR/month.tsv") || { dpi_error month-size-failed; return 1; }
    if [ "$kind" = detail ] && [ "$bytes" -gt "$MAX_DETAIL_BYTES" ]; then
        "$LUA_BIN" "$LUA_SCRIPT" month-top "$STATE_DIR" "$TOP_N" || { dpi_error month-top-failed; return 1; }
        publish_file "$STATE_DIR/month.top.tsv" "$summary/$month.tsv"
        return $?
    fi
    publish_file "$STATE_DIR/month.tsv" "$summary/$month.tsv"
)

write_month_summary() { write_archive_month detail "$DETAIL_DIR" "$SUMMARY_DIR" "$1"; }

carry_day() (
    kind=$1; summary=$2; day=$3; source=$4; existing_only=${5:-0}
    rm -f "$STATE_DIR/carry.tsv" || { dpi_error carry-stage-clear-failed; return 1; }
    "$LUA_BIN" "$LUA_SCRIPT" carry "$STATE_DIR" "$kind" "$day" "$summary/$day.carry.tsv" "$source" "$existing_only" \
        || { dpi_error "$kind-carry-invalid"; return 1; }
    [ ! -f "$STATE_DIR/carry.tsv" ] || publish_file "$STATE_DIR/carry.tsv" "$summary/$day.carry.tsv"
)

prune_day() (
    kind=$1; dir=$2; summary=$3; file=$4
    day=${file%.tsv}
    # Publish exact per-day provenance before deleting its only source. The
    # monthly reader excludes carried dates while a failed deletion is retried.
    carry_day "$kind" "$summary" "$day" "$dir/$file" || return 1
    # Domain month queries stream complete daily/carry sources on demand. A
    # redundant whole-month domain cache is unnecessary for safe day pruning.
    [ "$kind" != detail ] || write_archive_month "$kind" "$dir" "$summary" "$day" || return 1
    rm -f "$dir/$file" || { dpi_error "prune-delete-failed:$dir/$file"; return 1; }
)

prune_months() (
    dir=$1
    : > "$STATE_DIR/month.names" || { dpi_error month-prune-list-failed; return 1; }
    for path in "$dir"/*.tsv; do
        [ -f "$path" ] || continue
        file=${path##*/}; month=${file%.tsv}
        case "$month" in
            [0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9].carry) month=${month%-*} ;;
        esac
        case "$month" in
            [0-9][0-9][0-9][0-9]-[0-9][0-9]) printf '%s\n' "$month" >> "$STATE_DIR/month.names" || return 1 ;;
        esac
    done
    sort -ru "$STATE_DIR/month.names" > "$STATE_DIR/month.names.sorted" || { dpi_error month-prune-sort-failed; return 1; }
    n=0
    while IFS= read -r month; do
        n=$((n+1))
        if [ "$n" -gt 12 ]; then
            rm -f "$dir/$month.tsv" "$dir/$month"-*.carry.tsv || { dpi_error "month-prune-delete-failed:$month"; return 1; }
        fi
    done < "$STATE_DIR/month.names.sorted"
)

prune_history() (
    n=0
    list_days "$DETAIL_DIR" || return 1
    sort -r "$STATE_DIR/day.names" > "$STATE_DIR/day.names.sorted" || { dpi_error prune-sort-failed; return 1; }
    while IFS= read -r f; do
        n=$((n + 1))
        [ "$n" -le "$RETENTION_DAYS" ] || prune_day detail "$DETAIL_DIR" "$SUMMARY_DIR" "$f" || return 1
    done < "$STATE_DIR/day.names.sorted"
    # Domain history is intentionally long-lived. Each day's file is size
    # capped by flush(), and the flush itself refuses to consume the final
    # 4 MiB of overlay.
    prune_history_bytes detail "$DETAIL_DIR" "$SUMMARY_DIR" "$DETAIL_TOTAL_BYTES" || return 1
    prune_history_bytes domain "$DOMAIN_DIR" "$DOMAIN_SUMMARY_DIR" "$DOMAIN_TOTAL_BYTES" || return 1
    prune_months "$SUMMARY_DIR" || return 1
    prune_months "$DOMAIN_SUMMARY_DIR" || return 1
)

list_days() {
    [ ! -e "$1" ] || [ -d "$1" ] || { dpi_error "history-directory-invalid:$1"; return 1; }
    [ ! -d "$1" ] || { [ -r "$1" ] && [ -x "$1" ]; } || { dpi_error "history-directory-unreadable:$1"; return 1; }
    : > "$STATE_DIR/day.names" || { dpi_error prune-list-write-failed; return 1; }
    for file in "$1"/*.tsv; do
        [ -f "$file" ] || continue
        name=${file##*/}
        case "$name" in
            [0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9].tsv)
                printf '%s\n' "$name" >> "$STATE_DIR/day.names" || { dpi_error prune-list-write-failed; return 1; } ;;
        esac
    done
}

history_bytes() {
    dir=$1
    total=0
    for file in "$dir"/*.tsv; do
        [ -f "$file" ] || continue
        size=$(wc -c < "$file") || { dpi_error "history-size-failed:$file"; return 1; }
        is_num "$size" || { dpi_error "history-size-invalid:$file"; return 1; }
        total=$((total + size))
    done
    printf '%s' "$total"
}

history_kb() {
    # Status is display-only. Counting every retained file with one or two
    # forks per file made a 90-day history expensive once every poll. `du -sk`
    # gives the same bounded usage view with one process for the directory;
    # capacity enforcement still uses the exact byte accounting above.
    dir=$1
    kb=$(du -sk "$dir" 2>/dev/null | awk '{print $1 + 0}')
    is_num "$kb" || kb=0
    printf '%s' "$kb"
}

prune_history_bytes() (
    kind=$1; dir=$2; summary=$3; limit=$4
    total=$(history_bytes "$dir") || return 1
    list_days "$dir" || return 1
    sort "$STATE_DIR/day.names" > "$STATE_DIR/day.names.sorted" || { dpi_error prune-sort-failed; return 1; }
    while IFS= read -r file; do
        [ "$total" -le "$limit" ] && break
        size=$(wc -c < "$dir/$file") || { dpi_error "history-size-failed:$file"; return 1; }
        is_num "$size" || { dpi_error "history-size-invalid:$file"; return 1; }
        prune_day "$kind" "$dir" "$summary" "$file" || return 1
        total=$((total - size))
    done < "$STATE_DIR/day.names.sorted"
    [ "$total" -le "$limit" ] || { dpi_error history-capacity; return 1; }
)

flush() (
    settle_fold || return 1
    if [ -f "$TODAY_DAY.pending" ] && [ ! -f "$TODAY_DAY" ]; then
        dpi_error day-publication-pending; return 1
    fi
    fday=${1:-$(cat "$TODAY_DAY" 2>/dev/null)}
    [ -n "$fday" ] || return 0
    case "$fday" in [0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]) ;; *) dpi_error bad-day; return 1 ;; esac
    if [ -s "$SERVICES" ]; then
        refresh_aggregate || return 1
        awk -F '\t' '{printf "%s|%s|%s|%s|%.0f|%.0f|%.0f\n",$1,$2,$3,$6,$4,$5,$4+$5}' \
            "$PROTOCOLS" > "$STATE_DIR/detail.aggregate" || return 1
        sort -t '|' -k7,7nr -k1,1 -k2,2 -k3,3 "$STATE_DIR/detail.aggregate" > "$STATE_DIR/detail.sorted" || return 1
        awk -F '|' -v topn="$TOP_N" '
            {
                ip=$1; family=$2; app=$3; conf=$4; down=$5; up=$6
                if(down+up==0) next
                # An archived Other bucket cannot be promoted to an application.
                if(app=="Other" || ++n[ip]>topn) {od[ip]+=down; ou[ip]+=up}
                else printf "%s\t%s\t%s\t%.0f\t%.0f\t%s\n",ip,family,app,down,up,conf
            }
            END {for(ip in od) printf "%s\t-mixed\tOther\t%.0f\t%.0f\tunknown\n",ip,od[ip],ou[ip]}
        ' "$STATE_DIR/detail.sorted" > "$STATE_DIR/detail.unsorted" || return 1
        sort "$STATE_DIR/detail.unsorted" > "$STATE_DIR/detail.tsv" || return 1
        carry_day detail "$SUMMARY_DIR" "$fday" "$STATE_DIR/detail.tsv" 1 || return 1
        publish_file "$STATE_DIR/detail.tsv" "$DETAIL_DIR/$fday.tsv" || return 1
    fi
    if [ "$DOMAIN_HISTORY" = "1" ] && [ -s "$DOMAINS" ]; then
        # Runtime domain rows are key-space-down-space-up, so parse the key
        # separately. The archive stays the published four-column TSV format.
        awk '
            NF!=3 || $2 !~ /^[0-9]+$/ || $3 !~ /^[0-9]+$/ {bad=1; next}
            {split($1,a,"|"); printf "%s\t%s\t%.0f\t%.0f\n",a[1],a[2],$2,$3}
            END {if(bad) exit 1}
        ' "$DOMAINS" > "$STATE_DIR/domain.unsorted" || { dpi_error domains-invalid; return 1; }
        sort "$STATE_DIR/domain.unsorted" > "$STATE_DIR/domain.tsv" || return 1
        carry_day domain "$DOMAIN_SUMMARY_DIR" "$fday" "$STATE_DIR/domain.tsv" 1 || return 1
        publish_file "$STATE_DIR/domain.tsv" "$DOMAIN_DIR/$fday.tsv" || return 1
    fi
    # Domain history keeps every domain in daily files and exact carry fragments.
    # dpi.lua month merges those sources on demand without a persistent size cap.
    # Existing published domain month caches remain intact within retention.
    write_month_summary "$fday" || return 1
    prune_history || { dpi_error prune-failed; return 1; }
    date +%s > "$LAST_FLUSH" || { dpi_error flush-stamp-failed; return 1; }
)

settle_fold() {
    if [ -d "$STATE_DIR/poll.commit" ]; then
        [ -f "$STATE_DIR/poll.commit/ready" ] || { dpi_error fold-publication-pending; return 1; }
        finish_fold || return 1
    fi
}

refresh_aggregate() {
    settle_fold || return 1
    # One service pass builds the live applications, confidence and totals.
    # Empty deltas can reuse this aggregate while ledger/meta are refreshed.
    if [ -f "$STATE_DIR/aggregate.dirty" ] || [ ! -f "$STATE_DIR/aggregate.meta" ] \
        || [ ! -f "$PROTOCOLS" ] || [ ! -f "$CLASSIFICATION" ]; then
        "$LUA_BIN" "$LUA_SCRIPT" aggregate "$STATE_DIR" || return 1
        : > "$STATE_DIR/aggregate.dirty" || { dpi_error aggregate-dirty-write-failed; return 1; }
        mv "$PROTOCOLS.tmp" "$PROTOCOLS" && mv "$CLASSIFICATION.tmp" "$CLASSIFICATION" \
            && mv "$STATE_DIR/aggregate.meta.tmp" "$STATE_DIR/aggregate.meta" || return 1
        rm -f "$STATE_DIR/aggregate.dirty" || return 1
    fi
}

status() {
    epoch=${1:-$(date +%s)}
    [ -f "$SHADOW_START" ] || printf '%s\n' "$epoch" > "$SHADOW_START"
    start=$(cat "$SHADOW_START" 2>/dev/null)
    is_num "$start" || start=$epoch
    elapsed=$((epoch-start))
    refresh_aggregate || return 1
    read -r classified services pcount v6rows < "$STATE_DIR/aggregate.meta" || return 1
    ledger_source=/dev/null; [ ! -f "$USAGE_DAY" ] || ledger_source=$USAGE_DAY
    total=$(awk '{d+=$2; u+=$3} END {printf "%.0f",d+u}' "$ledger_source") || return 1
    coverage=$(awk -v c="$classified" -v t="$total" 'BEGIN {n=t>0 ? int(c*100/t) : 0; if(n>100)n=100; print n}')
    ready=false
    [ "$coverage" -ge 95 ] && [ "$elapsed" -ge 86400 ] && [ -f "$STATE_DIR/quality.ok" ] && ready=true
    flows=$(line_count "$NOW_FLOWS")
    confjson=$(awk -F '\t' '
        BEGIN {printf "{"}
        {printf "%s\"%s\":{\"flows\":%d,\"bytes\":%.0f}",(n++ ? "," : ""),$1,$2,$3}
        END {printf "}"}
    ' "$CLASSIFICATION") || return 1
    # A completed poll can measure its full publication only afterwards. Publish
    # that previous complete measurement with its epoch on the next status.
    poll_ms=$(cat "$LAST_COST" 2>/dev/null); is_num "$poll_ms" || poll_ms=0
    cost_ts=$(cat "$STATE_DIR/lastcost.ts" 2>/dev/null); is_num "$cost_ts" || cost_ts=0
    budget_bytes=$(budget_used "$epoch") || return 1
    detail_bytes=$(( $(history_kb "$DETAIL_DIR") * 1024 ))
    domain_bytes=$(( $(history_kb "$DOMAIN_DIR") * 1024 ))
    printf '{"ts":%s,"backend":"tc-total+conntrack-shadow","classification_backend":"conntrack-proc","exact_ebpf":false,"ready":%s,"shadow_seconds":%s,"coverage_pct":%s,"flows":%s,"services":%s,"protocols":%s,"ipv6_rows":%s,"confidence":%s,"classified_bytes":%s,"tc_total_bytes":%s,"domain_history":%s,"poll_ms":%s,"poll_cost_ts":%s,"daily_write_bytes":%s,"daily_write_budget":%s,"detail_history_bytes":%s,"detail_history_budget":%s,"domain_history_bytes":%s,"domain_history_budget":%s}\n' \
        "$epoch" "$ready" "$elapsed" "$coverage" "$flows" "$services" "$pcount" "$v6rows" "$confjson" \
        "$classified" "$total" "$([ "$DOMAIN_HISTORY" = "1" ] && echo true || echo false)" \
        "$poll_ms" "$cost_ts" "$budget_bytes" "$MAX_DAILY_WRITE_BYTES" \
        "$detail_bytes" "$DETAIL_TOTAL_BYTES" "$domain_bytes" "$DOMAIN_TOTAL_BYTES" > "$ENGINE_JSON.tmp" \
        && mv "$ENGINE_JSON.tmp" "$ENGINE_JSON" || return 1
    cat "$ENGINE_JSON"
}

export_data() {
    fmt=${1:-csv}
    case "$fmt" in
        csv)
            printf '"ip","direction","protocol","port","application","download_bytes","upload_bytes","confidence"\n'
            awk -F '|' '{
                gsub(/\"/, "", $1); gsub(/\"/, "", $6); gsub(/\"/, "", $7)
                printf "\"%s\",\"%s\",\"%s\",%s,\"%s\",%.0f,%.0f,\"%s\"\n",
                    $1,$2,$4,$5,$6,$8,$9,$7
            }' "$SERVICES" 2>/dev/null
            ;;
        json)
            printf '{"rows":['
            awk -F '|' '{
                gsub(/\\/, "\\\\", $1); gsub(/\"/, "\\\"", $1)
                gsub(/\\/, "\\\\", $6); gsub(/\"/, "\\\"", $6)
                printf "%s{\"ip\":\"%s\",\"direction\":\"%s\",\"protocol\":\"%s\",\"port\":%s,\"application\":\"%s\",\"download\":%.0f,\"upload\":%.0f,\"confidence\":\"%s\"}",
                    (n++ ? "," : ""), $1,$2,$4,$5,$6,$8,$9,$7
            }' "$SERVICES" 2>/dev/null
            printf ']}\n'
            ;;
        *) return 2 ;;
    esac
}

cmd=${1:-status}
shift 2>/dev/null || true
# status refreshes its RAM summary too. Serialize every command with poll and
# cleanup, using a stable inode outside the directory cleanup removes. Child
# commands inherit the descriptor until their writes have actually finished.
command -v flock >/dev/null 2>&1 || { dpi_error flock-unavailable; exit 1; }
mkdir -p "$(dirname "$STATE_DIR")" || exit 1
exec 6>"${STATE_DIR}.writer.lock" || exit 1
lock_waited=0
until flock -n 6; do
    [ "$lock_waited" -lt 35 ] || { dpi_error writer-lock-timeout; exit 1; }
    lock_waited=$((lock_waited + 1))
    sleep 1
done
mkdir -p "$STATE_DIR" || exit 1
case "$cmd" in
    poll)
        now=$(date +%s)
        poll_start=$(now_mono)
        finish_fold || { dpi_error fold-commit-failed; exit 1; }
        last_poll=$(cat "$LAST_POLL" 2>/dev/null)
        is_num "$last_poll" || last_poll=0
        if [ "$now" -ge "$last_poll" ] && [ $((now-last_poll)) -lt "$POLL_INTERVAL" ] \
            && [ "$(cat "$TODAY_DAY" 2>/dev/null)" = "$(day_of "$now")" ] \
            && [ ! -s "$DOMAIN_SOURCE" ] && [ ! -f "$STATE_DIR/domains.source.processing" ] \
            && [ ! -d "$STATE_DIR/poll.commit" ]; then
            exit 0
        fi
        # Discard only uncommitted staging. Live totals and previous flow
        # counters remain the retry baseline until the complete fold commits.
        if [ -d "$STATE_DIR/poll.commit" ] && [ ! -f "$STATE_DIR/poll.commit/ready" ]; then
            rm -f "$SERVICES.tmp" "$DOMAINS.tmp" "$PROTOCOLS.tmp" "$CLASSIFICATION.tmp" \
                "$STATE_DIR/aggregate.meta.tmp" || { dpi_error fold-temp-delete-failed; exit 1; }
            rm -rf "$STATE_DIR/poll.commit" || { dpi_error fold-uncommitted-delete-failed; exit 1; }
        fi
        prepare_day "$now" || exit 1
        rm -f "$SERVICES.tmp" "$DOMAINS.tmp" "$PROTOCOLS.tmp" "$CLASSIFICATION.tmp" \
            "$STATE_DIR/aggregate.meta.tmp" || { dpi_error fold-temp-delete-failed; exit 1; }
        snapshot_flows "${1:-}" || { dpi_error snapshot-failed; exit 1; }
        fold_services || { dpi_error service-fold-failed; exit 1; }
        fold_domains || { dpi_error domain-fold-failed; exit 1; }
        commit_fold || { dpi_error fold-commit-failed; exit 1; }
        last=$(cat "$LAST_FLUSH" 2>/dev/null)
        is_num "$last" || last=0
        if [ "$now" -lt "$last" ] || [ $((now-last)) -ge "$FLUSH_INTERVAL" ]; then
            flush || { dpi_error flush-failed; exit 1; }
        fi
        status "$now" >/dev/null || { dpi_error status-failed; exit 1; }
        printf '%s\n' "$now" > "$LAST_POLL.tmp" && mv "$LAST_POLL.tmp" "$LAST_POLL" || exit 1
        poll_end=$(now_mono)
        poll_ms=$(awk -v a="$poll_start" -v b="$poll_end" \
            'BEGIN {d=b-a; if(d<0)d=0; printf "%.0f",d*1000}')
        printf '%s\n' "$poll_ms" > "$LAST_COST"
        printf '%s\n' "$now" > "$STATE_DIR/lastcost.ts"
        ;;
    quality-pass)
        # This command is deliberately manual. It may only be called after
        # the documented 24h shadow and throughput/RTT/loss/CPU gates pass.
        printf '%s\n' "$(date +%s)" > "$STATE_DIR/quality.ok"
        ;;
    flush)
        flush "${1:-}"
        ;;
    status)
        status "$(date +%s)"
        ;;
    export)
        export_data "${1:-csv}"
        ;;
    cleanup)
        settle_fold || { dpi_error cleanup-fold-failed; exit 1; }
        [ ! -f "$STATE_DIR/domains.source.processing" ] \
            || { dpi_error cleanup-domain-batch-pending; exit 1; }
        live_day=$(cat "$TODAY_DAY" 2>/dev/null)
        if [ -n "$live_day" ] && { [ -s "$SERVICES" ] || [ -s "$DOMAINS" ]; }; then
            flush "$live_day" || { dpi_error cleanup-flush-failed; exit 1; }
        fi
        rm -rf "$STATE_DIR" || { dpi_error cleanup-delete-failed; exit 1; }
        ;;
    *)
        echo "usage: $0 {poll <wanted>|flush [day]|status|quality-pass|export csv|json|cleanup}" >&2
        exit 2
        ;;
esac

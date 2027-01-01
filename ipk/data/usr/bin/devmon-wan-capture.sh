#!/bin/sh
# Passive, event-only ICMP headers. No raw payload, promiscuous mode, network
# configuration or daemon. A packet-socket observation is not proof of wire TX.
set -u
out=${1:-}; dev=${2:-}; local_ip=${3:-}; targets=${4:-}; seconds=${5:-}
watch_dir=${6:-}; generation=${7:-}; event_id=${8:-}
[ "$#" -eq 8 ] || exit 64
[ -d "$out" ] || exit 1
[ -n "$watch_dir" ] && [ -n "$generation" ] && [ -n "$event_id" ] || exit 64
umask 077
TCPDUMP="${DEVMON_TCPDUMP_CMD:-tcpdump}"
MEMINFO="${DEVMON_MEMINFO:-/proc/meminfo}"
RUNTIME_CMD="${DEVMON_RUNTIME_CMD:-/usr/libexec/devmon/devmon-runtime}"
final="$out/00-wan-capture.txt"
work_root="$watch_dir/capture-work"
mkdir -p "$work_root" || exit 1
work_dir=$(mktemp -d "$work_root/capture.XXXXXX") || exit 1
if ! exec 7>"$work_dir/lease.lock"; then
    rm -rf "$work_dir"
    exit 1
fi
if ! flock -x 7 2>/dev/null; then
    exec 7>&-
    rm -rf "$work_dir"
    exit 1
fi
tmp="$work_dir/result"
packets="$work_dir/packets"; errors="$work_dir/errors"
cleanup() {
    rm -f "$packets" "$errors" "$tmp" "$work_dir/lease.lock" 2>/dev/null
    flock -u 7 2>/dev/null || :
    exec 7>&-
    rmdir "$work_dir" 2>/dev/null || :
}
trap cleanup EXIT
trap 'exit 143' TERM
trap 'exit 130' INT
trap 'exit 129' HUP
capture_publish() {
    capture_source=$1
    exec 9>>"$watch_dir/probe-record.lock" || return 1
    if ! flock -x 9 2>/dev/null; then
        exec 9>&-
        return 1
    fi
    capture_current_generation=$(cat "$watch_dir/watch.generation" 2>/dev/null)
    capture_current_event=$(sed -n '1s/^id=//p' "$watch_dir/spool/event.meta" 2>/dev/null)
    capture_publish_status=2
    if [ "$capture_current_generation" = "$generation" ] \
        && [ "$capture_current_event" = "$event_id" ] \
        && [ ! -e "$watch_dir/spool/probes.closed" ] \
        && [ -d "$out" ]; then
        if mv "$capture_source" "$final"; then
            capture_publish_status=0
        else
            capture_publish_status=1
        fi
    fi
    flock -u 9 2>/dev/null || :
    exec 9>&-
    return "$capture_publish_status"
}
reason() {
    printf 'wan-capture\tstate=%s\tutc=%s\n' "$1" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" > "$tmp" || exit 1
    capture_publish "$tmp"
    capture_publish_status=$?
    case "$capture_publish_status" in
        0|2) exit 0 ;;
        *) exit "$capture_publish_status" ;;
    esac
}
ipv4() {
    awk -v ip="$1" 'BEGIN {
        n=split(ip,a,"."); if(n!=4)exit 1
        for(i=1;i<=4;i++)if(a[i]=="" || a[i]~/[^0-9]/ || length(a[i])>3 || a[i]+0>255)exit 1
    }'
}
case "$dev" in ''|*[!a-zA-Z0-9_.:-]*) reason invalid-interface ;; esac
[ "${#dev}" -le 32 ] || reason invalid-interface
ipv4 "$local_ip" || reason invalid-address
case "$seconds" in ''|*[!0-9]*) seconds=12 ;; esac
[ "$seconds" -ge 1 ] && [ "$seconds" -le 15 ] || seconds=12
command -v "$TCPDUMP" >/dev/null 2>&1 || reason unavailable
[ -x "$RUNTIME_CMD" ] || reason runtime-unavailable
mem=$(awk '/^MemAvailable:/{print $2;exit}' "$MEMINFO" 2>/dev/null)
case "$mem" in ''|*[!0-9]*) reason memory-unknown ;; esac
[ "$mem" -ge 4096 ] || reason memory-pressure
filter_targets=""; seen=" "; count=0
for target in $targets; do
    ipv4 "$target" || continue
    case "$seen" in *" $target "*) continue ;; esac
    seen="$seen$target "; count=$((count+1))
    filter_targets="${filter_targets}${filter_targets:+ or }host $target"
    [ "$count" -lt 6 ] || break
done
[ "$count" -gt 0 ] || reason no-targets
filter="icmp and host $local_ip and ($filter_targets) and (icmp[0] = 0 or icmp[0] = 8)"
started=$(date -u +%Y-%m-%dT%H:%M:%SZ)
# 64 KiB per output file even on shells whose -f unit is 1024 bytes. 96
# matched packets and a 256 KiB kernel buffer are independent hard limits.
(
    ulimit -f 64 2>/dev/null || exit 125
    exec "$RUNTIME_CMD" run-timeout "$((seconds * 1000))" \
        "$TCPDUMP" --immediate-mode -p -n -l -tt -i "$dev" -s 96 -c 96 -B 256 "$filter"
) > "$packets" 2> "$errors"
rc=$?
{
    printf 'wan-capture\tstate=finished\tstarted=%s\tseconds=%s\trc=%s\tdev=%s\n' "$started" "$seconds" "$rc" "$dev"
    printf 'scope\tipv4-icmp-echo-only\tmax_packets=96\tsnaplen=96\tpacket-socket-not-wire-proof\n'
    # tcpdump never receives -A/-X/-w. Keep only timestamped ICMP summaries,
    # and a bounded diagnostic trailer including kernel capture loss counts.
    awk 'NR<=96 && /^[0-9]+\.[0-9]+ IP / && /ICMP echo (request|reply)/ {print substr($0,1,240)}' "$packets"
    printf 'capture-diagnostics\n'
    head -c 1024 "$errors"
} > "$tmp"
chmod 600 "$tmp" 2>/dev/null
capture_publish "$tmp"
capture_publish_status=$?
case "$capture_publish_status" in
    0|2) exit 0 ;;
    *) exit "$capture_publish_status" ;;
esac

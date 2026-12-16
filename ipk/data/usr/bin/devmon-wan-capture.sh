#!/bin/sh
# Passive, event-only ICMP headers. No raw payload, promiscuous mode, network
# configuration or daemon. A packet-socket observation is not proof of wire TX.
set -u
out=${1:-}; dev=${2:-}; local_ip=${3:-}; targets=${4:-}; seconds=${5:-12}
[ -d "$out" ] || exit 1
umask 077
TCPDUMP="${DEVMON_TCPDUMP_CMD:-tcpdump}"
MEMINFO="${DEVMON_MEMINFO:-/proc/meminfo}"
final="$out/00-wan-capture.txt"
tmp="$out/.wan-capture.$$"
packets="$tmp.packets"; errors="$tmp.errors"
pid=""; watchdog=""
cleanup() {
    [ -z "$pid" ] || kill -INT "$pid" 2>/dev/null || :
    [ -z "$watchdog" ] || kill "$watchdog" 2>/dev/null || :
    rm -f "$packets" "$errors" "$tmp" 2>/dev/null
}
trap cleanup EXIT
# Leave the watchdog alive on a signal: it ensures tcpdump cannot outlive the
# original hard deadline even if it ignores INT. Finalization still runs.
trap '[ -z "$pid" ] || kill -INT "$pid" 2>/dev/null' TERM INT HUP
reason() {
    printf 'wan-capture\tstate=%s\tutc=%s\n' "$1" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" > "$tmp"
    mv "$tmp" "$final"
    exit 0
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
    exec "$TCPDUMP" --immediate-mode -p -n -l -tt -i "$dev" -s 96 -c 96 -B 256 "$filter"
) > "$packets" 2> "$errors" &
pid=$!
(
    sleep "$seconds"
    kill -INT "$pid" 2>/dev/null || exit 0
    sleep 1
    kill -KILL "$pid" 2>/dev/null || :
) &
watchdog=$!
# Each trapped signal can interrupt ash wait before tcpdump has exited. Keep
# waiting through repeated signals; the existing watchdog still bounds the job.
while :; do
    wait "$pid" 2>/dev/null; rc=$?
    if [ "$rc" -gt 128 ] && kill -0 "$pid" 2>/dev/null; then continue; fi
    break
done
pid=""
kill "$watchdog" 2>/dev/null || :
wait "$watchdog" 2>/dev/null || :
watchdog=""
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
mv "$tmp" "$final"
exit 0

#!/bin/sh
# devmon-stats.sh: per-device byte counters on the tc layer, plus the day/month
# usage ledger for per-device traffic totals.
#
# Why tc and not the DEVMON iptables chain:
#   * Hardware offload can forward established flows past netfilter, while the
#     qdisc layer still sees the shaped interface traffic.
#   * Interface counters include protocol and link-layer overhead.
#   * LAN-local frames can be observed at more than one interface hook, so
#     totals are accounting observations rather than payload byte accounting.
#
# Why the counters ride on a silent action and not on the kernel's `simple`
# action:
#   * `simple` is a debug action: every matched packet takes a pr_info() with
#     the action name and its packet count. Packet-by-packet kernel logging can
#     rapidly fill the ring buffer and adds work to the forwarding path.
#   * `gact pass` keeps the same byte and packet statistics
#     (tcf_action_stats_update) and prints nothing at all.
#   * Ownership therefore comes from the priority this script installed plus
#     the filter's own u32 match clause, not from reading a name back out of
#     the action.
#   * Byte totals use floating-point-width formatting because awk may use
#     32-bit integer conversions that clamp large counters.
#
# Storage:
#   /tmp/devmon/stats/counters.tsv  latest absolute counters, "ip dir bytes"
#                                   (dir: tx = device upload, rx = download)
#   /tmp/devmon/stats/applied.tsv   "dev parent prio dir" this script owns
#   /tmp/devmon/stats/qdiscs.tsv    ingress qdiscs this script created
#   /tmp/devmon/stats/action.mode   which tc action the installed filters use
#   /tmp/devmon/stats/today.tsv     live per-device totals for the current day
#   /tmp/devmon/stats/today.day     which local date today.tsv belongs to
#   /tmp/devmon/stats/lastflush     epoch of the last flash flush
#   /tmp/devmon/stats/dirs.tsv      which directions this tc backend can count
#                                   ("tx" when LAN members exist, "rx" only when
#                                   a verified shared shaping IFB is on the
#                                   WAN path; otherwise downlink must be measured
#                                   by the collector's netfilter backend or shown
#                                   unavailable instead of a confident zero)
#   /etc/devmon/usage/<date>.tsv    flushed per-device totals, "ip down up"
#
# Flash discipline: tmpfs state is rewritten every round; the flash copy is
# written only when its content actually changed and at most once per flush
# interval (default 15 min, roughly 170 KiB/24h at 40 devices), then pruned to
# the newest N day files. Publication is guarded by space and a rolling 24h
# write budget; failed day changes retain a bounded queue in tmpfs for retry.
#
# Usage:
#   devmon-stats.sh poll <wanted_file>   reconcile counters, refresh counters.tsv
#   devmon-stats.sh dump                 print counters.tsv (collector format)
#   devmon-stats.sh fold <epoch> <delta> fold "ip dir bytes" deltas into today
#     exit 0: consumed, 1: not consumed, 2: consumed but storage still failed
#   devmon-stats.sh flush                write today.tsv to the flash day file
#   devmon-stats.sh cleanup              remove every object this script owns
#   devmon-stats.sh status               one-line state summary

STATS_DIR="${DEVMON_STATS_DIR:-/tmp/devmon/stats}"
USAGE_DIR="${DEVMON_USAGE_DIR:-/etc/devmon/usage}"
TC_CMD="${DEVMON_TC_CMD:-tc}"
UCI_CMD="${DEVMON_UCI_CMD:-uci}"
IP_CMD="${DEVMON_IP_CMD:-ip}"
NET_ROOT="${DEVMON_STATS_NET_ROOT:-/sys/class/net}"

LAN_PRIO="${DEVMON_STATS_LAN_PRIO:-10}"
IFB_PRIO="${DEVMON_STATS_IFB_PRIO:-10}"
FLUSH_INTERVAL="${DEVMON_STATS_FLUSH_INTERVAL:-900}"
RETENTION_DAYS="${DEVMON_STATS_RETENTION_DAYS:-90}"
MAX_FILTERS="${DEVMON_STATS_MAX_FILTERS:-64}"
DF_CMD="${DEVMON_STATS_DF_CMD:-df}"
MV_CMD="${DEVMON_STATS_MV_CMD:-mv}"
MIN_FREE_KB="${DEVMON_STATS_MIN_FREE_KB:-4096}"
DAILY_WRITE_BUDGET="${DEVMON_STATS_DAILY_WRITE_BUDGET:-524288}"
MAX_PENDING_DAYS=3
MAX_DAY_BYTES=65536

# Which tc action the installed counters use. Bumping this string forces one
# rebuild, because a set comparison alone would happily keep the filters an
# older release left behind (same addresses, different action - including the
# printk-per-packet one described above) installed forever.
ACTION_MODE="gact"

APPLIED="$STATS_DIR/applied.tsv"
QDISCS="$STATS_DIR/qdiscs.tsv"
# Compatibility markers from v0.12.0-v0.12.2. They are read only to remove the
# failed private-IFB path, never used by the current counter path.
OWNED_IFB="$STATS_DIR/owned.ifb"
IFB_ROOT="$STATS_DIR/ifb.root"
IFB_PARENT="$STATS_DIR/ifb.parent"
WAN_REDIRECT="$STATS_DIR/wan.redirect.tsv"
COUNTERS="$STATS_DIR/counters.tsv"
TODAY="$STATS_DIR/today.tsv"
TODAY_DAY="$STATS_DIR/today.day"
LAST_FLUSH="$STATS_DIR/lastflush"
LAST_ATTEMPT="$STATS_DIR/lastattempt"
STORAGE_STATUS="$STATS_DIR/storage.status"
PENDING_DIR="$STATS_DIR/pending"
BUDGET_FILE="$USAGE_DIR/.write-budget"
MODE_FILE="$STATS_DIR/action.mode"

is_num() {
    case "${1:-}" in
        ''|*[!0-9]*) return 1 ;;
    esac
    return 0
}

cfg_get() {
    "$UCI_CMD" -q get "devmon.main.$1" 2>/dev/null | head -n1
}

cfg_lan_dev() {
    dev=$(cfg_get lan_device)
    case "$dev" in
        ''|*[!a-zA-Z0-9._-]*) dev="br-lan" ;;
    esac
    printf '%s' "$dev"
}

cfg_wan_dev() {
    if [ -n "${DEVMON_STATS_WAN_DEV:-}" ]; then
        printf '%s' "$DEVMON_STATS_WAN_DEV"
        return 0
    fi
    wan=$(cfg_get wan_if)
    if [ -z "$wan" ]; then
        wan=$("$IP_CMD" -4 route show 2>/dev/null \
            | awk '/^default/ { for (i = 1; i <= NF; i++) if ($i == "dev") { print $(i + 1); exit } }')
    fi
    printf '%s' "$wan" | tr -cd 'a-zA-Z0-9.@_-'
}

cfg_ifb() {
    if [ -n "${DEVMON_STATS_IFB:-}" ]; then
        printf '%s' "$DEVMON_STATS_IFB"
        return 0
    fi
    if [ -d "$NET_ROOT/ifb-wan" ]; then
        printf 'ifb-wan'
    fi
    return 0
}

lan_devices() {
    # Upload counting points. A bridge member is the only place a client frame
    # is seen once and before NAT; the bridge device itself can miss forwarded
    # traffic, and the WAN egress is post-masquerade, so neither can be used.
    if [ -n "${DEVMON_STATS_LAN_DEVICES:-}" ]; then
        printf '%s\n' "$DEVMON_STATS_LAN_DEVICES" | tr ' ' '\n'
        return 0
    fi
    lan_dev=$(cfg_lan_dev)
    if [ -d "$NET_ROOT/$lan_dev/brif" ]; then
        ls "$NET_ROOT/$lan_dev/brif" 2>/dev/null
    else
        printf '%s\n' "$lan_dev"
    fi
}

# Read host handles and action counters from the same tc snapshot. The match
# offset is part of ownership: IPv4 src is at 12, dst is at 16.
read_host_filters() {
    "$TC_CMD" -s filter show dev "$1" parent "$2" > "$STATS_DIR/tc.snapshot" 2>/dev/null || return 1
    awk -v prio="$3" -v match_dir="$4" '
        function h2ip(h,   i,j,c,v,o,k) {
            if (length(h)!=8) return ""
            for(i=0;i<4;i++) {
                v=0
                for(j=0;j<2;j++) {
                    c=tolower(substr(h,i*2+j+1,1)); k=index("0123456789abcdef",c)-1
                    if(k<0) return ""
                    v=v*16+k
                }
                o=o (i>0 ? "." : "") v
            }
            return o
        }
        function emit() {
            if(pref==prio && ip!="" && action!="") {
                if(handle=="") bad=1
                else printf "%s %s %.0f %s\n",handle,ip,bytes,action
            }
        }
        $1=="filter" {
            emit(); pref=""; handle=""; ip=""; action=""; bytes=0
            for(i=2;i<NF;i++) {
                if($i=="pref" || $i=="prio") pref=$(i+1)
                if($i=="fh") handle=$(i+1)
            }
            next
        }
        $1=="match" && pref==prio {
            if($3=="at" && $4==(match_dir=="src" ? 12 : 16)) {
                split($2,a,"/")
                if(a[2]=="ffffffff") ip=h2ip(a[1])
            } else if(tolower($2)=="ip" && tolower($3)==match_dir) {
                split($4,a,"/"); if(a[2]=="32") ip=a[1]
            }
            next
        }
        /gact action pass/ { action="gact" }
        /simple/ { action="simple" }
        $1=="Sent" && $2 ~ /^[0-9]+$/ { bytes=$2 }
        END { emit(); if(bad) exit 1 }
    ' "$STATS_DIR/tc.snapshot" > "$STATS_DIR/tc.hosts"
}

wanted_ips() {
    # wanted_ips <wanted_file>: validated IPv4s, capped, one per line.
    awk -v max="$MAX_FILTERS" '
        {
            n = split($0, f, ".")
            if (n != 4) next
            bad = 0
            for (i = 1; i <= 4; i++) if (f[i] !~ /^[0-9]+$/ || f[i] + 0 > 255) bad = 1
            if (bad || seen[$0]++) next
            print $0
            if (++count >= max) exit
        }' "$1" 2>/dev/null
}

ensure_ingress() {
    # Create the ingress qdisc on a LAN member and remember that we own it, so
    # cleanup releases only what this script added (the WAN device carries the
    # shaper's own ingress qdisc, which must never be touched from here).
    dev=$1
    prio=${2:-$LAN_PRIO}
    "$TC_CMD" qdisc show dev "$dev" > "$STATS_DIR/qdisc.snapshot" 2>/dev/null || return 1
    grep -q 'ingress' "$STATS_DIR/qdisc.snapshot" && return 0
    "$TC_CMD" qdisc add dev "$dev" ingress 2>/dev/null || return 1
    printf '%s %s\n' "$dev" "$prio" >> "$QDISCS"
    return 0
}

# Keep the existing ownership tuple before any writes. Even a partially created
# host set must remain reachable by cleanup and the next reconcile.
remember_counter_owner() {
    owner_row="$1 $2 $3 $4"
    if [ -f "$APPLIED" ] && grep -qxF "$owner_row" "$APPLIED"; then return 0; fi
    printf '%s\n' "$owner_row" >> "$APPLIED"
}

release_counter_owner() (
    dev=$1; parent=$2; prio=$3; direction=$4
    case "$dev" in ''|*[!a-zA-Z0-9._-]*) return 1 ;; esac
    case "$parent" in ffff:|ffff:fff3|1:) ;; *) return 1 ;; esac
    is_num "$prio" || return 1
    case "$direction" in tx) match=src ;; rx) match=dst ;; *) return 1 ;; esac
    if ! read_host_filters "$dev" "$parent" "$prio" "$match"; then
        "$IP_CMD" link show > "$STATS_DIR/release.links" 2>/dev/null || return 1
        awk -v dev="$dev" '$2==dev ":" {found=1} END {exit found}' "$STATS_DIR/release.links"
        return $?
    fi
    while read -r handle ip bytes action; do
        "$TC_CMD" filter del dev "$dev" parent "$parent" protocol ip prio "$prio" \
            handle "$handle" u32 2>/dev/null || return 1
    done < "$STATS_DIR/tc.hosts"
    read_host_filters "$dev" "$parent" "$prio" "$match" || return 1
    [ ! -s "$STATS_DIR/tc.hosts" ]
)

cleanup_owned_ifb() {
    # v0.12.2 redirected WAN ingress into a private noqueue IFB. On Linux 6.6
    # that made the kernel try to enqueue packets on a noqueue device, producing
    # thousands of "Virtual device ... asks to queue packet" messages, dropping
    # frames, and leaving every per-device action counter at zero. Remove that
    # path only when the ownership markers say this service created it.
    legacy_ifb_blocked=0
    : > "$WAN_REDIRECT.tmp"
    if [ -f "$WAN_REDIRECT" ]; then
        while read -r wan_redirect owned_ifb; do
            [ -n "$wan_redirect" ] || continue
            case "$wan_redirect:$owned_ifb" in
                *[!a-zA-Z0-9._:-]*|:*) legacy_ifb_blocked=1; printf '%s %s\n' "$wan_redirect" "$owned_ifb" >> "$WAN_REDIRECT.tmp"; continue ;;
            esac
            # A PID/state marker is not enough to delete whatever now occupies
            # priority 60. Delete only when the live filter still redirects to
            # the exact private IFB named by our marker. If another owner has
            # reused that priority, keep the IFB and marker and fail closed.
            if ! release_legacy_redirect "$wan_redirect" "$owned_ifb"; then
                legacy_ifb_blocked=1
                printf '%s %s\n' "$wan_redirect" "$owned_ifb" >> "$WAN_REDIRECT.tmp"
            fi
        done < "$WAN_REDIRECT"
        if [ -s "$WAN_REDIRECT.tmp" ]; then mv "$WAN_REDIRECT.tmp" "$WAN_REDIRECT" || return 1
        else rm -f "$WAN_REDIRECT" "$WAN_REDIRECT.tmp" || return 1; fi
    else
        rm -f "$WAN_REDIRECT.tmp"
    fi
    if [ "$legacy_ifb_blocked" = "0" ] && [ -f "$OWNED_IFB" ]; then
        owned_ifb=$(cat "$OWNED_IFB" 2>/dev/null)
        case "$owned_ifb" in
            devmon-stats)
                # v0.12.0 predated ifb.parent and counted at 1:. Later releases
                # left clsact counters at ffff:fff3. Both published parents
                # are released by their exact destination-host handles.
                for legacy_parent in 1: ffff:fff3; do
                    release_counter_owner "$owned_ifb" "$legacy_parent" "$IFB_PRIO" rx || return 1
                done
                for legacy_parent in ffff: ffff:fff3 1:; do
                    "$TC_CMD" filter show dev "$owned_ifb" parent "$legacy_parent" \
                        > "$STATS_DIR/legacy.filters" 2>/dev/null || return 1
                    grep -q '^filter ' "$STATS_DIR/legacy.filters" && return 1
                done
                if "$IP_CMD" link show dev "$owned_ifb" > "$STATS_DIR/legacy.link" 2>/dev/null; then
                    "$TC_CMD" qdisc show dev "$owned_ifb" > "$STATS_DIR/legacy.qdiscs" 2>/dev/null || return 1
                    awk '
                        $1=="qdisc" && $4=="root" {
                            if(!(($2=="noqueue") || ($2=="fq" && $3=="0:") || ($2=="fq_codel" && $3=="1:"))) bad=1
                        }
                        $1=="qdisc" && $2!="clsact" && $2!="ingress" && $4!="root" {bad=1}
                        END {exit bad}
                    ' "$STATS_DIR/legacy.qdiscs" || return 1
                    "$IP_CMD" link del dev "$owned_ifb" 2>/dev/null || return 1
                else
                    # A successful inventory proves absence. A failed point
                    # lookup alone could be an ip error and cannot clear it.
                    "$IP_CMD" link show > "$STATS_DIR/legacy.links" 2>/dev/null || return 1
                    awk -v dev="$owned_ifb" '$2==dev ":" {found=1} END {exit found}' \
                        "$STATS_DIR/legacy.links" || return 1
                fi
                if [ -f "$APPLIED" ]; then
                    awk -v dev="$owned_ifb" -v prio="$IFB_PRIO" '
                        !($1==dev && $3==prio && $4=="rx" && ($2=="1:" || $2=="ffff:fff3"))
                    ' "$APPLIED" > "$APPLIED.tmp" && mv "$APPLIED.tmp" "$APPLIED" || return 1
                fi
                if [ -f "$QDISCS" ]; then
                    awk -v dev="$owned_ifb" '$1!=dev' "$QDISCS" > "$QDISCS.tmp" \
                        && mv "$QDISCS.tmp" "$QDISCS" || return 1
                fi
                ;;
            *) return 1 ;;
        esac
        rm -f "$OWNED_IFB" "$IFB_ROOT" "$IFB_PARENT" 2>/dev/null || return 1
    fi
    [ "$legacy_ifb_blocked" = 0 ]
}

release_legacy_redirect() (
    dev=$1; ifb=$2
    [ "$ifb" = devmon-stats ] || return 1
    read_redirect_handles "$dev" "$ifb" 60 || return 1
    if [ ! -s "$STATS_DIR/redirect.handles" ]; then
        # A marker whose priority now contains only foreign objects cannot
        # establish that its old redirect was released by this invocation.
        awk '$1=="filter" {for(i=2;i<NF;i++) if(($i=="pref" || $i=="prio") && $(i+1)==60) found=1}
            END {exit !found}' "$STATS_DIR/redirect.snapshot" && return 1
    fi
    while read -r handle; do
        "$TC_CMD" filter del dev "$dev" parent ffff: protocol all prio 60 handle "$handle" u32 \
            2>/dev/null || return 1
    done < "$STATS_DIR/redirect.handles"
    read_redirect_handles "$dev" "$ifb" 60 || return 1
    [ ! -s "$STATS_DIR/redirect.handles" ] || return 1
    delete_ingress_qdisc_if_exclusive "$dev" 60
)

downlink_counter_parent() {
    # Prefer the IFB that the shaper already owns: WAN ingress redirects the
    # packet there once and the existing counter path is verified. Without
    # a shared IFB, report upload-only. WAN ingress runs before DNAT, so its
    # packet still carries the public destination rather than the LAN /32 after
    # NAT; the collector uses its complete netfilter backend on such hosts.
    wan=$(cfg_wan_dev)
    [ -n "$wan" ] || return 1

    ifb=$(cfg_ifb)
    if [ -n "$ifb" ] && [ -d "$NET_ROOT/$ifb" ]; then
        # Existence alone is not proof that WAN traffic reaches this IFB. A
        # leftover interface with no redirect would make every device look
        # countable while returning a confident zero. Adopt it only when a live
        # WAN redirect names it; otherwise use the direct-ingress path below.
        wan_redirects_to_ifb "$wan" "$ifb"
        redirect_rc=$?
        [ "$redirect_rc" != 2 ] || return 2
        if [ "$redirect_rc" = 0 ]; then
            parent=$(ifb_counter_parent "$ifb") || return 2
            printf '%s %s\n' "$ifb" "$parent"
            return 0
        fi
    fi

    # WAN-ingress runs before DNAT, so a rule matching the post-NAT LAN /32
    # cannot count downloads. Never create a second redirect or claim a bogus
    # zero; report upload-only until a verified shared IFB is available.
    return 1
}

direct_wan_counter_owned() {
    # Compatibility only: v0.12.3 installed WAN filters at priority 20. Those
    # never matched post-DNAT LAN addresses on software-forwarding hosts. Keep
    # this marker check so an upgrade can remove only its own stale filters.
    wan=$(cfg_wan_dev)
    [ -s "$APPLIED" ] || return 1
    while read -r dev parent prio direction; do
        [ "$dev" = "$wan" ] && [ "$parent" = "ffff:" ] \
            && [ "$prio" = "20" ] && [ "$direction" = "rx" ] \
            && return 0
    done < "$APPLIED"
    return 1
}

release_retired_wan_counters() {
    # v0.12.3 left an ingress priority-20 table on the WAN device. It could
    # never match a post-DNAT LAN address and must be removed even when no
    # shared IFB is available now. APPLIED is this service's own marker, so an
    # identical-looking filter at the same priority is not touched unless that
    # exact ownership row is present.
    wan=$(cfg_wan_dev)
    [ -n "$wan" ] && [ -s "$APPLIED" ] || return 0
    found=0
    while read -r old_dev old_parent old_prio old_dir; do
        [ "$old_dev" = "$wan" ] || continue
        [ "$old_parent" = "ffff:" ] || continue
        [ "$old_prio" = "20" ] || continue
        [ "$old_dir" = "rx" ] || continue
        release_counter_owner "$wan" ffff: 20 rx || return 1
        found=1
    done < "$APPLIED"
    if [ "$found" != 0 ]; then
        delete_ingress_qdisc_if_exclusive "$wan" 20 || return 1
        awk -v wan="$wan" '!($1==wan && $2=="ffff:" && $3==20 && $4=="rx")' \
            "$APPLIED" > "$APPLIED.tmp" && mv "$APPLIED.tmp" "$APPLIED" || return 1
    fi
    return 0
}

filter_foreign_count() {
    dev=$1
    parent=$2
    prio=$3
    "$TC_CMD" filter show dev "$dev" parent "$parent" 2>/dev/null | awk \
        -v prio="$prio" '
        $1 == "filter" {
            total++
            if (index($0, "pref " prio " ") > 0 || index($0, "prio " prio " ") > 0)
                ours++
        }
        END { printf "%.0f", (total + 0) - (ours + 0) }
    '
}

ingress_foreign_count() {
    dev=$1
    prio=$2
    filter_foreign_count "$dev" ffff: "$prio"
}

wan_priority_present() {
    dev=$1
    prio=$2
    "$TC_CMD" filter show dev "$dev" parent ffff: 2>/dev/null | awk -v prio="$prio" '
        $1 == "filter" {
            for (i = 2; i < NF; i++) {
                if (($i == "pref" || $i == "prio") && $(i + 1) == prio) {
                    found = 1
                    exit
                }
            }
        }
        END { exit !found }
    '
}

wan_redirect_target_present() {
    read_redirect_handles "$1" "$2" "$3" || return 2
    [ -s "$STATS_DIR/redirect.handles" ]
}

wan_redirects_to_ifb() {
    wan_redirect_target_present "$1" "$2" 10
}

read_redirect_handles() {
    "$TC_CMD" filter show dev "$1" parent ffff: > "$STATS_DIR/redirect.snapshot" 2>/dev/null || return 2
    # tc renders a table header and hash header before each terminal node.
    # Every selector and action below belongs to that one node, so an adjacent
    # foreign filter cannot supply its protocol, catch-all match or target.
    awk -v twin="$2" -v wanted_prio="$3" '
        function emit() {
            if(prio==wanted_prio && target==twin) {
                if(protocol!="all" || !u32 || handle!~/^[[:xdigit:]]+:[[:xdigit:]]*:[[:xdigit:]]+$/ || matches!=1 || !all || actions!=1 || !redirect) bad=1
                else print handle
            }
        }
        $1=="filter" {
            emit(); prio=""; handle=""; protocol=""; target=""; matches=0; all=0; actions=0; redirect=0; u32=0
            for(i=2;i<=NF;i++) {
                if($i=="pref" || $i=="prio") prio=$(i+1)
                if($i=="protocol") protocol=$(i+1)
                if($i=="fh") handle=$(i+1)
                if($i=="u32") u32=1
            }
            next
        }
        $1=="match" {
            matches++
            if((tolower($2)=="00000000/00000000" && $3=="at" && $4==0) || ($2=="u32" && $3==0 && $4==0)) all=1
            next
        }
        /action / {actions++}
        /mirred/ {
            if(index($0,"Egress Redirect to device ")>0) {
                for(i=1;i<NF;i++) if($i=="device") {target=$(i+1); sub(/\)$/, "",target); redirect=1}
            } else if(index($0,"mirred egress redirect dev ")>0) {
                for(i=1;i<NF;i++) if($i=="dev") {target=$(i+1); redirect=1}
            }
        }
        END {emit(); if(bad) exit 2}
    ' "$STATS_DIR/redirect.snapshot" > "$STATS_DIR/redirect.handles"
}

delete_ingress_qdisc_if_exclusive() {
    # An ingress qdisc is a shared container. Delete it only after every
    # filter at this priority is gone and no filter from another owner remains;
    # otherwise leave the empty container in place rather than breaking SQM or
    # another package that attached after this script created it.
    dev=$1
    prio=$2
    "$TC_CMD" filter show dev "$dev" parent ffff: > "$STATS_DIR/ingress.filters" 2>/dev/null || return 1
    grep -q '^filter ' "$STATS_DIR/ingress.filters" && return 0
    "$TC_CMD" qdisc show dev "$dev" > "$STATS_DIR/qdisc.snapshot" 2>/dev/null || return 1
    grep -q '^qdisc ingress ' "$STATS_DIR/qdisc.snapshot" || return 0
    "$TC_CMD" qdisc del dev "$dev" parent ffff: 2>/dev/null
}

ifb_counter_parent() {
    ifb=$1
    "$TC_CMD" qdisc show dev "$ifb" > "$STATS_DIR/ifb.qdiscs" 2>/dev/null || return 1
    if grep -Eq 'qdisc clsact ffff:' "$STATS_DIR/ifb.qdiscs"; then
        printf 'ffff:fff3'
        return 0
    fi
    if grep -Eq 'qdisc [^ ]+ 1: root' "$STATS_DIR/ifb.qdiscs"; then
        printf '1:'
        return 0
    fi
    return 1
}

reconcile_device() {
    # Keep unchanged handles and their absolute counters. Only stale/duplicate
    # host filters are deleted; an action migration rebuilds these host handles.
    dev=$1; parent=$2; prio=$3; match=$4; wanted=$5; force=${6:-0}
    wanted_ips "$wanted" > "$STATS_DIR/tc.wanted" || return 1
    read_host_filters "$dev" "$parent" "$prio" "$match" || return 1
    awk -v force="$force" '
        FILENAME==ARGV[1] {want[$1]=1; order[++n]=$1; next}
        {
            if(force==1 || !($2 in want) || kept[$2]++ || $4!="gact") print "D",$1
            else have[$2]=1
        }
        END {for(i=1;i<=n;i++) if(!(order[i] in have)) print "A",order[i]}
    ' "$STATS_DIR/tc.wanted" "$STATS_DIR/tc.hosts" > "$STATS_DIR/tc.ops" || return 1
    while read -r op value; do
        case "$op" in
            D) "$TC_CMD" filter del dev "$dev" parent "$parent" protocol ip prio "$prio" \
                handle "$value" u32 2>/dev/null || return 1 ;;
            A) "$TC_CMD" filter add dev "$dev" parent "$parent" protocol ip prio "$prio" \
                u32 match ip "$match" "$value/32" action gact pass 2>/dev/null || return 1 ;;
        esac
    done < "$STATS_DIR/tc.ops"
    if [ -s "$STATS_DIR/tc.ops" ]; then
        read_host_filters "$dev" "$parent" "$prio" "$match" || return 1
    fi
    # Validate multiplicity as well as membership before publishing counters.
    direction=tx; [ "$match" != dst ] || direction=rx
    awk -v dir="$direction" '
        FILENAME==ARGV[1] {want[$1]=1; next}
        {if(!($2 in want) || seen[$2]++ || $4!="gact") bad=1; printf "%s %s %.0f\n",$2,dir,$3}
        END {for(ip in want) if(!(ip in seen)) bad=1; if(bad) exit 1}
    ' "$STATS_DIR/tc.wanted" "$STATS_DIR/tc.hosts" >> "$tmp_counters"
}

cmd_poll() {
    # cmd_poll <wanted_file>: one tc read per counting device per round; kernel
    # writes happen only when the wanted set actually changed, so steady state
    # is zero writes - the invariant this plugin is built around.
    wanted="${1:-}"
    [ -n "$wanted" ] && [ -f "$wanted" ] || return 1
    mkdir -p "$STATS_DIR" 2>/dev/null

    tmp_counters="$STATS_DIR/counters.tmp"
    tmp_applied="$STATS_DIR/applied.tmp"
    : > "$tmp_counters"
    : > "$tmp_applied"
    wan=$(cfg_wan_dev)
    release_retired_wan_counters || return 1
    cleanup_owned_ifb || return 1
    lan_count=0
    rx_count=0

    # One forced rebuild whenever the recorded action mode differs from what
    # this release installs: an upgrading router still carries filters built
    # with the printk-heavy action, and their address set is identical, so a
    # plain comparison would keep them and the dmesg storm with them.
    cur_mode=$(cat "$MODE_FILE" 2>/dev/null)
    force_rebuild=0
    [ "$cur_mode" = "$ACTION_MODE" ] || force_rebuild=1
    reconcile_fail=0

    for dev in $(lan_devices); do
        [ -n "$dev" ] || continue
        case "$dev" in *[!a-zA-Z0-9._-]*) continue ;; esac
        [ "$dev" = "$wan" ] && continue
        if ! ensure_ingress "$dev" "$LAN_PRIO"; then reconcile_fail=1; continue; fi
        remember_counter_owner "$dev" ffff: "$LAN_PRIO" tx || return 1
        if reconcile_device "$dev" "ffff:" "$LAN_PRIO" src "$wanted" "$force_rebuild"; then
            printf '%s ffff: %s tx\n' "$dev" "$LAN_PRIO" >> "$tmp_applied"
            lan_count=$((lan_count + 1))
        else
            reconcile_fail=1
        fi
    done

    downlink=$(downlink_counter_parent)
    [ "$?" != 2 ] || reconcile_fail=1
    if [ -n "$downlink" ]; then
        set -- $downlink
        rx_dev=${1:-}
        rx_parent=${2:-}
        rx_prio=$IFB_PRIO
        if [ -n "$rx_dev" ] && [ -n "$rx_parent" ]; then
            remember_counter_owner "$rx_dev" "$rx_parent" "$rx_prio" rx || return 1
            if reconcile_device "$rx_dev" "$rx_parent" "$rx_prio" dst "$wanted" "$force_rebuild"; then
                printf '%s %s %s rx\n' "$rx_dev" "$rx_parent" "$rx_prio" >> "$tmp_applied"
                rx_count=$((rx_count + 1))
            else
                reconcile_fail=1
            fi
        fi
    fi

    [ "$reconcile_fail" = 0 ] && [ $((lan_count + rx_count)) -ge 1 ] || {
        rm -f "$tmp_counters" "$tmp_applied"
        return 1
    }

    # Retire previous counting points only after their exact host handles can
    # be released. Failed release retains both ownership and published totals.
    if [ -f "$APPLIED" ]; then
        while read -r old_dev old_parent old_prio old_dir; do
            grep -qxF "$old_dev $old_parent $old_prio $old_dir" "$tmp_applied" && continue
            release_counter_owner "$old_dev" "$old_parent" "$old_prio" "$old_dir" || return 1
        done < "$APPLIED"
    fi

    # What this host can actually measure. The page reads this file so a box
    # without the WAN-side ifb shows "downlink unavailable" instead of a
    # confident, wrong 0.
    : > "$STATS_DIR/dirs.tmp"
    [ "$lan_count" -ge 1 ] && printf 'tx\n' >> "$STATS_DIR/dirs.tmp"
    [ "$rx_count" -ge 1 ] && printf 'rx\n' >> "$STATS_DIR/dirs.tmp"

    # One device can hold filters on several LAN members (a phone roaming from
    # ra0 to rai0 keeps both, and both may have seen traffic this window), so
    # the per-member readings are merged per (ip, direction) instead of letting
    # the collector's last-row-wins parse drop one of them.
    sort "$tmp_counters" > "$STATS_DIR/counters.sorted" 2>/dev/null || return 1
    awk '
        {
            key = $1 " " $2
            total[key] += $3
        }
        END {
            for (key in total) printf "%s %.0f\n", key, total[key]
        }' "$STATS_DIR/counters.sorted" > "$STATS_DIR/counters.merged" || return 1
    sort "$STATS_DIR/counters.merged" > "$STATS_DIR/counters.ready" || return 1
    sort -u "$tmp_applied" > "$STATS_DIR/applied.ready" || return 1
    mv "$STATS_DIR/counters.ready" "$COUNTERS" || return 1
    mv "$STATS_DIR/dirs.tmp" "$STATS_DIR/dirs.tsv" || return 1
    mv "$STATS_DIR/applied.ready" "$APPLIED" || return 1
    rm -f "$tmp_counters" "$STATS_DIR/counters.sorted" "$STATS_DIR/counters.merged"
    rm -f "$tmp_applied"
    if [ -s "$QDISCS" ]; then
        sort -u "$QDISCS" > "$QDISCS.tmp" 2>/dev/null && mv "$QDISCS.tmp" "$QDISCS"
    fi

    # A rebuild that did not read back must not be remembered as done: keep the
    # old mode file so the next round retries, and fail the poll so the
    # collector publishes the netfilter numbers meanwhile.
    if [ "$force_rebuild" != 0 ]; then
        printf '%s\n' "$ACTION_MODE" > "$MODE_FILE.tmp" && mv "$MODE_FILE.tmp" "$MODE_FILE" || return 1
    fi
    return 0
}

cmd_dump() {
    [ -f "$COUNTERS" ] && cat "$COUNTERS"
    return 0
}

day_of() {
    # Local (not UTC) calendar day, so the UI's "today" matches the wall clock.
    date -d "@$1" +%Y-%m-%d 2>/dev/null
}

valid_day() {
    case "$1" in
        [0-9][0-9][0-9][0-9]-0[1-9]-0[1-9]|[0-9][0-9][0-9][0-9]-0[1-9]-[12][0-9]|[0-9][0-9][0-9][0-9]-0[1-9]-3[01]|\
        [0-9][0-9][0-9][0-9]-1[012]-0[1-9]|[0-9][0-9][0-9][0-9]-1[012]-[12][0-9]|[0-9][0-9][0-9][0-9]-1[012]-3[01]) return 0 ;;
    esac
    return 1
}

storage_note() {
    if ! printf '%s\n' "$1" > "$STORAGE_STATUS.tmp" || ! mv "$STORAGE_STATUS.tmp" "$STORAGE_STATUS"; then
        printf 'devmon-stats: storage-status-failed (%s)\n' "$1" >&2
        return 1
    fi
}

# Only closed days wait here; never merge traffic from two calendar days.
# If all slots are full, refuse the new fold and expose an error rather than
# deleting old totals or attributing new traffic to yesterday.
defer_day() (
    defer_date=$1
    valid_day "$defer_date" || return 1
    mkdir -p "$PENDING_DIR" || return 1
    [ ! -e "$PENDING_DIR/$defer_date.tsv" ] || return 1
    defer_count=0
    for defer_file in "$PENDING_DIR"/*.tsv; do
        [ -f "$defer_file" ] && defer_count=$((defer_count + 1))
    done
    [ "$defer_count" -lt "$MAX_PENDING_DAYS" ] || return 1
    defer_size=$(wc -c < "$TODAY")
    is_num "$defer_size" && [ "$defer_size" -le "$MAX_DAY_BYTES" ] || return 1
    mv "$TODAY" "$PENDING_DIR/$defer_date.tsv"
)

cmd_fold() {
    # cmd_fold <epoch> <delta_file>: add one round of deltas to the live day.
    # TODAY rename below is the consumption boundary. Every failure before it
    # returns 1; publication failures after it return 2, never success. Direct
    # callers can still treat every nonzero result as a failure.
    epoch="${1:-}"
    delta="${2:-}"
    is_num "$epoch" || return 1
    if [ -n "$delta" ]; then
        [ -f "$delta" ] || return 1
    else
        delta=/dev/null
    fi

    # Keep the live calendar day distinct from publication state. Publish and
    # flush run in subshells so their scratch variables cannot change it.
    curday=$(day_of "$epoch")
    valid_day "$curday" || return 1
    mkdir -p "$STATS_DIR" || return 1
    fold_failed=0

    stored=$(cat "$TODAY_DAY" 2>/dev/null)
    if [ -n "$stored" ] && [ "$stored" != "$curday" ]; then
        # Day rollover: persist the finished day before starting a new one.
        if [ -f "$TODAY" ] && ! publish_day "$TODAY" "$stored"; then
            defer_day "$stored" || { storage_note pending-full; return 1; }
            fold_failed=1
        fi
        rm -f "$TODAY" || return 1
        printf '0\n' > "$LAST_FLUSH"
    fi
    if [ -z "$stored" ] && [ -s "$TODAY" ]; then
        storage_note unknown-live-day
        return 1
    fi
    # Mark the date while TODAY is absent, before seeding it. An interrupted
    # seed is retried from the same archive; it cannot be mistaken for the
    # preceding day's live totals on the next invocation.
    printf '%s\n' "$curday" > "$TODAY_DAY.tmp" && mv "$TODAY_DAY.tmp" "$TODAY_DAY" || return 1
    if [ ! -f "$TODAY" ]; then
        # Reboot emptied tmpfs: resume the saved cumulative day exactly once.
        seed="$USAGE_DIR/$curday.tsv"
        [ -f "$PENDING_DIR/$curday.tsv" ] && seed="$PENDING_DIR/$curday.tsv"
        if [ -f "$seed" ]; then
            cp "$seed" "$TODAY.tmp" && mv "$TODAY.tmp" "$TODAY" || return 1
            [ "$seed" != "$PENDING_DIR/$curday.tsv" ] || rm -f "$seed"
        else
            : > "$TODAY" || return 1
        fi
    fi

    awk '
        FILENAME == ARGV[1] {
            if ($1 != "" && $3 ~ /^[0-9]+$/) {
                if ($2 == "tx") up[$1] += $3
                else if ($2 == "rx") down[$1] += $3
                else next
                seen[$1] = 1
            }
            next
        }
        {
            if ($1 != "" && $2 ~ /^[0-9]+$/ && $3 ~ /^[0-9]+$/) {
                down[$1] += $2
                up[$1] += $3
                seen[$1] = 1
            }
            next
        }
        END {
            for (ip in seen) printf "%s %.0f %.0f\n", ip, down[ip], up[ip]
        }' "$delta" "$TODAY" > "$TODAY.tmp" || return 1
    fold_size=$(wc -c < "$TODAY.tmp")
    if ! is_num "$fold_size" || [ "$fold_size" -gt "$MAX_DAY_BYTES" ]; then
        rm -f "$TODAY.tmp"
        storage_note day-capacity
        return 1
    fi
    # The collector needs evidence when its child is killed before returning an
    # exit code. Publish both possible live results before the consumption rename.
    # Direct fold callers retain their existing two-argument contract.
    receipt=${DEVMON_STATS_FOLD_RECEIPT:-}
    if [ -n "$receipt" ]; then
        cp "$TODAY" "$receipt.before" && cp "$TODAY.tmp" "$receipt.after" \
            && printf '%s\n' "$curday" > "$receipt.day.tmp" \
            && mv "$receipt.day.tmp" "$receipt.day" || return 1
    fi
    mv "$TODAY.tmp" "$TODAY" || return 1

    last=$(cat "$LAST_ATTEMPT" 2>/dev/null)
    is_num "$last" || last=0
    if [ "$FLUSH_INTERVAL" = "0" ] || [ "$epoch" -lt "$last" ] \
        || [ $((epoch - last)) -ge "$FLUSH_INTERVAL" ]; then
        cmd_flush "$curday" || fold_failed=1
    fi
    storage_result=$(cat "$STORAGE_STATUS" 2>/dev/null)
    case "$storage_result" in ''|saved|unchanged) ;; *) fold_failed=1 ;; esac
    for pending in "$PENDING_DIR"/*.tsv; do
        [ ! -f "$pending" ] || fold_failed=1
    done
    [ "$fold_failed" = 0 ] || return 2
    return 0
}

prune_usage() {
    [ -d "$USAGE_DIR" ] || return 0
    keep=$RETENTION_DAYS
    is_num "$keep" || keep=90
    n=0
    for f in $(ls "$USAGE_DIR" 2>/dev/null | grep -E '^[0-9]{4}-[0-9]{2}-[0-9]{2}\.tsv$' | sort -r); do
        n=$((n + 1))
        [ "$n" -le "$keep" ] && continue
        rm -f "$USAGE_DIR/$f" || { storage_note prune-failed; return 1; }
    done
    return 0
}

publish_day() (
    # Subshell keeps flush/budget variables away from fold's live date/delta.
    source=$1; fday=$2
    valid_day "$fday" || { storage_note bad-day; return 1; }
    [ -f "$source" ] || return 0
    now=$(date +%s)
    is_num "$now" || return 1
    printf '%s\n' "$now" > "$LAST_ATTEMPT"
    ram="$STATS_DIR/flush.ram.$$"
    trap 'rm -f "$ram" "$ram.budget"' EXIT
    sort "$source" > "$ram" || { storage_note read-failed; return 1; }
    [ -s "$ram" ] || return 0
    target="$USAGE_DIR/$fday.tsv"
    if [ -f "$target" ] && cmp -s "$ram" "$target"; then
        prune_usage || return 1
        printf '%s\n' "$now" > "$LAST_FLUSH" || return 1
        storage_note unchanged || return 1
        return 0
    fi
    bytes=$(wc -c < "$ram")
    is_num "$bytes" && [ "$bytes" -le "$MAX_DAY_BYTES" ] || { storage_note day-capacity; return 1; }
    is_num "$MIN_FREE_KB" || MIN_FREE_KB=4096
    is_num "$DAILY_WRITE_BUDGET" || DAILY_WRITE_BUDGET=524288
    mkdir -p "$USAGE_DIR" || { storage_note directory-failed; return 1; }
    [ ! -d "$target.tmp" ] && [ ! -L "$target.tmp" ] && [ ! -d "$target" ] \
        || { storage_note target-conflict; return 1; }
    [ ! -d "$BUDGET_FILE.tmp" ] && [ ! -L "$BUDGET_FILE.tmp" ] \
        || { storage_note budget-invalid; return 1; }
    [ ! -e "$BUDGET_FILE" ] || [ -f "$BUDGET_FILE" ] || { storage_note budget-invalid; return 1; }
    budget_source=/dev/null
    [ ! -f "$BUDGET_FILE" ] || budget_source=$BUDGET_FILE
    # Keep only a bounded 24h reservation log. Future timestamps remain charged
    # after a backward clock adjustment. Reserve BEFORE data writes, so failed
    # copies and a reboot cannot silently reset the write budget.
    awk -v now="$now" '
        NF != 2 || $1 !~ /^[0-9]+$/ || $2 !~ /^[0-9]+$/ { bad=1; next }
        $1 >= now-86400 { print; n++; if(n>512) bad=1 }
        END { if(bad) exit 1 }
    ' "$budget_source" > "$ram.budget" || { storage_note budget-invalid; return 1; }
    reservations=$(wc -l < "$ram.budget")
    [ "$reservations" -lt 512 ] || { storage_note budget-exhausted; return 1; }
    used=$(awk '{n+=$2} END {printf "%.0f",n+0}' "$ram.budget")
    bookkeeping=$(wc -c < "$ram.budget")
    charge=$((bytes + bookkeeping + 128))
    awk -v u="$used" -v c="$charge" -v b="$DAILY_WRITE_BUDGET" 'BEGIN {exit !(u+c<=b)}' \
        || { storage_note budget-exhausted; return 1; }
    free_kb=$("$DF_CMD" -Pk "$USAGE_DIR" 2>/dev/null | awk 'NR==2 && $4 ~ /^[0-9]+$/ {printf "%.0f",$4}')
    is_num "$free_kb" && awk -v f="$free_kb" -v r="$MIN_FREE_KB" -v c="$charge" \
        'BEGIN {exit !(f*1024 >= r*1024+c)}' || { storage_note space-low; return 1; }
    printf '%s %s\n' "$now" "$charge" >> "$ram.budget" || return 1
    if ! cp "$ram.budget" "$BUDGET_FILE.tmp" || ! cmp -s "$ram.budget" "$BUDGET_FILE.tmp" \
        || ! "$MV_CMD" "$BUDGET_FILE.tmp" "$BUDGET_FILE"; then
        rm -f "$BUDGET_FILE.tmp" 2>/dev/null
        storage_note budget-write-failed
        return 1
    fi
    if ! cp "$ram" "$target.tmp" || ! cmp -s "$ram" "$target.tmp" \
        || ! "$MV_CMD" "$target.tmp" "$target"; then
        rm -f "$target.tmp" 2>/dev/null
        storage_note publish-failed
        return 1
    fi
    prune_usage || return 1
    printf '%s\n' "$now" > "$LAST_FLUSH" || return 1
    storage_note saved
)

cmd_flush() (
    mkdir -p "$STATS_DIR" || return 1
    flush_failed=0
    for pending in "$PENDING_DIR"/*.tsv; do
        [ -f "$pending" ] || continue
        pending_day=${pending##*/}; pending_day=${pending_day%.tsv}
        if publish_day "$pending" "$pending_day"; then rm -f "$pending" || flush_failed=1
        else flush_failed=1; fi
    done
    rmdir "$PENDING_DIR" 2>/dev/null || :
    fday="${1:-}"
    [ -n "$fday" ] || fday=$(cat "$TODAY_DAY" 2>/dev/null)
    if [ -n "$fday" ]; then publish_day "$TODAY" "$fday" || flush_failed=1; fi
    if [ "$flush_failed" != 0 ]; then
        flush_note=$(cat "$STORAGE_STATUS" 2>/dev/null)
        case "$flush_note" in ''|saved|unchanged) storage_note pending-or-publish-failed ;; esac
    fi
    return "$flush_failed"
)

cmd_cleanup() {
    # Release every kernel object this script created, and only those: filters
    # are deleted per known device/prio, qdiscs only for devices recorded in
    # qdiscs.tsv (never the shaper's own ingress qdisc on the WAN device).
    mkdir -p "$STATS_DIR" || return 1
    cleanup_failed=0
    : > "$APPLIED.remaining"
    if [ -f "$APPLIED" ]; then
        while read -r dev parent prio dir; do
            [ -n "$dev" ] || continue
            if ! release_counter_owner "$dev" "$parent" "$prio" "$dir"; then
                printf '%s %s %s %s\n' "$dev" "$parent" "$prio" "$dir" >> "$APPLIED.remaining"
                cleanup_failed=1
            fi
        done < "$APPLIED"
    fi
    mv "$APPLIED.remaining" "$APPLIED" || return 1
    : > "$QDISCS.remaining"
    if [ -f "$QDISCS" ]; then
        while read -r dev prio; do
            [ -n "$dev" ] || continue
            case "$dev" in *[!a-zA-Z0-9._-]*)
                printf '%s %s\n' "$dev" "$prio" >> "$QDISCS.remaining"
                cleanup_failed=1; continue ;;
            esac
            is_num "$prio" || {
                # Compatibility with old one-column markers, including the
                # failed v0.12.3 direct WAN counter at priority 20.
                if [ "$dev" = "$(cfg_wan_dev)" ]; then prio=20
                elif [ "$dev" = "devmon-stats" ]; then prio=$IFB_PRIO
                else prio=$LAN_PRIO
                fi
            }
            if awk -v dev="$dev" '$1==dev && $2=="ffff:" {found=1} END {exit !found}' "$APPLIED" \
                || ! delete_ingress_qdisc_if_exclusive "$dev" "$prio"; then
                printf '%s %s\n' "$dev" "$prio" >> "$QDISCS.remaining"
                cleanup_failed=1
            fi
        done < "$QDISCS"
    fi
    mv "$QDISCS.remaining" "$QDISCS" || return 1
    cleanup_owned_ifb || cleanup_failed=1
    [ "$cleanup_failed" = 0 ] || return 1
    rm -f "$APPLIED" "$QDISCS" "$OWNED_IFB" "$IFB_ROOT" "$IFB_PARENT" "$WAN_REDIRECT" \
        "$COUNTERS" "$MODE_FILE" "$STATS_DIR/dirs.tsv" 2>/dev/null || return 1
    return 0
}

cmd_status() {
    filters=0
    [ -f "$COUNTERS" ] && filters=$(grep -c . "$COUNTERS" 2>/dev/null)
    is_num "$filters" || filters=0
    devices=0
    [ -f "$APPLIED" ] && devices=$(grep -c . "$APPLIED" 2>/dev/null)
    is_num "$devices" || devices=0
    day=$(cat "$TODAY_DAY" 2>/dev/null)
    last=$(cat "$LAST_FLUSH" 2>/dev/null)
    is_num "$last" || last=0
    mode=$(cat "$MODE_FILE" 2>/dev/null)
    storage=$(cat "$STORAGE_STATUS" 2>/dev/null)
    printf 'filters=%s devices=%s day=%s lastflush=%s action=%s storage=%s\n' \
        "$filters" "$devices" "${day:-none}" "$last" "${mode:-none}" "${storage:-none}"
}

case "${1:-}" in
    poll)
        shift
        cmd_poll "$@"
        ;;
    dump)
        cmd_dump
        ;;
    fold)
        shift
        cmd_fold "$@"
        ;;
    flush)
        shift
        cmd_flush "$@"
        ;;
    cleanup)
        cmd_cleanup
        ;;
    status)
        cmd_status
        ;;
    *)
        printf 'usage: %s {poll <wanted>|dump|fold <epoch> <delta>|flush [day]|cleanup|status}\n' "$0" >&2
        exit 1
        ;;
esac

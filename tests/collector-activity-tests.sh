#!/bin/sh
set -eu

ROOT="$(cd "$(dirname "$0")" && pwd)"
COLLECTOR="$ROOT/../ipk/data/usr/bin/devmon-collect.sh"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT HUP INT TERM

sed -n '/^publish_activity_sample()/,/^}/p; /^publish_activity_device_sample()/,/^}/p' \
    "$COLLECTOR" > "$WORK/activity-function.sh"
[ -s "$WORK/activity-function.sh" ] || {
    echo "FAIL: could not extract activity publication function" >&2
    exit 1
}
. "$WORK/activity-function.sh"

ACTIVITY_HISTORY="$WORK/activity.tsv"
ACTIVITY_DEVICE_HISTORY="$WORK/activity-devices.tsv"
ACTIVITY_DEVICE_SOURCE="$ACTIVITY_DEVICE_HISTORY"
ACTIVITY_DEVICE_PREVIOUS="$WORK/activity-devices.previous.tsv"
ACTIVITY_DEVICE_LAST="$WORK/activity-devices.sampled"
ACTIVITY_DEVICE_TRUNCATED="$WORK/activity-devices.truncated"
DEV_LIST="$WORK/devices.tsv"
activity_sources_valid=1
seq=1
ts=1700000000
TEST_MONO=10000
now_mono() { printf '%s' "$TEST_MONO"; }

cat > "$DEV_LIST" <<'EOF'
192.0.2.10	02:00:00:10:00:10	private-host-1	1	3	1	reachable	1
192.0.2.11	02:00:00:10:00:11	private-host-2	0	0	1	stale	0
192.0.2.12	-	(unknown)	0	2	0	none	1
EOF
export TEST_MONO
export DEVMON_TEST_SEQ
publish_activity_sample

awk -F '\t' '
    NR == 1 && NF == 7 && $1 == 10000 && $2 == 1 \
        && $3 == 3 && $4 == 2 && $5 == 1 && $6 == 2 && $7 == 5 {
            found = 1
        }
    END { exit !found }
' "$ACTIVITY_HISTORY" || {
    echo "FAIL: activity counts did not summarize the published devices" >&2
    exit 1
}

awk -F '\t' '
    NR == 1 && NF == 8 && $1 == "sample" && $2 == 1 \
        && $3 == 10000 && $4 == 1700000000 && $5 == 1 \
        && $6 == 3 && $7 == 3 && $8 == 0 { header = 1 }
    $1 == "device" && NF == 10 && $3 == "192.0.2.10" \
        && $4 == "02:00:00:10:00:10" && $5 == "private-host-1" \
        && $6 == 1 && $7 == "reachable" && $8 == 1 && $9 == 3 && $10 == 1 {
            device = 1
        }
    END { exit !(header && device) }
' "$ACTIVITY_DEVICE_HISTORY" || {
    echo "FAIL: per-device sample did not preserve its identifying observations" >&2
    exit 1
}

TEST_MONO=10010
seq=2
ts=1700000010
cat > "$DEV_LIST" <<'EOF'
192.0.2.10	02:00:00:10:00:10	private-host-1	1	1	1	reachable	1
EOF
publish_activity_sample

awk 'END { exit NR == 2 ? 0 : 1 }' "$ACTIVITY_HISTORY" || {
    echo "FAIL: a stable second sample was not appended: $(cat "$ACTIVITY_HISTORY")" >&2
    exit 1
}
awk -F '\t' '
    NR == 2 && NF == 7 && $1 == 10010 && $2 == 2 \
        && $3 == 1 && $4 == 1 && $5 == 1 && $6 == 1 && $7 == 1 {
            found = 1
        }
    END { exit !found }
' "$ACTIVITY_HISTORY" || {
    echo "FAIL: changed activity counts were not recorded" >&2
    exit 1
}

TEST_MONO=10040
seq=3
ts=1700000040
cat > "$DEV_LIST" <<'EOF'
192.0.2.10	02:00:00:10:00:10	private-host-1	1	4	1	reachable	1
192.0.2.13	02:00:00:10:00:13	private-host-3	1	0	1	reachable	0
EOF
publish_activity_sample
[ -f "$ACTIVITY_DEVICE_PREVIOUS" ] || {
    echo "FAIL: the previous device sample did not rotate" >&2
    exit 1
}
if ! grep -q '192.0.2.11' "$ACTIVITY_DEVICE_PREVIOUS"; then
    echo "FAIL: previous sample did not preserve the preceding device set" >&2
    exit 1
fi
grep -q '192.0.2.13' "$ACTIVITY_DEVICE_HISTORY" || {
    echo "FAIL: latest device sample did not preserve the new device" >&2
    exit 1
}

: > "$ACTIVITY_HISTORY"
awk -v start=9500 '
    BEGIN {
        for (i = 1; i <= 605; i++) {
            printf "%.3f\t%d\t1\t1\t1\t1\t1\n", start + i, i
        }
    }
' > "$ACTIVITY_HISTORY"
TEST_MONO=10010
seq=606
export TEST_MONO
publish_activity_sample

awk 'END { exit NR == 600 ? 0 : 1 }' "$ACTIVITY_HISTORY" || {
    echo "FAIL: activity history exceeded its 600-row limit" >&2
    exit 1
}
first_seq=$(awk -F '\t' 'NR == 1 { print $2 }' "$ACTIVITY_HISTORY")
last_seq=$(awk -F '\t' 'END { print $2 }' "$ACTIVITY_HISTORY")
[ "$first_seq" = 7 ] && [ "$last_seq" = 606 ] || {
    echo "FAIL: bounded activity history did not keep the recent window" >&2
    exit 1
}

activity_sources_valid=0
publish_activity_device_sample 10080 1700000080 607
awk -F '\t' 'NR==1 { exit !(NF==8 && $8==1) }' "$ACTIVITY_DEVICE_HISTORY" || {
    echo "FAIL: failed evidence sources still claimed a complete device sample" >&2
    exit 1
}

# Execute the real read path directly so errors cannot be lost in a command
# substitution or in the left side of a pipeline.
sed -n '/^build_devices()/,/^}/p' "$COLLECTOR" > "$WORK/build-devices.sh"
. "$WORK/build-devices.sh"
STATUS_DIR="$WORK"
LEASES_FILE="$WORK/leases"
LEASES_TSV="$WORK/leases.tsv"
NEIGH_ONLINE="$WORK/neigh.tsv"
ROUTER_ADDRS="$WORK/router.tsv"
CIDRS_TSV="$WORK/cidrs.tsv"
CONNS_NOW="$WORK/conns"
CT_GLOBAL="$WORK/global"
CT_STATES="$WORK/states"
CT_FILE=/dev/null
lan_devices=br-lan
IP_CMD=activity_test_ip
activity_test_ip() {
    case "$*" in
        '-4 neigh show') [ "$neighbor_failure" = 0 ] ;;
        '-4 -o addr show') printf '1: br-lan inet 192.0.2.1/24\n' ;;
    esac
}
checked_call() { shift; "$@"; }
error_note() { :; }
empty_state_file() { : > "$1"; }
neighbor_failure=0
: > "$LEASES_FILE"
build_devices
[ "$activity_sources_valid" = 1 ] || { echo "FAIL: successful empty sources were invalid" >&2; exit 1; }
rm "$LEASES_FILE"
build_devices
[ "$activity_sources_valid" = 0 ] || { echo "FAIL: lease read failure disappeared in parent scope" >&2; exit 1; }
: > "$LEASES_FILE"
neighbor_failure=1
build_devices
[ "$activity_sources_valid" = 0 ] || { echo "FAIL: neighbor command failure disappeared in parent scope" >&2; exit 1; }

echo "collector activity tests PASSED"

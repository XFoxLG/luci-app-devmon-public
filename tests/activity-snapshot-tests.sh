#!/bin/sh
set -eu

ROOT="$(cd "$(dirname "$0")" && pwd)"
WATCH="$ROOT/../ipk/data/usr/bin/devmon-watch.sh"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT HUP INT TERM

sed -n \
    '/^activity_snapshot_take()/,/^}/p; /^activity_device_snapshot_take()/,/^}/p' \
    "$WATCH" > "$WORK/activity-functions.sh"
[ -s "$WORK/activity-functions.sh" ] || {
    echo "FAIL: could not extract watcher activity snapshot functions" >&2
    exit 1
}
. "$WORK/activity-functions.sh"

SPOOL="$WORK/spool"
ACTIVITY_SOURCE="$WORK/activity.tsv"
ACTIVITY_DEVICE_SOURCE="$WORK/activity-devices.tsv"
ACTIVITY_DEVICE_PREVIOUS="$WORK/activity-devices.previous.tsv"
ACTIVITY_TEST_NOW=1040
event_started_mono=1015
state_since_mono=0
state=outage
now_mono() { printf '%s' "$ACTIVITY_TEST_NOW"; }
mkdir -p "$SPOOL"

write_device_sample() {
    sample_mono=$1
    sample_epoch=$2
    sample_seq=$3
    sample_host=$4
    sample_connections=$5
    printf 'sample\t1\t%s\t%s\t%s\t2\t2\t0\n' \
        "$sample_mono" "$sample_epoch" "$sample_seq" \
        > "$WORK/.activity-device-sample"
    printf 'device\t1\t192.0.2.10\t02:11:22:33:44:55\t%s\t1\treachable\t1\t%s\t%s\n' \
        "$sample_host" "$sample_connections" "$sample_seq" \
        >> "$WORK/.activity-device-sample"
    printf 'device\t1\t192.0.2.11\t02:11:22:33:44:56\tsecond-device\t1\tstale\t0\t0\t%s\n' \
        "$sample_seq" >> "$WORK/.activity-device-sample"
}

reset_spool() {
    rm -rf "$SPOOL"
    mkdir -p "$SPOOL"
    write_device_sample 980 1700000000 100 before-device 2
    cp "$WORK/.activity-device-sample" "$ACTIVITY_DEVICE_PREVIOUS"
    write_device_sample 1010 1700000030 106 current-device 7
    cp "$WORK/.activity-device-sample" "$ACTIVITY_DEVICE_SOURCE"
    : > "$ACTIVITY_SOURCE"
    rm -f "$WORK/activity-devices.truncated"
}

assert_marker() {
    marker_name=$1
    [ -f "$SPOOL/$marker_name" ] || {
        echo "FAIL: watcher did not create $marker_name" >&2
        exit 1
    }
}

assert_device_samples() {
    expected_samples=$1
    sample_count=$(awk -F '\t' '$1 == "sample" { count++ } END { print count+0 }' \
        "$SPOOL/activity-devices.tsv")
    [ "$sample_count" -eq "$expected_samples" ] || {
        echo "FAIL: watcher kept $sample_count device samples, expected $expected_samples" >&2
        cat "$SPOOL/activity-devices.tsv" >&2
        exit 1
    }
    grep -q '192.0.2.10' "$SPOOL/activity-devices.tsv" || {
        echo "FAIL: watcher lost the LAN IP from device evidence" >&2
        exit 1
    }
    grep -q '02:11:22:33:44:55' "$SPOOL/activity-devices.tsv" || {
        echo "FAIL: watcher lost the LAN MAC from device evidence" >&2
        exit 1
    }
    grep -q 'current-device' "$SPOOL/activity-devices.tsv" || {
        echo "FAIL: watcher lost the current DHCP hostname" >&2
        exit 1
    }
}

reset_spool
printf 'malformed aggregate activity row\n' > "$ACTIVITY_SOURCE"
activity_snapshot_take
[ -f "$SPOOL/activity.missing" ] || {
    echo "FAIL: invalid aggregate activity was not reported" >&2
    exit 1
}
assert_device_samples 2

reset_spool
rm -f "$ACTIVITY_SOURCE"
activity_snapshot_take
[ -f "$SPOOL/activity.missing" ] || {
    echo "FAIL: missing aggregate activity was not reported" >&2
    exit 1
}
assert_device_samples 2

reset_spool
printf '800.00\t10\t1\t1\t1\t1\t1\n' > "$ACTIVITY_SOURCE"
activity_snapshot_take
[ -f "$SPOOL/activity.stale" ] || {
    echo "FAIL: stale aggregate activity was not reported" >&2
    exit 1
}
assert_device_samples 2

reset_spool
awk 'BEGIN { for (i = 1; i <= 601; i++) printf "%d\t%d\t1\t1\t1\t1\t1\n", 900+i, i }' \
    > "$ACTIVITY_SOURCE"
activity_snapshot_take
[ -f "$SPOOL/activity.truncated" ] && [ -f "$SPOOL/activity.missing" ] || {
    echo "FAIL: oversized aggregate activity was not marked truncated and missing" >&2
    exit 1
}
assert_device_samples 2

reset_spool
activity_snapshot_take
assert_device_samples 2
[ ! -f "$SPOOL/activity-devices.missing" ] || {
    echo "FAIL: normal 30-second device sampling was marked as missing" >&2
    exit 1
}

reset_spool
write_device_sample 900 1700000000 100 before-device 2
cp "$WORK/.activity-device-sample" "$ACTIVITY_DEVICE_PREVIOUS"
write_device_sample 1010 1700000030 106 current-device 7
cp "$WORK/.activity-device-sample" "$ACTIVITY_DEVICE_SOURCE"
activity_snapshot_take
assert_device_samples 2
assert_marker activity-devices.missing

echo "activity snapshot tests PASSED"

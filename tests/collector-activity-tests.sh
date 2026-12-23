#!/bin/sh
set -eu

ROOT="$(cd "$(dirname "$0")" && pwd)"
COLLECTOR="$ROOT/../ipk/data/usr/bin/devmon-collect.sh"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT HUP INT TERM

sed -n '/^publish_activity_sample()/,/^}/p; /^publish_activity_device_sample()/,/^}/p; /^publish_activity_wifi_sample()/,/^}/p; /^mark_activity_wifi_missing()/,/^}/p' \
    "$COLLECTOR" > "$WORK/activity-function.sh"
[ -s "$WORK/activity-function.sh" ] || {
    echo "FAIL: could not extract activity publication function" >&2
    exit 1
}
. "$WORK/activity-function.sh"
error_note() { return 1; }
expect_success() {
    description="$1"
    shift
    if "$@"; then
        return 0
    else
        command_status=$?
    fi
    echo "FAIL: $description returned $command_status" >&2
    return "$command_status"
}

ACTIVITY_HISTORY="$WORK/activity.tsv"
ACTIVITY_DEVICE_HISTORY="$WORK/activity-devices.tsv"
ACTIVITY_DEVICE_SOURCE="$ACTIVITY_DEVICE_HISTORY"
ACTIVITY_DEVICE_PREVIOUS="$WORK/activity-devices.previous.tsv"
ACTIVITY_DEVICE_LAST="$WORK/activity-devices.sampled"
ACTIVITY_DEVICE_TRUNCATED="$WORK/activity-devices.truncated"
ACTIVITY_WIFI_HISTORY="$WORK/activity-wifi.tsv"
ACTIVITY_WIFI_LAST="$WORK/activity-wifi.sampled"
ACTIVITY_WIFI_MISSING="$WORK/activity-wifi.missing"
STATUS_DIR="$WORK"
DEV_LIST="$WORK/devices.tsv"
DEVMON_TEST_IW_CALLS="$WORK/iw.calls"
activity_sources_valid=1
seq=1
ts=1700000000
TEST_MONO=10000
now_mono() { printf '%s' "$TEST_MONO"; }
IW_CMD="$WORK/iw"
IWCONFIG_CMD="$WORK/iwconfig"
WIFI_TIMEOUT_CMD="$WORK/timeout"
WIRELESS_ROOT="$WORK/sys/class/net"
interval=30
effective_interval=30
mkdir -p "$WIRELESS_ROOT/wlan0/wireless" "$WIRELESS_ROOT/wlan0/phy80211"
DEVMON_TEST_IW_CALLS="$WORK/iw.calls"
: > "$DEVMON_TEST_IW_CALLS"
cat > "$IW_CMD" <<'EOF'
#!/bin/sh
[ "$1" = "dev" ] || exit 2
printf '%s\n' "$2" >> "$DEVMON_TEST_IW_CALLS"
cat "$DEVMON_TEST_IW_OUTPUT"
EOF
cat > "$IWCONFIG_CMD" <<'EOF'
#!/bin/sh
printf 'wlan0    IEEE 802.11  Mode:Master  ESSID:"fixture"\n'
EOF
cat > "$WIFI_TIMEOUT_CMD" <<'EOF'
#!/bin/sh
[ "$1" = "2" ] || exit 2
shift
exec "$@"
EOF
chmod +x "$IW_CMD" "$IWCONFIG_CMD" "$WIFI_TIMEOUT_CMD"
export DEVMON_TEST_IW_OUTPUT="$WORK/iw.output"
export DEVMON_TEST_IW_CALLS

cat > "$DEV_LIST" <<'EOF'
192.0.2.10	02:00:00:10:00:10	private-host-1	1	3	1	reachable	1
192.0.2.11	02:00:00:10:00:11	private-host-2	0	0	1	stale	0
192.0.2.12	-	(unknown)	0	2	0	none	1
EOF
export TEST_MONO
export DEVMON_TEST_SEQ
cat > "$DEVMON_TEST_IW_OUTPUT" <<'EOF'
Station 02:00:00:10:00:10 (on wlan0)
	inactive time:	25 ms
	signal:	-41 dBm
Station 02:00:00:10:00:11 (on wlan0)
	inactive time:	80 ms
	signal:	-55 dBm
EOF
expect_success "initial collector activity sample" publish_activity_sample
grep -q $'^sample\t1\t10000.000\t1700000000\t1\t2\t0$' "$ACTIVITY_WIFI_HISTORY" || {
    echo "FAIL: Wi-Fi sample did not record its station and interface counts" >&2
    exit 1
}
grep -q $'station\t1\t10000.000\t1700000000\twlan0\t02:00:00:10:00:10\t25' "$ACTIVITY_WIFI_HISTORY" || {
    echo "FAIL: Wi-Fi association sample was not recorded" >&2
    cat "$ACTIVITY_WIFI_HISTORY" >&2
    exit 1
}
[ "$(wc -l < "$DEVMON_TEST_IW_CALLS")" -eq 1 ] || {
    echo "FAIL: wireless and phy80211 markers queried the same interface twice" >&2
    exit 1
}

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
expect_success "second collector activity sample" publish_activity_sample
cat > "$DEVMON_TEST_IW_OUTPUT" <<'EOF'
Station 02:00:00:10:00:10 (on wlan0)
	inactive time:	35 ms
	signal:	-42 dBm
EOF
if ! publish_activity_wifi_sample 10040 1700000040; then
    echo "FAIL: later Wi-Fi sample publication returned failure" >&2
    cat "$DEVMON_TEST_IW_CALLS" >&2
    cat "$DEVMON_TEST_IW_OUTPUT" >&2
    exit 1
fi
wifi_station_rows=$(awk -F '\t' '$1 == "station" { count++ } END { print count + 0 }' \
    "$ACTIVITY_WIFI_HISTORY")
wifi_sample_rows=$(awk -F '\t' '$1 == "sample" { count++ } END { print count + 0 }' \
    "$ACTIVITY_WIFI_HISTORY")
wifi_duplicate_rows=$(sort "$ACTIVITY_WIFI_HISTORY" | uniq -d | wc -l)
[ "$wifi_station_rows:$wifi_sample_rows:$wifi_duplicate_rows" = "3:2:0" ] || {
    echo "FAIL: Wi-Fi history did not append a later association sample" \
        "(station=$wifi_station_rows sample=$wifi_sample_rows duplicate=$wifi_duplicate_rows)" >&2
    echo "iw calls:" >&2
    cat "$DEVMON_TEST_IW_CALLS" >&2
    echo "iw output:" >&2
    cat "$DEVMON_TEST_IW_OUTPUT" >&2
    echo "history:" >&2
    cat "$ACTIVITY_WIFI_HISTORY" >&2
    exit 1
}
grep -q $'^sample\t1\t10000.000\t1700000000\t1\t2\t0$' "$ACTIVITY_WIFI_HISTORY" || {
    echo "FAIL: original Wi-Fi sample changed while recording a later sample" >&2
    cat "$ACTIVITY_WIFI_HISTORY" >&2
    exit 1
}
grep -q $'^sample\t1\t10040.000\t1700000040\t1\t1\t0$' "$ACTIVITY_WIFI_HISTORY" || {
    echo "FAIL: later Wi-Fi sample was missing or malformed" >&2
    cat "$ACTIVITY_WIFI_HISTORY" >&2
    exit 1
}
grep -q $'^station\t1\t10000.000\t1700000000\twlan0\t02:00:00:10:00:11\t80$' \
    "$ACTIVITY_WIFI_HISTORY" || {
    echo "FAIL: original Wi-Fi station record changed during a later sample" >&2
    cat "$ACTIVITY_WIFI_HISTORY" >&2
    exit 1
}
grep -q $'^station\t1\t10040.000\t1700000040\twlan0\t02:00:00:10:00:10\t35$' \
    "$ACTIVITY_WIFI_HISTORY" || {
    echo "FAIL: later Wi-Fi station record was missing or malformed" >&2
    cat "$ACTIVITY_WIFI_HISTORY" >&2
    exit 1
}
wifi_gap=$(awk -F '\t' '$1=="sample" && $3==10040 { print $7 }' "$ACTIVITY_WIFI_HISTORY")
[ "$wifi_gap" = 0 ] || {
    echo "FAIL: uninterrupted 30-second cadence was marked as a gap" >&2
    exit 1
}

effective_interval=60
interval=60
ACTIVITY_WIFI_LAST="$WORK/wifi-60s.sampled"
ACTIVITY_WIFI_HISTORY="$WORK/wifi-60s.tsv"
ACTIVITY_WIFI_MISSING="$WORK/wifi-60s.missing"
cat > "$DEVMON_TEST_IW_OUTPUT" <<'EOF'
Station 02:00:00:10:00:10 (on wlan0)
	inactive time:	25 ms
EOF
expect_success "initial regular 60-second Wi-Fi sample" \
    publish_activity_wifi_sample 20000 1700001000
cat > "$DEVMON_TEST_IW_OUTPUT" <<'EOF'
Station 02:00:00:10:00:11 (on wlan0)
	inactive time:	5 ms
EOF
expect_success "second regular 60-second Wi-Fi sample" \
    publish_activity_wifi_sample 20060 1700001060
wifi_gap=$(awk -F '\t' '$1=="sample" && $3==20060 { print $7 }' "$ACTIVITY_WIFI_HISTORY")
[ "$wifi_gap" = 0 ] || {
    echo "FAIL: uninterrupted 60-second cadence was marked as a gap" >&2
    cat "$ACTIVITY_WIFI_HISTORY" >&2
    exit 1
}
grep -q '^20060 60$' "$ACTIVITY_WIFI_LAST" || {
    echo "FAIL: the last Wi-Fi sample did not retain its effective cadence" >&2
    cat "$ACTIVITY_WIFI_LAST" >&2
    exit 1
}

ACTIVITY_WIFI_LAST="$WORK/wifi-skipped-round.sampled"
ACTIVITY_WIFI_HISTORY="$WORK/wifi-skipped-round.tsv"
ACTIVITY_WIFI_MISSING="$WORK/wifi-skipped-round.missing"
effective_interval=30
cat > "$DEVMON_TEST_IW_OUTPUT" <<'EOF'
Station 02:00:00:10:00:10 (on wlan0)
	inactive time:	25 ms
EOF
expect_success "initial Wi-Fi sample before skipped collector round" \
    publish_activity_wifi_sample 30000 1700002000
cat > "$DEVMON_TEST_IW_OUTPUT" <<'EOF'
Station 02:00:00:10:00:11 (on wlan0)
	inactive time:	5 ms
EOF
expect_success "Wi-Fi sample after skipped collector round" \
    publish_activity_wifi_sample 30060 1700002060
wifi_gap=$(awk -F '\t' '$1=="sample" && $3==30060 { print $7 }' "$ACTIVITY_WIFI_HISTORY")
[ "$wifi_gap" = 1 ] || {
    echo "FAIL: a skipped 30-second collector round did not mark the later sample as a gap" >&2
    cat "$ACTIVITY_WIFI_HISTORY" >&2
    exit 1
}

ACTIVITY_WIFI_LAST="$WORK/wifi-adaptive.sampled"
ACTIVITY_WIFI_HISTORY="$WORK/wifi-adaptive.tsv"
ACTIVITY_WIFI_MISSING="$WORK/wifi-adaptive.missing"
effective_interval=25
expect_success "initial Wi-Fi sample before adaptive cadence" \
    publish_activity_wifi_sample 40000 1700003000
expect_success "regular Wi-Fi sample on adaptive cadence" \
    publish_activity_wifi_sample 40050 1700003050
wifi_gap=$(awk -F '\t' '$1=="sample" && $3==40050 { print $7 }' "$ACTIVITY_WIFI_HISTORY")
[ "$wifi_gap" = 0 ] || {
    echo "FAIL: a regular adaptive Wi-Fi cadence was marked as a gap" >&2
    cat "$ACTIVITY_WIFI_HISTORY" >&2
    exit 1
}
cat > "$DEVMON_TEST_IW_OUTPUT" <<'EOF'
Station 02:00:00:10:00:12 (on wlan0)
	inactive time:	5 ms
EOF
expect_success "Wi-Fi sample after a skipped adaptive round" \
    publish_activity_wifi_sample 40150 1700003150
wifi_gap=$(awk -F '\t' '$1=="sample" && $3==40150 { print $7 }' "$ACTIVITY_WIFI_HISTORY")
[ "$wifi_gap" = 1 ] || {
    echo "FAIL: a skipped adaptive Wi-Fi opportunity did not mark the next sample as a gap" >&2
    cat "$ACTIVITY_WIFI_HISTORY" >&2
    exit 1
}

ACTIVITY_WIFI_LAST="$WORK/wifi-missed.sampled"
ACTIVITY_WIFI_HISTORY="$WORK/wifi-missed.tsv"
ACTIVITY_WIFI_MISSING="$WORK/wifi-missed.missing"
effective_interval=30
interval=30
cat > "$DEVMON_TEST_IW_OUTPUT" <<'EOF'
Station 02:00:00:10:00:10 (on wlan0)
	inactive time:	25 ms
EOF
expect_success "initial Wi-Fi sample before missing interval" \
    publish_activity_wifi_sample 30000 1700002000
printf '1\n' > "$ACTIVITY_WIFI_MISSING"
cat > "$DEVMON_TEST_IW_OUTPUT" <<'EOF'
Station 02:00:00:10:00:11 (on wlan0)
	inactive time:	5 ms
EOF
expect_success "Wi-Fi sample after missing interval" \
    publish_activity_wifi_sample 30060 1700002060
wifi_gap=$(awk -F '\t' '$1=="sample" && $3==30060 { print $7 }' "$ACTIVITY_WIFI_HISTORY")
[ "$wifi_gap" = 1 ] || {
    echo "FAIL: a missed expected Wi-Fi sample did not mark the next sample as a gap" >&2
    cat "$ACTIVITY_WIFI_HISTORY" >&2
    exit 1
}
ACTIVITY_WIFI_LAST="$WORK/activity-wifi.sampled"
ACTIVITY_WIFI_HISTORY="$WORK/activity-wifi.tsv"
ACTIVITY_WIFI_MISSING="$WORK/activity-wifi.missing"

cp "$ACTIVITY_WIFI_HISTORY" "$WORK/wifi-before-write-failure.tsv"
cp "$ACTIVITY_WIFI_LAST" "$WORK/wifi-last-before-write-failure"
fail_wifi_last_move=1
mv() {
    if [ "$fail_wifi_last_move" = 1 ] && [ "$2" = "$ACTIVITY_WIFI_LAST" ]; then
        fail_wifi_last_move=0
        return 1
    fi
    if [ "$2" = "$ACTIVITY_WIFI_MISSING" ]; then
        activity_wifi_missing_mv_calls=$((activity_wifi_missing_mv_calls + 1))
    fi
    command mv "$@"
}
if publish_activity_wifi_sample 10070 1700000070; then
    echo "FAIL: an unsuccessful Wi-Fi history backup was accepted" >&2
    exit 1
fi
cmp -s "$WORK/wifi-before-write-failure.tsv" "$ACTIVITY_WIFI_HISTORY" || {
    echo "FAIL: failed Wi-Fi write damaged the previous history" >&2
    exit 1
}
cmp -s "$WORK/wifi-last-before-write-failure" "$ACTIVITY_WIFI_LAST" || {
    echo "FAIL: failed Wi-Fi write advanced the last-sample marker" >&2
    exit 1
}

printf '1\n' > "$ACTIVITY_WIFI_MISSING"
cp "$ACTIVITY_WIFI_HISTORY" "$WORK/wifi-before-missing-clear-failure.tsv"
cp "$ACTIVITY_WIFI_LAST" "$WORK/wifi-last-before-missing-clear-failure"
fail_wifi_missing_rm=1
rm() {
    if [ "$fail_wifi_missing_rm" = 1 ]; then
        for rm_path do
            if [ "$rm_path" = "$ACTIVITY_WIFI_MISSING" ]; then
                fail_wifi_missing_rm=0
                return 1
            fi
        done
    fi
    command rm "$@"
}
if publish_activity_wifi_sample 10070 1700000070; then
    echo "FAIL: failed missing-marker clear was accepted" >&2
    exit 1
fi
cmp -s "$WORK/wifi-before-missing-clear-failure.tsv" "$ACTIVITY_WIFI_HISTORY" || {
    echo "FAIL: failed missing-marker clear damaged the previous history" >&2
    exit 1
}
cmp -s "$WORK/wifi-last-before-missing-clear-failure" "$ACTIVITY_WIFI_LAST" || {
    echo "FAIL: failed missing-marker clear advanced the last-sample marker" >&2
    exit 1
}
[ -f "$ACTIVITY_WIFI_MISSING" ] || {
    echo "FAIL: failed missing-marker clear lost its missing state" >&2
    exit 1
}
rm() { command rm "$@"; }
rm -f "$ACTIVITY_WIFI_MISSING"

cat > "$IW_CMD" <<'EOF'
#!/bin/sh
[ "$1" = "dev" ] || exit 2
printf '%s\n' "$2" >> "$DEVMON_TEST_IW_CALLS"
exit 1
EOF
chmod +x "$IW_CMD"
expect_success "station read failure handler" \
    publish_activity_wifi_sample 10070 1700000070
[ -f "$ACTIVITY_WIFI_MISSING" ] || {
    echo "FAIL: station read failure was not recorded as missing" >&2
    exit 1
}
cp "$ACTIVITY_WIFI_HISTORY" "$WORK/wifi-before-repeat-missing.tsv"
activity_wifi_missing_mv_calls=0
expect_success "repeated station read failure handler" \
    publish_activity_wifi_sample 10100 1700000100
[ "$activity_wifi_missing_mv_calls" -eq 0 ] || {
    echo "FAIL: an existing Wi-Fi missing marker was rewritten" >&2
    exit 1
}
cmp -s "$WORK/wifi-before-repeat-missing.tsv" "$ACTIVITY_WIFI_HISTORY" || {
    echo "FAIL: repeated station-read failure replaced the last good history" >&2
    exit 1
}
TEST_MONO=10070
seq=3
ts=1700000070
cat > "$DEV_LIST" <<'EOF'
192.0.2.10	02:00:00:10:00:10	private-host-1	1	3	1	reachable	1
192.0.2.11	02:00:00:10:00:11	private-host-2	0	0	1	stale	0
192.0.2.12	-	(unknown)	0	2	0	none	1
EOF
cp "$ACTIVITY_WIFI_HISTORY" "$WORK/wifi-before-missing.tsv"
if ! publish_activity_sample; then
    echo "FAIL: Wi-Fi station failure made the main collector sample fail" >&2
    exit 1
fi
cmp -s "$WORK/wifi-before-missing.tsv" "$ACTIVITY_WIFI_HISTORY" || {
    echo "FAIL: a failed station read replaced the last good history" >&2
    exit 1
}

rm -rf "$WIRELESS_ROOT/wlan0/wireless" "$WIRELESS_ROOT/wlan0/phy80211"
rm "$IWCONFIG_CMD"
expect_success "first empty Wi-Fi sample publication" \
    publish_activity_wifi_sample 10130 1700000130
expect_success "second empty Wi-Fi sample publication" \
    publish_activity_wifi_sample 10160 1700000160
grep -q '^sample' "$ACTIVITY_WIFI_HISTORY" || {
    echo "FAIL: a successful empty Wi-Fi scan was not recorded" >&2
    exit 1
}
awk -F '\t' '$1=="sample" && $3==10130 { found=($7==1) } END { exit !found }' \
    "$ACTIVITY_WIFI_HISTORY" || {
    echo "FAIL: the first successful sample after Wi-Fi loss did not carry its gap" >&2
    cat "$ACTIVITY_WIFI_HISTORY" >&2
    exit 1
}

awk 'END { exit NR == 3 ? 0 : 1 }' "$ACTIVITY_HISTORY" || {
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
expect_success "collector device sample after Wi-Fi evidence checks" \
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
expect_success "collector activity sample before history trim" publish_activity_sample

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
expect_success "truncated collector device sample" \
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
expect_success "readable lease and neighbor sources" build_devices
[ "$activity_sources_valid" = 1 ] || { echo "FAIL: successful empty sources were invalid" >&2; exit 1; }
rm "$LEASES_FILE"
expect_success "unreadable lease source with best-effort device data" build_devices
[ "$activity_sources_valid" = 0 ] || { echo "FAIL: lease read failure disappeared in parent scope" >&2; exit 1; }
: > "$LEASES_FILE"
neighbor_failure=1
expect_success "unreadable neighbor source with best-effort device data" build_devices
[ "$activity_sources_valid" = 0 ] || { echo "FAIL: neighbor command failure disappeared in parent scope" >&2; exit 1; }

echo "collector activity tests PASSED"

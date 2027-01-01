#!/bin/sh
set -eu

ROOT="$(cd "$(dirname "$0")" && pwd)"
WATCH="$ROOT/../ipk/data/usr/bin/devmon-watch.sh"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT HUP INT TERM

sed -n \
    '/^activity_snapshot_take()/,/^}/p; /^activity_device_snapshot_take()/,/^}/p; /^activity_lease_snapshot_take()/,/^}/p; /^activity_lease_capture_snapshot()/,/^}/p; /^activity_wifi_snapshot_take()/,/^}/p; /^event_start()/,/^}/p; /^event_close()/,/^}/p' \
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
ACTIVITY_LEASE_SOURCE="$WORK/activity-leases.tsv"
ACTIVITY_WIFI_SOURCE="$WORK/activity-wifi.tsv"
ACTIVITY_TEST_UCI_CONFIG="$WORK/uci-dhcp.conf"
export ACTIVITY_TEST_UCI_CONFIG
ACTIVITY_TEST_UCI_MODE=success
export ACTIVITY_TEST_UCI_MODE
ACTIVITY_TEST_BOOT=01234567-89ab-cdef
ACTIVITY_TEST_NOW=1040
event_started_mono=1015
state_since_mono=0
state=outage
now_mono() { printf '%s' "$ACTIVITY_TEST_NOW"; }
now_mono_int() { awk -v mono="$ACTIVITY_TEST_NOW" 'BEGIN { printf "%d", mono }'; }
UCI_CMD="$WORK/uci"
cat > "$UCI_CMD" <<'EOF'
#!/bin/sh
if [ "${ACTIVITY_TEST_UCI_MODE:-success}" = "unreadable" ]; then
    exit 1
fi
if [ "${2:-}" = "show" ]; then
    cat "$ACTIVITY_TEST_UCI_CONFIG"
    exit $?
fi
exit 2
EOF
chmod +x "$UCI_CMD"
printf "dhcp.@dnsmasq[0].dhcpscript='/usr/bin/devmon-identity.sh'\n" \
    > "$ACTIVITY_TEST_UCI_CONFIG"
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
cat > "$ACTIVITY_SOURCE" <<'EOF'
1020.00	10	5	5	1	1	4
EOF
activity_snapshot_take
awk -F '\t' 'NF == 10 && $10 == 10 && $8 == 0 && $9 == 0 { found=1 }
    END { exit !found }' "$SPOOL/activity.tsv" || {
    echo "FAIL: first aggregate activity import had a non-zero baseline delta" >&2
    exit 1
}
printf '1025.00\t11\t5\t5\t2\t2\t6\n' >> "$ACTIVITY_SOURCE"
activity_snapshot_take
awk -F '\t' 'NF == 10 && $10 == 11 && $8 == 1 && $9 == 0 { found=1 }
    END { exit !found }' "$SPOOL/activity.tsv" || {
    echo "FAIL: first new aggregate activity row lost its online join" >&2
    cat "$SPOOL/activity.tsv" >&2
    exit 1
}
printf '1030.00\t12\t5\t5\t1\t1\t3\n' >> "$ACTIVITY_SOURCE"
activity_snapshot_take
awk -F '\t' 'NF == 10 && $10 == 12 && $8 == 0 && $9 == 1 { found=1 }
    END { exit !found }' "$SPOOL/activity.tsv" || {
    echo "FAIL: first new aggregate activity row lost its online leave" >&2
    cat "$SPOOL/activity.tsv" >&2
    exit 1
}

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

reset_spool
{
    printf 'queue\t1\t%s\t1\n' "$ACTIVITY_TEST_BOOT"
    printf 'lease\t1\t1016.125\t1700000040\tadd\t192.0.2.12\t02:11:22:33:44:57\tarriving-device\t-\t-\t%s\t1\n' \
        "$ACTIVITY_TEST_BOOT"
} > "$ACTIVITY_LEASE_SOURCE"
activity_snapshot_take
activity_snapshot_take
awk -F '\t' 'NF==13 && $1=="lease" && $2==1 && $3==1125 && $5=="add" &&
    $6=="192.0.2.12" && $8=="arriving-device" && $11=="01234567-89ab-cdef" &&
    $12==1 && $13=="during" { found++ }
    END { exit !(found==1 && NR==1) }' "$SPOOL/activity-leases.tsv" || {
    echo "FAIL: DHCP arrival timing or identity was lost or duplicated" >&2; exit 1
}
printf '1016\n' > "$ACTIVITY_LEASE_SOURCE.missing"
printf '1016\n' > "$ACTIVITY_LEASE_SOURCE.truncated"
activity_snapshot_take
assert_marker activity-leases.missing
assert_marker activity-leases.truncated
state=recovering
state_since_mono=1020
printf 'lease\t1\t1021.250\t1700000045\told\t192.0.2.13\t02:11:22:33:44:57\tarriving-device\t192.0.2.12\t02:11:22:33:44:57\t%s\t2\n' \
    "$ACTIVITY_TEST_BOOT" \
    >> "$ACTIVITY_LEASE_SOURCE"
activity_snapshot_take
awk -F '\t' '$3==6250 && $5=="old" && $9=="192.0.2.12" &&
    $11=="01234567-89ab-cdef" && $12==2 && $13=="recovering" { found=1 }
    END { exit !found }' "$SPOOL/activity-leases.tsv" || {
    echo "FAIL: recovery lease association timing was lost" >&2; exit 1
}
rm "$ACTIVITY_LEASE_SOURCE" "$ACTIVITY_LEASE_SOURCE.missing" "$ACTIVITY_LEASE_SOURCE.truncated"
activity_snapshot_take
grep -q arriving-device "$SPOOL/activity-leases.tsv" || {
    echo "FAIL: source rotation erased event-owned DHCP evidence" >&2; exit 1
}
reset_spool
printf 'lease\t1\t0\t1700000099\tadd\t192.0.2.2\t02:11:22:33:44:56\tprior-device\t-\t-\t%s\t1\tpre\n' \
    "$ACTIVITY_TEST_BOOT" > "$SPOOL/activity-leases.tsv"
for lease_seq in $(seq 2 129); do
    printf 'lease\t1\t%d.250\t1700000100\tadd\t192.0.2.%d\t02:11:22:33:44:57\tarriving-device\t-\t-\t%s\t%d\n' \
        "$((1010 + lease_seq))" "$((lease_seq % 250 + 1))" "$ACTIVITY_TEST_BOOT" "$lease_seq"
done > "$ACTIVITY_LEASE_SOURCE.rows"
{
    printf 'queue\t1\t%s\t129\n' "$ACTIVITY_TEST_BOOT"
    cat "$ACTIVITY_LEASE_SOURCE.rows"
} > "$ACTIVITY_LEASE_SOURCE"
ACTIVITY_TEST_NOW=1200
activity_snapshot_take
activity_first=$(awk -F '\t' 'NR==1 { print $12 }' "$SPOOL/activity-leases.tsv")
activity_last=$(awk -F '\t' 'END { print $12 }' "$SPOOL/activity-leases.tsv")
activity_lines=$(wc -l < "$SPOOL/activity-leases.tsv")
[ "$activity_first:$activity_last:$activity_lines" = "2:129:128" ] || {
    echo "FAIL: initial DHCP queue trim did not retain the first and newest events" >&2
    exit 1
}
ACTIVITY_TEST_NOW=1200
activity_lease_snapshot_take "$ACTIVITY_TEST_NOW"
activity_first=$(awk -F '\t' 'NR==1 { print $12 }' "$SPOOL/activity-leases.tsv")
activity_last=$(awk -F '\t' 'END { print $12 }' "$SPOOL/activity-leases.tsv")
activity_lines=$(wc -l < "$SPOOL/activity-leases.tsv")
[ "$activity_first:$activity_last:$activity_lines" = "2:129:128" ] || {
    echo "FAIL: repeated queue reads reintroduced previously trimmed DHCP events" >&2
    exit 1
}
reset_spool
ACTIVITY_LEASE_SOURCE="$WORK/late-activity-leases.tsv"
{
    printf 'queue\t1\t%s\t2\n' "$ACTIVITY_TEST_BOOT"
    printf 'lease\t1\t1016.125\t1700000040\tadd\t192.0.2.12\t02:11:22:33:44:57\tarriving-device\t-\t-\t%s\t1\n' \
        "$ACTIVITY_TEST_BOOT"
    printf 'lease\t1\t1039.750\t1700000045\tadd\t192.0.2.13\t02:11:22:33:44:58\tlate-device\t-\t-\t%s\t2\n' \
        "$ACTIVITY_TEST_BOOT"
} > "$ACTIVITY_LEASE_SOURCE"
activity_snapshot_take
awk -F '\t' 'NR==1 { first=$12; cursor_boot=$11 }
    NR==2 { second=$12 }
    END { exit !(NR==2 && first==1 && second==2 && cursor_boot=="01234567-89ab-cdef") }' \
    "$SPOOL/activity-leases.tsv" || {
    echo "FAIL: final DHCP notifications were omitted from the close-time snapshot" >&2
    exit 1
}
ACTIVITY_LEASE_SOURCE="$WORK/activity-leases.tsv"
reset_spool
state=recovering
state_since_mono=1040.750
ACTIVITY_TEST_NOW=1041
printf 'queue\t1\t%s\t3\nlease\t1\t1040.250\t1700000045\tadd\t192.0.2.13\t02:11:22:33:44:57\tarriving-device\t-\t-\t%s\t3\n' \
    "$ACTIVITY_TEST_BOOT" "$ACTIVITY_TEST_BOOT" \
    > "$ACTIVITY_LEASE_SOURCE"
activity_snapshot_take
awk -F '\t' '$12==3 && $13=="during" { found=1 } END { exit !found }' \
    "$SPOOL/activity-leases.tsv" || {
    echo "FAIL: pre-recovery DHCP event was mislabeled inside the same second" >&2
    exit 1
}
reset_spool
activity_snapshot_take
[ ! -f "$SPOOL/activity-leases.missing" ] || {
    echo "FAIL: old events without a DHCP queue were marked missing" >&2; exit 1
}

reset_spool
activity_snapshot_take
[ "$(cat "$SPOOL/activity-leases.capture")" = configured ] \
    && [ ! -f "$SPOOL/activity-leases.missing" ] || {
    echo "FAIL: configured DHCP hook was reported missing" >&2
    exit 1
}
printf "dhcp.@dnsmasq[0].dhcpscript='/usr/bin/other-hook.sh'\n" \
    > "$ACTIVITY_TEST_UCI_CONFIG"
activity_snapshot_take
[ "$(cat "$SPOOL/activity-leases.capture")" = conflict ] \
    && [ -f "$SPOOL/activity-leases.missing" ] || {
    echo "FAIL: another DHCP hook was presented as complete capture" >&2
    exit 1
}
reset_spool
printf 'dhcp.@dnsmasq[0]=cfg0123\n' > "$ACTIVITY_TEST_UCI_CONFIG"
activity_snapshot_take
    [ "$(cat "$SPOOL/activity-leases.capture")" = absent ] \
    && [ -f "$SPOOL/activity-leases.missing" ] || {
    echo "FAIL: an absent DHCP hook was reported as available" >&2
    exit 1
}
reset_spool
ACTIVITY_TEST_UCI_MODE=unreadable
activity_snapshot_take
ACTIVITY_TEST_UCI_MODE=success
[ "$(cat "$SPOOL/activity-leases.capture")" = unknown ] \
    && [ -f "$SPOOL/activity-leases.missing" ] || {
    echo "FAIL: unreadable DHCP configuration was presented as verified" >&2
    exit 1
}

reset_spool
cat > "$ACTIVITY_TEST_UCI_CONFIG" <<'EOF'
dhcp.@dnsmasq[1].dhcpscript='/usr/bin/devmon-identity.sh'
dhcp.@dnsmasq[0].dhcpscript='/usr/bin/devmon-identity.sh'
EOF
activity_snapshot_take
[ "$(cat "$SPOOL/activity-leases.capture")" = configured ] \
    && [ ! -f "$SPOOL/activity-leases.missing" ] || {
    echo "FAIL: duplicate devmon DHCP hooks were not kept configured" >&2
    exit 1
}

reset_spool
cat > "$ACTIVITY_TEST_UCI_CONFIG" <<'EOF'
dhcp.@dnsmasq[0].dhcpscript='/usr/bin/devmon-identity.sh'
dhcp.@dnsmasq[1].dhcpscript='/usr/bin/other-hook.sh'
EOF
activity_snapshot_take
[ "$(cat "$SPOOL/activity-leases.capture")" = conflict ] \
    && [ -f "$SPOOL/activity-leases.missing" ] || {
    echo "FAIL: a later non-devmon DHCP hook was omitted from conflict detection or ordering" >&2
    exit 1
}

reset_spool
cat > "$ACTIVITY_TEST_UCI_CONFIG" <<'EOF'
dhcp.@dnsmasq[1].dhcpscript=''
dhcp.@dnsmasq[0].dhcpscript=''
EOF
activity_snapshot_take
[ "$(cat "$SPOOL/activity-leases.capture")" = absent ] \
    && [ -f "$SPOOL/activity-leases.missing" ] || {
    echo "FAIL: empty DHCP hook values were not reported as absent" >&2
    exit 1
}

reset_spool
cat > "$ACTIVITY_WIFI_SOURCE" <<'EOF'
sample	1	1010.000	1700000030	1	2	0
station	1	1010.000	1700000030	wlan0	02:11:22:33:44:55	25
station	1	1010.000	1700000030	wlan0	02:11:22:33:44:56	80
EOF
activity_snapshot_take
activity_snapshot_take
wifi_rows=$(grep -c '^station' "$SPOOL/activity-wifi.tsv")
[ "$wifi_rows" -eq 2 ] || {
    echo "FAIL: Wi-Fi station rows were duplicated or omitted" >&2
    cat "$SPOOL/activity-wifi.tsv" >&2
    exit 1
}
wifi_samples=$(grep -c '^sample' "$SPOOL/activity-wifi.tsv")
[ "$wifi_samples" -eq 1 ] || {
    echo "FAIL: Wi-Fi source sample marker was omitted or duplicated" >&2
    cat "$SPOOL/activity-wifi.tsv" >&2
    exit 1
}
grep -qF "$(printf 'sample\t1\t-5000\t1700000030\tpre\t2\t0')" \
    "$SPOOL/activity-wifi.tsv" || {
    echo "FAIL: Wi-Fi sample marker lost count, phase, timing or gap state" >&2
    cat "$SPOOL/activity-wifi.tsv" >&2
    exit 1
}
grep -qF "$(printf 'station\t1\t-5000\t1700000030\tpre\twlan0\t02:11:22:33:44:55\t25')" \
    "$SPOOL/activity-wifi.tsv" || {
    echo "FAIL: Wi-Fi station phase or timing was lost" >&2
    cat "$SPOOL/activity-wifi.tsv" >&2
    exit 1
}
[ "$(cat "$SPOOL/activity-wifi.cursor")" = "1010.000" ] || {
    echo "FAIL: Wi-Fi cursor did not advance atomically to the newest sample" >&2
    cat "$SPOOL/activity-wifi.cursor" >&2
    exit 1
}

reset_spool
printf 'sample\t1\t1010.000\t1700000030\t1\t0\t0\n' > "$ACTIVITY_WIFI_SOURCE"
activity_snapshot_take
grep -qF "$(printf 'sample\t1\t-5000\t1700000030\tpre\t0\t0')" \
    "$SPOOL/activity-wifi.tsv" || {
    echo "FAIL: successful empty Wi-Fi source sample was not preserved" >&2
    cat "$SPOOL/activity-wifi.tsv" >&2
    exit 1
}
[ "$(wc -l < "$SPOOL/activity-wifi.tsv")" -eq 1 ] || {
    echo "FAIL: successful empty Wi-Fi sample gained station rows" >&2
    exit 1
}

reset_spool
cat > "$ACTIVITY_WIFI_SOURCE" <<'EOF'
sample	1	1010.000	1700000030	1	1	1
station	1	1010.000	1700000030	wlan0	02:11:22:33:44:55	25
EOF
activity_snapshot_take
grep -qF "$(printf 'sample\t1\t-5000\t1700000030\tpre\t1\t1')" \
    "$SPOOL/activity-wifi.tsv" || {
    echo "FAIL: complete Wi-Fi sample after a gap was discarded instead of marked" >&2
    cat "$SPOOL/activity-wifi.tsv" >&2
    exit 1
}
grep -qF "$(printf 'station\t1\t-5000\t1700000030\tpre\twlan0\t02:11:22:33:44:55\t25')" \
    "$SPOOL/activity-wifi.tsv" || {
    echo "FAIL: complete Wi-Fi sample after a gap lost its station rows" >&2
    cat "$SPOOL/activity-wifi.tsv" >&2
    exit 1
}

reset_spool
ACTIVITY_TEST_NOW=1400
awk 'BEGIN {
    for (i = 1000; i < 1258; i++) {
        printf "sample\t1\t%d.000\t%d\t1\t1\t0\n", i, 1700000000+i
        printf "station\t1\t%d.000\t%d\twlan0\t02:11:22:33:44:55\t%d\n",
            i, 1700000000+i, i % 100
    }
}' > "$ACTIVITY_WIFI_SOURCE"
activity_snapshot_take
wifi_lines=$(wc -l < "$SPOOL/activity-wifi.tsv")
wifi_first=$(awk -F '\t' '$1=="sample" { print $3; exit }' "$SPOOL/activity-wifi.tsv")
wifi_last=$(awk -F '\t' 'END { print $3 }' "$SPOOL/activity-wifi.tsv")
[ "$wifi_lines:$wifi_first:$wifi_last" = "512:-13000:242000" ] || {
    echo "FAIL: Wi-Fi trim did not retain complete newest sample groups" >&2
    cat "$SPOOL/activity-wifi.tsv" >&2
    exit 1
}
activity_snapshot_take
[ "$(wc -l < "$SPOOL/activity-wifi.tsv")" -eq 512 ] || {
    echo "FAIL: repeated Wi-Fi snapshots reimported trimmed samples" >&2
    exit 1
}
[ "$(cat "$SPOOL/activity-wifi.cursor")" = "1257.000" ] || {
    echo "FAIL: Wi-Fi cursor did not retain the newest source sample" >&2
    exit 1
}
wifi_export_before=$(cat "$SPOOL/activity-wifi.tsv")
activity_snapshot_take
[ "$(cat "$SPOOL/activity-wifi.tsv")" = "$wifi_export_before" ] || {
    echo "FAIL: Wi-Fi export changed when source samples were re-read" >&2
    exit 1
}

reset_spool
state=recovering
state_since_mono=1010.500
ACTIVITY_TEST_NOW=1040
cat > "$ACTIVITY_WIFI_SOURCE" <<'EOF'
sample	1	1010.000	1700000030	1	1	0
station	1	1010.000	1700000030	wlan0	02:11:22:33:44:55	25
EOF
activity_snapshot_take
grep -qF "$(printf 'station\t1\t-5000\t1700000030\tpre\twlan0\t02:11:22:33:44:55\t25')" \
    "$SPOOL/activity-wifi.tsv" || {
    echo "FAIL: sample before fractional recovery time was mislabeled recovering" >&2
    cat "$SPOOL/activity-wifi.tsv" >&2
    exit 1
}

reset_spool
cat > "$ACTIVITY_WIFI_SOURCE" <<'EOF'
sample	1	1010.000	1700000030	1	1	0
station	1	1011.000	1700000030	wlan0	02:11:22:33:44:55	25
EOF
activity_snapshot_take
[ ! -s "$SPOOL/activity-wifi.tsv" ] && [ -f "$SPOOL/activity-wifi.truncated" ] || {
    echo "FAIL: station row unrelated to its sample was imported" >&2
    cat "$SPOOL/activity-wifi.tsv" >&2
    exit 1
}
[ -f "$SPOOL/activity-wifi.gap" ] || {
    echo "FAIL: invalid Wi-Fi source group did not block later change inference" >&2
    exit 1
}

reset_spool
rm -f "$ACTIVITY_WIFI_SOURCE"
activity_wifi_snapshot_take "$ACTIVITY_TEST_NOW"
[ -f "$SPOOL/activity-wifi.missing" ] || {
    echo "FAIL: unavailable Wi-Fi source history was not marked missing" >&2
    exit 1
}

reset_spool
cat > "$ACTIVITY_WIFI_SOURCE" <<'EOF'
sample	1	1010.000	1700000030	1	1	0
station	1	1010.000	1700000030	wlan0	02:11:22:33:44:55	25
EOF
ACTIVITY_WIFI_TEST_FAIL_DEST="$SPOOL/activity-wifi.cursor"
ACTIVITY_WIFI_TEST_FAIL_MARKER="$WORK/wifi-cursor-move-failed"
export ACTIVITY_WIFI_TEST_FAIL_DEST ACTIVITY_WIFI_TEST_FAIL_MARKER
mv() {
    if [ "${2:-}" = "$ACTIVITY_WIFI_TEST_FAIL_DEST" ]; then
        : > "$ACTIVITY_WIFI_TEST_FAIL_MARKER"
        return 1
    fi
    command mv "$@"
}
activity_wifi_snapshot_take "$ACTIVITY_TEST_NOW"
unset -f mv
[ -f "$SPOOL/activity-wifi.missing" ] \
    && [ -f "$ACTIVITY_WIFI_TEST_FAIL_MARKER" ] \
    && [ ! -s "$SPOOL/activity-wifi.tsv" ] \
    && [ ! -e "$SPOOL/activity-wifi.cursor" ] || {
    echo "FAIL: cursor commit failure left partial Wi-Fi evidence or no missing marker" >&2
    cat "$SPOOL/activity-wifi.tsv" "$SPOOL/activity-wifi.cursor" 2>/dev/null >&2 || :
    exit 1
}

sed -n '/^event_start()/,/^}/p' "$WATCH" > "$WORK/event-start.sh"
grep -q 'activity-wifi.cursor' "$WORK/event-start.sh" || {
    echo "FAIL: new event did not clear its Wi-Fi cursor" >&2
    exit 1
}
sed -n '/^event_close()/,/^}/p' "$WATCH" > "$WORK/event-close.sh"
[ "$(grep -c 'activity_snapshot_take' "$WORK/event-close.sh")" -eq 1 ] || {
    echo "FAIL: close-time Wi-Fi import snapshot is missing or duplicated" >&2
    exit 1
}

echo "activity snapshot tests PASSED"

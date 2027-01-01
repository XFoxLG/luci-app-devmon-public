#!/bin/sh
set -eu
ROOT=$(cd "$(dirname "$0")" && pwd)
SCRIPT="$ROOT/../ipk/data/usr/bin/devmon-wan-capture.sh"
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
# MSYS cannot set RLIMIT_FSIZE. Test the portable logic in an isolated copy;
# Linux CI and the on-router smoke exercise the original hard size guard.
case "$(uname -s)" in
    MINGW*|MSYS*|Windows_NT*)
        sed 's/ulimit -f 64 2>\/dev\/null || exit 125/: # Windows fixture has no RLIMIT_FSIZE/' "$SCRIPT" > "$WORK/helper.sh"
        SCRIPT="$WORK/helper.sh"
        ;;
esac
mkdir -p "$WORK/out" "$WORK/watch/spool"
printf 'MemAvailable: 8192 kB\n' > "$WORK/mem"
printf 'watch.generation.capturetest123\n' > "$WORK/watch/watch.generation"
printf 'id=wan-test\n' > "$WORK/watch/spool/event.meta"
cat > "$WORK/runtime" <<'EOF'
#!/bin/sh
[ "${1:-}" = run-timeout ] || exit 64
shift
timeout_ms=$1
shift
case "$timeout_ms" in ''|*[!0-9]*|0) exit 64 ;; esac
exec "$@"
EOF
chmod +x "$WORK/runtime"
export DEVMON_RUNTIME_CMD="$WORK/runtime"
CAPTURE_GENERATION=watch.generation.capturetest123
run_capture() {
    sh "$SCRIPT" "$WORK/out" "$1" "$2" "$3" "$4" "$WORK/watch" \
        "$CAPTURE_GENERATION" wan-test
}
export DEVMON_MEMINFO="$WORK/mem"
export DEVMON_TCPDUMP_CMD="$WORK/no-tcpdump"
run_capture eth1 192.0.2.2 '203.0.113.250' 1
grep -q 'state=unavailable' "$WORK/out/00-wan-capture.txt"
cat > "$WORK/tcpdump" <<'EOF'
#!/bin/sh
printf '%s\n' "$*" > "$DEVMON_CAPTURE_ARGS"
printf '1794030000.100000 IP 192.0.2.2 > 203.0.113.250: ICMP echo request, id 9, seq 1, length 16\n'
printf '1794030000.140000 IP 203.0.113.250 > 192.0.2.2: ICMP echo reply, id 9, seq 1, length 16\n'
printf 'should-not-export-payload\n'
printf '2 packets captured\n0 packets dropped by kernel\n' >&2
EOF
chmod +x "$WORK/tcpdump"
export DEVMON_TCPDUMP_CMD="$WORK/tcpdump" DEVMON_CAPTURE_ARGS="$WORK/args"
run_capture eth1 192.0.2.2 '203.0.113.250 203.0.113.250 bad;evil 2.2.2.2' 1
grep -q 'state=finished' "$WORK/out/00-wan-capture.txt"
grep -q 'ICMP echo request' "$WORK/out/00-wan-capture.txt"
grep -q 'ICMP echo reply' "$WORK/out/00-wan-capture.txt"
grep -q '0 packets dropped by kernel' "$WORK/out/00-wan-capture.txt"
! grep -q 'should-not-export' "$WORK/out/00-wan-capture.txt"
grep -qF -- '--immediate-mode -p -n -l -tt -i eth1 -s 96 -c 96 -B 256' "$WORK/args"
grep -qF 'host 203.0.113.250 or host 2.2.2.2' "$WORK/args"
! grep -q 'evil' "$WORK/args"
run_capture eth1 192.0.2.2 '203.0.113.250 2.2.2.2 3.3.3.3 4.4.4.4 5.5.5.5 6.6.6.6 7.7.7.7' 1
grep -qF 'host 6.6.6.6' "$WORK/args"
! grep -qF 'host 7.7.7.7' "$WORK/args"
rm "$WORK/args"
printf 'MemAvailable: 2048 kB\n' > "$WORK/mem"
run_capture eth1 192.0.2.2 '203.0.113.250' 1
grep -q 'state=memory-pressure' "$WORK/out/00-wan-capture.txt"
[ ! -f "$WORK/args" ]
printf 'MemAvailable: 8192 kB\n' > "$WORK/mem"
run_capture 'eth1;bad' 192.0.2.2 '203.0.113.250' 1
grep -q 'state=invalid-interface' "$WORK/out/00-wan-capture.txt"
cat > "$WORK/tcpdump" <<'EOF'
#!/bin/sh
sleep 1
EOF
started=$(date +%s)
run_capture eth1 192.0.2.2 '203.0.113.250' 1
elapsed=$(( $(date +%s) - started ))
[ "$elapsed" -le 5 ]
[ "$(ls -A "$WORK/out" | wc -l)" -eq 1 ]
echo 'WAN capture tests PASSED'

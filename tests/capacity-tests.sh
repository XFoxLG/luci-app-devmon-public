#!/bin/sh
# Behavior tests for devmon-capacity.sh, the passive hourly capacity ledger
# behind the "bandwidth" card. The failure modes that matter:
#   * peaks must never shrink inside an hour (a shrunken peak understates the
#     upstream network ceiling and later mis-tunes any autorate that trusts it);
#   * the hour boundary must flush exactly once, keeping every sample;
#   * flash discipline: one append per finished hour, and the trim rewrite is
#     atomic and drops malformed rows instead of failing the whole file.
set -u

ROOT="$(cd "$(dirname "$0")" && pwd)"
SCRIPT="$ROOT/../ipk/data/usr/bin/devmon-capacity.sh"
WORK="$(mktemp -d)"
CUR="$WORK/capacity.cur"
TSV="$WORK/capacity.tsv"
failures=0

fail() { echo "FAIL: $1"; failures=$((failures + 1)); }
assert_eq() { # assert_eq <label> <expected> <actual>
    [ "$2" = "$3" ] || fail "$1: expected [$2] got [$3]"
}

run_tick() {
    env DEVMON_CAPACITY_CUR="$CUR" DEVMON_CAPACITY_TSV="$TSV" \
        sh "$SCRIPT" tick "$@"
}
run_status() {
    env DEVMON_CAPACITY_CUR="$CUR" DEVMON_CAPACITY_TSV="$TSV" \
        sh "$SCRIPT" status
}
run_dump() {
    env DEVMON_CAPACITY_CUR="$CUR" DEVMON_CAPACITY_TSV="$TSV" \
        sh "$SCRIPT" dump
}

# ---- first tick: state only, the flash ledger stays untouched ----
run_tick 90000 100 50 || fail "first tick exited non-zero"
assert_eq "first tick state" "90000 100 50 1" "$(cat "$CUR" 2>/dev/null)"
[ -e "$TSV" ] && fail "first tick must not create the flash ledger"

# ---- same hour: peaks keep the maximum, samples accumulate ----
run_tick 90000 80 60
run_tick 90000 120 40
assert_eq "same-hour peaks" "90000 120 60 3" "$(cat "$CUR" 2>/dev/null)"

# ---- hour boundary: previous hour is flushed once, in ledger order ----
run_tick 93600 200 70
assert_eq "hour boundary flush" "90000 120 60 3 passive" "$(cat "$TSV" 2>/dev/null)"
assert_eq "new hour state" "93600 200 70 1" "$(cat "$CUR" 2>/dev/null)"

# ---- junk input: clamped to zero, missing epoch is a silent no-op ----
run_tick 93600 abc -5
assert_eq "junk values clamp to zero" "93600 200 70 2" "$(cat "$CUR" 2>/dev/null)"
run_tick "" 1 1
assert_eq "missing epoch is a no-op" "93600 200 70 2" "$(cat "$CUR" 2>/dev/null)"

# ---- corrupt state file: reset instead of propagating garbage ----
printf 'garbage here\n' > "$CUR"
run_tick 97200 10 20
assert_eq "corrupt state resets" "97200 10 20 1" "$(cat "$CUR" 2>/dev/null)"

# ---- trim: atomic rewrite, window-bounded, malformed rows dropped ----
{
    i=0
    while [ "$i" -lt 355 ]; do
        printf '%s 9 9 9 passive\n' $((1000 + i))
        i=$((i + 1))
    done
    printf 'garbage line here\n'
    i=0
    while [ "$i" -lt 10 ]; do
        printf '%s 5 5 5 passive\n' $((2001600 - 3600 * i))
        i=$((i + 1))
    done
} > "$TSV"
printf '2001600 7 7 7\n' > "$CUR"
# 355 ancient + 1 malformed + 10 recent rows, plus the flush below, pushes the
# ledger past 336+24 rows and must trigger the rewrite.
run_tick 2005200 9 9
[ -e "$TSV.tmp" ] && fail "trim must not leave a temp file behind"
assert_eq "trim row count" "11" "$(wc -l < "$TSV" 2>/dev/null | tr -d ' ')"
grep -q 'garbage' "$TSV" 2>/dev/null && fail "trim must drop malformed rows"
grep -q '^1000 ' "$TSV" 2>/dev/null && fail "trim must drop rows outside the window"
grep -q '^2001600 7 7 7 passive$' "$TSV" 2>/dev/null \
    || fail "the flushed hour must survive the trim"

# ---- append path: no rewrite while the ledger fits the window ----
run_tick 2008800 3 3
assert_eq "append keeps history" "12" "$(wc -l < "$TSV" 2>/dev/null | tr -d ' ')"
assert_eq "ledger stays in order" "2005200 9 9 1 passive" "$(run_dump | tail -n 1)"

# ---- status: machine-readable one-liner ----
snapshot="$(run_status)"
case "$snapshot" in
    cur=2008800\ 3\ 3\ 1\ rows=12\ bytes=*) ;;
    *) fail "status output unexpected: [$snapshot]" ;;
esac

# ---- nested directories are created on demand ----
CUR2="$WORK/nested/dir/capacity.cur"
TSV2="$WORK/nested/tsv/capacity.tsv"
env DEVMON_CAPACITY_CUR="$CUR2" DEVMON_CAPACITY_TSV="$TSV2" \
    sh "$SCRIPT" tick 100000 5 5
[ -f "$CUR2" ] || fail "nested state directory must be created"
env DEVMON_CAPACITY_CUR="$CUR2" DEVMON_CAPACITY_TSV="$TSV2" \
    sh "$SCRIPT" tick 103600 6 6
[ -f "$TSV2" ] || fail "nested ledger directory must be created on flush"

if [ "$failures" -eq 0 ]; then
    echo "capacity tests PASSED"
    exit 0
fi
echo "capacity tests FAILED: $failures failure(s)"
exit 1

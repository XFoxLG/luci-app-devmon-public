#!/bin/sh
# Behavior tests for devmon-autorate.sh, the adaptive shaper-rate decision.
#
# The decision function is pure (inputs in, one line out) and the only state it
# keeps is a tmpfs file, so every branch can be pinned here. What matters:
#   * the first RTT reading becomes the baseline and moves nothing — a baseline
#     learned while the link is already congested would make every later
#     comparison optimistic;
#   * while the link is late under load the rate must come DOWN, including the
#     case where the upstream network ceiling sits under our rate (there our own queue
#     never engages and only the latency shows the problem);
#   * one stray slow ping must not shrink the ceiling, but two in a row must;
#   * idle time only trains the baseline and never moves the rate;
#   * the rate never leaves [min,max] and never oscillates inside the
#     refractory window — a rate change is a kernel write, and the whole engine
#     is built around "steady state writes nothing".
set -u

ROOT="$(cd "$(dirname "$0")" && pwd)"
SCRIPT="$ROOT/../ipk/data/usr/bin/devmon-autorate.sh"
WORK="$(mktemp -d)"
STATE="$WORK/autorate.state"
failures=0

fail() { echo "FAIL: $1"; failures=$((failures + 1)); }
assert_eq() { # assert_eq <label> <expected> <actual>
    [ "$2" = "$3" ] || fail "$1: expected [$2] got [$3]"
}

decide() { # decide <epoch> <cur> <min> <max> <load> <rtt> <thresh> <refractory>
    env DEVMON_AUTORATE_STATE="$STATE" sh "$SCRIPT" decide "$@"
}
rate_of() { printf '%s' "$1" | awk '{print $1}'; }
action_of() { printf '%s' "$1" | awk '{print $2}'; }

# ---- first reading adopts the baseline and moves nothing -------------------
out=$(decide 1000 65000 20000 100000 0 35 15 30)
assert_eq "first reading keeps the rate" "65000" "$(rate_of "$out")"
assert_eq "first reading is reported as init" "init" "$(action_of "$out")"
# Adopting a baseline also stamps the change clock, so the next cycle cannot
# raise on a window that predates the baseline.
assert_eq "baseline stored" "v4 1000 0 35" \
    "$(awk '$1 == "v4" {print}' "$STATE")"

# ---- a second reading in the same second: the refractory window holds ------
out=$(decide 1000 65000 20000 100000 95 35 15 30)
assert_eq "refractory blocks the second raise" "hold" "$(action_of "$out")"
assert_eq "refractory leaves the rate" "65000" "$(rate_of "$out")"

# ---- saturated and quiet past the refractory: one 5% step up --------------
out=$(decide 1060 65000 20000 100000 95 35 15 30)
assert_eq "saturated quiet link raises" "raise" "$(action_of "$out")"
assert_eq "raise is one 5% step" "68250" "$(rate_of "$out")"

# ---- the raise is remembered as the last change epoch ---------------------
assert_eq "change epoch recorded" "v4 1060 0 35" \
    "$(awk '$1 == "v4" {print}' "$STATE")"

# ---- late under load once: recorded, not acted on -------------------------
out=$(decide 1120 68250 20000 100000 95 80 15 30)
assert_eq "one late reading holds" "hold" "$(action_of "$out")"
assert_eq "one strike recorded" "v4 1060 1 35" \
    "$(awk '$1 == "v4" {print}' "$STATE")"

# ---- late under load twice in a row: 15% off -----------------------------
out=$(decide 1180 68250 20000 100000 95 80 15 30)
assert_eq "two late readings lower" "lower" "$(action_of "$out")"
assert_eq "lower is one 15% step" "58012" "$(rate_of "$out")"

# ---- the upstream network-capped case: mid load, late. Must still lower ------------
# "upstream network allows 60 Mbit while we shape at 100" reads as a ~60% load: below the
# 80% high band, above the 30% idle band. Requiring 80% here would never notice
# the ceiling clamping us and the rate would stay wrong all day.
decide 2000 100000 20000 200000 60 90 15 30 > /dev/null
out=$(decide 2060 100000 20000 200000 60 90 15 30)
assert_eq "upstream network-capped mid load lowers" "lower" "$(action_of "$out")"

# ---- idle: quiet samples train the baseline; a high idle sample does not --
decide 3000 60000 20000 200000 5 30 15 30 > /dev/null
before=$(cat "$STATE")
out=$(decide 3060 60000 20000 200000 5 60 15 30)
assert_eq "idle never moves the rate" "hold" "$(action_of "$out")"
assert_eq "idle keeps the rate" "60000" "$(rate_of "$out")"
after=$(cat "$STATE")
[ "$before" = "$after" ] \
    || fail "a high idle RTT must not be learned into the baseline"

# A normal idle sample may still train the baseline slowly, but it must not jump
# to the sample or move the shaper.
out=$(decide 3120 60000 20000 200000 5 34 15 30)
assert_eq "normal idle sample holds" "hold" "$(action_of "$out")"
base=$(awk '$1 == "v4" {print $4}' "$STATE")
[ "$base" -gt 0 ] && [ "$base" -lt 35 ] \
    || fail "normal idle baseline did not follow gradually, got $base"

# ---- no latency signal: no opinion, and no state write -------------------
: > "$STATE"
out=$(decide 4000 60000 20000 200000 95 0 15 30)
assert_eq "missing RTT holds" "hold" "$(action_of "$out")"
assert_eq "missing RTT keeps the rate" "60000" "$(rate_of "$out")"
[ -s "$STATE" ] && fail "missing RTT must not write state"

# ---- clamps -------------------------------------------------------------
: > "$STATE"
decide 5000 30000 20000 30000 95 30 15 30 > /dev/null
out=$(decide 5060 30000 20000 30000 95 30 15 30)
assert_eq "raise stops at max" "30000" "$(rate_of "$out")"
assert_eq "raise at max is a hold" "hold" "$(action_of "$out")"

: > "$STATE"
decide 6000 21000 20000 30000 5 30 15 30 > /dev/null
decide 6060 21000 20000 30000 95 90 15 30 > /dev/null
out=$(decide 6120 21000 20000 30000 95 90 15 30)
assert_eq "lower stops at min" "20000" "$(rate_of "$out")"

: > "$STATE"
decide 7000 20000 20000 30000 5 30 15 30 > /dev/null
decide 7060 20000 20000 30000 95 90 15 30 > /dev/null
out=$(decide 7120 20000 20000 30000 95 90 15 30)
assert_eq "already at min stays a hold" "hold" "$(action_of "$out")"
assert_eq "min is not undershot" "20000" "$(rate_of "$out")"

# ---- shaper disabled: the decision must not invent a rate ---------------
out=$(decide 8000 0 20000 100000 95 30 15 30)
assert_eq "zero rate stays zero" "0" "$(rate_of "$out")"
assert_eq "zero rate is a hold" "hold" "$(action_of "$out")"

# ---- per-target baselines: no congestion-trained baseline ----------------
: > "$STATE"
detail="203.0.113.250:0:30,2.2.2.2:0:40,3.3.3.3:0:50"
out=$(decide 8500 65000 20000 100000 95 40 15 30 "$detail")
assert_eq "loaded first sample moves nothing" "65000" "$(rate_of "$out")"
assert_eq "loaded first sample is a hold" "hold" "$(action_of "$out")"
grep -q '^t' "$STATE" && fail "high-load samples must not become baselines"

out=$(decide 8560 65000 20000 100000 2 30 15 30 "$detail")
assert_eq "quiet first samples initialize per-target baselines" "init" "$(action_of "$out")"
assert_eq "three target baselines stored" "3" "$(awk '$1 == "t" {n++} END {print n+0}' "$STATE")"

# Two legitimate observations can share one wall-clock second. A common
# monotonic observation id keeps both strikes, while replaying one id must not
# count the same congestion sample twice.
: > "$STATE"
detail="203.0.113.250:0:30,2.2.2.2:0:40"
decide 9000 65000 20000 100000 2 30 15 30 "$detail" 900000 > /dev/null
out=$(decide 9000 65000 20000 100000 95 90 15 30 \
    "203.0.113.250:0:90,2.2.2.2:0:90" 900001)
assert_eq "first sub-second observation holds" "hold" "$(action_of "$out")"
out=$(decide 9000 65000 20000 100000 95 90 15 30 \
    "203.0.113.250:0:90,2.2.2.2:0:90" 900001)
assert_eq "duplicate observation holds" "hold" "$(action_of "$out")"
assert_eq "duplicate observation did not add another strike" "1" \
    "$(awk '$1 == "t" && $2 == "203.0.113.250" {print $4}' "$STATE")"
out=$(decide 9000 65000 20000 100000 95 90 15 30 \
    "203.0.113.250:0:90,2.2.2.2:0:90" 900002)
assert_eq "second distinct sub-second observation lowers" "lower" "$(action_of "$out")"

# A single distant target is not enough to shrink the whole uplink. The other
# two targets preserve their own baselines and stay timely.
: > "$STATE"
decide 8500 65000 20000 100000 0 40 15 30 \
    "203.0.113.250:0:30,2.2.2.2:0:40,3.3.3.3:0:50" > /dev/null
out=$(decide 8620 65000 20000 100000 95 53 15 30 \
    "203.0.113.250:0:80,2.2.2.2:0:40,3.3.3.3:0:50")
out=$(decide 8680 65000 20000 100000 95 53 15 30 \
    "203.0.113.250:0:80,2.2.2.2:0:40,3.3.3.3:0:50")
assert_eq "one minority-late target does not lower" "hold" "$(action_of "$out")"
assert_eq "minority-late target keeps its own strikes" "2" \
    "$(awk '$1 == "t" && $2 == "203.0.113.250" {print $4}' "$STATE")"

# Two of three independently late targets are a majority. Two consecutive
# rounds suffice; the controller does not have to wait for a second global vote.
: > "$STATE"
detail="203.0.113.250:0:30,2.2.2.2:0:40,3.3.3.3:0:50"
decide 8700 65000 20000 100000 2 30 15 30 "$detail" > /dev/null
out=$(decide 8760 65000 20000 100000 95 80 15 30 \
    "203.0.113.250:0:80,2.2.2.2:0:90,3.3.3.3:0:50")
assert_eq "first majority-late round holds" "hold" "$(action_of "$out")"
out=$(decide 8820 65000 20000 100000 95 80 15 30 \
    "203.0.113.250:0:80,2.2.2.2:0:90,3.3.3.3:0:50")
assert_eq "second majority-late round lowers" "lower" "$(action_of "$out")"
assert_eq "per-target lower step" "55250" "$(rate_of "$out")"

# Failed probes are ignored. A target returning after a long gap starts with a
# clean strike counter instead of inheriting congestion failure from before.
out=$(decide 8880 55250 20000 100000 95 60 15 30 \
    "203.0.113.250:0:80,2.2.2.2:1:-,3.3.3.3:0:50")
out=$(decide 8920 55250 20000 100000 95 60 15 30 \
    "203.0.113.250:0:80,2.2.2.2:1:-,3.3.3.3:0:50")
assert_eq "failed targets do not vote" "hold" "$(action_of "$out")"
out=$(decide 9100 55250 20000 100000 95 60 15 30 \
    "203.0.113.250:0:80,2.2.2.2:0:40,3.3.3.3:0:50")
assert_eq "reconnected target starts with a clean strike" "hold" "$(action_of "$out")"

# ---- output contract: exactly one line, two numeric-ish fields ---------
out=$(decide 9000 65000 20000 100000 0 33 15 30)
lines=$(printf '%s\n' "$out" | wc -l | tr -d ' ')
assert_eq "decide prints one line" "1" "$lines"
assert_eq "decide prints two fields" "2" "$(printf '%s' "$out" | awk '{print NF}')"
assert_eq "decide first field is numeric" "1" \
    "$(printf '%s' "$out" | awk '{print ($1 ~ /^[0-9]+$/) ? 1 : 0}')"
assert_eq "decide second field is a known action" "1" \
    "$(printf '%s' "$out" | awk '{
        print ($2 == "init" || $2 == "hold" || $2 == "raise" || $2 == "lower") ? 1 : 0
    }')"

# ---- steady state under a stable quiet load: no churn -------------------
: > "$STATE"
decide 10000 65000 20000 100000 50 35 15 30 > /dev/null
changes=0
t=10060
while [ "$t" -le 10660 ]; do
    out=$(decide "$t" 65000 20000 100000 50 35 15 30)
    [ "$(action_of "$out")" = "hold" ] || changes=$((changes + 1))
    t=$((t + 60))
done
assert_eq "mid load below the high band never churns" "0" "$changes"

# ---- status reports the memory it kept ----------------------------------
status=$(env DEVMON_AUTORATE_STATE="$STATE" sh "$SCRIPT" status)
case "$status" in
    last_change=*baseline_rtt=*strikes=*) ;;
    *) fail "status output unexpected: [$status]" ;;
esac

# Detailed decisions use real monotonic centiseconds independently of epoch.
healthy="203.0.113.250:0:30,2.2.2.2:0:40,3.3.3.3:0:50"
late="203.0.113.250:0:130,2.2.2.2:0:140,3.3.3.3:0:150"
absent="203.0.113.250:1:-,2.2.2.2:1:-,3.3.3.3:1:-"
sample() { decide "$1" "$2" 20000 150000 "$3" 40 15 10 "$4" "$5"; }
reset_detail() { : > "$STATE"; sample 1000 "${1:-150000}" 0 "$healthy" 10000 > /dev/null; }

reset_detail
survivor="203.0.113.250:0:130,2.2.2.2:1:-,3.3.3.3:1:-"
sample 1001 150000 95 "$survivor" 10100 > /dev/null
assert_eq "one survivor cannot lower" "150000 hold" "$(sample 1002 150000 95 "$survivor" 10200)"
assert_eq "one survivor cannot raise" "140000 hold" "$(sample 1003 140000 95 '203.0.113.250:0:30,2.2.2.2:1:-,3.3.3.3:1:-' 10300)"
reset_detail
sample 1001 150000 95 '203.0.113.250:0:130,203.0.113.250:0:130,2.2.2.2:1:-' 10100 > /dev/null
assert_eq "duplicate destination cannot form quorum" "150000 hold" "$(sample 1002 150000 95 '203.0.113.250:0:130,203.0.113.250:0:130,2.2.2.2:1:-' 10200)"
reset_detail
sample 1001 150000 95 '203.0.113.250:0:130,2.2.2.2:0:40,3.3.3.3:0:50' 10100 > /dev/null
assert_eq "each majority member needs consecutive strikes" "150000 hold" "$(sample 1002 150000 95 '203.0.113.250:0:130,2.2.2.2:0:140,3.3.3.3:0:50' 10200)"
assert_eq "consecutive majority lowers" "127500 lower" "$(sample 1003 150000 95 '203.0.113.250:0:130,2.2.2.2:0:140,3.3.3.3:0:50' 10300)"

reset_detail
sample 1001 150000 95 "$late" 10100 > /dev/null
sample 1002 150000 95 "$absent" 10200 > /dev/null
assert_eq "all failed clears old strikes" "150000 hold" "$(sample 1003 150000 95 "$late" 10300)"
assert_eq "returning majority needs another sample" "127500 lower" "$(sample 1004 150000 95 "$late" 10400)"

reset_detail
sample 1001 150000 3 "$late" 10100 > /dev/null
assert_eq "short real download holds" "150000 hold" "$(sample 1002 150000 3 "$late" 10299)"
assert_eq "two seconds is first low-flow strike" "150000 hold" "$(sample 1003 150000 3 "$late" 10300)"
assert_eq "sustained 4.5M under 150M can lower" "127500 lower" "$(sample 1003 150000 3 "$late" 10350)"

# Actual WAN kbit survives integer-percent rounding at a large ceiling.
reset_detail 145000
precise_sample() { decide 1000 145000 20000 150000 1 140 15 10 "$1" "$2" "$3"; }
precise_sample "$late" 10100 2100 > /dev/null
assert_eq "2.1M short flow holds" "145000 hold" "$(precise_sample "$late" 10299 2100)"
assert_eq "2.1M starts voting after two seconds" "145000 hold" "$(precise_sample "$late" 10300 2100)"
assert_eq "2.1M consecutive majority lowers" "123250 lower" "$(precise_sample "$late" 10350 2100)"
reset_detail 145000
precise_sample "$late" 10100 1999 > /dev/null
assert_eq "below 2M never starts a flow window" "145000 hold" "$(precise_sample "$late" 10400 1999)"
[ -z "$(awk '$1 == "f" {print}' "$STATE")" ] || fail "background traffic stored a flow window"
reset_detail 145000
precise_sample '203.0.113.250:0:130,2.2.2.2:0:40,3.3.3.3:0:50' 10100 2100 > /dev/null
precise_sample '203.0.113.250:0:130,2.2.2.2:0:40,3.3.3.3:0:50' 10300 2100 > /dev/null
assert_eq "2.1M still needs a majority" "145000 hold" "$(precise_sample '203.0.113.250:0:130,2.2.2.2:0:40,3.3.3.3:0:50' 10350 2100)"
reset_detail
sample 1001 150000 95 "$late" 10100 > /dev/null
decide 1002 150000 20000 150000 0 0 15 10 - 10200 0 > /dev/null
assert_eq "missing helper detail interrupts all votes" "150000 hold" "$(sample 1013 150000 95 "$late" 11300)"
assert_eq "fresh majority after interruption can lower" "127500 lower" "$(sample 1014 150000 95 "$late" 11400)"
reset_detail
sample 1001 150000 3 "$late" 10100 > /dev/null
sample 1003 150000 3 "$late" 10300 > /dev/null
sample 1004 150000 0 "$late" 10400 > /dev/null
assert_eq "flow interruption resets duration" "150000 hold" "$(sample 1005 150000 3 "$late" 10500)"
assert_eq "restarted short flow cannot lower" "150000 hold" "$(sample 1006 150000 3 "$late" 10600)"
reset_detail
sample 1001 150000 0 "$late" 10100 > /dev/null
assert_eq "zero load never lowers" "150000 hold" "$(sample 1010 150000 0 "$late" 11000)"
sample 1011 150000 1 "$late" 11100 > /dev/null
assert_eq "small background never lowers" "150000 hold" "$(sample 1015 150000 1 "$late" 11500)"
assert_eq "high idle does not train baseline" "30" "$(awk '$1=="t" && $2=="203.0.113.250" {print $3}' "$STATE")"
: > "$STATE"
sample 1000 150000 3 "$late" 10000 > /dev/null
assert_eq "capacity-limited cold start does not train" "0" "$(awk '$1=="t" {n++} END {print n+0}' "$STATE")"
: > "$STATE"
assert_eq "valid long-distance idle path initializes" "150000 init" "$(sample 1000 150000 0 '203.0.113.250:0:100,2.2.2.2:0:120' 10000)"

reset_detail 20000
assert_eq "initial raise waits two seconds" "20000 hold" "$(sample 9999999 20000 95 "$healthy" 10199)"
assert_eq "wall clock backward does not stall raise" "21000 raise" "$(sample 1 20000 95 "$healthy" 10200)"
assert_eq "raise cadence remains two seconds" "21000 hold" "$(sample 9999999 21000 95 "$healthy" 10399)"
assert_eq "wall clock forward cannot accelerate raise" "22050 raise" "$(sample 2 21000 95 "$healthy" 10400)"
reset_detail 147791
assert_eq "last small step reaches max" "150000 raise" "$(sample 1002 147791 95 "$healthy" 10200)"

reset_detail 20000
current=20000; obs=10200; raises=0
while [ "$obs" -le 20000 ] && [ "$current" -lt 150000 ]; do
    out=$(sample 1 "$current" 95 "$healthy" "$obs")
    current=$(rate_of "$out")
    [ "$(action_of "$out")" != raise ] || raises=$((raises + 1))
    obs=$((obs + 200))
done
assert_eq "healthy recovery reaches 150M inside 100 seconds" "150000" "$current"
assert_eq "20M to 150M takes 42 steps" "42" "$raises"

reset_detail
sample 1001 150000 95 "$late" 10100 > /dev/null
assert_eq "first decrease" "127500 lower" "$(sample 1001 150000 95 "$late" 10150)"
sample 1002 127500 95 "$late" 10200 > /dev/null
assert_eq "decreases no faster than once per second" "127500 hold" "$(sample 1002 127500 95 "$late" 10249)"
assert_eq "next decrease after one second" "108375 lower" "$(sample 1002 127500 95 "$late" 10250)"
assert_eq "post-decrease recovery wait" "108375 hold" "$(sample 999999 108375 95 "$healthy" 11249)"
assert_eq "recovery starts exactly after wait" "113793 raise" "$(sample 1 108375 95 "$healthy" 11250)"

printf 'v3 1999999999 1 40\no 9900\nt 203.0.113.250 30 8 9900\nt 2.2.2.2 40 8 9900\nt 3.3.3.3 50 8 9900\n' > "$STATE"
assert_eq "v3 migration discards strikes" "150000 hold" "$(sample 1000 150000 95 "$late" 10000)"
assert_eq "v3 baselines survive" "30" "$(awk '$1=="t" && $2=="203.0.113.250" {print $3}' "$STATE")"
assert_eq "state upgrades to v4" "v4" "$(awk 'NR==1 {print $1}' "$STATE")"
assert_eq "migration follow-up majority can lower" "127500 lower" "$(sample 1001 150000 95 "$late" 10100)"

# A failed atomic replacement must not return a usable new-rate decision.
rm -f "$STATE"
mkdir "$STATE"
out=$(sample 1000 150000 0 "$healthy" 10000 2>/dev/null); rc=$?
[ "$rc" -ne 0 ] || fail "unwritable state returned success"
[ -z "$out" ] || fail "unwritable state returned a decision"
rmdir "$STATE"

if [ "$failures" -eq 0 ]; then
    echo "autorate tests PASSED"
    exit 0
fi
echo "autorate tests FAILED: $failures failure(s)"
exit 1

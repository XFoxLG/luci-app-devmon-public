#!/bin/sh
# devmon-autorate.sh: the adaptive shaper-rate decision for the upstream network uplink.
#
# Why this exists: available link capacity can vary over time. A static HTB rate
# may sit above the bottleneck and provide little latency control, or below it
# and waste available bandwidth. The controller adjusts only the owned HTB
# class, keeping the qdisc and its other kernel objects in place.
#
# The decision loop follows sqm-autorate / cake-autorate, translated to BusyBox
# ash and to this engine's HTB class:
#   * while the link is busy and latency is still at baseline, raise the rate in
#     small steps toward max;
#   * when latency sits above baseline while the link is busy, back off hard;
#   * while the link is idle, keep a slow EWMA of the baseline latency and do
#     not move the rate at all;
#   * never leave [min,max], and keep a refractory window so a raise cannot
#     oscillate.
#
# This file NEVER touches the kernel. It decides a number and prints it; the
# unified engine (devmon-net.sh) is the only writer. That split is deliberate:
# the decision function can then be exercised offline against fixtures, and a
# wrong decision cannot by itself install a queue.
#
# State (tmpfs, cheap to write, lost on reboot by design):
#   /tmp/devmon/net/autorate.state
#     v4 <last_legacy_change_epoch> <global_strikes> <aggregate_baseline>
#     o  <last_per_target_observation_id>
#     t  <target> <baseline> <late_strikes> <last_seen_observation_id>
#     r  <baseline_start_obs> <last_lower_obs> <last_raise_obs>
#     f  <low_flow_start_obs>
# Detailed decisions use the monotonic observation id for all control timing.
# One centisecond is one observation unit: a raise waits 200 observations, a
# lower waits 100, and the configured recovery wait is seconds * 100. Legacy
# aggregate decisions keep using the caller's epoch so their existing timing
# contract is unchanged. A v2/v3 file is read once, its valid baselines are
# retained, and its old strikes and wall-clock change time are reset in v4.
# The legacy single-line state is read once and safely replaced by v4.
#
# Usage:
#   devmon-autorate.sh decide <epoch> <cur_kbit> <min_kbit> <max_kbit> \
#       <load_pct> <rtt_ms> <threshold_ms> <refractory_s> \
#       [target_detail] [observation_id] [observed_kbit]
#     prints "<new_kbit> <action>" where action is one of
#     init | hold | raise | lower
#   target_detail is watch status pub.detail: "target:failed:rtt,...".
#   Missing detail keeps the legacy aggregate behaviour for compatibility.
#
# Test overrides: DEVMON_AUTORATE_STATE.

set -u

STATE="${DEVMON_AUTORATE_STATE:-/tmp/devmon/net/autorate.state}"

# Load bands, in percent of the rate currently applied. 80/30 mirrors the
# sqm-autorate default high_load_level (0.8) with a wider idle band, because
# this link is idle most of the day and the baseline must not learn from a
# busy hour.
HIGH_PCT="${DEVMON_AUTORATE_HIGH:-80}"
LOW_PCT="${DEVMON_AUTORATE_LOW:-30}"
STEP_UP_PCT="${DEVMON_AUTORATE_STEP_UP:-5}"
STEP_DOWN_PCT="${DEVMON_AUTORATE_STEP_DOWN:-15}"
# A lower is only taken after this many consecutive loaded-and-late readings, so
# one stray ping cannot shrink the ceiling.
STRIKES="${DEVMON_AUTORATE_STRIKES:-2}"
LOW_FLOW_KBIT=2000
LOW_FLOW_OBS=200
RAISE_OBS=200
LOWER_OBS=100

is_num() {
    case "$1" in
        ''|*[!0-9]*) return 1 ;;
    esac
    return 0
}

cmd_decide() {
    epoch=${1:-}; cur=${2:-}; min=${3:-}; max=${4:-}
    load=${5:-}; rtt=${6:-}; thresh=${7:-}; refractory=${8:-}
    detail=${9:-}
    observation=${10:-}
    observed_kbit=${11:-}

    is_num "$epoch" || epoch=0
    is_num "$cur" || cur=0
    is_num "$min" || min=0
    is_num "$max" || max=0
    is_num "$load" || load=0
    is_num "$rtt" || rtt=0
    is_num "$thresh" || thresh=15
    is_num "$refractory" || refractory=30
    is_num "$observation" && [ "$observation" -gt 0 ] || observation=$((epoch * 100))
    if [ -n "$observed_kbit" ] && ! is_num "$observed_kbit"; then
        printf 'autorate: invalid observed kbit\n' >&2
        return 1
    fi

    if [ "$cur" -le 0 ]; then
        printf '0 hold\n'
        return 0
    fi
    if [ -d "$STATE" ]; then
        printf 'autorate: state path is a directory\n' >&2
        return 1
    fi

    dir=${STATE%/*}
    [ -n "$dir" ] && [ "$dir" != "$STATE" ] && mkdir -p "$dir" 2>/dev/null
    state_tmp="$STATE.tmp.$$"
    rm -f "$state_tmp" 2>/dev/null
    state_input=$STATE
    [ -f "$state_input" ] || state_input=/dev/null

    # The decision and state transition live in one awk process. Using awk for
    # the whole update avoids a fork per target on the MIPS target and guarantees the
    # printed decision and persisted strikes come from the same observation.
    result=$(awk \
        -v epoch="$epoch" -v cur="$cur" -v min_rate="$min" \
        -v max_rate="$max" -v load_pct_value="$load" -v rtt="$rtt" \
        -v threshold="$thresh" -v refractory="$refractory" \
        -v detail="$detail" -v observation="$observation" \
        -v observed_kbit_value="$observed_kbit" \
        -v high_pct="$HIGH_PCT" -v low_pct="$LOW_PCT" \
        -v up_pct="$STEP_UP_PCT" -v down_pct="$STEP_DOWN_PCT" \
        -v need_strikes="$STRIKES" -v state_tmp="$state_tmp" \
        -v low_flow_kbit="$LOW_FLOW_KBIT" -v low_flow_obs="$LOW_FLOW_OBS" \
        -v raise_obs="$RAISE_OBS" -v lower_obs="$LOWER_OBS" '
        function clamp_rate(v) {
            if (v < min_rate) v = min_rate
            if (v > max_rate) v = max_rate
            return v
        }
        function print_target(out, t,    i, j, n, names) {
            n = 0
            for (t in target_base) names[++n] = t
            for (i = 2; i <= n; i++) {
                value = names[i]
                for (j = i - 1; j >= 1 && names[j] > value; j--)
                    names[j + 1] = names[j]
                names[j + 1] = value
            }
            for (i = 1; i <= n; i++) {
                t = names[i]
                if (target_base[t] <= 0) continue
                printf "t\t%s\t%d\t%d\t%.0f\n", t, target_base[t],
                    target_strikes[t], target_last[t] > out
            }
        }
        BEGIN {
            last_epoch = 0
            global_strikes = 0
            aggregate_base = 0
            previous_observation = 0
        }
        $1 == "v2" || $1 == "v3" || $1 == "v4" {
            state_version = substr($1, 2) + 0
            last_epoch = $2 + 0
            global_strikes = $3 + 0
            aggregate_base = $4 + 0
            next
        }
        $1 == "o" && state_version >= 3 {
            previous_observation = $2 + 0
            next
        }
        $1 == "t" && state_version >= 3 && NF >= 5 {
            target_base[$2] = $3 + 0
            target_strikes[$2] = $4 + 0
            target_last[$2] = $5 + 0
            next
        }
        $1 == "r" && state_version >= 4 && NF >= 4 {
            baseline_start = $2 + 0
            last_lower_obs = $3 + 0
            last_raise_obs = $4 + 0
            next
        }
        $1 == "f" && state_version >= 4 && NF >= 2 {
            low_flow_start = $2 + 0
            next
        }
        NF >= 3 && $1 ~ /^[0-9]+$/ && $2 ~ /^[0-9]+$/ && $3 ~ /^[0-9]+$/ {
            last_epoch = $1 + 0
            aggregate_base = $2 + 0
            global_strikes = $3 + 0
        }
        END {
            action = "hold"
            next_rate = cur
            write_state = 0
            initialized = 0

            # Published v3 baselines are still usable evidence, but their
            # wall-clock timing and strikes describe a different control rule.
            # Reset both before any v4 action while keeping the monotonic
            # observation cursor for replay protection.
            if (detail != "" && state_version < 4) {
                for (t in target_strikes) target_strikes[t] = 0
                last_epoch = 0
                global_strikes = 0
                baseline_start = 0
                last_lower_obs = 0
                last_raise_obs = 0
                low_flow_start = 0
            }

            # An explicit observation id lets a caller submit the same sample
            # only once. Calls that omit it retain the historical epoch fallback
            # and therefore remain compatible with the older single-caller API.
            if (observation == previous_observation) {
                printf "%d hold\n", cur
                exit
            }

            if (detail != "") {
                n = split(detail, entries, ",")
                configured_n = 0
                for (i = 1; i <= n; i++) {
                    entry = entries[i]
                    if (!match(entry, /:[^:]+:[^:]+$/)) continue
                    target = substr(entry, 1, RSTART - 1)
                    if (target == "" || target in configured_target) continue
                    configured_target[target] = 1
                    configured_n++
                }

                # Persist failed observations too: they break consecutive
                # evidence, even when every destination is unavailable.
                write_state = 1
                observed_kbit = observed_kbit_value != "" ?
                    observed_kbit_value + 0 : int(cur * load_pct_value / 100)
                if (observed_kbit >= low_flow_kbit) {
                    if (low_flow_start <= 0) low_flow_start = observation
                } else low_flow_start = 0
                sustained_low_flow = low_flow_start > 0 &&
                    observation - low_flow_start >= low_flow_obs

                valid_responding = 0
                known_responding = 0
                late_known = 0
                ready_known = 0
                for (i = 1; i <= n; i++) {
                    entry = entries[i]
                    if (!match(entry, /:[^:]+:[^:]+$/)) continue
                    target = substr(entry, 1, RSTART - 1)
                    suffix = substr(entry, RSTART + 1)
                    split(suffix, sample, ":")
                    failed = sample[1] + 0
                    sample_rtt = sample[2] + 0
                    if (target == "" || target in processed_target) continue
                    processed_target[target] = 1
                    if (failed != 0 || sample_rtt <= 0) {
                        # A failure is an explicit absence. Clearing its strike
                        # prevents a stale congestion vote from surviving the
                        # outage; a rejoining target starts with a clean vote.
                        target_strikes[target] = 0
                        continue
                    }

                    valid_responding++
                    # Age alone is not disappearance: healthy samples may be
                    # 60 seconds apart. A target was absent or failed in a
                    # previous observation only when that observation is newer
                    # than the last successful sample for this target.
                    if (target_last[target] > 0 && previous_observation > target_last[target]) {
                        target_strikes[target] = 0
                    }
                    target_last[target] = observation
                    present[target] = 1
                    write_state = 1
                    if (target_base[target] <= 0) {
                        if (load_pct_value <= low_pct \
                            && observed_kbit < low_flow_kbit) {
                            target_base[target] = int(sample_rtt + 0.5)
                            target_strikes[target] = 0
                            initialized = 1
                            if (baseline_start <= 0) baseline_start = observation
                        }
                        continue
                    }

                    known_responding++
                    limit = target_base[target] + threshold
                    if (load_pct_value < low_pct && observed_kbit < low_flow_kbit) {
                        # A high idle RTT is not a quiet-path baseline sample:
                        # it is the blind spot that previously learned congestion
                        # into the baseline and then disabled backoff.
                        if (sample_rtt <= limit) {
                            target_base[target] = int((target_base[target] * 7 + sample_rtt * 3) / 10)
                        } else if (sample_rtt < target_base[target]) {
                            target_base[target] = int((target_base[target] * 3 + sample_rtt) / 4)
                        }
                        target_strikes[target] = 0
                    } else if (load_pct_value < low_pct) {
                        # A sustained real download under the idle band can
                        # still be capacity congestion. It is inferred only
                        # after the absolute flow has existed for two seconds;
                        # a short burst or background traffic must neither
                        # strike nor replace a healthy idle baseline.
                        if (sample_rtt > limit && sustained_low_flow) {
                            target_strikes[target]++
                            late_known++
                            if (target_strikes[target] >= need_strikes)
                                ready_known++
                        } else {
                            target_strikes[target] = 0
                            if (!sustained_low_flow \
                                && sample_rtt < target_base[target])
                                target_base[target] = int((target_base[target] * 3 + sample_rtt) / 4)
                        }
                    } else if (sample_rtt > limit) {
                        target_strikes[target]++
                        late_known++
                        if (target_strikes[target] >= need_strikes) ready_known++
                    } else {
                        target_strikes[target] = 0
                        if (load_pct_value < high_pct && sample_rtt < target_base[target]) {
                            target_base[target] = int((target_base[target] * 3 + sample_rtt) / 4)
                        }
                    }
                }

                # Missing destinations break their own consecutive evidence.
                for (t in target_base)
                    if (!(t in present)) target_strikes[t] = 0
                if (valid_responding == 0) low_flow_start = 0

                if (baseline_start <= 0 && known_responding >= 2)
                    baseline_start = observation

                if (initialized) {
                    last_epoch = epoch
                    action = "init"
                }
                if (valid_responding == 0 || known_responding == 0) {
                    # Initial high-load samples intentionally do not become a
                    # baseline. Wait for a quieter observation rather than
                    # declaring the congestion itself healthy.
                } else if (known_responding < 2 \
                    || known_responding * 2 <= configured_n) {
                    # One survivor cannot vote for the shared ceiling, and a
                    # minority of responders cannot speak for every configured
                    # destination. Honest hold is safer than a guessed action.
                } else if (load_pct_value < low_pct) {
                    if (observed_kbit >= low_flow_kbit \
                        && low_flow_start > 0 \
                        && observation - low_flow_start >= low_flow_obs \
                        && late_known >= 2 \
                        && late_known * 2 > configured_n \
                        && ready_known * 2 > configured_n) {
                        if (observation - last_lower_obs >= lower_obs) {
                            next_rate = clamp_rate(int(cur * (100 - down_pct) / 100))
                            if (next_rate < cur) {
                                action = "lower"
                                last_epoch = epoch
                                last_lower_obs = observation
                                last_raise_obs = 0
                                for (t in target_strikes) target_strikes[t] = 0
                            }
                        }
                    }
                } else if (late_known >= 2 \
                    && late_known * 2 > configured_n \
                    && ready_known * 2 > configured_n) {
                    if (observation - last_lower_obs >= lower_obs) {
                        next_rate = clamp_rate(int(cur * (100 - down_pct) / 100))
                        if (next_rate < cur) {
                            action = "lower"
                            last_epoch = epoch
                            last_lower_obs = observation
                            last_raise_obs = 0
                            for (t in target_strikes) target_strikes[t] = 0
                        }
                    }
                } else if (late_known > 0) {
                    # A minority destination may be congested on its own path.
                    # Keep its strikes for a later majority, but never raise the
                    # shared ceiling while any target is reporting delay.
                } else if (load_pct_value >= high_pct) {
                    recovery = refractory * 100
                    elapsed_lower = observation - last_lower_obs
                    elapsed_raise = observation - last_raise_obs
                    elapsed_base = observation - baseline_start
                    if (last_lower_obs > 0 && elapsed_lower < recovery) {
                        # This setting is now explicitly the wait after a
                        # decrease, not a general raise cooldown.
                    } else if (elapsed_base >= raise_obs \
                        && elapsed_raise >= raise_obs) {
                        candidate = clamp_rate(int(cur * (100 + up_pct) / 100))
                        if (candidate > cur) {
                            next_rate = candidate
                            action = "raise"
                            last_epoch = epoch
                            last_raise_obs = observation
                            last_lower_obs = 0
                        }
                    }
                } else {
                    global_strikes = 0
                }
            } else if (rtt > 0) {
                # Compatibility path for callers that still provide one aggregate
                # RTT. It gets the same low-load blind-spot correction.
                write_state = 1
                if (aggregate_base <= 0) {
                    if (load_pct_value <= low_pct) {
                        aggregate_base = rtt
                        last_epoch = epoch
                        action = "init"
                    }
                } else if (load_pct_value < low_pct) {
                    if (rtt <= aggregate_base + threshold) {
                        aggregate_base = int((aggregate_base * 7 + rtt * 3) / 10)
                    }
                    global_strikes = 0
                } else if (rtt > aggregate_base + threshold) {
                    global_strikes++
                    if (global_strikes >= need_strikes) {
                        next_rate = clamp_rate(int(cur * (100 - down_pct) / 100))
                        if (next_rate < cur) action = "lower"
                        global_strikes = 0
                        last_epoch = epoch
                    }
                } else if (load_pct_value >= high_pct) {
                    global_strikes = 0
                    if (epoch - last_epoch >= refractory) {
                        candidate = clamp_rate(int(cur * (100 + up_pct) / 100))
                        if (candidate - cur >= int(cur / 33)) {
                            next_rate = candidate
                            action = "raise"
                            last_epoch = epoch
                        }
                    }
                } else {
                    global_strikes = 0
                }
            }

            if (write_state) {
                printf "v4 %.0f %d %d\n", last_epoch, global_strikes,
                    aggregate_base > state_tmp
                if (detail != "") printf "o %.0f\n", observation > state_tmp
                if (detail != "") printf "r\t%.0f\t%.0f\t%.0f\n", baseline_start,
                    last_lower_obs, last_raise_obs > state_tmp
                if (detail != "" && low_flow_start > 0)
                    printf "f\t%.0f\n", low_flow_start > state_tmp
                print_target(state_tmp)
                close(state_tmp)
            }
            printf "%d %s\n", next_rate, action
        }
    ' "$state_input") || {
        rm -f "$state_tmp" 2>/dev/null
        printf 'autorate: decision or state write failed\n' >&2
        return 1
    }

    if [ -f "$state_tmp" ]; then
        if [ "$(cat "$STATE" 2>/dev/null)" = "$(cat "$state_tmp" 2>/dev/null)" ]; then
            rm -f "$state_tmp" 2>/dev/null
        else
            mv "$state_tmp" "$STATE" 2>/dev/null || {
                rm -f "$state_tmp" 2>/dev/null
                printf 'autorate: cannot replace state\n' >&2
                return 1
            }
        fi
    fi
    [ -n "$result" ] || { printf 'autorate: empty decision\n' >&2; return 1; }
    printf '%s\n' "$result"
    return 0
}

cmd_status() {
    state_input=$STATE
    [ -f "$state_input" ] || state_input=/dev/null
    awk '
        $1 == "v2" || $1 == "v3" || $1 == "v4" {
            last = $2 + 0; strikes = $3 + 0; base = $4 + 0
            next
        }
        $1 == "t" { targets++; next }
        NF >= 3 && $1 ~ /^[0-9]+$/ {
            last = $1 + 0; base = $2 + 0; strikes = $3 + 0
        }
        END {
            printf "last_change=%d baseline_rtt=%d strikes=%d targets=%d\n",
                last, base, strikes, targets
        }
    ' "$state_input" 2>/dev/null
    return 0
}

case "${1:-}" in
    decide)
        shift
        cmd_decide "$@"
        ;;
    status)
        cmd_status
        ;;
    *)
        printf 'usage: %s {decide|status}\n' "$0" >&2
        exit 1
        ;;
esac

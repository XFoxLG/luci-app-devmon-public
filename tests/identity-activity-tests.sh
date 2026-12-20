#!/bin/sh
set -eu

ROOT="$(cd "$(dirname "$0")" && pwd)"
IDENTITY="$ROOT/../ipk/data/usr/bin/devmon-identity.sh"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT HUP INT TERM
mkdir -p "$WORK/registry" "$WORK/state" "$WORK/block" "$WORK/bin"
export DEVMON_REGISTRY_DIR="$WORK/registry" DEVMON_STATE_DIR="$WORK/state"
export DEVMON_BLOCK_DIR="$WORK/block" DEVMON_IDENTITY_LOCK="$WORK/identity.lock"
export DEVMON_IDENTITY_LOG="$WORK/identity.log" DEVMON_LEASES="$WORK/leases"
export DEVMON_UPTIME="$WORK/uptime" DEVMON_LUA_BIN=missing-activity-test-lua
export DEVMON_DATE_CMD="$WORK/bin/date"
export DEVMON_BOOT_FILE="$WORK/boot"
QUEUE="$WORK/state/activity-leases.tsv"
BOOT_ID=01234567-89ab-cdef
printf '1000.125 1\n' > "$WORK/uptime"
printf '%s\n' "$BOOT_ID" > "$WORK/boot"
: > "$WORK/leases"
cat > "$WORK/bin/date" <<'EOF'
#!/bin/sh
printf '1700000000\n'
EOF
cat > "$WORK/bin/sleep" <<'EOF'
#!/bin/sh
printf '1\n' > "$DEVMON_TEST_SLEEP_MARKER"
echo 'FAIL: DHCP callback waited for the registry lock' >&2
exit 99
EOF
export DEVMON_TEST_SLEEP_MARKER="$WORK/slept"
chmod +x "$WORK/bin/date" "$WORK/bin/sleep"
export PATH="$WORK/bin:$PATH"
fail() { echo "FAIL: $1" >&2; exit 1; }
lease_count() {
    awk -F '\t' '$1 == "lease" { count++ } END { print count+0 }' "$QUEUE"
}

sh "$IDENTITY" add 02:11:22:33:44:55 192.0.2.10 arriving-device
awk -F '\t' 'NF==12 && $1=="lease" && $2==1 && $3==1000.125 && $4==1700000000 &&
    $5=="add" && $6=="192.0.2.10" && $7=="02:11:22:33:44:55" &&
    $8=="arriving-device" && $9=="-" && $10=="-" &&
    $11==boot && $12==1 { found=1 }
    BEGIN { boot="01234567-89ab-cdef" }
    END { exit !found }' "$QUEUE" || fail "arrival fields were not captured at callback time"
head -n 1 "$QUEUE" | grep -q "$(printf '^queue\t1\t%s\t1$' "$BOOT_ID")" \
    || fail "activity queue header was not committed with the first notification"

printf 'mac:021122334455\tmac\t021122334455\t02:11:22:33:44:55\t192.0.2.10\tarriving-device\t1\t2\t1\n' \
    > "$WORK/registry/registry.tsv"
sh "$IDENTITY" old 02:11:22:33:44:55 192.0.2.10 arriving-device
[ "$(lease_count)" -eq 1 ] || fail "unchanged lease renewal created an association change"
sh "$IDENTITY" old 02:11:22:33:44:55 192.0.2.10
[ "$(lease_count)" -eq 1 ] || fail "omitted renewal hostname created a false change"
sh "$IDENTITY" old 02:11:22:33:44:55 192.0.2.11 arriving-device
awk -F '\t' '$5=="old" && $6=="192.0.2.11" && $9=="192.0.2.10" &&
    $10=="02:11:22:33:44:55" { found=1 } END { exit !found }' "$QUEUE" \
    || fail "lease movement did not retain the previous public registry association"
sh "$IDENTITY" old 02:11:22:33:44:56 192.0.2.12 arriving-device
awk -F '\t' '$7=="02:11:22:33:44:56" && $9=="192.0.2.10" &&
    $10=="02:11:22:33:44:55" { found=1 } END { exit !found }' "$QUEUE" \
    || fail "unique hostname association did not retain the prior MAC"
before=$(lease_count)
sh "$IDENTITY" add 02:11:22:33:44:55 192.0.2.256 invalid-device
[ "$(lease_count)" -eq "$before" ] || fail "invalid DHCP address entered the queue"

# Real flock ownership must remain independent even when descriptor 9 was
# inherited from the caller and the queue is already full.
awk -v boot="$BOOT_ID" 'BEGIN { for(i=2;i<=129;i++)
    printf "lease\t1\t1000\t1700000000\tadd\t192.0.2.10\t02:11:22:33:44:55\tqueued-device\t-\t-\t%s\t%d\n", boot, i }' \
    > "$WORK/queue-rows"
{
    printf 'queue\t1\t%s\t129\n' "$BOOT_ID"
    cat "$WORK/queue-rows"
} > "$QUEUE"
exec 9>"$QUEUE.lock"
flock -n 9 || fail "could not acquire fixture lock"
sh "$IDENTITY" add 02:11:22:33:44:57 192.0.2.13 blocked-device
[ "$(lease_count)" -eq 128 ] || fail "contended callback changed the full queue"
! grep -q blocked-device "$QUEUE" || fail "inherited descriptor bypassed the queue lock"
[ -s "$QUEUE.missing" ] || fail "lock contention failed to record evidence loss"
exec 9>&-
sh "$IDENTITY" add 02:11:22:33:44:57 192.0.2.13 retained-device
[ "$(lease_count)" -eq 128 ] || fail "queue exceeded 128 notifications"
tail -n 1 "$QUEUE" | grep -q retained-device || fail "full queue lost the newest arrival"
tail -n 1 "$QUEUE" | grep -q "$(printf '\t%s\t130$' "$BOOT_ID")" || fail "queue sequence did not advance after truncation"
[ -s "$QUEUE.truncated" ] || fail "full queue did not report truncation"

# Extract the real registry lock function to prove the hook does not reach
# its existing sleep loop when another registry writer is active.
sed -n '/^acquire_lock()/,/^}/p' "$IDENTITY" > "$WORK/lock.sh"
. "$WORK/lock.sh"
LOCK_DIR="$WORK/identity.lock"
dhcp_hook=1
mkdir "$LOCK_DIR"
acquire_lock && fail "contended registry lock was acquired"
[ ! -f "$WORK/slept" ] || fail "contended DHCP registry path slept"

# Exercise the hook entry point with a planner present and the registry busy.
export DEVMON_LUA_BIN=sh DEVMON_IDENTITY_LUA="$WORK/planner.sh"
printf '#!/bin/sh\nexit 99\n' > "$WORK/planner.sh"
sh "$IDENTITY" add 02:11:22:33:44:58 192.0.2.14 lock-test-device
[ ! -f "$WORK/slept" ] || fail "DHCP hook waited on the busy registry"

# A restarted router with a different boot id starts a new queue sequence and
# must not retain records from the previous boot as current lease history.
exec 9>&-
printf 'fedcba98-7654-3210\n' > "$WORK/boot"
sh "$IDENTITY" add 02:11:22:33:44:59 192.0.2.15 reboot-device
head -n 1 "$QUEUE" | grep -q "$(printf '^queue\t1\tfedcba98-7654-3210\t1$')" \
    || fail "boot change did not reset the activity queue"
grep -q 'retained-device' "$QUEUE" && fail "previous boot activity remained in the new queue"

echo "identity activity tests PASSED"

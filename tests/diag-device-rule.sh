#!/bin/sh
# One-shot reproduction of the device-rule test scenario, with the working
# directory printed so the resolution failure can be inspected.
set -u

ROOT="$(cd "$(dirname "$0")" && pwd)"
WORK="$(mktemp -d)"
mkdir -p "$WORK/state" "$WORK/identity"

printf '1758000000 02:00:00:10:00:03 192.0.2.75 syntheticdevice-0 02:00:00:10:00:04\n' > "$WORK/leases"

# Minimal uci stub: reads the fixture below, same contract as the behavior
# suite. Without it these traces run with every config read failing, which
# prints a "disabled" status and hides the thing being traced.
cat > "$WORK/uci" <<'UCI'
#!/bin/sh
key="$3"
[ -n "$key" ] || exit 1
value=$(awk -F'=' -v k="$key" '$1 == k { sub(/^[^=]*=/, ""); print; exit }' "$FAKE_UCI_CFG")
[ -n "$value" ] || exit 1
printf '%s' "$value"
UCI
chmod +x "$WORK/uci"


echo "=== identity sync ==="
DEVMON_LUA_BIN=lua5.1 \
DEVMON_REGISTRY_DIR="$WORK/identity" DEVMON_LEASES="$WORK/leases" \
DEVMON_BLOCK_DIR="$WORK/state" DEVMON_IDENTITY_LOCK="$WORK/lock" \
DEVMON_IDENTITY_LOG="$WORK/ilog" \
DEVMON_IDENTITY_LUA="$ROOT/../ipk/data/usr/lib/lua/devmon/identity.lua" \
sh "$ROOT/../ipk/data/usr/bin/devmon-identity.sh" sync 2>&1
echo "sync exit: $?"
cat "$WORK/identity/registry.tsv" 2>&1

echo "=== identity resolve ==="
DEVMON_LUA_BIN=lua5.1 \
DEVMON_REGISTRY_DIR="$WORK/identity" DEVMON_LEASES="$WORK/leases" \
DEVMON_BLOCK_DIR="$WORK/state" DEVMON_IDENTITY_LOCK="$WORK/lock" \
DEVMON_IDENTITY_LOG="$WORK/ilog" \
DEVMON_IDENTITY_LUA="$ROOT/../ipk/data/usr/lib/lua/devmon/identity.lua" \
sh "$ROOT/../ipk/data/usr/bin/devmon-identity.sh" resolve hostname:syntheticdevice-0 2>&1
echo "resolve exit: $?"

echo "=== engine apply with a device rule ==="
CFG="$WORK/uci.cfg"
cat > "$CFG" <<EOF
devmon.block.enabled=1
devmon.policy.lan_device=devmontestlan0
devmon.policy.wan_device=devmontestwan0
devmon.policy.interval=20
devmon.policy.total_down_kbit=0
devmon.policy.total_up_kbit=0
devmon.@rule[0]=rule
devmon.@rule[0].enable=1
devmon.@rule[0].device_id=hostname:syntheticdevice-0
devmon.@rule[0].down_kbit=0
devmon.@rule[0].up_kbit=0
devmon.@rule[0].block=1
devmon.@rule[0].time_start=00:00
devmon.@rule[0].time_end=00:00
devmon.@rule[0].days=0
devmon.@rule[0].name=device-block
EOF

echo "--- plan input the engine builds:"
DEVMON_LUA_BIN=lua5.1 \
DEVMON_UCI_CMD="$WORK/uci" DEVMON_IP_CMD=/bin/false \
DEVMON_TC_CMD=/bin/false DEVMON_IPTABLES_CMD=/bin/false \
DEVMON_POLICY_LUA="$ROOT/../ipk/data/usr/lib/lua/devmon/policy.lua" \
DEVMON_IDENTITY_SCRIPT="$ROOT/../ipk/data/usr/bin/devmon-identity.sh" \
DEVMON_IDENTITY_LUA="$ROOT/../ipk/data/usr/lib/lua/devmon/identity.lua" \
DEVMON_BLOCK_DIR="$WORK/state" DEVMON_LEASES="$WORK/leases" \
DEVMON_REGISTRY_DIR="$WORK/identity" DEVMON_IDENTITY_LOCK="$WORK/lock" \
DEVMON_IDENTITY_LOG="$WORK/ilog" FAKE_UCI_CFG="$CFG" \
sh -x "$ROOT/../ipk/data/usr/bin/devmon-policy.sh" apply > "$WORK/out" 2> "$WORK/trace"
echo "engine exit: $?"
grep -E '^(T|R)' "$WORK/state/plan.in" 2>&1 | cat -A | head -n 5
echo "--- resolved.tsv:"
cat -A "$WORK/state/resolved.tsv" 2>&1
echo "--- status.json:"
cat "$WORK/state/status.json" 2>&1
echo "--- policy.log:"
cat "$WORK/state/policy.log" 2>&1
echo "--- trace tail:"
grep -E 'IDENTITY|resolve|RESOLVE' "$WORK/trace" 2>&1 | head -n 12

rm -rf "$WORK"

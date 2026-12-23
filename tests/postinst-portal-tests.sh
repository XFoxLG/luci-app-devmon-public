#!/bin/sh
# Upgrade migration tests for the optional upstream network-portal evidence settings.
# The package keeps /etc/config/devmon as a conffile, so an existing config
# never gains fields from the newer defaults automatically. postinst must add
# each missing field without overwriting any field an administrator already set.
set -u

ROOT="$(cd "$(dirname "$0")" && pwd)"
WORK="$(mktemp -d)"
BIN="$WORK/bin"
CFG="$WORK/uci.cfg"
COMMITS="$WORK/commits"
DHCP_SHOW="$WORK/dhcp-show"
mkdir -p "$BIN"
: > "$CFG"
: > "$COMMITS"
: > "$DHCP_SHOW"

cat > "$BIN/uci" <<'STUB'
#!/bin/sh
case "$1 $2" in
    "-q show")
        cat "$DEVMON_TEST_POSTINST_DHCP_SHOW"
        exit $?
        ;;
    "-q get")
        key="${3#devmon.main.}"
        key="${key#devmon.policy.}"
        case "$3" in
            devmon.main|devmon.policy|devmon.block)
                printf 'section\n'
                exit 0 ;;
        esac
        value=$(sed -n "s/^$key=//p" "$DEVMON_TEST_POSTINST_CFG" | tail -n1)
        [ -n "$value" ] || exit 1
        printf '%s\n' "$value"
        ;;
    "-q add_list")
        assignment="$3"
        key="${assignment%%=*}"
        value="${assignment#*=}"
        key="${key#devmon.main.}"
        key="${key#devmon.policy.}"
        printf '%s=%s\n' "$key" "$value" >> "$DEVMON_TEST_POSTINST_CFG"
        ;;
    "-q set")
        assignment="$3"
        key="${assignment%%=*}"
        value="${assignment#*=}"
        key="${key#devmon.main.}"
        key="${key#devmon.policy.}"
        grep -v "^$key=" "$DEVMON_TEST_POSTINST_CFG" > "$DEVMON_TEST_POSTINST_CFG.tmp" 2>/dev/null
        mv "$DEVMON_TEST_POSTINST_CFG.tmp" "$DEVMON_TEST_POSTINST_CFG"
        printf '%s=%s\n' "$key" "$value" >> "$DEVMON_TEST_POSTINST_CFG"
        ;;
    "-q commit")
        printf '%s\n' "${3:-}" >> "$DEVMON_TEST_POSTINST_COMMITS"
        ;;
    *) exit 0 ;;
esac
STUB

cat > "$BIN/logger" <<'STUB'
#!/bin/sh
exit 0
STUB
cat > "$BIN/dnsmasq" <<'STUB'
#!/bin/sh
exit 0
STUB
mkdir -p "$WORK/etc/init.d" "$WORK/usr/bin"
cat > "$WORK/etc/init.d/devmon" <<'STUB'
#!/bin/sh
exit 0
STUB
cat > "$WORK/usr/bin/devmon-identity.sh" <<'STUB'
#!/bin/sh
exit 0
STUB
cat > "$WORK/etc/init.d/dnsmasq" <<'STUB'
#!/bin/sh
exit 0
STUB
chmod +x "$BIN/uci" "$BIN/logger" "$WORK/etc/init.d/dnsmasq" \
    "$WORK/etc/init.d/devmon" "$WORK/usr/bin/devmon-identity.sh"
printf 'section\n' > "$WORK/main-section"
printf 'section\n' > "$WORK/policy-section"
printf 'section\n' > "$WORK/block-section"

failures=0
fail() { echo "  FAIL: $1"; failures=$((failures + 1)); }

POSTINST_SOURCE="$(cat "$ROOT/../ipk/control/postinst")"

POSTINST_RUNNER="$WORK/postinst.sh"
{
    printf '%s\n' '#!/bin/sh'
    printf '%s\n' "$POSTINST_SOURCE" | sed \
        -e 's#^\[ -z "\$IPKG_INSTROOT" \].*#:#' \
        -e 's#^\[ -x /etc/init.d/devmon \].*#:#' \
        -e "s#/etc/init.d/devmon#$WORK/etc/init.d/devmon#g" \
        -e "s#/etc/init.d/dnsmasq#$WORK/etc/init.d/dnsmasq#g" \
        -e "s#/usr/bin/devmon-identity.sh#$WORK/usr/bin/devmon-identity.sh#g" \
        -e 's#^/etc/init.d/dnsmasq reload.*#:#' \
        -e 's#^/etc/init.d/devmon enable.*#:#' \
        -e 's#^/etc/init.d/devmon start.*#:#'
} > "$POSTINST_RUNNER"
chmod +x "$POSTINST_RUNNER"

run_postinst() {
    env PATH="$BIN:$PATH" DEVMON_TEST_POSTINST_CFG="$CFG" \
        DEVMON_TEST_POSTINST_COMMITS="$COMMITS" \
        DEVMON_TEST_POSTINST_DHCP_SHOW="$DHCP_SHOW" IPKG_INSTROOT= \
        sh "$POSTINST_RUNNER"
}

value_of() {
    sed -n "s/^$1=//p" "$CFG" | tail -n1
}
values_of() {
    sed -n "s/^$1=//p" "$CFG"
}

echo "=== missing portal fields are seeded and committed ==="
cat > "$CFG" <<'EOF'
event_max_count=48
persist_quota_bytes=8388608
EOF
run_postinst
[ -z "$(value_of portal_probe_url)" ] || fail "portal probe URL should remain unconfigured"
[ -z "$(value_of portal_success_url)" ] || fail "portal success URL should remain unconfigured"
[ "$(value_of portal_probe_timeout)" = "2" ] || fail "timeout not seeded"
[ "$(value_of portal_recheck_seconds)" = "60" ] || fail "recheck interval not seeded"
[ -z "$(values_of upstream_target)" ] || fail "upstream target should remain unconfigured"
[ "$(value_of upstream_probe_timeout)" = "1" ] || fail "upstream timeout not seeded"
[ -z "$(values_of ip_target)" ] || fail "literal-IP targets should remain unconfigured"
[ "$(value_of ip_probe_interval)" = "30" ] || fail "normal IP probe interval not seeded"
# v0.10.0 traffic ledger: upgrades must gain the stats defaults too.
[ "$(value_of stats_enable)" = "1" ] || fail "stats_enable not seeded"
[ "$(value_of stats_flush_interval)" = "900" ] || fail "stats flush interval not seeded"
[ "$(value_of usage_retention_days)" = "90" ] || fail "usage retention not seeded"
[ "$(value_of autorate_enabled)" = "0" ] || fail "autorate must be seeded disabled"
[ "$(value_of autorate_min_kbit)" = "20000" ] || fail "autorate minimum not seeded"
[ "$(value_of autorate_max_kbit)" = "150000" ] || fail "autorate maximum not seeded"
[ "$(value_of autorate_rtt_threshold_ms)" = "15" ] || fail "autorate RTT threshold not seeded"
[ "$(value_of autorate_refractory_s)" = "60" ] || fail "autorate refractory not seeded"
[ "$(wc -l < "$COMMITS")" -ge 1 ] || fail "new defaults were not committed"

echo "=== partial upgrade preserves custom values and fills only gaps ==="
: > "$COMMITS"
cat > "$CFG" <<'EOF'
event_max_count=48
persist_quota_bytes=8388608
portal_probe_url=http://portal.example.test/health
portal_probe_timeout=4
upstream_target=192.0.2.254
upstream_probe_timeout=2
ip_target=http://203.0.113.9/
autorate_enabled=1
autorate_min_kbit=25000
EOF
run_postinst
[ "$(value_of portal_probe_url)" = "http://portal.example.test/health" ] || fail "custom probe URL overwritten"
[ "$(value_of portal_probe_timeout)" = "4" ] || fail "custom timeout overwritten"
[ -z "$(value_of portal_success_url)" ] || fail "missing success URL should remain unconfigured"
[ "$(value_of portal_recheck_seconds)" = "60" ] || fail "missing recheck interval not filled"
[ "$(values_of upstream_target | tr '\n' ' ')" = "192.0.2.254 " ] \
    || fail "custom upstream target overwritten"
[ "$(value_of upstream_probe_timeout)" = "2" ] || fail "custom upstream timeout overwritten"
[ "$(values_of ip_target | tr '\n' ' ')" = "http://203.0.113.9/ " ] || fail "custom IP targets overwritten"
[ "$(value_of ip_probe_interval)" = "30" ] || fail "missing IP probe interval not filled"
[ "$(value_of usage_retention_days)" = "90" ] || fail "missing usage retention not filled"
[ "$(value_of autorate_enabled)" = "1" ] || fail "custom autorate switch overwritten"
[ "$(value_of autorate_min_kbit)" = "25000" ] || fail "custom autorate minimum overwritten"
[ "$(value_of autorate_max_kbit)" = "150000" ] || fail "missing autorate maximum not filled"
[ "$(value_of autorate_rtt_threshold_ms)" = "15" ] || fail "missing RTT threshold not filled"
[ "$(value_of autorate_refractory_s)" = "60" ] || fail "missing refractory not filled"
[ "$(wc -l < "$COMMITS")" -ge 1 ] || fail "filled gaps were not committed"

echo "=== complete custom set causes no portal commit ==="
: > "$COMMITS"
cat > "$CFG" <<'EOF'
event_max_count=48
persist_quota_bytes=8388608
main=section
policy=section
policy.enabled=0
policy.lan_device=br-lan
policy.wan_device=
policy.interval=20
policy.total_down_kbit=0
policy.total_up_kbit=0
block=section
block.enabled=0
block.interval=20
dhcpscript=/usr/bin/devmon-identity.sh
portal_probe_url=http://portal.example.test/
portal_success_url=http://portal.example.test/success
portal_probe_timeout=3
portal_recheck_seconds=90
upstream_target=192.0.2.254
upstream_probe_timeout=2
ip_target=http://203.0.113.9/
ip_probe_interval=30
stats_enable=1
stats_flush_interval=900
stats_backend=auto
stats_protocol_enabled=0
stats_domain_history=1
stats_detail_topn=50
stats_detail_flush_interval=3600
stats_detail_retention_days=90
usage_retention_days=90
autorate_enabled=1
autorate_min_kbit=25000
autorate_max_kbit=120000
autorate_rtt_threshold_ms=20
autorate_refractory_s=90
EOF
printf "dhcp.@dnsmasq[0].dhcpscript='/usr/bin/devmon-identity.sh'\n" > "$DHCP_SHOW"
run_postinst
[ ! -s "$COMMITS" ] || fail "complete custom set was rewritten or committed: $(cat "$COMMITS")"
[ "$(value_of portal_probe_timeout)" = "3" ] || fail "complete custom timeout changed"

echo "=== DHCP hook migration scans every dnsmasq section ==="
: > "$COMMITS"
cat > "$CFG" <<'EOF'
event_max_count=48
persist_quota_bytes=8388608
main=section
policy=section
policy.enabled=0
policy.lan_device=br-lan
policy.wan_device=
policy.interval=20
policy.total_down_kbit=0
policy.total_up_kbit=0
block=section
block.enabled=0
block.interval=20
EOF
cat > "$DHCP_SHOW" <<'EOF'
dhcp.@dnsmasq[0]=cfg0123
dhcp.@dnsmasq[1].dhcpscript='/usr/bin/other-hook.sh'
EOF
dhcp_before=$(cat "$DHCP_SHOW")
run_postinst
[ "$(cat "$DHCP_SHOW")" = "$dhcp_before" ] || fail "postinst rewrote an existing non-devmon DHCP hook"
[ -z "$(grep '^dhcp\..*dhcpscript=' "$CFG" || true)" ] \
    || fail "postinst wrote a DHCP hook despite a conflicting section"

: > "$COMMITS"
cat > "$DHCP_SHOW" <<'EOF'
dhcp.@dnsmasq[1].dhcpscript='/usr/bin/devmon-identity.sh'
dhcp.@dnsmasq[0].dhcpscript='/usr/bin/devmon-identity.sh'
EOF
run_postinst
[ -z "$(grep '^dhcp\..*dhcpscript=' "$CFG" || true)" ] \
    || fail "duplicate devmon hooks caused an unnecessary DHCP write"

rm -rf "$WORK"
if [ "$failures" -eq 0 ]; then
    echo "postinst portal migration tests PASSED"
    exit 0
fi
echo "$failures assertion(s) failed"
exit 1

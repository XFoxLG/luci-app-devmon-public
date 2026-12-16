#!/bin/sh
# Package hooks must report real failures and stop before discarding recovery
# records. All service/UCI/cache paths are private fixtures, never host /etc.
set -eu
ROOT=$(CDPATH= cd -- "$(dirname "$0")" && pwd)
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT INT TERM
mkdir -p "$WORK/bin" "$WORK/etc/init.d" "$WORK/etc/rc.d" "$WORK/usr/bin" \
  "$WORK/lib/functions" "$WORK/service" "$WORK/owners"
export DEVMON_TEST_LIFECYCLE_ROOT="$WORK"
export DEVMON_SERVICE_LOCK="$WORK/service.lock"
export DEVMON_TEST_LIFECYCLE_LOG="$WORK/actions"
export DEVMON_TEST_LIFECYCLE_HOOK="$WORK/usr/bin/devmon-identity.sh"
export DEVMON_TEST_LIFECYCLE_UCI="$WORK/uci.state"
export DEVMON_TEST_LIFECYCLE_FAIL=""
export DEVMON_TEST_LIFECYCLE_FAIL_OWNER=""
export DEVMON_TEST_LIFECYCLE_FAIL_UBUS=""
BUSYBOX_BIN="${DEVMON_TEST_BUSYBOX:-$(command -v busybox 2>/dev/null || true)}"
[ -x "$BUSYBOX_BIN" ] || {
  printf 'FATAL: BusyBox is required for the rc.common ash fixture\n' >&2
  exit 1
}
export DEVMON_TEST_LIFECYCLE_BUSYBOX="$BUSYBOX_BIN"
LUA_BIN="${DEVMON_TEST_LUA:-lua}"
command -v "$LUA_BIN" >/dev/null 2>&1 || { echo 'FATAL: Lua 5.1 required for procd JSON fixture'; exit 1; }
cat > "$WORK/bin/uci" <<'EOF'
#!/bin/sh
printf 'uci %s\n' "$*" >> "$DEVMON_TEST_LIFECYCLE_LOG"
case "$1" in -q) shift ;; esac
operation=$1
[ "$DEVMON_TEST_LIFECYCLE_FAIL" != "$operation" ] || {
  printf 'injected UCI %s failure\n' "$operation" >&2
  exit 9
}
case "$operation" in
  show)
    [ "$2" = dhcp ] || exit 2
    awk -F= '
      $1 == "dhcp.@dnsmasq[0].dhcpscript" {
        print $1 "=\047" $2 "\047"
      }
    ' "$DEVMON_TEST_LIFECYCLE_UCI" ;;
  get)
    awk -v key="$2=" '
      index($0, key) == 1 { print substr($0, length(key) + 1); found=1 }
      END { if (!found) exit 1 }
    ' "$DEVMON_TEST_LIFECYCLE_UCI" ;;
  set|delete)
    key=${2%%=*}
    awk -v key="$key=" 'index($0, key) != 1' "$DEVMON_TEST_LIFECYCLE_UCI" \
      > "$DEVMON_TEST_LIFECYCLE_UCI.tmp" || exit 1
    if [ "$operation" = set ]; then
      printf '%s\n' "$2" >> "$DEVMON_TEST_LIFECYCLE_UCI.tmp" || exit 1
    fi
    mv "$DEVMON_TEST_LIFECYCLE_UCI.tmp" "$DEVMON_TEST_LIFECYCLE_UCI" ;;
  commit) cp "$DEVMON_TEST_LIFECYCLE_UCI" "$DEVMON_TEST_LIFECYCLE_UCI.committed" ;;
  *) printf 'unexpected UCI fixture operation %s\n' "$operation" >&2; exit 2 ;;
esac
EOF
cat > "$WORK/bin/logger" <<'EOF'
#!/bin/sh
exit 0
EOF
cat > "$WORK/etc/init.d/devmon" <<'EOF'
#!/bin/sh
printf 'devmon %s\n' "$*" >> "$DEVMON_TEST_LIFECYCLE_LOG"
# Package hooks execute this entry, which runs the real framework dispatcher.
# IPKG_INSTROOT is private only in this child; the copied OpenWrt rc.common
# fixture must run under the target's BusyBox ash, not the host's /bin/sh.
IPKG_INSTROOT="$DEVMON_TEST_LIFECYCLE_ROOT" exec "$DEVMON_TEST_LIFECYCLE_BUSYBOX" ash \
  "$DEVMON_TEST_LIFECYCLE_ROOT/rc.common" "$DEVMON_TEST_LIFECYCLE_ROOT/service/devmon" "$@"
EOF
cat > "$WORK/etc/init.d/dnsmasq" <<'EOF'
#!/bin/sh
printf 'dnsmasq %s\n' "$*" >> "$DEVMON_TEST_LIFECYCLE_LOG"
[ "$DEVMON_TEST_LIFECYCLE_FAIL" != reload ] || exit 8
EOF
cat > "$WORK/usr/bin/devmon-identity.sh" <<'EOF'
#!/bin/sh
printf 'identity %s\n' "$*" >> "$DEVMON_TEST_LIFECYCLE_LOG"
[ "$DEVMON_TEST_LIFECYCLE_FAIL" != sync ] || exit 6
EOF
chmod +x "$WORK/bin/uci" "$WORK/bin/logger" "$WORK/etc/init.d/devmon" \
  "$WORK/etc/init.d/dnsmasq" "$WORK/usr/bin/devmon-identity.sh"

# Rebind filesystem commands as well as dependency paths. These stubs execute
# the real private symlink operations, and inject enable/disable errors there.
# No lifecycle function in the observed rc.common fixture is replaced.
cat > "$WORK/bin/rc-ln" <<'EOF'
#!/bin/sh
printf 'rc.common ln %s\n' "$*" >> "$DEVMON_TEST_LIFECYCLE_LOG"
[ "$DEVMON_TEST_LIFECYCLE_FAIL" != enable ] || {
  printf 'injected rc.common enable symlink failure\n' >&2
  exit 7
}
ln "$@"
EOF
cat > "$WORK/bin/rc-rm" <<'EOF'
#!/bin/sh
printf 'rc.common rm %s\n' "$*" >> "$DEVMON_TEST_LIFECYCLE_LOG"
[ "$DEVMON_TEST_LIFECYCLE_FAIL" != disable ] || {
  printf 'injected rc.common disable symlink failure\n' >&2
  exit 7
}
rm "$@"
EOF
chmod +x "$WORK/bin/rc-ln" "$WORK/bin/rc-rm"
sed -e "s#ln -sf#$WORK/bin/rc-ln -sf#g" -e "s#rm -f#$WORK/bin/rc-rm -f#g" \
  "$ROOT/fixtures/rc.common-devmon" > "$WORK/rc.common"
IPKG_INSTROOT="$WORK" "$DEVMON_TEST_LIFECYCLE_BUSYBOX" ash \
  "$WORK/rc.common" --prepare-procd || exit 1
cat > "$WORK/lib/functions.sh" <<'EOF'
list_contains() {
  local list
  eval "list=\${$1}"
  case " $list " in *" $2 "*) return 0 ;; *) return 1 ;; esac
}
flock() { printf 'procd lock\n' >> "$DEVMON_TEST_LIFECYCLE_LOG"; return 0; }
ubus() {
  [ "$1" != -t ] || shift 2
  if [ "$3" = list ]; then printf '{}\n'; return 0; fi
  printf 'procd %s %s\n' "$([ "$3" = delete ] && echo kill || echo close)" "$3" >> "$DEVMON_TEST_LIFECYCLE_LOG"
  printf '%s\n' "$4" > "$DEVMON_TEST_LIFECYCLE_ROOT/submission.json"
  [ "$DEVMON_TEST_LIFECYCLE_FAIL_UBUS" != "$3" ] || {
    printf 'injected ubus %s failure\n' "$3" >&2
    return 9
  }
  printf '%s\n' "$3" >> "$DEVMON_TEST_LIFECYCLE_ROOT/accepted"
  return 0
}
jsonfilter() { cat >/dev/null; }
cut() {
  case "$*" in "-d  -f1 /proc/uptime") echo 100; return 0 ;; esac
  command cut "$@"
}
EOF
: > "$WORK/lib/functions/service.sh"
sed -e "s#/usr/bin/devmon-#$WORK/usr/bin/devmon-#g" \
  -e "s#/etc/config/devmon#$WORK/etc/config/devmon#g" \
  -e "s#/tmp/devmon/stats#$WORK/stats#g" \
  -e "s#/tmp/devmon-upgrade\\.#$WORK/upgrade.#g" \
  "$ROOT/../ipk/data/etc/init.d/devmon" > "$WORK/service/devmon"
grep -Fq "$WORK/usr/bin/devmon-policy.sh" "$WORK/service/devmon" \
  || { printf 'FATAL: owner path rebinding failed\n' >&2; exit 1; }
for owner in devmon-collect.sh devmon-net.sh devmon-policy.sh devmon-sqm.sh; do
  cat > "$WORK/usr/bin/$owner" <<'EOF'
#!/bin/sh
owner=${0##*/}
printf 'owner %s %s\n' "$owner" "$*" >> "$DEVMON_TEST_LIFECYCLE_LOG"
[ "$DEVMON_TEST_LIFECYCLE_FAIL_OWNER" != "$owner" ] || {
  printf 'injected %s cleanup failure\n' "$owner" >&2
  exit 7
}
rm -f "$DEVMON_TEST_LIFECYCLE_ROOT/owners/$owner"
EOF
  chmod +x "$WORK/usr/bin/$owner"
done
for hook in postinst prerm; do
  sed -e "s#/etc/init.d/#$WORK/etc/init.d/#g" \
    -e "s#/usr/bin/devmon-identity.sh#$WORK/usr/bin/devmon-identity.sh#g" \
    -e "s#/tmp/luci-indexcache#$WORK/luci-indexcache#g" \
    -e "s#/tmp/luci-modulecache#$WORK/luci-modulecache#g" \
    "$ROOT/../ipk/control/$hook" > "$WORK/$hook"
done

seed_state() {
  cat > "$DEVMON_TEST_LIFECYCLE_UCI" <<EOF
devmon.main.engine=net
devmon.policy=policy
devmon.policy.enabled=1
devmon.block=block
devmon.block.enabled=1
devmon.policy.autorate_enabled=1
devmon.policy.autorate_min_kbit=20000
devmon.policy.autorate_max_kbit=150000
devmon.policy.autorate_rtt_threshold_ms=15
devmon.policy.autorate_refractory_s=10
devmon.main.portal_probe_url=http://portal.test/
devmon.main.portal_success_url=http://portal.test/success
devmon.main.portal_probe_timeout=2
devmon.main.portal_recheck_seconds=60
devmon.main.upstream_target=192.0.2.1
devmon.main.upstream_probe_timeout=1
devmon.main.ip_target=http://192.0.2.1/
devmon.main.ip_probe_interval=30
devmon.main.stats_enable=1
devmon.main.stats_flush_interval=900
devmon.main.stats_backend=auto
devmon.main.stats_protocol_enabled=0
devmon.main.stats_domain_history=1
devmon.main.stats_detail_topn=50
devmon.main.stats_detail_flush_interval=3600
devmon.main.stats_detail_retention_days=90
devmon.main.usage_retention_days=90
devmon.main.event_max_count=48
devmon.main.persist_quota_bytes=8388608
dhcp.@dnsmasq[0].dhcpscript=$DEVMON_TEST_LIFECYCLE_HOOK
EOF
  for seed_owner in devmon-collect.sh devmon-net.sh devmon-policy.sh devmon-sqm.sh; do
    printf 'owned\n' > "$WORK/owners/$seed_owner"
  done
  printf 'existing cache\n' > "$WORK/luci-indexcache-existing"
}

remove_uci_key() {
  awk -v key="$1=" 'index($0, key) != 1' "$DEVMON_TEST_LIFECYCLE_UCI" \
    > "$DEVMON_TEST_LIFECYCLE_UCI.tmp"
  mv "$DEVMON_TEST_LIFECYCLE_UCI.tmp" "$DEVMON_TEST_LIFECYCLE_UCI"
}

run_hook() {
  : > "$DEVMON_TEST_LIFECYCLE_LOG"
  : > "$WORK/accepted"
  IPKG_INSTROOT= PATH="$WORK/bin:$PATH" sh "$WORK/$1" > "$WORK/out" 2> "$WORK/err"
}
fail() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }
assert_no_start() {
  ! grep -qx 'devmon start' "$DEVMON_TEST_LIFECYCLE_LOG" || fail 'continued to start after failure'
}
assert_hook_kept() {
  grep -Fxq "dhcp.@dnsmasq[0].dhcpscript=$DEVMON_TEST_LIFECYCLE_HOOK" \
    "$DEVMON_TEST_LIFECYCLE_UCI" || fail 'failed cleanup discarded DHCP recovery hook'
}
assert_no_instances() {
  ! grep -q '^instance ' "$DEVMON_TEST_LIFECYCLE_LOG" || fail 'failed cleanup prepared competing writers'
}

seed_state
if ! run_hook postinst; then
  printf 'FAIL: initial postinst setup failed\n' >&2
  if [ -s "$WORK/out" ]; then
    printf '%s\n' '--- postinst stdout ---' >&2
    cat "$WORK/out" >&2
  fi
  if [ -s "$WORK/err" ]; then
    printf '%s\n' '--- postinst stderr ---' >&2
    cat "$WORK/err" >&2
  fi
  exit 1
fi
grep -qx 'devmon start' "$DEVMON_TEST_LIFECYCLE_LOG" \
  || fail 'postinst did not start'
grep -qx 'procd close set' "$DEVMON_TEST_LIFECYCLE_LOG" \
  || fail 'postinst bypassed rc.common start'
grep -q '^instance .*devmon-net.sh loop$' "$DEVMON_TEST_LIFECYCLE_LOG" \
  || fail 'postinst did not submit net'
[ -L "$WORK/etc/rc.d/S99devmon" ] \
  || fail 'framework did not enable service'

# A verified first-upgrade handoff preserves the RAM baseline after the old
# hook cleared it. The real new init restores it before submitting collectors.
mkdir -p "$WORK/upgrade.fixture/dpi-state"
printf '192.0.2.10|down|ipv4|tcp|80|HTTP|observed|123|0\n' \
  > "$WORK/upgrade.fixture/dpi-state/services.tsv"
DEVMON_UPGRADE_DPI="$WORK/upgrade.fixture/dpi-state" run_hook postinst
cmp -s "$WORK/upgrade.fixture/dpi-state/services.tsv" "$WORK/stats/dpi/services.tsv" \
  || fail 'first upgrade lost RAM classifier bytes'
grep -qx 'procd close set' "$DEVMON_TEST_LIFECYCLE_LOG" || fail 'restore prevented service submission'
DEVMON_UPGRADE_DPI="$WORK/not-an-upgrade/dpi-state"
export DEVMON_UPGRADE_DPI
if run_hook postinst; then fail 'invalid upgrade source accepted'; fi
! grep -qx 'procd close set' "$DEVMON_TEST_LIFECYCLE_LOG" || fail 'invalid restoration submitted writers'
unset DEVMON_UPGRADE_DPI
printf 'first upgrade RAM restoration and failure propagation PASS\n'

for owner in devmon-policy.sh devmon-sqm.sh; do
  seed_state
  DEVMON_TEST_LIFECYCLE_FAIL_OWNER=$owner
  if run_hook postinst; then fail "postinst hid wrapped $owner failure"; fi
  grep -q 'devmon-postinst: configuration failed' "$WORK/err" || fail 'missing wrapped install error'
  grep -q "injected $owner cleanup failure" "$WORK/err" || fail 'owner error was hidden'
  ! grep -qx 'procd close set' "$DEVMON_TEST_LIFECYCLE_LOG" || fail 'failed cleanup submitted an empty service'
  assert_no_instances
  assert_hook_kept
  [ -s "$WORK/owners/$owner" ] || fail 'failed transition forgot surviving owner'
  [ -s "$WORK/luci-indexcache-existing" ] || fail 'failed install cleared cache'
  DEVMON_TEST_LIFECYCLE_FAIL_OWNER=""
  run_hook postinst || fail 'postinst cleanup retry failed'
  grep -q '^instance .*devmon-net.sh loop$' "$DEVMON_TEST_LIFECYCLE_LOG" || fail 'install retry skipped net'
  [ ! -f "$WORK/owners/$owner" ] || fail 'install retry did not release owner'
  [ ! -f "$WORK/luci-indexcache-existing" ] || fail 'install retry did not clear cache'
done
printf 'wrapped postinst owner failures and retries PASS\n'

for failure in enable sync; do
  DEVMON_TEST_LIFECYCLE_FAIL=$failure
  if run_hook postinst; then fail "postinst hid $failure failure"; fi
  grep -q 'devmon-postinst: configuration failed' "$WORK/err" || fail 'missing install error'
  assert_no_start
  DEVMON_TEST_LIFECYCLE_FAIL=""
  run_hook postinst || fail "postinst $failure retry failed"
done
for failure in set commit; do
  seed_state
  remove_uci_key devmon.policy.autorate_enabled
  DEVMON_TEST_LIFECYCLE_FAIL=$failure
  if run_hook postinst; then fail "postinst hid UCI $failure failure"; fi
  assert_no_start
done
DEVMON_TEST_LIFECYCLE_FAIL=""
seed_state
run_hook postinst || fail "prerm read-failure fixture postinst setup failed: $(cat "$WORK/err")"
DEVMON_TEST_LIFECYCLE_FAIL=show
if run_hook prerm; then fail 'prerm hid DHCP UCI read failure'; fi
grep -q 'devmon-prerm: cannot read DHCP configuration' "$WORK/err" \
  || fail 'missing DHCP read error'
! grep -qx 'devmon stop' "$DEVMON_TEST_LIFECYCLE_LOG" \
  || fail 'DHCP read failure stopped the installed service'
! grep -qx 'devmon disable' "$DEVMON_TEST_LIFECYCLE_LOG" \
  || fail 'DHCP read failure disabled the installed service'
assert_hook_kept
[ -L "$WORK/etc/rc.d/S99devmon" ] \
  || fail 'DHCP read failure discarded autostart recovery'
DEVMON_TEST_LIFECYCLE_FAIL=""
run_hook prerm || fail 'prerm retry after DHCP read failure failed'
grep -qx 'dnsmasq reload' "$DEVMON_TEST_LIFECYCLE_LOG" \
  || fail 'prerm retry after DHCP read failure skipped hook release'

seed_state
run_hook prerm
grep -qx 'dnsmasq reload' "$DEVMON_TEST_LIFECYCLE_LOG" || fail 'prerm did not release own hook'
grep -q '^procd kill ' "$DEVMON_TEST_LIFECYCLE_LOG" || fail 'prerm bypassed rc.common stop'
[ ! -L "$WORK/etc/rc.d/S99devmon" ] || fail 'prerm failed to disable private service'

for owner in devmon-collect.sh devmon-net.sh devmon-policy.sh devmon-sqm.sh; do
  seed_state
  run_hook postinst
  seed_state
  DEVMON_TEST_LIFECYCLE_FAIL_OWNER=$owner
  if run_hook prerm; then fail "prerm hid wrapped $owner stop failure"; fi
  grep -q 'devmon-prerm: cleanup failed' "$WORK/err" || fail 'missing wrapped removal error'
  grep -q "injected $owner cleanup failure" "$WORK/err" || fail 'stop owner error was hidden'
  for expected in devmon-collect.sh devmon-net.sh devmon-policy.sh devmon-sqm.sh; do
    grep -q "^owner $expected " "$DEVMON_TEST_LIFECYCLE_LOG" || fail 'owner failure skipped another release'
  done
  grep -q '^procd kill ' "$DEVMON_TEST_LIFECYCLE_LOG" || fail 'failed stop skipped process termination'
  ! grep -qx 'devmon disable' "$DEVMON_TEST_LIFECYCLE_LOG" || fail 'disabled after cleanup failure'
  ! grep -q '^uci -q delete' "$DEVMON_TEST_LIFECYCLE_LOG" || fail 'released DHCP after cleanup failure'
  [ -L "$WORK/etc/rc.d/S99devmon" ] || fail 'failed stop removed autostart recovery'
  [ -s "$WORK/owners/$owner" ] || fail 'failed stop forgot surviving owner'
  assert_hook_kept
  DEVMON_TEST_LIFECYCLE_FAIL_OWNER=""
  run_hook prerm || fail 'prerm cleanup retry failed'
  [ ! -f "$WORK/owners/$owner" ] || fail 'removal retry did not release surviving owner'
  [ ! -L "$WORK/etc/rc.d/S99devmon" ] || fail 'removal retry did not disable service'
  ! grep -Fq 'dhcp.@dnsmasq[0].dhcpscript=' "$DEVMON_TEST_LIFECYCLE_UCI" || fail 'retry kept own DHCP hook'
  grep -qx 'dnsmasq reload' "$DEVMON_TEST_LIFECYCLE_LOG" || fail 'removal retry skipped DHCP reload'
done
printf 'wrapped prerm owner failures preserve recovery and retry PASS\n'

for failure in disable delete commit reload; do
  seed_state
  run_hook postinst
  DEVMON_TEST_LIFECYCLE_FAIL=$failure
  if run_hook prerm; then fail "prerm hid $failure failure"; fi
  grep -q 'devmon-prerm:' "$WORK/err" || fail 'missing removal error'
  if [ "$failure" = disable ]; then
    [ -L "$WORK/etc/rc.d/S99devmon" ] || fail 'failed disable forgot private autostart'
    assert_hook_kept
  fi
  DEVMON_TEST_LIFECYCLE_FAIL=""
done
printf 'framework symlink, identity, UCI and DNS failures PASS\n'

for hook in postinst prerm; do
  seed_state
  run_hook postinst
  case "$hook" in postinst) operation=set ;; *) operation=delete ;; esac
  DEVMON_TEST_LIFECYCLE_FAIL_UBUS=$operation
  if run_hook "$hook"; then fail "$hook hid actual ubus $operation failure"; fi
  grep -q "devmon: procd $operation failed (9)" "$WORK/err" || fail 'actual ubus reason suppressed'
  [ ! -s "$WORK/accepted" ] || fail 'rejected procd operation was accepted'
  assert_hook_kept
  [ -L "$WORK/etc/rc.d/S99devmon" ] || fail 'ubus failure discarded autostart recovery'
  if [ "$hook" = prerm ]; then
    ! grep -qx 'devmon disable' "$DEVMON_TEST_LIFECYCLE_LOG" || fail 'ubus stop failure continued removal'
  fi
  DEVMON_TEST_LIFECYCLE_FAIL_UBUS=""
  run_hook "$hook" || fail "$hook ubus retry failed"
  grep -qx "$operation" "$WORK/accepted" || fail "$hook retry skipped actual procd boundary"
done
printf 'full procd package set/delete failures and retries PASS\n'

DEVMON_TEST_LIFECYCLE_FAIL_OWNER=devmon-policy.sh
: > "$DEVMON_TEST_LIFECYCLE_LOG"
IPKG_INSTROOT=/offline PATH="$WORK/bin:$PATH" sh "$WORK/postinst"
IPKG_INSTROOT=/offline PATH="$WORK/bin:$PATH" sh "$WORK/prerm"
[ ! -s "$DEVMON_TEST_LIFECYCLE_LOG" ] || fail 'offline hooks reached host actions'
printf 'package lifecycle tests PASSED\n'

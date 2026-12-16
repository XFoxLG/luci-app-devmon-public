-- Unit tests for devmon.identity. Run with: lua5.1 tests/identity-tests.lua
--
-- The rotation fixture uses synthetic observations for a device whose MAC and IP change
-- while its hostname remains stable. The registry should retain one row.

local script_dir = arg[0]:match("^(.*)[/\\][^/\\]*$") or "."
local identity = dofile(script_dir .. "/../ipk/data/usr/lib/lua/devmon/identity.lua")

local checks_run = 0
local failures = {}

local function check(condition, label)
    checks_run = checks_run + 1
    if not condition then
        failures[#failures + 1] = label
    end
end

local function check_equal(actual, expected, label)
    checks_run = checks_run + 1
    if actual ~= expected then
        failures[#failures + 1] = string.format("%s (got %s, want %s)",
            label, tostring(actual), tostring(expected))
    end
end

-- ------------------------------------------------------- MAC classification --
-- The locally-administered bit is bit 1 of the first octet. Every second hex
-- digit in {2,3,6,7,a,b,e,f} sets it. These are synthetic addresses for the fixture.

local randomized_macs = {
    "02:00:00:00:00:07", "02:00:00:00:00:08", "02:00:00:00:00:09",
    "02:00:00:00:00:20", "02:00:00:00:00:21", "02:00:00:00:00:22",
    "02:00:00:00:00:23", "02:00:00:00:00:24", "02:00:00:00:00:25",
    "02:00:00:00:00:10", "02:00:00:00:00:11", "02:00:00:00:00:12",
    "02:00:00:00:00:13", "02:00:00:00:00:14", "02:00:00:00:00:15",
    "02:00:00:00:00:16", "02:00:00:00:00:17", "02:00:00:00:00:18",
    "02:00:00:00:00:19", "02:00:00:00:00:26",
}
for _, mac in ipairs(randomized_macs) do
    check(identity.is_locally_administered(mac) == true,
        "should be detected as randomized: " .. mac)
    check(identity.is_real_oui_mac(mac) == false,
        "randomized MAC must not count as real OUI: " .. mac)
end

local real_macs = {
    "00:00:00:00:00:01", "00:00:00:00:00:02", "00:00:00:00:00:03",
    "00:00:00:00:00:04", "00:00:00:00:00:05", "00:00:00:00:00:06",
    "00:00:00:00:00:07", "00:00:00:00:00:08", "00:00:00:00:00:09",
    "00:00:00:00:00:10",
}
for _, mac in ipairs(real_macs) do
    check(identity.is_locally_administered(mac) == false,
        "should be detected as real OUI: " .. mac)
    check(identity.is_real_oui_mac(mac) == true,
        "real MAC must count as real OUI: " .. mac)
end

check_equal(identity.normalize_mac("00:00:00:00:00:01"), "00:00:00:00:00:01", "normalize passthrough")
check_equal(identity.normalize_mac("02:00:00:00:00:01"), "02:00:00:00:00:01", "normalize lowercases")
check_equal(identity.normalize_mac("-"), nil, "dash is not a MAC")
check_equal(identity.normalize_mac("*"), nil, "star is not a MAC")
check_equal(identity.normalize_mac(""), nil, "empty is not a MAC")
check_equal(identity.normalize_mac("00:11:22:10:00"), nil, "short MAC rejected")
check_equal(identity.is_locally_administered("nonsense"), nil, "garbage yields nil, not false")

-- ------------------------------------------------------------ hostname rules --
check_equal(identity.normalize_hostname("synthetichost-b"), "synthetichost-b", "valid hostname kept")
check_equal(identity.normalize_hostname("*"), nil, "star hostname rejected")
check_equal(identity.normalize_hostname("(unnamed)"), nil, "placeholder rejected")
check_equal(identity.normalize_hostname(""), nil, "empty hostname rejected")
check_equal(identity.normalize_hostname("bad name"), nil, "space in hostname rejected")
check_equal(identity.normalize_hostname("semi;colon"), nil, "shell metachar rejected")
check_equal(identity.normalize_hostname(string.rep("a", 64)), nil, "overlong hostname rejected")
check_equal(identity.normalize_hostname("fixture_host_c7"),
    "fixture_host_c7", "underscores and digits allowed")

-- ------------------------------------------------------------ anchor choice --
local mac_anchor = identity.select_anchor({
    mac = "00:11:22:10:20:01", ip = "192.0.2.10", hostname = "synthetichost-c",
})
check_equal(mac_anchor.kind, identity.ANCHOR_MAC, "real MAC anchors on MAC")
check_equal(mac_anchor.confidence, identity.CONFIDENCE_HIGH, "real MAC is high confidence")

local hostname_anchor = identity.select_anchor({
    mac = "02:00:00:00:00:07", ip = "192.0.2.64", hostname = "synthetichost-a",
})
check_equal(hostname_anchor.kind, identity.ANCHOR_HOSTNAME,
    "randomized MAC falls back to hostname")
check_equal(hostname_anchor.confidence, identity.CONFIDENCE_MEDIUM,
    "hostname anchor is medium confidence")

-- Five fixture leases have no hostname; they must degrade, not error.
local ip_anchor = identity.select_anchor({
    mac = "02:00:00:00:00:11", ip = "192.0.2.127", hostname = "*",
})
check_equal(ip_anchor.kind, identity.ANCHOR_IP, "randomized MAC + no hostname anchors on IP")
check_equal(ip_anchor.confidence, identity.CONFIDENCE_LOW, "IP anchor is low confidence")

-- A duplicated hostname must never be used, or a rule lands on another device.
local collision_anchor = identity.select_anchor({
    mac = "02:00:00:00:00:07", ip = "192.0.2.64",
    hostname = "syntheticphone", hostname_occurrences = 2,
})
check_equal(collision_anchor.kind, identity.ANCHOR_IP, "hostname collision degrades to IP")
check_equal(collision_anchor.reason, "hostname-collision", "collision reason reported")

local no_anchor = identity.select_anchor({ mac = "-", ip = "bad", hostname = "*" })
check_equal(no_anchor, nil, "nothing usable yields nil")

-- ----------------------------------------------------------------- device_id --
local id_from_mac = identity.build_device_id(mac_anchor)
check_equal(id_from_mac, "mac:001122102001", "MAC device_id strips colons")
check_equal(identity.build_device_id(hostname_anchor), "hostname:synthetichost-a",
    "hostname device_id lowercased")
check_equal(identity.build_device_id(ip_anchor), "ip:192-0-2-127",
    "IP device_id uses dashes so it stays one token")

local parsed = identity.parse_device_id("mac:001122102001")
check_equal(parsed and parsed.kind, "mac", "device_id parses back to kind")
check_equal(identity.parse_device_id(""), nil, "empty device_id rejected")
check_equal(identity.parse_device_id("bogus:xx"), nil, "unknown kind rejected")
check_equal(identity.parse_device_id("mac:has spaces"), nil, "spaces rejected")
check_equal(identity.parse_device_id("mac:" .. string.rep("a", 128)), nil,
    "overlong device_id rejected")

-- ------------------------------------------------ synthetic rotation ------
-- Hostname-anchored device changes MAC and IP simultaneously. The device_id and
-- the registry row must survive, with the new address recorded.
local registry = identity.parse_registry({})

local before_entry = identity.record_observation(registry, {
    mac = "02:00:00:00:00:09", ip = "192.0.2.75", hostname = "syntheticdevice-a",
}, 1000)
check_equal(before_entry.device_id, "hostname:syntheticdevice-a", "pre-rotation device_id")
check_equal(before_entry.last_ip, "192.0.2.75", "pre-rotation IP recorded")

local after_entry, change_note = identity.record_observation(registry, {
    mac = "02:00:00:00:00:26", ip = "192.0.2.66", hostname = "syntheticdevice-a",
}, 2000)
check_equal(after_entry.device_id, "hostname:syntheticdevice-a",
    "device_id is stable across the rotation")
check_equal(after_entry.last_mac, "02:00:00:00:00:26", "new MAC recorded")
check_equal(after_entry.last_ip, "192.0.2.66", "new IP recorded")
check_equal(after_entry.mac_history_count, 2, "rotation counted")
check(change_note and change_note:find("mac"), "change note mentions mac")
check(change_note and change_note:find("ip"), "change note mentions ip")

local registry_size = 0
for _ in pairs(registry.entries) do registry_size = registry_size + 1 end
check_equal(registry_size, 1, "rotation must not create a second entry")

-- A repeat of the same observation reports no change, which is what keeps the
-- engine from rewriting flash and kernel state on every lease renewal.
local _, unchanged_note = identity.record_observation(registry, {
    mac = "02:00:00:00:00:26", ip = "192.0.2.66", hostname = "syntheticdevice-a",
}, 2100)
check_equal(unchanged_note, "unchanged", "identical observation reports unchanged")

-- ------------------------------------------------------- row serialization ---
local row = identity.entry_to_registry_row(after_entry)
check(not row:find("\n"), "row contains no newline")
check_equal(select(2, row:gsub("\t", "")), 8, "row has exactly 9 fields")
local round_trip = identity.registry_row_to_entry(row)
check_equal(round_trip.device_id, after_entry.device_id, "round trip keeps device_id")
check_equal(round_trip.last_mac, after_entry.last_mac, "round trip keeps MAC")
check_equal(round_trip.mac_history_count, 2, "round trip keeps rotation count")
check_equal(identity.registry_row_to_entry("short\trow"), nil, "malformed row rejected")

-- A hostname carrying a tab would split into bogus fields; the writer strips it.
local injected = identity.entry_to_registry_row({
    device_id = "hostname:x", anchor_kind = "hostname", anchor_value = "x",
    last_mac = "00:00:00:00:00:01", last_ip = "192.0.2.5",
    hostname = "evil\tname\nrow", first_seen = 1, last_seen = 2,
    mac_history_count = 1,
})
check_equal(select(2, injected:gsub("\t", "")), 8, "separator injection cannot add fields")
check(not injected:find("\n"), "separator injection cannot add rows")

-- ------------------------------------------------------------ resolution -----
-- Resolution is lease-first by design: the registry is only a fallback for a
-- device that is absent from the lease file right now. Passing the leases in is
-- therefore part of the contract, not an optional extra.
local leases_after_rotation = identity.parse_lease_lines({
    "1789616901 02:00:00:00:00:26 192.0.2.66 syntheticdevice-a 01:02:03:04:05:26",
    "1789610348 02:00:00:00:00:07 192.0.2.64 synthetichost-a 01:02:03:04:05:07",
})
local resolved = identity.resolve_device(registry, "hostname:syntheticdevice-a", leases_after_rotation)
check_equal(resolved and resolved.ip, "192.0.2.66", "resolve returns current IP")
check_equal(resolved and resolved.mac, "02:00:00:00:00:26", "resolve returns current MAC")
check_equal(resolved and resolved.source, "lease", "a present device resolves from the lease")
check_equal(identity.resolve_device(registry, "hostname:nonexistent", leases_after_rotation),
    nil, "unknown device resolves to nil")

-- With no lease present, the last known address is still reported, but the
-- source says so instead of pretending the reading is live.
local from_registry = identity.resolve_device(registry, "hostname:syntheticdevice-a", {})
check_equal(from_registry and from_registry.ip, "192.0.2.66", "registry fallback keeps last IP")
check_equal(from_registry and from_registry.source, "registry", "fallback labels its source")

-- A MAC anchor resolves through the lease that currently carries that MAC.
identity.record_observation(registry, {
    mac = "00:11:22:10:20:01", ip = "192.0.2.10", hostname = "synthetichost-c",
}, 2200)
local mac_resolved = identity.resolve_device(registry, "mac:001122102001",
    identity.parse_lease_lines({
        "0 00:11:22:10:20:01 192.0.2.10 synthetichost-c 01:02:03:04:05:06",
    }))
check_equal(mac_resolved and mac_resolved.ip, "192.0.2.10", "MAC anchor resolves to its lease IP")

-- Two devices now answering to one hostname must refuse to resolve rather than
-- pick one, otherwise a rule silently lands on the wrong device.
local collided_leases = identity.parse_lease_lines({
    "1 02:00:00:00:00:30 192.0.2.30 syntheticphone 01:02:03:04:05:30",
    "2 02:00:00:00:00:31 192.0.2.31 syntheticphone 01:02:03:04:05:31",
})
local collided, collide_reason = identity.resolve_device(registry, "hostname:syntheticphone", collided_leases)
check_equal(collided, nil, "hostname collision refuses to resolve")
check_equal(collide_reason, "hostname-collision", "collision reason surfaced to the caller")

-- ------------------------------------------------------------- lease parsing --
local parsed_leases = identity.parse_lease_lines({
    "1789610348 02:00:00:00:00:07 192.0.2.64 synthetichost-a 01:02:03:04:05:07",
    "1789548436 02:00:00:00:00:23 192.0.2.73 * 00:00:00:00:00:10",
    "garbage",
})
check_equal(#parsed_leases, 2, "unparseable lease line is dropped, not guessed at")
check_equal(parsed_leases[1].mac, "02:00:00:00:00:07", "lease MAC parsed")
check_equal(parsed_leases[1].ip, "192.0.2.64", "lease IP parsed")
check_equal(parsed_leases[1].hostname, "synthetichost-a", "lease hostname parsed")
check_equal(identity.normalize_hostname(parsed_leases[2].hostname), nil,
    "star hostname normalizes to nil")

-- Hostname counting is what feeds collision detection upstream of anchoring.
local counts = identity.count_hostnames(collided_leases)
check_equal(counts["syntheticphone"], 2, "duplicate hostname counted twice")

-- --------------------------------------------------------------- eviction ----
-- The registry lives on flash and must stay bounded. Oldest last_seen goes.
local big_registry = identity.parse_registry({})
for index = 1, identity.MAX_ENTRIES + 40 do
    identity.record_observation(big_registry, {
        mac = string.format("02:00:00:%02x:%02x:%02x",
            math.floor(index / 65536) % 256, math.floor(index / 256) % 256, index % 256),
        ip = string.format("198.51.%d.%d", math.floor(index / 256) % 256, index % 256),
        hostname = "device-" .. index,
    }, 1000 + index)
end
local rows = identity.serialize_registry(big_registry)
check(#rows <= identity.MAX_ENTRIES,
    string.format("registry capped at %d rows (got %d)", identity.MAX_ENTRIES, #rows))
local total_bytes = 0
for _, line in ipairs(rows) do total_bytes = total_bytes + #line + 1 end
check(total_bytes <= identity.MAX_REGISTRY_BYTES, "registry stays within byte cap")
local kept_newest = false
for _, line in ipairs(rows) do
    if line:find("device%-" .. tostring(identity.MAX_ENTRIES + 40)) then kept_newest = true end
end
check(kept_newest, "most recently seen entry is retained")
local dropped_oldest = true
for _, line in ipairs(rows) do
    if line:find("device%-1\t") then dropped_oldest = false end
end
check(dropped_oldest, "least recently seen entry is evicted")

-- ------------------------------------------------------------------ CLI ------
-- The shell script talks to this module over stdin/stdout only, so the tagged
-- protocol is part of the contract and gets tested directly.
local update_output = identity.run_cli("update", {
    "N\t5000",
    "L\t1789610348 00:00:00:00:00:01 192.0.2.10 synthetichost-c 01:02:03:04:05:06",
    "L\t1789610130 02:00:00:00:00:26 192.0.2.65 synthetichost-b 00:00:00:00:00:11",
    "L\t1789610043 02:00:00:00:00:11 192.0.2.127 * 00:00:00:00:00:12",
})
local saw_changed_line, data_rows = false, 0
for _, line in ipairs(update_output) do
    if line:find("^CHANGED") then saw_changed_line = true else data_rows = data_rows + 1 end
end
check(saw_changed_line, "update mode reports a CHANGED count")
check_equal(data_rows, 3, "update mode emits one row per lease")

local id_kinds = {}
for _, line in ipairs(update_output) do
    local device_id = line:match("^([^\t]+)")
    if device_id and not line:find("^CHANGED") then
        id_kinds[device_id:match("^(%a+):")] = true
    end
end
check(id_kinds["mac"], "real-MAC lease anchored on MAC")
check(id_kinds["hostname"], "randomized-MAC lease with hostname anchored on hostname")
check(id_kinds["ip"], "randomized-MAC lease without hostname anchored on IP")

-- Duplicate hostnames arriving in one batch must both degrade to IP anchors
-- rather than collapsing two devices into a single entry.
local collision_output = identity.run_cli("update", {
    "N\t6000",
    "L\t1 02:00:00:00:00:07 192.0.2.64 syntheticphone 01:02:03:04:05:07",
    "L\t2 02:00:00:00:00:13 192.0.2.123 syntheticphone 00:00:00:00:00:13",
})
local collision_ids = {}
for _, line in ipairs(collision_output) do
    if not line:find("^CHANGED") then
        collision_ids[#collision_ids + 1] = line:match("^([^\t]+)")
    end
end
check_equal(#collision_ids, 2, "colliding hostnames stay two devices")
for _, device_id in ipairs(collision_ids) do
    check(device_id:find("^ip:"), "colliding hostname anchored on IP, got " .. device_id)
end

local resolve_output = identity.run_cli("resolve", {
    "D\thostname:synthetichost-b",
    "R\thostname:synthetichost-b\thostname\tsynthetichost-b\t02:00:00:00:00:26\t192.0.2.65\tsynthetichost-b\t1\t2\t1",
})
check_equal(#resolve_output, 1, "resolve emits one line per requested device")
check(resolve_output[1]:find("192.0.2.65"), "resolve output carries the IP")
check(resolve_output[1]:find("02:00:00:00:00:26"), "resolve output carries the MAC")

-- An unresolvable entry must produce an explicit error line carrying a reason.
-- Dropping the line instead would let a rule that enforces nothing look
-- indistinguishable from one that was never requested.
local missing_output = identity.run_cli("resolve", { "D\thostname:ghost" })
check_equal(#missing_output, 1, "unresolvable device still produces a line")
check(missing_output[1]:find("^ERR\t"), "unresolvable device is marked as an error")
check(missing_output[1]:find("hostname:ghost", 1, true),
    "error line names the device that could not be resolved")
local missing_reason = missing_output[1]:match("^ERR\t[^\t]+\t(.+)$")
check(missing_reason and #missing_reason > 0 and missing_reason ~= "nil",
    "error line carries a machine-readable reason, got " .. tostring(missing_reason))

-- ------------------------------------------------------------------ report ---
if #failures == 0 then
    print(string.format("identity: %d checks passed", checks_run))
else
    print(string.format("identity: %d checks, %d FAILED", checks_run, #failures))
    for _, label in ipairs(failures) do print("  FAIL: " .. label) end
    os.exit(1)
end

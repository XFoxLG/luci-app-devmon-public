-- Unit tests for devmon/policy.lua. Pure Lua 5.1, no external test framework.
-- Run: lua tests/policy-lua-tests.lua <path-to-policy.lua>
--
-- These cover the cases that motivated writing our own planner instead of
-- reusing eqosplus: dash ranges, midnight-crossing windows, overlap detection,
-- and class-minor collisions at two-digit rule indexes.
--
-- Two planner modes are exercised. The legacy planner (no mode) enforces
-- blocking only and refuses a rate rule with rate-not-enforced. The net planner
-- ("net") enforces the download half through MTK QDMA hardware queues, so it
-- accepts down_kbit, assigns each rule one queue out of the probed pool, and
-- refuses up_kbit because the hardware path structurally cannot carry it. Both
-- refusals are asserted here, not just described.

local policy_path = arg[1] or "../ipk/data/usr/lib/lua/devmon/policy.lua"
local policy = dofile(policy_path)

local failures = 0
local checks = 0

local function check(condition, label, detail)
    checks = checks + 1
    if not condition then
        failures = failures + 1
        print("FAIL: " .. label .. (detail and ("  [" .. tostring(detail) .. "]") or ""))
    end
end

local function check_equal(actual, expected, label)
    checks = checks + 1
    if actual ~= expected then
        failures = failures + 1
        print("FAIL: " .. label
            .. "  expected=" .. tostring(expected)
            .. " actual=" .. tostring(actual))
    end
end

-- ------------------------------------------------------------ address math ---

check_equal(policy.ipv4_to_number("0.0.0.0"), 0, "lowest address")
check_equal(policy.ipv4_to_number("192.0.2.1"), 3221225985, "typical address")
-- 255.255.255.255 exceeds signed 32-bit range; Lua 5.1 must hold it as a double.
check_equal(policy.ipv4_to_number("255.255.255.255"), 4294967295, "highest address")
check_equal(policy.number_to_ipv4(4294967295), "255.255.255.255", "roundtrip highest")
check_equal(policy.number_to_ipv4(3221225985), "192.0.2.1", "roundtrip typical")

check_equal(policy.ipv4_to_number("192.0.2.256"), nil, "octet over 255 rejected")
check_equal(policy.ipv4_to_number("192.168.1"), nil, "three octets rejected")
check_equal(policy.ipv4_to_number("029.1.1.1"), nil, "zero-padded octet rejected")
check_equal(policy.ipv4_to_number("192.0.2.1.1"), nil, "five octets rejected")
check_equal(policy.ipv4_to_number(" 192.0.2.1"), nil, "leading space rejected")

-- --------------------------------------------------------- target parsing ---

local single = policy.parse_target("192.0.2.10")
check(single ~= nil, "single address parses")
check_equal(single.kind, "ip", "single address kind")
check_equal(#single.blocks, 1, "single address block count")
check_equal(single.blocks[1].text, "192.0.2.10/32", "single address block text")

local prefix = policy.parse_target("192.0.2.0/24")
check_equal(prefix.kind, "cidr", "cidr kind")
check_equal(#prefix.blocks, 1, "cidr block count")
check_equal(prefix.blocks[1].text, "192.0.2.0/24", "cidr block text")
check_equal(prefix.first, policy.ipv4_to_number("192.0.2.0"), "cidr first address")
check_equal(prefix.last, policy.ipv4_to_number("192.0.2.255"), "cidr last address")

-- The two groups used by this fixture.
local group_one = policy.parse_target("192.0.2.64/26")
check_equal(group_one.blocks[1].text, "192.0.2.64/26", "group one normalizes")
check_equal(group_one.last, policy.ipv4_to_number("192.0.2.127"), "group one ends at .127")
local group_two = policy.parse_target("192.0.2.16/28")
check_equal(group_two.last, policy.ipv4_to_number("192.0.2.31"), "group two ends at .31")

-- A whole-subnet dash range must collapse to exactly one prefix.
local full_range = policy.parse_target("192.0.2.0-192.0.2.255")
check(full_range ~= nil, "full dash range parses")
check_equal(full_range.kind, "range", "dash range kind")
check_equal(#full_range.blocks, 1, "full dash range is one block")
check_equal(full_range.blocks[1].text, "192.0.2.0/24", "full dash range collapses to /24")

-- Last-octet shorthand must behave identically.
local shorthand = policy.parse_target("192.0.2.0-255")
check(shorthand ~= nil, "shorthand range parses")
check_equal(#shorthand.blocks, 1, "shorthand is one block")
check_equal(shorthand.blocks[1].text, "192.0.2.0/24", "shorthand collapses to /24")

-- An unaligned range needs several blocks; they must tile it exactly.
local unaligned = policy.parse_target("192.0.2.10-192.0.2.200")
check(unaligned ~= nil, "unaligned range parses")
check_equal(unaligned.first, policy.ipv4_to_number("192.0.2.10"), "unaligned first")
check_equal(unaligned.last, policy.ipv4_to_number("192.0.2.200"), "unaligned last")
local covered = 0
local previous_end = nil
local contiguous = true
for _, block in ipairs(unaligned.blocks) do
    covered = covered + (block.last - block.first + 1)
    if previous_end and block.first ~= previous_end + 1 then contiguous = false end
    previous_end = block.last
end
check_equal(covered, 191, "unaligned blocks cover every address once")
check(contiguous, "unaligned blocks are contiguous")
check_equal(unaligned.blocks[1].first, unaligned.first, "tiling starts at range start")
check_equal(previous_end, unaligned.last, "tiling ends at range end")

-- Single-address range.
local one_address_range = policy.parse_target("192.0.2.5-192.0.2.5")
check_equal(#one_address_range.blocks, 1, "single-address range is one block")
check_equal(one_address_range.blocks[1].text, "192.0.2.5/32", "single-address range is /32")

-- Rejections.
check_equal(policy.parse_target(""), nil, "empty target rejected")
check_equal(policy.parse_target("192.0.2.200-192.0.2.10"), nil, "reversed range rejected")
check_equal(policy.parse_target("192.0.2.0/33"), nil, "prefix over 32 rejected")
check_equal(policy.parse_target("192.0.2.0-10-20"), nil, "double dash rejected")
check_equal(policy.parse_target("192.0.2.0-300"), nil, "shorthand over 255 rejected")
check_equal(policy.parse_target("02:00:00:10:00:01"), nil, "mac address rejected")
check_equal(policy.parse_target("192.0.2.0; rm -rf /"), nil, "injection attempt rejected")
-- A range spanning the whole address space would need far more than the block
-- cap, so it must be refused rather than emitting thousands of filters.
check_equal(policy.parse_target("0.0.0.1-255.255.255.254"), nil, "oversized range rejected")

-- Host bits set in a prefix are normalized, and reported rather than hidden.
local host_bits = policy.parse_target("192.0.2.70/26")
check_equal(host_bits.blocks[1].text, "192.0.2.64/26", "host bits normalized down")
check_equal(host_bits.host_bits_were_set, true, "host bits flagged")

-- ------------------------------------------------------------ time windows ---

check_equal(policy.time_to_minutes("00:00"), 0, "midnight is zero minutes")
check_equal(policy.time_to_minutes("13:43"), 823, "afternoon minutes")
check_equal(policy.time_to_minutes("23:59"), 1439, "last minute of day")
check_equal(policy.time_to_minutes("24:00"), nil, "hour 24 rejected")
check_equal(policy.time_to_minutes("12:60"), nil, "minute 60 rejected")
check_equal(policy.time_to_minutes("1234"), nil, "missing colon rejected")

-- This is the exact eqosplus defect: a 22:00-06:00 window must be active at
-- 23:00 and 01:00, and inactive at midday.
local night_start = policy.time_to_minutes("22:00")
local night_end = policy.time_to_minutes("06:00")
check(policy.is_window_active(night_start, night_end, policy.time_to_minutes("23:00")),
    "midnight-crossing window active at 23:00")
check(policy.is_window_active(night_start, night_end, policy.time_to_minutes("01:00")),
    "midnight-crossing window active at 01:00")
check(not policy.is_window_active(night_start, night_end, policy.time_to_minutes("12:00")),
    "midnight-crossing window inactive at noon")
check(policy.is_window_active(night_start, night_end, night_start),
    "window active exactly at start")
check(not policy.is_window_active(night_start, night_end, night_end),
    "window inactive exactly at end")

-- The live group-two window.
local day_start = policy.time_to_minutes("13:00")
local day_end = policy.time_to_minutes("23:00")
check(policy.is_window_active(day_start, day_end, policy.time_to_minutes("13:43")),
    "daytime window active inside")
check(not policy.is_window_active(day_start, day_end, policy.time_to_minutes("12:59")),
    "daytime window inactive before")
check(not policy.is_window_active(day_start, day_end, policy.time_to_minutes("23:00")),
    "daytime window inactive at end boundary")
check(policy.is_window_active(0, 0, 0), "equal start and end means all day")
check(policy.is_window_active(0, 0, 900), "all-day window active at any minute")

-- ------------------------------------------------------------------- days ---

local every_day = policy.parse_days("0")
check(every_day.every_day, "zero means every day")
check(policy.is_day_active(every_day, 3), "every day matches wednesday")
local weekdays = policy.parse_days("1,2,3,4,5")
check(policy.is_day_active(weekdays, 5), "weekday list matches friday")
check(not policy.is_day_active(weekdays, 6), "weekday list excludes saturday")
check_equal(policy.parse_days("8"), nil, "weekday 8 rejected")
check_equal(policy.parse_days("1,x"), nil, "non-numeric weekday rejected")

-- -------------------------------------------------------- class minor math ---

-- eqosplus derived ids by digit extraction, which collided past index 9.
-- Distinct indexes must map to distinct, non-reserved minors.
local seen_minors = {}
local minor_collision = false
for index = 0, 40 do
    local minor = policy.classid_minor_for(index)
    if seen_minors[minor] then minor_collision = true end
    seen_minors[minor] = true
    check(minor ~= 1 and minor ~= 2, "minor avoids reserved classes at index " .. index)
end
check(not minor_collision, "no class minor collisions across 41 indexes")
check_equal(policy.classid_minor_for(0), 10, "index 0 minor")
check_equal(policy.classid_minor_for(12), 130, "two-digit index minor")

-- 1:99 is the shaper's fixed exempt class, and it is part of the steady-state
-- comparison's skip list. A rule that happened to land on 99 would be counted
-- as scaffold, so the planner must never emit it -- and that must stay true
-- past the index range the UI can produce.
local minor99
for index = 0, 400 do
    if policy.classid_minor_for(index) == 99 then minor99 = index end
end
check(minor99 == nil, "planner never emits the reserved exempt minor 99")

-- ---------------------------------------------------------------- overlap ---

local function planned(index, target, enable)
    local rule = policy.plan_rule({
        index = index, enable = enable or "1", target = target,
        down_kbit = "1000", up_kbit = "0", block = "0",
        time_start = "00:00", time_end = "00:00", days = "0", name = "r",
    }, 0, 1, "net")
    return rule
end

-- The two real groups are disjoint and must both be accepted.
local disjoint = { planned(0, "192.0.2.64/26"), planned(1, "192.0.2.16/28") }
check_equal(policy.find_overlap(disjoint), nil, "real disjoint groups accepted")

-- A prefix containing a single address is an overlap even though the text differs.
local overlapping = { planned(0, "192.0.2.0/24"), planned(1, "192.0.2.10") }
check(policy.find_overlap(overlapping) ~= nil, "prefix containing address detected")

-- A dash range overlapping a CIDR must also be caught.
local mixed = { planned(0, "192.0.2.0/26"), planned(1, "192.0.2.10-192.0.2.20") }
check(policy.find_overlap(mixed) ~= nil, "dash range overlapping cidr detected")

-- Adjacent but non-overlapping ranges are fine.
local adjacent = { planned(0, "192.0.2.0-192.0.2.31"), planned(1, "192.0.2.32-192.0.2.63") }
check_equal(policy.find_overlap(adjacent), nil, "adjacent ranges accepted")

-- A disabled rule cannot conflict with an enabled one.
local with_disabled = { planned(0, "192.0.2.0/24"), planned(1, "192.0.2.10", "0") }
check_equal(policy.find_overlap(with_disabled), nil, "disabled rule ignored for overlap")

-- ------------------------------------------------------- rule-level checks ---

local no_effect = policy.plan_rule({
    index = 0, enable = "1", target = "192.0.2.10",
    down_kbit = "0", up_kbit = "0", block = "0",
    time_start = "00:00", time_end = "00:00", days = "0", name = "",
}, 0, 1)
check_equal(no_effect, nil, "rule with no cap and no block rejected")

-- Blocking with zero rates is a valid rule: block is its own action.
local block_only = policy.plan_rule({
    index = 0, enable = "1", target = "192.0.2.10",
    down_kbit = "0", up_kbit = "0", block = "1",
    time_start = "00:00", time_end = "00:00", days = "0", name = "",
}, 0, 1)
check(block_only ~= nil, "block-only rule accepted")
check_equal(block_only.blocks_internet, true, "block flag preserved")
check_equal(block_only.down_kbit, 0, "block-only keeps zero download cap")

local bad_rate = policy.plan_rule({
    index = 0, enable = "1", target = "192.0.2.10",
    down_kbit = "12.5", up_kbit = "0", block = "0",
    time_start = "00:00", time_end = "00:00", days = "0", name = "",
}, 0, 1, "net")
check_equal(bad_rate, nil, "fractional rate rejected")

local huge_rate = policy.plan_rule({
    index = 0, enable = "1", target = "192.0.2.10",
    down_kbit = "999999999", up_kbit = "0", block = "0",
    time_start = "00:00", time_end = "00:00", days = "0", name = "",
}, 0, 1, "net")
check_equal(huge_rate, nil, "absurd rate rejected")

-- A rule outside its window is valid but not active.
local outside_window = policy.plan_rule({
    index = 0, enable = "1", target = "192.0.2.10",
    down_kbit = "1000", up_kbit = "0", block = "0",
    time_start = "13:00", time_end = "23:00", days = "0", name = "",
}, policy.time_to_minutes("09:00"), 1, "net")
check(outside_window ~= nil, "rule outside window still valid")
check_equal(outside_window.active, false, "rule outside window not active")

-- Refusals are per mode and name the reason, because the same saved rule is
-- valid under one engine and unenforceable under the other: the UI has to be
-- able to say which way it is instead of failing generically.
local legacy_rate, legacy_reason = policy.plan_rule({
    index = 0, enable = "1", target = "192.0.2.10",
    down_kbit = "1000", up_kbit = "0", block = "0",
    time_start = "00:00", time_end = "00:00", days = "0", name = "",
}, 0, 1)
check_equal(legacy_rate, nil, "legacy engine refuses a rate rule")
check_equal(legacy_reason, "rate-not-enforced", "legacy refusal names the reason")

local net_rate = policy.plan_rule({
    index = 0, enable = "1", target = "192.0.2.10",
    down_kbit = "1000", up_kbit = "0", block = "0",
    time_start = "00:00", time_end = "00:00", days = "0", name = "",
}, 0, 1, "net")
check(net_rate ~= nil, "net engine accepts a download cap")
check_equal(net_rate.down_kbit, 1000, "download cap survives validation")

local net_upload, net_upload_reason = policy.plan_rule({
    index = 0, enable = "1", target = "192.0.2.10",
    down_kbit = "0", up_kbit = "1000", block = "0",
    time_start = "00:00", time_end = "00:00", days = "0", name = "",
}, 0, 1, "net")
check_equal(net_upload, nil, "net engine refuses an upload cap")
check_equal(net_upload_reason, "upload-cap-unsupported", "upload refusal names the reason")

-- ---------------------------------------------------------------- CLI plan ---

-- run_plan(lines, mode, rate_pool). mode nil is the legacy planner: blocking
-- only, a rate rule refused with rate-not-enforced. mode "net" is the unified
-- engine: down_kbit is enforced through a hardware queue, so each active rate
-- rule consumes one qid from rate_pool, the list of queue ids the engine probed
-- as usable. The pool is a list rather than a count because a plan has to name
-- real queues: qid 0 belongs to every unmarked packet and the PPPQ port queues
-- are not ours to own, so a count would need a translation layer somewhere, and
-- that translation is exactly where a plan and the kernel drift apart.
local function run_plan(lines, mode, pool)
    local output = policy.run_cli(lines, mode, pool)
    local by_kind = { Q = {}, B = {}, E = {}, S = {}, C = {}, F = {} }
    for _, line in ipairs(output) do
        local kind = line:sub(1, 1)
        if by_kind[kind] then by_kind[kind][#by_kind[kind] + 1] = line end
    end
    return by_kind, output
end

local POOL = "6 7 8 9 10 11 12 13 14 15"

-- Two active rate rules take the first two queues in pool order, and net mode
-- installs no tc objects at all: the whole per-member class/filter path is gone.
local plan_kinds = run_plan({
    "T\t823\t2",
    "R\t0\t1\t198.51.100.64/26\t40000\t0\t0\t00:00\t00:00\t0\tgroup-one",
    "R\t1\t1\t198.51.100.16/28\t64000\t0\t0\t13:00\t23:00\t0\tgroup-two",
}, "net", POOL)
check_equal(#plan_kinds.Q, 2, "two hardware caps planned")
check_equal(#plan_kinds.C, 0, "net mode installs no tc classes")
check_equal(#plan_kinds.F, 0, "net mode installs no tc filters")
check_equal(#plan_kinds.E, 0, "no errors for valid disjoint plan")
check_equal(plan_kinds.S[1], "S\t2\t2\t0", "summary counts both active")
check_equal(plan_kinds.Q[1], "Q\t0\t6\t40000\t198.51.100.64/26",
    "first rule takes the first probed queue")
check_equal(plan_kinds.Q[2], "Q\t1\t7\t64000\t198.51.100.16/28",
    "second rule takes the second probed queue")

-- The same plan evaluated at 09:00 leaves group two inactive, so no queue is
-- claimed for it: which queue a plan names follows only the active rules.
local morning_kinds = run_plan({
    "T\t540\t2",
    "R\t0\t1\t198.51.100.64/26\t40000\t0\t0\t00:00\t00:00\t0\tgroup-one",
    "R\t1\t1\t198.51.100.16/28\t64000\t0\t0\t13:00\t23:00\t0\tgroup-two",
}, "net", POOL)
check_equal(#morning_kinds.Q, 1, "only the all-day rule claims a queue in the morning")
check_equal(morning_kinds.Q[1], "Q\t0\t6\t40000\t198.51.100.64/26",
    "the active rule keeps the first queue")
check_equal(morning_kinds.S[1], "S\t2\t1\t0", "summary counts one active")

-- A dash range produces one mark rule per expanded block, all into the one
-- queue the rule owns.
local range_kinds, range_output = run_plan({
    "T\t0\t1",
    "R\t0\t1\t198.51.100.10-192.0.2.200\t8000\t0\t0\t00:00\t00:00\t0\trange",
}, "net", POOL)
check(#range_kinds.Q > 1, "range rule expands to several queue marks", #range_kinds.Q)
local all_same_queue = true
for _, line in ipairs(range_kinds.Q) do
    if not line:match("^Q\t0\t6\t8000\t") then all_same_queue = false end
end
check(all_same_queue, "every expanded block marks into the one queue the rule owns")
check_equal(range_output[1]:match("^Q\t0\t6\t8000\t"), "Q\t0\t6\t8000\t",
    "the first range line is a Q line, not a leftover tc class line")

-- An invalid target is reported and does not stop valid rules.
local mixed_kinds = run_plan({
    "T\t0\t1",
    "R\t0\t1\t198.51.100.0-999\t8000\t0\t0\t00:00\t00:00\t0\tbad",
    "R\t1\t1\t203.0.113.210\t8000\t0\t0\t00:00\t00:00\t0\tgood",
}, "net", POOL)
check_equal(#mixed_kinds.E, 1, "invalid rule reported")
check_equal(#mixed_kinds.Q, 1, "valid rule still planned")
check(mixed_kinds.E[1]:find("invalid%-range%-end"), "error names the reason", mixed_kinds.E[1])

-- Conflicting download caps must not choose a winner by rule order. A
-- separate cap and both blocks still apply, including the block on a rule
-- whose cap conflicted.
local overlap_kinds = run_plan({
    "T\t0\t1",
    "R\t0\t1\t198.51.100.0/24\t8000\t0\t1\t00:00\t00:00\t0\twide",
    "R\t1\t1\t198.51.100.10\t1000\t0\t0\t00:00\t00:00\t0\tnarrow",
    "R\t2\t1\t203.0.113.210\t0\t0\t1\t00:00\t00:00\t0\tother-block",
    "R\t3\t1\t203.0.113.211\t2500\t0\t0\t00:00\t00:00\t0\tother-cap",
}, "net", POOL)
check_equal(table.concat(overlap_kinds.Q, "\n"), "Q\t3\t6\t2500\t203.0.113.211/32",
    "only the unrelated cap receives a queue")
check_equal(#overlap_kinds.B, 2, "rate conflict does not discard either block")
check_equal(table.concat(overlap_kinds.E, "\n"), "E\t0\toverlaps-rule-1\nE\t1\toverlaps-rule-0",
    "both conflicting caps report the conflict")
check_equal(overlap_kinds.S[1], "S\t4\t3\t2", "summary counts the retained actions")

-- An IP rule and a hostname rule resolve to the same address after a lease
-- change. Every saved rule keeps its source index, while enforcement installs
-- only one kernel row for duplicate selectors.
local shared_blocks = {
    "T\t0\t1",
    "R\t0\t1\t198.51.100.65\t0\t0\t1\t00:00\t00:00\t0\tip-block",
    "R\t1\t1\t\t0\t0\t1\t00:00\t00:00\t0\thost-block\thostname:test-phone\t198.51.100.65\t02:00:00:10:00:65",
    "R\t2\t1\t198.51.100.65/32\t0\t0\t1\t00:00\t00:00\t0\tduplicate",
    "R\t3\t1\t198.51.100.77\t0\t0\t1\t00:00\t00:00\t0\tother",
}
for _, engine_mode in ipairs({ "net", "legacy" }) do
    local kinds = run_plan(shared_blocks, engine_mode, POOL)
    check_equal(table.concat(kinds.B, "\n"), "B\t0\t198.51.100.65/32\t-"
        .. "\nB\t1\t198.51.100.65/32\t02:00:00:10:00:65"
        .. "\nB\t2\t198.51.100.65/32\t-\nB\t3\t198.51.100.77/32\t-",
        engine_mode .. " keeps all four rule origins including duplicate selectors")
    check_equal(kinds.S[1], "S\t4\t4\t0", engine_mode .. " accepts overlapping blocks")
end

-- A block rule emits B lines and no queue.
local block_kinds = run_plan({
    "T\t0\t1",
    "R\t0\t1\t198.51.100.50\t0\t0\t1\t00:00\t00:00\t0\tblocked",
}, "net", POOL)
check_equal(#block_kinds.B, 1, "block rule emits one block line")
check_equal(#block_kinds.Q, 0, "block rule emits no queue mark")
check_equal(block_kinds.B[1], "B\t0\t198.51.100.50/32\t-",
    "block line carries the prefix; group rule has no MAC, recorded as dash")

-- A device-aimed block rule pins the block to the resolved MAC so the rule
-- cannot latch onto whoever inherits the address after a rotation.
local device_block_kinds = run_plan({
    "T\t0\t1",
    "R\t0\t1\t\t0\t0\t1\t00:00\t00:00\t0\tphone\thostname:iqoo-z3\t198.51.100.65\t02:00:00:10:00:1f\t",
}, "net", POOL)
check_equal(#device_block_kinds.B, 1, "device block rule emits one block line")
check_equal(device_block_kinds.B[1], "B\t0\t198.51.100.65/32\t02:00:00:10:00:1f",
    "device block line pairs the address with the resolved MAC")

-- An unresolved device is reported with a reason instead of being planned
-- against a guessed address or silently dropped.
local unresolved_kinds = run_plan({
    "T\t0\t1",
    "R\t0\t1\t\t0\t0\t1\t00:00\t00:00\t0\tghost\thostname:ghost\t\t\tdevice-not-present",
}, "net", POOL)
check_equal(#unresolved_kinds.B, 0, "unresolved device plans no blocks")
check(unresolved_kinds.E[1] and unresolved_kinds.E[1]:match("device%-not%-present"),
    "unresolved device reports its reason")

-- A disabled rule is planned but never active.
local disabled_kinds = run_plan({
    "T\t0\t1",
    "R\t0\t0\t198.51.100.50\t8000\t0\t0\t00:00\t00:00\t0\toff",
}, "net", POOL)
check_equal(#disabled_kinds.Q, 0, "disabled rule plans nothing")
check_equal(disabled_kinds.S[1], "S\t1\t0\t0", "disabled rule is not an error")

-- Empty configuration is valid and yields an empty plan.
local empty_kinds = run_plan({ "T\t0\t1" }, "net", POOL)
check_equal(#empty_kinds.Q, 0, "empty config plans nothing")
check_equal(empty_kinds.S[1], "S\t0\t0\t0", "empty config summary")

-- The legacy engine refuses to plan a rate cap at all, and says why. This is
-- the guard that keeps a device cap from being saved into a configuration that
-- no engine applies.
local refused_kinds = run_plan({
    "T\t0\t1",
    "R\t0\t1\t198.51.100.10\t40000\t0\t0\t00:00\t00:00\t0\trate",
}, nil)
check_equal(#refused_kinds.Q, 0, "legacy mode plans no hardware cap")
check_equal(#refused_kinds.E, 1, "legacy mode reports the rate rule as refused")
check(refused_kinds.E[1]:find("rate%-not%-enforced"), "legacy refusal reason is explicit",
    refused_kinds.E[1])

-- Upload caps are structurally unenforceable here: an upload flow entry carries
-- fqos=0 and never enters the QoS port, so the whole
-- rule is refused rather than installing its download half silently.
local upload_kinds = run_plan({
    "T\t0\t1",
    "R\t0\t1\t198.51.100.10\t40000\t16000\t0\t00:00\t00:00\t0\tboth",
}, "net", POOL)
check_equal(#upload_kinds.E, 1, "upload cap refused")
check_equal(#upload_kinds.Q, 0, "a refused rule installs no queue")
check(upload_kinds.E[1]:find("upload%-cap%-unsupported"),
    "upload refusal names its reason", upload_kinds.E[1])

-- A box with no HNAT debugfs has no queue to hand out. The reason differs from
-- "ran out of queues" because what the operator can do about it differs.
local nohw_kinds = run_plan({
    "T\t0\t1",
    "R\t0\t1\t198.51.100.10\t40000\t0\t0\t00:00\t00:00\t0\trate",
}, "net", "")
check_equal(#nohw_kinds.Q, 0, "no queues, no cap")
check(nohw_kinds.E[1]:find("rate%-no%-hardware"), "missing hardware names its reason",
    nohw_kinds.E[1])

-- Running out of queues refuses exactly the rules that have none left; the
-- earlier ones stay planned and the summary counts the refusal.
local exhausted_kinds = run_plan({
    "T\t0\t1",
    "R\t0\t1\t198.51.100.10\t40000\t0\t0\t00:00\t00:00\t0\ta",
    "R\t1\t1\t198.51.100.11\t40000\t0\t0\t00:00\t00:00\t0\tb",
    "R\t2\t1\t198.51.100.12\t40000\t0\t0\t00:00\t00:00\t0\tc",
}, "net", "6 7")
check_equal(#exhausted_kinds.Q, 2, "two rules fit the two queues")
check_equal(#exhausted_kinds.E, 1, "the third rule is refused")
check(exhausted_kinds.E[1]:find("rate%-queue%-exhausted"), "exhaustion names its reason",
    exhausted_kinds.E[1])
check_equal(exhausted_kinds.S[1], "S\t3\t3\t1", "summary counts the refusal")

-- The queue list is validated rather than trusted: junk and qid 0 are dropped.
-- qid 0 belongs to every unmarked packet on the box, so a plan that marked a
-- device into it would cap traffic this plugin does not own.
local sanitized_kinds = run_plan({
    "T\t0\t1",
    "R\t0\t1\t198.51.100.10\t40000\t0\t0\t00:00\t00:00\t0\ta",
    "R\t1\t1\t198.51.100.11\t40000\t0\t0\t00:00\t00:00\t0\tb",
}, "net", "0 abc 6 99")
check_equal(#sanitized_kinds.Q, 1, "only the one valid queue is used")
check_equal(sanitized_kinds.Q[1], "Q\t0\t6\t40000\t198.51.100.10/32",
    "queue 6 taken out of a noisy list")
check_equal(#sanitized_kinds.E, 1, "the second rule is refused, not marked into qid 0")

-- A block-only rule is still planned under the legacy engine: blocking is the
-- supported action there, and the refusal above must not take blocking down.
local legacy_block = run_plan({
    "T\t0\t1",
    "R\t0\t1\t198.51.100.50\t0\t0\t1\t00:00\t00:00\t0\tblocked",
}, nil)
check_equal(#legacy_block.B, 1, "legacy still plans a block rule")
check_equal(#legacy_block.E, 0, "legacy block rule is not an error")

-- And the two actions coexist in one net-mode rule set.
local mixed_actions = run_plan({
    "T\t0\t1",
    "R\t0\t1\t198.51.100.10\t40000\t0\t0\t00:00\t00:00\t0\tcapped",
    "R\t1\t1\t198.51.100.11\t0\t0\t1\t00:00\t00:00\t0\tblocked",
}, "net", POOL)
check_equal(#mixed_actions.Q, 1, "cap planned alongside a block")
check_equal(#mixed_actions.B, 1, "block planned alongside a cap")
check_equal(mixed_actions.S[1], "S\t2\t2\t0", "both actions counted active")

print(string.format("%d checks, %d failures", checks, failures))
if failures > 0 then os.exit(1) end
print("policy.lua unit tests PASSED")

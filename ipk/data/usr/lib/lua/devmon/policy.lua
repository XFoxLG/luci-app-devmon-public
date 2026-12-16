-- devmon policy planner (pure Lua 5.1, no bitwise ops, no external libraries).
--
-- Two consumers share this one implementation so the UI can never accept an
-- expression the enforcement engine would silently drop:
--   1) required as a module by the LuCI controller (validation before save)
--   2) invoked as a CLI by devmon-policy.sh (turn UCI rows into a concrete plan)
--
-- Two engines consume this planner:
--   * legacy (`plan`): per-device rate caps are refused with rate-not-enforced,
--     because the legacy engines enforce blocking only. This is what an
--     upgraded router keeps running until the operator switches to engine=net.
--   * net (`plan-net <queue-pool>`): download caps are assigned a hardware
--     queue (qid) on the MTK QDMA block; per-device upload caps are refused
--     with upload-cap-unsupported because the hardware path structurally does
--     not carry upload flows (fqos=0 on those entries). A pool of 0 means
--     the box has no HNAT debugfs at all.
--
-- Why expressions are expanded here instead of being handed to the kernel:
-- `tc u32` accepts a single address with an optional prefix length, and this
-- router has no xt_iprange module, so a dash range such as
-- 192.0.2.10-192.0.2.200 cannot be enforced directly by either backend.
-- Expanding it into aligned CIDR blocks in software keeps the accepted input
-- wide while everything reaching the kernel stays a plain prefix.

local M = {}

M.MAX_BLOCKS_PER_RULE = 16
M.MAX_RULES = 32
M.MAX_KBIT = 10000000

local WEEKDAY_MIN = 1
local WEEKDAY_MAX = 7

local function trim(text)
    if type(text) ~= "string" then return "" end
    return (text:gsub("^%s+", ""):gsub("%s+$", ""))
end

-- Convert dotted-quad to a number. Returns nil when any octet is malformed,
-- out of range, or zero-padded (029 is rejected rather than read as octal).
function M.ipv4_to_number(address)
    if type(address) ~= "string" then return nil end
    local octets = { address:match("^(%d+)%.(%d+)%.(%d+)%.(%d+)$") }
    if #octets ~= 4 then return nil end
    local value = 0
    for index = 1, 4 do
        local text = octets[index]
        if #text > 1 and text:sub(1, 1) == "0" then return nil end
        if #text > 3 then return nil end
        local number = tonumber(text, 10)
        if not number or number < 0 or number > 255 then return nil end
        value = value * 256 + number
    end
    return value
end

function M.number_to_ipv4(value)
    if type(value) ~= "number" or value < 0 or value > 4294967295 then return nil end
    local remaining = math.floor(value)
    local octets = {}
    for index = 4, 1, -1 do
        octets[index] = remaining % 256
        remaining = math.floor(remaining / 256)
    end
    return string.format("%d.%d.%d.%d", octets[1], octets[2], octets[3], octets[4])
end

-- Size of the address block described by a prefix length, computed by repeated
-- multiplication because Lua 5.1 has no shift operators.
local function block_size_for_prefix(prefix_length)
    local size = 1
    for _ = 1, (32 - prefix_length) do size = size * 2 end
    return size
end

-- Lowest address of the block containing `value` at the given prefix length.
function M.network_address(value, prefix_length)
    local size = block_size_for_prefix(prefix_length)
    return value - (value % size)
end

-- Decompose an inclusive address range into the minimum number of
-- prefix-aligned CIDR blocks. Each step takes the largest block that both
-- starts exactly at the cursor and stays inside the range.
function M.range_to_cidr_blocks(first_number, last_number, max_blocks)
    if first_number > last_number then
        return nil, "range-start-after-end"
    end
    max_blocks = max_blocks or M.MAX_BLOCKS_PER_RULE
    local blocks = {}
    local cursor = first_number
    while cursor <= last_number do
        local size = 1
        local prefix_length = 32
        while prefix_length > 0 do
            local candidate_size = size * 2
            if cursor % candidate_size ~= 0 then break end
            if cursor + candidate_size - 1 > last_number then break end
            size = candidate_size
            prefix_length = prefix_length - 1
        end
        if #blocks >= max_blocks then
            return nil, "range-needs-too-many-blocks"
        end
        blocks[#blocks + 1] = {
            first = cursor,
            last = cursor + size - 1,
            prefix = prefix_length,
            text = M.number_to_ipv4(cursor) .. "/" .. tostring(prefix_length),
        }
        cursor = cursor + size
    end
    return blocks
end

-- Accepts a single address, a CIDR prefix, or a dash range in either the full
-- form (192.0.2.10-192.0.2.200) or the last-octet shorthand
-- (192.0.2.10-200). Returns a descriptor with the expanded blocks.
function M.parse_target(expression)
    local text = trim(expression)
    if text == "" then return nil, "empty-target" end
    if text:find("[^0-9%./%-]") then return nil, "invalid-characters" end

    local slash_position = text:find("/", 1, true)
    if slash_position then
        local address_text = text:sub(1, slash_position - 1)
        local prefix_text = text:sub(slash_position + 1)
        local address_number = M.ipv4_to_number(address_text)
        if not address_number then return nil, "invalid-address" end
        if not prefix_text:match("^%d+$") then return nil, "invalid-prefix" end
        local prefix_length = tonumber(prefix_text, 10)
        if prefix_length < 0 or prefix_length > 32 then return nil, "prefix-out-of-range" end
        local network_number = M.network_address(address_number, prefix_length)
        local size = block_size_for_prefix(prefix_length)
        return {
            kind = "cidr",
            input = text,
            normalized = M.number_to_ipv4(network_number) .. "/" .. tostring(prefix_length),
            host_bits_were_set = (network_number ~= address_number),
            first = network_number,
            last = network_number + size - 1,
            blocks = { {
                first = network_number,
                last = network_number + size - 1,
                prefix = prefix_length,
                text = M.number_to_ipv4(network_number) .. "/" .. tostring(prefix_length),
            } },
        }
    end

    local dash_position = text:find("-", 1, true)
    if dash_position then
        local first_text = text:sub(1, dash_position - 1)
        local second_text = text:sub(dash_position + 1)
        if second_text:find("-", 1, true) then return nil, "multiple-dashes" end
        local first_number = M.ipv4_to_number(first_text)
        if not first_number then return nil, "invalid-range-start" end

        local last_number
        if second_text:match("^%d+$") then
            -- Shorthand: only the final octet is given, so reuse the first
            -- three octets of the start address.
            if #second_text > 1 and second_text:sub(1, 1) == "0" then
                return nil, "invalid-range-end"
            end
            local final_octet = tonumber(second_text, 10)
            if not final_octet or final_octet > 255 then return nil, "invalid-range-end" end
            last_number = first_number - (first_number % 256) + final_octet
        else
            last_number = M.ipv4_to_number(second_text)
            if not last_number then return nil, "invalid-range-end" end
        end

        if first_number > last_number then return nil, "range-start-after-end" end
        local blocks, block_error = M.range_to_cidr_blocks(first_number, last_number)
        if not blocks then return nil, block_error end
        return {
            kind = "range",
            input = text,
            normalized = M.number_to_ipv4(first_number) .. "-" .. M.number_to_ipv4(last_number),
            first = first_number,
            last = last_number,
            blocks = blocks,
        }
    end

    local single_number = M.ipv4_to_number(text)
    if not single_number then return nil, "invalid-address" end
    return {
        kind = "ip",
        input = text,
        normalized = text .. "/32",
        first = single_number,
        last = single_number,
        blocks = { {
            first = single_number,
            last = single_number,
            prefix = 32,
            text = text .. "/32",
        } },
    }
end

-- "HH:MM" to minutes since midnight; nil when malformed.
function M.time_to_minutes(text)
    if type(text) ~= "string" then return nil end
    local hour_text, minute_text = text:match("^(%d%d?):(%d%d)$")
    if not hour_text then return nil end
    local hour = tonumber(hour_text, 10)
    local minute = tonumber(minute_text, 10)
    if hour > 23 or minute > 59 then return nil end
    return hour * 60 + minute
end

-- Single predicate for both the daemon and the UI preview, so a window can
-- never be considered active by one component and inactive by the other.
-- Equal start and end means "all day"; a window whose end is smaller than its
-- start crosses midnight and is treated as the union of both sides.
function M.is_window_active(start_minutes, end_minutes, now_minutes)
    if start_minutes == end_minutes then return true end
    if start_minutes < end_minutes then
        return now_minutes >= start_minutes and now_minutes < end_minutes
    end
    return now_minutes >= start_minutes or now_minutes < end_minutes
end

function M.parse_days(text)
    local trimmed = trim(text)
    if trimmed == "" or trimmed == "0" then return { every_day = true } end
    local days = {}
    for piece in trimmed:gmatch("[^,]+") do
        local day_text = trim(piece)
        if not day_text:match("^%d$") then return nil, "invalid-weekday" end
        local day = tonumber(day_text, 10)
        if day < WEEKDAY_MIN or day > WEEKDAY_MAX then return nil, "weekday-out-of-range" end
        days[day] = true
    end
    if next(days) == nil then return nil, "invalid-weekday" end
    return { every_day = false, days = days }
end

function M.is_day_active(day_selection, weekday)
    if day_selection.every_day then return true end
    return day_selection.days[weekday] == true
end

local function parse_rate(text, field_name)
    local trimmed = trim(text)
    if trimmed == "" then return 0 end
    if not trimmed:match("^%d+$") then return nil, "invalid-" .. field_name end
    local value = tonumber(trimmed, 10)
    if value > M.MAX_KBIT then return nil, field_name .. "-too-large" end
    return value
end

-- A rule aims at either one device or one address group, never both. The
-- device form carries a device_id plus the address that identity resolution
-- produced for it; the group form carries a target expression.
--
-- Returning a reason for "both" and "neither" rather than preferring one keeps
-- an ambiguous rule out of the kernel instead of enforcing a guess.
local function resolve_rule_scope(rule)
    local device_id = trim(rule.device_id)
    local target_text = trim(rule.target)

    if device_id ~= "" and target_text ~= "" then
        return nil, "rule-has-device-and-target"
    end
    if device_id == "" and target_text == "" then
        return nil, "rule-has-no-target"
    end

    if device_id == "" then
        local target, target_error = M.parse_target(target_text)
        if not target then return nil, target_error end
        return { kind = "group", target = target }
    end

    -- The caller resolves a device_id to an address before planning, because
    -- resolution needs the lease file and the registry. An unresolved device is
    -- reported, not silently skipped: "the device is not on the network right
    -- now" and "the rule is broken" must not look the same in the UI.
    local resolved_ip = trim(rule.resolved_ip)
    if resolved_ip == "" then
        local reason = trim(rule.resolve_error)
        return nil, (reason ~= "" and reason or "device-unresolved")
    end
    local target, target_error = M.parse_target(resolved_ip)
    if not target then return nil, target_error end
    return {
        kind = "device",
        target = target,
        device_id = device_id,
        -- Pairing the MAC with the address is what stops a rule from applying
        -- to whoever inherits the address after a rotation. Absent MAC means
        -- the rule still works, matched on the address alone.
        resolved_mac = (trim(rule.resolved_mac) ~= "" and trim(rule.resolved_mac) ~= "-")
            and trim(rule.resolved_mac) or nil,
    }
end

-- Validate the actions and schedule even before a device has an address.
-- `rule` uses the same field names as the UCI section.
--
-- `mode` selects which engine will enforce the plan: nil/anything-else is the
-- legacy engine (blocking only), "net" is the unified engine (blocking plus
-- hardware download caps). The refusal reasons differ per mode on purpose:
-- the same saved rule is valid config under one engine and unenforceable
-- under the other, and the UI must say which way it is.
function M.plan_actions(rule, now_minutes, weekday, mode)
    local down_kbit, down_error = parse_rate(rule.down_kbit, "down_kbit")
    if down_kbit == nil then return nil, down_error end
    local up_kbit, up_error = parse_rate(rule.up_kbit, "up_kbit")
    if up_kbit == nil then return nil, up_error end
    -- Rate enforcement depends on which engine is active. The legacy engines
    -- enforce blocking only: refusing a rate rule is the honest behavior,
    -- because saving it would create a cap that nothing applies. The net
    -- engine enforces the download half through MTK QDMA hardware queues
-- A queue cap takes hold within ~1 second and is shared
    -- by every flow a device opens), and structurally cannot enforce the
    -- upload half, so that is refused with its own reason.
    if mode == "net" then
        if (up_kbit + 0) > 0 then
            return nil, "upload-cap-unsupported"
        end
    else
        if (down_kbit + 0) > 0 or (up_kbit + 0) > 0 then
            return nil, "rate-not-enforced"
        end
    end

    local start_minutes = M.time_to_minutes(trim(rule.time_start) ~= "" and rule.time_start or "00:00")
    if not start_minutes then return nil, "invalid-time-start" end
    local end_minutes = M.time_to_minutes(trim(rule.time_end) ~= "" and rule.time_end or "00:00")
    if not end_minutes then return nil, "invalid-time-end" end

    local day_selection, day_error = M.parse_days(rule.days)
    if not day_selection then return nil, day_error end

    local blocks_internet = (trim(rule.block) == "1")
    if not blocks_internet and down_kbit == 0 and up_kbit == 0 then
        return nil, "rule-has-no-effect"
    end

    local in_window = M.is_window_active(start_minutes, end_minutes, now_minutes)
    local on_day = M.is_day_active(day_selection, weekday)

    return {
        enabled = (trim(rule.enable) == "1"),
        down_kbit = down_kbit,
        up_kbit = up_kbit,
        blocks_internet = blocks_internet,
        start_minutes = start_minutes,
        end_minutes = end_minutes,
        day_selection = day_selection,
        active = (trim(rule.enable) == "1") and in_window and on_day,
    }
end

function M.plan_rule(rule, now_minutes, weekday, mode)
    local scope, scope_error = resolve_rule_scope(rule)
    if not scope then return nil, scope_error end
    local actions, action_error = M.plan_actions(rule, now_minutes, weekday, mode)
    if not actions then return nil, action_error end
    actions.index = rule.index
    actions.name = rule.name or ""
    actions.target = scope.target
    actions.scope_kind = scope.kind
    actions.device_id = scope.device_id
    actions.resolved_mac = scope.resolved_mac
    return actions
end

-- Two active caps on the same address would compete for the same hardware
-- mark. Blocks can overlap because both matches deny traffic. Compare caps
-- by their expanded IP ranges: hardware marks don't match on source MAC.
local function rate_conflicts(planned_rules)
    local conflicts = {}
    for outer = 1, #planned_rules do
        local first = planned_rules[outer]
        if first.active and first.down_kbit > 0 then
            for inner = outer + 1, #planned_rules do
                local second = planned_rules[inner]
                if second.active and second.down_kbit > 0
                    and first.target.first <= second.target.last
                    and second.target.first <= first.target.last then
                    conflicts[first] = conflicts[first] or second
                    conflicts[second] = conflicts[second] or first
                end
            end
        end
    end
    return conflicts
end

function M.find_overlap(planned_rules)
    local conflicts = rate_conflicts(planned_rules)
    for _, planned in ipairs(planned_rules) do
        if conflicts[planned] then return planned, conflicts[planned] end
    end
end

-- Class minor numbers start above the reserved root (1:1) and default (1:2)
-- classes and step by 10 so a rule index never collides with another rule's
-- minor number regardless of how many digits the index has.
--
-- The per-member tc path that consumed these minors was retired in v0.9.0
-- (the net engine uses hardware queue ids instead), but the function and its
-- reserved-99 invariant stay: teardown of a pre-0.9.0 install still walks
-- member classes, and any future feature that re-derives minors must never
-- land on the fixed exempt class 1:99.
function M.classid_minor_for(index)
    return 10 + (index * 10)
end

-- CLI entry point. Input on stdin is tab separated and produced by
-- devmon-policy.sh so this module never needs a UCI binding:
--   T <now_minutes> <weekday>
--   R <index> <enable> <target> <down_kbit> <up_kbit> <block> <start> <end>
--     <days> <name> <device_id> <resolved_ip> <resolved_mac> <resolve_error>
--
-- The last four fields carry what identity resolution produced for a
-- device-aimed rule. They are optional: group rules end at <name>, and the
-- empty-string defaults below are exactly what resolve_rule_scope expects for
-- a group rule.
-- Output lines:
--   B <index> <cidr> <mac|->                 block, pinned to the device MAC
--                                            when one is known
--   Q <index> <qid> <down_kbit> <cidr>       net mode only: mark this prefix
--                                            into hardware queue <qid> and cap
--                                            that queue to <down_kbit>; one
--                                            line per expanded address block.
--                                            <qid> is copied verbatim from
--                                            the queue list the engine probed,
--                                            so a plan always names queues
--                                            that exist on the current system instead of
--                                            an engine-private index.
--   E <index> <reason>                         rule rejected, left unenforced
--   S <total> <active> <errors>                summary
function M.run_cli(input_lines, mode, rate_pool)
    local output = {}
    local now_minutes, weekday = 0, 1
    local raw_rules = {}

    for _, line in ipairs(input_lines) do
        local fields = {}
        for field in (line .. "\t"):gmatch("([^\t]*)\t") do
            fields[#fields + 1] = field
        end
        if fields[1] == "T" then
            now_minutes = tonumber(fields[2], 10) or 0
            weekday = tonumber(fields[3], 10) or 1
        elseif fields[1] == "R" then
            raw_rules[#raw_rules + 1] = {
                index = tonumber(fields[2], 10) or 0,
                enable = fields[3] or "0",
                target = fields[4] or "",
                down_kbit = fields[5] or "0",
                up_kbit = fields[6] or "0",
                block = fields[7] or "0",
                time_start = fields[8] or "00:00",
                time_end = fields[9] or "00:00",
                days = fields[10] or "0",
                name = fields[11] or "",
                device_id = fields[12] or "",
                resolved_ip = fields[13] or "",
                resolved_mac = fields[14] or "",
                resolve_error = fields[15] or "",
            }
        end
    end

    local planned_rules = {}
    local error_count = 0
    for _, raw_rule in ipairs(raw_rules) do
        if #planned_rules >= M.MAX_RULES then
            output[#output + 1] = "E\t" .. tostring(raw_rule.index) .. "\ttoo-many-rules"
            error_count = error_count + 1
        else
            local planned, reason = M.plan_rule(raw_rule, now_minutes, weekday, mode)
            if planned then
                planned_rules[#planned_rules + 1] = planned
            else
                output[#output + 1] = "E\t" .. tostring(raw_rule.index) .. "\t" .. reason
                error_count = error_count + 1
            end
        end
    end

    local conflicts = rate_conflicts(planned_rules)
    local active_count = 0
    -- Hardware queue ids for the net engine: one distinct qid per active
    -- download cap, taken from the probed list in that order so the same input
    -- always produces the same plan (the steady-state comparison depends on
    -- that). qid 0 is never in the list: unmarked traffic uses it unlimited.
    -- The engine only offers queues it can safely own, which is why the list,
    -- not a count, is what travels here. When the rule set
    -- changes, a flow that is already bound to a queue keeps that binding
    -- until it is re-established; the queue's rate itself changes within
    -- about a second. That semantic is documented in devmon-net.sh.
    local qid_list = {}
    for token in tostring(rate_pool or ""):gmatch("%S+") do
        local value = tonumber(token, 10)
        if value and value >= 1 and value <= 15 then
            qid_list[#qid_list + 1] = value
        end
    end
    local qid_used = 0
    for _, planned in ipairs(planned_rules) do
        if planned.active then
            local conflict = conflicts[planned]
            if not conflict or planned.blocks_internet then active_count = active_count + 1 end
            if mode == "net" and planned.down_kbit > 0 then
                if conflict then
                    output[#output + 1] = string.format("E\t%d\toverlaps-rule-%d",
                        planned.index, conflict.index)
                    error_count = error_count + 1
                elseif qid_used >= #qid_list then
                    -- Two distinct reasons: a box without HNAT debugfs has no
                    -- queue to assign at all, while a box with queues can
                    -- simply run out of them. The UI text differs.
                    local reason = (#qid_list == 0) and "rate-no-hardware"
                        or "rate-queue-exhausted"
                    output[#output + 1] = string.format("E\t%d\t%s",
                        planned.index, reason)
                    error_count = error_count + 1
                else
                    qid_used = qid_used + 1
                    for _, block in ipairs(planned.target.blocks) do
                        output[#output + 1] = string.format("Q\t%d\t%d\t%d\t%s",
                            planned.index, qid_list[qid_used], planned.down_kbit, block.text)
                    end
                end
            end
            if planned.blocks_internet then
                -- The MAC travels with the block line so the enforcement layer
                -- can pin the rule to the device rather than only to the
                -- address it currently holds. "-" means no MAC is known and the
                -- block is address-only, which the status reports as reduced
                -- precision instead of hiding.
                local mac = planned.resolved_mac or "-"
                for _, block in ipairs(planned.target.blocks) do
                    -- Preserve every saved rule's origin. Enforcement dedupes
                    -- exact selectors when counting or installing kernel rows.
                    output[#output + 1] = string.format("B\t%d\t%s\t%s",
                        planned.index, block.text, mac)
                end
            end
        end
    end

    output[#output + 1] = string.format("S\t%d\t%d\t%d", #raw_rules, active_count, error_count)
    return output
end

-- Executed only when run as a script (`lua policy.lua plan`), not when required.
if arg and arg[0] and arg[0]:find("policy%.lua$") then
    -- "plan" is the legacy engine's mode: blocking only, rate rules refused
    -- with rate-not-enforced. "plan-net <qid-list>" is the unified engine's
    -- mode: download caps are assigned hardware queues from the list the
    -- engine probed (empty on a box without HNAT debugfs), and upload caps are
    -- refused because the hardware path cannot carry them.
    if arg[1] == "plan" or arg[1] == "plan-net" then
        local lines = {}
        for line in io.lines() do lines[#lines + 1] = line end
        local mode = (arg[1] == "plan-net") and "net" or nil
        for _, out in ipairs(M.run_cli(lines, mode, arg[2] or "")) do print(out) end
    end
end

return M

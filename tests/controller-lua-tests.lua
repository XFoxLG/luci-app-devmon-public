-- Regression tests for the luci-app-devmon controller write endpoints.
--
-- The v0.7.2 fix: clearing every row in the rules editor must save zero
-- rules. Before the fix, the loop kept a phantom empty row at index 0, the
-- planner rejected it with "rule-has-no-target", and the whole save was
-- refused -- so the editor could only ever be emptied by keeping a dummy rule.
--
-- Run: lua controller-lua-tests.lua <controller.lua> <policy.lua>
--
-- The controller is a LuCI module: it loads through module(), reads the DHCP
-- lease file and the identity registry, and talks to UCI and to
-- /etc/init.d/devmon. Everything outside the two files under test is stubbed
-- here, and the assertions are about the exact POST bodies devmon.js sends.

local controller_path = arg[1]
local policy_path = arg[2]
assert(controller_path and policy_path,
    "usage: lua controller-lua-tests.lua <controller.lua> <policy.lua>")

local failures = 0
local checks = 0
local function check(ok, label, detail)
    checks = checks + 1
    if not ok then
        failures = failures + 1
        io.stderr:write("FAIL: " .. label
            .. (detail ~= nil and (" -- " .. tostring(detail)) or "") .. "\n")
    end
end

-- ---- luci.http stub ------------------------------------------------------
local HTTP = { form = {}, method = "POST", code = nil, message = nil, body = {} }
function HTTP.reset()
    HTTP.form = {}
    HTTP.method = "POST"
    HTTP.code = nil
    HTTP.message = nil
    HTTP.body = {}
end
function HTTP.getenv(name)
    if name == "REQUEST_METHOD" then return HTTP.method end
    return nil
end
function HTTP.formvalue(name)
    return HTTP.form[name]
end
function HTTP.status(code, message)
    HTTP.code = code
    HTTP.message = message
end
function HTTP.prepare_content(_mime) end
function HTTP.header(_name, _value) end
function HTTP.write(data)
    HTTP.body[#HTTP.body + 1] = tostring(data)
end
function HTTP.output()
    return table.concat(HTTP.body)
end

-- ---- uci stub ------------------------------------------------------------
local UciStub = {}
UciStub.__index = UciStub

function UciStub:get(_config, section, option)
    local s = self.sections[section]
    if not s then return nil end
    if option == nil then return s end
    return s[option]
end

function UciStub:set(_config, section, option, value)
    if self.fail_set == (section .. "." .. option) then return false end
    local s = self.sections[section]
    if not s then
        self.serial = self.serial + 1
        s = { [".name"] = section, [".type"] = "section" }
        self.sections[section] = s
        self.order[#self.order + 1] = section
    end
    s[option] = value
    return true
end

function UciStub:add(_config, section_type)
    if self.fail_add then return nil end
    self.serial = self.serial + 1
    local name = "cfg" .. tostring(self.serial)
    self.sections[name] = { [".name"] = name, [".type"] = section_type }
    self.order[#self.order + 1] = name
    return name
end

function UciStub:delete(_config, section, option)
    if self.fail_delete then return false end
    if option ~= nil then
        local s = self.sections[section]
        if s then s[option] = nil end
        return s ~= nil
    end
    self.sections[section] = nil
    for index, name in ipairs(self.order) do
        if name == section then
            table.remove(self.order, index)
            break
        end
    end
    return true
end

function UciStub:foreach(_config, section_type, callback)
    -- Snapshot the order: the controller collects names first, but a snapshot
    -- keeps this stub correct even if a caller deletes while iterating.
    local names = {}
    for index, name in ipairs(self.order) do names[index] = name end
    for _, name in ipairs(names) do
        local s = self.sections[name]
        if s and s[".type"] == section_type then callback(s) end
    end
end

function UciStub:commit(_config)
    self.commits = self.commits + 1
    return not self.fail_commit
end

function UciStub:rule_count()
    local n = 0
    for _, name in ipairs(self.order) do
        local s = self.sections[name]
        if s and s[".type"] == "rule" then n = n + 1 end
    end
    return n
end

function UciStub:rules()
    local out = {}
    for _, name in ipairs(self.order) do
        local s = self.sections[name]
        if s and s[".type"] == "rule" then out[#out + 1] = s end
    end
    return out
end

function UciStub:first_rule()
    return self:rules()[1]
end

local function new_uci(seed_rules)
    local u = setmetatable(
        { sections = {}, order = {}, commits = 0, serial = 0 }, UciStub)
    u:set("devmon", "block", "enabled", "0")
    -- The enforcement generation. Absent means legacy, which is the behaviour
    -- the older cases below rely on; cases that care set it explicitly.
    u:set("devmon", "main", "engine", "legacy")
    for _, rule in ipairs(seed_rules or {}) do
        local name = u:add("devmon", "rule")
        for key, value in pairs(rule) do
            u:set("devmon", name, key, value)
        end
    end
    return u
end

-- ---- io.open / os.execute stubs ------------------------------------------
local real_io_open = io.open
local leases_text = ""
local registry_text = nil
local capacity_text = nil
local usage_today_text = nil
local usage_day_text = nil
local usage_files = nil
local collector_status_text = nil
local watch_status_text = nil
local policy_status_text = nil
local block_status_text = nil
local stats_engine_text = nil
local stats_dirs_text = nil
local counters_backend_text = nil
local protocol_detail_text = nil
local domain_detail_text = nil
local dpi_day_text = nil
local dpi_pending_day_text = nil
local event_files = {}
local written_files = nil
local executed = {}
local fail_command_pattern = nil
local backup_listing = nil
local fail_write, fail_close = false, false
local renamed_files = {}
local fail_backup_list = false
local backup_lock_busy, backup_lock_closed = false, 0

local function fake_readable(text)
    return {
        -- read_file_limited calls read(number), not read("*a"), so the stub
        -- returns the whole fixture regardless of the requested format.
        read = function(_self, _format) return text end,
        close = function(_self) return true end,
    }
end

io.open = function(path, mode)
    if mode == "r" then
        if path == "/tmp/dhcp.leases" then
            return fake_readable(leases_text)
        end
        if path == "/tmp/devmon/status.json" and collector_status_text ~= nil then
            return fake_readable(collector_status_text)
        end
        if path == "/tmp/devmon/watch/status.json" and watch_status_text ~= nil then
            return fake_readable(watch_status_text)
        end
        if path == "/tmp/devmon/policy/status.json" and policy_status_text ~= nil then
            return fake_readable(policy_status_text)
        end
        if path == "/tmp/devmon/block/status.json" and block_status_text ~= nil then
            return fake_readable(block_status_text)
        end
        if path == "/etc/devmon/registry.tsv" and registry_text ~= nil then
            return fake_readable(registry_text)
        end
        if path == "/etc/devmon/capacity.tsv" and capacity_text ~= nil then
            return fake_readable(capacity_text)
        end
        if path == "/tmp/devmon/stats/today.tsv" and usage_today_text ~= nil then
            return fake_readable(usage_today_text)
        end
        if path == "/tmp/devmon/stats/today.day" and usage_day_text ~= nil then
            return fake_readable(usage_day_text)
        end
        if path == "/tmp/devmon/stats/dpi/today.day" and dpi_day_text ~= nil then
            return fake_readable(dpi_day_text)
        end
        if path == "/tmp/devmon/stats/dpi/today.day.pending" and dpi_pending_day_text ~= nil then
            return fake_readable(dpi_pending_day_text)
        end
        if usage_files and path:match("^/etc/devmon/") then
            local content = usage_files[path]
            if content ~= nil then return fake_readable(content) end
        end
        if path == "/tmp/devmon/stats/dpi/engine.json" and stats_engine_text ~= nil then
            return fake_readable(stats_engine_text)
        end
        if path == "/tmp/devmon/stats/dirs.tsv" and stats_dirs_text ~= nil then
            return fake_readable(stats_dirs_text)
        end
        if path == "/tmp/devmon/counters.backend" and counters_backend_text ~= nil then
            return fake_readable(counters_backend_text)
        end
        if path == "/tmp/devmon/stats/dpi/protocols.tsv" and protocol_detail_text ~= nil then
            return fake_readable(protocol_detail_text)
        end
        if path == "/tmp/devmon/stats/dpi/domains.tsv" and domain_detail_text ~= nil then
            return fake_readable(domain_detail_text)
        end
        if event_files[path] ~= nil then
            return fake_readable(event_files[path])
        end
        -- This suite is also runnable on a router. A missing fixture must be
        -- absence, never permission to read that router's live status or
        -- persistent ledgers into test output.
        if path:match("^/tmp/devmon/") or path:match("^/etc/devmon/") then
            return nil, "fixture not found", 2
        end
    elseif mode == "w" then
        local buffer = {}
        return {
            write = function(_self, ...)
                if fail_write then return nil, "disk full" end
                for i = 1, select("#", ...) do
                    buffer[#buffer + 1] = tostring(select(i, ...))
                end
                if written_files then written_files[path] = table.concat(buffer) end
                return _self
            end,
            close = function(_self)
                if written_files then written_files[path] = table.concat(buffer) end
                if fail_close then return nil, "flush failed" end
                return true
            end,
        }
    end
    return real_io_open(path, mode)
end

local real_os_rename = os.rename
local real_os_remove = os.remove
os.rename = function(_from, _to)
    renamed_files[#renamed_files + 1] = _to
    return true
end
os.remove = function(_path) return true end
io.popen = function(command)
    if fail_backup_list then return nil end
    local root = command:match("find (/etc/devmon/[^ ]+)")
    local paths = backup_listing and backup_listing[root] or {}
    return {
        lines = function()
            local index = 0
            return function()
                index = index + 1
                return paths[index]
            end
        end,
        close = function() return true end,
    }
end

os.execute = function(command)
    executed[#executed + 1] = tostring(command)
    if fail_command_pattern
        and tostring(command):find(fail_command_pattern, 1, true) then
        return 1
    end
    return 0
end

-- ---- LuCI runtime stubs --------------------------------------------------
local CURRENT_UCI
package.preload["luci.http"] = function() return HTTP end
package.preload["nixio"] = function()
    return {open=function(path, mode, permissions)
        assert(path == "/tmp/devmon-stats-restore.lock" and mode == "a+")
        assert(permissions == "600", "nixio expects an octal permission string")
        return {lock=function() return not backup_lock_busy end,
            close=function() backup_lock_closed=backup_lock_closed+1;return true end}
    end}
end
package.preload["luci.dispatcher"] = function()
    return { context = { authtoken = "test_csrf_value" } }
end
package.preload["luci.model.uci"] = function()
    return { cursor = function() return CURRENT_UCI end }
end
package.preload["devmon.policy"] = function()
    return dofile(policy_path)
end
package.preload["luci.jsonc"] = function()
    return {
        -- OpenWrt's luci.jsonc exports parse/stringify. Older luci.json
        -- compatibility modules export decode/encode; the controller accepts
        -- either pair so backup restore and statistics status share one
        -- library contract.
        parse = function(_text) return _DECODED_BACKUP end
    }
end

-- The route table is declared at load time. It is never dispatched here, but
-- the globals must exist so the controller chunk loads exactly as on LuCI.
_G.entry = function() return {} end
_G.call = function() return {} end
_G.template = function() return {} end

local chunk = assert(loadfile(controller_path))
chunk()
local mod = package.loaded["luci.controller.devmon"]
assert(type(mod) == "table", "controller module was not registered")
assert(type(mod.action_policy_save) == "function", "action_policy_save missing")
assert(type(mod.action_policy_device) == "function", "action_policy_device missing")

-- ---- helpers -------------------------------------------------------------
local function rule_opts(overrides)
    local opts = {
        enable = "1",
        name = "",
        target = "",
        device_id = "",
        down_kbit = "0",
        up_kbit = "0",
        block = "1",
        time_start = "00:00",
        time_end = "00:00",
        days = "0",
    }
    for key, value in pairs(overrides or {}) do opts[key] = value end
    return opts
end

local function reset(seed_rules)
    HTTP.reset()
    HTTP.form.token = "test_csrf_value"
    CURRENT_UCI = new_uci(seed_rules)
    executed = {}
    leases_text = table.concat(
        { "1757851190", "02:00:00:10:00:01", "192.0.2.10", "syntheticclient-1" }, "\t")
        .. "\n"
    registry_text = nil
    usage_today_text = nil
    usage_day_text = nil
    usage_files = nil
    collector_status_text = nil
    watch_status_text = nil
    policy_status_text = nil
    block_status_text = nil
    stats_engine_text = nil
    stats_dirs_text = nil
    counters_backend_text = nil
    protocol_detail_text = nil
    domain_detail_text = nil
    dpi_day_text = nil
    dpi_pending_day_text = nil
    event_files = {}
    written_files = {}
    fail_command_pattern = nil
    backup_listing = nil
    fail_write, fail_close = false, false
    renamed_files = {}
    fail_backup_list = false
    backup_lock_busy, backup_lock_closed = false, 0
end

local function restart_count()
    local n = 0
    for _, command in ipairs(executed) do
        if command:find("/etc/init.d/devmon restart", 1, true) then
            n = n + 1
        end
    end
    return n
end

-- 1. Clearing every row saves zero rules. On the old code the blank row 0 was
--    appended as a phantom rule and the planner refused the whole save.
do
    reset({ rule_opts({ name = "old", target = "198.51.100.0/24" }) })
    HTTP.form.enabled = "0"
    mod.action_policy_save()
    local out = HTTP.output()
    check(out:find('"saved":true', 1, true) ~= nil, "1: empty save accepted", out)
    check(out:find('"rules":0', 1, true) ~= nil, "1: zero rules reported", out)
    check(CURRENT_UCI:rule_count() == 0, "1: old rule removed")
    check(CURRENT_UCI:get("devmon", "block", "enabled") == "0", "1: block stays off")
    check(CURRENT_UCI.commits == 1, "1: exactly one commit", CURRENT_UCI.commits)
    check(restart_count() == 0, "1: unchanged legacy switch does not restart", restart_count())
end

-- 2. A blank row 0 followed by a filled row 1 stores only the filled row.
do
    reset()
    HTTP.form.enabled = "1"
    HTTP.form["rule.1.target"] = "192.0.2.0/24"
    HTTP.form["rule.1.name"] = "grp"
    HTTP.form["rule.1.enable"] = "1"
    HTTP.form["rule.1.block"] = "1"
    mod.action_policy_save()
    local out = HTTP.output()
    check(out:find('"saved":true', 1, true) ~= nil, "2: save accepted", out)
    check(out:find('"rules":1', 1, true) ~= nil, "2: one rule reported", out)
    check(CURRENT_UCI:rule_count() == 1, "2: one stored rule",
        CURRENT_UCI:rule_count())
    local stored = CURRENT_UCI:first_rule()
    check(stored ~= nil and stored.target == "192.0.2.0/24",
        "2: group target stored", stored and stored.target)
end

-- 3. A group rule round-trips every field through UCI.
do
    reset()
    HTTP.form.enabled = "1"
    HTTP.form["rule.0.target"] = "192.0.2.0/24"
    HTTP.form["rule.0.name"] = "download-net"
    HTTP.form["rule.0.enable"] = "1"
    HTTP.form["rule.0.block"] = "1"
    HTTP.form["rule.0.down_kbit"] = "0"
    HTTP.form["rule.0.up_kbit"] = "0"
    HTTP.form["rule.0.time_start"] = "00:00"
    HTTP.form["rule.0.time_end"] = "23:59"
    HTTP.form["rule.0.days"] = "1,2,3"
    mod.action_policy_save()
    local out = HTTP.output()
    local stored = CURRENT_UCI:first_rule()
    check(out:find('"saved":true', 1, true) ~= nil, "3: save accepted", out)
    check(stored ~= nil, "3: rule stored")
    if stored then
        check(stored.target == "192.0.2.0/24", "3: target", stored.target)
        check(stored.name == "download-net", "3: name", stored.name)
        check(stored.enable == "1", "3: enable", stored.enable)
        check(stored.block == "1", "3: block", stored.block)
        check(stored.time_start == "00:00", "3: time_start", stored.time_start)
        check(stored.time_end == "23:59", "3: time_end", stored.time_end)
        check(stored.days == "1,2,3", "3: days", stored.days)
    end
end

-- 4. Two overlapping active download caps are refused with no writes at all.
do
    reset()
    CURRENT_UCI:set("devmon", "main", "engine", "net")
    HTTP.form.enabled = "1"
    HTTP.form["rule.0.target"] = "192.0.2.0/24"
    HTTP.form["rule.0.enable"] = "1"
    HTTP.form["rule.0.block"] = "1"
    HTTP.form["rule.0.down_kbit"] = "5000"
    HTTP.form["rule.1.target"] = "192.0.2.128/25"
    HTTP.form["rule.1.enable"] = "1"
    HTTP.form["rule.1.block"] = "1"
    HTTP.form["rule.1.down_kbit"] = "3000"
    mod.action_policy_save()
    local out = HTTP.output()
    check(out:find('"saved":false', 1, true) ~= nil, "4: refused", out)
    check(out:find("overlaps%-rule%-") ~= nil, "4: overlap reported", out)
    check(CURRENT_UCI.commits == 0, "4: zero commits", CURRENT_UCI.commits)
    check(restart_count() == 0, "4: zero restarts", restart_count())
    check(CURRENT_UCI:rule_count() == 0, "4: nothing stored")
end

-- The editor can save two intended denies (or a deny alongside a cap)
-- covering the same address. Only competing rate marks are ambiguous.
do
    reset()
    CURRENT_UCI:set("devmon", "main", "engine", "net")
    HTTP.form.enabled = "1"
    HTTP.form["rule.0.target"] = "192.0.2.0/24"
    HTTP.form["rule.0.enable"] = "1"
    HTTP.form["rule.0.block"] = "1"
    HTTP.form["rule.0.down_kbit"] = "5000"
    HTTP.form["rule.1.device_id"] = "mac:" .. "aabbccddeeff"
    HTTP.form["rule.1.enable"] = "1"
    HTTP.form["rule.1.block"] = "1"
    mod.action_policy_save()
    check(HTTP.output():find('"saved":true', 1, true) ~= nil
        and CURRENT_UCI:rule_count() == 2, "4: block and cap can coexist", HTTP.output())
end

-- 5. A per-device rate is refused until the hardware-queue path is wired up.
do
    reset()
    HTTP.form.enabled = "1"
    HTTP.form["rule.0.target"] = "192.0.2.0/24"
    HTTP.form["rule.0.enable"] = "1"
    HTTP.form["rule.0.block"] = "1"
    HTTP.form["rule.0.down_kbit"] = "10000"
    mod.action_policy_save()
    local out = HTTP.output()
    check(out:find('"saved":false', 1, true) ~= nil, "5: refused", out)
    check(out:find("rate%-not%-enforced") ~= nil, "5: reason", out)
    check(CURRENT_UCI.commits == 0, "5: zero commits", CURRENT_UCI.commits)
end

-- 6. An IP anchor needs no lease: the address itself is the identity.
do
    reset()
    HTTP.form.enabled = "1"
    HTTP.form["rule.0.device_id"] = "ip:192-168-1-77"
    HTTP.form["rule.0.enable"] = "1"
    HTTP.form["rule.0.block"] = "1"
    mod.action_policy_save()
    local out = HTTP.output()
    check(out:find('"saved":true', 1, true) ~= nil, "6: save accepted", out)
    check(out:find("device-offline", 1, true) == nil, "6: no offline warning", out)
    check(CURRENT_UCI:rule_count() == 1, "6: one stored rule")
    local stored = CURRENT_UCI:first_rule()
    check(stored ~= nil and stored.device_id == "ip:192-168-1-77",
        "6: anchor stored", stored and stored.device_id)
end

-- 7. An offline device resolves from the registry and warns about it.
do
    reset()
    registry_text = table.concat({
        "mac:001122102001", "my-phone", "seen", "02:00:00:10:00:02",
        "192.0.2.50", "1", "2", "3", "4",
    }, "\t") .. "\n"
    HTTP.form.enabled = "1"
    HTTP.form["rule.0.device_id"] = "mac:001122102001"
    HTTP.form["rule.0.enable"] = "1"
    HTTP.form["rule.0.block"] = "1"
    mod.action_policy_save()
    local out = HTTP.output()
    check(out:find('"saved":true', 1, true) ~= nil, "7: save accepted", out)
    check(out:find("device-offline", 1, true) ~= nil, "7: offline warning", out)
    check(CURRENT_UCI:rule_count() == 1, "7: one stored rule")
end

-- 8. The device button also turns the block engine on, once.
do
    reset()
    HTTP.form.action = "block"
    HTTP.form.device_id = "mac:001122102001"
    mod.action_policy_device()
    local out = HTTP.output()
    check(out:find('"saved":true', 1, true) ~= nil, "8: saved", out)
    check(out:find('"block_auto_enabled":true', 1, true) ~= nil, "8: flag", out)
    check(CURRENT_UCI:get("devmon", "block", "enabled") == "1", "8: switch on")
    check(restart_count() == 1, "8: one restart", restart_count())
    local stored = CURRENT_UCI:first_rule()
    check(stored ~= nil and stored.enable == "1" and stored.block == "1"
        and stored.device_id == "mac:001122102001", "8: rule shape",
        stored and (stored.enable .. "/" .. stored.block .. "/" .. stored.device_id))
end

-- 9. Unblock removes only the requested device; other rules survive.
do
    reset({
        rule_opts({ name = "grp", target = "203.0.113.0/24" }),
        rule_opts({ name = "a", device_id = "mac:001122102001" }),
        rule_opts({ name = "b", device_id = "mac:ffeeddccbbaa" }),
    })
    HTTP.form.action = "unblock"
    HTTP.form.device_id = "mac:001122102001"
    mod.action_policy_device()
    local out = HTTP.output()
    check(out:find('"saved":true', 1, true) ~= nil, "9: saved", out)
    check(CURRENT_UCI:rule_count() == 2, "9: two rules left",
        CURRENT_UCI:rule_count())
    local kept_other, kept_group, kept_target = false, false, false
    for _, s in ipairs(CURRENT_UCI:rules()) do
        if s.device_id == "mac:ffeeddccbbaa" then kept_other = true end
        if s.target == "203.0.113.0/24" then kept_group = true end
        if s.device_id == "mac:001122102001" then kept_target = true end
    end
    check(kept_other, "9: other device kept")
    check(kept_group, "9: group rule kept")
    check(not kept_target, "9: target device removed")
end

-- 10. A 33rd device rule is refused instead of silently dropped.
do
    local seeds = {}
    for index = 1, 32 do
        seeds[#seeds + 1] = rule_opts({
            name = "seed" .. index,
            device_id = string.format("mac:%012x", index),
        })
    end
    reset(seeds)
    HTTP.form.action = "block"
    HTTP.form.device_id = "mac:001122102001"
    mod.action_policy_device()
    local out = HTTP.output()
    check(out:find("too-many-device-rules", 1, true) ~= nil, "10: reason", out)
    check(CURRENT_UCI:rule_count() == 32, "10: unchanged",
        CURRENT_UCI:rule_count())
    check(CURRENT_UCI.commits == 0, "10: zero commits", CURRENT_UCI.commits)
end

-- 11. A bad CSRF token is refused before anything is read or written.
do
    reset({ rule_opts({ name = "keep", target = "198.51.100.0/24" }) })
    HTTP.form.token = "bad_csrf_token"
    mod.action_policy_save()
    local out = HTTP.output()
    check(out:find('"saved":false', 1, true) ~= nil, "11: refused", out)
    check(out:find("forbidden", 1, true) ~= nil, "11: reason", out)
    check(HTTP.code == 403, "11: http 403", HTTP.code)
    check(CURRENT_UCI:rule_count() == 1, "11: rule survived")
    check(CURRENT_UCI.commits == 0, "11: zero commits", CURRENT_UCI.commits)
    check(restart_count() == 0, "11: zero restarts", restart_count())
end

-- 12. A rule naming both a target and a device is ambiguous and refused.
do
    reset()
    HTTP.form.enabled = "1"
    HTTP.form["rule.0.target"] = "192.0.2.0/24"
    HTTP.form["rule.0.device_id"] = "mac:001122102001"
    mod.action_policy_save()
    local out = HTTP.output()
    check(out:find("rule%-has%-device%-and%-target") ~= nil,
        "12: ambiguous refused", out)
    check(CURRENT_UCI.commits == 0, "12: zero commits", CURRENT_UCI.commits)
end

-- 13. Clicking block again on an already-listed device repairs the switch
--     without duplicating the rule.
do
    reset({ rule_opts({ name = "already", device_id = "mac:001122102001" }) })
    HTTP.form.action = "block"
    HTTP.form.device_id = "mac:001122102001"
    mod.action_policy_device()
    local out = HTTP.output()
    check(out:find('"saved":true', 1, true) ~= nil, "13: saved", out)
    check(out:find('"block_auto_enabled":true', 1, true) ~= nil, "13: repaired", out)
    check(CURRENT_UCI:rule_count() == 1, "13: no duplicate",
        CURRENT_UCI:rule_count())
    check(CURRENT_UCI:get("devmon", "block", "enabled") == "1", "13: switch on")
end

-- Device actions build on the existing rules, including a scheduled cap and
-- unrelated rules that must keep their UCI section and metadata intact.
do
    local device = "mac:001122102001"
    reset({
        rule_opts({ name = "night-cap", device_id = device, block = "0",
            down_kbit = "2500", time_start = "22:00", time_end = "23:00" }),
        rule_opts({ name = "other", target = "192.0.2.200", owner_note = "keep" }),
    })
    CURRENT_UCI:set("devmon", "main", "engine", "net")
    local cap, other = unpack(CURRENT_UCI:rules())
    HTTP.form.device_id = device
    HTTP.form.action = "block"
    mod.action_policy_device()
    local rules = CURRENT_UCI:rules()
    local block = rules[3]
    check(HTTP.output():find('"saved":true', 1, true) ~= nil and block
        and block.device_id == device and block.enable == "1" and block.block == "1"
        and block.time_start == "00:00" and block.time_end == "00:00",
        "device button: scheduled cap gets a separate immediate block", HTTP.output())
    check(rules[1] == cap and cap.time_start == "22:00" and cap.block == "0"
        and cap.down_kbit == "2500" and rules[2] == other and other.owner_note == "keep",
        "device button: preserves existing UCI rules")
    check(CURRENT_UCI.commits == 1 and restart_count() == 0,
        "device button: one commit and no restart of the running net engine")

    HTTP.body = {}
    mod.action_policy_device()
    check(CURRENT_UCI:rule_count() == 3 and CURRENT_UCI.commits == 1,
        "device button: repeat does not duplicate a block or commit")
    HTTP.body = {}
    HTTP.form.action = "unblock"
    mod.action_policy_device()
    local kept = CURRENT_UCI:rules()
    check(HTTP.output():find('"saved":true', 1, true) ~= nil and #kept == 2
        and kept[1] == cap and kept[2] == other and restart_count() == 0,
        "device button: early release removes only the block", HTTP.output())
end

do
    local device = "mac:001122102001"
    reset({ rule_opts({ device_id = device, block = "0", down_kbit = "2500" }) })
    CURRENT_UCI:set("devmon", "main", "engine", "net")
    local cap = CURRENT_UCI:first_rule()
    HTTP.form.device_id = device
    HTTP.form.action = "block"
    mod.action_policy_device()
    check(CURRENT_UCI:rule_count() == 1 and cap.block == "1" and cap.down_kbit == "2500",
        "device button: always-on cap takes an independent block flag", HTTP.output())
    HTTP.form.action = "unblock"
    mod.action_policy_device()
    check(CURRENT_UCI:rule_count() == 1 and cap.block == "0" and cap.down_kbit == "2500",
        "device button: releasing a mixed rule preserves the cap")
end

do
    local device = "mac:001122102001"
    reset({ rule_opts({ device_id = device, enable = "0" }) })
    local disabled = CURRENT_UCI:first_rule()
    HTTP.form.device_id = device
    HTTP.form.action = "block"
    mod.action_policy_device()
    check(disabled.enable == "1" and disabled.block == "1" and CURRENT_UCI:rule_count() == 1,
        "device button: disabled all-day block is re-enabled", HTTP.output())
end

do
    reset()
    CURRENT_UCI.fail_commit = true
    HTTP.form.device_id = "mac:001122102001"
    HTTP.form.action = "block"
    mod.action_policy_device()
    check(HTTP.output():find('"saved":false,"error":"uci-write-failed"', 1, true) ~= nil
        and restart_count() == 0,
        "device button: failed commit is reported and never triggers a restart", HTTP.output())
end

-- 14. The capacity endpoint reserializes well-formed ledger rows and drops
--     malformed ones instead of failing the whole read.
do
    reset()
    capacity_text = table.concat({
        "1757844000 87000 42000 1100 passive",
        "garbage row should vanish",
        "1757847600 120000 50000 1195 passive",
        "",
    }, "\n") .. "\n"
    HTTP.reset()
    mod.action_capacity()
    local out = HTTP.output()
    check(out:find(
        '"rows":%[%[1757844000,87000,42000,1100,"passive"%],%[1757847600,120000,50000,1195,"passive"%]%]',
        1) ~= nil, "14: rows parsed", out)
    check(out:find("garbage", 1, true) == nil, "14: malformed row dropped", out)
end

-- 15. A missing or empty ledger yields an empty row list, never an error.
do
    reset()
    capacity_text = nil
    HTTP.reset()
    mod.action_capacity()
    local out = HTTP.output()
    check(out:find('"rows":%[%]', 1) ~= nil, "15: empty ledger", out)
end

-- 16. The engine switch writes exactly the two accepted values, and anything
--     else is refused before a commit or a restart. This is the one control
--     that changes which kernel objects the plugin owns, so a typo must not be
--     able to store a third generation that no init branch handles.
do
    reset()
    HTTP.form.engine = "net"
    mod.action_engine_save()
    local out = HTTP.output()
    check(out:find('"saved":true', 1, true) ~= nil, "16: net accepted", out)
    check(out:find('"engine":"net"', 1, true) ~= nil, "16: net echoed", out)
    check(CURRENT_UCI:get("devmon", "main", "engine") == "net", "16: net stored")
    check(CURRENT_UCI.commits == 1, "16: one commit", CURRENT_UCI.commits)
    check(restart_count() == 1, "16: one restart", restart_count())

    reset()
    HTTP.form.engine = "legacy"
    mod.action_engine_save()
    out = HTTP.output()
    check(out:find('"engine":"legacy"', 1, true) ~= nil, "16: legacy echoed", out)
    check(CURRENT_UCI:get("devmon", "main", "engine") == "legacy", "16: legacy stored")
    check(restart_count() == 1, "16: legacy restart", restart_count())

    reset()
    HTTP.form.engine = "bogus"
    mod.action_engine_save()
    out = HTTP.output()
    check(out:find("bad%-engine") ~= nil, "16: bad engine refused", out)
    check(CURRENT_UCI:get("devmon", "main", "engine") == "legacy",
        "16: bad engine left the stored value alone")
    check(CURRENT_UCI.commits == 0, "16: zero commits", CURRENT_UCI.commits)
    check(restart_count() == 0, "16: zero restarts", restart_count())
end

-- 17. The same saved rule is valid under one engine and refused under the
--     other, and the refusal names the engine's reason. A rate rule is the
--     clearest case: the legacy engines enforce blocking only, the unified
--     engine enforces download caps through hardware queues.
do
    reset()
    HTTP.form.enabled = "1"
    HTTP.form["rule.0.target"] = "192.0.2.0/24"
    HTTP.form["rule.0.name"] = "capped"
    HTTP.form["rule.0.enable"] = "1"
    HTTP.form["rule.0.block"] = "0"
    HTTP.form["rule.0.down_kbit"] = "40000"
    HTTP.form["rule.0.up_kbit"] = "0"
    mod.action_policy_save()
    local out = HTTP.output()
    check(out:find("rate%-not%-enforced") ~= nil,
        "17: legacy save refuses a rate rule", out)
    check(CURRENT_UCI.commits == 0, "17: legacy refusal wrote nothing",
        CURRENT_UCI.commits)

    reset()
    CURRENT_UCI:set("devmon", "main", "engine", "net")
    HTTP.form.enabled = "1"
    HTTP.form["rule.0.target"] = "192.0.2.0/24"
    HTTP.form["rule.0.name"] = "capped"
    HTTP.form["rule.0.enable"] = "1"
    HTTP.form["rule.0.block"] = "0"
    HTTP.form["rule.0.down_kbit"] = "40000"
    HTTP.form["rule.0.up_kbit"] = "0"
    mod.action_policy_save()
    out = HTTP.output()
    check(out:find('"saved":true', 1, true) ~= nil,
        "17: net save accepts a download cap", out)
    check(CURRENT_UCI.commits == 1, "17: net save committed once", CURRENT_UCI.commits)

    reset()
    CURRENT_UCI:set("devmon", "main", "engine", "net")
    HTTP.form.enabled = "1"
    HTTP.form["rule.0.target"] = "192.0.2.0/24"
    HTTP.form["rule.0.name"] = "upload"
    HTTP.form["rule.0.enable"] = "1"
    HTTP.form["rule.0.block"] = "0"
    HTTP.form["rule.0.down_kbit"] = "0"
    HTTP.form["rule.0.up_kbit"] = "40000"
    mod.action_policy_save()
    out = HTTP.output()
    check(out:find("upload%-cap%-unsupported") ~= nil,
        "17: net save refuses an upload cap", out)
    check(CURRENT_UCI.commits == 0, "17: upload refusal wrote nothing",
        CURRENT_UCI.commits)
end

-- 18. The status endpoint tells the page which generation is configured, so
--     the UI can explain a refusal using the right engine's vocabulary.
do
    reset()
    HTTP.reset()
    mod.action_policy_status()
    local out = HTTP.output()
    check(out:find('"engine":"legacy"', 1, true) ~= nil, "18: legacy reported", out)

    reset()
    CURRENT_UCI:set("devmon", "main", "engine", "net")
    HTTP.reset()
    mod.action_policy_status()
    out = HTTP.output()
    check(out:find('"engine":"net"', 1, true) ~= nil, "18: net reported", out)
end

-- 19. The saved-event endpoint must forward the portal summary from diagnostics.
--     The list/header parser is covered by tests/run-tests.sh; this case checks
--     the controller's sanitize-and-serialize boundary, where an omitted field
--     would otherwise silently turn the new UI column back into "未记录".
do
    reset()
    local expected_event_dir = "/etc/devmon/evidence"
    package.preload["devmon.diagnostics"] = function()
        return {
            list_events = function(dir, limit)
                check(dir == expected_event_dir,
                    "19: configured event evidence directory", dir)
                check(limit == 50, "19: event limit", limit)
                return {
                    {
                        id = "E20261020T000000-000",
                        started_utc = "2026-10-20T00:00:00Z",
                        end_state = "recovered",
                        bytes = 1234,
                        event_class = "beyond-gateway",
                        portal_state = "success-literal",
                        portal_stage = "recovering",
                        portal_code = 302,
                        portal_location_type = "redirect-success",
                        portal_kind = "success-literal",
                        policy_type = "proxy-ban",
                        upstream_state = "partial",
                        upstream_stage = "start",
                        upstream_target = "203.0.113.1",
                        upstream_ok = 1,
                        upstream_total = 3
                    },
                    {
                        id = "E20261019T000000-000",
                        started_utc = "2026-10-19T00:00:00Z",
                        end_state = "recovered",
                        bytes = 100
                    },
                    {
                        id = "E20261018T000000-000",
                        started_utc = "2026-10-18T00:00:00Z",
                        end_state = "recovered",
                        bytes = 64,
                        event_class = "policy-restriction",
                        portal_state = "policy-restriction",
                        portal_kind = "proxy-ban",
                        policy_type = "proxy-ban",
                        portal_stage = "during",
                        portal_code = 403
                    }
                }
            end
        }
    end
    mod.action_events()
    package.preload["devmon.diagnostics"] = nil
    local body = HTTP.output()
    check(body:find('"portal_state":"success-literal"', 1, true) ~= nil,
        "19: events endpoint omitted portal_state", body)
    check(body:find('"portal_stage":"recovering"', 1, true) ~= nil,
        "19: events endpoint omitted portal_stage", body)
    check(body:find('"portal_code":302', 1, true) ~= nil,
        "19: events endpoint omitted portal_code", body)
    check(body:find('"portal_location_type":"redirect-success"', 1, true) ~= nil,
        "19: events endpoint omitted portal_location_type", body)
    check(body:find('"portal_kind":"success-literal"', 1, true) ~= nil,
        "19: events endpoint omitted portal_kind", body)
    check(body:find('"policy_type":"proxy-ban"', 1, true) ~= nil,
        "19: events endpoint omitted policy_type", body)
    check(body:find('"upstream_state":"partial"', 1, true) ~= nil,
        "19: events endpoint omitted upstream_state", body)
    check(body:find('"upstream_stage":"start"', 1, true) ~= nil,
        "19: events endpoint omitted upstream_stage", body)
    check(body:find('"upstream_ok":1', 1, true) ~= nil
        and body:find('"upstream_total":3', 1, true) ~= nil,
        "19: events endpoint omitted upstream counts", body)
    check(body:find("203.0.113.1", 1, true) == nil,
        "19: events endpoint leaked an upstream address", body)
    check(body:find('"upstream_ok":1', 1, true) ~= nil
        and body:find('"upstream_total":3', 1, true) ~= nil,
        "19: events endpoint omitted upstream counts", body)
    check(body:find('"event_class":"beyond-gateway"', 1, true) ~= nil,
        "19: events endpoint omitted the fixed event class", body)
    check(body:find('"event_class":"unknown"', 1, true) ~= nil,
        "19: legacy event without a class did not default to unknown", body)
    check(body:find('"event_class":"policy-restriction"', 1, true) ~= nil
        and body:find('"portal_state":"policy-restriction"', 1, true) ~= nil
        and body:find('"portal_code":403', 1, true) ~= nil,
        "19: policy restriction evidence did not cross the controller API", body)

    reset()
    local event_id = "E20261020T000000-000"
    expected_event_dir = "/tmp/devmoneventsafe"
    CURRENT_UCI:set("devmon", "main", "evidence_dir", "/tmp/devmon event;safe")
    event_files[expected_event_dir .. "/" .. event_id .. ".json"] = '{"id":"custom"}'
    package.preload["devmon.diagnostics"] = function()
        return {
            list_events = function(dir, limit)
                check(dir == expected_event_dir,
                    "19: custom event evidence directory was not used", dir)
                check(limit == 50, "19: custom event limit", limit)
                return { { id = event_id } }
            end
        }
    end
    mod.action_events()
    package.preload["devmon.diagnostics"] = nil
    body = HTTP.output()
    check(body:find('"id":"' .. event_id .. '"', 1, true) ~= nil,
        "19: event in the custom evidence directory was not listed", body)
    HTTP.reset()
    HTTP.form.id = event_id
    mod.action_event_download()
    check(HTTP.output() == '{"id":"custom"}',
        "19: listed event in the custom evidence directory was not downloadable",
        HTTP.output())
end

-- 19a. Event downloads read the configured evidence directory, with the same
--      default used by the recorder when the option is absent or invalid.
do
    reset()
    local event_id = "E20261020T000000-000"
    event_files["/etc/devmon/evidence/" .. event_id .. ".json"] = '{"id":"default"}'
    HTTP.form.id = event_id
    mod.action_event_download()
    check(HTTP.output() == '{"id":"default"}',
        "19a: default event evidence directory was not used", HTTP.output())

    reset()
    CURRENT_UCI:set("devmon", "main", "evidence_dir", "/tmp/devmon event;safe")
    event_files["/tmp/devmoneventsafe/" .. event_id .. ".json"] = '{"id":"custom"}'
    HTTP.form.id = event_id
    mod.action_event_download()
    check(HTTP.output() == '{"id":"custom"}',
        "19a: configured and sanitized event evidence directory was not used",
        HTTP.output())
end

-- 19b. The page's combined status endpoint must merge collector, recorder and
-- shaping state without replacing any of them. This is the seam that previously
-- left the UI unable to display AQM counters from the policy status file.
do
    reset()
    collector_status_text = '{"meta":{"ts":11,"interval":10,"effective_interval":30,"collect_ms":2400},"global":{},"devices":[]}'
    watch_status_text = '{"ts":11,"state":"normal","degraded":[],"event":null,"evidence":{"count":0,"bytes":0,"overflow":0}}'
    policy_status_text = '{"ts":11,"state":"active","enabled":1,"shaping":{"state":"active","aqm":{"down":{"dropped":7},"up":{"dropped":2}}},"errors":[]}'
    HTTP.reset()
    mod.action_status()
    local body = HTTP.output()
    check(body:find('"effective_interval":30', 1, true) ~= nil,
        "19b: collector status was not merged", body)
    check(body:find('"watch":{"ts":11,"state":"normal"', 1, true) ~= nil,
        "19b: watch status was not merged", body)
    check(body:find('"policy":{"ts":11,"state":"active"', 1, true) ~= nil,
        "19b: policy status was not merged", body)
    check(body:find('"down":{"dropped":7}', 1, true) ~= nil,
        "19b: AQM counters were dropped at the controller seam", body)
end

-- 20. The policy status endpoint returns adaptive configuration independently
--     from the last runtime status file. The page uses this UCI view to populate
--     the form even before the engine has published its first status document.
do
    reset()
    CURRENT_UCI:set("devmon", "policy", "enabled", "1")
    CURRENT_UCI:set("devmon", "policy", "autorate_enabled", "1")
    CURRENT_UCI:set("devmon", "policy", "autorate_min_kbit", "25000")
    CURRENT_UCI:set("devmon", "policy", "autorate_max_kbit", "120000")
    CURRENT_UCI:set("devmon", "policy", "autorate_rtt_threshold_ms", "20")
    CURRENT_UCI:set("devmon", "policy", "autorate_refractory_s", "90")
    HTTP.reset()
    mod.action_policy_status()
    local out = HTTP.output()
    check(out:find(
        '"autorate_config":{"enabled":"1","min_kbit":25000,"max_kbit":120000,"rtt_threshold_ms":20,"refractory_s":90}',
        1, true) ~= nil, "20: autorate config reported", out)
end

-- 21. A complete shaping save stores all controller fields, commits once, and
--     leaves the static total rates untouched. Autorate must be able to move
--     its live class without rewriting the administrator's fallback values.
do
    reset()
    CURRENT_UCI:set("devmon", "policy", "enabled", "1")
    CURRENT_UCI:set("devmon", "policy", "total_down_kbit", "65000")
    CURRENT_UCI:set("devmon", "policy", "total_up_kbit", "55000")
    CURRENT_UCI:set("devmon", "policy", "autorate_enabled", "0")
    HTTP.form.enabled = "1"
    HTTP.form.autorate_enabled = "1"
    HTTP.form.autorate_min_kbit = "30000"
    HTTP.form.autorate_max_kbit = "120000"
    HTTP.form.autorate_rtt_threshold_ms = "20"
    HTTP.form.autorate_refractory_s = "90"
    mod.action_shaping_save()
    local out = HTTP.output()
    check(out:find('"saved":true', 1, true) ~= nil, "21: save accepted", out)
    check(out:find('"autorate_config":{"enabled":"1","min_kbit":30000,"max_kbit":120000,"rtt_threshold_ms":20,"refractory_s":90}',
        1, true) ~= nil, "21: saved config echoed", out)
    check(CURRENT_UCI:get("devmon", "policy", "autorate_enabled") == "1",
        "21: switch stored")
    check(CURRENT_UCI:get("devmon", "policy", "autorate_min_kbit") == "30000",
        "21: minimum stored")
    check(CURRENT_UCI:get("devmon", "policy", "autorate_max_kbit") == "120000",
        "21: maximum stored")
    check(CURRENT_UCI:get("devmon", "policy", "autorate_rtt_threshold_ms") == "20",
        "21: threshold stored")
    check(CURRENT_UCI:get("devmon", "policy", "autorate_refractory_s") == "90",
        "21: refractory stored")
    check(CURRENT_UCI:get("devmon", "policy", "total_down_kbit") == "65000"
        and CURRENT_UCI:get("devmon", "policy", "total_up_kbit") == "55000",
        "21: static rates preserved")
    check(CURRENT_UCI.commits == 1, "21: exactly one commit", CURRENT_UCI.commits)
    check(restart_count() == 0, "21: running legacy shaper reloads without restart", restart_count())
end

-- Saves wake the existing loops. Only the legacy optional-instance switches
-- require a restart; neither net switch should tear down a live shaping tree.
do
    for _, engine in ipairs({"legacy", "net"}) do
        for _, enabled in ipairs({"0", "1"}) do
            reset()
            CURRENT_UCI:set("devmon", "main", "engine", engine)
            CURRENT_UCI:set("devmon", "block", "enabled", "1")
            HTTP.form.enabled = enabled
            HTTP.form["rule.0.target"] = "192.0.2.10"
            HTTP.form["rule.0.enable"] = "1"
            HTTP.form["rule.0.block"] = "1"
            mod.action_policy_save()
            check(HTTP.output():find('"saved":true', 1, true) ~= nil,
                "reload: block save accepted", HTTP.output())
            local expected = engine == "legacy" and enabled == "0" and 1 or 0
            check(restart_count() == expected, "reload: block lifecycle " .. engine .. enabled,
                restart_count())
            if expected == 0 then
                local directory = engine == "net" and "/tmp/devmon/net/wake" or "/tmp/devmon/block/wake"
                check(executed[#executed]:find(directory, 1, true) ~= nil,
                    "reload: wakes the owning block loop", executed[#executed])
            end

            reset()
            CURRENT_UCI:set("devmon", "main", "engine", engine)
            CURRENT_UCI:set("devmon", "policy", "enabled", "1")
            HTTP.form.enabled = enabled
            mod.action_shaping_save()
            check(HTTP.output():find('"saved":true', 1, true) ~= nil,
                "reload: shaping save accepted", HTTP.output())
            check(restart_count() == expected, "reload: shaping lifecycle " .. engine .. enabled,
                restart_count())
        end
    end
end

-- Network write boundaries must expose failed UCI writes and never wake or
-- restart with a partial configuration. These fail before the config commit.
do
    for _, failure in ipairs({"set", "add", "delete", "commit"}) do
        reset({rule_opts({target="192.0.2.20"})})
        HTTP.form.enabled = "1"
        HTTP.form["rule.0.target"] = "192.0.2.10"
        HTTP.form["rule.0.enable"] = "1"
        HTTP.form["rule.0.block"] = "1"
        if failure == "set" then CURRENT_UCI.fail_set = "block.enabled"
        elseif failure == "add" then CURRENT_UCI.fail_add = true
        elseif failure == "delete" then CURRENT_UCI.fail_delete = true
        else CURRENT_UCI.fail_commit = true end
        mod.action_policy_save()
        check(HTTP.output():find('"saved":false,"error":"uci-write-failed"', 1, true) ~= nil
            and #executed == 0, "write failure: policy " .. failure, HTTP.output())
    end
    for _, endpoint in ipairs({"action_shaping_save", "action_engine_save"}) do
        for _, failure in ipairs({"set", "commit"}) do
            reset()
            HTTP.form.enabled = "1"
            HTTP.form.engine = "net"
            if failure == "set" then
                CURRENT_UCI.fail_set = endpoint == "action_shaping_save" and "policy.enabled" or "main.engine"
            else CURRENT_UCI.fail_commit = true end
            mod[endpoint]()
            check(HTTP.output():find('"saved":false,"error":"uci-write-failed"', 1, true) ~= nil
                and #executed == 0, "write failure: " .. endpoint .. failure, HTTP.output())
        end
    end
end

-- A missing lease is valid deferred identity, but not permission to defer
-- validating rates and schedules until the device reconnects.
do
    for _, case in ipairs({
        {"time_start", "24:00", "invalid-time-start"},
        {"days", "8", "weekday-out-of-range"},
        {"up_kbit", "1", "upload-cap-unsupported"},
    }) do
        reset()
        CURRENT_UCI:set("devmon", "main", "engine", "net")
        HTTP.form.enabled = "1"
        HTTP.form["rule.0.device_id"] = "hostname:offline-fixture"
        HTTP.form["rule.0.enable"] = "1"
        HTTP.form["rule.0.block"] = "1"
        HTTP.form["rule.0." .. case[1]] = case[2]
        mod.action_policy_save()
        check(HTTP.output():find(case[3], 1, true) ~= nil
            and CURRENT_UCI.commits == 0 and #executed == 0,
            "offline rule: action validation " .. case[1], HTTP.output())
    end
end

-- 22. An older frontend posts only "enabled". Every adaptive field must remain
--     exactly as configured instead of being reset to defaults by the upgrade.
do
    reset()
    CURRENT_UCI:set("devmon", "policy", "enabled", "1")
    CURRENT_UCI:set("devmon", "policy", "total_down_kbit", "65000")
    CURRENT_UCI:set("devmon", "policy", "autorate_enabled", "1")
    CURRENT_UCI:set("devmon", "policy", "autorate_min_kbit", "25000")
    CURRENT_UCI:set("devmon", "policy", "autorate_max_kbit", "110000")
    CURRENT_UCI:set("devmon", "policy", "autorate_rtt_threshold_ms", "22")
    CURRENT_UCI:set("devmon", "policy", "autorate_refractory_s", "75")
    HTTP.form.enabled = "0"
    mod.action_shaping_save()
    local out = HTTP.output()
    check(out:find('"saved":true', 1, true) ~= nil,
        "22: old frontend save accepted", out)
    check(CURRENT_UCI:get("devmon", "policy", "enabled") == "0",
        "22: shaping switch changed")
    check(CURRENT_UCI:get("devmon", "policy", "total_down_kbit") == "65000",
        "22: static rate preserved")
    check(CURRENT_UCI:get("devmon", "policy", "autorate_enabled") == "1"
        and CURRENT_UCI:get("devmon", "policy", "autorate_min_kbit") == "25000"
        and CURRENT_UCI:get("devmon", "policy", "autorate_max_kbit") == "110000"
        and CURRENT_UCI:get("devmon", "policy", "autorate_rtt_threshold_ms") == "22"
        and CURRENT_UCI:get("devmon", "policy", "autorate_refractory_s") == "75",
        "22: adaptive fields preserved")
end

-- 23. Saving only adaptive fields must not silently switch shaping or rewrite
--     the static fallback values.
do
    reset()
    CURRENT_UCI:set("devmon", "policy", "enabled", "1")
    CURRENT_UCI:set("devmon", "policy", "total_down_kbit", "65000")
    CURRENT_UCI:set("devmon", "policy", "total_up_kbit", "55000")
    CURRENT_UCI:set("devmon", "policy", "autorate_enabled", "0")
    HTTP.form.autorate_enabled = "1"
    HTTP.form.autorate_min_kbit = "40000"
    HTTP.form.autorate_max_kbit = "100000"
    HTTP.form.autorate_rtt_threshold_ms = "18"
    HTTP.form.autorate_refractory_s = "60"
    mod.action_shaping_save()
    local out = HTTP.output()
    check(out:find('"saved":true', 1, true) ~= nil,
        "23: autorate-only save accepted", out)
    check(CURRENT_UCI:get("devmon", "policy", "enabled") == "1",
        "23: shaping switch preserved")
    check(CURRENT_UCI:get("devmon", "policy", "total_down_kbit") == "65000"
        and CURRENT_UCI:get("devmon", "policy", "total_up_kbit") == "55000",
        "23: static rates preserved")
    check(CURRENT_UCI:get("devmon", "policy", "autorate_enabled") == "1",
        "23: autorate switch stored")
end

-- 24. Numeric and flag fields are a strict boundary: malformed values produce
--     a readable refusal before UCI or the service is touched. Coercing a bad
--     switch or rate to zero would silently disable rate shaping.
do
    local invalid_cases = {
        { "min-non-numeric", "autorate_min_kbit", "abc", "bad-autorate-min" },
        { "min-too-small", "autorate_min_kbit", "999", "bad-autorate-min" },
        { "max-too-large", "autorate_max_kbit", "1000001", "bad-autorate-max" },
        { "threshold-negative", "autorate_rtt_threshold_ms", "-1", "bad-autorate-threshold" },
        { "refractory-small", "autorate_refractory_s", "9", "bad-autorate-refractory" },
    }
    local i
    for i = 1, #invalid_cases do
        local case = invalid_cases[i]
        reset()
        HTTP.form.enabled = "1"
        HTTP.form.autorate_enabled = "1"
        HTTP.form.autorate_min_kbit = "20000"
        HTTP.form.autorate_max_kbit = "150000"
        HTTP.form.autorate_rtt_threshold_ms = "15"
        HTTP.form.autorate_refractory_s = "60"
        HTTP.form[case[2]] = case[3]
        mod.action_shaping_save()
        local out = HTTP.output()
        check(out:find(case[4], 1, true) ~= nil,
            "24 " .. case[1] .. ": reason reported", out)
        check(CURRENT_UCI.commits == 0,
            "24 " .. case[1] .. ": zero commits", CURRENT_UCI.commits)
        check(restart_count() == 0,
            "24 " .. case[1] .. ": zero restarts", restart_count())
    end

    reset()
    HTTP.form.autorate_min_kbit = "50000"
    HTTP.form.autorate_max_kbit = "50000"
    HTTP.form.autorate_rtt_threshold_ms = "15"
    HTTP.form.autorate_refractory_s = "60"
    mod.action_shaping_save()
    local out = HTTP.output()
    check(out:find("bad-autorate-range", 1, true) ~= nil,
        "24 range: reason reported", out)
    check(CURRENT_UCI.commits == 0, "24 range: zero commits", CURRENT_UCI.commits)

    reset()
    HTTP.form.enabled = "true"
    mod.action_shaping_save()
    out = HTTP.output()
    check(out:find("bad-shaping-enabled", 1, true) ~= nil,
        "24 shaping flag: reason reported", out)
    check(CURRENT_UCI.commits == 0, "24 shaping flag: zero commits", CURRENT_UCI.commits)

    reset()
    HTTP.form.autorate_enabled = "yes"
    mod.action_shaping_save()
    out = HTTP.output()
    check(out:find("bad-autorate-enabled", 1, true) ~= nil,
        "24 autorate flag: reason reported", out)
    check(CURRENT_UCI.commits == 0, "24 autorate flag: zero commits", CURRENT_UCI.commits)
end

-- 25. The shaping endpoint keeps the same CSRF boundary as every other write
--     endpoint and does not even resolve UCI before rejecting a bad token.
do
    reset()
    HTTP.form.token = "bad_csrf_token"
    HTTP.form.enabled = "1"
    HTTP.form.autorate_enabled = "1"
    mod.action_shaping_save()
    local out = HTTP.output()
    check(out:find('"saved":false', 1, true) ~= nil,
        "25: shaping save refused", out)
    check(out:find("forbidden", 1, true) ~= nil, "25: forbidden reason", out)
    check(HTTP.code == 403, "25: HTTP 403", HTTP.code)
    check(CURRENT_UCI.commits == 0, "25: zero commits", CURRENT_UCI.commits)
    check(restart_count() == 0, "25: zero restarts", restart_count())
end

-- 26. A hand-edited invalid UCI pair is sanitized at the controller boundary.
--     The page must not render zero/out-of-range bounds, and an older client
--     that posts only "enabled" must repair them instead of preserving them.
do
    reset()
    CURRENT_UCI:set("devmon", "policy", "autorate_min_kbit", "0")
    CURRENT_UCI:set("devmon", "policy", "autorate_max_kbit", "500")
    CURRENT_UCI:set("devmon", "policy", "autorate_rtt_threshold_ms", "1")
    CURRENT_UCI:set("devmon", "policy", "autorate_refractory_s", "9999")
    HTTP.reset()
    mod.action_policy_status()
    local out = HTTP.output()
    check(out:find('"min_kbit":20000', 1, true) ~= nil
        and out:find('"max_kbit":150000', 1, true) ~= nil
        and out:find('"rtt_threshold_ms":15', 1, true) ~= nil
        and out:find('"refractory_s":60', 1, true) ~= nil,
        "26: status sanitized invalid bounds", out)

    HTTP.reset()
    HTTP.form.token = "test_csrf_value"
    HTTP.form.enabled = "1"
    mod.action_shaping_save()
    out = HTTP.output()
    check(out:find('"saved":true', 1, true) ~= nil,
        "26: old frontend repair save accepted", out)
    check(CURRENT_UCI:get("devmon", "policy", "autorate_min_kbit") == "20000"
        and CURRENT_UCI:get("devmon", "policy", "autorate_max_kbit") == "150000"
        and CURRENT_UCI:get("devmon", "policy", "autorate_rtt_threshold_ms") == "15"
        and CURRENT_UCI:get("devmon", "policy", "autorate_refractory_s") == "60",
        "26: invalid UCI repaired")
    check(CURRENT_UCI.commits == 1, "26: one repair commit", CURRENT_UCI.commits)
end

-- 27. Counters above signed 32-bit and 4 GiB boundaries must serialize as
--     integers. Lua 5.1's %d raises rather than clamping here, which made both
--     routers' usage endpoint return HTTP 500 and left the view on "loading".
do
    reset()
    usage_day_text = "2026-10-28\n"
    usage_today_text = table.concat({
        "192.0.2.124 21189123253 171805217",
        "",
    }, "\n")
    usage_files = {
        ["/etc/devmon/usage/2026-10-27.tsv"] =
            "192.0.2.124 4294967296 3069253071\n",
        ["/etc/devmon/usage/2026-10-28.tsv"] = usage_today_text,
    }
    HTTP.reset()
    mod.action_usage()
    local out = HTTP.output()
    check(out:find(
        '"today":{"192.0.2.124":[21189123253,171805217]}',
        1, true) ~= nil, "27: large daily counters serialized", out)
    check(out:find(
        '"month":{"192.0.2.124":[25484090549,3241058288]}',
        1, true) ~= nil, "27: large monthly counters serialized", out)
    check(out:find('"day":"2026-10-28"', 1, true) ~= nil,
        "27: statistics day retained", out)
end

-- 27b. A software-forwarding host publishes both directions from the
--      netfilter backend even though no tc dirs.tsv exists. Conversely, an
--      upload-only tc host must stay explicitly partial instead of showing a
--      confident zero for download.
do
    reset()
    usage_day_text = "2026-10-31\n"
    usage_today_text = "203.0.113.28 2048 1024\n"
    counters_backend_text = "netfilter\n"
    HTTP.reset()
    mod.action_usage()
    local out = HTTP.output()
    check(out:find('"rx_supported":true', 1, true) ~= nil,
        "27b: netfilter download is supported", out)

    counters_backend_text = "tc\n"
    stats_dirs_text = "tx\n"
    HTTP.reset()
    mod.action_usage()
    out = HTTP.output()
    check(out:find('"rx_supported":false', 1, true) ~= nil,
        "27b: upload-only tc does not report download", out)
end

-- 27c. Total-byte and classification backends are independent facts. A
-- software-forwarding host must keep reporting netfilter for totals even when
-- protocol classification is disabled.
do
    reset()
    usage_day_text = "2026-11-15\n"
    usage_today_text = "203.0.113.28 2048 1024\n"
    counters_backend_text = "netfilter\n"
    stats_dirs_text = "tx\n"
    HTTP.reset()
    mod.action_usage()
    local out = HTTP.output()
    check(out:find('"backend":"netfilter"', 1, true) ~= nil,
        "27c: actual total backend is visible", out)
    check(out:find('"total_backend":"netfilter"', 1, true) ~= nil,
        "27c: dedicated total backend is visible", out)
    check(out:find('"classification_backend":"disabled"', 1, true) ~= nil,
        "27c: disabled classification is explicit", out)
    check(out:find('"rx_supported":true', 1, true) ~= nil,
        "27c: netfilter still supports both directions", out)
end

local function adler32(value)
    local a, b = 1, 0
    for index = 1, #value do
        a = (a + value:byte(index)) % 65521
        b = (b + a) % 65521
    end
    return string.format("%04x%04x", b, a)
end

-- 28. The read-only export endpoint is bounded, preserves the new IPv6
--     schema, and emits CSV escaping rather than raw ledger columns.
do
    reset()
    dpi_day_text = os.date("%Y-%m-%d") .. "\n"
    protocol_detail_text = table.concat({
        "192.0.2.10\tipv4\tHTTPS/TLS\t100\t20\tobserved",
        "2001:db8::10\tipv6\tQUIC\t300\t10\tobserved",
        "",
    }, "\n")
    HTTP.reset()
    HTTP.form.format = "csv"
    HTTP.form.scope = "today"
    HTTP.form.kind = "applications"
    mod.action_stats_export()
    local out = HTTP.output()
    check(out:find('"ip","family","application"', 1, true) ~= nil,
        "28: CSV header", out)
    check(out:find('"2001:db8::10","ipv6","QUIC",300,10,"observed"', 1, true) ~= nil,
        "28: IPv6 row", out)

    usage_today_text = "192.0.2.10 4294967296 1234\n"
    HTTP.reset()
    HTTP.form.format = "csv"
    HTTP.form.scope = "today"
    HTTP.form.kind = "devices"
    mod.action_stats_export()
    out = HTTP.output()
    check(out:find('"192.0.2.10",4294967296,1234', 1, true) ~= nil,
        "28: device total export", out)
end

-- Persisted malformed rows from the shipped classifier keep explicit embedded
-- bytes on display/export. Reading never replaces their original archives.
do
    reset()
    usage_day_text = "2026-12-07\n"
    local archived = table.concat({
        "192.0.2.10\tipv4\tHTTPS/TLS\t0\t0\tobserved 7000 2000",
        "192.0.2.10\t-mixed\tOther\t0\t0\tunknown",
        "192.0.2.10\tipv4\tunused\t0\t0\t 0 0",
        "192.0.2.11\tSSH\t100\t200\tobserved",
        "192.0.2.12\tHTTP\t0\t0\tobserved 30 40",
    }, "\n") .. "\n"
    usage_files = {["/etc/devmon/usage-detail/2026-12-07.tsv"] = archived}
    HTTP.reset()
    mod.action_usage()
    check(HTTP.output():find('"application":"HTTPS/TLS","down":7000,"up":2000,"confidence":"observed"',1,true) ~= nil,
        "archive compatibility: display restores embedded counters", HTTP.output())
    check(HTTP.output():find('"application":"HTTP","down":30,"up":40',1,true) ~= nil,
        "archive compatibility: five-column embedded counters recovered", HTTP.output())
    check(HTTP.output():find('"application":"Other","down":0,"up":0',1,true) ~= nil,
        "archive compatibility: lost Other bytes remain unknown zeros", HTTP.output())
    for _, format in ipairs({"csv", "json"}) do
        HTTP.reset()
        HTTP.form.format, HTTP.form.scope, HTTP.form.kind = format, "today", "applications"
        mod.action_stats_export()
        local out = HTTP.output()
        check(out:find("7000",1,true) ~= nil and out:find("2000",1,true) ~= nil
            and out:find("observed 7000",1,true) == nil,
            "archive compatibility: " .. format .. " restores explicit counters", out)
    end
    check(usage_files["/etc/devmon/usage-detail/2026-12-07.tsv"] == archived,
        "archive compatibility: read does not rewrite history")
end

-- 28b. Monthly exports include the live current day exactly once, fall back to
--      its archive after a restart, and enforce the device cap on keyed tables.
do
    reset()
    usage_day_text = "2026-11-06\n"
    usage_files = {
        ["/etc/devmon/usage/2026-11-05.tsv"] = "192.0.2.10 100 20\n",
        ["/etc/devmon/usage/2026-11-06.tsv"] = "192.0.2.10 300 40\n",
        ["/etc/devmon/usage-detail/2026-11-05.tsv"] = "192.0.2.10\tipv4\tHTTPS/TLS\t100\t20\tobserved\n",
        ["/etc/devmon/usage-detail/2026-11-06.tsv"] = "192.0.2.10\tipv4\tHTTPS/TLS\t300\t40\tobserved\n",
        ["/etc/devmon/usage-domains/2026-11-06.tsv"] = "192.0.2.10\texample.org\t300\t40\n",
    }
    local function export(kind)
        HTTP.reset()
        HTTP.form.format, HTTP.form.scope, HTTP.form.kind = "csv", "month", kind
        mod.action_stats_export()
        return HTTP.output()
    end
    local out = export("devices")
    check(out:find('"192.0.2.10",400,60',1,true) ~= nil,
        "28b: monthly fallback includes today's archive despite older rows",out)
    usage_today_text = "192.0.2.10 500 80\n"
    out = export("devices")
    check(out:find('"192.0.2.10",600,100',1,true) ~= nil,
        "28b: current live totals replace today's archive",out)
    protocol_detail_text = "192.0.2.10\tipv4\tHTTPS/TLS\t500\t80\tobserved\n"
    dpi_day_text = "2026-11-06\n"
    out = export("applications")
    check(out:find('500,80',1,true) ~= nil and not out:find('300,40',1,true)
        and out:find('100,20',1,true) ~= nil,
        "28b: monthly application detail uses current live data once",out)
    domain_detail_text = "192.0.2.10|example.org 500 80\n"
    out = export("domains")
    check(out:find('500,80',1,true) ~= nil and not out:find('300,40',1,true),
        "28b: monthly domains use current live data once",out)
    HTTP.reset(); mod.action_usage()
    check(HTTP.output():find('"domain":"example.org","down":500,"up":80',1,true) ~= nil,
        "28b: actual runtime domain format displays", HTTP.output())
    HTTP.reset(); HTTP.form.format, HTTP.form.scope, HTTP.form.kind = "json", "today", "domains"
    mod.action_stats_export()
    check(HTTP.output():find('"domain":"example.org","down":500,"up":80',1,true) ~= nil,
        "28b: actual runtime domain format exports JSON", HTTP.output())
    protocol_detail_text,domain_detail_text = nil,nil
    out = export("applications")
    check(out:find('300,40',1,true) ~= nil,
        "28b: missing live details fall back to archive",out)
    usage_files = {}
    local rows = {}
    for i=1,401 do
        rows[i] = string.format("198.51.%d.%d 1 2",100 + math.floor(i / 256), i % 256)
    end
    usage_today_text = table.concat(rows,"\n").."\n"
    out = export("devices")
    local _,count = out:gsub('\n','')
    check(count == 401,"28b: 400 devices plus one header",count)
end

-- 29. A stale or shadow-only engine can never stop nlbwmon. Both fields are
--     required, and refusal happens before UCI, service commands or commits.
do
    reset()
    stats_engine_text = '{"ready":true,"exact_ebpf":false}'
    HTTP.form.action = "takeover"
    mod.action_stats_switch()
    local out = HTTP.output()
    check(out:find("quality%-gate%-not%-ready") ~= nil,
        "29: shadow backend refused", out)
    check(CURRENT_UCI.commits == 0, "29: zero commits", CURRENT_UCI.commits)
    check(restart_count() == 0, "29: devmon not restarted", restart_count())
    local switched = false
    for _, command in ipairs(executed) do
        if command:find("nlbwmon", 1, true) then switched = true end
    end
    check(not switched, "29: nlbwmon command executed")
end

-- 30. A passing exact backend performs the reversible cutover exactly once.
do
    reset()
    stats_engine_text = '{"ready":true,"exact_ebpf":true}'
    HTTP.form.action = "takeover"
    mod.action_stats_switch()
    local out = HTTP.output()
    check(out:find('"saved":true', 1, true) ~= nil, "30: takeover saved", out)
    check(CURRENT_UCI:get("devmon", "main", "stats_protocol_enabled") == "1",
        "30: protocol mode stored")
    check(CURRENT_UCI.commits == 1, "30: one UCI commit", CURRENT_UCI.commits)
    check(restart_count() == 1, "30: one devmon restart", restart_count())
    local stopped = false
    for _, command in ipairs(executed) do
        if command:find("/etc/init.d/nlbwmon stop", 1, true) then stopped = true end
    end
    check(stopped, "30: nlbwmon stop requested")
    local verified = false
    for _, command in ipairs(executed) do
        if command:find("pidof nlbwmon >/dev/null 2>&1 || exit 0", 1, true) then
            verified = true
        end
    end
    check(verified, "30: stopped state was verified")
end

-- 31. Restore validates the complete checksum before staging even one file.
do
    reset()
    _DECODED_BACKUP = {
        format = "devmon-usage-backup",
        version = 1,
        checksum_algorithm = "adler32-v1",
        checksum = "00000000",
        files = {
            { path = "usage/2026-01-01.tsv", rows = { "192.0.2.10 1 2" } },
        },
    }
    HTTP.form.payload = "{}"
    mod.action_stats_restore()
    local out = HTTP.output()
    check(out:find("backup%-checksum") ~= nil, "31: checksum refused", out)
    check(next(written_files) == nil, "31: no destination staged")
end

-- 32. A valid backup stages writable data only after every path, active-day,
--     row and checksum check has passed.
do
    reset()
    local path = "usage/2026-01-01.tsv"
    local row = "192.0.2.10 1 2"
    _DECODED_BACKUP = {
        format = "devmon-usage-backup",
        version = 1,
        checksum_algorithm = "adler32-v1",
        checksum = adler32(path .. "\n" .. row),
        files = {
            { path = path, rows = { row } },
        },
    }
    HTTP.form.payload = "{}"
    mod.action_stats_restore()
    local out = HTTP.output()
    check(out:find('"saved":true', 1, true) ~= nil, "32: restore saved", out)
    check(written_files["/etc/devmon/usage/2026-01-01.tsv.restore.tmp"]
            == row .. "\n",
        "32: staged content", written_files["/etc/devmon/usage/2026-01-01.tsv.restore.tmp"])
end

-- DPI can retain the preceding day/month after usage has advanced. Protect its
-- daily, carry and monthly destinations independently, including withdrawn dates
-- during publication. The same date is valid archived usage once usage advances.
do
    local function restore_file(path, rows)
        _DECODED_BACKUP = {format="devmon-usage-backup", version=1,
            checksum_algorithm="adler32-v1",
            checksum=adler32(path .. (#rows > 0 and ("\n" .. table.concat(rows, "\n")) or "")),
            files={{path=path, rows=rows}}}
        HTTP.form.payload = "{}"
        mod.action_stats_restore()
        return HTTP.output()
    end
    for _, dates in ipairs({
        {"2026-12-08", "2026-12-07"},
        {"2026-12-01", "2026-11-30"},
    }) do
        for _, marker in ipairs({"live", "pending"}) do
            for _, kind in ipairs({"usage-detail", "usage-domains", "usage-summary", "usage-domain-summary"}) do
                local names = kind:find("summary", 1, true)
                    and {dates[2] .. ".carry.tsv", dates[2]:sub(1,7) .. ".tsv"}
                    or {dates[2] .. ".tsv"}
                for _, name in ipairs(names) do
                    reset()
                    usage_day_text = dates[1] .. "\n"
                    if marker == "live" then dpi_day_text = dates[2] .. "\n"
                    else dpi_pending_day_text = dates[2] .. "\n" end
                    local path = kind .. "/" .. name
                    local rows = name:find(".carry.", 1, true) and {"D\t" .. dates[2]} or {}
                    local out = restore_file(path, rows)
                    check(out:find('"error":"backup-active-day"',1,true) ~= nil,
                        "restore DPI date: protected " .. marker .. " " .. path, out)
                    check(next(written_files) == nil and #renamed_files == 0,
                        "restore DPI date: no staging " .. marker .. " " .. path)
                end
            end
            reset()
            usage_day_text = dates[1] .. "\n"
            if marker == "live" then dpi_day_text = dates[2] .. "\n"
            else dpi_pending_day_text = dates[2] .. "\n" end
            local path = "usage/" .. dates[2] .. ".tsv"
            local row = "192.0.2.1 7 8"
            local out = restore_file(path, {row})
            check(out:find('"saved":true',1,true) ~= nil
                and written_files["/etc/devmon/" .. path .. ".restore.tmp"] == row .. "\n",
                "restore DPI date: independent archived usage remains writable " .. marker, out)
        end
    end
    reset()
    usage_day_text, dpi_day_text = "2026-12-01\n", "2026-12-01\n"
    dpi_pending_day_text = "2026-11-30\n"
    local out = restore_file("usage-summary/2026-11.tsv", {})
    check(out:find('"error":"backup-active-day"',1,true) and next(written_files) == nil,
        "restore DPI date: receipt remains protected until transition completes", out)
    reset()
    usage_day_text, dpi_day_text = "2026-12-08\n", "2026-12-07\n"
    local path = "usage-summary/2026-12-06.carry.tsv"
    out = restore_file(path, {"D\t2026-12-06"})
    check(out:find('"saved":true',1,true) ~= nil,
        "restore DPI date: unrelated historical carry remains writable", out)
    reset()
    usage_day_text, dpi_pending_day_text = "2025-01-01\n", ""
    local date = os.date("%Y-%m-%d")
    out = restore_file("usage-detail/" .. date .. ".tsv", {})
    check(out:find('"error":"backup-active-day"',1,true) and next(written_files) == nil,
        "restore DPI date: initial pending publication protects its target date", out)
    for _, marker in ipairs({"live", "pending"}) do
        reset()
        usage_day_text = "2026-12-08\n"
        if marker == "live" then dpi_day_text = "2026-02-30\n"
        else dpi_pending_day_text = "2026-02-30\n" end
        out = restore_file("usage-detail/2025-01-01.tsv", {})
        check(out:find('"error":"backup-dpi-day-invalid"',1,true) and next(written_files) == nil,
            "restore DPI date: invalid " .. marker .. " marker fails explicitly", out)
        HTTP.body = {}
        out = restore_file("usage/2025-01-01.tsv", {"192.0.2.1 7 8"})
        check(out:find('"saved":true',1,true) ~= nil,
            "restore DPI date: invalid marker does not block archived usage " .. marker, out)
    end
end

-- Every restored file shares the downloader's 256 KiB cap, including ordinary
-- history. A later oversized file must not stage an earlier valid file.
do
    for _, kind in ipairs({"usage", "usage-detail", "usage-domains",
        "usage-summary", "usage-domain-summary"}) do
        for _, bytes in ipairs({262144, 262145, 331600}) do
            reset()
            local name = kind:find("summary", 1, true) and "2026-01.tsv" or "2026-01-01.tsv"
            local path = kind .. "/" .. name
            local rows = {}
            local left = bytes
            while left > 0 do
                local size = math.min(left, bytes == 331600 and 829 or 4096)
                rows[#rows + 1] = string.rep("a", size - 1)
                left = left - size
            end
            local first = {path="usage/2025-12-01.tsv", rows={"192.0.2.10 1 2"}}
            _DECODED_BACKUP = {format="devmon-usage-backup", version=1,
                checksum_algorithm="adler32-v1",
                checksum=adler32(first.path .. "\n" .. first.rows[1] .. "\n"
                    .. path .. "\n" .. table.concat(rows, "\n")),
                files={first, {path=path, rows=rows}}}
            HTTP.form.payload = "{}"
            mod.action_stats_restore()
            local out = HTTP.output()
            if bytes == 262144 then
                check(out:find('"saved":true',1,true), "restore file cap: exact limit " .. kind, out)
                check(written_files["/etc/devmon/" .. path .. ".restore.tmp"]
                    == table.concat(rows, "\n") .. "\n", "restore file cap: valid bytes " .. kind)
            else
                check(out:find('"error":"backup-file-size"',1,true),
                    "restore file cap: reject " .. kind .. " " .. bytes, out)
                check(next(written_files) == nil, "restore file cap: no writes " .. kind .. " " .. bytes)
            end
        end
    end
end

-- 33. Statistics settings reject malformed bounds before UCI changes. Older
--     clients may omit fields, but an explicitly bad field must not silently
--     reset a live retention or flush policy.
do
    reset()
    HTTP.form.stats_backend = "auto"
    HTTP.form.stats_protocol_enabled = "1"
    HTTP.form.stats_detail_topn = "0"
    mod.action_stats_save()
    local out = HTTP.output()
    check(out:find("bad%-stats%-topn") ~= nil, "33: bad Top-N", out)
    check(CURRENT_UCI.commits == 0, "33: zero commits", CURRENT_UCI.commits)

    HTTP.reset()
    HTTP.form.token = "test_csrf_value"
    HTTP.form.stats_backend = "auto"
    HTTP.form.stats_detail_flush_interval = "59"
    mod.action_stats_save()
    out = HTTP.output()
    check(out:find("bad%-stats%-flush") ~= nil, "33: bad flush", out)
    check(CURRENT_UCI.commits == 0, "33: still zero commits", CURRENT_UCI.commits)
end

-- 34. If the replacement service cannot restart, nlbwmon is never stopped.
--     This keeps the original statistics path running when a cutover fails.
do
    reset()
    stats_engine_text = '{"ready":true,"exact_ebpf":true}'
    fail_command_pattern = "/etc/init.d/devmon restart"
    HTTP.form.action = "takeover"
    mod.action_stats_switch()
    local out = HTTP.output()
    check(out:find("devmon%-restart%-failed") ~= nil, "34: restart failure reported", out)
    local switched = false
    for _, command in ipairs(executed) do
        if command:find("/etc/init.d/nlbwmon", 1, true) then switched = true end
    end
    check(not switched, "34: nlbwmon was stopped after a failed restart")
    check(CURRENT_UCI:get("devmon", "main", "stats_protocol_enabled") == "0",
        "34: experimental mode reverted")
end

-- 35. Restore turns the classifier off, enables nlbwmon, and verifies that the
--     daemon actually came back before reporting success.
do
    reset()
    HTTP.form.action = "restore"
    mod.action_stats_switch()
    local out = HTTP.output()
    check(out:find('"saved":true', 1, true) ~= nil, "35: restore saved", out)
    check(CURRENT_UCI:get("devmon", "main", "stats_protocol_enabled") == "0",
        "35: protocol mode cleared")
    check(CURRENT_UCI.commits == 1, "35: one UCI commit", CURRENT_UCI.commits)
    check(restart_count() == 1, "35: one devmon restart", restart_count())
    local enabled, started, verified = false, false, false
    for _, command in ipairs(executed) do
        if command:find("/etc/init.d/nlbwmon enable", 1, true) then enabled = true end
        if command:find("/etc/init.d/nlbwmon start", 1, true) then started = true end
        if command:find("pidof nlbwmon", 1, true)
            and not command:find("! pidof nlbwmon", 1, true) then verified = true end
    end
    check(enabled and started and verified, "35: nlbwmon restore was verified")
end

-- 36. If nlbwmon cannot be stopped and confirmed absent, the replacement mode
--     is rolled back so the accepted-but-failed cutover does not leave both
--     accounting daemons enabled.
do
    reset()
    stats_engine_text = '{"ready":true,"exact_ebpf":true}'
    fail_command_pattern = "/etc/init.d/nlbwmon stop"
    HTTP.form.action = "takeover"
    mod.action_stats_switch()
    local out = HTTP.output()
    check(out:find("nlbwmon%-switch%-failed") ~= nil,
        "36: failed cutover reported", out)
    check(CURRENT_UCI:get("devmon", "main", "stats_protocol_enabled") == "0",
        "36: protocol mode rolled back")
    check(CURRENT_UCI.commits == 2, "36: enable and rollback commits", CURRENT_UCI.commits)
    check(restart_count() == 2, "36: replacement restarted before and after rollback",
        restart_count())
end

-- 37. A capped or unreadable backup is explicitly partial. Reaching an exact
--     boundary is still complete when there is no additional source data.
do
    for _,count in ipairs({128,129}) do
        reset()
        local paths = {}
        usage_files = {}
        for i=1,count do
            local path = string.format("/etc/devmon/usage/2025-%02d-%02d.tsv",math.floor((i-1)/28)+1,(i-1)%28+1)
            paths[i] = path
            usage_files[path] = "192.0.2.10 1 2\n"
        end
        backup_listing = {["/etc/devmon/usage"]=paths}
        mod.action_stats_backup()
        local out=HTTP.output()
        check(out:find('"truncated":'..tostring(count>128),1,true) ~= nil,
            "37: backup file boundary "..count)
    end
    for _,content in ipairs({string.rep("x",262145),false}) do
        reset()
        local path="/etc/devmon/usage/2025-01-01.tsv"
        backup_listing = {["/etc/devmon/usage"]={path}}
        usage_files = {[path]=content or nil}
        mod.action_stats_backup()
        check(HTTP.output():find('"truncated":true',1,true) ~= nil,
            "37: oversized or unreadable file cannot be a complete backup")
    end
    for _,extra in ipairs({false,true}) do
        reset()
        local paths={}; usage_files={}
        for i=1,3 do
            local path=string.format("/etc/devmon/usage/2025-01-%02d.tsv",i)
            paths[i]=path;usage_files[path]=string.rep("192.0.2.10 1 2\n",2000)
        end
        backup_listing={["/etc/devmon/usage"]=paths}
        if extra then
            local path="/etc/devmon/usage-detail/2025-01-01.tsv"
            usage_files[path]="192.0.2.10\tipv4\tHTTPS/TLS\t1\t2\tobserved\n"
            backup_listing["/etc/devmon/usage-detail"]={path}
        end
        mod.action_stats_backup()
        check(HTTP.output():find('"truncated":'..tostring(extra),1,true) ~= nil,
            "37: backup row boundary with extra="..tostring(extra))
    end
end

-- 38. A failed write/flush never replaces an old ledger with partial content.
do
    for _,mode in ipairs({"write","close","chmod"}) do
        reset()
        local path,row="usage/2025-01-01.tsv","192.0.2.10 1 2"
        _DECODED_BACKUP={format="devmon-usage-backup",version=1,
            checksum_algorithm="adler32-v1",checksum=adler32(path.."\n"..row),
            files={{path=path,rows={row}}}}
        HTTP.form.payload="{}"
        fail_write,fail_close=mode=="write",mode=="close"
        if mode=="chmod" then fail_command_pattern="chmod 600" end
        mod.action_stats_restore()
        check(HTTP.output():find('"saved":false',1,true) ~= nil,
            "38: "..mode.." failure is reported",HTTP.output())
        check(#renamed_files==0,"38: "..mode.." failure preserves original files")
    end
end

-- 39. A real TSV backup row survives JSON encoding/decoding, then restores
-- byte-for-byte with its original checksum. This catches display sanitizing
-- accidentally being reused by the backup serializer.
do
    reset()
    local path="/etc/devmon/usage-detail/2025-01-01.tsv"
    local row='192.0.2.10\tipv4\tapp "quoted"\\name\t123\t456\tobserved'
    usage_files={[path]=row.."\n"}
    backup_listing={["/etc/devmon/usage-detail"]={path}}
    mod.action_stats_backup()
    local backup=HTTP.output()
    local encoded=backup:match('"rows":%["(.-)"%]')
    check(encoded and encoded:find('\\u0009',1,true) ~= nil,"39: TSV delimiters encoded losslessly")
    -- Decode this JSON string using the standard JSON escape grammar, without
    -- using the implementation escape helper or a duplicate serializer.
    local function decode_row(s)
        local out,i={},1
        while i<=#s do
            local c=s:sub(i,i)
            if c=='\\' then
                local e=s:sub(i+1,i+1)
                if e=='u' then
                    out[#out+1]=string.char(tonumber(s:sub(i+2,i+5),16));i=i+6
                else
                    local escapes={['"']='"',['\\']='\\',['/']='/',t='\t',r='\r',n='\n',b='\b',f='\f'}
                    out[#out+1]=assert(escapes[e]);i=i+2
                end
            else out[#out+1]=c;i=i+1 end
        end
        return table.concat(out)
    end
    local decoded=decode_row(encoded or "")
    check(decoded==row,"39: decoded row equals original")
    _DECODED_BACKUP={format="devmon-usage-backup",version=1,
        checksum_algorithm="adler32-v1",checksum=backup:match('"checksum":"([^"]+)"'),
        files={{path="usage-detail/2025-01-01.tsv",rows={decoded}}}}
    HTTP.reset();HTTP.form.token="test_csrf_value";HTTP.form.payload=backup
    mod.action_stats_restore()
    check(HTTP.output():find('"saved":true',1,true) ~= nil,"39: own backup restores",HTTP.output())
    check(written_files[path..".restore.tmp"]==row.."\n","39: restored TSV bytes preserved")
    reset();fail_backup_list=true
    mod.action_stats_backup()
    check(HTTP.output():find('"truncated":true',1,true) ~= nil,"39: enumeration failure is not a complete backup")
end

-- 40. Concurrent restores fail before staging; ordinary failures release the
--     OS lock so a later request can recover without deleting a stale lock.
do
    reset()
    local path,row="usage/2025-01-01.tsv","192.0.2.10 1 2"
    _DECODED_BACKUP={format="devmon-usage-backup",version=1,
        checksum_algorithm="adler32-v1",checksum=adler32(path.."\n"..row),
        files={{path=path,rows={row}}}}
    HTTP.form.payload="{}";backup_lock_busy=true
    mod.action_stats_restore()
    check(HTTP.output():find('backup-busy',1,true)~=nil,"40: concurrent restore refused")
    check(next(written_files)==nil,"40: busy request did not stage data")
    check(backup_lock_closed==1,"40: busy request closed descriptor")
    backup_lock_busy=false;fail_write=true;HTTP.body={}
    mod.action_stats_restore()
    check(backup_lock_closed==2,"40: failed write released restore lock")
end

-- 41. JSON escaping can be larger than the TSV source. A backup cannot claim
-- completeness while exceeding the restore endpoint's payload/row bounds.
do
    reset()
    local paths={};usage_files={}
    for i=1,5 do
        local path=string.format("/etc/devmon/usage-detail/2025-01-%02d.tsv",i)
        paths[i]=path;usage_files[path]=string.rep(string.rep("\\",4000).."\n",65)
    end
    backup_listing={["/etc/devmon/usage-detail"]=paths}
    mod.action_stats_backup()
    check(#HTTP.output()<=1572864,"41: encoded JSON stays within restore payload limit")
    check(HTTP.output():find('"truncated":true',1,true)~=nil,"41: escaped overflow is partial")
    reset()
    local path="/etc/devmon/usage/2025-01-01.tsv"
    usage_files={[path]=string.rep("x",4097).."\n"}
    backup_listing={["/etc/devmon/usage"]={path}}
    mod.action_stats_backup()
    check(HTTP.output():find('"truncated":true',1,true)~=nil,"41: unrestorable long row is partial")
end

-- 42. Target Lua rejects unsigned values above INT32_MAX in integer formats.
-- This independently checked Adler-32 vector has its high bit set. Both
-- backup download and restore must retain the existing eight-hex checksum.
do
    reset()
    local path, row = "usage/2025-01-01.tsv", "192.0.2.10 1 2"
    usage_files = {["/etc/devmon/" .. path] = row .. "\n"}
    backup_listing = {["/etc/devmon/usage"] = {"/etc/devmon/" .. path}}
    local native_format = string.format
    string.format = function(fmt, ...)
        if fmt:match("%%[-+ #0]*%d*[diouxX]") then
            for _, value in ipairs({...}) do
                if type(value) == "number" and (value > 2147483647 or value < -2147483648) then
                    error("integer expected, got number (32-bit target)")
                end
            end
        end
        return native_format(fmt, ...)
    end
    local ok, err = pcall(mod.action_stats_backup)
    local backup = HTTP.output()
    _DECODED_BACKUP = {format="devmon-usage-backup", version=1,
        checksum_algorithm="adler32-v1", checksum="a801084b",
        files={{path=path, rows={row}}}}
    HTTP.reset(); HTTP.form.token="test_csrf_value"; HTTP.form.payload="{}"
    local restored, restore_err = pcall(mod.action_stats_restore)
    string.format = native_format
    check(ok, "42: high-bit backup checksum on 32-bit Lua", err)
    check(backup:find('"checksum":"a801084b"', 1, true) ~= nil,
        "42: checksum matches independent Adler-32 vector")
    check(restored, "42: high-bit restore checksum on 32-bit Lua", restore_err)
    check(HTTP.output():find('"saved":true', 1, true) ~= nil,
        "42: existing checksum format still restores")
    check(written_files["/etc/devmon/" .. path .. ".restore.tmp"] == row .. "\n",
        "42: high-bit backup preserves restored bytes")
end

-- Carries preserve per-day provenance after pruning and take precedence over
-- a daily file left behind by an interrupted prune. Today live wins once.
do
    reset()
    usage_day_text = "2026-11-06\n"
    local app_carry = table.concat({
        "D\t2026-11-04",
        "R\t2026-11-04\t192.0.2.10\tipv4\tHTTP\t70\t20\tobserved",
    }, "\n") .. "\n"
    local today_carry = "D\t2026-11-06\nR\t2026-11-06\t192.0.2.10\tipv4\tHTTP\t300\t40\tobserved\n"
    local domain_carry = app_carry:gsub("\tipv4\tHTTP", "\texample.org"):gsub("\tobserved", "")
    usage_files = {
        ["/etc/devmon/usage-summary/2026-11-04.carry.tsv"] = app_carry,
        ["/etc/devmon/usage-summary/2026-11-06.carry.tsv"] = today_carry,
        ["/etc/devmon/usage-domain-summary/2026-11-04.carry.tsv"] = domain_carry,
        ["/etc/devmon/usage-domain-summary/2026-11-06.carry.tsv"] = today_carry:gsub("\tipv4\tHTTP", "\texample.org"):gsub("\tobserved", ""),
        ["/etc/devmon/usage-detail/2026-11-04.tsv"] = "192.0.2.10\tipv4\tHTTP\t999\t999\tobserved\n",
        ["/etc/devmon/usage-domains/2026-11-04.tsv"] = "192.0.2.10\texample.org\t999\t999\n",
        ["/etc/devmon/usage-detail/2026-11-05.tsv"] = "192.0.2.10\tHTTP\t0\t0\tobserved 80 30\n",
        ["/etc/devmon/usage-domains/2026-11-05.tsv"] = "192.0.2.10\texample.org\t80\t30\n",
        ["/etc/devmon/usage-detail/2026-11-06.tsv"] = "192.0.2.10\tipv4\tHTTP\t888\t888\tobserved\n",
    }
    for _, kind in ipairs({"applications", "domains"}) do
        for _, format in ipairs({"csv", "json"}) do
            HTTP.reset(); HTTP.form.kind, HTTP.form.format, HTTP.form.scope = kind, format, "month"
            mod.action_stats_export()
            local out = HTTP.output()
            check(out:find("2026-11-04",1,true) and out:find("2026-11-05",1,true)
                and out:find("2026-11-06",1,true) and not out:find("999",1,true)
                and not out:find("888",1,true), "carry month: dates and precedence " .. kind .. format, out)
            check(out:find("70",1,true) and out:find("80",1,true) and out:find("300",1,true),
                "carry month: retained and recovered bytes " .. kind .. format, out)
        end
    end
    protocol_detail_text = "192.0.2.10\tipv4\tHTTP\t500\t60\tobserved\n"
    domain_detail_text = "192.0.2.10|example.org 500 60\n"
    dpi_day_text = "2026-11-06\n"
    for _, kind in ipairs({"applications", "domains"}) do
        HTTP.reset(); HTTP.form.kind, HTTP.form.format, HTTP.form.scope = kind, "json", "month"
        mod.action_stats_export()
        local out = HTTP.output()
        local _, today_count = out:gsub('"day":"2026%-11%-06"', "")
        check(today_count == 1 and out:find('"down":500,"up":60',1,true)
            and not out:find('"down":300',1,true), "carry month: live wins exactly once " .. kind, out)
    end
    protocol_detail_text, domain_detail_text = "", ""
    HTTP.reset(); HTTP.form.kind, HTTP.form.format, HTTP.form.scope = "domains", "json", "month"
    mod.action_stats_export()
    check(not HTTP.output():find('"day":"2026-11-06"',1,true)
        and HTTP.output():find('"day":"2026-11-04"',1,true),
        "carry month: explicit empty live day suppresses only today's carry", HTTP.output())
    protocol_detail_text, domain_detail_text = nil, nil
    HTTP.reset(); mod.action_usage()
    check(HTTP.output():find('"application":"HTTP","down":300,"up":40',1,true)
        and HTTP.output():find('"domain":"example.org","down":300,"up":40',1,true),
        "carry display: current carried day is readable", HTTP.output())
    check(usage_files["/etc/devmon/usage-summary/2026-11-04.carry.tsv"] == app_carry,
        "carry consumers never rewrite source history")
    usage_files["/etc/devmon/usage-summary/2026-11-06.carry.tsv"] = "D\t2026-11-31\n"
    HTTP.reset(); mod.action_usage()
    check(HTTP.output():find('"detail_error":"detail-carry-invalid"',1,true),
        "carry display: invalid date is explicit", HTTP.output())
    HTTP.reset(); HTTP.form.kind, HTTP.form.format, HTTP.form.scope = "applications", "json", "month"
    mod.action_stats_export()
    check(HTTP.code == 500 and HTTP.output():find('detail-carry-invalid',1,true),
        "carry export: invalid carry cannot masquerade as partial success", HTTP.output())
end

do
    for _, kind in ipairs({"usage-summary", "usage-domain-summary"}) do
        reset()
        usage_day_text = "2026-12-07\n"
        local path = kind .. "/2024-02-29.carry.tsv"
        local row = kind == "usage-summary" and "192.0.2.10\tipv4\tHTTP\t70\t20\tobserved"
            or "192.0.2.10\texample.org\t70\t20"
        local rows = {"D\t2024-02-29", "R\t2024-02-29\t" .. row}
        local content = table.concat(rows, "\n") .. "\n"
        usage_files = {["/etc/devmon/" .. path] = content}
        backup_listing = {["/etc/devmon/" .. kind] = {"/etc/devmon/" .. path}}
        mod.action_stats_backup()
        local backup = HTTP.output()
        check(backup:find('"version":1',1,true) and backup:find('"truncated":false',1,true)
            and backup:find("D\\u00092024-02-29",1,true), "carry backup: original v1 encoding " .. kind, backup)
        _DECODED_BACKUP = {format="devmon-usage-backup", version=1, checksum_algorithm="adler32-v1",
            checksum=backup:match('"checksum":"([^"]+)"'), files={{path=path,rows=rows}}}
        HTTP.reset(); HTTP.form.token, HTTP.form.payload = "test_csrf_value", backup
        mod.action_stats_restore()
        check(HTTP.output():find('"saved":true',1,true)
            and written_files["/etc/devmon/" .. path .. ".restore.tmp"] == content,
            "carry backup: checksum and exact restored rows " .. kind, HTTP.output())
    end
    local canonical_row = "192.0.2.10\tipv4\tHTTP\t70\t20\tobserved"
    local good = {"D\t2024-02-29", "R\t2024-02-29\t" .. canonical_row}
    local invalid = {
        {"D\t2025-02-29"}, {"D\t2024-02-30"}, {"D\t2024-03-01"},
        {good[1], good[1]}, {good[1], good[2], good[2]}, {good[2]},
        {good[1], "R\t2024-02-28\t" .. canonical_row},
        {good[1], good[2]:gsub("\t70\t", "\t070\t")},
        {good[1], good[2]:gsub("\t70\t", "\t1e3\t")},
        {good[1], good[2]:gsub("observed$", "observed 70 20")},
        {good[1], ""}, {good[1], good[2]:gsub("\tipv4", "|bad\tipv4")},
    }
    for index, rows in ipairs(invalid) do
        reset(); usage_day_text = "2026-12-07\n"
        local path = "usage-summary/2024-02-29.carry.tsv"
        _DECODED_BACKUP = {format="devmon-usage-backup",version=1,checksum_algorithm="adler32-v1",
            checksum=adler32(path .. "\n" .. table.concat(rows,"\n")),files={{path=path,rows=rows}}}
        HTTP.form.payload="{}"; mod.action_stats_restore()
        check(HTTP.output():find('"error":"backup-carry"',1,true) and next(written_files)==nil,
            "carry restore: malformed input " .. index, HTTP.output())
    end
    reset(); usage_day_text = "2024-02-29\n"
    local path = "usage-summary/2024-02-29.carry.tsv"
    _DECODED_BACKUP = {format="devmon-usage-backup",version=1,checksum_algorithm="adler32-v1",
        checksum=adler32(path .. "\n" .. table.concat(good,"\n")),files={{path=path,rows=good}}}
    HTTP.form.payload="{}"; mod.action_stats_restore()
    check(HTTP.output():find('backup-active-day',1,true) and next(written_files)==nil,
        "carry restore: current day cannot be overwritten", HTTP.output())
    HTTP.body = {}; usage_day_text = "2024-02-28\n"
    mod.action_stats_restore()
    check(HTTP.output():find('"saved":true',1,true),
        "carry restore: inactive day of current month can restore", HTTP.output())
end

-- Every eligible block contributes provenance before kernel selector dedup.
do
    reset({
        rule_opts({device_id="mac:020000100001"}),
        rule_opts({target="192.0.2.10"}),
        rule_opts({target="192.0.2.10", enable="0"}),
        rule_opts({target="192.0.2.10", time_start="00:00", time_end="23:59", days="8"}),
        rule_opts({target="192.0.2.10", time_start="00:01", time_end="00:02"}),
    })
    CURRENT_UCI:set("devmon","main","engine","net")
    CURRENT_UCI:set("devmon","block","enabled","1")
    local real_date = os.date
    os.date = function(format, ...)
        if format == "*t" then return {hour=12,min=0,wday=2} end
        return real_date(format, ...)
    end
    block_status_text = '{"wan_dev":"eth1","block_hook_copies":1,"block_readback_error":false,"observed_blocks":[{"detail":"192.0.2.10/32","mac":"-","wan_dev":"eth1","target":"REJECT"}]}'
    HTTP.reset(); mod.action_policy_status()
    os.date = real_date
    local out = HTTP.output()
    check(out:find('"block_selectors":[{"cidr":"192.0.2.10/32","mac":"02:00:00:10:00:01"}]',1,true),
        "block provenance: device selector includes resolved MAC", out)
    check(out:find('"block_selectors":[{"cidr":"192.0.2.10/32","mac":"-"}]',1,true),
        "block provenance: overlapping group survives independently", out)
    local _, empty = out:gsub('"block_selectors":%[%]', "")
    check(empty == 3 and out:find('"plan_error":"weekday-out-of-range"',1,true),
        "block provenance: disabled and invalid schedule omitted explicitly", out)
    check(out:find('"runtime":' .. block_status_text,1,true),
        "block consumer: forwards exact observed selector and hook status", out)
    CURRENT_UCI:set("devmon","block","enabled","0")
    HTTP.reset(); mod.action_policy_status()
    check(not HTTP.output():find('"cidr":',1,true), "block provenance: global disabled gate")
end

do
    reset(); usage_day_text = "2026-11-06\n"
    local rows = {"D\t2026-11-04"}
    for i = 1, 3000 do
        rows[#rows + 1] = string.format("R\t2026-11-04\t192.0.2.10\tipv4\t%s%04d\t1\t2\tobserved", string.rep("a",70), i)
    end
    local content = table.concat(rows, "\n") .. "\n"
    assert(#content > 262144 and #content < 1048576)
    usage_files = {["/etc/devmon/usage-summary/2026-11-04.carry.tsv"] = content}
    HTTP.reset(); HTTP.form.kind, HTTP.form.format, HTTP.form.scope = "applications", "json", "month"
    mod.action_stats_export()
    check(HTTP.code ~= 500 and HTTP.output():find('"day":"2026-11-04"',1,true),
        "carry consumer: legitimate file above old backup cap accepted")
    local _, exported = HTTP.output():gsub('"day":"2026%-11%-04"', "")
    check(exported == 3000 and #HTTP.body > 3000 and HTTP.output():find('"complete":true',1,true),
        "carry export: all 3000 rows streamed without merged row cap", exported)
    HTTP.reset(); HTTP.form.kind, HTTP.form.format, HTTP.form.scope = "applications", "csv", "month"
    mod.action_stats_export()
    local _, csv_rows = HTTP.output():gsub("\n", "")
    check(csv_rows == 3001 and #HTTP.body == 3001,
        "carry export: CSV streams 3000 rows plus one header", csv_rows)
    usage_day_text = "2026-11-04\n"
    HTTP.reset(); mod.action_usage()
    check(HTTP.output():find('"applications":{"shown":500,"total":3000,"truncated":true}',1,true),
        "detail display: row limit exposes exact coverage", HTTP.output():sub(-400))
    backup_listing = {["/etc/devmon/usage-summary"]={"/etc/devmon/usage-summary/2026-11-04.carry.tsv"}}
    HTTP.reset(); mod.action_stats_backup()
    check(HTTP.output():find('"truncated":true',1,true), "carry backup: original 256KiB cap remains explicit")
    usage_day_text = "2026-11-06\n"
    local real_open = io.open
    io.open = function(path, mode)
        if path == "/etc/devmon/usage-summary/2026-11-04.carry.tsv" and mode == "r" then
            return nil, "permission denied", 13
        end
        return real_open(path, mode)
    end
    HTTP.reset(); HTTP.form.kind, HTTP.form.format, HTTP.form.scope = "applications", "json", "month"
    mod.action_stats_export()
    io.open = real_open
    check(HTTP.code == 500 and HTTP.output():find('detail-open-failed',1,true),
        "carry consumer: open error is explicit")
    io.open = function(path, mode)
        if path == "/etc/devmon/usage-summary/2026-11-04.carry.tsv" and mode == "r" then
            return {read=function() return nil, "read failed" end,close=function() return true end}
        end
        return real_open(path, mode)
    end
    HTTP.reset(); HTTP.form.kind, HTTP.form.format, HTTP.form.scope = "applications", "json", "month"
    mod.action_stats_export()
    io.open = real_open
    check(HTTP.code == 500 and HTTP.output():find('detail-read-failed',1,true),
        "carry consumer: read error is explicit")
    for _, format in ipairs({"csv", "json"}) do
        local reads = 0
        io.open = function(path, mode)
            if path == "/etc/devmon/usage-summary/2026-11-04.carry.tsv" and mode == "r" then
                reads = reads + 1
                if reads == 2 then return nil, "source changed", 2 end
            end
            return real_open(path, mode)
        end
        HTTP.reset(); HTTP.form.kind, HTTP.form.format, HTTP.form.scope = "applications", format, "month"
        mod.action_stats_export()
        io.open = real_open
        local out = HTTP.output()
        check(out:find('detail-source-disappeared',1,true)
            and (format == "csv" and out:find('"export_error"',1,true)
                or format == "json" and out:find('"complete":false',1,true) and out:sub(-1)=="}"),
            "detail streaming: second-pass failure remains legal and explicit " .. format, out:sub(-180))
    end
    usage_files["/etc/devmon/usage-summary/2026-11-04.carry.tsv"] = string.rep("x",1048577)
    HTTP.reset(); HTTP.form.kind, HTTP.form.format, HTTP.form.scope = "applications", "json", "month"
    mod.action_stats_export()
    check(HTTP.output():find('detail-size',1,true), "carry consumer: excess size is explicit")
end

do
    for _, action in ipairs({"takeover", "restore", "save"}) do
        for _, failure in ipairs({"set", "commit"}) do
            reset(); stats_engine_text = '{"ready":true,"exact_ebpf":true}'
            HTTP.form.action = action
            if failure == "set" then
                CURRENT_UCI.fail_set = action == "save" and "main.stats_backend" or "main.stats_protocol_enabled"
            else CURRENT_UCI.fail_commit = true end
            if action == "save" then mod.action_stats_save() else mod.action_stats_switch() end
            check(HTTP.output():find('"saved":false,"error":"uci-write-failed"',1,true)
                and #executed == 0, "stats write: " .. action .. failure .. " refuses before services", HTTP.output())
        end
    end
end

-- Stats may advance its day while DPI refuses rollover on a storage error.
-- Live detail has its own date, including the two passes of an export.
do
    reset()
    usage_day_text = "2026-12-08\n"
    usage_today_text = "192.0.2.1 10 20\n"
    dpi_day_text = "2026-12-07\n"
    protocol_detail_text = "192.0.2.1\tipv4\tHTTP\t100\t200\tobserved\n"
    domain_detail_text = "192.0.2.1|previous-day.test 300 400\n"
    usage_files = {
        ["/etc/devmon/usage-detail/2026-12-07.tsv"] = "192.0.2.1\tipv4\tHTTP\t1\t2\tobserved\n",
        ["/etc/devmon/usage-domains/2026-12-07.tsv"] = "192.0.2.1\tprevious-day.test\t3\t4\n",
        ["/etc/devmon/usage-summary/2026-12-07.carry.tsv"] = "D\t2026-12-07\nR\t2026-12-07\t192.0.2.1\tipv4\tHTTP\t5\t6\tobserved\n",
        ["/etc/devmon/usage-domain-summary/2026-12-07.carry.tsv"] = "D\t2026-12-07\nR\t2026-12-07\t192.0.2.1\tprevious-day.test\t7\t8\n",
    }
    HTTP.reset(); mod.action_usage()
    check(HTTP.output():find('"applications":[],"domains":[]',1,true),
        "DPI day: old live rows are absent from today's display", HTTP.output())
    for _, kind in ipairs({"applications", "domains"}) do
        HTTP.reset(); HTTP.form.kind, HTTP.form.format, HTTP.form.scope = kind, "json", "today"
        mod.action_stats_export()
        check(HTTP.output():find('"rows":[],"complete":true',1,true),
            "DPI day: today's export excludes old live " .. kind, HTTP.output())
        HTTP.reset(); HTTP.form.kind, HTTP.form.format, HTTP.form.scope = kind, "json", "month"
        mod.action_stats_export()
        local out = HTTP.output()
        local _, rows = out:gsub('"day":"2026%-12%-07"', "")
        check(rows == 1 and not out:find('"day":"2026-12-08"',1,true)
            and out:find(kind == "applications" and '"down":100,"up":200' or '"down":300,"up":400',1,true),
            "DPI day: monthly live replaces its real day's carry and archive once " .. kind, out)
    end
    dpi_day_text = "2026-12-08\n"
    protocol_detail_text = "192.0.2.1\tipv4\tHTTP\t30\t40\tobserved\n"
    domain_detail_text = "192.0.2.1|current-day.test 50 60\n"
    HTTP.reset(); mod.action_usage()
    check(HTTP.output():find('"application":"HTTP","down":30,"up":40',1,true)
        and HTTP.output():find('"domain":"current-day.test","down":50,"up":60',1,true),
        "DPI day: recovered current rows display", HTTP.output())
    HTTP.reset(); HTTP.form.kind, HTTP.form.format, HTTP.form.scope = "domains", "json", "month"
    mod.action_stats_export()
    check(HTTP.output():find('"day":"2026-12-07"',1,true)
        and HTTP.output():find('"day":"2026-12-08"',1,true)
        and HTTP.output():find('"down":7,"up":8',1,true),
        "DPI day: recovered export retains old carry and new live day", HTTP.output())
    for _, invalid in ipairs({"", "2026-02-30\n"}) do
        dpi_day_text = invalid
        HTTP.reset(); mod.action_usage()
        check(HTTP.output():find('"detail_error":"detail-live-day-invalid"',1,true),
            "DPI day: invalid marker display is explicit", HTTP.output())
    end
    dpi_day_text = nil
    HTTP.reset(); HTTP.form.kind, HTTP.form.format = "domains", "json"
    mod.action_stats_export()
    check(HTTP.code == 500 and HTTP.output():find('detail-live-day-missing',1,true),
        "DPI day: missing marker cannot guess from stats", HTTP.output())
    dpi_day_text = "2026-12-08\n"
    local previous_open = io.open
    local live_reads = 0
    io.open = function(path, mode)
        if path == "/tmp/devmon/stats/dpi/domains.tsv" and mode == "r" then
            live_reads = live_reads + 1
            if live_reads == 2 then dpi_day_text = "2026-12-09\n" end
        end
        return previous_open(path, mode)
    end
    HTTP.reset(); HTTP.form.kind, HTTP.form.format = "domains", "json"
    mod.action_stats_export()
    io.open = previous_open
    check(HTTP.output():find('"complete":false,"error":"detail-live-day-changed"',1,true),
        "DPI day: rollover during export is explicit", HTTP.output())
end

if failures > 0 then
    io.stderr:write(string.format(
        "controller-lua-tests: %d/%d checks failed\n", failures, checks))
    os.exit(1)
end
print(string.format("controller-lua-tests: %d checks passed", checks))
os.exit(0)

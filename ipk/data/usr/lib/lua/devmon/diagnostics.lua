-- devmon diagnostics helpers (pure Lua 5.1, BusyBox-friendly).
-- Used two ways:
--   1) required as a module by the LuCI controller (events listing/export/filter)
--   2) invoked as a CLI by devmon-watch.sh: lua diagnostics.lua export-event <dir> <max_bytes>

local M = {}

-- Lua patterns have no alternation; filter by substring keyword list instead.
function M.json_escape(s)
    if s == nil then return "" end
    s = tostring(s)
    s = s:gsub("\\", "\\\\")
    s = s:gsub('"', '\\"')
    s = s:gsub("\r", "\\r")
    s = s:gsub("\n", "\\n")
    s = s:gsub("\t", "\\t")
    s = s:gsub("[%z\1-\31]", function(c) return string.format("\\u%04x", string.byte(c)) end)
    return s
end

local function marker_present(path)
    local f = io.open(path, "r")
    if not f then return false end
    f:close()
    return true
end

-- Read bounded lines of a text file. Returns lines and whether the source
-- exceeded the bound. When keep_tail is true, retain the first max_lines - 1
-- lines and the latest source line so bounded exports keep both endpoints.
function M.read_lines(path, max_lines, keep_tail)
    local out = {}
    local f = io.open(path, "r")
    if not f then return out, false end
    local n = 0
    local limit = max_lines or 5000
    local truncated = false
    for line in f:lines() do
        n = n + 1
        if n <= limit then
            out[#out + 1] = line
        else
            truncated = true
            if keep_tail and limit > 0 then
                out[limit] = line
            else
                break
            end
        end
    end
    f:close()
    return out, truncated
end

-- Parse a "key=value" meta file into a table.
function M.parse_meta(path)
    local meta = {}
    for _, line in ipairs(M.read_lines(path, 200)) do
        local k, v = line:match("^([%w_]+)=(.*)$")
        if k then meta[k] = v end
    end
    return meta
end

-- Split a tab-separated line; values sanitized to printable.
function M.split_tsv(line)
    local fields = {}
    for field in (line .. "\t"):gmatch("([^\t]*)\t") do
        fields[#fields + 1] = field
    end
    return fields
end

-- Sample columns (must match devmon-watch.sh ring/event TSV order):
-- 1 mono 2 ts 3 wanup 4 wanip 5 pubok 6 pubtotal 7 dnsl 8 dnsp
-- 9 httpok 10 httptotal 11 ctcur 12 ctmax 13 ctdrop 14 ctearly 15 cinsf
-- 16 load 17 mem 18 flags
-- v0.3 appends 19 dns_ms 20 http_ms 21 pub_rtt_ms; old (18-column) evidence
-- packages from v0.2 stay readable and simply omit the new fields.
-- v0.8 appends 22 wan_route 23 gw_ip 24 gw_ping 25 http_codes; older
-- packages omit the fields they predate.
local SAMPLE_KEYS_V4 = {
    "mono", "ts", "wan_up", "wan_ip", "pub_ok", "pub_total",
    "dns_local", "dns_upstream", "http_ok", "http_total",
    "ct_cur", "ct_max", "ct_drop", "ct_early_drop", "ct_insert_failed",
    "load", "mem_avail", "flags",
    "dns_ms", "http_ms", "pub_rtt_ms",
    "wan_route", "gw_ip", "gw_ping", "http_codes"
}
-- v0.9.4 appends independent literal-IP HTTP counts. Old packages have no
-- such observation; omit it rather than fabricate a failed probe (0/0).
local SAMPLE_KEYS_V5 = {}
for i = 1, 25 do SAMPLE_KEYS_V5[i] = SAMPLE_KEYS_V4[i] end
SAMPLE_KEYS_V5[26] = "ip_ok"
SAMPLE_KEYS_V5[27] = "ip_total"
-- v0.13.4 preserves kernel loss and endpoint windows, formerly status-only.
local SAMPLE_KEYS_V6 = {}
for i = 1, 27 do SAMPLE_KEYS_V6[i] = SAMPLE_KEYS_V5[i] end
for i, key in ipairs({"softnet_drop", "nfq_queue_full", "nfq_delivery_failed",
    "window_ct_drop", "window_ct_early_drop", "window_ct_insert_failed",
    "window_softnet_drop", "window_nfq_queue_full", "window_nfq_delivery_failed",
    "endpoint_fail_layers", "endpoint_fail_rounds", "endpoint_fail_streak",
    "nfq_available"}) do SAMPLE_KEYS_V6[27 + i] = key end
local SAMPLE_KEYS_V3 = {}
local SAMPLE_KEYS_AUTH = {}
for i = 1, 40 do SAMPLE_KEYS_AUTH[i] = SAMPLE_KEYS_V6[i] end
SAMPLE_KEYS_AUTH[41] = "http_login_redirects"
SAMPLE_KEYS_AUTH[42] = "ip_login_redirects"
local SAMPLE_KEYS_POLICY = {}
for i = 1, 42 do SAMPLE_KEYS_POLICY[i] = SAMPLE_KEYS_AUTH[i] end
SAMPLE_KEYS_POLICY[43] = "http_policy_restrictions"
SAMPLE_KEYS_POLICY[44] = "ip_policy_restrictions"
-- v0.13.13 distinguishes the explicit proxy-ban notice from shared-network
-- restrictions. Counts are a subset of columns 43/44; old rows omit them.
local SAMPLE_KEYS_PROXY = {}
for i = 1, 44 do SAMPLE_KEYS_PROXY[i] = SAMPLE_KEYS_POLICY[i] end
SAMPLE_KEYS_PROXY[45] = "http_proxy_bans"
SAMPLE_KEYS_PROXY[46] = "ip_proxy_bans"
for i = 1, 24 do SAMPLE_KEYS_V3[i] = SAMPLE_KEYS_V4[i] end
-- v0.3 packages already carry 21 columns. Keep reading those fields when a
-- v0.8 package is not present; otherwise old evidence silently loses its
-- timing columns after the v0.8 parser starts expecting 24.
local SAMPLE_KEYS_V2 = {}
for i = 1, 21 do SAMPLE_KEYS_V2[i] = SAMPLE_KEYS_V4[i] end
local SAMPLE_KEYS_V1 = {}
for i = 1, 18 do SAMPLE_KEYS_V1[i] = SAMPLE_KEYS_V4[i] end

local function num_or_zero(v)
    local n = tonumber(v)
    return n and n or 0
end

local function sample_has_policy_restriction(fields)
    return #fields >= #SAMPLE_KEYS_POLICY
        and (num_or_zero(fields[43]) > 0 or num_or_zero(fields[44]) > 0)
end

local function record_policy_sample(policy, line)
    local fields = M.split_tsv(line)
    if sample_has_policy_restriction(fields) then
        policy.seen = true
        if #fields >= 46 then
            policy.proxy = policy.proxy
                or num_or_zero(fields[45]) > 0 or num_or_zero(fields[46]) > 0
            policy.shared = policy.shared
                or num_or_zero(fields[43]) > num_or_zero(fields[45])
                or num_or_zero(fields[44]) > num_or_zero(fields[46])
        end
    end
end

local function read_event_policy_samples(dir, policy)
    -- Event rows are bounded for JSON output, but a middle row may be the only
    -- explicit policy evidence. Stream the source for this fixed summary so
    -- the export limit cannot rewrite the event classification.
    for _, name in ipairs({"during.tsv", "recover.tsv"}) do
        local file = io.open(dir .. "/" .. name, "r")
        if file then
            for line in file:lines() do
                record_policy_sample(policy, line)
            end
            file:close()
        end
    end
end

local function sample_json(line)
    local fields = M.split_tsv(line)
    local keys
    if #fields >= 46 then
        keys = SAMPLE_KEYS_PROXY
    elseif #fields >= 44 then
        keys = SAMPLE_KEYS_POLICY
    elseif #fields >= 42 then
        keys = SAMPLE_KEYS_AUTH
    elseif #fields >= 40 then
        keys = SAMPLE_KEYS_V6
    elseif #fields >= 27 then
        keys = SAMPLE_KEYS_V5
    elseif #fields >= 25 then
        keys = SAMPLE_KEYS_V4
    elseif #fields >= 24 then
        keys = SAMPLE_KEYS_V3
    elseif #fields >= 21 then
        keys = SAMPLE_KEYS_V2
    else
        keys = SAMPLE_KEYS_V1
    end
    local parts = {}
    for i, key in ipairs(keys) do
        local v = fields[i] or ""
        if key == "wan_ip" or key == "gw_ip" or key == "http_codes" then
            -- These values contain network identity or a raw per-target list.
            -- Keep the surrounding reachability and status counters instead.
        elseif key == "flags" then
            local safe_flags = {}
            for flag in v:gmatch("[^,]+") do
                if flag:match("^[a-z][a-z0-9%-]*$") then
                    safe_flags[#safe_flags + 1] = flag
                end
            end
            parts[#parts + 1] = string.format('"%s":"%s"', key,
                M.json_escape(table.concat(safe_flags, ",")))
        elseif key == "load" then
            parts[#parts + 1] = string.format('"%s":%s', key, num_or_zero(v) == 0 and "0" or M.json_escape(v))
        else
            parts[#parts + 1] = string.format('"%s":%.0f', key, math.floor(num_or_zero(v)))
        end
    end
    return "{" .. table.concat(parts, ",") .. "}"
end

local function samples_from_lines(lines)
    local out = {}
    for _, line in ipairs(lines or {}) do
        if line ~= "" then
            out[#out + 1] = sample_json(line)
        end
    end
    return out
end

local function read_samples(path, max_lines)
    return samples_from_lines(M.read_lines(path, max_lines or 2000))
end

local function safe_enum(value, allowed)
    if allowed[value] then return value end
    return "unknown"
end

local function valid_ipv4_address(value)
    if type(value) ~= "string" then return false end
    local a, b, c, d = value:match("^(%d+)%.(%d+)%.(%d+)%.(%d+)$")
    if not a then return false end
    for _, octet in ipairs({a, b, c, d}) do
        if #octet > 3 or tonumber(octet) > 255 then return false end
    end
    return true
end

local function valid_mac_address(value)
    if type(value) ~= "string" then return false end
    if value == "-" then return true end
    if #value ~= 17 then return false end
    local octets = 0
    for octet in value:gmatch("[^:]+") do
        if #octet ~= 2 or not octet:match("^[%x][%x]$") then return false end
        octets = octets + 1
    end
    return octets == 6
        and value:match("^[%x][%x]:[%x][%x]:[%x][%x]:[%x][%x]:[%x][%x]:[%x][%x]$") ~= nil
end

local function valid_activity_hostname(value)
    if type(value) ~= "string" or #value == 0 or #value > 64 then return false end
    for index = 1, #value do
        local byte = value:byte(index)
        if byte < 33 or byte > 126 then return false end
    end
    return true
end

local function sanitize_fingerprint(lines)
    local safe_lines = {}
    local summaries = {
        aligned = true, ["probe-ua-omitted"] = true, ["ua-mismatch"] = true,
        ["ua2f-unavailable"] = true, ["ttl-unavailable"] = true, unknown = true
    }
    local hints = { ["lower-bound"] = true, none = true, unknown = true }
    local coverage = {
        ["lower-bound"] = true, ["no-offload-detected"] = true, unknown = true
    }
    local states = { active = true, inactive = true, unknown = true }
    local booleans = {
        ["0"] = true, ["1"] = true, ["true"] = true, ["false"] = true,
        yes = true, no = true, on = true, off = true, unknown = true
    }
    local nfqueue_states = { present = true, absent = true, unknown = true }

    for _, line in ipairs(lines) do
        local fields = M.split_tsv(line)
        if fields[1] == "meta" and fields[2] == "fingerprint-summary" then
            safe_lines[#safe_lines + 1] = string.format("meta\tfingerprint-summary\t%s\t%s",
                safe_enum(fields[3] or "", summaries), safe_enum(fields[4] or "", hints))
        elseif fields[1] == "cache" then
            local age = tonumber((fields[3] or ""):match("^age_s=(%d+)$"))
                or tonumber((fields[2] or ""):match("^age_s=(%d+)$"))
            local refresh = tonumber((fields[4] or ""):match("^refresh_s=(%d+)$"))
                or tonumber((fields[3] or ""):match("^refresh_s=(%d+)$"))
            if age and refresh then
                safe_lines[#safe_lines + 1] = string.format(
                    "cache\tage_s=%d\trefresh_s=%d", age, refresh)
            end
        elseif fields[1] == "ua2f" then
            local enabled = (fields[2] or ""):match("^enabled=(.+)$")
            local processes = (fields[3] or ""):match("^processes=(.+)$")
                or (fields[4] or ""):match("^processes=(.+)$")
            local nfqueue = (fields[4] or ""):match("^nfqueue=(.+)$")
                or (fields[5] or ""):match("^nfqueue=(.+)$")
            local ua_match = (fields[6] or ""):match("^http_ua_match=(.+)$")
                or (fields[5] or ""):match("^http_ua_match=(.+)$")
            ua_match = ua_match or (fields[7] or ""):match("^http_ua_match=(.+)$")
            if enabled and processes and nfqueue and ua_match then
                safe_lines[#safe_lines + 1] = string.format(
                    "ua2f\tenabled=%s\tprocesses=%s\tnfqueue=%s\thttp_ua_match=%s",
                    safe_enum(enabled, booleans),
                    processes:match("^%d+$") or "unknown",
                    safe_enum(nfqueue, nfqueue_states),
                    safe_enum(ua_match, {
                        ["true"] = true, ["false"] = true, omitted = true, unknown = true
                    }))
            end
        elseif fields[1] == "http" then
            local ua_state = (fields[2] or ""):match("^ua_state=(.+)$")
            if ua_state then
                safe_lines[#safe_lines + 1] = "http\tua_state=" ..
                    safe_enum(ua_state, { configured = true, omitted = true, unknown = true })
            end
        elseif fields[1] == "ttl" then
            local state = (fields[2] or ""):match("^state=(.+)$")
            local value = (fields[3] or ""):match("^value=(%d+)$")
            safe_lines[#safe_lines + 1] = string.format("ttl\tstate=%s\tvalue=%s",
                safe_enum(state or "", states), value or "unknown")
        elseif fields[1] == "offload" then
            local flow = (fields[2] or ""):match("^flow=(.+)$")
            local hardware = (fields[3] or ""):match("^hw=(.+)$")
            local hnat = (fields[4] or ""):match("^hnat=(.+)$")
            local hint = (fields[5] or ""):match("^coverage=(.+)$")
            if flow and hardware and hnat and hint then
                local present = { present = true, absent = true, unknown = true }
                safe_lines[#safe_lines + 1] = string.format(
                    "offload\tflow=%s\thw=%s\thnat=%s\tcoverage=%s",
                    safe_enum(flow, booleans), safe_enum(hardware, booleans),
                    safe_enum(hnat, present), safe_enum(hint, coverage))
            end
        end
    end
    return safe_lines
end

local function sanitize_capture(lines)
    local output = {}
    local state, seconds, rc
    local captured, received, dropped
    for _, line in ipairs(lines) do
        local value = line:match("^wan%-capture\tstate=([%w%-]+)")
        if value then
            state = safe_enum(value, {
                ok = true, finished = true, unavailable = true,
                ["invalid-interface"] = true, ["invalid-address"] = true,
                ["memory-unknown"] = true, ["memory-pressure"] = true,
                ["no-targets"] = true, ["manual-no-window"] = true,
                ["helper-unavailable"] = true
            })
            seconds = tonumber(line:match("\tseconds=(%d+)"))
            rc = tonumber(line:match("\trc=(%-?%d+)"))
        end
        captured = captured or tonumber(line:match("^(%d+) packets captured"))
        received = received or tonumber(line:match("^(%d+) packets received by filter"))
        dropped = dropped or tonumber(line:match("^(%d+) packets dropped by kernel"))
    end
    if state then
        output[#output + 1] = "wan-capture\tstate=" .. state
        if seconds then output[#output + 1] = "duration_s=" .. seconds end
        if rc then output[#output + 1] = "exit_code=" .. rc end
        if captured then output[#output + 1] = "packets_captured=" .. captured end
        if received then output[#output + 1] = "packets_received=" .. received end
        if dropped then output[#output + 1] = "packets_dropped=" .. dropped end
        output[#output + 1] = "scope\tipv4-icmp-echo-only\tpacket-socket-not-wire-proof"
    end
    return output
end

local function sanitize_lan_snapshot(lines)
    local output = {}
    local net = {}
    local softnet = { 0, 0, 0 }
    local arp = {}
    local fdb = {}
    local wifi = { 0, 0, 0, 0, 0, 0, 0, 0 }
    local delta = {}
    local station_changes = { joins = 0, leaves = 0, resets = 0, deltas = 0 }
    local tcp_states = {
        ESTABLISHED = true, SYN_SENT = true, SYN_RECV = true, FIN_WAIT = true,
        FIN_WAIT1 = true, FIN_WAIT2 = true, TIME_WAIT = true, CLOSE = true,
        CLOSE_WAIT = true, LAST_ACK = true, LISTEN = true, CLOSING = true,
        NONE = true
    }
    local source_entries, source_total = 0, 0
    local tcp_totals = {}
    local section = ""
    local has_net, has_softnet, has_wifi = false, false, false
    local wifi_incomplete = false

    for _, line in ipairs(lines) do
        if line == "# top sources (original direction, first src= per entry)" then
            section = "sources"
        elseif line == "# tcp states" then
            section = "tcp"
        elseif line == "# top original dports" or line == "# recent system log (filtered)" then
            section = "discard"
        else
            local fields = M.split_tsv(line)
            if fields[1] == "fast-rtt-error" and section ~= "discard" and #fields == 4
                and fields[2]:match("^%d+$") and fields[3]:match("^%d+$")
                and tonumber(fields[2]) <= 4102444800
                and tonumber(fields[3]) >= 1 and tonumber(fields[3]) <= 255
                and ({
                    unavailable = true, socket = true, nonce = true,
                    ["nonce-length"] = true, id = true, clock = true,
                    ["clock-jump"] = true, ["poll-limit"] = true, poll = true,
                    recv = true, ["packet-limit"] = true, rtt = true,
                    uptime = true, internal = true, unknown = true
                })[fields[4]] then
                output[#output + 1] = string.format(
                    "fast-rtt-error\tts=%d\trc=%d\treason=%s",
                    tonumber(fields[2]), tonumber(fields[3]), fields[4])
            elseif fields[1] == "meta" and fields[2] == "l2-snapshot" then
                output[#output + 1] = "meta\tl2-snapshot\t" ..
                    safe_enum(fields[6] or "", { ["router-lan-not-upstream"] = true, unknown = true })
            elseif fields[1] == "net" and #fields >= 18 then
                has_net = true
                for index = 1, 16 do
                    net[index] = (net[index] or 0) + (tonumber(fields[index + 2]) or 0)
                end
            elseif fields[1] == "softnet" and #fields >= 5 then
                has_softnet = true
                for index = 1, 3 do
                    softnet[index] = softnet[index] + (tonumber(fields[index + 2]) or 0)
                end
            elseif fields[1] == "arp" and #fields >= 4 and fields[4]:match("^%d+$") then
                local flag = fields[3]
                if flag:match("^0x%x+$") or flag == "none" then
                    arp[flag] = (arp[flag] or 0) + tonumber(fields[4])
                end
            elseif fields[1] == "fdb" and #fields >= 5 and fields[5]:match("^%d+$") then
                local state_name = safe_enum(fields[4], {
                    ["local"] = true, dynamic = true, reachable = true, stale = true,
                    permanent = true, noarp = true, failed = true, self = true,
                    master = true, fresh = true, unknown = true, empty = true
                })
                fdb[state_name] = (fdb[state_name] or 0) + tonumber(fields[5])
            elseif fields[1] == "wifi" then
                if fields[3] == "unavailable" or fields[3] == "no-wireless"
                    or fields[11] == "incomplete" then
                    wifi_incomplete = true
                elseif #fields >= 9 and fields[3]:match("^%d+$") then
                    has_wifi = true
                    for index = 1, 8 do
                        wifi[index] = wifi[index] + (tonumber(fields[index + 2]) or 0)
                    end
                end
            elseif fields[1] == "wifi-set" and fields[3] and fields[4]
                and fields[3]:match("^%d+$") and fields[4]:match("^%d+$") then
                output[#output + 1] = string.format("wifi-set\taggregate\t%d\t%d",
                    tonumber(fields[3]), tonumber(fields[4]))
            elseif fields[1] == "wifistation" and #fields == 5
                and fields[2]:match("^[%w_.%-]+$")
                and valid_mac_address(fields[3])
                and fields[4]:match("^%d+$")
                and fields[5]:match("^-?%d+$") then
                output[#output + 1] = string.format(
                    "wifi-station\t%s\t%s\t%d\t%d",
                    M.json_escape(fields[2]), string.lower(fields[3]),
                    tonumber(fields[4]), tonumber(fields[5]))
            elseif fields[1] == "station-join" then
                if fields[2] and fields[2]:match("^[%w_.%-]+$")
                    and valid_mac_address(fields[3]) then
                    output[#output + 1] = string.format(
                        "station-join\t%s\t%s",
                        M.json_escape(fields[2]), string.lower(fields[3]))
                end
                station_changes.joins = station_changes.joins + 1
            elseif fields[1] == "station-leave" then
                if fields[2] and fields[2]:match("^[%w_.%-]+$")
                    and valid_mac_address(fields[3]) then
                    output[#output + 1] = string.format(
                        "station-leave\t%s\t%s",
                        M.json_escape(fields[2]), string.lower(fields[3]))
                end
                station_changes.leaves = station_changes.leaves + 1
            elseif fields[1] == "station-counter-reset" or fields[1] == "wifi-counter-reset" then
                station_changes.resets = station_changes.resets + 1
            elseif fields[1] == "station-delta" then
                station_changes.deltas = station_changes.deltas + 1
            elseif fields[1] == "delta" and #fields >= 5
                and fields[#fields]:match("^%-?%d+$") then
                local metric = fields[#fields - 1]
                if ({
                    RX_bytes = true, RX_packets = true, RX_errs = true, RX_drop = true,
                    RX_fifo = true, RX_frame = true, RX_compressed = true,
                    RX_multicast = true, TX_bytes = true, TX_packets = true,
                    TX_errs = true, TX_drop = true, TX_fifo = true, TX_colls = true,
                    TX_carrier = true, TX_compressed = true, processed = true,
                    dropped = true, time_squeeze = true, none = true, dynamic = true,
                    ["local"] = true, signal = true, tx_retries = true, tx_failed = true,
                    rx_bytes = true, tx_bytes = true, ["0x1"] = true, ["0x2"] = true
                })[metric] then
                    delta[metric] = (delta[metric] or 0) + tonumber(fields[#fields])
                end
            elseif section == "sources" then
                local count = tonumber(line:match("^(%d+)%s+"))
                if count then
                    source_entries = source_entries + 1
                    source_total = source_total + count
                end
            elseif section == "tcp" then
                local count, state_name = line:match("^%s*(%d+)%s+([%w_%-]+)$")
                if count and tcp_states[state_name] then
                    tcp_totals[state_name] = (tcp_totals[state_name] or 0) + tonumber(count)
                end
            end
        end
    end

    if source_entries > 0 then
        output[#output + 1] = string.format(
            "conntrack-sources\tentries=%d\tconnections=%d", source_entries, source_total)
    end
    for state_name, count in pairs(tcp_totals) do
        output[#output + 1] = string.format("tcp-state\t%s\t%d", state_name, count)
    end
    if has_net then
        local names = {
            "rx_bytes", "rx_packets", "rx_errs", "rx_drop", "rx_fifo", "rx_frame",
            "rx_compressed", "rx_multicast", "tx_bytes", "tx_packets", "tx_errs",
            "tx_drop", "tx_fifo", "tx_colls", "tx_carrier", "tx_compressed"
        }
        for index, name in ipairs(names) do
            output[#output + 1] = string.format("net-counter\taggregate\t%s\t%.0f",
                name, net[index] or 0)
        end
    end
    if has_softnet then
        output[#output + 1] = string.format("softnet\taggregate\t%.0f\t%.0f\t%.0f",
            softnet[1], softnet[2], softnet[3])
    end
    for flag, count in pairs(arp) do
        output[#output + 1] = string.format("arp\taggregate\t%s\t%d", flag, count)
    end
    for state_name, count in pairs(fdb) do
        output[#output + 1] = string.format("fdb\taggregate\t%s\t%d", state_name, count)
    end
    if has_wifi or wifi_incomplete then
        output[#output + 1] = string.format(
            "wifi\taggregate\t%.0f\t%.0f\t%.0f\t%.0f\t%.0f\t%.0f\t%.0f\t%.0f\t%s",
            wifi[1], wifi[2], wifi[3], wifi[4], wifi[5], wifi[6], wifi[7], wifi[8],
            wifi_incomplete and "incomplete" or "complete")
    end
    if station_changes.joins + station_changes.leaves
        + station_changes.resets + station_changes.deltas > 0 then
        output[#output + 1] = string.format(
            "station-changes\tjoins=%d\tleaves=%d\tresets=%d\tdeltas=%d",
            station_changes.joins, station_changes.leaves,
            station_changes.resets, station_changes.deltas)
    end
    for metric, value in pairs(delta) do
        output[#output + 1] = string.format("delta\taggregate\t%s\t%.0f", metric, value)
    end
    return output
end

local function read_snapshots(dir)
    local snaps = {}
    local saw_wan_capture = false
    local cmd = "ls -1 " .. dir .. "/*.txt 2>/dev/null"
    -- Native Windows Lua runs io.popen through cmd.exe, which does not expand
    -- the POSIX wildcard the router shell normally handles. Keep workstation
    -- tests faithful by using the same bounded directory-listing branch as
    -- list_events() below.
    if package.config:sub(1, 1) == "\\" then
        -- Keep the wildcard expansion inside cmd and pass the directory as a
        -- quoted argument. The redirection must stay outside that argument.
        local windows_dir = dir:gsub("/", "\\")
        cmd = 'cmd /d /c dir /b /on "' .. windows_dir .. '\\*.txt" 2>nul'
    end
    local ok, iter = pcall(function()
        return io.popen(cmd)
    end)
    if not (ok and iter) then return snaps end
    for listed_path in iter:lines() do
        local path = listed_path
        if package.config:sub(1, 1) == "\\" then
            path = dir .. "/" .. path
        end
        if #snaps < 20 then
            local lines = M.read_lines(path, 200)
            local name = path:match("([^/\\]+)$") or ""
            local safe_lines
            if name:match("^fingerprint_") then
                safe_lines = sanitize_fingerprint(lines)
            elseif name:match("^00%-wan%-capture") then
                if not saw_wan_capture then
                    saw_wan_capture = true
                    safe_lines = sanitize_capture(lines)
                else
                    safe_lines = {}
                end
            elseif name:match("^l2_") then
                safe_lines = sanitize_lan_snapshot(lines)
            elseif name:match("^snap_") then
                safe_lines = sanitize_lan_snapshot(lines)
            else
                safe_lines = {}
            end
            if #safe_lines > 0 then
                snaps[#snaps + 1] = table.concat(safe_lines, "\n")
            end
        end
    end
    iter:close()
    return snaps
end

local function read_portal_samples(dir)
    local out, summary, last = {}, nil, nil
    local policy = { seen = false, proxy = false, shared = false, login = false }
    local f = io.open(dir .. "/portal.tsv", "r")
    if not f then return out, nil, policy end
    for line in f:lines() do
        local f = M.split_tsv(line)
        if #f >= 8 and f[2] ~= "" then
            last = f
            if f[6] == "policy-restriction" then
                policy.seen = true
                if f[7] == "proxy-ban" then policy.proxy = true
                elseif f[7] == "policy-restriction" then policy.shared = true end
            end
            if f[6]:match("^login") then policy.login = true end
            -- Recovery is retained in the timeline. The list describes the
            -- outage window, otherwise every recovered event appears healthy.
            if f[2] ~= "recovering" then summary = f end
            out[#out + 1] = string.format(
                '{"ts":%d,"stage":"%s","code":%d,"rc":%d,"elapsed_ms":%d,"state":"%s","kind":"%s","location_type":"%s"}',
                num_or_zero(f[1]),
                M.json_escape(f[2]),
                num_or_zero(f[3]),
                num_or_zero(f[4]),
                num_or_zero(f[5]),
                M.json_escape(f[6]),
                M.json_escape(f[7]),
                M.json_escape(f[8]))
            if #out > 120 then table.remove(out, 2) end
        end
    end
    f:close()
    return out, summary or last, policy
end

local function upstream_group_state(rows)
    local ok_count = 0
    local probe_count = 0
    for _, row in ipairs(rows) do
        if row[6] ~= "no-gateway" then
            probe_count = probe_count + 1
            if row[6] == "ok" then ok_count = ok_count + 1 end
        end
    end
    local state
    if probe_count == 0 then
        state = "unavailable"
    elseif ok_count == probe_count then
        state = "ok"
    elseif ok_count > 0 then
        state = "partial"
    else
        state = "no-reply"
    end
    return state, ok_count, probe_count
end

local function read_upstream_samples(dir)
    local out = {}
    local f = io.open(dir .. "/upstream.tsv", "r")
    if not f then return out, nil end

    -- One probe round is a group of rows sharing the same UTC second and
    -- stage. Summarize the latest non-recovering round so a successful
    -- recovery probe does not hide what the outage itself observed.
    local group_key, group_stage, rows, summary = "", "", {}, nil
    for line in f:lines() do
        local fields = M.split_tsv(line)
        if #fields >= 7 and fields[2] ~= "" then
            local key = fields[2] .. ":" .. fields[1]
            if key ~= group_key then
                if #rows > 0 and group_stage ~= "recovering" then
                    local state, ok_count, total = upstream_group_state(rows)
                    summary = {
                        ts = rows[#rows][1], stage = rows[#rows][2],
                        state = state,
                        ok = ok_count, total = total
                    }
                end
                group_key = key
                group_stage = fields[2]
                rows = {}
            end
            rows[#rows + 1] = fields
            out[#out + 1] = string.format(
                '{"ts":%d,"stage":"%s","rc":%d,"elapsed_ms":%d,"state":"%s","rtt_ms":%d}',
                num_or_zero(fields[1]),
                M.json_escape(fields[2]),
                num_or_zero(fields[4]),
                num_or_zero(fields[5]),
                M.json_escape(fields[6]),
                num_or_zero(fields[7]))
            if #out > 240 then table.remove(out, 2) end
        end
    end
    f:close()
    if #rows > 0 and group_stage ~= "recovering" then
        local state, ok_count, total = upstream_group_state(rows)
        summary = {
            ts = rows[#rows][1], stage = rows[#rows][2],
            state = state,
            ok = ok_count, total = total
        }
    end
    return out, summary
end

local PROBE_CATEGORIES = {
    ["dns-local"] = { success = true, timeout = true, nxdomain = true,
        ["no-answer"] = true, ["resolver-error"] = true },
    ["dns-upstream"] = { success = true, timeout = true, nxdomain = true,
        ["no-answer"] = true, ["resolver-error"] = true },
    http = { ["http-response"] = true, ["no-http-response"] = true,
        ["dns-resolution"] = true, ["dns-timeout"] = true,
        ["tcp-connect"] = true, ["tcp-connect-timeout"] = true,
        ["http-response-timeout"] = true, ["transfer-timeout"] = true,
        timeout = true, ["tls-error"] = true, ["tls-timeout"] = true,
        ["transfer-error"] = true },
    ["ip-http"] = { ["http-response"] = true, ["no-http-response"] = true,
        ["tcp-connect"] = true, ["tcp-connect-timeout"] = true,
        ["http-response-timeout"] = true, ["transfer-timeout"] = true,
        timeout = true, ["tls-error"] = true, ["tls-timeout"] = true,
        ["transfer-error"] = true }
}

local function probe_integer(value, minimum, maximum)
    if type(value) ~= "string" or not value:match("^-?%d+$") then return nil end
    local number = tonumber(value)
    if not number or number < minimum or number > maximum then return nil end
    return number
end

local function probe_time(value)
    if type(value) ~= "string" or not value:match("^%d+%.?%d*$") then return nil end
    local number = tonumber(value)
    if not number then return nil end
    return number
end

local function read_recent_lines(path, max_lines)
    local rows = {}
    local file = io.open(path, "r")
    if not file then return rows, false end

    local content, read_error = file:read(16385)
    local close_ok, close_error = file:close()
    if read_error or close_error or not close_ok then return rows, true end
    content = content or ""
    if #content > 16384 then return rows, true end

    local count = 0
    if #content > 0 then
        if content:sub(-1) == "\n" then content = content:sub(1, -2) end
        for line in (content .. "\n"):gmatch("(.-)\n") do
            count = count + 1
            if #rows == max_lines then table.remove(rows, 1) end
            rows[#rows + 1] = line
        end
    end
    return rows, count > max_lines
end

local function read_probe_samples(path, expected_type)
    local lines, dropped = read_recent_lines(path, 128)
    local rows = {}
    for _, line in ipairs(lines) do
        local fields = M.split_tsv(line)
        local is_current = #fields == 17
            or (#fields == 18 and fields[4]:match("^dns%-") ~= nil)
        local is_intermediate = #fields == 14
        if (is_current or is_intermediate) and fields[4] == expected_type
            and PROBE_CATEGORIES[fields[4]]
            and PROBE_CATEGORIES[fields[4]][fields[8]] then
            local ts = probe_integer(fields[1], 0, 4102444800)
            local mono = probe_time(fields[2])
            local elapsed = probe_integer(fields[3], 0, 86400000)
            local slot = probe_integer(fields[5], 1, 2147483647)
            local rc = probe_integer(fields[6], -1, 255)
            local status = fields[7] == "-" and nil or probe_integer(fields[7], 0, 599)
            local answers
            if fields[9] ~= "-" then answers = probe_integer(fields[9], 0, 9) end
            local sequence_index = is_current and 16 or 14
            local sequence = probe_integer(fields[sequence_index], 1, 2147483647)
            local is_dns = fields[4]:match("^dns%-") ~= nil
            if ts and mono and elapsed and slot and rc and sequence
                and (is_dns and (answers ~= nil or fields[9] == "-")
                    or not is_dns and (status ~= nil or fields[7] == "-")) then
                local row = {
                    ts = ts, mono = mono, elapsed_ms = elapsed,
                    type = fields[4], slot = slot, rc = rc,
                    category = fields[8], seq = sequence
                }
                if status ~= nil then row.status = status end
                if answers ~= nil then row.answers = answers end
                if is_current then
                    local answer_match = fields[10]
                    if answer_match == "same" or answer_match == "different"
                        or answer_match == "unknown" then
                        row.answers_match = answer_match
                    end
                    row.phase = fields[17]
                    if row.phase ~= "pre" and row.phase ~= "during"
                        and row.phase ~= "recovering" then row.phase = nil end
                end
                local name_index = is_current and 11 or 10
                local connect_index = is_current and 12 or 11
                local appconnect_index = is_current and 13 or nil
                local first_index = is_current and 14 or 12
                local total_index = is_current and 15 or 13
                local name_s = probe_time(fields[name_index])
                local connect_s = probe_time(fields[connect_index])
                local appconnect_s = appconnect_index and probe_time(fields[appconnect_index]) or nil
                local first_s = probe_time(fields[first_index])
                local total_s = probe_time(fields[total_index])
                if name_s then row.time_namelookup_s = name_s end
                if connect_s then row.time_connect_s = connect_s end
                if appconnect_s then row.time_appconnect_s = appconnect_s end
                if first_s then row.time_starttransfer_s = first_s end
                if total_s then row.time_total_s = total_s end
                rows[#rows + 1] = row
                if #rows > 128 then table.remove(rows, 1) end
            end
        end
    end
    return rows, dropped
end

local function probe_rows_json(rows)
    local out = {}
    for i, row in ipairs(rows) do
        local parts = {
            string.format('"ts":%d,"mono":%.3f,"elapsed_ms":%d',
                row.ts, row.mono, row.elapsed_ms),
            string.format('"type":"%s","slot":%d,"rc":%d,"category":"%s","seq":%d',
                row.type, row.slot, row.rc, row.category, row.seq)
        }
        if row.status ~= nil then parts[#parts + 1] = string.format('"status":%d', row.status) end
        if row.answers ~= nil then parts[#parts + 1] = string.format('"answers":%d', row.answers) end
        if row.answers_match then parts[#parts + 1] = string.format('"answers_match":"%s"', M.json_escape(row.answers_match)) end
        if row.phase then parts[#parts + 1] = string.format('"phase":"%s"', M.json_escape(row.phase)) end
        if row.time_namelookup_s then parts[#parts + 1] = string.format('"time_namelookup_s":%.6f', row.time_namelookup_s) end
        if row.time_connect_s then parts[#parts + 1] = string.format('"time_connect_s":%.6f', row.time_connect_s) end
        if row.time_appconnect_s then parts[#parts + 1] = string.format('"time_appconnect_s":%.6f', row.time_appconnect_s) end
        if row.time_starttransfer_s then parts[#parts + 1] = string.format('"time_starttransfer_s":%.6f', row.time_starttransfer_s) end
        if row.time_total_s then parts[#parts + 1] = string.format('"time_total_s":%.6f', row.time_total_s) end
        out[i] = "{" .. table.concat(parts, ",") .. "}"
    end
    return out
end

local function read_activity_phases(dir, started_mono)
    if not started_mono then return nil end
    if marker_present(dir .. "/activity-phase-history.missing") then return nil end

    local history = io.open(dir .. "/activity-phases.tsv", "r")
    if history then
        local phases = {}
        local previous_mono
        local invalid_history = false
        for line in history:lines() do
            local fields = M.split_tsv(line)
            local mono = tonumber(fields[1])
            if #fields ~= 2 or not mono
                or not (fields[1]:match("^%d+$")
                    or fields[1]:match("^%d+[.]%d+$"))
                or (fields[2] ~= "during" and fields[2] ~= "recovering")
                or (previous_mono and mono <= previous_mono) then
                invalid_history = true
                break
            end
            phases[#phases + 1] = {mono = mono, phase = fields[2]}
            previous_mono = mono
        end
        history:close()
        if invalid_history then return nil end
        if #phases > 0 and phases[1].phase == "during"
            and phases[1].mono == started_mono then
            return phases
        end
        return nil
    end

    return nil
end

local function event_activity_phase(phases, mono, fallback)
    if not phases then return fallback end
    local low, high = 1, #phases
    local found
    while low <= high do
        local middle = math.floor((low + high) / 2)
        if phases[middle].mono <= mono then
            found = middle
            low = middle + 1
        else
            high = middle - 1
        end
    end
    if not found then return "pre" end
    return phases[found].phase
end

local function read_activity(dir, phases, started_mono)
    local rows = {}
    local lines = M.read_lines(dir .. "/activity.tsv", 601)
    local available = #lines > 0
    local truncated = #lines > 600
        or marker_present(dir .. "/activity.truncated")
    local stale = marker_present(dir .. "/activity.stale")
    if #lines > 600 then table.remove(lines, 1) end
    local previous_offset = nil

    for _, line in ipairs(lines) do
        local fields = M.split_tsv(line)
        local offset = probe_integer(fields[1], -600000, 86400000)
        local phase = fields[2]
        local observed = probe_integer(fields[3], 0, 1000000)
        local known = probe_integer(fields[4], 0, 1000000)
        local online = probe_integer(fields[5], 0, 1000000)
        local active = probe_integer(fields[6], 0, 1000000)
        local connections = probe_integer(fields[7], 0, 2147483647)
        local joins = probe_integer(fields[8], 0, 1000000)
        local leaves = probe_integer(fields[9], 0, 1000000)
        local sequence = probe_integer(fields[10], 0, 2147483647)
        if #fields == 10 and offset and (phase == "pre" or phase == "during"
            or phase == "recovering") and observed and known and online
            and active and connections and joins and leaves and sequence
            and (not previous_offset or offset >= previous_offset) then
            if started_mono then
                phase = event_activity_phase(phases, started_mono + offset / 1000, phase)
            end
            rows[#rows + 1] = {
                offset_ms = offset, phase = phase, observed = observed,
                known = known, online = online, active = active,
                connections = connections, joins = joins, leaves = leaves,
                seq = sequence
            }
            previous_offset = offset
        else
            truncated = true
        end
    end
    return rows, available, truncated, stale,
        marker_present(dir .. "/activity.missing")
end

local function valid_activity_ip(value)
    local count = 0
    for octet in value:gmatch("[^.]+") do
        local number = tonumber(octet)
        if not number or number < 0 or number > 255 or #octet > 3 then
            return false
        end
        count = count + 1
    end
    return count == 4 and value:match("^%d+%.%d+%.%d+%.%d+$") ~= nil
end

local function valid_activity_mac(value)
    return value == "-"
        or value:match("^%x%x:%x%x:%x%x:%x%x:%x%x:%x%x$") ~= nil
end

local function activity_identity(device)
    if device.mac ~= "-" then return "mac:" .. device.mac end
    return "ip:" .. device.ip
end

local function read_activity_devices(dir, phases, started_mono)
    local path = dir .. "/activity-devices.tsv"
    local lines = M.read_lines(path, 1301)
    local rows = {}
    local samples = {}
    local sample_by_seq = {}
    local available = #lines > 0
    local truncated = #lines > 1300
        or marker_present(dir .. "/activity-devices.truncated")
    local stale = marker_present(dir .. "/activity-devices.stale")
    local missing = marker_present(dir .. "/activity-devices.missing")
    local current

    for _, line in ipairs(lines) do
        local fields = M.split_tsv(line)
        if fields[1] == "sample" then
            local offset = probe_integer(fields[3], -600000, 86400000)
            local epoch = probe_integer(fields[4], 0, 4102444800)
            local sequence = probe_integer(fields[5], 1, 2147483647)
            local phase = fields[6]
            local observed = probe_integer(fields[7], 0, 1000000)
            local captured = probe_integer(fields[8], 0, 64)
            local complete = fields[9]
            local row_stale = fields[10]
            if #fields ~= 10 or fields[2] ~= "1" or not offset or not epoch
                or not sequence or not observed or not captured
                or (phase ~= "pre" and phase ~= "during" and phase ~= "recovering")
                or (complete ~= "0" and complete ~= "1")
                or (row_stale ~= "0" and row_stale ~= "1")
                or sample_by_seq[sequence] then
                truncated = true
                current = nil
            else
                if started_mono then
                    phase = event_activity_phase(phases, started_mono + offset / 1000, phase)
                end
                current = {
                    offset_ms = offset, epoch = epoch, seq = sequence,
                    phase = phase, observed = observed, captured = captured,
                    complete = complete == "1", stale = row_stale == "1",
                    devices = {}, changes = {}
                }
                samples[#samples + 1] = current
                sample_by_seq[sequence] = current
            end
        elseif fields[1] == "device" then
            local sequence = probe_integer(fields[3], 1, 2147483647)
            local connections = probe_integer(fields[10], 0, 1000000)
            local lease = fields[7]
            local neighbor = fields[8]
            local conn_seen = fields[9]
            local hostname = fields[6]
            local device = {
                ip = fields[4] or "", mac = string.lower(fields[5] or ""),
                hostname = hostname or "", lease = lease,
                neighbor = neighbor, conn_seen = conn_seen,
                connections = connections
            }
            if #fields ~= 10 or fields[2] ~= "1" or not sequence
                or not valid_activity_ip(device.ip)
                or not valid_activity_mac(device.mac)
                or not valid_activity_hostname(device.hostname)
                or (lease ~= "0" and lease ~= "1")
                or not ({
                    none = true, reachable = true, stale = true, delay = true,
                    probe = true, permanent = true, unknown = true
                })[neighbor]
                or (conn_seen ~= "0" and conn_seen ~= "1")
                or not connections or not sample_by_seq[sequence] then
                truncated = true
                current = nil
            else
                current = sample_by_seq[sequence]
                if #current.devices >= 64 then
                    truncated = true
                    current = nil
                else
                    current.devices[#current.devices + 1] = device
                end
            end
        else
            truncated = true
            current = nil
        end
    end

    local previous
    for _, sample in ipairs(samples) do
        if sample.captured ~= #sample.devices then
            sample.complete = false
            truncated = true
        end
        if sample.stale then stale = true end
        if previous and sample.offset_ms - previous.offset_ms > 60000 then
            missing = true
        end
        if previous and previous.complete and sample.complete
            and not previous.stale and not sample.stale
            and sample.offset_ms - previous.offset_ms <= 60000 then
            local old_by_id = {}
            local new_by_id = {}
            for _, device in ipairs(previous.devices) do
                old_by_id[activity_identity(device)] = device
            end
            for _, device in ipairs(sample.devices) do
                local identity = activity_identity(device)
                new_by_id[identity] = device
                local old = old_by_id[identity]
                if not old then
                    sample.changes[#sample.changes + 1] = {
                        kind = "observed", device = device
                    }
                elseif old.ip ~= device.ip or old.mac ~= device.mac
                    or old.hostname ~= device.hostname or old.lease ~= device.lease
                    or old.neighbor ~= device.neighbor
                    or old.conn_seen ~= device.conn_seen
                    or old.connections ~= device.connections then
                    sample.changes[#sample.changes + 1] = {
                        kind = "changed", before = old, device = device
                    }
                end
            end
            for identity, device in pairs(old_by_id) do
                if not new_by_id[identity] then
                    sample.changes[#sample.changes + 1] = {
                        kind = "unobserved", device = device
                    }
                end
            end
        end
        previous = sample
    end

    while #samples > 24 do
        table.remove(samples, 2)
        truncated = true
    end
    return samples, available, truncated, stale, missing
end

local function activity_rows_json(rows)
    local out = {}
    for i, row in ipairs(rows) do
        out[i] = string.format(
            '{"offset_ms":%d,"phase":"%s","observed":%d,"known":%d,"online":%d,"active":%d,"connections":%d,"joins":%d,"leaves":%d,"seq":%d}',
            row.offset_ms, row.phase, row.observed, row.known, row.online,
            row.active, row.connections, row.joins, row.leaves, row.seq)
    end
    return out
end

local function activity_devices_json(samples)
    local out = {}
    for i, sample in ipairs(samples) do
        local devices = {}
        for j, device in ipairs(sample.devices) do
            devices[j] = string.format(
                '{"ip":"%s","mac":"%s","hostname":"%s","lease":%s,"neighbor":"%s","conn_seen":%s,"connections":%d}',
                M.json_escape(device.ip), M.json_escape(device.mac),
                M.json_escape(device.hostname), device.lease == "1" and "true" or "false",
                M.json_escape(device.neighbor), device.conn_seen == "1" and "true" or "false",
                device.connections)
        end
        local changes = {}
        for j, change in ipairs(sample.changes) do
            changes[j] = string.format(
                '{"kind":"%s","ip":"%s","mac":"%s","hostname":"%s"}',
                change.kind, M.json_escape(change.device.ip),
                M.json_escape(change.device.mac), M.json_escape(change.device.hostname))
        end
        out[i] = string.format(
            '{"offset_ms":%d,"epoch":%d,"seq":%d,"phase":"%s","observed":%d,"captured":%d,"complete":%s,"stale":%s,"devices":[%s],"changes":[%s]}',
            sample.offset_ms, sample.epoch, sample.seq, sample.phase,
            sample.observed, sample.captured,
            sample.complete and "true" or "false",
            sample.stale and "true" or "false",
            table.concat(devices, ","), table.concat(changes, ","))
    end
    return out
end

local function read_activity_leases(dir, phases, started_mono)
    local lines = M.read_lines(dir .. "/activity-leases.tsv", 129)
    local rows = {}
    local truncated = #lines > 128
        or marker_present(dir .. "/activity-leases.truncated")
    local capture_state_lines = M.read_lines(dir .. "/activity-leases.capture", 1)
    local capture_state = capture_state_lines[1]
    local capture_missing = marker_present(dir .. "/activity-leases.capture.missing")
    if capture_state ~= nil and capture_state ~= "configured"
        and capture_state ~= "unavailable" and capture_state ~= "absent"
        and capture_state ~= "conflict"
        and capture_state ~= "unknown" then
        capture_state = "unknown"
        capture_missing = true
    end
    for index, line in ipairs(lines) do
        local fields = M.split_tsv(line)
        local offset = probe_integer(fields[3], -600000, 86400000)
        local epoch = probe_integer(fields[4], 0, 4102444800)
        local action = fields[5]
        local ip, mac, hostname = fields[6] or "", string.lower(fields[7] or ""), fields[8]
        local previous_ip, previous_mac = fields[9] or "", string.lower(fields[10] or "")
        local boot_id = fields[11]
        local sequence = probe_integer(fields[12], 1, 2147483647)
        local phase = fields[13]
        if index <= 128 and #fields == 13 and fields[1] == "lease" and fields[2] == "1"
            and boot_id and boot_id:match("^[%x%-]+$") and sequence
            and offset and epoch and ({add = true, old = true, del = true})[action]
            and valid_activity_ip(ip) and mac ~= "-" and valid_activity_mac(mac)
            and valid_activity_hostname(hostname)
            and not hostname:find('"', 1, true) and not hostname:find("\\", 1, true)
            and (previous_ip == "-" or valid_activity_ip(previous_ip))
            and valid_activity_mac(previous_mac)
            and (phase == "pre" or phase == "during" or phase == "recovering") then
            if started_mono then
                phase = event_activity_phase(phases, started_mono + offset / 1000, phase)
            end
            local kind = "dhcp-" .. action
            if action ~= "del" and previous_ip ~= "-"
                and (previous_ip ~= ip or previous_mac ~= mac) then
                kind = "lease-association"
            end
            rows[#rows + 1] = string.format(
                '{"offset_ms":%d,"epoch":%d,"phase":"%s","source":"dhcp","action":"%s","kind":"%s","ip":"%s","mac":"%s","hostname":"%s","previous_ip":"%s","previous_mac":"%s"}',
                offset, epoch, phase, action, kind, M.json_escape(ip), M.json_escape(mac),
                M.json_escape(hostname), M.json_escape(previous_ip), M.json_escape(previous_mac))
        else
            truncated = true
        end
    end
    return rows, truncated, marker_present(dir .. "/activity-leases.missing"),
        capture_state, capture_missing
end

local function read_activity_wifi(dir, phases, started_mono)
    local lines = M.read_lines(dir .. "/activity-wifi.tsv", 1025)
    local samples = {}
    local events = {}
    local truncated = #lines > 1024
        or marker_present(dir .. "/activity-wifi.truncated")
        or marker_present(dir .. "/activity-wifi.gap")
    local missing = marker_present(dir .. "/activity-wifi.missing")
    local current
    local previous_offset
    local previous_epoch
    local previous_phase
    local pending_gap = false
    local row_count = #lines
    if row_count > 1024 then
        local retained = {}
        for index = row_count - 1023, row_count do
            retained[#retained + 1] = lines[index]
        end
        lines = retained
    end

    local function finish_sample()
        if not current then return end
        if #current.stations ~= current.station_count then
            current.complete = false
            truncated = true
        end
        samples[#samples + 1] = current
        current = nil
    end

    for _, line in ipairs(lines) do
        local fields = M.split_tsv(line)
        if fields[1] == "sample" then
            finish_sample()
            local offset = probe_integer(fields[3], -600000, 86400000)
            local epoch = probe_integer(fields[4], 0, 4102444800)
            local phase = fields[5]
            local station_count = probe_integer(fields[6], 0, 64)
            local gap_before = fields[7]
            local phase_valid = (phase == "pre" and offset and offset < 0)
                or ((phase == "during" or phase == "recovering")
                    and offset and offset >= 0)
            local time_valid = true
            if previous_offset then
                local offset_delta = offset and offset - previous_offset
                local epoch_delta = epoch and epoch - previous_epoch
                time_valid = offset_delta and epoch_delta
                    and offset_delta > 0 and epoch_delta > 0
                    and math.abs(epoch_delta - offset_delta / 1000) <= 2
                    and (phases or not (previous_phase == "recovering" and phase ~= "recovering"))
            end
            if #fields ~= 7 or fields[2] ~= "1" or not offset or not epoch
                or not phase_valid or not station_count
                or (gap_before ~= "0" and gap_before ~= "1") or not time_valid then
                truncated = true
                pending_gap = true
                current = nil
                if offset and epoch then
                    previous_offset = offset
                    previous_epoch = epoch
                    previous_phase = phase
                end
            else
                local source_phase = phase
                if started_mono then
                    phase = event_activity_phase(phases, started_mono + offset / 1000, phase)
                end
                current = {
                    offset_ms = offset, epoch = epoch, phase = phase,
                    source_phase = source_phase,
                    station_count = station_count, gap_before = gap_before == "1",
                    complete = true, stations = {}
                }
                current.gap_before = current.gap_before or pending_gap
                pending_gap = false
                previous_offset = offset
                previous_epoch = epoch
                previous_phase = phase
            end
        elseif fields[1] == "station" then
            local offset = probe_integer(fields[3], -600000, 86400000)
            local epoch = probe_integer(fields[4], 0, 4102444800)
            local phase = fields[5]
            local interface = fields[6]
            local mac = string.lower(fields[7] or "")
            local inactive = probe_integer(fields[8], 0, 86400000)
            if not current or #fields ~= 8 or fields[2] ~= "1"
                or offset ~= current.offset_ms or epoch ~= current.epoch
                or phase ~= current.source_phase
                or not interface or #interface > 32
                or not interface:match("^[%w%._@%-]+$")
                or not valid_activity_mac(mac) or mac == "-" or inactive == nil then
                truncated = true
                pending_gap = true
                if current then current.complete = false end
            else
                local duplicate = false
                for _, station in ipairs(current.stations) do
                    if station.mac == mac and station.interface == interface then
                        duplicate = true
                        break
                    end
                end
                if duplicate or #current.stations >= 64 then
                    truncated = true
                    current.complete = false
                    pending_gap = true
                else
                    current.stations[#current.stations + 1] = {
                        interface = interface, mac = mac, inactive_ms = inactive
                    }
                end
            end
        else
            truncated = true
            pending_gap = true
            if current then current.complete = false end
        end
    end
    finish_sample()

    local previous
    for _, sample in ipairs(samples) do
        if previous then
            local delta_ms = sample.offset_ms - previous.offset_ms
            local adjacent = previous.complete and sample.complete
                and not previous.gap_before and not sample.gap_before
                and delta_ms > 0 and delta_ms <= 60000
                and sample.epoch > previous.epoch
                and math.abs((sample.epoch - previous.epoch) - delta_ms / 1000) <= 2
                and (phases or not (previous.phase == "recovering" and sample.phase ~= "recovering"))
            if adjacent then
                local previous_by_mac = {}
                local current_by_mac = {}
                for _, station in ipairs(previous.stations) do
                    previous_by_mac[station.mac] = station
                end
                for _, station in ipairs(sample.stations) do
                    current_by_mac[station.mac] = station
                    local old = previous_by_mac[station.mac]
                    if not old then
                        events[#events + 1] = {
                            offset_ms = sample.offset_ms, epoch = sample.epoch,
                            phase = sample.phase, interface = station.interface,
                            mac = station.mac, inactive_ms = station.inactive_ms,
                            kind = "join"
                        }
                    elseif old.interface ~= station.interface then
                        events[#events + 1] = {
                            offset_ms = sample.offset_ms, epoch = sample.epoch,
                            phase = sample.phase, interface = station.interface,
                            mac = station.mac, inactive_ms = station.inactive_ms,
                            kind = "changed", previous_interface = old.interface
                        }
                    end
                end
                for _, station in ipairs(previous.stations) do
                    if not current_by_mac[station.mac] then
                        events[#events + 1] = {
                            offset_ms = sample.offset_ms, epoch = sample.epoch,
                            phase = sample.phase, interface = station.interface,
                            mac = station.mac, inactive_ms = station.inactive_ms,
                            kind = "leave"
                        }
                    end
                end
            elseif sample.complete then
                for _, station in ipairs(sample.stations) do
                    events[#events + 1] = {
                        offset_ms = sample.offset_ms, epoch = sample.epoch,
                        phase = sample.phase, interface = station.interface,
                        mac = station.mac, inactive_ms = station.inactive_ms,
                        kind = "observed"
                    }
                end
            end
        else
            if sample.complete then
                for _, station in ipairs(sample.stations) do
                    events[#events + 1] = {
                        offset_ms = sample.offset_ms, epoch = sample.epoch,
                        phase = sample.phase, interface = station.interface,
                        mac = station.mac, inactive_ms = station.inactive_ms,
                        kind = "observed"
                    }
                end
            end
        end
        if sample.complete then previous = sample else previous = nil end
    end

    local function encode_sample(sample)
        return string.format(
            '{"offset_ms":%d,"epoch":%d,"phase":"%s","station_count":%d,"complete":%s,"gap_before":%s}',
            sample.offset_ms, sample.epoch, sample.phase, sample.station_count,
            sample.complete and "true" or "false",
            sample.gap_before and "true" or "false")
    end
    local function encode_event(row)
        return string.format(
            '{"offset_ms":%d,"epoch":%d,"phase":"%s","interface":"%s","mac":"%s","inactive_ms":%d,"kind":"%s","previous_interface":"%s"}',
            row.offset_ms, row.epoch, M.json_escape(row.phase),
            M.json_escape(row.interface), M.json_escape(row.mac),
            row.inactive_ms, row.kind,
            M.json_escape(row.previous_interface or ""))
    end
    local encoded_samples = {}
    for index, sample in ipairs(samples) do
        encoded_samples[index] = encode_sample(sample)
    end
    local encoded_events = {}
    for index, row in ipairs(events) do
        encoded_events[index] = encode_event(row)
    end
    return encoded_events, #samples > 0, truncated, missing, encoded_samples
end

-- Build the final evidence JSON for one spool directory, capped at max_bytes.
-- Truncation drops middle "during" samples first; flags are reported in meta.
function M.export_event(dir, max_bytes)
    max_bytes = tonumber(max_bytes) or 262144
    if max_bytes ~= max_bytes or max_bytes < 1 then
        return nil, "max_bytes must be a positive number"
    end
    max_bytes = math.floor(max_bytes)
    local meta = M.parse_meta(dir .. "/event.meta")
    local pre = read_samples(dir .. "/pre.tsv", 1200)
    local during_lines, during_truncated =
        M.read_lines(dir .. "/during.tsv", 2400, true)
    local during = samples_from_lines(during_lines)
    local recover_lines, recover_truncated =
        M.read_lines(dir .. "/recover.tsv", 600, true)
    local recover = samples_from_lines(recover_lines)
    local portal, portal_summary, policy = read_portal_samples(dir)
    read_event_policy_samples(dir, policy)
    local policy_type = ""
    if policy.proxy and policy.shared then policy_type = "mixed"
    elseif policy.proxy then policy_type = "proxy-ban"
    elseif policy.shared then policy_type = "share-restriction"
    elseif policy.seen then policy_type = "unknown" end
    local upstream, upstream_summary = read_upstream_samples(dir)
    local dns_probes, dns_dropped = read_probe_samples(dir .. "/probe-dns.tsv", "dns-local")
    local upstream_dns_probes, upstream_dns_dropped =
        read_probe_samples(dir .. "/probe-dns.tsv", "dns-upstream")
    dns_dropped = dns_dropped or upstream_dns_dropped
    for _, row in ipairs(upstream_dns_probes) do dns_probes[#dns_probes + 1] = row end
    table.sort(dns_probes, function(a, b)
        if a.mono == b.mono then return a.type < b.type end
        return a.mono < b.mono
    end)
    while #dns_probes > 128 do table.remove(dns_probes, 1) end
    local http_probes, http_dropped = read_probe_samples(dir .. "/probe-http.tsv", "http")
    local ip_http_probes, ip_http_dropped =
        read_probe_samples(dir .. "/probe-http.tsv", "ip-http")
    http_dropped = http_dropped or ip_http_dropped
    for _, row in ipairs(ip_http_probes) do http_probes[#http_probes + 1] = row end
    table.sort(http_probes, function(a, b)
        if a.mono == b.mono then return a.type < b.type end
        return a.mono < b.mono
    end)
    while #http_probes > 128 do table.remove(http_probes, 1) end
    local probe_truncated = dns_dropped or http_dropped
        or marker_present(dir .. "/probes.truncated")
    local activity_started_mono = tonumber(meta.started_mono)
    local activity_phase_history_missing =
        marker_present(dir .. "/activity-phase-history.missing")
    local activity_phases = read_activity_phases(dir, activity_started_mono)
    local activity, activity_available, activity_truncated,
        activity_stale, activity_missing = read_activity(dir, activity_phases, activity_started_mono)
    local activity_devices, activity_devices_available, activity_devices_truncated,
        activity_devices_stale, activity_devices_missing =
            read_activity_devices(dir, activity_phases, activity_started_mono)
    local activity_leases, activity_leases_truncated, activity_leases_missing,
        activity_lease_capture, activity_lease_capture_missing =
            read_activity_leases(dir, activity_phases, activity_started_mono)
    local activity_wifi, activity_wifi_available, activity_wifi_truncated,
        activity_wifi_missing, activity_wifi_samples =
            read_activity_wifi(dir, activity_phases, activity_started_mono)
    local portal_stage, portal_state, portal_kind, portal_code, portal_location = "", "", "", 0, ""
    if portal_summary then
        local f = portal_summary
        if #f >= 8 then
            portal_stage = f[2] or ""
            portal_code = num_or_zero(f[3])
            portal_state = f[6] or ""
            portal_kind = f[7] or ""
            portal_location = f[8] or ""
        end
    end
    local snaps = read_snapshots(dir .. "/snapshots")
    local event_class = M.classify_event(
        meta, during_lines, snaps, portal_summary, policy.seen, recover_lines, policy.login)
    local truncated = during_truncated or recover_truncated

    local function assemble()
        local parts = {}
        parts[#parts + 1] = '{"format":"devmon-evidence","version":1,'
        parts[#parts + 1] = '"meta":{'
        parts[#parts + 1] = string.format('"id":"%s"', M.json_escape(meta.id or ""))
        parts[#parts + 1] = string.format(',"started_utc":"%s"', M.json_escape(meta.started_utc or ""))
        local started_mono = tonumber(meta.started_mono)
        if started_mono then
            parts[#parts + 1] = string.format(',"started_mono":%.3f', started_mono)
        end
        parts[#parts + 1] = string.format(',"closed_utc":"%s"', M.json_escape(meta.closed_utc or ""))
        parts[#parts + 1] = string.format(',"end_state":"%s"', M.json_escape(meta.end_state or ""))
        parts[#parts + 1] = string.format(',"layers":"%s"', M.json_escape(meta.layers or ""))
        parts[#parts + 1] = string.format(',"event_class":"%s"', M.json_escape(event_class))
        parts[#parts + 1] = string.format(',"policy_type":"%s"', M.json_escape(policy_type))
        parts[#parts + 1] = string.format(
            ',"portal_state":"%s","portal_kind":"%s","portal_stage":"%s","portal_code":%d,"portal_location_type":"%s"',
            M.json_escape(portal_state), M.json_escape(portal_kind), M.json_escape(portal_stage),
            portal_code, M.json_escape(portal_location))
        if upstream_summary then
            parts[#parts + 1] = string.format(
                ',"upstream_state":"%s","upstream_stage":"%s","upstream_ok":%d,"upstream_total":%d',
                M.json_escape(upstream_summary.state),
                M.json_escape(upstream_summary.stage),
                upstream_summary.ok, upstream_summary.total)
        end
        parts[#parts + 1] = string.format(',"probe_interval":%d,"confirm_fail":%d,"recover_ok":%d,"tail_seconds":%d',
            num_or_zero(meta.probe_interval), num_or_zero(meta.confirm_fail),
            num_or_zero(meta.recover_ok), num_or_zero(meta.tail_seconds))
        parts[#parts + 1] = string.format(
            ',"truncated":%s,"probe_truncated":%s',
            truncated and "true" or "false", probe_truncated and "true" or "false")
        parts[#parts + 1] = "}"
        parts[#parts + 1] = ',"pre":[' .. table.concat(pre, ",") .. "]"
        parts[#parts + 1] = ',"during":[' .. table.concat(during, ",") .. "]"
        parts[#parts + 1] = ',"recover":[' .. table.concat(recover, ",") .. "]"
        parts[#parts + 1] = ',"portal":[' .. table.concat(portal, ",") .. "]"
        parts[#parts + 1] = ',"upstream":[' .. table.concat(upstream, ",") .. "]"
        parts[#parts + 1] = ',"probes":{"dns":[' ..
            table.concat(probe_rows_json(dns_probes), ",") .. '],"http":[' ..
            table.concat(probe_rows_json(http_probes), ",") .. "]}"
        if activity_available or activity_missing then
            parts[#parts + 1] = ',"activity":{"state":"' ..
                (activity_available and "recorded" or "unavailable") ..
                '","missing":' .. (activity_missing and "true" or "false") ..
                ',"stale":' .. (activity_stale and "true" or "false") ..
                ',"truncated":' .. (activity_truncated and "true" or "false") ..
                ',"samples":[' .. table.concat(activity_rows_json(activity), ",") .. "]}"
        end
        parts[#parts + 1] = ',"activity_devices":{"state":"' ..
            (activity_devices_available and "recorded" or "unavailable") ..
            '","missing":' .. (activity_devices_missing and "true" or "false") ..
            ',"stale":' .. (activity_devices_stale and "true" or "false") ..
            ',"truncated":' .. (activity_devices_truncated and "true" or "false") ..
            ',"phase_history_missing":' ..
                (activity_phase_history_missing and "true" or "false") ..
            ',"samples":[' .. table.concat(activity_devices_json(activity_devices), ",") .. "]" ..
            ',"lease_events_missing":' .. (activity_leases_missing and "true" or "false") ..
            ',"lease_events_truncated":' .. (activity_leases_truncated and "true" or "false") ..
            ',"lease_capture_state":"' .. M.json_escape(activity_lease_capture or "") .. '"' ..
            ',"lease_capture_state_missing":' ..
                (activity_lease_capture_missing and "true" or "false") ..
            ',"lease_events":[' .. table.concat(activity_leases, ",") .. "]"
        if activity_wifi_available or activity_wifi_missing or activity_wifi_truncated
            or #activity_wifi > 0 or #activity_wifi_samples > 0 then
            parts[#parts + 1] = ',"wifi_station_events_missing":' ..
                (activity_wifi_missing and "true" or "false") ..
                ',"wifi_station_events_truncated":' ..
                (activity_wifi_truncated and "true" or "false") ..
                ',"wifi_station_events_available":' ..
                (activity_wifi_available and "true" or "false") ..
                ',"wifi_samples":[' .. table.concat(activity_wifi_samples, ",") .. ']' ..
                ',"wifi_station_events":[' .. table.concat(activity_wifi, ",") .. ']'
        end
        parts[#parts + 1] = "}"
        parts[#parts + 1] = ',"snapshots":[' .. table.concat(
            (function()
                local ss = {}
                for i, s in ipairs(snaps) do ss[i] = '"' .. M.json_escape(s) .. '"' end
                return ss
            end)(), ",") .. "]"
        parts[#parts + 1] = "}"
        return table.concat(parts)
    end

    local function minimum_export_size()
        local saved_pre, saved_during, saved_recover = pre, during, recover
        local saved_portal, saved_upstream = portal, upstream
        local saved_dns_probes, saved_http_probes = dns_probes, http_probes
        local saved_activity, saved_activity_available = activity, activity_available
        local saved_activity_truncated, saved_activity_stale = activity_truncated, activity_stale
        local saved_activity_missing = activity_missing
        local saved_activity_devices = activity_devices
        local saved_activity_devices_available = activity_devices_available
        local saved_activity_devices_truncated = activity_devices_truncated
        local saved_activity_devices_stale = activity_devices_stale
        local saved_activity_devices_missing = activity_devices_missing
        local saved_activity_leases, saved_activity_leases_truncated = activity_leases,
            activity_leases_truncated
        local saved_activity_leases_missing = activity_leases_missing
        local saved_activity_wifi, saved_activity_wifi_available = activity_wifi,
            activity_wifi_available
        local saved_activity_wifi_truncated, saved_activity_wifi_missing =
            activity_wifi_truncated, activity_wifi_missing
        local saved_activity_wifi_samples, saved_snaps = activity_wifi_samples, snaps
        local saved_truncated = truncated

        pre, during, recover, portal, upstream = {}, {}, {}, {}, {}
        dns_probes, http_probes = {}, {}
        activity, activity_available, activity_truncated = {}, false, false
        activity_stale, activity_missing = false, false
        activity_devices, activity_devices_available = {}, false
        activity_devices_truncated, activity_devices_stale = false, false
        activity_devices_missing = false
        activity_leases, activity_leases_truncated = {}, false
        activity_leases_missing = false
        activity_wifi, activity_wifi_available = {}, false
        activity_wifi_truncated, activity_wifi_missing = false, false
        activity_wifi_samples, snaps = {}, {}
        truncated = false
        local minimum = #assemble()

        pre, during, recover = saved_pre, saved_during, saved_recover
        portal, upstream = saved_portal, saved_upstream
        dns_probes, http_probes = saved_dns_probes, saved_http_probes
        activity, activity_available, activity_truncated = saved_activity,
            saved_activity_available, saved_activity_truncated
        activity_stale, activity_missing = saved_activity_stale, saved_activity_missing
        activity_devices, activity_devices_available = saved_activity_devices,
            saved_activity_devices_available
        activity_devices_truncated, activity_devices_stale = saved_activity_devices_truncated,
            saved_activity_devices_stale
        activity_devices_missing = saved_activity_devices_missing
        activity_leases, activity_leases_truncated = saved_activity_leases,
            saved_activity_leases_truncated
        activity_leases_missing = saved_activity_leases_missing
        activity_wifi, activity_wifi_available = saved_activity_wifi,
            saved_activity_wifi_available
        activity_wifi_truncated, activity_wifi_missing = saved_activity_wifi_truncated,
            saved_activity_wifi_missing
        activity_wifi_samples, snaps = saved_activity_wifi_samples, saved_snaps
        truncated = saved_truncated
        return minimum
    end

    local minimum_size = minimum_export_size()
    if max_bytes < minimum_size then
        return nil, string.format(
            "max_bytes %d is below the minimum export size %d",
            max_bytes, minimum_size)
    end

    local json = assemble()
    while #json > max_bytes and #during > 2 do
        -- Drop a middle chunk to shrink fastest while keeping start and end.
        local remove_n = math.max(1, math.floor(#during / 4))
        local mid = math.max(2, math.floor(#during / 2))
        local kept = {}
        for i = 1, #during do
            if i < mid or i >= mid + remove_n then kept[#kept + 1] = during[i] end
        end
        during = kept
        truncated = true
        json = assemble()
    end
    if #json > max_bytes and #snaps > 0 then
        local required_lines, counter_lines, station_lines = {}, {}, {}
        local required_seen, counter_seen, station_seen = {}, {}, {}
        local function add_snapshot_line(lines, seen, line)
            if not seen[line] then
                seen[line] = true
                lines[#lines + 1] = line
            end
        end
        for _, snapshot in ipairs(snaps) do
            for line in tostring(snapshot):gmatch("[^\r\n]+") do
                if line:match("^wan%-capture")
                    or line:match("^scope\t")
                    or line:match("^duration_s=")
                    or line:match("^exit_code=")
                    or line:match("^packets_[a-z_]+=")
                    or line:match("^meta\tfingerprint%-summary\t")
                    or line:match("^cache\t")
                    or line:match("^ua2f\t")
                    or line:match("^http\t")
                    or line:match("^ttl\t")
                    or line:match("^offload\t")
                    or line:match("^conntrack%-sources\t")
                    or line:match("^tcp%-state\t")
                    or line:match("^wifi\taggregate\t")
                    or line:match("^wifi%-set\taggregate\t")
                    or line:match("^station%-changes\t") then
                    add_snapshot_line(required_lines, required_seen, line)
                elseif line:match("^wifi%-station\t")
                    or line:match("^station%-join\t")
                    or line:match("^station%-leave\t") then
                    add_snapshot_line(station_lines, station_seen, line)
                elseif line:match("^net%-counter\t")
                    or line:match("^softnet\taggregate\t")
                    or line:match("^arp\taggregate\t")
                    or line:match("^fdb\taggregate\t")
                    or line:match("^delta\taggregate\t") then
                    add_snapshot_line(counter_lines, counter_seen, line)
                end
            end
        end
        local function rebuild_compact_snapshot(include_counters, station_start)
            local compact_lines = {}
            for _, line in ipairs(required_lines) do
                compact_lines[#compact_lines + 1] = line
            end
            if include_counters then
                for _, line in ipairs(counter_lines) do
                    compact_lines[#compact_lines + 1] = line
                end
            end
            for index = station_start, #station_lines do
                compact_lines[#compact_lines + 1] = station_lines[index]
            end
            snaps = { table.concat(compact_lines, "\n") }
            truncated = true
            json = assemble()
        end

        if #required_lines + #counter_lines + #station_lines > 0 then
            rebuild_compact_snapshot(true, 1)
            if #json > max_bytes and #counter_lines > 0 then
                rebuild_compact_snapshot(false, 1)
            end
            local station_start = 1
            while #json > max_bytes and station_start <= #station_lines do
                station_start = station_start + math.max(
                    1, math.floor((#station_lines - station_start + 1) / 4))
                rebuild_compact_snapshot(false, station_start)
            end
        end
    end
    if #json > max_bytes then
        while #pre > 2 and #json > max_bytes do
            table.remove(pre, 1)
            truncated = true
            json = assemble()
        end
    end
    if #json > max_bytes then
        while #recover > 2 and #json > max_bytes do
            table.remove(recover, 1)
            truncated = true
            json = assemble()
        end
    end
    if #json > max_bytes then
        while #snaps > 2 and #json > max_bytes do
            -- Preserve the compact fingerprint when trimming larger snapshots.
            local drop_index = math.floor(#snaps / 2) + 1
            if snaps[drop_index]:find("meta\tfingerprint-summary\t", 1, true) then
                drop_index = drop_index + 1
            end
            table.remove(snaps, drop_index)
            truncated = true
            json = assemble()
        end
    end
    if #json > max_bytes then
        while #portal > 2 and #json > max_bytes do
            table.remove(portal, 2)
            truncated = true
            json = assemble()
        end
    end
    if #json > max_bytes then
        while #upstream > 2 and #json > max_bytes do
            table.remove(upstream, 2)
            truncated = true
            json = assemble()
        end
    end
    if #json > max_bytes then
        while #dns_probes > 0 and #json > max_bytes do
            table.remove(dns_probes, 1)
            truncated = true
            probe_truncated = true
            json = assemble()
        end
    end
    if #json > max_bytes then
        while #http_probes > 0 and #json > max_bytes do
            table.remove(http_probes, 1)
            truncated = true
            probe_truncated = true
            json = assemble()
        end
    end
    if #json > max_bytes then
        while #activity > 2 and #json > max_bytes do
            local remove_index = math.floor(#activity / 2) + 1
            table.remove(activity, remove_index)
            activity_truncated = true
            truncated = true
            json = assemble()
        end
    end
    if #json > max_bytes then
        while #activity_leases > 0 and #json > max_bytes do
            local remove_index = #activity_leases > 2 and math.floor(#activity_leases / 2) + 1 or 1
            table.remove(activity_leases, remove_index)
            activity_leases_truncated = true
            truncated = true
            json = assemble()
        end
    end
    if #json > max_bytes then
        while #activity_wifi > 0 and #json > max_bytes do
            local remove_index = #activity_wifi > 2 and math.floor(#activity_wifi / 2) + 1 or 1
            table.remove(activity_wifi, remove_index)
            activity_wifi_truncated = true
            truncated = true
            json = assemble()
        end
    end
    if #json > max_bytes then
        while #activity_wifi_samples > 0 and #json > max_bytes do
            local remove_index = #activity_wifi_samples > 2
                and math.floor(#activity_wifi_samples / 2) + 1 or 1
            table.remove(activity_wifi_samples, remove_index)
            activity_wifi_truncated = true
            truncated = true
            json = assemble()
        end
    end
    if #json > max_bytes then
        while #activity_devices > 2 and #json > max_bytes do
            local remove_index = math.floor(#activity_devices / 2) + 1
            table.remove(activity_devices, remove_index)
            activity_devices_truncated = true
            truncated = true
            json = assemble()
        end
    end
    if #json > max_bytes then
        while #json > max_bytes do
            local largest_sample
            for _, sample in ipairs(activity_devices) do
                if #sample.devices > 2
                    and (not largest_sample
                        or #sample.devices > #largest_sample.devices) then
                    largest_sample = sample
                end
            end
            if not largest_sample then break end

            local remove_index = math.floor((#largest_sample.devices + 1) / 2)
            table.remove(largest_sample.devices, remove_index)
            largest_sample.captured = #largest_sample.devices
            largest_sample.complete = false
            for _, sample in ipairs(activity_devices) do
                sample.changes = {}
            end
            activity_devices_truncated = true
            truncated = true
            json = assemble()
        end
    end
    if #json > max_bytes and #snaps > 0 then
        -- Compact snapshots can be a single item, so the per-snapshot loop
        -- above cannot reduce them further. Drop that payload before returning
        -- an export that violates its byte budget.
        snaps = {}
        truncated = true
        json = assemble()
    end
    if #json > max_bytes then
        return nil, string.format(
            "max_bytes %d cannot contain the exported event", max_bytes)
    end
    return json
end

-- Classify only from observations already present in the event bundle. A
-- missing or contradictory layer stays "unknown"; this field never asserts that
-- the upstream network network was performing multi-device detection.
function M.classify_event(meta, during_lines, snapshots, portal_summary,
        policy_restriction_seen, recovery_lines, portal_login_seen)
    local stats = {
        samples = 0, wan_known = 0, wan_down = 0, route_known = 0, route_down = 0,
        gateway_known = 0, gateway_down = 0,
        pub_fail = 0, dns_fail = 0, http_fail = 0, ip_fail = 0,
        http_ok = 0, ip_ok = 0, dns_with_ip_ok = 0, memory_pressure = 0,
        login_redirect = 0
    }
    for _, line in ipairs(during_lines or {}) do
        local f = M.split_tsv(line)
        if #f >= 18 then
            stats.samples = stats.samples + 1
            if #f >= 42 and (num_or_zero(f[41]) > 0 or num_or_zero(f[42]) > 0) then
                stats.login_redirect = stats.login_redirect + 1
            end
            if sample_has_policy_restriction(f) then
                policy_restriction_seen = true
            end
            local wan_up = tonumber(f[3])
            if wan_up == 0 then
                stats.wan_down = stats.wan_down + 1
                stats.wan_known = stats.wan_known + 1
            elseif wan_up == 1 then
                stats.wan_known = stats.wan_known + 1
            end
            local route = #f >= 25 and tonumber(f[22]) or nil
            if route == 0 then
                stats.route_known = stats.route_known + 1
                stats.route_down = stats.route_down + 1
            elseif route == 1 then
                stats.route_known = stats.route_known + 1
            end
            if #f >= 25 and num_or_zero(f[24]) == 0 then
                stats.gateway_known = stats.gateway_known + 1
                stats.gateway_down = stats.gateway_down + 1
            elseif #f >= 25 and tonumber(f[24]) == 1 then
                stats.gateway_known = stats.gateway_known + 1
            end
            if num_or_zero(f[6]) > 0 and num_or_zero(f[5]) == 0 then
                stats.pub_fail = stats.pub_fail + 1
            end
            -- nslookup exits 0 on success. The watcher uses 3 for a result
            -- that is still pending or too old; that state cannot vote either
            -- way. Any other known non-zero result is a DNS failure.
            local dns_local = tonumber(f[7])
            local dns_upstream = tonumber(f[8])
            local dns_local_known = dns_local ~= nil and dns_local ~= 3
            local dns_upstream_known = dns_upstream ~= nil and dns_upstream ~= 3
            if (dns_local_known and dns_local ~= 0)
                or (dns_upstream_known and dns_upstream ~= 0) then
                stats.dns_fail = stats.dns_fail + 1
                if #f >= 27 and num_or_zero(f[27]) > 0
                    and num_or_zero(f[26]) >= num_or_zero(f[27]) then
                    stats.dns_with_ip_ok = stats.dns_with_ip_ok + 1
                end
            end
            if num_or_zero(f[10]) > 0 and num_or_zero(f[9]) == 0 then
                stats.http_fail = stats.http_fail + 1
            elseif num_or_zero(f[9]) > 0 then
                stats.http_ok = stats.http_ok + 1
            end
            if #f >= 27 and num_or_zero(f[27]) > 0 and num_or_zero(f[26]) == 0 then
                stats.ip_fail = stats.ip_fail + 1
            elseif #f >= 27 and num_or_zero(f[26]) > 0 then
                stats.ip_ok = stats.ip_ok + 1
            end
            local mem_avail = tonumber(f[17])
            if mem_avail and mem_avail > 0 and mem_avail < 4096 then
                stats.memory_pressure = stats.memory_pressure + 1
            end
        end
    end
    -- A portal redirect can first become visible during the recovery tail when
    -- the dedicated portal probe is unavailable. Preserve that explicit HTTP
    -- evidence without allowing healthy recovery rows to rewrite the core path
    -- classification above.
    for _, line in ipairs(recovery_lines or {}) do
        local f = M.split_tsv(line)
        if #f >= 42
            and (num_or_zero(f[41]) > 0 or num_or_zero(f[42]) > 0) then
            stats.login_redirect = stats.login_redirect + 1
        end
    end

    -- A single interface tx_retries/tx_failed increment is not proof of a
    -- Wi-Fi outage: mt76 on the ARM target derives both counters from the same
    -- retry accounting, and ordinary retransmission produces the same shape.
    -- Treat a sustained station-count collapse as the usable LAN/Wi-Fi signal.
    local wifi_station_first = {}
    local wifi_station_last = {}
    for _, snapshot in ipairs(snapshots or {}) do
        local stations_now = {}
        for line in tostring(snapshot):gmatch("[^\r\n]+") do
            local f = M.split_tsv(line)
            if f[1] == "wifi" and f[2] and f[2] ~= "-"
                and f[3] and f[3]:match("^%d+$")
                and f[11] ~= "incomplete" then
                local count = tonumber(f[3]) or 0
                stations_now[f[2]] = count
                if wifi_station_first[f[2]] == nil then
                    wifi_station_first[f[2]] = count
                end
            end
        end
        for ifname, count in pairs(stations_now) do
            wifi_station_last[ifname] = count
        end
    end
    local station_first_total = 0
    local station_last_total = 0
    for ifname, count in pairs(wifi_station_first) do
        station_first_total = station_first_total + count
        station_last_total = station_last_total
            + (wifi_station_last[ifname] or count)
    end
    local wifi_station_collapse = station_first_total >= 2
        and station_first_total - station_last_total >= 2

    local portal_state = ""
    if portal_summary and #portal_summary >= 6 then
        portal_state = portal_summary[6] or ""
    end
    local portal_login = portal_login_seen == true or portal_state:match("^login") ~= nil
    policy_restriction_seen = policy_restriction_seen
        or portal_state == "policy-restriction"
    local wan_known_up = stats.samples > 0
        and (stats.wan_known or 0) == stats.samples and stats.wan_down == 0
    local route_known_up = stats.samples > 0 and stats.route_known == stats.samples
        and stats.route_down == 0
    local gateway_known_up = stats.samples > 0 and stats.gateway_known == stats.samples
        and stats.gateway_down == 0
    local business_path_failed = stats.http_fail > 0 or stats.ip_fail > 0

    local sustained_memory_pressure = stats.memory_pressure >= 2
        and stats.memory_pressure * 2 >= stats.samples
    if policy_restriction_seen then
        return "policy-restriction"
    elseif sustained_memory_pressure then
        return "router-resource"
    elseif stats.wan_down > 0 or stats.route_down > 0 then
        return "wan-dhcp"
    elseif portal_login or stats.login_redirect > 0 then
        return "portal-logout"
    -- Working paths during recovery do not disprove an earlier upstream
    -- outage. DNS-only needs a successful literal-IP control in the same
    -- observation and no contradictory literal-IP failure in the event.
    elseif stats.dns_with_ip_ok > 0 and stats.ip_fail == 0 then
        return "dns-only"
    elseif wan_known_up and route_known_up and gateway_known_up
        and business_path_failed then
        return "beyond-gateway"
    -- A station collapse cannot explain failures of the router's own outbound
    -- probes. It is a local-wifi result only when the independent router path
    -- stayed healthy; contradictory upstream evidence remains unknown.
    elseif wifi_station_collapse and wan_known_up and route_known_up
        and gateway_known_up and not business_path_failed then
        return "local-wifi"
    end
    return "unknown"
end

-- Parse one bounded evidence header. Exported for a deterministic unit test:
-- the Windows harness cannot rely on shell wildcard expansion, but the parser
-- is identical on the router and on the workstation.
function M.parse_event_head(path, head)
    head = head or ""
    local id = head:match('"id":"([^"]*)"') or path:match("([A-Za-z0-9%-]+)%.json$")
    local started = head:match('"started_utc":"([^"]*)"') or ""
    local end_state = head:match('"end_state":"([^"]*)"') or ""
    local event_class = head:match('"event_class":"([^"]*)"') or "unknown"
    local policy_type = head:match('"policy_type":"([^"]*)"') or ""
    local portal_state = head:match('"portal_state":"([^"]*)"') or ""
    local portal_kind = head:match('"portal_kind":"([^"]*)"') or ""
    local portal_stage = head:match('"portal_stage":"([^"]*)"') or ""
    local portal_code = tonumber(head:match('"portal_code":(%d+)') or "") or 0
    local portal_location = head:match('"portal_location_type":"([^"]*)"') or ""
    local upstream_state = head:match('"upstream_state":"([^"]*)"') or ""
    local upstream_stage = head:match('"upstream_stage":"([^"]*)"') or ""
    local upstream_ok = tonumber(head:match('"upstream_ok":(%d+)') or "") or 0
    local upstream_total = tonumber(head:match('"upstream_total":(%d+)') or "") or 0
    return {
        id = id, file = path, started_utc = started,
        end_state = end_state, event_class = event_class, policy_type = policy_type,
        portal_state = portal_state, portal_kind = portal_kind, portal_stage = portal_stage,
        portal_code = portal_code, portal_location_type = portal_location,
        upstream_state = upstream_state, upstream_stage = upstream_stage,
        upstream_ok = upstream_ok, upstream_total = upstream_total
    }
end

function M.parse_event_header_file(path)
    local f = io.open(path, "r")
    if not f then return nil end
    local head = f:read(2048) or ""
    f:close()
    return M.parse_event_head(path, head)
end

-- List evidence events for the LuCI controller (bounded, no path input).
function M.list_events(evdir, max_entries)
    local events = {}
    local cmd = "ls -1t " .. evdir .. "/*.json 2>/dev/null"
    -- The Windows test shim invokes a native MSVC Lua binary. It does not
    -- inherit MSYS's argument quoting, so the shell wildcard is expanded
    -- literally and no events are found. cmd.exe has no glob expansion, but
    -- `dir /b /o-d <dir>\*.json` is stable; the router always takes ls.
    if package.config:sub(1, 1) == "\\" then
        cmd = 'cmd /c dir /b /o-d "' .. evdir:gsub("/", "\\") .. '\\*.json" 2>nul'
    end
    local ok, iter = pcall(io.popen, cmd)
    if not (ok and iter) then return events end
    for listed_path in iter:lines() do
        if #events >= (max_entries or 20) then break end
        local path = listed_path
        if package.config:sub(1, 1) == "\\" then
            path = evdir .. "/" .. path
        end
        local event = M.parse_event_header_file(path)
        if event then
            local size = 0
            local sf = io.open(path, "rb")
            if sf then size = sf:seek("end") or 0; sf:close() end
            event.bytes = size
            events[#events + 1] = event
        end
    end
    iter:close()
    return events
end

-- CLI entry: export-event <dir> <max_bytes>
if arg and arg[1] then
    if arg[1] == "export-event" then
        local output, err = M.export_event(arg[2], tonumber(arg[3]))
        if not output then
            io.stderr:write("diagnostics export failed: " .. tostring(err) .. "\n")
            os.exit(1)
        end
        io.write(output)
        os.exit(0)
    end
end

return M

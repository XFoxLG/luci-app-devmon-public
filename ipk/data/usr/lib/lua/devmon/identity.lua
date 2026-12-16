-- devmon device identity (pure Lua 5.1, no bitwise operators, no libraries).
--
-- Why this module exists: privacy-randomized MAC addresses can change together
-- with an address while a hostname stays stable. A blacklist keyed on a bare
-- address then stops matching the intended device without an explicit error.
-- This module decides what to anchor an entry on and how much to trust it.
--
-- Shared by three consumers so one definition of identity applies everywhere:
--   1) devmon-identity.sh  (registry maintenance on DHCP lease events)
--   2) devmon-policy.sh    (resolve an entry to a current address before enforcing)
--   3) the LuCI controller (show the anchor and its confidence in the UI)

local M = {}

-- A registry that can grow without bound would eventually fill the overlay, so
-- both the row count and the byte size are capped and the least recently seen
-- rows are evicted first.
M.MAX_ENTRIES = 256
M.MAX_REGISTRY_BYTES = 65536

M.ANCHOR_MAC = "mac"
M.ANCHOR_HOSTNAME = "hostname"
M.ANCHOR_IP = "ip"

-- Confidence is about how long the anchor keeps pointing at the same physical
-- device, not about how precisely a packet is matched.
M.CONFIDENCE_HIGH = "high"
M.CONFIDENCE_MEDIUM = "medium"
M.CONFIDENCE_LOW = "low"

local FIELD_COUNT = 9
local PLACEHOLDER_HOSTNAMES = {
    ["*"] = true,
    ["(unnamed)"] = true,
    ["(unknown)"] = true,
    ["-"] = true,
    ["_"] = true,
}

local function trim(text)
    if type(text) ~= "string" then return "" end
    return (text:gsub("^%s+", ""):gsub("%s+$", ""))
end

-- Tabs and newlines are the registry's field and row separators, so any value
-- that reaches a row must not be able to contain them.
local function sanitize_field(text)
    local cleaned = trim(text)
    cleaned = cleaned:gsub("[\t\r\n]", "")
    return cleaned
end

function M.normalize_mac(text)
    local cleaned = trim(text):lower()
    if cleaned == "" or cleaned == "-" or cleaned == "*" then return nil end
    local octets = {}
    for octet in cleaned:gmatch("[0-9a-f][0-9a-f]") do
        octets[#octets + 1] = octet
    end
    if #octets ~= 6 then return nil end
    -- Rebuild from parsed octets rather than trusting input punctuation.
    local rebuilt = table.concat(octets, ":")
    if cleaned:gsub("[^0-9a-f]", "") ~= rebuilt:gsub(":", "") then return nil end
    return rebuilt
end

-- True when bit 1 of the first octet is set, which marks a locally administered
-- address. Operating systems use this range for privacy randomization, so such
-- an address is not a durable identifier for a device.
--
-- Implemented by arithmetic because Lua 5.1 has no bitwise operators: the bit
-- is read by halving once and testing the parity of the result.
function M.is_locally_administered(mac)
    local normalized = M.normalize_mac(mac)
    if not normalized then return nil end
    local first_octet = tonumber(normalized:sub(1, 2), 16)
    if not first_octet then return nil end
    return (math.floor(first_octet / 2) % 2) == 1
end

function M.is_real_oui_mac(mac)
    local locally_administered = M.is_locally_administered(mac)
    if locally_administered == nil then return false end
    return locally_administered == false
end

function M.normalize_hostname(text)
    local cleaned = sanitize_field(text)
    if cleaned == "" then return nil end
    if PLACEHOLDER_HOSTNAMES[cleaned] then return nil end
    -- Hostnames are reported by the device itself and end up in a shell
    -- command line and in JSON, so the accepted character set stays narrow.
    if cleaned:find("[^%w%._%-]") then return nil end
    if #cleaned > 63 then return nil end
    return cleaned
end

function M.normalize_ipv4(text)
    local cleaned = trim(text)
    local octets = { cleaned:match("^(%d+)%.(%d+)%.(%d+)%.(%d+)$") }
    if #octets ~= 4 then return nil end
    for index = 1, 4 do
        local octet_text = octets[index]
        if #octet_text > 1 and octet_text:sub(1, 1) == "0" then return nil end
        local octet = tonumber(octet_text, 10)
        if not octet or octet > 255 then return nil end
    end
    return cleaned
end

-- Pick what to anchor a blacklist entry on. The order is fixed by how long
-- each candidate survives:
--   1. a real OUI MAC is burned in and outlives address changes
--   2. a hostname survives an address rotation, but the
--      device chooses it and can change it, and duplicates are possible
--   3. an IP is the last resort: it is correct right now and nothing more
--
-- `hostname_occurrences` is how many distinct devices currently report this
-- hostname. Anything above one degrades to IP rather than risk enforcing a
-- rule against the wrong device.
function M.select_anchor(observation)
    local mac = M.normalize_mac(observation.mac)
    local hostname = M.normalize_hostname(observation.hostname)
    local ip = M.normalize_ipv4(observation.ip)
    local hostname_occurrences = tonumber(observation.hostname_occurrences or 1) or 1

    if mac and M.is_real_oui_mac(mac) then
        return {
            kind = M.ANCHOR_MAC,
            value = mac,
            confidence = M.CONFIDENCE_HIGH,
            reason = "real-oui-mac",
        }
    end

    if hostname and hostname_occurrences <= 1 then
        return {
            kind = M.ANCHOR_HOSTNAME,
            value = hostname,
            confidence = M.CONFIDENCE_MEDIUM,
            reason = mac and "randomized-mac-hostname-anchor" or "no-mac-hostname-anchor",
        }
    end

    if ip then
        return {
            kind = M.ANCHOR_IP,
            value = ip,
            confidence = M.CONFIDENCE_LOW,
            reason = (hostname and hostname_occurrences > 1)
                and "hostname-collision" or "no-stable-identifier",
        }
    end

    return nil, "no-usable-identifier"
end

-- Stable key for a device. It is derived only from the anchor, so the key does
-- not change when the address changes; that is the whole point of having it.
-- Hostname anchors are lowercased so a device reporting a different case does
-- not create a second entry.
function M.build_device_id(anchor)
    if type(anchor) ~= "table" or not anchor.kind or not anchor.value then
        return nil, "invalid-anchor"
    end
    local value = tostring(anchor.value)
    if anchor.kind == M.ANCHOR_MAC then
        value = value:lower():gsub(":", "")
    elseif anchor.kind == M.ANCHOR_HOSTNAME then
        value = value:lower()
    elseif anchor.kind == M.ANCHOR_IP then
        value = value:gsub("%.", "-")
    else
        return nil, "unknown-anchor-kind"
    end
    return anchor.kind .. ":" .. value
end

-- A device_id arrives from UCI and from HTTP form values, so it is validated
-- before being used to look anything up.
function M.parse_device_id(device_id)
    local text = trim(device_id)
    if text == "" then return nil, "empty-device-id" end
    if #text > 96 then return nil, "device-id-too-long" end
    local kind, value = text:match("^(%a+):([%w%._%-]+)$")
    if not kind then return nil, "malformed-device-id" end
    if kind ~= M.ANCHOR_MAC and kind ~= M.ANCHOR_HOSTNAME and kind ~= M.ANCHOR_IP then
        return nil, "unknown-anchor-kind"
    end
    return { kind = kind, value = value }
end

-- ------------------------------------------------------------- registry ----
--
-- One row per device, tab separated:
--   device_id anchor_kind anchor_value last_mac last_ip hostname
--   first_seen last_seen mac_history_count
--
-- Stored as text rather than a database because the only operations needed are
-- a full read and a full rewrite, and text survives inspection with cat.

function M.registry_row_to_entry(line)
    if type(line) ~= "string" then return nil end
    local fields = {}
    for field in (line .. "\t"):gmatch("([^\t]*)\t") do
        fields[#fields + 1] = field
    end
    if #fields < FIELD_COUNT then return nil end
    local device_id = trim(fields[1])
    if device_id == "" then return nil end
    return {
        device_id = device_id,
        anchor_kind = fields[2],
        anchor_value = fields[3],
        last_mac = (fields[4] ~= "" and fields[4] ~= "-") and fields[4] or nil,
        last_ip = (fields[5] ~= "" and fields[5] ~= "-") and fields[5] or nil,
        hostname = (fields[6] ~= "" and fields[6] ~= "-") and fields[6] or nil,
        first_seen = tonumber(fields[7], 10) or 0,
        last_seen = tonumber(fields[8], 10) or 0,
        mac_history_count = tonumber(fields[9], 10) or 1,
    }
end

function M.entry_to_registry_row(entry)
    local function field(value)
        local cleaned = sanitize_field(value)
        if cleaned == "" then return "-" end
        return cleaned
    end
    return table.concat({
        field(entry.device_id),
        field(entry.anchor_kind),
        field(entry.anchor_value),
        field(entry.last_mac),
        field(entry.last_ip),
        field(entry.hostname),
        tostring(math.floor(tonumber(entry.first_seen) or 0)),
        tostring(math.floor(tonumber(entry.last_seen) or 0)),
        tostring(math.floor(tonumber(entry.mac_history_count) or 1)),
    }, "\t")
end

function M.parse_registry(lines)
    local entries = {}
    local order = {}
    for _, line in ipairs(lines or {}) do
        local entry = M.registry_row_to_entry(line)
        if entry then
            if not entries[entry.device_id] then
                order[#order + 1] = entry.device_id
            end
            entries[entry.device_id] = entry
        end
    end
    return { entries = entries, order = order }
end

-- Fold one observation into the registry. Returns the updated entry plus a
-- short machine-readable description of what changed, which the caller logs and
-- uses to decide whether enforcement has to be re-resolved right now.
function M.record_observation(registry, observation, now_epoch)
    local anchor, anchor_error = M.select_anchor(observation)
    if not anchor then return nil, anchor_error end
    local device_id, id_error = M.build_device_id(anchor)
    if not device_id then return nil, id_error end

    local mac = M.normalize_mac(observation.mac)
    local ip = M.normalize_ipv4(observation.ip)
    local hostname = M.normalize_hostname(observation.hostname)
    local timestamp = math.floor(tonumber(now_epoch) or 0)

    local existing = registry.entries[device_id]
    if not existing then
        registry.entries[device_id] = {
            device_id = device_id,
            anchor_kind = anchor.kind,
            anchor_value = anchor.value,
            last_mac = mac,
            last_ip = ip,
            hostname = hostname,
            first_seen = timestamp,
            last_seen = timestamp,
            mac_history_count = mac and 1 or 0,
        }
        registry.order[#registry.order + 1] = device_id
        return registry.entries[device_id], "created"
    end

    local changes = {}
    if mac and existing.last_mac ~= mac then
        if existing.last_mac then
            -- Counting rotations is what lets the UI say "this device changes
            -- its address" instead of the user having to infer it.
            existing.mac_history_count = (existing.mac_history_count or 1) + 1
        else
            existing.mac_history_count = math.max(existing.mac_history_count or 0, 1)
        end
        existing.last_mac = mac
        changes[#changes + 1] = "mac"
    end
    if ip and existing.last_ip ~= ip then
        existing.last_ip = ip
        changes[#changes + 1] = "ip"
    end
    if hostname and existing.hostname ~= hostname then
        existing.hostname = hostname
        changes[#changes + 1] = "hostname"
    end
    existing.last_seen = timestamp
    -- The anchor itself can improve: a device first seen with a randomized MAC
    -- may later present a real one, or gain a hostname.
    if existing.anchor_kind ~= anchor.kind or existing.anchor_value ~= anchor.value then
        changes[#changes + 1] = "anchor"
        existing.anchor_kind = anchor.kind
        existing.anchor_value = anchor.value
    end

    if #changes == 0 then return existing, "unchanged" end
    return existing, table.concat(changes, "+")
end

-- Enforce both caps, dropping the least recently seen rows first. Returns the
-- rows to write, oldest-eviction-first semantics included, so the caller only
-- has to write what comes back.
function M.serialize_registry(registry)
    local entries = {}
    for _, device_id in ipairs(registry.order) do
        local entry = registry.entries[device_id]
        if entry then entries[#entries + 1] = entry end
    end
    -- Most recently seen first; a stable tiebreak on device_id keeps the output
    -- deterministic so an unchanged registry produces an identical file.
    table.sort(entries, function(left, right)
        if left.last_seen ~= right.last_seen then
            return left.last_seen > right.last_seen
        end
        return left.device_id < right.device_id
    end)

    local rows = {}
    local total_bytes = 0
    for _, entry in ipairs(entries) do
        if #rows >= M.MAX_ENTRIES then break end
        local row = M.entry_to_registry_row(entry)
        if total_bytes + #row + 1 > M.MAX_REGISTRY_BYTES then break end
        rows[#rows + 1] = row
        total_bytes = total_bytes + #row + 1
    end
    return rows
end

-- Resolve a blacklist entry to the address it currently occupies. `leases` is
-- the live view; the registry is only a fallback for a device that is not in
-- the lease file at this moment.
--
-- Returning the MAC alongside the IP matters: the enforcement rule pairs them,
-- so a rule cannot start applying to whoever inherits the address next.
function M.resolve_device(registry, device_id, leases)
    local parsed, parse_error = M.parse_device_id(device_id)
    if not parsed then return nil, parse_error end

    if parsed.kind == M.ANCHOR_MAC then
        local wanted = parsed.value:lower()
        for _, lease in ipairs(leases or {}) do
            local lease_mac = M.normalize_mac(lease.mac)
            if lease_mac and lease_mac:gsub(":", "") == wanted then
                return { ip = M.normalize_ipv4(lease.ip), mac = lease_mac,
                    hostname = M.normalize_hostname(lease.hostname), source = "lease" }
            end
        end
    elseif parsed.kind == M.ANCHOR_HOSTNAME then
        local wanted = parsed.value:lower()
        local matches = {}
        for _, lease in ipairs(leases or {}) do
            local lease_hostname = M.normalize_hostname(lease.hostname)
            if lease_hostname and lease_hostname:lower() == wanted then
                matches[#matches + 1] = lease
            end
        end
        -- A hostname that now maps to several devices must not be enforced:
        -- picking one of them would be a guess about which device the rule was
        -- written for.
        if #matches > 1 then return nil, "hostname-collision" end
        if #matches == 1 then
            return { ip = M.normalize_ipv4(matches[1].ip),
                mac = M.normalize_mac(matches[1].mac),
                hostname = M.normalize_hostname(matches[1].hostname), source = "lease" }
        end
    elseif parsed.kind == M.ANCHOR_IP then
        local wanted = parsed.value:gsub("%-", ".")
        local normalized = M.normalize_ipv4(wanted)
        if not normalized then return nil, "malformed-device-id" end
        for _, lease in ipairs(leases or {}) do
            if M.normalize_ipv4(lease.ip) == normalized then
                return { ip = normalized, mac = M.normalize_mac(lease.mac),
                    hostname = M.normalize_hostname(lease.hostname), source = "lease" }
            end
        end
        -- An IP anchor stays enforceable without a lease: the address is the
        -- identity, so there is nothing to resolve.
        return { ip = normalized, mac = nil, hostname = nil, source = "anchor" }
    end

    local entry = registry and registry.entries and registry.entries[device_id]
    if entry and entry.last_ip then
        return { ip = entry.last_ip, mac = entry.last_mac,
            hostname = entry.hostname, source = "registry" }
    end
    return nil, "device-not-present"
end

-- Count hostname occurrences across leases so select_anchor can detect a
-- collision before it becomes a wrongly enforced rule.
function M.count_hostnames(leases)
    local counts = {}
    for _, lease in ipairs(leases or {}) do
        local hostname = M.normalize_hostname(lease.hostname)
        if hostname then
            local key = hostname:lower()
            counts[key] = (counts[key] or 0) + 1
        end
    end
    return counts
end

-- Parse a dnsmasq lease file. Format per line:
--   <expiry> <mac> <ip> <hostname> <client-id>
function M.parse_lease_lines(lines)
    local leases = {}
    for _, line in ipairs(lines or {}) do
        local fields = {}
        for field in tostring(line):gmatch("%S+") do
            fields[#fields + 1] = field
        end
        if #fields >= 3 then
            leases[#leases + 1] = {
                expiry = tonumber(fields[1], 10) or 0,
                mac = fields[2],
                ip = fields[3],
                hostname = fields[4],
            }
        end
    end
    return leases
end

-- ------------------------------------------------------------------ CLI ----
--
-- Called by devmon-identity.sh and devmon-policy.sh, both of which are shell
-- and cannot do this parsing safely on their own.
--
--   anchor      stdin: TSV `mac<TAB>ip<TAB>hostname<TAB>hostname_occurrences`
--               stdout: `A <kind> <value> <confidence> <reason> <device_id>`
--   update      stdin: `N <now_epoch>`, `L <lease line>`..., `R <registry row>`...
--               stdout: registry rows to write, then `CHANGED <n>` summary
--   resolve     stdin: `D <device_id>`..., `L <lease line>`..., `R <row>`...
--               stdout: `OK <device_id> <ip> <mac|-> <source>` or
--                       `ERR <device_id> <reason>`

local function read_all_lines(input)
    local lines = {}
    for line in input:lines() do lines[#lines + 1] = line end
    return lines
end

local function split_tagged(lines)
    local buckets = { N = {}, L = {}, R = {}, D = {} }
    for _, line in ipairs(lines) do
        local tag, rest = line:match("^(%a)%s(.*)$")
        if tag and buckets[tag] then
            buckets[tag][#buckets[tag] + 1] = rest
        elseif line:match("^%a$") then
            local bare = line:match("^(%a)$")
            if buckets[bare] then buckets[bare][#buckets[bare] + 1] = "" end
        end
    end
    return buckets
end

function M.run_cli(mode, input_lines)
    local output = {}

    if mode == "anchor" then
        for _, line in ipairs(input_lines) do
            local fields = {}
            for field in (line .. "\t"):gmatch("([^\t]*)\t") do
                fields[#fields + 1] = field
            end
            local anchor, reason = M.select_anchor({
                mac = fields[1],
                ip = fields[2],
                hostname = fields[3],
                hostname_occurrences = tonumber(fields[4], 10) or 1,
            })
            if anchor then
                local device_id = M.build_device_id(anchor)
                output[#output + 1] = string.format("A\t%s\t%s\t%s\t%s\t%s",
                    anchor.kind, anchor.value, anchor.confidence, anchor.reason, device_id)
            else
                output[#output + 1] = "E\t" .. tostring(reason)
            end
        end
        return output
    end

    if mode == "update" then
        local buckets = split_tagged(input_lines)
        local now_epoch = tonumber(buckets.N[1], 10) or 0
        local registry = M.parse_registry(buckets.R)
        local leases = M.parse_lease_lines(buckets.L)
        local hostname_counts = M.count_hostnames(leases)

        local changed = 0
        for _, lease in ipairs(leases) do
            local hostname = M.normalize_hostname(lease.hostname)
            local occurrences = hostname and hostname_counts[hostname:lower()] or 0
            local _, change = M.record_observation(registry, {
                mac = lease.mac,
                ip = lease.ip,
                hostname = lease.hostname,
                hostname_occurrences = occurrences,
            }, now_epoch)
            if change and change ~= "unchanged" then changed = changed + 1 end
        end

        for _, row in ipairs(M.serialize_registry(registry)) do
            output[#output + 1] = row
        end
        output[#output + 1] = "CHANGED\t" .. tostring(changed)
        return output
    end

    if mode == "resolve" then
        local buckets = split_tagged(input_lines)
        local registry = M.parse_registry(buckets.R)
        local leases = M.parse_lease_lines(buckets.L)
        for _, device_id in ipairs(buckets.D) do
            local resolved, reason = M.resolve_device(registry, device_id, leases)
            if resolved and resolved.ip then
                output[#output + 1] = string.format("OK\t%s\t%s\t%s\t%s",
                    device_id, resolved.ip, resolved.mac or "-", resolved.source or "-")
            else
                output[#output + 1] = string.format("ERR\t%s\t%s",
                    device_id, tostring(reason or "unresolved"))
            end
        end
        return output
    end

    return { "E\tunknown-mode" }
end

if arg and arg[0] and arg[0]:find("identity%.lua$") and arg[1] then
    local lines = read_all_lines(io.stdin)
    for _, line in ipairs(M.run_cli(arg[1], lines)) do
        io.write(line, "\n")
    end
end

return M

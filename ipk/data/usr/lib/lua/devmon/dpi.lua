-- CPU-heavy conntrack parsing and byte aggregation for devmon-dpi.sh.
-- The shell remains the scheduler and archive writer; this Lua 5.1 helper
-- only reads its explicit inputs and writes staged files on tmpfs.
local M = {}

local function lines(path, optional)
    local file, err, code = io.open(path, "r")
    if not file then
        if optional and code == 2 then return function() return nil end, false end
        error("cannot read " .. path .. ": " .. tostring(err))
    end
    return function()
        local line, read_error = file:read("*l")
        if line == nil then
            file:close()
            assert(not read_error, "cannot read " .. path .. ": " .. tostring(read_error))
            return nil
        end
        return line:gsub("\r$", "")
    end, true
end

local function output(path)
    local file, err = io.open(path, "w")
    assert(file, "cannot write " .. path .. ": " .. tostring(err))
    return file
end

local function write(file, ...)
    assert(file:write(...))
end

local function close(file)
    assert(file:close())
end

local function number(text)
    assert(text and text:match("^%d+$"), "invalid byte counter")
    return tonumber(text)
end

local function service_row(line)
    local ip, dir, family, proto, port, app, conf, down, up = line:match(
        "^([^|]+)|([^|]+)|([^|]+)|([^|]+)|([^|]+)|([^|]+)|([^|]*)|(%d+)|(%d+)$")
    assert(ip, "invalid service row")
    local key = line:sub(1, #line - #down - #up - 2)
    if conf == "" then
        -- Released shell snapshots split the labels "Apple Push" and "Google
        -- Push" on whitespace, producing these empty-confidence zero rows.
        -- They contain no measured bytes; allow only that proven predecessor
        -- shape through compaction, while malformed nonzero rows still fail.
        if ip and conf == "" and (dir == "up" or dir == "down") and
            (family == "ipv4" or family == "ipv6") and proto == "tcp" and
            ((port == "5223" and app == "Apple") or (port == "5228" and app == "Google")) and
            down == "0" and up == "0" then
            return key, 0, 0, ip, family, app, "unknown"
        end
    end
    assert(ip and (dir == "up" or dir == "down"), "invalid service identity")
    assert(conf == "exact" or conf == "observed" or conf == "inferred" or conf == "unknown",
        "invalid confidence")
    -- The anchored row match already checked both counters. Avoid matching and
    -- splitting the same daily row repeatedly on the small Lua 5.1 CPU.
    return key, tonumber(down), tonumber(up), ip, family, app, conf, line
end

local function keys(map)
    local out = {}
    for key in pairs(map) do out[#out + 1] = key end
    table.sort(out)
    return out
end

-- Sort bounded runs on tmpfs, then merge two runs at a time. Neither Lua nor
-- BusyBox sort needs to retain the complete conntrack/day-service population.
local function sorted_records(state, tag, iterator, compare)
    local less = type(compare) == "function" and compare or function(a, b) return a < b end
    local runs, levels = 0, 0
    local function path(level, index)
        return state .. "/sort." .. tag .. "." .. level .. "." .. index
    end
    local function cleanup()
        local count = runs
        for level = 0, levels do
            for index = 1, count do os.remove(path(level, index)) end
            count = math.ceil(count / 2)
        end
    end
    local ok, result = pcall(function()
        local batch, bytes = {}, 0
        local function save()
            if #batch == 0 then return end
            table.sort(batch, less)
            runs = runs + 1
            local file = output(path(0, runs))
            for _, line in ipairs(batch) do write(file, line, "\n") end
            close(file)
            batch, bytes = {}, 0
        end
        for line in iterator do
            batch[#batch + 1], bytes = line, bytes + #line
            if #batch >= 256 or bytes >= 65536 then save() end
        end
        save()
        if runs == 0 then close(output(path(0, 1))); runs = 1 end
        local count = runs
        while count > 1 do
            levels = levels + 1
            for index = 1, math.ceil(count / 2) do
                local left_path, right_path = path(levels - 1, index * 2 - 1), path(levels - 1, index * 2)
                local left = lines(left_path)
                local right = index * 2 <= count and lines(right_path) or function() return nil end
                local a, b = left(), right()
                local file = output(path(levels, index))
                while a or b do
                    if a and (not b or not less(b, a)) then write(file, a, "\n"); a = left()
                    else write(file, b, "\n"); b = right() end
                end
                close(file)
                assert(os.remove(left_path))
                if index * 2 <= count then assert(os.remove(right_path)) end
            end
            count = math.ceil(count / 2)
        end
        return path(levels, 1)
    end)
    if not ok then cleanup(); error(result) end
    local read = lines(result)
    return function()
        local line = read()
        if line == nil then assert(os.remove(result)) end
        return line
    end
end

local function counter_text(bytes)
    return type(bytes) == "number" and string.format("%.0f", bytes) or "-"
end

local function sum_records(state, tag, iterator, emit)
    local key, down, up
    for line in sorted_records(state, tag, iterator) do
        local current, d, u = line:match("^([^\t]+)\t(%d+)\t(%d+)$")
        assert(current, "invalid aggregation record")
        if current ~= key then
            if key then emit(key, down, up) end
            key, down, up = current, 0, 0
        end
        down, up = down + number(d), up + number(u)
    end
    if key then emit(key, down, up) end
end

local function record(key, down, up)
    return string.format("%s\t%.0f\t%.0f", key, down, up)
end

local known = {
    ["tcp|22"] = {"SSH", "inferred"},
    ["tcp|25"] = {"SMTP", "inferred"}, ["tcp|465"] = {"SMTP", "inferred"},
    ["tcp|587"] = {"SMTP", "inferred"},
    ["tcp|53"] = {"DNS-over-TCP", "observed"}, ["udp|53"] = {"DNS", "observed"},
    ["tcp|80"] = {"HTTP", "observed"}, ["tcp|443"] = {"HTTPS/TLS", "observed"},
    ["udp|443"] = {"QUIC", "observed"}, ["udp|4433"] = {"QUIC", "observed"},
    ["tcp|853"] = {"DNS-over-TLS", "observed"}, ["udp|853"] = {"DNS-over-QUIC", "observed"},
    ["udp|123"] = {"NTP", "inferred"}, ["tcp|5222"] = {"XMPP", "inferred"},
    ["tcp|5223"] = {"Apple Push", "inferred"}, ["tcp|5228"] = {"Google Push", "inferred"},
    ["tcp|1935"] = {"RTMP", "inferred"}, ["tcp|1936"] = {"RTMP", "inferred"},
    ["tcp|3478"] = {"STUN/TURN", "inferred"}, ["tcp|3479"] = {"STUN/TURN", "inferred"},
    ["udp|3478"] = {"STUN/TURN", "inferred"}, ["udp|3479"] = {"STUN/TURN", "inferred"},
    ["icmp|0"] = {"ICMP", "observed"}, ["icmpv6|0"] = {"ICMPv6", "observed"},
}

local function split(text, separator)
    local out = {}
    local pattern = separator:gsub("(%W)", "%%%1")
    for field in (text .. separator):gmatch("(.-)" .. pattern) do out[#out + 1] = field end
    return out
end

local function address(text)
    text = text and text:match("^([^%%]+)")
    if not text then return nil end
    if not text:find(":", 1, true) then
        local octets = split(text, ".")
        if #octets ~= 4 then return nil end
        local out = {}
        for _, octet in ipairs(octets) do
            if not octet:match("^%d+$") or tonumber(octet) > 255 then return nil end
            out[#out + 1] = tonumber(octet)
        end
        return out, 32
    end
    -- Expand compressed and IPv4-mapped IPv6 addresses before prefix matching.
    local v4 = text:match("([^:]+%.[^:]+)$")
    if v4 then
        local octets = address(v4)
        if not octets then return nil end
        text = text:sub(1, #text - #v4) .. string.format("%x:%x", octets[1] * 256 + octets[2], octets[3] * 256 + octets[4])
    end
    local left, right = text:match("^(.-)::(.-)$")
    local words = {}
    local function append(part)
        if part == "" then return true end
        for _, word in ipairs(split(part, ":")) do
            if not word:match("^[%da-fA-F]+$") or #word > 4 then return false end
            words[#words + 1] = tonumber(word, 16)
        end
        return true
    end
    if left then
        if not append(left) then return nil end
        local left_count = #words
        if not append(right) or #words >= 8 then return nil end
        local missing = 8 - #words
        for _ = 1, missing do table.insert(words, left_count + 1, 0) end
    elseif not append(text) or #words ~= 8 then return nil end
    local out = {}
    for _, word in ipairs(words) do
        out[#out + 1], out[#out + 2] = math.floor(word / 256), word % 256
    end
    return out, 128
end

local function address_key(bytes)
    return table.concat(bytes, ".")
end

local function prefix_matches(a, b, bits)
    if #a ~= #b then return false end
    for i = 1, math.ceil(bits / 8) do
        local scale = 2 ^ math.max(0, 8 - (bits - (i - 1) * 8))
        if math.floor(a[i] / scale) ~= math.floor(b[i] / scale) then return false end
    end
    return true
end

local function local_scope(cidrs_path, router_path, wanted)
    local routers, prefixes = {}, {}
    if router_path and router_path ~= "" then
        for line in lines(router_path) do
            local bytes = address(line)
            assert(bytes, "invalid router address")
            routers[address_key(bytes)] = true
        end
    end
    if cidrs_path and cidrs_path ~= "" then
        for line in lines(cidrs_path) do
            local ip, mask = line:match("^(%S+)%s+(%S+)$")
            if not ip then ip, mask = line:match("^(.-)/([^/]+)$") end
            local bytes, width = address(ip or "")
            assert(bytes and mask, "invalid local prefix")
            local bits = mask:match("^%d+$") and tonumber(mask)
            if not bits and width == 32 then
                local octets = address(mask)
                assert(octets and #octets == 4, "invalid IPv4 subnet mask")
                bits = 0
                local zero = false
                for _, octet in ipairs(octets) do
                    for shift = 7, 0, -1 do
                        local one = math.floor(octet / 2 ^ shift) % 2 == 1
                        assert(not (one and zero), "invalid IPv4 subnet mask")
                        if one then bits = bits + 1 else zero = true end
                    end
                end
            end
            assert(bits and bits == math.floor(bits) and bits >= 0 and bits <= width, "invalid local prefix length")
            prefixes[#prefixes + 1] = {bytes, bits}
        end
    end
    return function(ip)
        if wanted[ip] then return true end
        local bytes, width = address(ip)
        assert(bytes, "invalid conntrack address")
        if routers[address_key(bytes)] then return true end
        if width == 32 then
            -- IPv4 multicast, limited broadcast and local-only destinations
            -- are outside the unicast WAN ledger. Private unicast remains.
            if bytes[1] == 0 or bytes[1] == 127 or (bytes[1] >= 224 and bytes[1] <= 239) or
                (bytes[1] == 255 and bytes[2] == 255 and bytes[3] == 255 and bytes[4] == 255) then return true end
            if bytes[1] == 169 and bytes[2] == 254 then return true end
        else
            -- Link-local, multicast and loopback never traverse a WAN route.
            if bytes[1] == 255 or (bytes[1] == 254 and bytes[2] >= 128 and bytes[2] < 192) then return true end
            local loopback = true
            for i = 1, 15 do if bytes[i] ~= 0 then loopback = false end end
            if loopback and bytes[16] <= 1 then return true end
        end
        for _, prefix in ipairs(prefixes) do
            if prefix_matches(bytes, prefix[1], prefix[2]) then return true end
        end
        return false
    end
end

local function baseline_row(line)
    local fields = split(line, "\t")
    if #fields ~= 4 then
        -- The only released predecessor used spaces and an ID without family.
        local service, flow, up, down = line:match("^(.-) ([^%s]+) (%d+) (%d+)$")
        assert(service and not line:find("\t", 1, true), "invalid flow baseline row")
        service_row(service .. "|" .. up .. "|" .. down)
        local identity = split(flow, "|")
        assert(#identity == 6 and (identity[1] == "up" or identity[1] == "down") and
            identity[2] ~= "" and identity[4] ~= "" and identity[5]:match("^%d+$") and identity[6] ~= "",
            "invalid legacy flow baseline identity")
        return nil
    end
    local flow, up, down, app_conf = unpack(fields)
    local identity = split(flow, "|")
    table.insert(identity, 1, "up")
    assert((identity[2] == "ipv4" or identity[2] == "ipv6") and
        #identity >= 7 and identity[3] ~= "" and identity[5] ~= "" and identity[6]:match("^%d+$") and identity[7] ~= "",
        "invalid flow baseline identity")
    local count = identity[7] == "gre" and 11 or
        ((identity[7] == "icmp" or identity[7] == "icmpv6") and 13 or 7)
    assert(#identity == count or (#identity == count + 4 and identity[count + 1] == "zone"),
        "invalid flow baseline tuple")
    assert(address(identity[3]) and address(identity[5]), "invalid flow baseline address")
    assert(identity[4] == "" or identity[4]:match("^%d+$"), "invalid flow baseline source port")
    for i = 8, count do
        assert(identity[i] == "" or identity[i]:match("^%d+$") or
            (identity[7] == "gre" and identity[i]:match("^0x[%da-fA-F]+$")), "invalid flow baseline tuple counter")
    end
    if #identity == count + 4 then
        for i = count + 2, count + 4 do number(identity[i]) end
    end
    assert((up == "-" or up:match("^%d+$")) and (down == "-" or down:match("^%d+$")), "invalid flow baseline counter")
    local app, conf = app_conf:match("^([^|]+)|([^|]+)$")
    assert(app and (conf == "exact" or conf == "observed" or conf == "inferred" or conf == "unknown"), "invalid flow baseline application")
    return flow, up, down, app_conf
end

function M.snapshot(state, wanted_path, dns_path, conntrack, include_v6, cidrs_path, router_path)
    local wanted, dns = {}, {}
    for line in lines(wanted_path) do if line ~= "" then wanted[line] = true end end
    for line in lines(dns_path) do
        local ip, domain = line:match("^(%S+)%s+([A-Za-z0-9._:-]+)")
        if ip then dns[ip] = domain end
    end
    local in_local = local_scope(cidrs_path, router_path, wanted)
    local old_identity, new_identity, sequence = false, false, 0
    local iterator, baseline = lines(state .. "/flows.prev.tsv", true)
    local previous = sorted_records(state, "previous", function()
        while true do
            local line = iterator()
            if not line then return nil end
            local flow, up, down, app_conf = baseline_row(line)
            sequence = sequence + 1
            if flow then
                new_identity = true
                return flow .. "\t" .. string.format("%010d", sequence) .. "\t" .. up .. "\t" .. down .. "\t" .. app_conf
            end
            old_identity = true
        end
    end)
    assert(not (old_identity and new_identity), "mixed flow baseline formats")
    local raw = output(state .. "/observations.raw")
    sequence = 0
    local proto_names = { ["6"] = "tcp", ["17"] = "udp", ["1"] = "icmp", ["58"] = "icmpv6", ["47"] = "gre" }
    for line in lines(conntrack) do
        sequence = sequence + 1
        local family, proto = line:match("^(%S+)%s+%S+%s+(%S+)")
        proto = proto_names[proto] or proto
        if proto and (family ~= "ipv6" or include_v6 == "1") then
            local tuple, zones, count = {}, {}, 0
            for field, value in line:gmatch("([%a_][%w_%-]*)=([^%s]+)") do
                if field == "zone" or field == "zone-orig" or field == "zone-reply" then
                    zones[field] = number(value)
                end
                if field == "src" then count = count + 1; tuple[count] = {src = value} end
                if count > 0 then tuple[count][field] = value end
            end
            local first, reply = tuple[1], tuple[2]
            local local_index
            if first and wanted[first.src] then local_index = 1
            elseif reply and wanted[reply.src] then local_index = 2 end
            if local_index then
                local local_tuple = tuple[local_index]
                local ip, sport = local_tuple.src, local_tuple.sport or ""
                local dst = local_index == 1 and first.dst or first.src
                local port = local_index == 1 and first.dport or first.sport
                if proto ~= "tcp" and proto ~= "udp" then port = "0" end
                if port and dst and not in_local(dst) then
                    local app, conf = proto .. "-" .. port, "unknown"
                    local label = known[proto .. "|" .. port]
                    if label then app, conf = label[1], label[2] end
                    if dns[dst] then app, conf = dns[dst], "observed" end
                    local flow = table.concat({family, ip, sport, dst, port, proto}, "|")
                    if proto == "icmp" or proto == "icmpv6" then
                        flow = flow .. "|" .. table.concat({first.id or "", first.type or "", first.code or "",
                            reply and reply.id or "", reply and reply.type or "", reply and reply.code or ""}, "|")
                    end
                    if proto == "gre" then
                        flow = flow .. "|" .. table.concat({first.srckey or "", first.dstkey or "",
                            reply and reply.srckey or "", reply and reply.dstkey or ""}, "|")
                    end
                    if (zones.zone or 0) ~= 0 or (zones["zone-orig"] or 0) ~= 0 or (zones["zone-reply"] or 0) ~= 0 then
                        flow = flow .. "|zone|" .. table.concat({zones.zone or 0, zones["zone-orig"] or 0, zones["zone-reply"] or 0}, "|")
                    end
                    local peer_tuple = local_index == 1 and reply or first
                    local up = local_tuple.bytes and number(local_tuple.bytes)
                    local down = peer_tuple and peer_tuple.bytes and number(peer_tuple.bytes)
                    write(raw, flow, "\t", string.format("%010d", sequence), "\t", counter_text(up), "\t", counter_text(down), "\t", app, "|", conf, "\n")
                end
            end
        end
    end
    close(raw)
    local raw_read = lines(state .. "/observations.raw")
    local observations = sorted_records(state, "observations", function()
        local line = raw_read()
        if not line then assert(os.remove(state .. "/observations.raw")) end
        return line
    end)
    local function last_observation(read)
        local pending = read()
        return function()
            if not pending then return nil end
            local id = pending:match("^([^\t]+)")
            local selected = pending
            pending = read()
            while pending and pending:match("^([^\t]+)") == id do
                selected, pending = pending, read()
            end
            local _, up, down, app_conf = selected:match("^[^\t]+\t(%d+)\t([^\t]+)\t([^\t]+)\t([^\t]+)$")
            assert(app_conf, "invalid sorted flow observation")
            return id, up, down, app_conf
        end
    end
    local before_next, now_next = last_observation(previous), last_observation(observations)
    local before_id, before_up, before_down = before_next()
    local now = output(state .. "/flows.now.tsv")
    local changes = output(state .. "/delta.raw")
    while true do
        local id, up, down, app_conf = now_next()
        if not id then break end
        while before_id and before_id < id do before_id, before_up, before_down = before_next() end
        local identity = split(id, "|")
        local saved = {}
        for _, dir in ipairs({"up", "down"}) do
            local text = dir == "up" and up or down
            local before_text = before_id == id and (dir == "up" and before_up or before_down) or nil
            local bytes = text ~= "-" and number(text) or nil
            local before = before_text and before_text ~= "-" and number(before_text) or nil
            local service = table.concat({identity[2], dir, identity[1], identity[6], identity[5], app_conf}, "|")
            -- Missing accounting preserves the last measured counter. A never
            -- measured direction uses '-' and seeds its first valid reading.
            saved[dir] = counter_text(bytes or before)
            if bytes and baseline and not old_identity and before_text ~= "-" then
                before = before or 0
                local change = bytes >= before and bytes - before or bytes
                if change > 0 then write(changes, record(service, dir == "down" and change or 0, dir == "up" and change or 0), "\n") end
            end
        end
        write(now, id, "\t", saved.up, "\t", saved.down, "\t", app_conf, "\n")
    end
    while before_id do before_id = before_next() end
    close(now)
    close(changes)
    local out = output(state .. "/services.delta.tsv")
    sum_records(state, "delta", lines(state .. "/delta.raw"), function(key, down, up) write(out, record(key, down, up), "\n") end)
    assert(os.remove(state .. "/delta.raw"))
    close(out)
end

local function service_totals()
    local confidence, total, rows = {}, 0, 0
    return function(down, up, conf)
        local c = confidence[conf]
        if not c then c = {0, 0}; confidence[conf] = c end
        c[1], c[2] = c[1] + 1, c[2] + down + up
        total, rows = total + down + up, rows + 1
    end, function(app_count, ipv6, state)
        local classes, meta = output(state .. "/classification.tsv.tmp"), output(state .. "/aggregate.meta.tmp")
        for _, key in ipairs(keys(confidence)) do
            write(classes, string.format("%s\t%d\t%.0f\n", key, confidence[key][1], confidence[key][2]))
        end
        write(meta, string.format("%.0f %d %d %d\n", total, rows, app_count, ipv6))
        close(classes); close(meta)
    end
end

local function app_output(state)
    local out, app_count, ipv6 = output(state .. "/protocols.tsv.tmp"), 0, 0
    return function(key, down, up, unchanged)
        local family
        if unchanged then
            write(out, unchanged, "\n")
            family = key:match("^[^|]+|([^|]+)|")
        else
            local ip, app, conf
            ip, family, app, conf = key:match("^([^|]+)|([^|]+)|([^|]+)|([^|]+)$")
            assert(ip, "invalid application identity")
            write(out, string.format("%s\t%s\t%s\t%.0f\t%.0f\t%s\n", ip, family, app, down, up, conf))
        end
        app_count = app_count + 1
        if family == "ipv6" then ipv6 = ipv6 + 1 end
    end, function()
        close(out)
        return app_count, ipv6
    end
end

local function app_cache(path)
    local read, previous = lines(path), nil
    return function()
        local line = read()
        if not line then return nil end
        -- This unpublished cache has one exact format. Archive recovery rules
        -- cannot interpret malformed confidence or embedded byte counts here.
        local ip, family, app, down, up, conf = line:match(
            "^([^|\t]+)\t([^|\t]+)\t([^|\t]+)\t(%d+)\t(%d+)\t([^|\t]+)$")
        assert(ip, "invalid application cache columns or counters")
        assert(family == "ipv4" or family == "ipv6" or
            (family == "-mixed" and app == "Other" and conf == "unknown"), "invalid application cache family")
        assert(conf == "exact" or conf == "observed" or conf == "inferred" or conf == "unknown",
            "invalid application cache confidence")
        local key = ip .. "|" .. family .. "|" .. app .. "|" .. conf
        assert(not previous or key > previous, "duplicate or unsorted application cache identity")
        previous = key
        return key, tonumber(down), tonumber(up), line
    end
end

function M.fold(state, mode)
    assert(mode == nil or mode == "incremental", "invalid fold aggregate mode")
    local function delta_row(line)
        local key, down, up = line:match("^([^\t]+)\t(%d+)\t(%d+)$")
        assert(key, "invalid service delta")
        return service_row(key .. "|" .. down .. "|" .. up)
    end
    local compacted_read = lines(state .. "/services.compacted", true)
    local compacted_line = compacted_read()
    local compacted = compacted_line == "ordered"
    if compacted_line then for _ in compacted_read do end end
    local function sorted_input(path, tag, parse, key_pattern, known_ordered)
        local previous, ordered = nil, true
        -- Our committed compacted ledger is already ordered. The streamed
        -- parse below still checks ordering and every row before publication;
        -- only the first import of released unsorted data needs a pre-pass.
        if not known_ordered then
            for line in lines(path) do
                local key = line:match(key_pattern)
                assert(key, "invalid service input")
                if previous and key < previous then ordered = false end
                previous = key
            end
        end
        local read = lines(path)
        if not ordered then
            read = sorted_records(state, tag, function()
                local line = read()
                if line then local key, down, up = parse(line); return record(key, down, up) end
            end)
            parse = delta_row
        end
        previous = nil
        return function()
            local line = read()
            if line then
                local key, down, up, ip, family, app, conf, raw = parse(line)
                assert(not previous or key >= previous, "unsorted compacted service input")
                previous = key
                return key, down, up, ip, family, app, conf, raw
            end
        end
    end
    local old = sorted_input(state .. "/services.tsv", "fold-old", service_row, "^(.*)|%d+|%d+$", compacted)
    local delta = sorted_input(state .. "/services.delta.tsv", "fold-delta", delta_row, "^([^\t]+)\t%d+\t%d+$")
    local a, ad, au, _, _, _, ac, ar = old()
    local b, bd, bu, _, _, _, bc, br = delta()
    local file = output(state .. "/services.tsv.tmp")
    local account, finish_totals = service_totals()
    local key, down, up, confidence, unchanged
    local function emit()
        if key and (down > 0 or up > 0) then
            if unchanged then write(file, unchanged, "\n")
            else write(file, string.format("%s|%.0f|%.0f\n", key, down, up)) end
            account(down, up, confidence)
        end
    end
    while a or b do
        local current, d, u, conf, raw
        if a and (not b or a <= b) then
            current, d, u, conf, raw = a, ad, au, ac, ar
            a, ad, au, _, _, _, ac, ar = old()
        else
            current, d, u, conf, raw = b, bd, bu, bc, br
            b, bd, bu, _, _, _, bc, br = delta()
        end
        if current ~= key then
            emit(); key, down, up, confidence, unchanged = current, 0, 0, conf, raw
        else unchanged = nil end
        down, up = down + d, up + u
    end
    emit()
    close(file)
    if mode == "incremental" then
        local read = lines(state .. "/services.delta.tsv")
        local changes = output(state .. "/apps.delta.tsv")
        sum_records(state, "aggregate-delta", function()
            while true do
                local line = read()
                if not line then return nil end
                local _, down, up, ip, family, app, conf = delta_row(line)
                if down > 0 or up > 0 then return record(table.concat({ip, family, app, conf}, "|"), down, up) end
            end
        end, function(key, down, up) write(changes, record(key, down, up), "\n") end)
        close(changes)
        local before, delta = app_cache(state .. "/protocols.tsv"), lines(state .. "/apps.delta.tsv")
        local key, down, up, unchanged = before()
        local emit_app, finish_apps = app_output(state)
        for line in delta do
            local current, d, u = line:match("^([^\t]+)\t(%d+)\t(%d+)$")
            while key and key < current do
                emit_app(key, down, up, unchanged)
                key, down, up, unchanged = before()
            end
            if key == current then
                emit_app(key, down + number(d), up + number(u))
                key, down, up, unchanged = before()
            else emit_app(current, number(d), number(u)) end
        end
        while key do emit_app(key, down, up, unchanged); key, down, up, unchanged = before() end
        assert(os.remove(state .. "/apps.delta.tsv"))
        local app_count, ipv6 = finish_apps()
        finish_totals(app_count, ipv6, state)
    end
end

function M.aggregate(state, input)
    local account, finish_totals = service_totals()
    local read = lines(input or state .. "/services.tsv")
    local emit_app, finish_apps = app_output(state)
    sum_records(state, "aggregate", function()
      while true do
        local line = read()
        if not line then return nil end
        local _, down, up, ip, family, app, conf = service_row(line)
        if down > 0 or up > 0 then
            account(down, up, conf)
            return record(table.concat({ip, family, app, conf}, "|"), down, up)
        end
      end
    end, emit_app)
    local app_count, ipv6 = finish_apps()
    finish_totals(app_count, ipv6, state)
end

local function archive_row(line, kind)
    local fields = split(line, "\t")
    if kind == "detail" then
        if #fields == 5 then table.insert(fields, 2, "ipv4") end
        assert(#fields == 6, "invalid detail archive columns")
        local conf = fields[6]
        if fields[4] == "0" and fields[5] == "0" then
            local label, down, up = conf:match("^(%a+) (%d+) (%d+)$")
            if label then fields[4], fields[5], conf = down, up, label
            elseif conf == " 0 0" then conf = "unknown" end
        end
        assert(conf == "exact" or conf == "observed" or conf == "inferred" or conf == "unknown",
            "invalid detail archive confidence")
        for i = 1, 3 do
            assert(fields[i] ~= "" and not fields[i]:find("|", 1, true), "invalid detail archive identity")
        end
        return table.concat({fields[1], fields[2], fields[3], conf}, "|"), number(fields[4]), number(fields[5])
    end
    assert(kind == "domain", "invalid archive kind")
    assert(#fields == 4 and fields[1] ~= "" and fields[2]:match("^[A-Za-z0-9._:-]+$") and
        not fields[1]:find("|", 1, true), "invalid domain archive row")
    return fields[1] .. "|" .. fields[2], number(fields[3]), number(fields[4])
end

local function archive_text(kind, key, row)
    local fields = split(key, "|")
    if kind == "detail" then
        return string.format("%s\t%s\t%s\t%.0f\t%.0f\t%s", fields[1], fields[2], fields[3], row[1], row[2], fields[4])
    end
    return string.format("%s\t%s\t%.0f\t%.0f", fields[1], fields[2], row[1], row[2])
end

local function valid_day(day, month)
    local year, m, d = day:match("^(%d%d%d%d)%-(%d%d)%-(%d%d)$")
    if not year or day:sub(1, 7) ~= month then return false end
    year, m, d = tonumber(year), tonumber(m), tonumber(d)
    local lengths = {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31}
    if year % 4 == 0 and (year % 100 ~= 0 or year % 400 == 0) then lengths[2] = 29 end
    return m >= 1 and m <= 12 and d >= 1 and d <= lengths[m]
end

local function carry_records(path, kind, day, optional)
    assert(valid_day(day, day:sub(1, 7)), "invalid carry source day")
    local read, present = lines(path, optional)
    if not present then return read, false end
    assert(read() == "D\t" .. day, "invalid carry day marker")
    local previous, expected_day = nil, day
    return function()
            local line = read()
            if not line then return nil end
            local day, text = line:match("^R\t([^\t]+)\t(.+)$")
            assert(day and day == expected_day, "invalid carry row provenance")
            local fields = split(text, "\t")
            local down_index = kind == "detail" and 4 or 3
            assert(#fields == (kind == "detail" and 6 or 4) and
                fields[down_index]:match("^%d+$") and fields[down_index + 1]:match("^%d+$"),
                "invalid canonical carry row")
            assert(kind ~= "detail" or fields[6] == "exact" or fields[6] == "observed" or
                fields[6] == "inferred" or fields[6] == "unknown", "invalid canonical carry confidence")
            local key, down, up = archive_row(text, kind)
            assert(not previous or key > previous, "duplicate or unsorted carry row identity")
            previous = key
            return record(key, down, up)
    end, true
end

function M.carry(state, kind, day, carry_path, source, existing_only)
    local read, present = carry_records(carry_path, kind, day, true)
    for _ in read do end
    if existing_only == "1" and not present then return end
    -- Replace this day's contribution on retry or a same-day republication.
    -- Never append counters to a previously carried day.
    local out = output(state .. "/carry.tsv")
    write(out, "D\t", day, "\n")
    local archive = lines(source)
    sum_records(state, "carry", function()
        local line = archive()
        if line then local key, down, up = archive_row(line, kind); return record(key, down, up) end
    end, function(key, down, up) write(out, "R\t", day, "\t", archive_text(kind, key, {down, up}), "\n") end)
    close(out)
end

function M.month(state, kind, month, summary_dir, list_path, archive_dir)
    -- The caller supplies unique daily names from both archive/carry directories.
    -- Domain queries use this staged result directly. It may exceed the cap for
    -- one persistent daily file without losing any domain or either direction.
    local files, read = lines(list_path), nil
    local out = output(state .. "/month.tsv")
    sum_records(state, "month", function()
        while true do
            if read then local row = read(); if row then return row end end
            local name = files()
            if not name then return nil end
            local day = name:match("^(%d%d%d%d%-%d%d%-%d%d)%.tsv$")
            assert(day and valid_day(day, month), "invalid month source day")
            local carry, present = carry_records(summary_dir .. "/" .. day .. ".carry.tsv", kind, day, true)
            if present then read = carry
            else
                local daily = lines(archive_dir .. "/" .. name)
                read = function()
                    local line = daily()
                    if line then local key, down, up = archive_row(line, kind); return record(key, down, up) end
                end
            end
        end
    end, function(key, down, up) write(out, archive_text(kind, key, {down, up}), "\n") end)
    close(out)
end

function M.month_top(state, top_n)
    assert(top_n and top_n >= 1, "invalid monthly top count")
    local read = lines(state .. "/month.tsv")
    local ranked = sorted_records(state, "month-top", function()
        local line = read()
        if not line then return nil end
        local key, down, up = archive_row(line, "detail")
        local ip = key:match("^([^|]+)")
        return ip .. "\t" .. string.format("%.0f", down + up) .. "\t" .. key .. "\t" .. down .. "\t" .. up
    end, function(a, b)
        local aip, atotal, akey = a:match("^([^\t]+)\t(%d+)\t([^\t]+)")
        local bip, btotal, bkey = b:match("^([^\t]+)\t(%d+)\t([^\t]+)")
        if aip ~= bip then return aip < bip end
        if tonumber(atotal) ~= tonumber(btotal) then return tonumber(atotal) > tonumber(btotal) end
        return akey < bkey
    end)
    local file = output(state .. "/month.top.raw")
    local ip, count, other_down, other_up = nil, 0, 0, 0
    local function other()
        if ip and (other_down > 0 or other_up > 0) then
            write(file, record(ip .. "|-mixed|Other|unknown", other_down, other_up), "\n")
        end
    end
    for line in ranked do
        local current, _, key, down, up = line:match("^([^\t]+)\t(%d+)\t([^\t]+)\t(%d+)\t(%d+)$")
        if current ~= ip then other(); ip, count, other_down, other_up = current, 0, 0, 0 end
        local fields = split(key, "|")
        if fields[3] ~= "Other" then count = count + 1 end
        if fields[3] == "Other" or count > top_n then
            other_down, other_up = other_down + number(down), other_up + number(up)
        else write(file, record(key, number(down), number(up)), "\n") end
    end
    other(); close(file)
    local out = output(state .. "/month.top.tsv")
    for line in sorted_records(state, "month-top-out", lines(state .. "/month.top.raw")) do
        local key, down, up = line:match("^([^\t]+)\t(%d+)\t(%d+)$")
        write(out, archive_text("detail", key, {number(down), number(up)}), "\n")
    end
    assert(os.remove(state .. "/month.top.raw")); close(out)
end

function M.restore(state, kind, day, carry_path)
    local read, present = carry_records(carry_path, kind, day, true)
    local out = output(state .. "/restore.tsv")
    for line in read do
        local key, down, up = line:match("^([^\t]+)\t(%d+)\t(%d+)$")
        write(out, archive_text(kind, key, {number(down), number(up)}), "\n")
    end
    close(out)
    local marker = output(state .. "/restore.present")
    write(marker, present and "1\n" or "0\n")
    close(marker)
end

if arg and arg[0] and arg[0]:match("dpi%.lua$") then
    local command, state = arg[1], arg[2]
    local ok, err = pcall(function()
        assert(command and state, "missing command or state directory")
        if command == "snapshot" then M.snapshot(state, arg[3], arg[4], arg[5], arg[6], os.getenv("DEVMON_DPI_CIDRS_FILE"), os.getenv("DEVMON_DPI_ROUTER_ADDRS"))
        elseif command == "fold" then M.fold(state, arg[3])
        elseif command == "aggregate" then M.aggregate(state, arg[3])
        elseif command == "carry" then M.carry(state, arg[3], arg[4], arg[5], arg[6], arg[7])
        elseif command == "month" then M.month(state, arg[3], arg[4], arg[5], arg[6], arg[7])
        elseif command == "month-top" then M.month_top(state, tonumber(arg[3]))
        elseif command == "restore" then M.restore(state, arg[3], arg[4], arg[5])
        else error("unknown command " .. command) end
    end)
    if not ok then io.stderr:write("devmon-dpi-lua: " .. tostring(err) .. "\n"); os.exit(1) end
end

return M

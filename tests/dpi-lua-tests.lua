-- Focused Lua 5.1 input-boundary and conntrack accounting regressions.
local dpi = assert(loadfile(arg[1]))()
local state = assert(arg[2])
local function put(name, text)
    local file = assert(io.open(state .. "/" .. name, "w"))
    assert(file:write(text)); assert(file:close())
end
local function get(name)
    local file = assert(io.open(state .. "/" .. name, "r"))
    local text = assert(file:read("*a")):gsub("\r\n", "\n")
    assert(file:close())
    return text
end
local function snapshot(text, cidrs, routers)
    put("ct", text)
    dpi.snapshot(state, state .. "/wanted", state .. "/dns", state .. "/ct", "1", cidrs, routers)
end
local function advance()
    put("flows.prev.tsv", get("flows.now.tsv"))
end
local function sums()
    local down, up, count = 0, 0, 0
    for d, u in get("services.delta.tsv"):gmatch("[^\n]+\t(%d+)\t(%d+)\n") do
        down, up, count = down + tonumber(d), up + tonumber(u), count + 1
    end
    return down, up, count
end
local function expect(down, up)
    local d, u = sums()
    assert(d == down and u == up, string.format("expected %d/%d, got %d/%d", down, up, d, u))
end
local function tcp(up, down, extra)
    return "ipv4 2 tcp 6 30 src=192.0.2.10 dst=198.51.100.20 sport=50000 dport=443 " ..
        (up and "bytes=" .. up .. " " or "") ..
        "src=198.51.100.20 dst=192.0.2.10 sport=443 dport=50000 " ..
        (down and "bytes=" .. down .. " " or "") .. (extra or "") .. "\n"
end
if arg[3] == "scale" then
    local size = assert(tonumber(arg[4]))
    local peak = 0
    local function measure(label, operation)
        collectgarbage("collect")
        peak = collectgarbage("count")
        debug.sethook(function() peak = math.max(peak, collectgarbage("count")) end, "", 2000)
        local start = os.clock()
        operation()
        debug.sethook()
        print(string.format("dpi-scale %s rows=%d peak_lua_kib=%.1f cpu_s=%.3f", label, size, peak, os.clock() - start))
        assert(peak < 4096, "streaming Lua heap exceeded 4 MiB")
    end
    put("wanted", "192.0.2.10\n")
    put("dns", "")
    local function population(increment)
        local file = assert(io.open(state .. "/ct", "w"))
        for i = size, 1, -1 do
            assert(file:write(string.format("ipv4 2 tcp 6 30 src=192.0.2.10 dst=198.51.100.20 sport=%d dport=443 bytes=%d src=198.51.100.20 dst=192.0.2.10 sport=443 dport=%d bytes=%d\n",
                10000 + i, 100 + i + increment, 10000 + i, 200 + i + increment * 2)))
        end
        assert(file:close())
    end
    if size <= 16384 then
        population(0)
        measure("snapshot-baseline", function() dpi.snapshot(state, state .. "/wanted", state .. "/dns", state .. "/ct", "1") end)
        local baseline_bytes = #get("flows.now.tsv")
        print(string.format("dpi-scale snapshot_file_bytes=%d rows=%d", baseline_bytes, size))
        advance()
        population(10)
        measure("snapshot-delta", function() dpi.snapshot(state, state .. "/wanted", state .. "/dns", state .. "/ct", "1") end)
        expect(size * 20, size * 10)
        advance()
        measure("snapshot-unchanged", function() dpi.snapshot(state, state .. "/wanted", state .. "/dns", state .. "/ct", "1") end)
        expect(0, 0)
        local file = assert(io.open(state .. "/flows.now.tsv", "r"))
        local rows = 0
        for _ in file:lines() do rows = rows + 1 end
        assert(file:close()); assert(rows == size, "scale snapshot lost flows")
    else
        local file = assert(io.open(state .. "/services.tsv", "w"))
        local delta = assert(io.open(state .. "/services.delta.tsv", "w"))
        for i = 1, size do
            assert(file:write(string.format("192.0.2.10|down|ipv4|tcp|443|app-%06d|observed|1|0\n", i)))
            assert(delta:write(string.format("192.0.2.10|down|ipv4|tcp|443|app-%06d|observed\t2\t0\n", i)))
        end
        assert(file:close()); assert(delta:close())
        measure("fold", function() dpi.fold(state) end)
        put("services.tsv", get("services.tsv.tmp"))
        measure("aggregate", function() dpi.aggregate(state) end)
        local total, rows, apps = get("aggregate.meta.tmp"):match("^(%d+) (%d+) (%d+)")
        assert(tonumber(total) == size * 3 and tonumber(rows) == size and tonumber(apps) == size)
        for _, name in ipairs({"protocols.tsv", "classification.tsv", "aggregate.meta"}) do
            put(name, get(name .. ".tmp"))
        end
        put("services.delta.tsv", "192.0.2.10|down|ipv4|tcp|443|app-000001|observed\t7\t0\n" ..
            "192.0.2.10|down|ipv4|tcp|444|app-000001|observed\t11\t0\n")
        local real_open = io.open
        io.open = function(path, mode)
            assert(not (mode == "w" and path:find("/sort.aggregate.", 1, true)), "incremental sorted the full day")
            return real_open(path, mode)
        end
        measure("fold-small-delta", function() dpi.fold(state, "incremental") end)
        io.open = real_open
        total, rows, apps = get("aggregate.meta.tmp"):match("^(%d+) (%d+) (%d+)")
        assert(tonumber(total) == size * 3 + 18 and tonumber(rows) == size + 1 and tonumber(apps) == size)
        local incremental = {}
        for _, name in ipairs({"protocols.tsv", "classification.tsv", "aggregate.meta"}) do incremental[name] = get(name .. ".tmp") end
        measure("aggregate-oracle", function() dpi.aggregate(state, state .. "/services.tsv.tmp") end)
        for name, text in pairs(incremental) do assert(text == get(name .. ".tmp"), "scale oracle mismatch " .. name) end
    end
    return
end
-- An app's exact identity includes confidence before any byte values. New
-- ports add service rows, while repeated app/family/confidence keys merge.
local aggregate_files = {"protocols.tsv", "classification.tsv", "aggregate.meta"}
local function seed_aggregate(text)
    put("services.tsv", text)
    dpi.aggregate(state)
    for _, name in ipairs(aggregate_files) do put(name, get(name .. ".tmp")) end
end
local function compare_increment(text)
    put("services.delta.tsv", text)
    put("classification.tsv", "advisory-invalid\n")
    put("aggregate.meta", "advisory-invalid\n")
    dpi.fold(state, "incremental")
    local incremental = {}
    for _, name in ipairs(aggregate_files) do incremental[name] = get(name .. ".tmp") end
    dpi.aggregate(state, state .. "/services.tsv.tmp")
    for name, value in pairs(incremental) do assert(value == get(name .. ".tmp"), "incremental oracle mismatch " .. name) end
    put("services.tsv", get("services.tsv.tmp"))
    for _, name in ipairs(aggregate_files) do put(name, get(name .. ".tmp")) end
end
seed_aggregate("192.0.2.10|down|ipv4|tcp|443|same app|exact|9000000000|0\n" ..
    "192.0.2.10|down|ipv4|tcp|443|same app|observed|2|0\n" ..
    "192.0.2.10|up|-mixed|unknown|0|Other|unknown|0|17\n")
compare_increment("192.0.2.10|down|ipv4|tcp|443|same app|exact\t7\t0\n")
compare_increment("192.0.2.10|down|ipv4|tcp|444|same app|exact\t11\t0\n")
assert(get("aggregate.meta"):match("^9000000037 4 3 0"), "new port confused app and service counts")
compare_increment("192.0.2.10|down|ipv4|tcp|443|same app|inferred\t19\t0\n")
compare_increment("192.0.2.10|up|ipv6|tcp|443|same app|exact\t0\t23\n")
compare_increment("")
-- Daily service keys can contain spaces. Preserve untouched rows verbatim,
-- while duplicate service rows and changed rows still merge their counters.
seed_aggregate("192.0.2.10|up|ipv4|tcp|5223|Apple Push|inferred|0|9\n" ..
    "192.0.2.10|down|ipv4|tcp|80|HTTP|observed|5|0\n" ..
    "192.0.2.10|down|ipv4|tcp|80|HTTP|observed|7|0\n")
compare_increment("192.0.2.10|down|ipv4|tcp|80|HTTP|observed\t3\t0\n")
assert(get("services.tsv"):find("Apple Push|inferred|0|9\n", 1, true))
assert(get("services.tsv"):find("HTTP|observed|15|0\n", 1, true))
put("services.compacted", "ordered\n")
compare_increment("192.0.2.10|up|ipv4|tcp|5223|Apple Push|inferred\t0\t4\n")
local ordered_services = get("services.tsv")
local rows = {}
for line in ordered_services:gmatch("[^\n]+") do table.insert(rows, 1, line) end
put("services.tsv", table.concat(rows, "\n") .. "\n")
local ok, err = pcall(dpi.fold, state, "incremental")
assert(not ok and tostring(err):find("unsorted compacted service", 1, true), "unordered compacted service silently accepted")
put("services.tsv", ordered_services)
os.remove(state .. "/services.compacted")
local cache = get("protocols.tsv")
for _, bad in ipairs({"broken\n", cache .. cache, cache:match("([^\n]+)\n") .. "\n" .. cache,
    "192.0.2.10\tipv4\tHTTP\t0\t0\tobserved 7 8\n",
    "192.0.2.10\tipv4\tHTTP\tbad\t8\tobserved\n",
    "192.0.2.10\tipv4\tHTTP\t1\t2\t\n"}) do
    put("protocols.tsv", bad)
    local ok, err = pcall(dpi.fold, state, "incremental")
    assert(not ok and (tostring(err):find("cache", 1, true) or
        tostring(err):find("byte counter", 1, true)), "invalid application cache accepted")
    -- The CLI exits on a parse error. Repeated in-process probes release
    -- their aborted iterators before a Windows host rewrites the same files.
    collectgarbage("collect")
end
put("protocols.tsv", cache)
-- v0.12.0-v0.13.13 split the two Push labels into empty-confidence zero
-- service rows. Status can ignore only those known zero predecessors; fold
-- compacts them without dropping valid bytes. Nonzero or unrelated malformed
-- rows must still fail before publication.
local valid_service = "192.0.2.10|down|ipv4|tcp|80|HTTP|observed|100|0\n"
put("services.tsv", valid_service ..
    "192.0.2.10|up|ipv4|tcp|5223|Apple||0|0\n" ..
    "192.0.2.10|down|ipv4|tcp|5223|Apple||0|0\n" ..
    "192.0.2.10|up|ipv4|tcp|5228|Google||0|0\n" ..
    "192.0.2.10|down|ipv4|tcp|5228|Google||0|0\n")
put("services.delta.tsv", "")
dpi.aggregate(state)
assert(get("aggregate.meta.tmp"):match("^100 1 1 0"), "released zero rows entered the aggregate")
for _, name in ipairs(aggregate_files) do put(name, get(name .. ".tmp")) end
compare_increment("")
dpi.fold(state)
assert(get("services.tsv.tmp") == valid_service, "released zero compaction changed measured bytes")
for _, malformed in ipairs({
    "192.0.2.10|up|ipv4|tcp|5223|Apple||1|0\n",
    "192.0.2.10|down|ipv4|tcp|5228|Google||0|1\n",
    "192.0.2.10|down|ipv4|tcp|80|HTTP||0|0\n"
}) do
    put("services.tsv", valid_service .. malformed)
    assert(not pcall(dpi.fold, state), "malformed service row was silently discarded")
    assert(not pcall(dpi.aggregate, state), "malformed service row was accepted as valid")
end
put("services.tsv", valid_service)
put("wanted", "192.0.2.10\n203.0.113.220\n2001:db8:1::20\n")
put("dns", "")
os.remove(state .. "/flows.prev.tsv")
snapshot(tcp(100, 200)); expect(0, 0); advance()
snapshot(tcp(110, 220) .. tcp(130, 240)); expect(40, 30)
assert(select(2, get("flows.now.tsv"):gsub("\n", "")) == 1, "duplicate observations survived")
advance()
snapshot(tcp(150, 250) .. tcp(5, 7)); expect(7, 5); advance()
snapshot(tcp(nil, 17)); expect(10, 0)
assert(get("flows.now.tsv"):find("\t5\t17\t", 1, true), "missing upload erased last measured counter")
advance(); snapshot(tcp(15, 27)); expect(10, 10); advance()
snapshot(tcp(nil, nil)); expect(0, 0); advance()
snapshot(tcp(25, 37)); expect(10, 10)
os.remove(state .. "/flows.prev.tsv")
snapshot(tcp(nil, 200)); advance()
snapshot(tcp(10000, 220)); expect(20, 0); advance()
snapshot(tcp(10010, 230)); expect(10, 10)

-- Zones and GRE keys distinguish simultaneous kernel tuples.
local function gre(key, up, down, zone)
    return string.format("ipv4 2 gre 47 30 src=192.0.2.10 dst=198.51.100.20 srckey=0x%x dstkey=0x%x bytes=%d src=198.51.100.20 dst=192.0.2.10 srckey=0x%x dstkey=0x%x bytes=%d zone=%d\n",
        key, key + 1, up, key + 1, key, down, zone)
end
os.remove(state .. "/flows.prev.tsv")
snapshot(gre(1, 100, 200, 0) .. gre(3, 300, 400, 0) .. gre(1, 700, 800, 2)); advance()
snapshot(gre(1, 110, 220, 0) .. gre(3, 330, 440, 0) .. gre(1, 770, 880, 2)); expect(140, 110)
assert(select(2, get("flows.now.tsv"):gsub("\n", "")) == 3)
os.remove(state .. "/flows.prev.tsv")
snapshot(tcp(100, 200, "zone-orig=1") .. tcp(300, 400, "zone-reply=1")); advance()
snapshot(tcp(110, 220, "zone-orig=1") .. tcp(330, 440, "zone-reply=1")); expect(60, 40)

-- Only the real published space baseline is a baseline-only migration.
put("flows.prev.tsv", "192.0.2.10|up|ipv4|tcp|443|HTTPS/TLS|observed up|192.0.2.10|50000|198.51.100.20|443|tcp 9 0\n")
snapshot(tcp(100, 200)); expect(0, 0); advance()
snapshot(tcp(110, 220)); expect(20, 10)
local good = get("flows.prev.tsv")
for _, text in ipairs({"broken\n", good:gsub("\t100\t200", "\tbad\t200"), good:gsub("|tcp\t", "|tcp|unreleased\t")}) do
    put("flows.prev.tsv", text)
    local ok, err = pcall(snapshot, tcp(120, 230))
    assert(not ok and tostring(err):find("flow baseline", 1, true), "corrupt baseline migrated silently")
end
put("flows.prev.tsv", good)
local real_open = io.open
for _, code in ipairs({13, 5}) do
    io.open = function(path, mode)
        if path == state .. "/flows.prev.tsv" and mode == "r" then return nil, "injected open failure", code end
        return real_open(path, mode)
    end
    local ok, err = pcall(snapshot, tcp(120, 230))
    io.open = real_open
    assert(not ok and tostring(err):find("injected open failure", 1, true), "baseline open failure swallowed")
end
io.open = function(path, mode)
    if path == state .. "/flows.prev.tsv" and mode == "r" then
        return {read = function() return nil, "injected read failure" end, close = function() return true end}
    end
    return real_open(path, mode)
end
local ok, err = pcall(snapshot, tcp(120, 230))
io.open = real_open
assert(not ok and tostring(err):find("injected read failure", 1, true))

-- Explicit LAN prefixes exclude local DNS, other LANs and scoped IPv6,
-- while private upstream IPv4 and IPv6 WAN addresses remain measurable.
put("cidrs", "192.0.2.1 255.255.255.0\n203.0.113.201 24\n2001:db8:1::1/64\nfd00:1::1 64\n")
put("routers", "192.0.2.1\n198.51.100.253\n2001:0db8:2:0:0:0:0:1\n")
local function target(ip, family)
    local src = family == "ipv6" and "2001:db8:1::20" or "192.0.2.10"
    return string.format("%s 2 udp 17 30 src=%s dst=%s sport=53000 dport=53 bytes=10 src=%s dst=%s sport=53 dport=53000 bytes=20\n", family, src, ip, ip, src)
end
local text = tcp(120, 230)
for _, ip in ipairs({"192.0.2.1", "192.0.2.99", "10.44.0.99", "172.20.0.3", "255.255.255.255", "224.0.0.251", "239.255.255.250", "169.254.1.1", "127.0.0.1"}) do text = text .. target(ip, "ipv4") end
for _, ip in ipairs({"2001:db8:1::99", "2001:db8:2::1", "fd00:1::99", "fe80::1%eth0", "ff02::1", "::1"}) do text = text .. target(ip, "ipv6") end
text = text .. target("2001:db8:3::99", "ipv6") .. target("fd00:2::99", "ipv6")
os.remove(state .. "/flows.prev.tsv")
snapshot(text, state .. "/cidrs", state .. "/routers")
local scoped_flows = get("flows.now.tsv")
assert(select(2, scoped_flows:gsub("\n", "")) == 5, "local scope or private WAN exclusion wrong: " .. scoped_flows)
assert(scoped_flows:find("10.44.0.99", 1, true) and scoped_flows:find("172.20.0.3", 1, true) and
    scoped_flows:find("fd00:2::99", 1, true), "private upstream WAN flows were discarded")
put("cidrs", "192.0.2.1 255.0.255.0\n")
ok, err = pcall(snapshot, text, state .. "/cidrs", state .. "/routers")
assert(not ok and tostring(err):find("IPv4 subnet mask", 1, true))
put("cidrs", "192.0.2.1 25\n2001:db8:1::1 65\n")
snapshot(target("192.0.2.127", "ipv4") .. target("192.0.2.128", "ipv4") ..
    target("2001:db8:1:0:7fff::1", "ipv6") .. target("2001:db8:1:0:8000::1", "ipv6"), state .. "/cidrs", state .. "/routers")
assert(select(2, get("flows.now.tsv"):gsub("\n", "")) == 2, "non-byte prefix scope mismatch")
print("dpi-lua-tests PASSED")

-- One bounded IPv4 ICMP round. No daemon, tc writes, or conntrack access.
-- Lua 5.1; nixio is already supplied by Lua LuCI. The shell caller falls back
-- only on exit 2 (backend unavailable before any probe has been sent).
local M = {}
local floor, min, max = math.floor, math.min, math.max
local function u16(s, p)
    local a, b = s:byte(p, p + 1)
    return a and b and a * 256 + b or nil
end
local function word(n)
    return string.char(floor(n / 256) % 256, n % 256)
end
local function checksum(s)
    local sum = 0
    for p = 1, #s, 2 do sum = sum + s:byte(p) * 256 + (s:byte(p + 1) or 0) end
    while sum > 65535 do sum = sum % 65536 + floor(sum / 65536) end
    return 65535 - sum
end
local function ipv4(s)
    if type(s) ~= "string" then return nil end
    local a, b, c, d = s:match("^(%d+)%.(%d+)%.(%d+)%.(%d+)$")
    if not a then return nil end
    local out = {}
    for i, v in ipairs({a, b, c, d}) do
        v = tonumber(v)
        if not v or v > 255 then return nil end
        out[i] = tostring(v)
    end
    return table.concat(out, ".")
end
local function request(id, seq, nonce)
    local body = string.char(8, 0, 0, 0) .. word(id) .. word(seq) .. nonce
    return body:sub(1, 2) .. word(checksum(body)) .. body:sub(5)
end

-- Linux AF_INET raw sockets include the IPv4 header. Validate the complete
-- echo reply, including options length, fragmentation, checksum and payload.
local function reply_sequence(packet, host, id, nonce)
    if type(packet) ~= "string" or #packet < 36 then return nil end
    local ver = packet:byte(1)
    local hlen = (ver % 16) * 4
    if floor(ver / 16) ~= 4 or hlen < 20 or #packet ~= hlen + 16
        or u16(packet, 3) ~= #packet or packet:byte(10) ~= 1 then return nil end
    local fragment = u16(packet, 7)
    if fragment % 16384 ~= 0 or fragment >= 32768 then return nil end
    if checksum(packet:sub(1, hlen)) ~= 0 then return nil end
    local source = table.concat({packet:byte(13, 16)}, ".")
    if source ~= host then return nil end
    local body = packet:sub(hlen + 1)
    if body:byte(1) ~= 0 or body:byte(2) ~= 0 or checksum(body) ~= 0
        or u16(body, 5) ~= id or body:sub(9) ~= nonce then return nil end
    return u16(body, 7)
end

-- Backend operations are injectable so protocol and timeout behavior can be
-- tested without root privileges, a real socket, or a running upstream network network.
function M.sample(text, timeout, backend)
    local targets = {}
    for target in tostring(text or ""):gmatch("%S+") do
        local address = ipv4(target)
        if address then targets[#targets + 1] = {label = target, address = address} end
        if #targets >= 64 then break end
    end
    if #targets == 0 then return "0 1 0 0 -", 0 end
    timeout = tonumber(timeout) or 1
    timeout = min(5, max(1, floor(timeout))) * 1000
    if not backend then return nil, 2, "unavailable" end
    local socket, sent = nil, false
    local ok, result = pcall(function()
        socket = assert(backend.open(), "socket")
        local nonce = assert(backend.nonce(), "nonce")
        assert(type(nonce) == "string" and #nonce == 8, "nonce-length")
        local id = assert(backend.id(), "id") % 65536
        local start_wall, start_mono = backend.now()
        assert(type(start_wall) == "number" and type(start_mono) == "number", "clock")
        local deadline = start_mono + timeout
        local last_mono, last_wall = start_mono, start_wall
        local function now()
            local wall, mono = backend.now()
            assert(type(wall) == "number" and type(mono) == "number", "clock")
            -- Uptime has 10ms resolution on these devices. Compare both clocks
            -- so an NTP step cannot become congestion or extend the deadline.
            -- Keep high-resolution RTT; using quantized uptime for RTT would
            -- add almost 10ms of noise. Reject drift above its 10ms quantum
            -- plus 2ms read slack (below the default 15ms congestion threshold).
            assert(mono >= last_mono and wall >= last_wall
                and math.abs((wall - start_wall) - (mono - start_mono)) <= 12,
                "clock-jump")
            last_mono, last_wall = mono, wall
            return wall, mono
        end
        local pending = 0
        for seq, target in ipairs(targets) do
            local packet = request(id, seq, nonce)
            target.sent_wall = now()
            sent = true
            if backend.send(socket, packet, target.address) == #packet then
                target.pending = true
                pending = pending + 1
            end
        end
        local packets, polls, interrupts = 0, 0, 0
        while pending > 0 do
            local _, mono = now()
            if mono >= deadline then break end
            polls = polls + 1
            assert(polls <= 512, "poll-limit")
            local ready, reason = backend.poll(socket, max(1, math.ceil(deadline - mono)))
            -- nixio.poll returns boolean false (without an error) when the
            -- timeout expires. A fixture may model the same condition as zero,
            -- so both zero and false are normal timeout results. Missing
            -- results and explicit errors are never measurements.
            if ready == false and reason == nil then
                ready = 0
            end
            if not ready then
                interrupts = interrupts + 1
                assert(reason == "interrupted" and interrupts <= 8, "poll")
            elseif ready == 0 then
                -- poll may round a sub-millisecond timeout down internally.
                -- The monotonic deadline is authoritative.
            else
                while pending > 0 do
                    local packet, host, err = backend.recv(socket)
                    if not packet then
                        assert(not err or err == "again" or err == "interrupted", "recv")
                        break
                    end
                    packets = packets + 1
                    assert(packets <= 512, "packet-limit")
                    local wall, at = now()
                    if at >= deadline then break end
                    local seq = reply_sequence(packet, host, id, nonce)
                    local target = seq and targets[seq]
                    if target and target.pending and host == target.address then
                        local elapsed = wall - target.sent_wall
                        assert(elapsed >= 0 and elapsed <= timeout + 12, "rtt")
                        target.rtt = elapsed
                        target.pending = false
                        pending = pending - 1
                    end
                end
            end
        end
        local count, sum, peak, details = 0, 0, 0, {}
        for _, target in ipairs(targets) do
            if target.rtt then
                count, sum, peak = count + 1, sum + target.rtt, max(peak, target.rtt)
                details[#details + 1] = target.label .. ":0:" .. string.format("%.3f", target.rtt)
            else
                details[#details + 1] = target.label .. ":1:-"
            end
        end
        return string.format("%d %d %d %d %s", count, #targets,
            count > 0 and floor(sum / count + 0.5) or 0, floor(peak), table.concat(details, ","))
    end)
    if socket then pcall(backend.close, socket) end
    if not ok then return nil, sent and 3 or 2, tostring(result) end
    return result, 0
end

function M.nixio_backend()
    local ok, n = pcall(require, "nixio")
    if not ok or type(n.socket) ~= "function" or type(n.poll) ~= "function"
        or type(n.gettimeofday) ~= "function" or type(n.getpid) ~= "function"
        or type(n.poll_flags) ~= "function" or type(n.const) ~= "table"
        or not n.const.EINTR or not n.const.EAGAIN then return nil end
    local flags = n.poll_flags("in")
    return {
        open = function()
            local s = n.socket("inet", "raw", "icmp")
            if not s then return nil end
            local configured, nonblocking = pcall(s.setblocking, s, false)
            if not configured or not nonblocking then pcall(s.close, s); return nil end
            return s
        end,
        close = function(s) s:close() end,
        id = n.getpid,
        nonce = function()
            local f = io.open("/dev/urandom", "rb")
            if not f then return nil end
            local bytes = f:read(8); f:close()
            return bytes
        end,
        now = function()
            local f = assert(io.open("/proc/uptime", "r"), "uptime")
            local line = f:read("*l"); f:close()
            local mono = tonumber(line and line:match("^([%d.]+)"))
            local sec, usec = n.gettimeofday()
            if not mono or not sec or not usec then return nil end
            return sec * 1000 + usec / 1000, mono * 1000
        end,
        send = function(s, packet, host) return s:sendto(packet, host, 0) end,
        poll = function(s, ms)
            local result, err = n.poll({{fd = s, events = flags}}, ms)
            if not result and err == n.const.EINTR then return nil, "interrupted" end
            if not result and (err ~= nil or result == nil) then return nil, "error" end
            return result
        end,
        recv = function(s)
            local packet, host = s:recvfrom(128)
            if packet then return packet, host end
            if host == n.const.EAGAIN then return nil, nil, "again" end
            if host == n.const.EINTR then return nil, nil, "interrupted" end
            return nil, nil, "error"
        end
    }
end

function M.main(args)
    if args[1] ~= "sample" then return 2 end
    local ok, backend = pcall(M.nixio_backend)
    local line, code, reason = M.sample(args[2], args[3], ok and backend or nil)
    if line then io.write(line, "\n") end
    if code == 3 or (code ~= 0 and os.getenv("DEVMON_FAST_BACKEND") == "lua") then
        -- Only stable internal codes cross the process boundary. Never export
        -- Lua paths, arbitrary exception text or socket payloads.
        local known = {unavailable=true, socket=true, nonce=true,
            ["nonce-length"]=true, id=true, clock=true, ["clock-jump"]=true,
            ["poll-limit"]=true, poll=true, recv=true, ["packet-limit"]=true,
            rtt=true, uptime=true}
        reason = tostring(reason or ""):match("([a-z][a-z-]*)$")
        io.stderr:write("devmon-rtt-error:", known[reason] and reason or "internal", "\n")
    end
    return code
end

if arg and arg[0] and arg[0]:gsub("\\", "/"):match("/fast_rtt%.lua$") then
    os.exit(M.main(arg))
end
return M

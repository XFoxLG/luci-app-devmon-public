local probe = dofile(assert(arg[1], "module path"))
local checks = 0
local function eq(actual, expected, why)
    checks = checks + 1
    assert(actual == expected, why .. ": expected " .. tostring(expected) .. ", got " .. tostring(actual))
end
local function hex(s) return (s:gsub("..", function(v) return string.char(tonumber(v, 16)) end)) end
-- Fixed IPv4 headers (total length 36, UDP-independent ICMP protocol). Header
-- checksums were generated independently with Python struct/socket.
local headers = {
    ["203.0.113.250"] = hex("4500002400010000400113a8cb0071fac6336402"),
    ["192.0.2.2"] = hex("450000240001000040018ea0c0000202c6336402"),
    ["192.0.2.3"] = hex("450000240001000040018e9fc0000203c6336402")
}
local options_header = hex("4600002800010000400110a2cb0071fac633640201010101")
local function echo(packet, host, options)
    -- RFC1624 incremental checksum adjustment: echo type 8 -> type 0.
    local a, b = packet:byte(3, 4)
    local c = a * 256 + b + 2048
    if c > 65535 then c = c - 65535 end
    return (options and options_header or headers[host])
        .. string.char(0, 0, math.floor(c / 256), c % 256) .. packet:sub(5)
end
local function fake(events, options)
    options = options or {}
    local state = {now = 0, wall_offset = 0, requests = {}, sent = 0, closed = 0}
    local io = {
        open = function() return not options.no_socket and {} or nil end,
        close = function() state.closed = state.closed + 1 end,
        nonce = function() return "12345678" end,
        id = function() return 0x1234 end,
        now = function() return state.now + state.wall_offset, state.now end,
        send = function(_, packet, host)
            state.requests[host] = packet
            state.sent = state.sent + 1
            if options.send_fails then return nil end
            return #packet
        end,
        poll = function(_, ms)
            if options.poll_error then return nil, "broken" end
            if options.poll_false_error then return false, "broken" end
            if options.poll_missing_result then return nil, nil end
            if events[1] and events[1].at <= state.now + ms then
                state.now = math.max(state.now, events[1].at)
                return 1
            end
            state.now = state.now + ms
            if options.poll_false_timeout then return false, nil end
            return 0
        end,
        recv = function()
            if not events[1] or events[1].at > state.now then return nil, nil, "again" end
            local e = table.remove(events, 1)
            if e.jump then state.wall_offset = e.jump end
            local packet = echo(assert(state.requests[e.host]), e.host, e.options)
            if e.mutate then packet = e.mutate(packet) end
            return packet, e.source or e.host
        end
    }
    return io, state
end

local io, state = fake({{at=11.6,host="203.0.113.250"},{at=24.4,host="192.0.2.3"}})
local line, rc = probe.sample("203.0.113.250 192.0.2.2 192.0.2.3", 1, io)
eq(rc,0,"mixed round status")
eq(line,"2 3 18 24 203.0.113.250:0:11.600,192.0.2.2:1:-,192.0.2.3:0:24.400","same output contract")
eq(state.now >= 1000 and state.now < 1001,true,"one global timeout with millisecond poll rounding")
eq(state.closed,1,"socket closed on timeout")

io,state=fake({{at=10,host="203.0.113.250",options=true}})
line,rc=probe.sample("bad 999.1.1.1 203.0.113.250",1,io)
eq(line,"1 1 10 10 203.0.113.250:0:10.000","IPv4 options and invalid target filtering")
eq(state.sent,1,"only valid target sent")
eq(state.now,10,"complete round returns without waiting for timeout")

io,state=fake({})
line,rc=probe.sample("bad 192.0.2.254;reboot",1,io)
eq(line,"0 1 0 0 -","empty valid target set")
eq(state.sent,0,"invalid targets never sent")

-- Each unrelated response is followed by a valid one; none may finish early.
local mutations = {
    function(p) return p:sub(1,30) end,
    function(p) return p:sub(1,35).."X" end, -- payload checksum mismatch
    function(p) return string.char(0x44)..p:sub(2) end,
    function(p) return p:sub(1,6)..string.char(0x20,0)..p:sub(9) end, -- fragments
    function(p) return p:sub(1,9)..string.char(17)..p:sub(11) end,
    function(p) return p:sub(1,2)..string.char(0,60)..p:sub(5) end,
    function(p) return p:sub(1,10)..string.char(0,0)..p:sub(13) end,
    function(p) return p:sub(1,20)..string.char(8)..p:sub(22) end,
    function(p) return p:sub(1,24)..string.char(0,0)..p:sub(27) end
}
for i, mutate in ipairs(mutations) do
    io,state=fake({{at=5,host="203.0.113.250",mutate=mutate},{at=30,host="203.0.113.250"}})
    line,rc=probe.sample("203.0.113.250",1,io)
    eq(line,"1 1 30 30 203.0.113.250:0:30.000","malformed/unrelated packet "..i)
end
io,state=fake({{at=5,host="203.0.113.250",source="203.0.113.249"},{at=25,host="203.0.113.250"}})
line,rc=probe.sample("203.0.113.250",1,io)
eq(line,"1 1 25 25 203.0.113.250:0:25.000","sender address must match header and target")

io,state=fake({{at=10,host="203.0.113.250"},{at=20,host="203.0.113.250"},{at=50,host="192.0.2.2"}})
line,rc=probe.sample("203.0.113.250 192.0.2.2",1,io)
eq(line,"2 2 30 50 203.0.113.250:0:10.000,192.0.2.2:0:50.000","duplicate replies are not counted twice")
io,state=fake({{at=1000,host="203.0.113.250"}})
line,rc=probe.sample("203.0.113.250",1,io)
eq(line,"0 1 0 0 203.0.113.250:1:-","deadline reply cannot become current success")

io,state=fake({}, {no_socket=true})
line,rc=probe.sample("203.0.113.250",1,io)
eq(rc,2,"unavailable permits ash fallback")
eq(line,nil,"unavailable prints no result")
eq(state.sent,0,"unavailable sent nothing")
io,state=fake({}, {poll_error=true})
line,rc=probe.sample("203.0.113.250",1,io)
eq(rc,3,"post-send failure must not be retried as another round")
eq(state.closed,1,"socket closed on poll failure")
for _, option in ipairs({"poll_false_error", "poll_missing_result"}) do
    io,state=fake({}, {[option]=true})
    line,rc=probe.sample("203.0.113.250",1,io)
    eq(rc,3,option.." cannot become a successful timeout")
    eq(line,nil,option.." publishes no measurement")
    eq(state.closed,1,option.." closes the socket")
end
io,state=fake({{at=11.6,host="203.0.113.250"}}, {poll_false_timeout=true})
line,rc=probe.sample("203.0.113.250 192.0.2.2",1,io)
eq(rc,0,"nixio false,nil poll timeout is a normal no-packet wait")
eq(line,"1 2 12 11 203.0.113.250:0:11.600,192.0.2.2:1:-",
    "false,nil timeout preserves a received reply and the global deadline")
eq(state.closed,1,"false,nil timeout closes the socket at the deadline")
for _, jump in ipairs({-100,20,50,5000}) do
    io,state=fake({{at=10,host="203.0.113.250",jump=jump}})
    line,rc=probe.sample("203.0.113.250",1,io)
    eq(rc,3,"clock jump invalidates measurement")
    eq(line,nil,"clock jump prints no misleading RTT")
    eq(state.closed,1,"clock jump closes socket")
end
io,state=fake({}, {send_fails=true})
line,rc=probe.sample("203.0.113.250",1,io)
eq(line,"0 1 0 0 203.0.113.250:1:-","send failure is measured loss")

local flood={}
for i=1,513 do flood[i]={at=1,host="203.0.113.250",source="203.0.113.249"} end
io,state=fake(flood)
line,rc=probe.sample("203.0.113.250",1,io)
eq(rc,3,"unrelated ICMP flood is bounded")
eq(state.closed,1,"flood closes socket")
io,state=fake({})
line,rc=probe.sample(string.rep("203.0.113.250 ",65),1,io)
eq(rc,0,"target cap is shared by both backends")
eq(state.sent,64,"Lua never sends more than 64 requests")
local saved_nixio = package.loaded.nixio
local poll_result, poll_errno = false, nil
package.loaded.nixio = {
    socket=function() end, gettimeofday=function() end, getpid=function() end,
    poll_flags=function() return 1 end, const={EINTR=4,EAGAIN=11},
    poll=function() return poll_result,poll_errno end
}
local adapter = assert(probe.nixio_backend())
local ready, reason = adapter.poll({},1)
eq(ready,false,"nixio adapter preserves no-error timeout")
eq(reason,nil,"normal timeout has no error reason")
for _, count in ipairs({0,1}) do
    poll_result,poll_errno=count,{}
    ready,reason=adapter.poll({},1)
    eq(ready,count,"nixio adapter preserves descriptor count")
    eq(reason,nil,"successful fds table is not an error")
end
for _, result in ipairs({false, "nil"}) do
    poll_result,poll_errno=result,12
    if result == "nil" then poll_result=nil end
    ready,reason=adapter.poll({},1)
    eq(ready,nil,"nixio adapter propagates error result")
    eq(reason,"error","nixio adapter retains a bounded real poll error")
end
poll_result,poll_errno=nil,4
ready,reason=adapter.poll({},1)
eq(reason,"interrupted","nixio EINTR still retries")
package.loaded.nixio=saved_nixio
local native_io, native_backend = _G.io, probe.nixio_backend
local output, errors = {}, {}
_G.io = {write=function(...) output[#output+1]=table.concat({...}) end,
    stderr={write=function(_,...) errors[#errors+1]=table.concat({...}) end}}
probe.nixio_backend = function() return fake({}, {poll_error=true}) end
eq(probe.main({"sample","203.0.113.250","1"}),3,"CLI propagates post-send error")
eq(table.concat(output),"","failure cannot become a valid sample")
eq(table.concat(errors),"devmon-rtt-error:poll\n","bounded stable reason survives CLI")
errors={}
probe.nixio_backend = function()
    local backend=fake({});backend.poll=function() error("private value must never escape") end
    return backend
end
eq(probe.main({"sample","203.0.113.250","1"}),3,"unexpected failure still closes round")
eq(table.concat(errors),"devmon-rtt-error:internal\n","arbitrary errors stay private")
_G.io, probe.nixio_backend = native_io, native_backend
print("fast RTT Lua tests PASSED ("..checks.." checks)")

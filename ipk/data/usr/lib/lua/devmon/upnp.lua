-- devmon UPnP/NAT-PMP redirection parsing (pure Lua 5.1, BusyBox-friendly).
--
-- The page shows the live port mappings that games, voice apps and P2P
-- clients asked miniupnpd to open, because those mappings are what make NAT
-- side ("联机") work without manual port forwards. The supported daemon
-- generations must render in the same table:
--
--   * classic miniupnpd on fw3/iptables (OpenWrt-compatible): the live redirections are
--     DNAT rules in the nat chain MINIUPNPD, e.g.
--       -A MINIUPNPD -p udp -m udp --dport 45000 -j DNAT --to-destination 192.0.2.81:45000
--     read with `iptables -w -t nat -S MINIUPNPD`.
--
--   * miniupnpd-nftables on fw4: rules live in the chain
--     named by upnp_nat_chain (stock: upnp_prerouting) of the table named by
--     upnp_table_name (stock: fw4, family inet), e.g.
--       iif "wan" @nh,72,8 0x11 th dport 32588 dnat ip to 192.0.2.82:32588
--     read with `nft -a list chain inet fw4 upnp_prerouting`.
--
-- The daemon's lease file (upnpd.config.upnp_lease_file) carries a human
-- description per active mapping:
--       PROTO:ext_port:int_addr:int_port:timestamp:description
--
-- Everything here is a pure function over text, so the parsing is unit-tested
-- without a router; the controller only does the reads and the JSON envelope.

local M = {}

local MAX_ROWS = 200

-- The daemon caps its lease file itself; this is a second bound so a tampered
-- or runaway file cannot make the page build an unbounded table.
local MAX_LEASE_BYTES = 65536

local function new_rows(max)
    max = tonumber(max) or MAX_ROWS
    if max < 1 then max = 1 end
    return { rows = {}, max = max, total = 0 }
end

local function add_row(acc, row)
    acc.total = acc.total + 1
    if #acc.rows < acc.max then
        acc.rows[#acc.rows + 1] = row
    end
end

-- parse_iptables -S output of the MINIUPNPD nat chain.
function M.parse_iptables(text, max)
    local acc = new_rows(max)
    for line in tostring(text or ""):gmatch("[^\r\n]+") do
        -- Only real append rules; skip "-N MINIUPNPD", "-P ..." and anything
        -- that is not a DNAT to a specific host:port.
        if line:find("^%-A MINIUPNPD ") and line:find("DNAT", 1, true) then
            local proto = line:match("%-p (%a+)")
            local ext_port = tonumber(line:match("%-%-dport (%d+)"))
            local int_addr, int_port = line:match("%-%-to%-destination ([%d%.]+):(%d+)")
            if proto and ext_port and int_addr and int_port then
                add_row(acc, {
                    proto = proto:lower(),
                    ext_port = ext_port,
                    int_addr = int_addr,
                    int_port = tonumber(int_port),
                    descr = "",
                })
            end
        end
    end
    return acc.rows, acc.total > #acc.rows
end

-- parse an `nft list chain` listing of the upnp prerouting chain. The protocol
-- is matched in three shapes because the daemon's expression changed across
-- versions: the raw payload byte match (@nh,72,8 0x11), an explicit l4proto
-- matcher, or the old `udp dport N` shorthand.
function M.parse_nft(text, max)
    local acc = new_rows(max)
    for line in tostring(text or ""):gmatch("[^\r\n]+") do
        local ext_port = tonumber(line:match("th dport (%d+)"))
            or tonumber(line:match("tcp dport (%d+)"))
            or tonumber(line:match("udp dport (%d+)"))
        -- Note: `local a, b = m1() or m2()` would collapse the match pair to
        -- its first value (Lua adjusts multiple returns through `or`), so the
        -- two shapes are tried as separate statements.
        local int_addr, int_port = line:match("dnat ip to ([%d%.]+):(%d+)")
        if not int_addr then
            int_addr, int_port = line:match("dnat to ([%d%.]+):(%d+)")
        end
        if ext_port and int_addr and int_port then
            local proto = line:match("@nh,72,8 0x(%x%x)")
            if proto == "06" then
                proto = "tcp"
            elseif proto == "11" then
                proto = "udp"
            else
                proto = line:match("l4proto (%a+)")
                if not proto then
                    -- "tcp/udp dport N" shorthand, but never "th dport N":
                    -- "th" also matches a bare %a+ and would become a bogus
                    -- protocol name.
                    if line:match("tcp dport %d+") then
                        proto = "tcp"
                    elseif line:match("udp dport %d+") then
                        proto = "udp"
                    end
                end
            end
            if proto then
                add_row(acc, {
                    proto = proto:lower(),
                    ext_port = ext_port,
                    int_addr = int_addr,
                    int_port = tonumber(int_port),
                    descr = "",
                })
            end
        end
    end
    return acc.rows, acc.total > #acc.rows
end

-- lease_descriptions <text> -> { ["PROTO:ext:intaddr:intport"] = description }
-- Keys are normalised uppercase so they join against both rule parsers.
function M.lease_descriptions(text)
    local map = {}
    local bytes = 0
    for line in tostring(text or ""):gmatch("[^\r\n]+") do
        bytes = bytes + #line + 1
        if bytes > MAX_LEASE_BYTES then break end
        local proto, ext, addr, port, _ts, desc =
            line:match("^(%u+):(%d+):([%d%.]+):(%d+):(%d*):(.*)$")
        if not proto then
            -- Older/leaner lines stop after the internal port; keep the
            -- mapping visible with an empty description rather than dropping it.
            proto, ext, addr, port = line:match("^(%u+):(%d+):([%d%.]+):(%d+):?.*$")
            desc = ""
        end
        if proto and ext and addr and port then
            map[string.format("%s:%s:%s:%s", proto:upper(), ext, addr, port)] = desc or ""
        end
    end
    return map
end

-- attach_descriptions mutates the row list in place and returns it, so the
-- controller can chain: parse -> attach -> serialise.
function M.attach_descriptions(rows, leases)
    for _, row in ipairs(rows or {}) do
        local key = string.format("%s:%d:%s:%d",
            tostring(row.proto):upper(), row.ext_port, row.int_addr, row.int_port)
        row.descr = (leases and leases[key]) or ""
    end
    return rows
end

-- conf_flag <conf_text> <key> -> true / false / nil
--
-- The daemon's runtime switches live in a generated conf file, not in UCI:
-- the init scripts apply their own defaults (both generations default
-- NAT-PMP to 1) and never write the option back, and the key itself differs
-- across generations (classic miniupnpd writes `enable_natpmp=yes`, while
-- miniupnpd-nftables 2.3 writes `enable_pcp_pmp=yes` for the same feature).
-- Reading the file is the only way to tell that the switch is on when the
-- UCI option is absent. Pure function, so every boundary case is unit-tested
-- without a router.
function M.conf_flag(text, key)
    if type(text) ~= "string" or type(key) ~= "string" or key == "" then
        return nil
    end
    -- Line-anchored: the generated conf is one "key=value" per line, so this
    -- cannot match a longer key (enable_natpmp6=) or a different line's
    -- suffix (x_enable_natpmp=).
    local value = text:match("\n" .. key .. "=([%w]+)")
    if not value then
        value = text:match("^" .. key .. "=([%w]+)")
    end
    if not value then return nil end
    value = value:lower()
    return value == "yes" or value == "1" or value == "true"
end

return M

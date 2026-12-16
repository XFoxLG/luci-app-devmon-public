-- Unit tests for devmon/upnp.lua. Pure Lua 5.1, no external framework.
-- Run: lua5.1 tests/upnp-lua-tests.lua
--
-- The fixtures mirror the two fixture daemon variants
-- (classic miniupnpd on the OpenWrt-compatible/fw3 box, miniupnpd-nftables on the
-- ARM target/fw4 box), including the shapes that must be ignored:
--   * the MINIUPNPD-POSTROUTING chain (same prefix, different chain),
--   * nft chain/table scaffolding lines,
--   * an nft rule whose protocol byte is absent ("th dport" must not become
--     a bogus protocol named "th").

local script_dir = arg[0]:match("^(.*)[/\\][^/\\]*$") or "."
local upnp = dofile(script_dir .. "/../ipk/data/usr/lib/lua/devmon/upnp.lua")

local checks_run = 0
local failures = {}

local function check(condition, label)
    checks_run = checks_run + 1
    if not condition then
        failures[#failures + 1] = label
    end
end

local function check_equal(actual, expected, label)
    checks_run = checks_run + 1
    if actual ~= expected then
        failures[#failures + 1] = string.format("%s (got %s, want %s)",
            label, tostring(actual), tostring(expected))
    end
end

-- ------------------------------------------------------------- fixtures ---

local IPTABLES_S = [[
-N MINIUPNPD
-N MINIUPNPD-POSTROUTING
-A MINIUPNPD -p udp -m udp --dport 8641 -j DNAT --to-destination 192.0.2.81:8641
-A MINIUPNPD -p tcp -m tcp --dport 25565 -j DNAT --to-destination 192.0.2.22:25565
-A MINIUPNPD-POSTROUTING -p udp -m udp --dport 1 -j MASQUERADE
]]

local NFT_CHAIN = [[
table inet fw4 {
	chain upnp_prerouting {
		iif "wan" @nh,72,8 0x11 th dport 32588 dnat ip to 203.0.113.29:32588
		iif "wan" @nh,72,8 0x06 th dport 25565 dnat ip to 203.0.113.22:25565
		iif "wan" meta l4proto udp udp dport 53333 dnat ip to 203.0.113.30:53333
		iif "wan" th dport 40000 dnat ip to 203.0.113.31:40000
	}
}
]]

local LEASES = [[
UDP:8641:192.0.2.81:8641:0:syntheticservice-1
TCP:25565:192.0.2.22:25565:0:syntheticgame-service
UDP:53333:203.0.113.30:53333:1792878932:syntheticvoice-service
GARBAGE LINE
UDP:9000:192.0.2.9:9000
]]

-- ------------------------------------------------------- iptables parser ---

local rows = upnp.parse_iptables(IPTABLES_S)
check_equal(#rows, 2, "iptables: only real MINIUPNPD DNAT appends survive")
check_equal(rows[1].proto, "udp", "iptables: first mapping protocol")
check_equal(rows[1].ext_port, 8641, "iptables: first mapping external port")
check_equal(rows[1].int_addr, "192.0.2.81", "iptables: first mapping internal address")
check_equal(rows[1].int_port, 8641, "iptables: first mapping internal port")
check_equal(rows[2].proto, "tcp", "iptables: second mapping protocol")
check_equal(rows[2].int_port, 25565, "iptables: second mapping internal port")

local empty_rows, empty_trunc = upnp.parse_iptables("")
check_equal(#empty_rows, 0, "iptables: empty input yields no rows")
check_equal(empty_trunc, false, "iptables: empty input is not truncated")

-- ------------------------------------------------------------ nft parser ---

rows = upnp.parse_nft(NFT_CHAIN)
check_equal(#rows, 3, "nft: scaffolding and proto-less rules are dropped")
check_equal(rows[1].proto, "udp", "nft: 0x11 means udp")
check_equal(rows[1].ext_port, 32588, "nft: th dport is the external port")
check_equal(rows[2].proto, "tcp", "nft: 0x06 means tcp")
check_equal(rows[3].proto, "udp", "nft: l4proto fallback")
check_equal(rows[3].int_addr, "203.0.113.30", "nft: dnat destination host")

empty_rows = upnp.parse_nft("chain empty { }")
check_equal(#empty_rows, 0, "nft: no mappings in an empty chain")

-- ---------------------------------------------------------- lease joins ---

local leases = upnp.lease_descriptions(LEASES)
check_equal(leases["UDP:8641:192.0.2.81:8641"], "syntheticservice-1",
    "lease: description joined by proto/ext/intaddr/intport")
check_equal(leases["TCP:25565:192.0.2.22:25565"], "syntheticgame-service",
    "lease: parens and spaces survive")
check_equal(leases["UDP:9000:192.0.2.9:9000"], "",
    "lease: description-less line keeps the mapping with an empty description")
check_equal(leases["UDP:8641:192.0.2.22:8641"], nil,
    "lease: a different internal address is a different key")

upnp.attach_descriptions(rows, leases)
check_equal(rows[1].descr, "", "attach: nft row without a lease stays unlabelled")

local ipt_rows = upnp.parse_iptables(IPTABLES_S)
upnp.attach_descriptions(ipt_rows, leases)
check_equal(ipt_rows[1].descr, "syntheticservice-1", "attach: iptables row gets its lease")
check_equal(ipt_rows[2].descr, "syntheticgame-service",
    "attach: uppercase TCP key still joins lowercase rule protocols")

-- ------------------------------------------------------------- caps -------

local many = {}
for i = 1, 6 do
    many[#many + 1] = string.format(
        "-A MINIUPNPD -p udp -m udp --dport %d -j DNAT --to-destination 198.51.100.%d:%d",
        30000 + i, i, 30000 + i)
end
local capped, truncated = upnp.parse_iptables(table.concat(many, "\n"), 3)
check_equal(#capped, 3, "cap: row list is bounded")
check_equal(truncated, true, "cap: over-limit input reports truncation")

local exact, exact_trunc = upnp.parse_iptables(table.concat(many, "\n"), 6)
check_equal(#exact, 6, "cap: an exact fit keeps every row")
check_equal(exact_trunc, false, "cap: an exact fit is not truncated")

-- -------------------------------------------------- runtime conf switches ---
-- The generated conf is the only place the NAT-PMP/PCP switch is visible when
-- the UCI option is absent (both init scripts default it to 1 and never write
-- it back), and the key differs per daemon generation. Fixtures mirror the two
-- fixture runtimes:

local CONF_FW3 = [[
ext_ifname=eth1
listening_ip=br-lan
enable_natpmp=yes
enable_upnp=yes
secure_mode=no
]]

local CONF_FW4 = [[
ext_ifname=wan
enable_pcp_pmp=yes
enable_upnp=yes
]]

check_equal(upnp.conf_flag(CONF_FW3, "enable_natpmp"), true, "conf: fw3 enable_natpmp=yes")
check_equal(upnp.conf_flag(CONF_FW3, "enable_pcp_pmp"), nil, "conf: fw3 has no pcp key")
check_equal(upnp.conf_flag(CONF_FW4, "enable_pcp_pmp"), true, "conf: fw4 enable_pcp_pmp=yes")
check_equal(upnp.conf_flag(CONF_FW4, "enable_natpmp"), nil, "conf: fw4 has no natpmp key")
check_equal(upnp.conf_flag(CONF_FW4, "enable_upnp"), true, "conf: upnp switch reads on")
check_equal(upnp.conf_flag("enable_natpmp=no\n", "enable_natpmp"), false,
    "conf: an explicit no wins")
check_equal(upnp.conf_flag("x_enable_natpmp=yes\n", "enable_natpmp"), nil,
    "conf: a longer key ending in ours does not match")
check_equal(upnp.conf_flag("enable_natpmp6=yes\n", "enable_natpmp"), nil,
    "conf: a key with our name as prefix does not match")
check_equal(upnp.conf_flag("enable_pcp_pmp=1\n", "enable_pcp_pmp"), true,
    "conf: numeric 1 counts as on")
check_equal(upnp.conf_flag("enable_pcp_pmp=0\n", "enable_pcp_pmp"), false,
    "conf: numeric 0 counts as off")
check_equal(upnp.conf_flag("", "enable_natpmp"), nil, "conf: empty text yields nil")
check_equal(upnp.conf_flag(CONF_FW3, ""), nil, "conf: empty key yields nil")
check_equal(upnp.conf_flag(nil, "enable_natpmp"), nil, "conf: nil text yields nil")

-- ---------------------------------------------------------- reporting -----

if #failures > 0 then
    for _, f in ipairs(failures) do
        print("FAIL: " .. f)
    end
    print(string.format("upnp-lua-tests FAILED (%d/%d checks)", #failures, checks_run))
    os.exit(1)
end

print(string.format("upnp-lua-tests PASSED (%d checks)", checks_run))

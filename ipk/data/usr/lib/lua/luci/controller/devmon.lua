-- luci-app-devmon: per-device realtime connection monitor + outage recorder.
-- Read-only JSON endpoints are backed by fixed files under /tmp/devmon written
-- by devmon-collect.sh / devmon-watch.sh. The only state-changing endpoint is
-- the manual "mark now" action, which requires POST + CSRF token and merely
-- queues a request file that devmon-watch.sh consumes.

module("luci.controller.devmon", package.seeall)

local WATCH_STATUS = "/tmp/devmon/watch/status.json"
local MARKS_DIR = "/tmp/devmon/watch/marks"
local CAPACITY_FILE = "/etc/devmon/capacity.tsv"
local USAGE_DIR = "/etc/devmon/usage"
local DETAIL_DIR = "/etc/devmon/usage-detail"
local DOMAIN_DIR = "/etc/devmon/usage-domains"
local SUMMARY_DIR = "/etc/devmon/usage-summary"
local DOMAIN_SUMMARY_DIR = "/etc/devmon/usage-domain-summary"
local STATS_TODAY = "/tmp/devmon/stats/today.tsv"
local STATS_DAY = "/tmp/devmon/stats/today.day"
local STATS_ENGINE = "/tmp/devmon/stats/dpi/engine.json"

function index()
    entry({"admin", "status", "devmon"},
        template("devmon_page"),
        "设备连接监控", 45).dependent = false

    entry({"admin", "status", "devmon_status"},
        call("action_status")).leaf = true

    entry({"admin", "status", "devmon_data"},
        call("action_data")).leaf = true

    entry({"admin", "status", "devmon_watch"},
        call("action_watch_data")).leaf = true

    entry({"admin", "status", "devmon_events"},
        call("action_events")).leaf = true

    entry({"admin", "status", "devmon_event"},
        call("action_event_download")).leaf = true

    entry({"admin", "status", "devmon_mark"},
        call("action_mark_now")).leaf = true

    entry({"admin", "status", "devmon_policy"},
        call("action_policy_status")).leaf = true

    entry({"admin", "status", "devmon_policy_preview"},
        call("action_policy_preview")).leaf = true

    entry({"admin", "status", "devmon_policy_save"},
        call("action_policy_save")).leaf = true

    entry({"admin", "status", "devmon_identity"},
        call("action_identity_status")).leaf = true

    entry({"admin", "status", "devmon_policy_device"},
        call("action_policy_device")).leaf = true
    entry({"admin", "status", "devmon_shaping_save"},
        call("action_shaping_save")).leaf = true
    entry({"admin", "status", "devmon_engine_save"},
        call("action_engine_save")).leaf = true
    entry({"admin", "status", "devmon_capacity"},
        call("action_capacity")).leaf = true
    entry({"admin", "status", "devmon_usage"},
        call("action_usage")).leaf = true
    entry({"admin", "status", "devmon_upnp"},
        call("action_upnp")).leaf = true
    entry({"admin", "status", "devmon_stats_export"},
        call("action_stats_export")).leaf = true
    entry({"admin", "status", "devmon_stats_switch"},
        call("action_stats_switch")).leaf = true
    entry({"admin", "status", "devmon_stats_save"},
        call("action_stats_save")).leaf = true
    entry({"admin", "status", "devmon_stats_backup"},
        call("action_stats_backup")).leaf = true
    entry({"admin", "status", "devmon_stats_restore"},
        call("action_stats_restore")).leaf = true
end

local function read_file_limited(path, max_bytes)
    local f = io.open(path, "r")
    if not f then return nil end
    local content = f:read(max_bytes or 262144) or ""
    f:close()
    return content
end

local function json_escape(value)
    return (tostring(value or "")
        :gsub("\\", "\\\\")
        :gsub('"', '\\"')
        :gsub("[\r\n\t]", " ")
        :gsub("[%z\1-\31]", " "))
end

local function checksum_adler32(value)
    local a, b = 1, 0
    local text = tostring(value or "")
    for index = 1, #text do
        a = (a + text:byte(index)) % 65521
        b = (b + a) % 65521
    end
    -- Some 32-bit target Lua builds reject values above signed INT32_MAX
    -- in integer formats. Two 16-bit halves preserve the wire checksum.
    return string.format("%04x%04x", b, a)
end

local function write_json(tbl_or_str)
    local http = require("luci.http")
    http.prepare_content("application/json; charset=utf-8")
    http.write(tbl_or_str)
end

local function bounded_option(value, default, minimum, maximum)
    local text = tostring(value or "")
    local number = tonumber(text)
    if not number or number < minimum or number > maximum
        or math.floor(number) ~= number then
        return default
    end
    return number
end

local function strict_setting_number(value, default, minimum, maximum)
    if value == nil or value == "" then return default end
    local number = tonumber(value)
    if not number or number < minimum or number > maximum
        or math.floor(number) ~= number then
        return nil
    end
    return number
end

local function empty_status_json()
    return '{"meta":{"ts":0,"interval":3,"effective_interval":3,"threshold_conn":300,"rates_enabled":false,"rates_valid":0,"first_sample":0,"collect_ms":0,"readonly":false,"errors":[]},"global":{"conntrack":{"cur":0,"max":0,"other":0,"tcp":0,"udp":0,"syn_sent":0,"lan_total":0},"wan":{"if":"","rx_bps":0,"tx_bps":0,"valid":0,"reset":0,"first":0}},"devices":[]}'
end

-- Combined one-read status for the page: collector + recorder snapshots.
-- Old endpoints stay for compatibility with a cached older page.
function action_status()
    local collect = read_file_limited("/tmp/devmon/status.json", 262144)
    if not collect or collect == "" then collect = empty_status_json() end
    local watch = read_file_limited(WATCH_STATUS, 65536)
    if not watch or watch == "" then
        watch = '{"ts":0,"mono":0,"boot":"","state":"unknown","reason":"recorder-not-running","degraded":[],"event":null,"evidence":{"count":0,"bytes":0,"overflow":0}}'
    end
    local policy = read_file_limited("/tmp/devmon/policy/status.json", 65536)
    if not policy or policy == "" then
        policy = '{"ts":0,"state":"not-running","enabled":0,"lan_dev":"","wan_dev":"","aqm":{"down":{"sent_bytes":0,"sent_packets":0,"dropped":0},"up":{"sent_bytes":0,"sent_packets":0,"dropped":0}},"errors":[]}'
    end
    write_json('{"server_ts":' .. tostring(os.time()) .. ',"collect":' .. collect
        .. ',"watch":' .. watch .. ',"policy":' .. policy .. '}')
end

function action_data()
    local http = require("luci.http")
    local content = read_file_limited("/tmp/devmon/status.json")
    if not content or content == "" then content = empty_status_json() end
    write_json(content)
end

-- Passive hourly capacity ledger written by devmon-capacity.sh. Rows are
-- "<hour_epoch> <down_peak_kbit> <up_peak_kbit> <samples> passive"; the page
-- aggregates them into the 24h bars and the 7-day summary. Malformed lines
-- are dropped instead of failing the whole read, and the byte limit bounds
-- the parse even if the file was tampered with.
function action_capacity()
    local content = read_file_limited(CAPACITY_FILE, 65536) or ""
    local rows = {}
    for line in content:gmatch("[^\r\n]+") do
        local h, d, u, n, method = line:match("^(%d+) (%d+) (%d+) (%d+) ([%w%-]+)$")
        if h and #rows < 400 then
            rows[#rows + 1] = string.format('[%s,%s,%s,%s,"%s"]', h, d, u, n, method)
        end
    end
    write_json('{"server_ts":' .. tostring(os.time())
        .. ',"rows":[' .. table.concat(rows, ",") .. ']}')
end

-- Per-device traffic ledger written by devmon-stats.sh. Day files are small
-- TSVs ("<ip> <down_bytes> <up_bytes>"); the current day is always taken from
-- the live tmpfs file so a stalled flush cannot show a stale day, and the month
-- sum walks the flushed files of the current month. Device labels stay the
-- page's job (it already has the lease table); this endpoint is ip-keyed.
-- Shared by live display and export. Read published five/six-column archives,
-- including the v0.12-v0.13.13 counts embedded in the confidence column.
local function parse_application_row(line)
    local ip, family, app, down, up, confidence =
        line:match("^(%S+)\t([^\t]+)\t([^\t]+)\t(%d+)\t(%d+)\t([^\t]+)$")
    if not ip then
        local old_ip, old_app, old_down, old_up, old_conf =
            line:match("^(%S+)\t([^\t]+)\t(%d+)\t(%d+)\t([^\t]+)$")
        ip, family, app, down, up, confidence =
            old_ip, "ipv4", old_app, old_down, old_up, old_conf
    end
    if ip and tonumber(down) == 0 and tonumber(up) == 0 then
        local conf, embedded_down, embedded_up =
            confidence:match("^(%a+) (%d+) (%d+)$")
        if conf == "exact" or conf == "observed" or conf == "inferred" or conf == "unknown" then
            down, up, confidence = embedded_down, embedded_up, conf
        elseif confidence == " 0 0" then confidence = "unknown" end
    end
    if confidence ~= "exact" and confidence ~= "observed"
        and confidence ~= "inferred" and confidence ~= "unknown" then return nil end
    return ip, family, app, down, up, confidence
end

local function parse_domain_row(line)
    local ip, domain, down, up =
        line:match("^([^|%s]+)|([A-Za-z0-9._:-]+) (%d+) (%d+)$")
    if not ip then
        ip, domain, down, up = line:match("^(%S+)\t([^\t]+)\t(%d+)\t(%d+)$")
    end
    return ip, domain, down, up
end

local function valid_detail_day(day, month)
    local year, m, d = day:match("^(%d%d%d%d)%-(%d%d)%-(%d%d)$")
    if not year or day:sub(1, 7) ~= month then return false end
    year, m, d = tonumber(year), tonumber(m), tonumber(d)
    local lengths = {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31}
    if year % 4 == 0 and (year % 100 ~= 0 or year % 400 == 0) then lengths[2] = 29 end
    return year >= 1 and m >= 1 and m <= 12 and d >= 1 and d <= lengths[m]
end

-- Carries retain precise per-day contributions. Validate the new format before
-- its markers suppress daily archives or a restore stages any destination.
local function parse_detail_carry(content, kind, day, emit)
    local previous, marker = nil, false
    if not valid_detail_day(day, day:sub(1, 7)) then return nil end
    if content:find("\r", 1, true) or content:find("\n\n", 1, true)
        or content:sub(1, 1) == "\n" then return nil end
    for line in content:gmatch("[^\r\n]+") do
        if not marker then
            if line ~= "D\t" .. day then return nil end
            marker = true
        else
            local date, text = line:match("^R\t([^\t]+)\t(.+)$")
            if date ~= day then return nil end
            local fields = {}
            for field in (text .. "\t"):gmatch("([^\t]*)\t") do fields[#fields + 1] = field end
            local count = kind == "applications" and 6 or 4
            local down_index = kind == "applications" and 4 or 3
            if #fields ~= count then return nil end
            for i = 1, down_index - 1 do
                if fields[i] == "" or fields[i]:find("[|%z\1-\31]") then return nil end
            end
            for i = down_index, down_index + 1 do
                local value = tonumber(fields[i])
                if not fields[i]:match("^%d+$") or (#fields[i] > 1 and fields[i]:sub(1, 1) == "0")
                    or not value or value > 9007199254740991 then return nil end
            end
            local key
            if kind == "applications" then
                local confidence = fields[6]
                if confidence ~= "exact" and confidence ~= "observed"
                    and confidence ~= "inferred" and confidence ~= "unknown" then return nil end
                key = table.concat({fields[1], fields[2], fields[3], confidence}, "|")
            else
                if not fields[2]:match("^[A-Za-z0-9._:-]+$") then return nil end
                key = fields[1] .. "|" .. fields[2]
            end
            if previous and key <= previous then return nil end
            previous = key
            if emit then emit(text, day) end
        end
    end
    return marker and true or nil
end

local function read_detail_file(path)
    local file, _, code = io.open(path, "r")
    if not file then
        if code == 2 then return nil end
        return nil, "detail-open-failed"
    end
    local content, read_error = file:read(1048577)
    local closed = file:close()
    if read_error or not closed then return nil, "detail-read-failed" end
    if content and #content > 1048576 then return nil, "detail-size" end
    return content or ""
end

local function walk_detail_rows(kind, day, scope, emit, selected_sources)
    local dir = kind == "applications" and DETAIL_DIR or DOMAIN_DIR
    local summary = kind == "applications" and SUMMARY_DIR or DOMAIN_SUMMARY_DIR
    local live_path = kind == "applications" and "/tmp/devmon/stats/dpi/protocols.tsv"
        or "/tmp/devmon/stats/dpi/domains.tsv"
    local sources = {}
    local function visit(source, content)
        if source.live then
            local current_day, day_error = read_detail_file("/tmp/devmon/stats/dpi/today.day")
            if day_error then return day_error end
            if not current_day or current_day:match("^(%d%d%d%d%-%d%d%-%d%d)\n?$") ~= source.day then
                return "detail-live-day-changed"
            end
        end
        local row_error
        local function parsed(text)
            local ip, family, app, down, up, confidence
            if kind == "applications" then
                ip, family, app, down, up, confidence = parse_application_row(text)
            else
                ip, app, down, up = parse_domain_row(text)
            end
            if not ip or not tonumber(down) or not tonumber(up)
                or tonumber(down) > 9007199254740991 or tonumber(up) > 9007199254740991 then
                row_error = "detail-row-invalid"
                return
            end
            if emit then emit({day=source.day, ip=ip, family=family, application=app,
                down=tonumber(down), up=tonumber(up), confidence=confidence}) end
        end
        if source.carry then
            if not parse_detail_carry(content, kind, source.day, parsed) then return "detail-carry-invalid" end
        else
            for line in content:gmatch("[^\r\n]+") do parsed(line) end
        end
        return row_error
    end
    if selected_sources then
        for _, source in ipairs(selected_sources) do
            local content, err = read_detail_file(source.path)
            if err or content == nil then return nil, err or "detail-source-disappeared" end
            err = visit(source, content)
            if err then return nil, err end
        end
        return true
    end
    local live_day_raw, live_day_error = read_detail_file("/tmp/devmon/stats/dpi/today.day")
    if live_day_error then return nil, live_day_error end
    local live_day = live_day_raw and live_day_raw:match("^(%d%d%d%d%-%d%d%-%d%d)\n?$")
    if live_day_raw and (not live_day or not valid_detail_day(live_day, live_day:sub(1, 7))) then
        return nil, "detail-live-day-invalid"
    end
    if not live_day then
        local live, err = read_detail_file(live_path)
        if err then return nil, err end
        if live ~= nil then return nil, "detail-live-day-missing" end
    end
    local dates = {day}
    if not valid_detail_day(day, day:sub(1, 7)) then return nil, "detail-day-invalid" end
    if scope == "month" then
        for index = 1, 31 do
            local date = string.format("%s-%02d", day:sub(1, 7), index)
            if date ~= day and valid_detail_day(date, day:sub(1, 7)) then dates[#dates + 1] = date end
        end
    end
    for _, date in ipairs(dates) do
        local paths = {}
        if date == live_day then paths[#paths + 1] = {path=live_path, day=date, live=true} end
        paths[#paths + 1] = {path=summary .. "/" .. date .. ".carry.tsv", day=date, carry=true}
        paths[#paths + 1] = {path=dir .. "/" .. date .. ".tsv", day=date}
        for _, source in ipairs(paths) do
            local content, err = read_detail_file(source.path)
            if err then return nil, err end
            if content ~= nil then
                err = visit(source, content)
                if err then return nil, err end
                sources[#sources + 1] = source
                break
            end
        end
    end
    return sources
end

function action_usage()
    local function parse_row(line)
        local ip, d, u = line:match("^(%d+%.%d+%.%d+%.%d+) (%d+) (%d+)$")
        if not ip then return nil end
        return ip, tonumber(d) or 0, tonumber(u) or 0
    end

    local function merge_first(content, target, cap)
        local n = 0
        for line in content:gmatch("[^\r\n]+") do
            local ip, d, u = parse_row(line)
            if ip and target[ip] == nil and (cap == nil or n < cap) then
                target[ip] = { d, u }
                n = n + 1
            end
        end
        return n
    end

    local function add_all(content, target, cap)
        local n = 0
        local rows = 0
        for line in content:gmatch("[^\r\n]+") do
            local ip, d, u = parse_row(line)
            if ip then
                rows = rows + 1
                local entry = target[ip]
                if entry then
                    entry[1] = entry[1] + d
                    entry[2] = entry[2] + u
                elseif cap == nil or n < cap then
                    target[ip] = { d, u }
                    n = n + 1
                end
            end
        end
        -- Rows consumed, not new keys: a day whose addresses were all seen on
        -- earlier days still counts as "recorded", otherwise the page would
        -- report fewer days than there are day files.
        return rows
    end

    local day = ""
    local day_raw = read_file_limited(STATS_DAY, 64) or ""
    local parsed_day = day_raw:match("(%d%d%d%d%-%d%d%-%d%d)")
    if parsed_day then day = parsed_day end
    local now_day = os.date("%Y-%m-%d")
    if day == "" then day = now_day end

    local live = {}
    local live_n = merge_first(read_file_limited(STATS_TODAY, 65536) or "", live, 400)

    local today = live
    if live_n == 0 then
        -- The collector is not running (or has not flushed yet): fall back to
        -- the day file so the page still shows the last known totals.
        today = {}
        merge_first(read_file_limited(USAGE_DIR .. "/" .. day .. ".tsv", 65536) or "", today, 400)
    end

    local month = {}
    local month_days = 0
    local prefix = day:sub(1, 8)
    for i = 1, 31 do
        local name = string.format("%s%02d", prefix, i)
        if name ~= day then
            local content = read_file_limited(USAGE_DIR .. "/" .. name .. ".tsv", 65536)
            if content and content ~= "" and add_all(content, month, 400) > 0 then
                month_days = month_days + 1
            end
        end
    end
    for ip, v in pairs(today) do
        local m = month[ip]
        if m then
            month[ip] = { m[1] + v[1], m[2] + v[2] }
        else
            month[ip] = { v[1], v[2] }
        end
    end

    local function map_json(tbl)
        local parts = {}
        for ip, v in pairs(tbl) do
            if #parts < 400 then
                -- Lua 5.1's %d rejects counters that no longer fit its integer
                -- representation (for example a 21 GB daily counter). %.0f
                -- preserves the exact integral value up to Lua's 53-bit double
                -- precision, which is far above the router's realistic ledger.
                parts[#parts + 1] = string.format('"%s":[%.0f,%.0f]', ip, v[1], v[2])
            end
        end
        return "{" .. table.concat(parts, ",") .. "}"
    end

    -- The collector may select either tc (HNAT hosts) or the complete
    -- netfilter chain (software-forwarding hosts). netfilter always covers
    -- both directions, while tc relies on the WAN-side IFB for download.
    -- A missing marker (older state dir) keeps the previous behaviour.
    local counters_backend =
        read_file_limited("/tmp/devmon/counters.backend", 32) or ""
    counters_backend = counters_backend:match("^%s*(.-)%s*$")
    local dirs = read_file_limited("/tmp/devmon/stats/dirs.tsv", 256)
    local total_backend = "unknown"
    if counters_backend == "netfilter" then
        total_backend = "netfilter"
    elseif counters_backend == "tc" then
        total_backend = "tc"
    elseif dirs and dirs ~= "" then
        -- Older state directories predate counters.backend. Their populated
        -- tc direction marker is still direct evidence that tc supplied totals.
        total_backend = "tc"
    end
    local rx_supported = true
    if counters_backend == "netfilter" then
        rx_supported = true
    elseif dirs and dirs ~= "" then
        rx_supported = dirs:find("rx", 1, true) ~= nil
    end

    -- Protocol/domain rows are optional, bounded summaries. They are keyed by
    -- address and intentionally remain separate from the authoritative tc
    -- total ledger: conntrack can miss HNAT-offloaded bytes.
    local function read_detail(kind)
        local rows = {}
        local total = 0
        local sources, err = walk_detail_rows(kind, day, "today", function(entry)
            total = total + 1
            if #rows >= 500 then return end
            if kind == "applications" then
                rows[#rows + 1] = string.format(
                    '{"ip":"%s","family":"%s","application":"%s","down":%.0f,"up":%.0f,"confidence":"%s"}',
                    json_escape(entry.ip), json_escape(entry.family), json_escape(entry.application),
                    entry.down, entry.up, json_escape(entry.confidence))
            else
                rows[#rows + 1] = string.format(
                    '{"ip":"%s","domain":"%s","down":%.0f,"up":%.0f}',
                    json_escape(entry.ip), json_escape(entry.application), entry.down, entry.up)
            end
        end)
        if not sources then return "[]", err, '{"shown":0,"total":0,"truncated":false}' end
        return "[" .. table.concat(rows, ",") .. "]", nil,
            string.format('{"shown":%d,"total":%d,"truncated":%s}', #rows, total, tostring(total > #rows))
    end

    local applications, application_error, application_rows = read_detail("applications")
    local domains, domain_error, domain_rows = read_detail("domains")
    local engine = read_file_limited(STATS_ENGINE, 65536)
    local engine_decoded = nil
    local engine_encoder = nil
    if not engine or engine == "" then
        engine = '{"backend":"unknown","total_backend":"' .. total_backend
            .. '","classification_backend":"not-running","exact_ebpf":false,'
            .. '"ready":false,"coverage_pct":0}'
    else
        local json_ok, json_mod = pcall(require, "luci.jsonc")
        if not json_ok then json_ok, json_mod = pcall(require, "luci.json") end
        local decoded_ok, decoded = false, nil
        local parse_json = json_ok and type(json_mod) == "table"
            and (json_mod.parse or json_mod.decode) or nil
        if type(parse_json) == "function" then
            decoded_ok, decoded = pcall(parse_json, engine)
        end
        if not decoded_ok or type(decoded) ~= "table" then
            engine = '{"backend":"unknown","total_backend":"' .. total_backend
                .. '","classification_backend":"invalid-status",'
                .. '"exact_ebpf":false,"ready":false,"coverage_pct":0}'
        else
            engine_decoded = decoded
            if type(json_mod.stringify) == "function" then
                engine_encoder = json_mod.stringify
            elseif type(json_mod.encode) == "function" then
                engine_encoder = json_mod.encode
            end
        end
    end

    local uci = require("luci.model.uci").cursor()
    local stats_backend = tostring(uci:get("devmon", "main", "stats_backend") or "auto")
    if stats_backend ~= "auto" and stats_backend ~= "disabled" then stats_backend = "auto" end
    local stats_protocol_enabled =
        tostring(uci:get("devmon", "main", "stats_protocol_enabled") or "0")
    if stats_protocol_enabled ~= "1" then stats_protocol_enabled = "0" end
    local stats_domain_history =
        tostring(uci:get("devmon", "main", "stats_domain_history") or "1")
    if stats_domain_history ~= "1" then stats_domain_history = "0" end
    if stats_backend == "disabled" or stats_protocol_enabled ~= "1" then
        engine = string.format(
            '{"backend":"%s","total_backend":"%s",'
            .. '"classification_backend":"disabled","exact_ebpf":false,'
            .. '"ready":false,"coverage_pct":0,"shadow_seconds":0,'
            .. '"confidence":{}}',
            total_backend, total_backend)
    elseif engine_decoded and engine_encoder then
        engine_decoded.backend = total_backend
        engine_decoded.total_backend = total_backend
        if type(engine_decoded.classification_backend) ~= "string"
            or engine_decoded.classification_backend == "" then
            engine_decoded.classification_backend = "unknown"
        end
        local encoded_ok, encoded = pcall(engine_encoder, engine_decoded)
        if encoded_ok and type(encoded) == "string" then
            engine = encoded
        else
            engine = '{"backend":"unknown","total_backend":"' .. total_backend
                .. '","classification_backend":"encode-failed",'
                .. '"exact_ebpf":false,"ready":false,"coverage_pct":0}'
        end
    elseif engine_decoded then
        engine = '{"backend":"unknown","total_backend":"' .. total_backend
            .. '","classification_backend":"encoder-unavailable",'
            .. '"exact_ebpf":false,"ready":false,"coverage_pct":0}'
    end
    local stats_config =
        '{"backend":"' .. stats_backend
        .. '","protocol_enabled":"' .. stats_protocol_enabled
        .. '","domain_history":"' .. stats_domain_history
        .. '","topn":' .. tostring(bounded_option(
            uci:get("devmon", "main", "stats_detail_topn"), 50, 1, 500))
        .. ',"flush_interval":' .. tostring(bounded_option(
            uci:get("devmon", "main", "stats_detail_flush_interval"), 3600, 60, 86400))
        .. ',"retention_days":' .. tostring(bounded_option(
            uci:get("devmon", "main", "stats_detail_retention_days"), 90, 1, 3650))
        .. '}'

    write_json('{"server_ts":' .. tostring(os.time())
        .. ',"day":"' .. day .. '"'
        .. ',"month_days":' .. tostring(month_days)
        .. ',"rx_supported":' .. (rx_supported and "true" or "false")
        .. ',"stats":' .. engine
        .. ',"stats_config":' .. stats_config
        .. ',"applications":' .. applications
        .. ',"domains":' .. domains
        .. ',"detail_rows":{"applications":' .. application_rows .. ',"domains":' .. domain_rows .. '}'
        .. ',"detail_error":"' .. json_escape(application_error or domain_error or "") .. '"'
        .. ',"today":' .. map_json(today)
        .. ',"month":' .. map_json(month) .. '}')
end

-- Local export of the bounded detail ledgers. Authentication is LuCI's own
-- session; there is no unauthenticated listener and no upload path.
function action_stats_export()
    local http = require("luci.http")
    local format = http.formvalue("format") or "csv"
    local scope = http.formvalue("scope") or "today"
    local kind = http.formvalue("kind") or "applications"
    if format ~= "csv" and format ~= "json" then
        write_json('{"error":"bad-format"}')
        return
    end
    if scope ~= "today" and scope ~= "month" then
        write_json('{"error":"bad-scope"}')
        return
    end
    if kind ~= "applications" and kind ~= "domains" and kind ~= "devices" then
        write_json('{"error":"bad-kind"}')
        return
    end

    local day_raw = read_file_limited(STATS_DAY, 64) or ""
    local day = day_raw:match("(%d%d%d%d%-%d%d%-%d%d)") or os.date("%Y-%m-%d")
    local prefix = day:sub(1, 7)

    if kind == "devices" then
        local totals = {}
        local device_count = 0
        local function add_usage(path)
            local content = read_file_limited(path, 65536) or ""
            local rows = 0
            for line in content:gmatch("[^\r\n]+") do
                local ip, down, up = line:match(
                    "^(%d+%.%d+%.%d+%.%d+) (%d+) (%d+)$")
                if ip then
                    rows = rows + 1
                    local row = totals[ip]
                    if row then
                        row[1] = row[1] + tonumber(down)
                        row[2] = row[2] + tonumber(up)
                    elseif device_count < 400 then
                        totals[ip] = { tonumber(down), tonumber(up) }
                        device_count = device_count + 1
                    end
                end
            end
            return rows
        end
        -- Prefer the current day before older addresses consume the cap. The
        -- fallback depends on today's read, not on whether older days exist.
        if add_usage(STATS_TODAY) == 0 then
            add_usage(USAGE_DIR .. "/" .. day .. ".tsv")
        end
        if scope == "month" then
            for index = 1, 31 do
                local name = string.format("%s-%02d.tsv", prefix, index)
                if name ~= day .. ".tsv" then
                    add_usage(USAGE_DIR .. "/" .. name)
                end
            end
        end
        local keys = {}
        for ip in pairs(totals) do keys[#keys + 1] = ip end
        table.sort(keys)
        if format == "csv" then
            local out = {
                '"ip","download_bytes","upload_bytes"'
            }
            for _, ip in ipairs(keys) do
                local row = totals[ip]
                out[#out + 1] = string.format(
                    '"%s",%.0f,%.0f', ip:gsub('"', '""'), row[1], row[2])
            end
            http.prepare_content("text/csv; charset=utf-8")
            http.header("Content-Disposition",
                'attachment; filename="devmon-devices-' .. scope .. '.csv"')
            http.write(table.concat(out, "\n") .. "\n")
            return
        end
        local rows = {}
        for _, ip in ipairs(keys) do
            local row = totals[ip]
            rows[#rows + 1] = string.format(
                '{"ip":"%s","download":%.0f,"upload":%.0f}',
                json_escape(ip), row[1], row[2])
        end
        write_json('{"scope":"' .. scope
            .. '","kind":"devices","rows":[' .. table.concat(rows, ",") .. ']}')
        return
    end

    -- Validate one day at a time before sending headers. The second pass keeps
    -- only one bounded source file in memory and emits every row directly.
    local sources, detail_error = walk_detail_rows(kind, day, scope)
    if not sources then
        http.status(500, "Internal Server Error")
        write_json('{"error":"' .. json_escape(detail_error) .. '"}')
        return
    end

    local first = true
    if format == "csv" then
        http.prepare_content("text/csv; charset=utf-8")
        http.header("Content-Disposition",
            'attachment; filename="devmon-' .. kind .. '-' .. scope .. '.csv"')
        http.write((scope == "month" and '"day",' or "") .. (kind == "applications"
            and '"ip","family","application","download_bytes","upload_bytes","confidence"'
            or '"ip","domain","download_bytes","upload_bytes"') .. ',"export_error"\n')
    else
        http.prepare_content("application/json; charset=utf-8")
        http.write('{"scope":"' .. scope .. '","kind":"' .. kind .. '","rows":[')
    end
    local complete, stream_error = walk_detail_rows(kind, day, scope, function(entry)
        local provenance = scope == "month" and ('"day":"' .. entry.day .. '",') or ""
        if format == "csv" then
            local date = scope == "month" and ('"' .. entry.day .. '",') or ""
            if kind == "applications" then
                http.write(date .. string.format('"%s","%s","%s",%.0f,%.0f,"%s",""\n',
                    entry.ip:gsub('"', '""'), entry.family:gsub('"', '""'), entry.application:gsub('"', '""'),
                    entry.down, entry.up, entry.confidence:gsub('"', '""')))
            else
                http.write(date .. string.format('"%s","%s",%.0f,%.0f,""\n',
                    entry.ip:gsub('"', '""'), entry.application:gsub('"', '""'), entry.down, entry.up))
            end
        else
            if not first then http.write(",") end
            first = false
            if kind == "applications" then
                http.write("{" .. provenance .. string.format(
                    '"ip":"%s","family":"%s","application":"%s","down":%.0f,"up":%.0f,"confidence":"%s"}',
                    json_escape(entry.ip), json_escape(entry.family), json_escape(entry.application),
                    entry.down, entry.up, json_escape(entry.confidence)))
            else
                http.write("{" .. provenance .. string.format('"ip":"%s","domain":"%s","down":%.0f,"up":%.0f}',
                    json_escape(entry.ip), json_escape(entry.application), entry.down, entry.up))
            end
        end
    end, sources)
    if format == "csv" then
        if not complete then
            local columns = (kind == "applications" and 6 or 4) + (scope == "month" and 1 or 0)
            http.write(string.rep('"",', columns) .. '"' .. stream_error:gsub('"', '""') .. '"\n')
        end
    else
        http.write('],"complete":' .. tostring(complete == true) .. ',"error":"'
            .. json_escape(stream_error or "") .. '"}')
    end
end

-- Explicit, reversible nlbwmon cutover. The replacement is allowed only after
-- the shadow classifier has published ready=true (>=95% byte coverage, 24h
-- observation and a separate quality gate). Upgrades and restarts never call
-- this endpoint.
function action_stats_switch()
    local http = require("luci.http")
    local dsp = require("luci.dispatcher")
    local token = http.formvalue("token") or ""
    local token_ok = (http.getenv("REQUEST_METHOD") or "") == "POST"
        and type(dsp) == "table" and type(dsp.context) == "table"
        and dsp.context.authtoken and token == dsp.context.authtoken
    if not token_ok then
        http.status(403, "Forbidden")
        write_json('{"saved":false,"error":"forbidden"}')
        return
    end
    local action = http.formvalue("action") or ""
    local uci = require("luci.model.uci").cursor()
    if action == "takeover" then
        local engine = read_file_limited(STATS_ENGINE, 65536) or ""
        if not engine:match('"ready"%s*:%s*true')
            or not engine:match('"exact_ebpf"%s*:%s*true') then
            write_json('{"saved":false,"error":"quality-gate-not-ready"}')
            return
        end
        if not uci:set("devmon", "main", "stats_protocol_enabled", "1")
            or not uci:commit("devmon") then
            write_json('{"saved":false,"error":"uci-write-failed"}')
            return
        end
        local devmon_rc = os.execute("/etc/init.d/devmon restart >/dev/null 2>&1")
        if devmon_rc ~= 0 then
            if not uci:set("devmon", "main", "stats_protocol_enabled", "0")
                or not uci:commit("devmon") then
                write_json('{"saved":false,"error":"uci-rollback-failed"}')
                return
            end
            write_json('{"saved":false,"error":"devmon-restart-failed"}')
            return
        end
        local nlbwmon_rc = os.execute(
            "/etc/init.d/nlbwmon stop >/dev/null 2>&1"
            .. " && /etc/init.d/nlbwmon disable >/dev/null 2>&1"
            .. " && { n=0; while [ \"$n\" -lt 5 ]; do"
            .. " pidof nlbwmon >/dev/null 2>&1 || exit 0;"
            .. " sleep 1; n=$((n + 1)); done; exit 1; }")
        if nlbwmon_rc ~= 0 then
            if not uci:set("devmon", "main", "stats_protocol_enabled", "0")
                or not uci:commit("devmon") then
                write_json('{"saved":false,"error":"uci-rollback-failed"}')
                return
            end
            os.execute("/etc/init.d/nlbwmon enable >/dev/null 2>&1; /etc/init.d/nlbwmon start >/dev/null 2>&1")
            os.execute("/etc/init.d/devmon restart >/dev/null 2>&1")
            write_json('{"saved":false,"error":"nlbwmon-switch-failed"}')
            return
        end
        write_json('{"saved":true,"action":"takeover","nlbwmon":false}')
        return
    elseif action == "restore" then
        if not uci:set("devmon", "main", "stats_protocol_enabled", "0")
            or not uci:commit("devmon") then
            write_json('{"saved":false,"error":"uci-write-failed"}')
            return
        end
        local nlbwmon_rc = os.execute(
            "/etc/init.d/nlbwmon enable >/dev/null 2>&1"
            .. " && /etc/init.d/nlbwmon start >/dev/null 2>&1"
            .. " && { n=0; while [ \"$n\" -lt 5 ]; do"
            .. " pidof nlbwmon >/dev/null 2>&1 && exit 0;"
            .. " sleep 1; n=$((n + 1)); done; exit 1; }")
        if nlbwmon_rc ~= 0 then
            write_json('{"saved":false,"error":"nlbwmon-restore-failed"}')
            return
        end
        local devmon_rc = os.execute("/etc/init.d/devmon restart >/dev/null 2>&1")
        if devmon_rc ~= 0 then
            write_json('{"saved":false,"error":"devmon-restart-failed"}')
            return
        end
        write_json('{"saved":true,"action":"restore","nlbwmon":true}')
        return
    end
    write_json('{"saved":false,"error":"bad-stats-action"}')
end

function action_stats_save()
    local http = require("luci.http")
    local dsp = require("luci.dispatcher")
    local token = http.formvalue("token") or ""
    local token_ok = (http.getenv("REQUEST_METHOD") or "") == "POST"
        and type(dsp) == "table" and type(dsp.context) == "table"
        and dsp.context.authtoken and token == dsp.context.authtoken
    if not token_ok then
        http.status(403, "Forbidden")
        write_json('{"saved":false,"error":"forbidden"}')
        return
    end
    local backend = tostring(http.formvalue("stats_backend") or "auto")
    if backend ~= "auto" and backend ~= "disabled" then
        write_json('{"saved":false,"error":"bad-stats-backend"}')
        return
    end
    local protocol = http.formvalue("stats_protocol_enabled") == "1" and "1" or "0"
    local domain = http.formvalue("stats_domain_history") == "1" and "1" or "0"
    local topn = strict_setting_number(
        http.formvalue("stats_detail_topn"), 50, 1, 500)
    if not topn then
        write_json('{"saved":false,"error":"bad-stats-topn"}')
        return
    end
    local flush = strict_setting_number(
        http.formvalue("stats_detail_flush_interval"), 3600, 60, 86400)
    if not flush then
        write_json('{"saved":false,"error":"bad-stats-flush"}')
        return
    end
    local retention = strict_setting_number(
        http.formvalue("stats_detail_retention_days"), 90, 1, 3650)
    if not retention then
        write_json('{"saved":false,"error":"bad-stats-retention"}')
        return
    end
    local uci = require("luci.model.uci").cursor()
    if not uci:set("devmon", "main", "stats_backend", backend)
        or not uci:set("devmon", "main", "stats_protocol_enabled", protocol)
        or not uci:set("devmon", "main", "stats_domain_history", domain)
        or not uci:set("devmon", "main", "stats_detail_topn", tostring(topn))
        or not uci:set("devmon", "main", "stats_detail_flush_interval", tostring(flush))
        or not uci:set("devmon", "main", "stats_detail_retention_days", tostring(retention))
        or not uci:commit("devmon") then
        write_json('{"saved":false,"error":"uci-write-failed"}')
        return
    end
    write_json('{"saved":true,"stats_backend":"' .. backend
        .. '","stats_protocol_enabled":"' .. protocol
        .. '","stats_domain_history":"' .. domain
        .. '","stats_detail_topn":' .. tostring(topn)
        .. ',"stats_detail_flush_interval":' .. tostring(flush)
        .. ',"stats_detail_retention_days":' .. tostring(retention) .. '}')
end

function action_stats_backup()
    local http = require("luci.http")
    -- Display strings are sanitized elsewhere; backup rows must round-trip
    -- bytes (especially TSV tabs), since the checksum covers the original row.
    local function backup_escape(value)
        return (value:gsub('[%z\1-\31\\"]', function(c)
            if c == '\\' then return '\\\\' end
            if c == '"' then return '\\"' end
            return string.format('\\u%04x', c:byte())
        end))
    end
    local function read_backup_file(path)
        local f = io.open(path, "r")
        if not f then return nil end
        local content, err = f:read(262145)
        local closed = f:close()
        if err or not closed then return nil end
        return content or ""
    end
    local roots = {
        { "usage", USAGE_DIR },
        { "usage-detail", DETAIL_DIR },
        { "usage-domains", DOMAIN_DIR },
        { "usage-summary", SUMMARY_DIR },
        { "usage-domain-summary", DOMAIN_SUMMARY_DIR }
    }
    local files = {}
    local canonical = {}
    local total_rows = 0
    local total_bytes = 0
    local max_bytes = 1310720
    -- Account encoded bytes too: quotes, backslashes and TSV controls expand.
    -- Reserve the fixed outer envelope within restore's 1.5 MiB input cap.
    local encoded_bytes = 512
    local max_encoded_bytes = 1572864
    local truncated = false
    for _, root in ipairs(roots) do
        -- No pipe: a failed find must not be hidden by sort's successful exit.
        local proc = io.popen("if [ ! -e " .. root[2] .. " ]; then exit 0; fi; find " .. root[2]
            .. " -maxdepth 1 -type f -name '*.tsv' 2>/dev/null")
        if proc then
            for path in proc:lines() do
                if path:match("^/etc/devmon/[%w%._/-]+%.tsv$")
                    and not path:find("..", 1, true) then
                    -- Inspect one extra file/byte before calling a backup
                    -- complete. A silently clipped source must not restore as
                    -- a valid, smaller replacement of the original history.
                    if #files >= 128 or total_rows >= 6000 then
                        truncated = true
                        break
                    end
                    local content = read_backup_file(path)
                    if not content or #content > 262144 then
                        truncated = true
                        break
                    end
                    local rows = {}
                    local stored_name = path:match("([^/]+)$") or ""
                    local encoded_name = json_escape(stored_name)
                    encoded_bytes = encoded_bytes + #root[1] + #encoded_name + 32
                    if encoded_bytes > max_encoded_bytes then truncated = true; break end
                    canonical[#canonical + 1] = root[1] .. "/" .. stored_name
                    for line in content:gmatch("[^\r\n]+") do
                        local encoded_line = backup_escape(line)
                        if #line > 4096 or #rows >= 2000 or total_rows >= 6000
                            or encoded_bytes + #encoded_line + 3 > max_encoded_bytes
                            or total_bytes + #line + #stored_name + 32 > max_bytes then
                            truncated = true
                            break
                        end
                        rows[#rows + 1] = '"' .. encoded_line .. '"'
                        encoded_bytes = encoded_bytes + #encoded_line + 3
                        canonical[#canonical + 1] = line
                        total_bytes = total_bytes + #line + 1
                        total_rows = total_rows + 1
                    end
                    files[#files + 1] = string.format(
                        '{"path":"%s/%s","rows":[%s]}',
                        root[1], encoded_name,
                        table.concat(rows, ","))
                end
                if truncated then break end
            end
            if not proc:close() then truncated = true end
        else
            truncated = true
        end
        if truncated then break end
    end
    http.prepare_content("application/json; charset=utf-8")
    http.header("Content-Disposition",
        'attachment; filename="devmon-usage-backup-' .. os.date("%Y%m%d-%H%M%S") .. '.json"')
    http.write('{"format":"devmon-usage-backup","version":1,"created_ts":'
        .. tostring(os.time())
        .. ',"checksum":"' .. checksum_adler32(table.concat(canonical, "\n")) .. '"'
        .. ',"checksum_algorithm":"adler32-v1"'
        .. ',"expanded_bytes":' .. tostring(total_bytes)
        .. ',"truncated":' .. (truncated and "true" or "false")
        .. ',"files":[' .. table.concat(files, ",") .. ']}\n')
end

function action_stats_restore()
    local http = require("luci.http")
    local dsp = require("luci.dispatcher")
    local token = http.formvalue("token") or ""
    if (http.getenv("REQUEST_METHOD") or "") ~= "POST"
        or type(dsp) ~= "table" or type(dsp.context) ~= "table"
        or not dsp.context.authtoken or token ~= dsp.context.authtoken then
        http.status(403, "Forbidden")
        write_json('{"saved":false,"error":"forbidden"}')
        return
    end
    local payload = http.formvalue("payload") or ""
    if payload == "" or #payload > 1572864 then
        write_json('{"saved":false,"error":"backup-size"}')
        return
    end
    local ok, json = pcall(require, "luci.jsonc")
    if not ok then ok, json = pcall(require, "luci.json") end
    if not ok or type(json) ~= "table" then
        write_json('{"saved":false,"error":"json-library-missing"}')
        return
    end
    local parse_json = json.parse or json.decode
    if type(parse_json) ~= "function" then
        write_json('{"saved":false,"error":"json-library-missing"}')
        return
    end
    local decoded_ok, data = pcall(parse_json, payload)
    if not decoded_ok or type(data) ~= "table"
        or data.format ~= "devmon-usage-backup" or tonumber(data.version) ~= 1
        or type(data.files) ~= "table" or #data.files > 128 then
        write_json('{"saved":false,"error":"backup-format"}')
        return
    end
    if data.truncated == true then
        write_json('{"saved":false,"error":"backup-truncated"}')
        return
    end
    local day_raw = read_file_limited(STATS_DAY, 64) or ""
    local current_day = day_raw:match("(%d%d%d%d%-%d%d%-%d%d)")
        or os.date("%Y-%m-%d")
    local current_month = current_day:sub(1, 7)
    local allowed = {
        ["usage"] = USAGE_DIR,
        ["usage-detail"] = DETAIL_DIR,
        ["usage-domains"] = DOMAIN_DIR,
        ["usage-summary"] = SUMMARY_DIR,
        ["usage-domain-summary"] = DOMAIN_SUMMARY_DIR
    }
    local canonical = {}
    local staged = {}
    local total = 0
    local total_rows = 0
    local seen_paths = {}
    local dpi_days, dpi_months

    -- Validate the complete package before touching a single destination.
    for _, file in ipairs(data.files) do
        local path = tostring(file.path or "")
        local dirkey, name = path:match("^([%w%-]+)/([%w%._%-]+%.tsv)$")
        if not dirkey or not allowed[dirkey] or name:find("..", 1, true)
            or seen_paths[path] then
            write_json('{"saved":false,"error":"backup-path"}')
            return
        end
        seen_paths[path] = true
        local monthly = dirkey == "usage-summary"
            or dirkey == "usage-domain-summary"
        local carry_day = monthly and name:match("^(%d%d%d%d%-%d%d%-%d%d)%.carry%.tsv$") or nil
        local carry = carry_day ~= nil
        if (monthly and not carry and not name:match("^%d%d%d%d%-%d%d%.tsv$"))
            or (not monthly and not name:match("^%d%d%d%d%-%d%d%-%d%d%.tsv$")) then
            write_json('{"saved":false,"error":"backup-name"}')
            return
        end
        if carry and not valid_detail_day(carry_day, carry_day:sub(1, 7)) then
            write_json('{"saved":false,"error":"backup-name"}')
            return
        end
        if dirkey ~= "usage" and not dpi_days then
            dpi_days, dpi_months = {}, {}
            -- DPI can lag the usage date after a failed flush. Its withdrawn
            -- date remains active until the new-day publication is complete.
            for _, marker in ipairs({"today.day", "today.day.pending"}) do
                local raw, marker_error = read_detail_file("/tmp/devmon/stats/dpi/" .. marker)
                if marker_error then
                    write_json('{"saved":false,"error":"backup-' .. marker_error .. '"}')
                    return
                end
                if marker == "today.day.pending" and raw ~= nil then
                    local date = os.date("%Y-%m-%d")
                    dpi_days[date], dpi_months[date:sub(1, 7)] = true, true
                end
                if raw ~= nil and not (marker == "today.day.pending" and raw == "") then
                    local date = raw:match("^(%d%d%d%d%-%d%d%-%d%d)\n?$")
                    if not date or not valid_detail_day(date, date:sub(1, 7)) then
                        write_json('{"saved":false,"error":"backup-dpi-day-invalid"}')
                        return
                    end
                    dpi_days[date], dpi_months[date:sub(1, 7)] = true, true
                end
            end
        end
        -- Usage and classification publish independently. Protect only the
        -- owning ledger's active dates, retaining historical usage restores.
        if (not monthly and name == current_day .. ".tsv")
            or (carry and carry_day == current_day)
            or (monthly and not carry and name == current_month .. ".tsv")
            or (dirkey ~= "usage" and ((not monthly and dpi_days[name:sub(1, 10)])
                or (carry and dpi_days[carry_day])
                or (monthly and not carry and dpi_months[name:sub(1, 7)]))) then
            write_json('{"saved":false,"error":"backup-active-day"}')
            return
        end
        if type(file.rows) ~= "table" or #file.rows > 2000 then
            write_json('{"saved":false,"error":"backup-rows"}')
            return
        end
        local lines = {}
        local file_bytes = 0
        for _, row in ipairs(file.rows) do
            local text = tostring(row or "")
            if #text > 4096 or text:find("\n", 1, true) or text:find("\r", 1, true) then
                write_json('{"saved":false,"error":"backup-line"}')
                return
            end
            total = total + #text + 1
            total_rows = total_rows + 1
            if total_rows > 6000 then
                write_json('{"saved":false,"error":"backup-rows"}')
                return
            end
            if total > 2097152 then
                write_json('{"saved":false,"error":"backup-expanded-size"}')
                return
            end
            lines[#lines + 1] = text
            file_bytes = file_bytes + #text + 1
            if carry and (text == "" or file_bytes > 262144) then
                write_json('{"saved":false,"error":"backup-carry"}')
                return
            end
            if file_bytes > 262144 then
                write_json('{"saved":false,"error":"backup-file-size"}')
                return
            end
        end
        if carry and not parse_detail_carry(table.concat(lines, "\n"),
            dirkey == "usage-summary" and "applications" or "domains", carry_day) then
            write_json('{"saved":false,"error":"backup-carry"}')
            return
        end
        canonical[#canonical + 1] = path
        for _, line in ipairs(lines) do canonical[#canonical + 1] = line end
        staged[#staged + 1] = {
            dirkey = dirkey,
            name = name,
            lines = lines
        }
    end
    if data.checksum_algorithm ~= "adler32-v1"
        or tostring(data.checksum or "") ~=
            checksum_adler32(table.concat(canonical, "\n")) then
        write_json('{"saved":false,"error":"backup-checksum"}')
        return
    end

    -- lockf is released on close or process exit, including a killed request.
    -- Keep the lock inode: unlinking it would let two writers lock different
    -- files while sharing the same .restore.tmp destinations.
    local have_nixio, nixio = pcall(require, "nixio")
    local lock = have_nixio and type(nixio.open) == "function"
        and nixio.open("/tmp/devmon-stats-restore.lock", "a+", "600")
    if not lock then
        write_json('{"saved":false,"error":"backup-lock-unavailable"}')
        return
    end
    if not lock:lock("tlock", 0) then
        lock:close()
        write_json('{"saved":false,"error":"backup-busy"}')
        return
    end
    local tmp_paths = {}
    local written = 0
    local restored, response = pcall(function()
      for _, item in ipairs(staged) do
        local target = allowed[item.dirkey] .. "/" .. item.name
        os.execute("mkdir -p '" .. allowed[item.dirkey]:gsub("'", "") .. "' >/dev/null 2>&1")
        local tmp = target .. ".restore.tmp"
        local out = io.open(tmp, "w")
        if not out then
            return '{"saved":false,"error":"backup-write"}'
        end
        tmp_paths[#tmp_paths + 1] = tmp
        -- Restrict permissions before putting private history in the file.
        if os.execute("chmod 600 '" .. tmp:gsub("'", "") .. "' >/dev/null 2>&1") ~= 0 then
            out:close()
            return '{"saved":false,"error":"backup-permission"}'
        end
        local wrote = true
        if #item.lines > 0 then wrote = out:write(table.concat(item.lines, "\n"), "\n") end
        local closed = out:close()
        if not wrote or not closed then
            return '{"saved":false,"error":"backup-write"}'
        end
        item.target = target
        item.tmp = tmp
      end

      for _, item in ipairs(staged) do
        if not os.rename(item.tmp, item.target) then
            return '{"saved":false,"error":"backup-rename","files":'
                .. tostring(written) .. ',"partial":' .. tostring(written > 0) .. '}'
        end
        written = written + 1
      end
      return '{"saved":true,"files":' .. tostring(written)
        .. ',"bytes":' .. tostring(total) .. '}'
    end)
    for _, path in ipairs(tmp_paths) do os.remove(path) end
    lock:close()
    if not restored then
        response = '{"saved":false,"error":"backup-io","files":'
            .. tostring(written) .. ',"partial":' .. tostring(written > 0) .. '}'
    end
    write_json(response)
end

-- UPnP / NAT-PMP live redirections, exactly as the daemon installed them.
-- Read-only: this endpoint never adds, deletes or reloads a mapping; it joins
-- the kernel rules (iptables MINIUPNPD on fw3, the UCI-named nft chain on
-- fw4) with the daemon's lease file for the human description, because those
-- mappings are what makes game/voice/P2P NAT traversal work without manual
-- port forwards. Device labels stay the page's job.
local function cmd_output(cmd)
    local ok, f = pcall(io.popen, cmd .. " 2>/dev/null")
    if not ok or not f then return "" end
    local out = f:read("*a") or ""
    f:close()
    return out
end

local function uci_value(option)
    local out = cmd_output("uci -q get " .. option)
    return (out:gsub("%s+$", ""))
end

function action_upnp()
    local ok, upnp = pcall(require, "devmon.upnp")
    if not ok or type(upnp) ~= "table" then
        write_json('{"server_ts":' .. tostring(os.time())
            .. ',"error":"upnp-module-missing","rows":[]}')
        return
    end

    local ok_diag, diag = pcall(require, "devmon.diagnostics")
    local escape
    if ok_diag and type(diag) == "table" and type(diag.json_escape) == "function" then
        escape = diag.json_escape
    else
        escape = function(value)
            return (tostring(value or "")
                :gsub("\\", "\\\\"):gsub('"', '\\"'):gsub("[%z\1-\31]", " "))
        end
    end

    local running = cmd_output("pidof miniupnpd"):match("%d") ~= nil
    -- `enabled` is the UCI service switch; both daemons' init scripts default
    -- it to 1, so an existing section without the option is on, not off.
    local has_config = uci_value("upnpd.config") ~= ""
    local function uci_flag(option, default)
        local value = uci_value(option)
        if value == "" then return default end
        return value == "1"
    end
    local enabled = false
    if has_config then enabled = uci_flag("upnpd.config.enabled", true) end

    -- NAT-PMP/PCP: read the daemon's generated conf file first. The init
    -- scripts apply the default (1) themselves and never write it back to
    -- UCI, and the key differs per generation (miniupnpd 2.0 writes
    -- `enable_natpmp=yes`, miniupnpd-nftables 2.3 writes `enable_pcp_pmp=yes`),
    -- so UCI alone can report "off" while the daemon has the feature enabled.
    local conf_path = uci_value("upnpd.config.config_file")
    if conf_path == "" then conf_path = "/var/etc/miniupnpd.conf" end
    local conf_text = read_file_limited(conf_path, 65536) or ""
    local natpmp = upnp.conf_flag(conf_text, "enable_natpmp")
    if natpmp == nil then natpmp = upnp.conf_flag(conf_text, "enable_pcp_pmp") end
    if natpmp == nil then
        if has_config then natpmp = uci_flag("upnpd.config.enable_natpmp", true)
        else natpmp = false end
    end

    local lease_file = uci_value("upnpd.config.upnp_lease_file")
    if lease_file == "" then lease_file = "/var/upnp.leases" end
    local leases = upnp.lease_descriptions(read_file_limited(lease_file, 65536) or "")

    local rows, truncated, source = {}, false, "none"
    local ipt_out = cmd_output("iptables -w -t nat -S MINIUPNPD")
    rows, truncated = upnp.parse_iptables(ipt_out, 200)
    if #rows > 0 or ipt_out:find("MINIUPNPD", 1, true) then
        source = "iptables"
    else
        -- fw4: chain names come from the daemon's own UCI config; keep the
        -- stock pair as the fallback, and sanitise before shell interpolation.
        local tname = (uci_value("upnpd.config.upnp_table_name"):gsub("[^%w_%-]", ""))
        local chain = (uci_value("upnpd.config.upnp_nat_chain"):gsub("[^%w_%-]", ""))
        if tname == "" then tname = "fw4" end
        if chain == "" then chain = "upnp_prerouting" end
        local family = "inet"
        if not tname:find("^[%w_%-]+$") then tname = "fw4" end
        local nft_out = cmd_output("nft -a list chain " .. family .. " " .. tname .. " " .. chain)
        rows, truncated = upnp.parse_nft(nft_out, 200)
        if nft_out:find("chain", 1, true) then source = "nft" end
    end
    upnp.attach_descriptions(rows, leases)

    local parts = {}
    for _, row in ipairs(rows) do
        parts[#parts + 1] = string.format(
            '{"proto":"%s","ext_port":%d,"int_addr":"%s","int_port":%d,"descr":"%s"}',
            row.proto, row.ext_port, row.int_addr, row.int_port, escape(row.descr))
    end

    write_json('{"server_ts":' .. tostring(os.time())
        .. ',"running":' .. (running and "true" or "false")
        .. ',"enabled":' .. (enabled and "true" or "false")
        .. ',"natpmp":' .. (natpmp and "true" or "false")
        .. ',"source":"' .. source .. '"'
        .. ',"lease_file":"' .. escape(lease_file) .. '"'
        .. ',"count":' .. tostring(#rows)
        .. ',"truncated":' .. (truncated and "true" or "false")
        .. ',"rows":[' .. table.concat(parts, ",") .. ']}')
end

function action_watch_data()
    write_json(read_file_limited(WATCH_STATUS, 65536)
        or '{"ts":0,"mono":0,"boot":"","state":"unknown","reason":"recorder-not-running","degraded":[],"event":null,"evidence":{"count":0,"bytes":0,"overflow":0}}')
end

function action_events()
    local ok, diag = pcall(require, "devmon.diagnostics")
    if not ok or type(diag) ~= "table" or type(diag.list_events) ~= "function" then
        write_json('{"events":[],"error":"diagnostics-module-unavailable"}')
        return
    end
    local uci = require("luci.model.uci").cursor()
    local evidence_dir = tostring(uci:get("devmon", "main", "evidence_dir") or "")
        :gsub("[^%w%.:/_%-]", "")
    if not evidence_dir:match("^/") then
        evidence_dir = "/etc/devmon/evidence"
    end
    local events = diag.list_events(evidence_dir, 50)
    local parts = {}
    for i, ev in ipairs(events) do
        local portal_state = (ev.portal_state or ""):gsub('[^%w%-]', "")
        local portal_stage = (ev.portal_stage or ""):gsub('[^%w%-]', "")
        local portal_code = tonumber(ev.portal_code) or 0
        local portal_location = (ev.portal_location_type or ""):gsub('[^%w%-]', "")
        local event_class = (ev.event_class or "unknown"):gsub('[^%w%-]', "")
        local policy_type = (ev.policy_type or ""):gsub('[^%w%-]', "")
        local portal_kind = (ev.portal_kind or ""):gsub('[^%w%-]', "")
        local upstream_state = (ev.upstream_state or ""):gsub('[^%w%-]', "")
        local upstream_stage = (ev.upstream_stage or ""):gsub('[^%w%-]', "")
        local upstream_ok = math.floor(tonumber(ev.upstream_ok) or 0)
        local upstream_total = math.floor(tonumber(ev.upstream_total) or 0)
        parts[i] = string.format(
            '{"id":"%s","started_utc":"%s","end_state":"%s","bytes":%d,'
            .. '"portal_state":"%s","portal_stage":"%s","portal_code":%d,'
            .. '"portal_location_type":"%s","portal_kind":"%s",'
            .. '"policy_type":"%s","upstream_state":"%s",'
            .. '"upstream_stage":"%s",'
            .. '"upstream_ok":%d,"upstream_total":%d,"event_class":"%s"}',
            (ev.id or ""):gsub('[^%w%-]', ""),
            (ev.started_utc or ""):gsub('[^%w%-T:]', ""),
            (ev.end_state or ""):gsub('[^%w%-]', ""),
            math.floor(tonumber(ev.bytes) or 0),
            portal_state, portal_stage, math.floor(portal_code), portal_location,
            portal_kind, policy_type, upstream_state, upstream_stage,
            upstream_ok, upstream_total, event_class)
    end
    write_json('{"events":[' .. table.concat(parts, ",") .. "]}")
end

function action_event_download()
    local http = require("luci.http")
    local event_id = http.formvalue("id") or ""
    -- Strict allow-list: digits/letters/dashes only, no separators, no traversal.
    if not event_id:match("^E[%w%-]+$") then
        write_json('{"error":"invalid-event-id"}')
        return
    end
    local uci = require("luci.model.uci").cursor()
    local evidence_dir = tostring(uci:get("devmon", "main", "evidence_dir") or "")
        :gsub("[^%w%.:/_%-]", "")
    if not evidence_dir:match("^/") then
        evidence_dir = "/etc/devmon/evidence"
    end
    local path = evidence_dir .. "/" .. event_id .. ".json"
    -- Match devmon-watch.sh's maximum event_max_bytes (1 MiB).
    local content = read_file_limited(path, 1048576)
    if not content or content == "" then
        write_json('{"error":"event-not-found"}')
        return
    end
    http.prepare_content("application/json; charset=utf-8")
    http.header("Content-Disposition", 'attachment; filename="devmon-' .. event_id .. '.json"')
    http.write(content)
end

function action_mark_now()
    local http = require("luci.http")
    local dsp = require("luci.dispatcher")
    local method = http.getenv("REQUEST_METHOD") or ""
    local token = http.formvalue("token") or ""
    local auth_ok = false
    if method == "POST" and type(dsp) == "table"
        and type(dsp.context) == "table" and dsp.context.authtoken then
        auth_ok = (token == dsp.context.authtoken)
    end
    if not auth_ok then
        http.status(403, "Forbidden")
        write_json('{"queued":false,"error":"forbidden"}')
        return
    end
    os.execute("mkdir -p '" .. MARKS_DIR .. "' 2>/dev/null")
    local stamp = tostring(os.time())
    local path = MARKS_DIR .. "/mark-" .. stamp .. "-" .. tostring(math.floor((os.clock() or 0) * 1000)) .. ".req"
    local f = io.open(path, "w")
    if not f then
        write_json('{"queued":false,"error":"write-failed"}')
        return
    end
    f:write("utc=" .. stamp .. "\n")
    f:close()
    write_json('{"queued":true}')
end

-- ------------------------------------------------------------------ policy ---

local POLICY_STATUS = "/tmp/devmon/policy/status.json"
local BLOCK_STATUS = "/tmp/devmon/block/status.json"
local POLICY_RULE_LIMIT = 32
local REGISTRY_FILE = "/etc/devmon/registry.tsv"

-- Parse the DHCP lease file. Mirrors identity.lua's parse so the controller can
-- resolve a device_id the same way the engine will.
local function read_leases()
    local content = read_file_limited("/tmp/dhcp.leases", 65536) or ""
    local leases = {}
    for line in content:gmatch("[^\r\n]+") do
        local expiry, mac, ip, hostname = line:match("^(%S+)%s+(%S+)%s+(%S+)%s+(%S+)")
        if mac and ip then
            leases[#leases + 1] = { mac = mac, ip = ip, hostname = hostname }
        end
    end
    return leases
end

-- Resolve a device_id the way the engine does: lease first, registry as the
-- fallback for a device that is offline right now. Returns ip, mac, source.
local function resolve_device_rule(device_id, leases)
    local kind, value = device_id:match("^(%a+):([%w%._%-]+)$")
    if not kind then return nil, nil, "malformed" end
    if kind == "mac" then
        local wanted = value:lower()
        for _, lease in ipairs(leases) do
            if lease.mac:gsub(":", ""):lower() == wanted then
                return lease.ip, lease.mac, "lease"
            end
        end
    elseif kind == "hostname" then
        local wanted = value:lower()
        local match, count = nil, 0
        for _, lease in ipairs(leases) do
            if lease.hostname and lease.hostname:lower() == wanted then
                match = lease
                count = count + 1
            end
        end
        if count == 1 then return match.ip, match.mac, "lease" end
        if count > 1 then return nil, nil, "hostname-collision" end
    elseif kind == "ip" then
        local ip = value:gsub("%-", ".")
        for _, lease in ipairs(leases) do
            if lease.ip == ip then return ip, lease.mac, "lease" end
        end
        -- An IP anchor is the identity itself, so it stays enforceable
        -- without a lease.
        return ip, nil, "anchor"
    end
    -- Offline device: the registry keeps the last known address, and the rule
    -- is still valid config the engine will enforce once the device returns.
    local content = read_file_limited(REGISTRY_FILE, 65536) or ""
    for line in content:gmatch("[^\r\n]+") do
        local fields = {}
        for field in (line .. "\t"):gmatch("([^\t]*)\t") do
            fields[#fields + 1] = field
        end
        if fields[1] == device_id and fields[5] and fields[5] ~= "" and fields[5] ~= "-" then
            local last_mac = (fields[4] ~= "" and fields[4] ~= "-") and fields[4] or nil
            return fields[5], last_mac, "registry"
        end
    end
    return nil, nil, "device-not-present"
end

-- Every write endpoint below funnels through this. A rejected request must
-- return the same reason string the engine would produce, so the UI can never
-- accept a rule the enforcement layer would silently drop.
local function load_policy_module()
    local ok, policy = pcall(require, "devmon.policy")
    if ok and type(policy) == "table" and type(policy.parse_target) == "function" then
        return policy
    end
    return nil
end

-- Which enforcement engine is configured: "legacy" (0.8.x behaviour: the
-- separate block and shaping engines) or "net" (v0.9.0 unified engine, which
-- adds hardware download caps and kills established flows on block). The
-- planner's validation mode depends on this: a download cap that the net
-- engine will enforce must not be refused at save time, and the reasons a
-- refusal names must match the engine that will actually run.
local function configured_engine()
    local uci = require("luci.model.uci").cursor()
    local engine = tostring(uci:get("devmon", "main", "engine") or "legacy")
    if engine ~= "net" then engine = "legacy" end
    return engine
end

-- Running engines re-read UCI on reconcile. Wake that loop instead of
-- restarting collector/watch and tearing down their live network objects.
-- Legacy's optional processes only need a restart when their switch changes.
local function wake_policy_engine(engine, changed_switch, kind)
    if engine == "legacy" and changed_switch then
        os.execute("/etc/init.d/devmon restart >/dev/null 2>&1 &")
        return
    end
    local directory = engine == "net" and "/tmp/devmon/net"
        or (kind == "block" and "/tmp/devmon/block" or "/tmp/devmon/policy")
    os.execute("mkdir -p " .. directory .. " && touch " .. directory .. "/wake")
end

local function policy_write_failed()
    write_json('{"saved":false,"error":"uci-write-failed"}')
end

-- Reasons a device rule may fail planning with and still be valid saved
-- config: the engine re-resolves every cycle and enforces once the device
-- shows up. Both write paths (rules editor and device button) must accept the
-- same set, or one entry point becomes stricter than the other for no reason.
local function deferred_device_reason(rule, reason)
    return rule.device_id ~= "" and rule.target == ""
        and (reason == "device-not-present" or reason == "device-unresolved"
            or reason == "hostname-collision")
end

local function check_post_token()
    local http = require("luci.http")
    local dsp = require("luci.dispatcher")
    if (http.getenv("REQUEST_METHOD") or "") ~= "POST" then return false end
    local token = http.formvalue("token") or ""
    if type(dsp) ~= "table" or type(dsp.context) ~= "table" or not dsp.context.authtoken then
        return false
    end
    return token == dsp.context.authtoken
end

function action_policy_status()
    -- Two engines publish to two files. Merging them here is what lets the
    -- page say "shaping is fine, blocking failed" instead of showing one
    -- engine's success as the other's.
    local block_content = read_file_limited(BLOCK_STATUS, 65536)
    if not block_content or block_content == "" then
        block_content = '{"ts":0,"state":"not-running","wan_dev":"","rules_total":0,"rules_active":0,"verified":{"classes":0,"filters":0,"blocks":0},"applied":[],"devices":[],"errors":[]}'
    end
    local shaping_content = read_file_limited(POLICY_STATUS, 65536)
    if not shaping_content or shaping_content == "" then
        shaping_content = '{"ts":0,"state":"not-running","lan_dev":"","wan_dev":"","devices":[],"errors":[]}'
    end
    local uci = require("luci.model.uci").cursor()
    local block_enabled = uci:get("devmon", "block", "enabled") or "0"
    local shaping_enabled = uci:get("devmon", "policy", "enabled") or "0"
    local autorate_enabled = tostring(
        uci:get("devmon", "policy", "autorate_enabled") or "0")
    if autorate_enabled ~= "1" then autorate_enabled = "0" end
    local autorate_min = bounded_option(
        uci:get("devmon", "policy", "autorate_min_kbit"),
        20000, 1000, 1000000)
    local autorate_max = bounded_option(
        uci:get("devmon", "policy", "autorate_max_kbit"),
        150000, 1001, 1000000)
    local autorate_rtt_threshold = bounded_option(
        uci:get("devmon", "policy", "autorate_rtt_threshold_ms"),
        15, 5, 1000)
    local autorate_refractory = bounded_option(
        uci:get("devmon", "policy", "autorate_refractory_s"),
        60, 10, 3600)
    if autorate_max <= autorate_min then
        autorate_min = 20000
        autorate_max = 150000
    end
    local leases = read_leases()
    local rules = {}
    local policy = load_policy_module()
    local engine = configured_engine()
    local clock = os.date("*t")
    local weekday = (clock.wday + 5) % 7 + 1
    uci:foreach("devmon", "rule", function(section)
        local device_id = tostring(section.device_id or ""):gsub('[^%w%.:%-%_]', "")
        local target = tostring(section.target or ""):gsub("[^0-9%./%-]", "")
        -- The device-row badge is decided by kernel readback, so the browser
        -- needs the same address the engine would plan this rule against.
        -- Empty means "not resolvable right now"; the UI then shows the block
        -- as configured-but-not-enforced instead of pretending it is active.
        local resolved_ip = ""
        local resolved_mac, resolve_error = "", nil
        if device_id ~= "" and target == "" then
            local ip, mac, source = resolve_device_rule(tostring(section.device_id or ""), leases)
            if ip then resolved_ip = tostring(ip):gsub("[^0-9%.]", "") end
            resolved_mac = mac or ""
            if not ip then resolve_error = source end
        end
        local raw = {}
        for key, value in pairs(section) do raw[key] = value end
        raw.index = #rules
        raw.resolved_ip, raw.resolved_mac, raw.resolve_error = resolved_ip, resolved_mac, resolve_error
        local planned, plan_error
        if policy then planned, plan_error = policy.plan_rule(raw, clock.hour * 60 + clock.min, weekday, engine)
        else plan_error = "policy-module-unavailable" end
        local selectors = {}
        if planned and planned.active and planned.blocks_internet and block_enabled == "1" then
            for _, block in ipairs(planned.target.blocks) do
                selectors[#selectors + 1] = '{"cidr":"' .. json_escape(block.text)
                    .. '","mac":"' .. json_escape(planned.resolved_mac or "-") .. '"}'
            end
        end
        rules[#rules + 1] = string.format(
            '{"name":"%s","enable":"%s","target":"%s","device_id":"%s","resolved_ip":"%s","down_kbit":"%s","up_kbit":"%s","block":"%s","time_start":"%s","time_end":"%s","days":"%s","block_selectors":[%s],"plan_error":"%s"}',
            tostring(section.name or ""):gsub('[^%w%s._@-]', ""),
            tostring(section.enable or "0"):gsub("[^01]", ""),
            target,
            device_id,
            resolved_ip,
            tostring(section.down_kbit or "0"):gsub("%D", ""),
            tostring(section.up_kbit or "0"):gsub("%D", ""),
            tostring(section.block or "0"):gsub("[^01]", ""),
            tostring(section.time_start or "00:00"):gsub("[^0-9:]", ""),
            tostring(section.time_end or "00:00"):gsub("[^0-9:]", ""),
            tostring(section.days or "0"):gsub("[^0-9,]", ""),
            table.concat(selectors, ","), json_escape(plan_error or ""))
    end)
    write_json('{"engine":"' .. configured_engine() .. '"'
        .. ',"block_enabled":"' .. block_enabled:gsub("[^01]", "") .. '"'
        .. ',"shaping_enabled":"' .. shaping_enabled:gsub("[^01]", "") .. '"'
        .. ',"autorate_config":{"enabled":"' .. autorate_enabled
        .. '","min_kbit":' .. tostring(autorate_min)
        .. ',"max_kbit":' .. tostring(autorate_max)
        .. ',"rtt_threshold_ms":' .. tostring(autorate_rtt_threshold)
        .. ',"refractory_s":' .. tostring(autorate_refractory) .. '}'
        .. ',"rules":[' .. table.concat(rules, ",") .. ']'
        .. ',"runtime":' .. block_content
        .. ',"shaping":' .. shaping_content .. "}")
end

-- The registry as the device table wants it: one row per device with the
-- anchor, the address it currently holds, and how far that anchor can be
-- trusted. Validation mirrors identity.lua because the controller may run
-- before the module is present on an upgraded box.
local REGISTRY_FIELD_COUNT = 9

function action_identity_status()
    local content = read_file_limited(REGISTRY_FILE, 65536) or ""
    local devices = {}
    for line in content:gmatch("[^\r\n]+") do
        local fields = {}
        for field in (line .. "\t"):gmatch("([^\t]*)\t") do
            fields[#fields + 1] = field
        end
        if #fields >= REGISTRY_FIELD_COUNT and fields[1] ~= "" then
            local function clean(value)
                return tostring(value or ""):gsub('[^%w%.:%-%_]', "")
            end
            devices[#devices + 1] = string.format(
                '{"device_id":"%s","anchor_kind":"%s","anchor_value":"%s",'
                .. '"last_mac":"%s","last_ip":"%s","hostname":"%s",'
                .. '"first_seen":%s,"last_seen":%s,"mac_history_count":%s}',
                clean(fields[1]), clean(fields[2]), clean(fields[3]),
                clean(fields[4]), clean(fields[5]), clean(fields[6]),
                fields[7]:gsub("%D", "") or "0",
                fields[8]:gsub("%D", "") or "0",
                fields[9]:gsub("%D", "") or "1")
        end
    end
    write_json('{"devices":[' .. table.concat(devices, ",") .. "]}")
end

-- Read-only: expands one target expression so the UI can show exactly which
-- prefixes would reach the kernel before anything is saved.
function action_policy_preview()
    local http = require("luci.http")
    local policy = load_policy_module()
    if not policy then
        write_json('{"ok":false,"error":"policy-module-unavailable"}')
        return
    end
    local target = http.formvalue("target") or ""
    if #target > 64 then
        write_json('{"ok":false,"error":"target-too-long"}')
        return
    end
    local parsed, reason = policy.parse_target(target)
    if not parsed then
        write_json('{"ok":false,"error":"' .. tostring(reason):gsub('[^%w%-]', "") .. '"}')
        return
    end
    local blocks = {}
    for i, block in ipairs(parsed.blocks) do
        blocks[i] = '"' .. block.text .. '"'
    end
    write_json('{"ok":true,"kind":"' .. parsed.kind .. '"'
        .. ',"normalized":"' .. parsed.normalized .. '"'
        .. ',"host_bits_were_set":' .. tostring(parsed.host_bits_were_set == true)
        .. ',"addresses":' .. tostring(parsed.last - parsed.first + 1)
        .. ',"blocks":[' .. table.concat(blocks, ",") .. "]}")
end

function action_policy_save()
    local http = require("luci.http")
    if not check_post_token() then
        http.status(403, "Forbidden")
        write_json('{"saved":false,"error":"forbidden"}')
        return
    end
    local policy = load_policy_module()
    if not policy then
        write_json('{"saved":false,"error":"policy-module-unavailable"}')
        return
    end

    local enabled = (http.formvalue("enabled") == "1") and "1" or "0"
    local raw_rules = {}
    for index = 0, POLICY_RULE_LIMIT - 1 do
        local target = http.formvalue("rule." .. index .. ".target") or ""
        local device_id = http.formvalue("rule." .. index .. ".device_id") or ""
        -- An empty row is the absence of a rule, not one to validate. The
        -- editor deletes rows from its list, so "the user removed every rule"
        -- arrives here with no rule.* fields at all; appending a phantom empty
        -- row made the planner reject the whole save, which is why clearing the
        -- rules could only ever succeed by keeping a dummy rule. Skipping
        -- instead of breaking also keeps a filled row that follows a blank
        -- one instead of silently dropping it.
        if target ~= "" or device_id ~= "" then
            raw_rules[#raw_rules + 1] = {
                index = index,
                enable = (http.formvalue("rule." .. index .. ".enable") == "1") and "1" or "0",
                target = target,
                device_id = device_id:gsub('[^%w%.:%-%_]', ""),
                down_kbit = http.formvalue("rule." .. index .. ".down_kbit") or "0",
                up_kbit = http.formvalue("rule." .. index .. ".up_kbit") or "0",
                block = (http.formvalue("rule." .. index .. ".block") == "1") and "1" or "0",
                time_start = http.formvalue("rule." .. index .. ".time_start") or "00:00",
                time_end = http.formvalue("rule." .. index .. ".time_end") or "00:00",
                days = http.formvalue("rule." .. index .. ".days") or "0",
                name = http.formvalue("rule." .. index .. ".name") or "",
            }
        end
    end

    -- Validate with the planner before writing anything, so a rejected request
    -- leaves the saved configuration exactly as it was.
    local planned_rules = {}
    local warnings = {}
    local engine = configured_engine()
    local leases = read_leases()
    for _, raw_rule in ipairs(raw_rules) do
        if raw_rule.device_id ~= "" and raw_rule.target == "" then
            local resolved_ip, resolved_mac, source = resolve_device_rule(raw_rule.device_id, leases)
            if resolved_ip then
                raw_rule.resolved_ip = resolved_ip
                raw_rule.resolved_mac = resolved_mac or ""
                if source == "registry" then
                    warnings[#warnings + 1] = "device-offline"
                end
            else
                -- An unreachable device does not invalidate the rule: the
                -- engine re-resolves every cycle and enforces once it appears.
                raw_rule.resolve_error = source
                warnings[#warnings + 1] = source
            end
        end
        local planned, reason = policy.plan_rule(raw_rule, 0, 1, engine)
        local deferred = deferred_device_reason(raw_rule, reason)
        -- An offline identity may defer address resolution, never action or
        -- schedule validation. Preserve the planner's scope-error precedence.
        if deferred then
            local actions, action_reason = policy.plan_actions(raw_rule, 0, 1, engine)
            if not actions then reason = action_reason; deferred = false end
        end
        if not planned and not deferred then
            write_json('{"saved":false,"rule":' .. raw_rule.index
                .. ',"error":"' .. tostring(reason):gsub('[^%w%-]', "") .. '"}')
            return
        end
        if planned then
            planned_rules[#planned_rules + 1] = planned
        end
    end
    local first_overlap, second_overlap = policy.find_overlap(planned_rules)
    if first_overlap then
        write_json('{"saved":false,"rule":' .. second_overlap.index
            .. ',"error":"overlaps-rule-' .. first_overlap.index .. '"}')
        return
    end

    local uci = require("luci.model.uci").cursor()
    -- The rules editor's switch is the BLOCKING switch. Shaping has its own
    -- switch (devmon.policy.enabled) and is never written here, so saving a
    -- rule cannot start reshaping the whole network as a side effect.
    local was_enabled = tostring(uci:get("devmon", "block", "enabled") or "0")
    if not uci:set("devmon", "block", "enabled", enabled) then return policy_write_failed() end
    -- Replace the rule list wholesale: a partial update could leave a stale
    -- enabled rule behind that the user believes they deleted.
    local existing = {}
    uci:foreach("devmon", "rule", function(section)
        existing[#existing + 1] = section[".name"]
    end)
    for _, section_name in ipairs(existing) do
        if not uci:delete("devmon", section_name) then return policy_write_failed() end
    end
    for _, raw_rule in ipairs(raw_rules) do
        local section_name = uci:add("devmon", "rule")
        if not section_name
            or not uci:set("devmon", section_name, "enable", raw_rule.enable)
            or not uci:set("devmon", section_name, "name", tostring(raw_rule.name):gsub('[^%w%s._@-]', ""):sub(1, 32))
            or not uci:set("devmon", section_name, "target", raw_rule.target) then
            return policy_write_failed()
        end
        if raw_rule.device_id ~= "" then
            if not uci:set("devmon", section_name, "device_id", raw_rule.device_id) then return policy_write_failed() end
        end
        if not uci:set("devmon", section_name, "down_kbit", tostring(raw_rule.down_kbit))
            or not uci:set("devmon", section_name, "up_kbit", tostring(raw_rule.up_kbit))
            or not uci:set("devmon", section_name, "block", raw_rule.block)
            or not uci:set("devmon", section_name, "time_start", raw_rule.time_start)
            or not uci:set("devmon", section_name, "time_end", raw_rule.time_end)
            or not uci:set("devmon", section_name, "days", raw_rule.days) then
            return policy_write_failed()
        end
    end
    if not uci:commit("devmon") then return policy_write_failed() end

    wake_policy_engine(engine, was_enabled ~= enabled, "block")
    local warnings_json = ""
    if #warnings > 0 then
        local parts = {}
        for _, w in ipairs(warnings) do
            parts[#parts + 1] = '"' .. tostring(w):gsub('[^%w%-]', "") .. '"'
        end
        warnings_json = ',"warnings":[' .. table.concat(parts, ",") .. "]"
    end
    write_json('{"saved":true,"enabled":"' .. enabled .. '","rules":' .. #raw_rules
        .. warnings_json .. "}")
end

-- Toggle total-bandwidth shaping on its own. Kept separate from the rules
-- editor on purpose: the two switches used to be the same UCI value, which is
-- why "block one device" reshaped the whole network.
local function bounded_form_integer(http, name, current, minimum, maximum, error_code)
    local raw = http.formvalue(name)
    if raw == nil then return current, nil end
    raw = tostring(raw)
    if raw == "" or not raw:match("^%d+$") then return nil, error_code end
    local number = tonumber(raw)
    if not number or number < minimum or number > maximum
        or math.floor(number) ~= number then
        return nil, error_code
    end
    return number, nil
end

function action_shaping_save()
    local http = require("luci.http")
    if not check_post_token() then
        http.status(403, "Forbidden")
        write_json('{"saved":false,"error":"forbidden"}')
        return
    end
    local uci = require("luci.model.uci").cursor()

    local raw_enabled = http.formvalue("enabled")
    local enabled
    if raw_enabled == nil then
        enabled = tostring(uci:get("devmon", "policy", "enabled") or "0")
    elseif raw_enabled == "1" then
        enabled = "1"
    elseif raw_enabled == "0" then
        enabled = "0"
    else
        write_json('{"saved":false,"error":"bad-shaping-enabled"}')
        return
    end
    if enabled ~= "0" and enabled ~= "1" then enabled = "0" end

    local raw_autorate = http.formvalue("autorate_enabled")
    local autorate_enabled
    if raw_autorate == nil then
        autorate_enabled = tostring(
            uci:get("devmon", "policy", "autorate_enabled") or "0")
    elseif raw_autorate == "1" then
        autorate_enabled = "1"
    elseif raw_autorate == "0" then
        autorate_enabled = "0"
    else
        write_json('{"saved":false,"error":"bad-autorate-enabled"}')
        return
    end
    if autorate_enabled ~= "0" and autorate_enabled ~= "1" then
        autorate_enabled = "0"
    end

    local current_min = bounded_option(
        uci:get("devmon", "policy", "autorate_min_kbit"),
        20000, 1000, 1000000)
    local current_max = bounded_option(
        uci:get("devmon", "policy", "autorate_max_kbit"),
        150000, 1001, 1000000)
    local current_threshold = bounded_option(
        uci:get("devmon", "policy", "autorate_rtt_threshold_ms"),
        15, 5, 1000)
    local current_refractory = bounded_option(
        uci:get("devmon", "policy", "autorate_refractory_s"),
        60, 10, 3600)
    if current_max <= current_min then
        current_min = 20000
        current_max = 150000
    end

    local autorate_min, parse_error = bounded_form_integer(
        http, "autorate_min_kbit", current_min, 1000, 1000000,
        "bad-autorate-min")
    if parse_error then
        write_json('{"saved":false,"error":"' .. parse_error .. '"}')
        return
    end
    local autorate_max
    autorate_max, parse_error = bounded_form_integer(
        http, "autorate_max_kbit", current_max, 1001, 1000000,
        "bad-autorate-max")
    if parse_error then
        write_json('{"saved":false,"error":"' .. parse_error .. '"}')
        return
    end
    if autorate_max <= autorate_min then
        write_json('{"saved":false,"error":"bad-autorate-range"}')
        return
    end
    local autorate_threshold
    autorate_threshold, parse_error = bounded_form_integer(
        http, "autorate_rtt_threshold_ms", current_threshold, 5, 1000,
        "bad-autorate-threshold")
    if parse_error then
        write_json('{"saved":false,"error":"' .. parse_error .. '"}')
        return
    end
    local autorate_refractory
    autorate_refractory, parse_error = bounded_form_integer(
        http, "autorate_refractory_s", current_refractory, 10, 3600,
        "bad-autorate-refractory")
    if parse_error then
        write_json('{"saved":false,"error":"' .. parse_error .. '"}')
        return
    end

    local was_enabled = tostring(uci:get("devmon", "policy", "enabled") or "0")
    if not uci:set("devmon", "policy", "enabled", enabled)
        or not uci:set("devmon", "policy", "autorate_enabled", autorate_enabled)
        or not uci:set("devmon", "policy", "autorate_min_kbit", tostring(autorate_min))
        or not uci:set("devmon", "policy", "autorate_max_kbit", tostring(autorate_max))
        or not uci:set("devmon", "policy", "autorate_rtt_threshold_ms", tostring(autorate_threshold))
        or not uci:set("devmon", "policy", "autorate_refractory_s", tostring(autorate_refractory))
        or not uci:commit("devmon") then
        return policy_write_failed()
    end
    wake_policy_engine(configured_engine(), was_enabled ~= enabled, "shaping")
    write_json('{"saved":true,"shaping_enabled":"' .. enabled
        .. '","autorate_config":{"enabled":"' .. autorate_enabled
        .. '","min_kbit":' .. tostring(autorate_min)
        .. ',"max_kbit":' .. tostring(autorate_max)
        .. ',"rtt_threshold_ms":' .. tostring(autorate_threshold)
        .. ',"refractory_s":' .. tostring(autorate_refractory) .. '}}')
end

-- Switch the unified engine on or off. net is opt-in and legacy remains the
-- default so an upgrade never changes enforcement behaviour on its own; this
-- endpoint is the one-click path both directions, and a restart is what
-- releases the old engine's kernel objects and starts the new one.
function action_engine_save()
    local http = require("luci.http")
    if not check_post_token() then
        http.status(403, "Forbidden")
        write_json('{"saved":false,"error":"forbidden"}')
        return
    end
    local engine = tostring(http.formvalue("engine") or "")
    if engine ~= "net" and engine ~= "legacy" then
        write_json('{"saved":false,"error":"bad-engine"}')
        return
    end
    local uci = require("luci.model.uci").cursor()
    if not uci:set("devmon", "main", "engine", engine)
        or not uci:commit("devmon") then return policy_write_failed() end
    os.execute("/etc/init.d/devmon restart >/dev/null 2>&1 &")
    write_json('{"saved":true,"engine":"' .. engine .. '"}')
end

-- One-shot device action from the device table: block the device from the
-- internet, or remove its block. Edit only the matching sections so a rate
-- schedule and any unrelated rules keep their settings and section names.
function action_policy_device()
    local http = require("luci.http")
    if not check_post_token() then
        http.status(403, "Forbidden")
        write_json('{"saved":false,"error":"forbidden"}')
        return
    end
    local policy = load_policy_module()
    if not policy then
        write_json('{"saved":false,"error":"policy-module-unavailable"}')
        return
    end

    local device_id = tostring(http.formvalue("device_id") or ""):gsub('[^%w%.:%-%_]', "")
    local action = tostring(http.formvalue("action") or "")
    if device_id == "" then
        write_json('{"saved":false,"error":"missing-device"}')
        return
    end
    if action ~= "block" and action ~= "unblock" then
        write_json('{"saved":false,"error":"bad-action"}')
        return
    end

    local uci = require("luci.model.uci").cursor()
    local engine = configured_engine()
    local rules, rule_count = {}, 0
    uci:foreach("devmon", "rule", function(section)
        rule_count = rule_count + 1
        if section.device_id == device_id and (section.target or "") == "" then
            rules[#rules + 1] = section
        end
    end)

    local function has_rate(rule)
        return tonumber(rule.down_kbit or "0") ~= 0 or tonumber(rule.up_kbit or "0") ~= 0
    end
    local function write_failed()
        write_json('{"saved":false,"error":"uci-write-failed"}')
    end
    local changed = false
    if action == "block" then
        local resolved_ip, resolved_mac, source = resolve_device_rule(device_id, read_leases())
        local existing
        for _, section in ipairs(rules) do
            if section.enable == "1" or section.block == "1" then
                -- Check the saved schedule and rates even if the device is
                -- offline. The actual identity is validated below.
                local current = policy.plan_actions({
                    enable = section.enable, block = "1",
                    down_kbit = section.down_kbit, up_kbit = section.up_kbit,
                    time_start = section.time_start, time_end = section.time_end, days = section.days,
                }, 0, 1, engine)
                if current and current.day_selection.every_day
                    and current.start_minutes == current.end_minutes then
                    if current.enabled and section.block == "1" then
                        existing = section
                        break
                    elseif current.enabled or not has_rate(section) then
                        existing = existing or section
                    end
                end
            end
        end
        local intended = {
            enable = "1", name = "device-block", device_id = device_id, target = "",
            block = "1", resolved_ip = resolved_ip, resolved_mac = resolved_mac,
            resolve_error = not resolved_ip and source or nil,
        }
        local planned, reason = policy.plan_rule(intended, 0, 1, engine)
        if not planned and not deferred_device_reason(intended, reason) then
            write_json('{"saved":false,"error":"' .. tostring(reason):gsub('[^%w%-]', "") .. '"}')
            return
        end
        if existing then
            local name = existing[".name"]
            if existing.block ~= "1" then
                if not uci:set("devmon", name, "block", "1") then return write_failed() end
                changed = true
            end
            if existing.enable ~= "1" then
                if not uci:set("devmon", name, "enable", "1") then return write_failed() end
                changed = true
            end
        else
            if rule_count >= POLICY_RULE_LIMIT then
                write_json('{"saved":false,"error":"too-many-device-rules"}')
                return
            end
            local name = uci:add("devmon", "rule")
            if not name or not uci:set("devmon", name, "name", intended.name)
                or not uci:set("devmon", name, "device_id", device_id)
                or not uci:set("devmon", name, "enable", "1")
                or not uci:set("devmon", name, "block", "1")
                or not uci:set("devmon", name, "time_start", "00:00")
                or not uci:set("devmon", name, "time_end", "00:00") then
                return write_failed()
            end
            changed = true
        end
    else
        for _, section in ipairs(rules) do
            if section.block == "1" then
                local name = section[".name"]
                if has_rate(section) then
                    if not uci:set("devmon", name, "block", "0") then return write_failed() end
                elseif not uci:delete("devmon", name) then
                    return write_failed()
                end
                changed = true
            end
        end
    end

    local block_auto_enabled = action == "block" and uci:get("devmon", "block", "enabled") ~= "1"
    if block_auto_enabled then
        if not uci:set("devmon", "block", "enabled", "1") then return write_failed() end
        changed = true
    end
    if changed and not uci:commit("devmon") then return write_failed() end
    if changed then wake_policy_engine(engine, block_auto_enabled, "block") end
    write_json('{"saved":true,"action":"' .. action .. '","device":"' .. device_id .. '"'
        .. (block_auto_enabled and ',"block_auto_enabled":true' or "") .. "}")
end

-- Portal summaries must describe the outage and keep the recovery timeline.
local d = dofile(assert(arg[1]))
local dir = assert(arg[2]):gsub("\\", "/")
local function write(name, body)
    local f = assert(io.open(dir .. "/" .. name, "w"))
    f:write(body)
    f:close()
end
local function sample(ts, stage, code, state, location, kind)
    return string.format("%d\t%s\t%d\t0\t10\t%s\t%s\t%s\n",
        ts, stage, code, state, kind or "", location or "")
end
local function upstream(ts, stage, target, rc, state, rtt)
    return string.format("%d\t%s\t%s\t%d\t20\t%s\t%d\n",
        ts, stage, target, rc, state, rtt or 0)
end
local function probe(ts, mono, elapsed, kind, slot, rc, status, category,
        answers, name_s, connect_s, appconnect_s, start_s, total_s, sequence, phase,
        answer_match, generation)
    local fields = {
        ts, mono, elapsed, kind, slot, rc, status, category, answers,
        answer_match or "-",
        name_s, connect_s, appconnect_s, start_s, total_s, sequence, phase
    }
    if generation then fields[#fields + 1] = generation end
    for index, value in ipairs(fields) do fields[index] = tostring(value) end
    return table.concat(fields, "\t") .. "\n"
end
local function observation(opts)
    opts = opts or {}
    local f = {
        "1", "1000",
        tostring(opts.wan_up or 1), "192.0.2.10",
        tostring(opts.pub_ok or 0), "3",
        tostring(opts.dns_local or 0), tostring(opts.dns_upstream or 0),
        tostring(opts.http_ok or 2), tostring(opts.http_total or 2),
        "100", "16000", "0", "0", "0",
        "0.2", tostring(opts.mem_avail or 12000), opts.flags or "",
        "10", "10", tostring(opts.rtt or 0),
        tostring(opts.route or 1), "192.0.2.1", tostring(opts.gateway or 1),
        "000.28,000.28",
        tostring(opts.ip_ok or 2), tostring(opts.ip_total or 2)
    }
    return table.concat(f, "\t")
end
write("event.meta", "id=portal-fixture\nstarted_utc=2026-10-21T00:00:00Z\nend_state=recovered\nboot=synthetic-boot-id\n")
write("pre.tsv", "")
write("during.tsv", "manual mark " .. string.rep("m", 4096) .. "\n")
write("recover.tsv", "")
write("portal.tsv", sample(1, "start", 302, "login", "login-page") ..
    sample(2, "recovering", 302, "success", "redirect-success"))
write("upstream.tsv",
    upstream(1, "baseline", "192.0.2.1", 0, "ok", 2) ..
    upstream(1, "baseline", "192.0.2.2", 0, "ok", 3) ..
    upstream(3, "start", "192.0.2.1", 0, "ok", 2) ..
    upstream(3, "start", "192.0.2.2", 1, "no-reply", 0) ..
    upstream(3, "start", "secret-upstream.example", 1, "no-reply", 0) ..
    upstream(4, "recovering", "192.0.2.1", 0, "ok", 2) ..
    upstream(4, "recovering", "192.0.2.2", 0, "ok", 3))
local json = d.export_event(dir, 20000)
assert(json:find('"portal_state":"login"', 1, true), "recovery hid the login requirement")
assert(json:find('"state":"success"', 1, true), "recovery sample was lost")
assert(json:find('"upstream_state":"partial"', 1, true), "upstream summary missed the outage round")
assert(json:find('"upstream_stage":"start"', 1, true), "upstream summary used recovery")
assert(json:find('"upstream_ok":1', 1, true), "upstream ok count wrong")
assert(json:find('"upstream_total":3', 1, true), "upstream total count wrong")
assert(not json:find("192%.0%.2%.") and not json:find("secret%-upstream"),
    "upstream target identities leaked into the event export")
assert(not json:find("synthetic%-boot%-id"),
    "boot identifier leaked into the event export")
assert(json:find('"event_class":"portal-logout"', 1, true),
    "explicit portal login evidence was not classified")
assert(json:find('"stage":"baseline"', 1, true), "baseline rows were not retained")
assert(json:find('"stage":"recovering"', 1, true), "upstream recovery row was lost")

local low_budget_json, low_budget_error = d.export_event(dir, 1)
assert(low_budget_json == nil and type(low_budget_error) == "string"
    and low_budget_error:find("minimum export size", 1, true),
    "an unencodable low budget did not fail explicitly")
write("event.meta", "id=" .. string.rep("m", 40000) .. "\nend_state=recovered\n")
local oversized_meta_json, oversized_meta_error = d.export_event(dir, 32768)
assert(oversized_meta_json == nil and type(oversized_meta_error) == "string"
    and oversized_meta_error:find("minimum export size", 1, true),
    "oversized event metadata bypassed the export budget")
write("event.meta", "id=portal-fixture\nstarted_utc=2026-10-21T00:00:00Z\nend_state=recovered\nboot=synthetic-boot-id\n")
local normal_budget_json = d.export_event(dir, 32768)
assert(normal_budget_json and #normal_budget_json <= 32768
    and normal_budget_json:find('"format":"devmon-evidence"', 1, true),
    "a normal 32768-byte budget unexpectedly failed")

write("portal-fixture.json", json)
local event = assert(d.parse_event_header_file(dir .. "/portal-fixture.json"))
assert(event.portal_state == "login", "large boot/marks hid portal fields beyond the header")
assert(event.portal_stage == "start" and event.portal_code == 302)
assert(event.upstream_state == "partial" and event.upstream_stage == "start",
    "upstream summary missing from bounded event header")
assert(event.upstream_ok == 1 and event.upstream_total == 3,
    "upstream counts missing from bounded event header")
assert(event.event_class == "portal-logout", "event class missing from bounded event header")
local events = d.list_events(dir, 50)
assert(#events == 1, "actual event listing lost a file: " .. #events)
assert(events[1].portal_state == "login" and events[1].bytes == #json)

write("event.meta", "id=upstream-no-gateway\nend_state=recovered\n")
write("upstream.tsv",
    upstream(10, "start", "-", -1, "no-gateway", 0) ..
    upstream(10, "start", "192.0.2.2", 0, "ok", 3) ..
    upstream(10, "start", "192.0.2.3", 1, "no-reply", 0))
json = d.export_event(dir, 20000)
assert(json:find('"upstream_state":"partial"', 1, true)
    and json:find('"upstream_ok":1,"upstream_total":2', 1, true),
    "synthetic no-gateway context changed the count of actual upstream probes")
assert(json:find('"stage":"start","rc":%-1,"elapsed_ms":20,"state":"no%-gateway"', 1),
    "no-gateway context was removed from the upstream timeline")

local phase_dir = dir .. "/activity-phase-history"
os.execute('mkdir "' .. phase_dir .. '" 2>nul')
os.execute('mkdir "' .. phase_dir .. '/snapshots" 2>nul')
local function phase_write(name, body)
    local f = assert(io.open(phase_dir .. "/" .. name, "w"))
    f:write(body)
    f:close()
end
phase_write("event.meta",
    "id=activity-phase-history\nstarted_mono=100\nend_state=recovered\n")
phase_write("pre.tsv", "")
phase_write("during.tsv", "")
phase_write("recover.tsv", "")
phase_write("activity-phases.tsv",
    "100\tduring\n120\trecovering\n126\tduring\n140\trecovering\n145\tduring\n")
phase_write("portal.tsv", "")
phase_write("upstream.tsv", "")
phase_write("probe-dns.tsv", "")
phase_write("probe-http.tsv", "")
phase_write("activity.tsv",
    "23500\tduring\t2\t2\t1\t1\t5\t0\t0\t1\n" ..
    "30000\tduring\t2\t2\t2\t2\t5\t1\t0\t2\n" ..
    "42000\tduring\t2\t2\t1\t1\t5\t0\t1\t3\n" ..
    "47000\tduring\t2\t2\t2\t2\t5\t1\t0\t4\n")
phase_write("activity-devices.tsv",
    "sample\t1\t23500\t1700000023\t1\tduring\t1\t1\t1\t0\n" ..
    "device\t1\t1\t192.0.2.10\t02:11:22:33:44:55\tphase-device\t1\treachable\t1\t5\n")
phase_write("activity-leases.capture", "configured\n")
phase_write("activity-leases.tsv",
    "lease\t1\t23500\t1700000023\tadd\t192.0.2.11\t02:11:22:33:44:56\tphase-device\t-\t-\t01234567-89ab-cdef\t1\tduring\n")
phase_write("activity-wifi.tsv",
    "sample\t1\t23500\t1700000023\tduring\t1\t0\n" ..
    "station\t1\t23500\t1700000023\tduring\twlan0\t02:11:22:33:44:55\t25\n" ..
    "sample\t1\t30000\t1700000029\tduring\t1\t0\n" ..
    "station\t1\t30000\t1700000029\tduring\twlan0\t02:11:22:33:44:55\t25\n" ..
    "sample\t1\t42000\t1700000041\tduring\t1\t0\n" ..
    "station\t1\t42000\t1700000041\tduring\twlan0\t02:11:22:33:44:55\t25\n" ..
    "sample\t1\t47000\t1700000046\tduring\t1\t0\n" ..
    "station\t1\t47000\t1700000046\tduring\twlan0\t02:11:22:33:44:55\t25\n")
local phase_json = assert(d.export_event(phase_dir, 20000))
assert(phase_json:find('"offset_ms":23500,"phase":"recovering"', 1, true)
    and phase_json:find('"offset_ms":30000,"phase":"during"', 1, true)
    and phase_json:find('"offset_ms":42000,"phase":"recovering"', 1, true)
    and phase_json:find('"offset_ms":47000,"phase":"during"', 1, true),
    "delayed aggregate activity lost repeated recovery/outage phase boundaries\n" .. phase_json)
assert(phase_json:find('"source":"dhcp","action":"add"', 1, true)
    and phase_json:find('"phase":"recovering","source":"dhcp"', 1, true),
    "delayed DHCP notification kept its import-time phase")
assert(phase_json:find('"seq":1,"phase":"recovering"', 1, true),
    "delayed device sample kept its import-time phase")
assert(phase_json:find('"offset_ms":23500,"epoch":1700000023,"phase":"recovering"', 1, true),
    "delayed Wi-Fi sample kept its import-time phase")
assert(phase_json:find('"wifi_station_events_truncated":false', 1, true),
    "recovered phase boundaries marked the complete Wi-Fi timeline truncated")

local pre_phase_dir = dir .. "/activity-pre-phase"
os.execute('mkdir "' .. pre_phase_dir .. '" 2>nul')
local function pre_phase_write(name, body)
    local f = assert(io.open(pre_phase_dir .. "/" .. name, "w"))
    f:write(body)
    f:close()
end
pre_phase_write("event.meta",
    "id=activity-pre-phase\nstarted_mono=100\nend_state=recovered\n")
pre_phase_write("pre.tsv", "")
pre_phase_write("during.tsv", "")
pre_phase_write("recover.tsv", "")
pre_phase_write("activity-phases.tsv", "100\tduring\n")
pre_phase_write("activity.tsv",
    "-5000\tpre\t2\t2\t1\t1\t5\t0\t0\t1\n")
local pre_phase_json = assert(d.export_event(pre_phase_dir, 20000))
assert(pre_phase_json:find('"offset_ms":-5000,"phase":"pre"', 1, true),
    "pre-event activity was relabeled during when phase sidecars were absent")

local missing_phase_dir = dir .. "/activity-missing-phase"
os.execute('mkdir "' .. missing_phase_dir .. '" 2>nul')
local missing_meta = assert(io.open(missing_phase_dir .. "/event.meta", "w"))
missing_meta:write("id=activity-missing-phase\nstarted_mono=100\nend_state=recovered\n")
missing_meta:close()
local missing_during = assert(io.open(missing_phase_dir .. "/during.tsv", "w"))
missing_during:write("")
missing_during:close()
local missing_activity = assert(io.open(missing_phase_dir .. "/activity.tsv", "w"))
missing_activity:write("12000\tduring\t2\t2\t1\t1\t5\t0\t0\t1\n")
missing_activity:close()
local missing_phase_history =
    assert(io.open(missing_phase_dir .. "/activity-phases.tsv", "w"))
missing_phase_history:write("100\tduring\n105\trecovering\n")
missing_phase_history:close()
local missing_phase_marker =
    assert(io.open(missing_phase_dir .. "/activity-phase-history.missing", "w"))
missing_phase_marker:write("1\n")
missing_phase_marker:close()
local missing_phase_json = assert(d.export_event(missing_phase_dir, 20000))
assert(missing_phase_json:find('"offset_ms":12000,"phase":"during"', 1, true),
    "missing phase history was rewritten using incomplete sample sidecars")
assert(missing_phase_json:find('"phase_history_missing":true', 1, true),
    "missing phase history was not exposed with the import-time phase label")

-- Event classification is evidence-only. Each row below changes one input and
-- pins the explicit priority order used by the controller.
assert(d.classify_event({}, {observation()}, {}, nil) == "unknown",
    "ICMP-only failure with healthy HTTP/IP paths must stay unknown")
assert(d.classify_event({}, {observation({pub_ok=0, http_ok=0, ip_ok=0})}, {}, nil)
    == "beyond-gateway")
local legacy_without_route_gateway = observation({http_ok=0, ip_ok=0})
    :gsub("\t[^\t]*\t[^\t]*\t[^\t]*\t[^\t]*\t[^\t]*\t[^\t]*$", "")
assert(d.classify_event({}, {legacy_without_route_gateway}, {}, nil) == "unknown",
    "missing route/gateway columns must not be promoted to beyond-gateway")
assert(d.classify_event({}, {observation({gateway=-1, http_ok=0, ip_ok=0})}, {}, nil)
    == "unknown", "unknown gateway sentinel is not evidence of a reachable gateway")
assert(d.classify_event({}, {
    observation({gateway=-1, http_ok=0, ip_ok=0}), observation({pub_ok=3})
}, {}, nil) == "unknown", "a later gateway reply does not fill an unknown outage sample")
assert(d.classify_event({}, {observation({wan_up=0})}, {}, nil) == "wan-dhcp")
assert(d.classify_event({}, {observation({route=0})}, {}, nil) == "wan-dhcp")
local unknown_wan = observation({wan_up=-1, route=-1})
assert(d.classify_event({}, {unknown_wan}, {}, nil) == "unknown",
    "an unavailable WAN and route observation was classified as a confirmed outage")
assert(d.classify_event({}, {
    observation({wan_up=0, route=-1})
}, {}, nil) == "wan-dhcp",
    "an explicit WAN-down observation was lost when the route query was unknown")
assert(d.classify_event({}, {observation()}, {}, { "", "start", "302", "0", "10", "login" })
    == "portal-logout")
assert(d.classify_event({}, {observation()}, {},
    { "", "start", "403", "0", "10", "policy-restriction" })
    == "policy-restriction",
    "explicit policy warning was not distinguished from an authentication redirect")
assert(d.classify_event({}, {observation({wan_up=0})}, {},
    { "", "start", "403", "0", "10", "policy-restriction" })
    == "policy-restriction",
    "explicit policy warning was hidden by a concurrent inferred WAN failure")
local resource_dir = dir .. "/resource-pressure"
os.execute('mkdir "' .. resource_dir .. '" 2>nul')
os.execute('mkdir "' .. resource_dir .. '/snapshots" 2>nul')
local function resource_write(name, body)
    local f = assert(io.open(resource_dir .. "/" .. name, "w"))
    f:write(body)
    f:close()
end
resource_write("event.meta", "id=resource-pressure\nend_state=recovered\n")
resource_write("pre.tsv", "")
resource_write("during.tsv",
    observation({mem_avail=2048}) .. "\n" .. observation({mem_avail=3072}) .. "\n")
resource_write("recover.tsv", "")
resource_write("portal.tsv", "")
resource_write("upstream.tsv", "")
resource_write("probe-dns.tsv", "")
resource_write("probe-http.tsv", "")
resource_write("snapshots/fingerprint_001.txt", "")
assert(d.export_event(resource_dir, 20000):find('"event_class":"router%-resource"'),
    "actual low-memory sample values did not classify a router-resource event")
assert(d.classify_event({}, {
    observation({mem_avail=2048}),
    observation({mem_avail=4095})
}, {}, nil) == "router-resource")
assert(d.classify_event({}, {
    observation({mem_avail=2048}),
    observation({mem_avail=4096})
}, {}, nil) == "unknown",
    "one transient memory sample must not relabel an upstream event")
assert(d.classify_event({}, {observation({pub_ok=0, http_ok=0, ip_ok=0})},
    {"delta\twifi\trai0\ttx_failed\t1\n"}, nil) == "beyond-gateway",
    "tx_failed/tx_retries alone must not be treated as a Wi-Fi outage")
assert(d.classify_event({}, {observation({pub_ok=0, http_ok=0, ip_ok=0})}, {
    "wifi\trai0\t3\t100\t5\t1000\t900\t-50\t-60\t1\n",
    "wifi\trai0\t1\t101\t6\t1200\t1000\t-51\t-61\t2\n"
}, nil) == "beyond-gateway",
    "router-originated upstream failures outrank a station-count change")
assert(d.classify_event({}, {observation()}, {
    "wifi\trai0\t3\t100\t5\t1000\t900\t-50\t-60\t1\n",
    "wifi\trai0\t1\t101\t6\t1200\t1000\t-51\t-61\t2\n"
}, nil) == "local-wifi",
    "a station collapse may be local only when the router paths stayed healthy")
assert(d.classify_event({}, {observation()}, {
    "wifi\trai0\t3\t100\t5\t1000\t900\t-50\t-60\t1\tcomplete\n",
    "wifi\trai0\t1\t101\t6\t1200\t1000\t-51\t-61\t2\tincomplete\n"
}, nil) == "unknown",
    "an incomplete station dump contributed to local-Wi-Fi classification")
local incomplete_wifi_dir = dir .. "/incomplete-wifi"
os.execute('mkdir "' .. incomplete_wifi_dir .. '" 2>nul')
os.execute('mkdir "' .. incomplete_wifi_dir .. '/snapshots" 2>nul')
local function incomplete_wifi_write(name, body)
    local f = assert(io.open(incomplete_wifi_dir .. "/" .. name, "w"))
    f:write(body)
    f:close()
end
incomplete_wifi_write("event.meta", "id=incomplete-wifi\nend_state=recovered\n")
incomplete_wifi_write("pre.tsv", "")
incomplete_wifi_write("during.tsv", observation() .. "\n")
incomplete_wifi_write("recover.tsv", "")
incomplete_wifi_write("portal.tsv", "")
incomplete_wifi_write("upstream.tsv", "")
incomplete_wifi_write("probe-dns.tsv", "")
incomplete_wifi_write("probe-http.tsv", "")
incomplete_wifi_write("snapshots/l2_001.txt",
    "wifi\trai0\t3\t100\t5\t1000\t900\t-50\t-60\t1\tcomplete\n")
incomplete_wifi_write("snapshots/l2_002.txt",
    "wifi\trai0\t1\t101\t6\t1200\t1000\t-51\t-61\t2\tcomplete\n" ..
    "wifi\trai1\t0\t0\t0\t0\t0\t0\t0\t0\tincomplete\n")
local incomplete_wifi_json = d.export_event(incomplete_wifi_dir, 20000)
assert(incomplete_wifi_json:find('"event_class":"unknown"', 1, true),
    "event export used an incomplete station dump to classify local Wi-Fi")
assert(d.classify_event({}, {
    observation({dns_local=124, http_ok=2, ip_ok=2})
}, {}, nil) == "dns-only", "local resolver failure with a working literal IP is DNS-only")
assert(d.classify_event({}, {observation({dns_upstream=124, http_ok=2, ip_ok=2})},
    {}, nil) == "dns-only")
assert(d.classify_event({}, {
    observation({dns_upstream=124, pub_ok=0, http_ok=0, ip_ok=0}),
    observation({dns_upstream=124, pub_ok=3, http_ok=2, ip_ok=2})
}, {}, nil) == "beyond-gateway",
    "a recovery sample must not relabel an earlier literal-IP outage as DNS-only")
assert(d.classify_event({}, {observation({dns_upstream=124, http_ok=0, ip_ok=2})},
    {}, nil) == "dns-only", "DNS failure with working literal IP remains DNS-only")
assert(d.classify_event({}, {
    observation({dns_upstream=124, http_ok=2, ip_ok=0}),
    observation({dns_upstream=0, http_ok=2, ip_ok=2})
}, {}, nil) ~= "dns-only", "DNS and literal-IP success must be contemporaneous")
assert(d.classify_event({}, {
    observation({pub_ok=0, dns_local=3, dns_upstream=3,
        http_ok=0, http_total=0, ip_ok=2})
}, {}, nil) == "unknown",
    "unmeasured DNS and HTTP values contributed outage classification")
assert(d.classify_event({}, {}, {}, nil) == "unknown")

-- HTTP login evidence survives export even if the portal itself times out.
-- New columns are absent from older package formats.
local redirect_observation = observation({pub_ok=3, http_ok=0, ip_ok=2})
    .. string.rep("\t0", 13) .. "\t2\t0"
assert(d.classify_event({}, {redirect_observation}, {}, nil) == "portal-logout")
assert(d.classify_event({}, {observation()}, {}, nil, false,
    {redirect_observation}) == "portal-logout",
    "recovery-only login redirect evidence was ignored")
write("event.meta", "id=http-login\nend_state=recovered\n")
write("during.tsv", redirect_observation .. "\n")
write("portal.tsv", sample(1, "start", 0, "timeout"))
write("upstream.tsv", "")
json = d.export_event(dir, 20000)
assert(json:find('"event_class":"portal-logout"', 1, true))
assert(json:find('"http_login_redirects":2', 1, true))
assert(json:find('"ip_login_redirects":0', 1, true))
write("event.meta", "id=recovery-login\nend_state=recovered\n")
write("during.tsv", observation() .. "\n")
write("recover.tsv", redirect_observation .. "\n")
write("portal.tsv", sample(1, "start", 0, "timeout"))
json = d.export_event(dir, 20000)
assert(json:find('"event_class":"portal-logout"', 1, true),
    "recovery-only login redirect was not classified")
write("during.tsv", observation() .. string.rep("\t0", 13) .. "\n")
write("recover.tsv", "")
json = d.export_event(dir, 20000)
assert(not json:find('"http_login_redirects":', 1, true), "old samples gained invented login evidence")
assert(not json:find('"http_policy_restrictions":', 1, true), "old samples gained invented policy evidence")

-- A later successful portal check does not erase an earlier login requirement
-- from the same outage timeline.
write("event.meta", "id=portal-login-history\nend_state=recovered\n")
write("during.tsv", observation({pub_ok=0, http_ok=0, ip_ok=0}) .. "\n")
write("recover.tsv", "")
write("portal.tsv", sample(1, "start", 302, "login", "login-page") ..
    sample(2, "during", 204, "success", "success-page"))
json = d.export_event(dir, 20000)
assert(json:find('"portal_state":"success"', 1, true),
    "latest non-recovery portal state was not retained in the summary")
assert(json:find('"event_class":"portal-logout"', 1, true),
    "later portal success erased the earlier login evidence")

-- HTTP policy-restriction evidence from normal probes survives export even when
-- the portal probe itself times out.
local policy_observation = observation({pub_ok=3, http_ok=0, ip_ok=0})
    .. string.rep("\t0", 13) .. "\t0\t0\t2\t1"
assert(d.classify_event({}, {policy_observation}, {}, nil) == "policy-restriction")
write("event.meta", "id=http-policy\nend_state=recovered\n")
write("during.tsv", policy_observation .. "\n")
write("portal.tsv", sample(1, "start", 0, "timeout"))
write("upstream.tsv", "")
json = d.export_event(dir, 20000)
assert(json:find('"event_class":"policy-restriction"', 1, true))
assert(json:find('"http_policy_restrictions":2', 1, true))
assert(json:find('"ip_policy_restrictions":1', 1, true))
assert(not json:find('"http_proxy_bans":', 1, true), "old samples gained invented proxy evidence")
assert(json:find('"policy_type":"unknown"', 1, true), "old counts invented a specific policy type")

-- Proxy-ban counts are a subset of policy counts. Keep the specific notice in
-- the event header even if the portal times out or later responses recover.
local proxy_observation = policy_observation .. "\t2\t1"
write("during.tsv", proxy_observation .. "\n")
json = d.export_event(dir, 20000)
assert(json:find('"event_class":"policy-restriction"', 1, true))
assert(json:find('"http_proxy_bans":2', 1, true))
assert(json:find('"ip_proxy_bans":1', 1, true))
assert(json:find('"policy_type":"proxy-ban"', 1, true))
write("proxy-fixture.json", json)
event = assert(d.parse_event_header_file(dir .. "/proxy-fixture.json"))
assert(event.policy_type == "proxy-ban", "bounded event header lost the proxy-ban type")
write("during.tsv", policy_observation .. "\t1\t1\n")
json = d.export_event(dir, 20000)
assert(json:find('"policy_type":"mixed"', 1, true), "different policy notices were conflated")
write("during.tsv", policy_observation .. "\t0\t0\n")
json = d.export_event(dir, 20000)
assert(json:find('"policy_type":"share-restriction"', 1, true))
write("during.tsv", "")
write("recover.tsv", proxy_observation .. "\n" .. observation() .. "\n")
json = d.export_event(dir, 20000)
assert(json:find('"policy_type":"proxy-ban"', 1, true), "recovery-only proxy evidence was lost")
write("recover.tsv", "")
write("portal.tsv", sample(1, "start", 200, "policy-restriction", "", "proxy-ban") ..
    sample(2, "during", 302, "success", "redirect-success"))
json = d.export_event(dir, 20000)
assert(json:find('"portal_state":"success"', 1, true))
assert(json:find('"policy_type":"proxy-ban"', 1, true), "later portal success erased the ban notice")
assert(json:find('"kind":"proxy-ban"', 1, true))
write("portal.tsv", sample(1, "start", 200, "policy-restriction", "", "proxy-ban"))
json = d.export_event(dir, 20000)
write("proxy-fixture.json", json)
event = assert(d.parse_event_header_file(dir .. "/proxy-fixture.json"))
assert(event.portal_kind == "proxy-ban", "portal notice kind was missing from the event list")
assert(not json:find("代理上网行为", 1, true), "raw proxy-ban dialog leaked into export")
write("portal.tsv", sample(1, "start", 0, "timeout"))
write("during.tsv", observation({http_ok=0, ip_ok=0}) .. "\n")
write("recover.tsv", observation({pub_ok=3, http_ok=0}) ..
    string.rep("\t0", 15) .. "\t1\t0\n" .. observation({pub_ok=3}) .. "\n")
json = d.export_event(dir, 20000)
assert(json:find('"portal_state":"timeout"', 1, true))
assert(json:find('"http_policy_restrictions":1', 1, true))
assert(json:find('"event_class":"policy-restriction"', 1, true),
    "policy warning observed only in recovery was omitted from the event class")
write("recover.tsv", "")
write("during.tsv", "")

-- Retain first and recent samples even after two hours at the default interval.
local rows = {sample(1, "start", 302, "success", "redirect-success")}
for i = 2, 130 do
    rows[#rows + 1] = sample(i, "during", 302, "success", "redirect-success")
end
rows[#rows + 1] = sample(131, "during", 0, "timeout")
rows[#rows + 1] = sample(132, "recovering", 302, "success", "redirect-success")
write("portal.tsv", table.concat(rows))
write("event.meta", "id=long-portal\nend_state=recovered\n")
write("during.tsv", "")
json = d.export_event(dir, 100000)
assert(json:find('"portal_state":"timeout"', 1, true), "long event summary stopped at sample 120")
assert(json:find('"ts":1,"stage":"start"', 1, true), "first portal sample was discarded")
assert(json:find('"ts":132,"stage":"recovering"', 1, true), "last portal sample was discarded")
local samples = 0
-- Portal rows are the only ones carrying "code"; upstream rows also have
-- elapsed_ms, so counting that key would mix the two timelines.
for _ in json:gmatch('"code":') do samples = samples + 1 end
assert(samples == 120, "portal timeline is not capped at 120 samples: " .. samples)

json = d.export_event(dir, 2000)
assert(#json <= 2000, "portal truncation exceeded event budget")
assert(json:find('"ts":1,"stage":"start"', 1, true), "budget trim lost start")
assert(json:find('"ts":132,"stage":"recovering"', 1, true), "budget trim lost recovery")

write("portal.tsv", "")
write("upstream.tsv", "")
os.remove(dir .. "/probe-dns.tsv")
os.remove(dir .. "/probe-http.tsv")
json = d.export_event(dir, 20000)
assert(json:find('"portal":[]', 1, true), "old events became unreadable")
assert(json:find('"portal_state":""', 1, true))
assert(json:find('"upstream":[]', 1, true), "events without upstream data became unreadable")
assert(json:find('"dns":[]', 1, true) and json:find('"http":[]', 1, true),
    "legacy events without probe rows must still export")
assert(json:find('"probe_truncated":false', 1, true),
    "missing legacy probe files were incorrectly reported as truncated")
assert(not json:find('"wifi_station_events_', 1, true),
    "legacy events without Wi-Fi sidecars gained empty Wi-Fi fields")

-- A bounded event source must retain both its first observation and its
-- newest observation while reporting that the source was cut.
local long_during_rows = {}
for sequence = 1, 2401 do
    local rtt = 0
    if sequence == 1 then rtt = 101 end
    if sequence == 2401 then rtt = 909 end
    long_during_rows[#long_during_rows + 1] = observation({rtt=rtt})
end
local long_recover_rows = {}
for sequence = 1, 601 do
    local rtt = 0
    if sequence == 1 then rtt = 1901 end
    if sequence == 601 then rtt = 9601 end
    long_recover_rows[#long_recover_rows + 1] = observation({rtt=rtt})
end
write("event.meta", "id=bounded-tail\nend_state=recovered\n")
write("during.tsv", table.concat(long_during_rows, "\n") .. "\n")
write("recover.tsv", table.concat(long_recover_rows, "\n") .. "\n")
json = d.export_event(dir, 5000000)
assert(json:find('"pub_rtt_ms":101', 1, true)
    and json:find('"pub_rtt_ms":909', 1, true),
    "a long during source lost its first or newest observation")
assert(json:find('"pub_rtt_ms":1901', 1, true)
    and json:find('"pub_rtt_ms":9601', 1, true),
    "a long recovery source lost its first or newest observation")
assert(json:find('"truncated":true', 1, true),
    "bounded during/recovery sources did not report truncation")

-- A later successful portal sample must not erase an earlier explicit policy
-- page from the event classification. The response body is never exported.
write("event.meta", "id=policy-warning\nend_state=recovered\n")
write("during.tsv", observation() .. "\n")
write("portal.tsv", sample(10, "start", 403, "policy-restriction") ..
    sample(11, "during", 302, "success", "redirect-success") ..
    sample(12, "recovering", 302, "success", "redirect-success"))
json = d.export_event(dir, 20000)
assert(json:find('"event_class":"policy-restriction"', 1, true),
    "later successful portal probes erased the policy warning classification")
assert(json:find('"state":"policy-restriction"', 1, true),
    "portal timeline omitted the classified warning sample")
assert(not json:find("根据安全策略", 1, true), "portal body text leaked into event export")
assert(d.classify_event({}, {observation()}, {},
    { "", "start", "403", "0", "10", "unexpected" }) == "unknown",
    "a generic HTTP 403 was misclassified as a policy restriction")
local long_policy_rows = {}
local unique_policy_row = observation({pub_ok=0, http_ok=0, ip_ok=0})
    .. string.rep("\t0", 13) .. "\t0\t0\t1\t0"
for sequence = 1, 2401 do
    long_policy_rows[#long_policy_rows + 1] =
        sequence == 2400 and unique_policy_row or observation()
end
local long_policy_dir = dir .. "/long-policy-warning"
os.execute('mkdir "' .. long_policy_dir .. '" 2>nul')
os.execute('mkdir "' .. long_policy_dir .. '/snapshots" 2>nul')
local function long_policy_write(name, body)
    local f = assert(io.open(long_policy_dir .. "/" .. name, "w"))
    f:write(body)
    f:close()
end
long_policy_write("event.meta", "id=long-policy-warning\nend_state=recovered\n")
long_policy_write("pre.tsv", "")
long_policy_write("during.tsv", table.concat(long_policy_rows, "\n") .. "\n")
long_policy_write("recover.tsv", "")
long_policy_write("portal.tsv", "")
long_policy_write("upstream.tsv", "")
long_policy_write("probe-dns.tsv", "")
long_policy_write("probe-http.tsv", "")
long_policy_write("snapshots/fingerprint_001.txt", "")
local long_policy_json = d.export_event(long_policy_dir, 5000000)
assert(long_policy_json:find('"event_class":"policy-restriction"', 1, true),
    "the unique middle policy sample was lost when the event source was bounded")
assert(long_policy_json:find('"truncated":true', 1, true),
    "the long event did not report that its source was bounded")
write("event.meta", "id=snapshot-budget\nend_state=recovered\n")
write("pre.tsv", "")
write("during.tsv", observation() .. "\n")
write("recover.tsv", "")
write("portal.tsv", "")
write("upstream.tsv", "")
write("probe-dns.tsv", "")
write("probe-http.tsv", "")
os.execute('mkdir "' .. dir .. '/snapshots" 2>nul')
write("snapshots/00-wan-capture.txt", "wan-capture\tstate=ok\n")
write("snapshots/fingerprint_001.txt",
    "meta\tfingerprint-summary\tprobe-ua-omitted\tlower-bound\n" ..
    "cache\tmono=12345\tage_s=1\trefresh_s=60\n" ..
    "ua2f\tenabled=1\tprocesses=1\tnfqueue=present\tcustom_ua=private-UA\thttp_ua_match=omitted\n" ..
    "http\tua_state=omitted\n" ..
    "ttl\tstate=active\tvalue=128\n" ..
    "offload\tflow=0\thw=0\thnat=present\tcoverage=lower-bound\n")
write("snapshots/snap_001.txt",
    "utc=2026-10-21T00:00:00Z mono=12345\n" ..
    "# top sources (original direction, first src= per entry)\n" ..
    "8 src=192.0.2.10\n" ..
    "# tcp states\n" ..
    "7 ESTABLISHED\n" ..
    "# top original dports\n" ..
    "9 443\n" ..
    "# recent system log (filtered)\n" ..
    "network connected ssid=PrivateSSID host=router-private.example url=https://private.example/a?token=secret\n" ..
    "fast-rtt-error\t123\t45\tclock-jump\n")
write("snapshots/00-wan-capture.txt",
    "wan-capture\tstate=finished\tstarted=2026-10-21T00:00:00Z\tseconds=12\trc=0\tdev=eth1\n" ..
    "scope\tipv4-icmp-echo-only\tmax_packets=96\tsnaplen=96\tpacket-socket-not-wire-proof\n" ..
    "12.345 IP 192.0.2.10 > 203.0.113.53: ICMP echo request, id 1, seq 1\n" ..
    "12 packets captured\n12 packets received by filter\n0 packets dropped by kernel\n")
local l2_snapshot =
    "meta\tl2-snapshot\t1\t2026-10-21T00:00:00Z\t12345\trouter-lan-not-upstream network-wan\n" ..
    "net\teth1\t1000\t10\t1\t2\t0\t0\t0\t0\t2000\t20\t3\t4\t0\t0\t0\t0\n" ..
    "softnet\t0\t1\t2\t3\n" ..
    "arp\tbr-lan\t0x2\t3\n" ..
    "fdb\tbrctl\tport1\tdynamic\t4\n" ..
    "wifi\trai0\t3\t4\t5\t1000\t900\t-50\t-60\t1\t2\n" ..
    "wifistation\trai0\t02:11:22:33:44:55\t10\t-50\n" ..
    "station-join\trai0\t02:11:22:33:44:55\n" ..
    "delta\twifi\trai0\ttx_failed\t1\n"
write("snapshots/l2_001.txt", l2_snapshot)
write("snapshots/l2_002.txt", l2_snapshot)
json = d.export_event(dir, 2500)
assert(#json <= 2500, "fingerprint retention exceeded the event budget")
assert(json:find("fingerprint-summary", 1, true),
    "budget trimming discarded the compact fingerprint")
assert(json:find("probe-ua-omitted", 1, true) and json:find("ua_state=omitted", 1, true),
    "export lost the distinction between omitted UA and a positive UA match")
assert(json:find("enabled=1", 1, true) and json:find("nfqueue=present", 1, true)
    and not json:find("private%-UA"),
    "fingerprint summary did not retain safe state or leaked configured user agent")
assert(json:find("wan-capture", 1, true),
    "budget trimming discarded the opening WAN evidence")
assert(json:find("packets_captured=12", 1, true),
    "sanitized capture counters were not retained")
assert(json:find("conntrack-sources\\tentries=1\\tconnections=8", 1, true),
    "snapshot conntrack counts were not retained")
assert(json:find("tcp-state\\tESTABLISHED\\t7", 1, true),
    "snapshot TCP states were not retained")
assert(json:find("wifi\\taggregate\\t3", 1, true),
    "aggregate Wi-Fi activity was not retained: " .. json)
assert(json:find("station-changes\\tjoins=1", 1, true),
    "station activity changes were not retained")
assert(not json:find("192%.0%.2%.") and not json:find("203%.0%.113%.")
    and not json:find("eth1") and not json:find("br%-lan")
    and not json:find("PrivateSSID") and not json:find("router%-private")
    and not json:find("private%.example") and not json:find("token=secret"),
    "snapshot export leaked addresses, SSIDs or URLs: " .. json)
local fast_error_dir = dir .. "/fast-rtt-error"
os.execute('mkdir "' .. fast_error_dir .. '" 2>nul')
os.execute('mkdir "' .. fast_error_dir .. '/snapshots" 2>nul')
local function fast_error_write(name, body)
    local f = assert(io.open(fast_error_dir .. "/" .. name, "w"))
    f:write(body)
    f:close()
end
fast_error_write("event.meta", "id=fast-rtt-error\nend_state=recovered\n")
fast_error_write("pre.tsv", "")
fast_error_write("during.tsv", "")
fast_error_write("recover.tsv", "")
fast_error_write("portal.tsv", "")
fast_error_write("upstream.tsv", "")
fast_error_write("probe-dns.tsv", "")
fast_error_write("probe-http.tsv", "")
fast_error_write("snapshots/snap_001.txt",
    "fast-rtt-error\t1700000000\t3\tclock-jump\n" ..
    "fast-rtt-error\t1700000001\t3\tssid=PrivateSSID\n" ..
    "# recent system log (filtered)\n" ..
    "fast-rtt-error\t1700000002\t3\tpoll\n" ..
    "network host=router-private.example token=secret\n")
local fast_error_json = d.export_event(fast_error_dir, 20000)
assert(fast_error_json:find(
    "fast-rtt-error\\tts=1700000000\\trc=3\\treason=clock-jump", 1, true),
    "bounded quick RTT failure evidence was lost from the event export")
assert(not fast_error_json:find("ssid=PrivateSSID", 1, true)
    and not fast_error_json:find("router%-private")
    and not fast_error_json:find("token=secret"),
    "quick RTT sanitization retained an unapproved reason or system log text")
assert(json:find('"truncated":true', 1, true),
    "snapshot trimming was not reported")
local wifi_detail_dir = dir .. "/wifi-detail-budget"
os.execute('mkdir "' .. wifi_detail_dir .. '" 2>nul')
os.execute('mkdir "' .. wifi_detail_dir .. '/snapshots" 2>nul')
local function wifi_detail_write(name, body)
    local f = assert(io.open(wifi_detail_dir .. "/" .. name, "w"))
    f:write(body)
    f:close()
end
wifi_detail_write("event.meta", "id=wifi-detail-budget\nend_state=recovered\n")
wifi_detail_write("pre.tsv", "")
wifi_detail_write("during.tsv", "")
wifi_detail_write("recover.tsv", "")
wifi_detail_write("portal.tsv", "")
wifi_detail_write("upstream.tsv", "")
wifi_detail_write("probe-dns.tsv", "")
wifi_detail_write("probe-http.tsv", "")
wifi_detail_write("snapshots/fingerprint_001.txt",
    "meta\tfingerprint-summary\tprobe-ua-omitted\tlower-bound\n")
wifi_detail_write("snapshots/l2_001.txt",
    "wifi\trai0\t3\t4\t5\t1000\t900\t-50\t-60\t1\t2\n" ..
    "wifistation\trai0\t02:11:22:33:44:55\t10\t-50\n" ..
    "station-join\trai0\t02:11:22:33:44:55\n")
local wifi_detail_json = d.export_event(wifi_detail_dir, 4096)
assert(#wifi_detail_json <= 4096
    and wifi_detail_json:find("rai0", 1, true)
    and wifi_detail_json:find("wifi-station\\trai0\\t02:11:22:33:44:55", 1, true)
    and wifi_detail_json:find("station-join\\trai0\\t02:11:22:33:44:55", 1, true),
    "Wi-Fi station identity or join observation was not retained when the budget allowed it")

local short_during_dir = dir .. "/short-during-budget"
os.execute('mkdir "' .. short_during_dir .. '" 2>nul')
local function short_during_write(name, body)
    local f = assert(io.open(short_during_dir .. "/" .. name, "w"))
    f:write(body)
    f:close()
end
short_during_write("event.meta", "id=short-during-budget\nend_state=recovered\n")
short_during_write("pre.tsv", "")
short_during_write("during.tsv",
    observation({rtt=101}) .. "\n" .. observation({rtt=202}) .. "\n" ..
    observation({rtt=303}) .. "\n")
short_during_write("recover.tsv", "")
short_during_write("portal.tsv", "")
short_during_write("upstream.tsv", "")
short_during_write("probe-dns.tsv", "")
short_during_write("probe-http.tsv", "")
os.execute('mkdir "' .. short_during_dir .. '/snapshots" 2>nul')
short_during_write("snapshots/fingerprint_001.txt", "")
local short_during_json = d.export_event(short_during_dir, 1600)
assert(#short_during_json <= 1600,
    "three during samples exceeded their small export budget")
assert(short_during_json:find('"pub_rtt_ms":101', 1, true)
    and short_during_json:find('"pub_rtt_ms":303', 1, true),
    "three-row byte trimming discarded the first or latest during sample")
assert(short_during_json:find('"truncated":true', 1, true),
    "three-row byte trimming did not report truncation")

local compact_dir = dir .. "/compact-budget"
os.execute('mkdir "' .. compact_dir .. '" 2>nul')
os.execute('mkdir "' .. compact_dir .. '/snapshots" 2>nul')
local function compact_write(name, body)
    local target = compact_dir .. "/" .. name
    local parent = target:match("^(.*)/[^/]+$")
    if parent then os.execute('mkdir "' .. parent .. '" 2>nul') end
    local f = assert(io.open(target, "w"))
    f:write(body)
    f:close()
end
compact_write("event.meta", "id=single-compact-snapshot-budget\nend_state=recovered\n")
compact_write("pre.tsv", "")
compact_write("during.tsv", "")
compact_write("recover.tsv", "")
compact_write("portal.tsv", "")
compact_write("upstream.tsv", "")
compact_write("probe-dns.tsv", "")
compact_write("probe-http.tsv", "")
compact_write("activity.tsv", "")
compact_write("activity-devices.tsv", "")
compact_write("activity-leases.tsv", "")
compact_write("activity-wifi.tsv", "")
compact_write("snapshots/00-wan-capture.txt", "")
compact_write("snapshots/fingerprint_001.txt", "")
local oversized_compact_snapshot = {}
for aggregate_index = 1, 180 do
    oversized_compact_snapshot[#oversized_compact_snapshot + 1] =
        string.format("wifi-set\tap\t%d\t%d", aggregate_index, aggregate_index + 1)
end
compact_write("snapshots/l2_001.txt", table.concat(oversized_compact_snapshot, "\n") .. "\n")
local compact_snapshot_budget = 1800
json = d.export_event(compact_dir, compact_snapshot_budget)
assert(#json <= compact_snapshot_budget,
    "a single compact snapshot exceeded the event export byte budget")
assert(json:find('"truncated":true', 1, true)
    and json:find('"snapshots":[]', 1, true),
    "dropping an oversized compact snapshot was not reported")

-- Per-target probe rows distinguish local resolver and upstream DNS results,
-- HTTP phases, and recovery without exporting endpoint identities or answers.
write("event.meta", "id=probe-timeline\nend_state=recovered\n")
write("pre.tsv", "")
write("during.tsv", "")
write("recover.tsv", "")
write("portal.tsv", "")
write("upstream.tsv", "")
write("probe-dns.tsv",
    probe(100, "10.100", 4, "dns-local", 1, 0, "-", "success", 2,
        "-", "-", "-", "-", "-", 1, "pre", "unknown") ..
    probe(100, "10.105", 5, "dns-upstream", 1, 0, "-", "success", 1,
        "-", "-", "-", "-", "-", 1, "pre", "different") ..
    probe(101, "11.100", 1000, "dns-local", 1, 124, "-", "timeout", "-",
        "-", "-", "-", "-", "-", 2, "during", "unknown") ..
    probe(101, "11.105", 6, "dns-upstream", 1, 0, "-", "no-answer", 0,
        "-", "-", "-", "-", "-", 2, "during", "unknown") ..
    probe(102, "12.100", 4, "dns-local", 1, 0, "-", "success", 2,
        "-", "-", "-", "-", "-", 3, "recovering", "unknown") ..
    probe(102, "12.105", 4, "dns-upstream", 1, 0, "-", "success", 2,
        "-", "-", "-", "-", "-", 3, "recovering", "same") ..
    probe(103, "13.100", 4, "dns-local", 1, 0, "-", "success", 2,
        "-", "-", "-", "-", "-", 4, "pre", "unknown", "watch.generation.fixture0001"))
write("probe-http.tsv",
    probe(100, "10.200", 35, "http", 1, 0, 204, "http-response", "-",
        0.001, 0.002, 0.003, 0.020, 0.025, 1, "pre") ..
    probe(101, "11.200", 5000, "ip-http", 1, 7, "-", "tcp-connect", "-",
        0.001, "-", "-", "-", "-", 2, "during") ..
    probe(102, "12.200", 42, "http", 1, 0, 200, "http-response", "-",
        0.001, 0.002, 0.004, 0.025, 0.032, 3, "recovering"))
json = d.export_event(dir, 20000)
assert(json:find('"type":"dns-local"', 1, true)
    and json:find('"type":"dns-upstream"', 1, true)
    and json:find('"seq":4', 1, true),
    "valid 17-column and generation-tagged DNS probe rows were not exported")
assert(not json:find("watch.generation", 1, true),
    "internal DNS generation metadata leaked into the event export")
assert(json:find('"answers":2', 1, true) and json:find('"answers":1', 1, true),
    "DNS answer counts did not distinguish the local and upstream results")
assert(json:find('"answers_match":"same"', 1, true)
    and json:find('"answers_match":"different"', 1, true)
    and json:find('"answers_match":"unknown"', 1, true),
    "DNS answer comparison completion state was not exported from the valid probe schema")
assert(json:find('"phase":"recovering"', 1, true),
    "valid DNS probe rows lost the recovery phase")
assert(json:find('"category":"timeout"', 1, true)
    and json:find('"category":"no-answer"', 1, true)
    and json:find('"phase":"during"', 1, true)
    and json:find('"phase":"recovering"', 1, true),
    "DNS failure or recovery phase was lost")
assert(json:find('"time_namelookup_s":0.001000', 1, true)
    and json:find('"time_connect_s":0.002000', 1, true)
    and json:find('"time_appconnect_s":0.003000', 1, true)
    and json:find('"time_starttransfer_s":0.020000', 1, true)
    and json:find('"time_total_s":0.025000', 1, true),
    "HTTP DNS/connect/TLS/first-byte/total timings were incomplete")
assert(json:find('"category":"tcp-connect"', 1, true),
    "HTTP TCP connection failure was lost")
assert(not json:find("probe%.test") and not json:find("192%.0%.2%."),
    "probe endpoint names or answer addresses leaked into the export")
assert(json:find('"probe_truncated":false', 1, true))

write("activity.tsv",
    "-10000\tpre\t4\t3\t1\t1\t8\t0\t0\t10\n" ..
    "700000\tduring\t4\t3\t2\t1\t9\t1\t0\t11\n")
write("activity-devices.tsv", table.concat({
    "sample\t1\t-30000\t1700000000\t20\tpre\t3\t3\t1\t0",
    "device\t1\t20\t192.0.2.20\t02:11:22:33:44:55\tconsole-one\t1\treachable\t1\t4",
    "device\t1\t20\t192.0.2.21\t02:11:22:33:44:56\tphone-one\t1\tstale\t0\t0",
    "device\t1\t20\t192.0.2.22\t-\tunknown-device\t0\tnone\t1\t1",
    "sample\t1\t0\t1700000030\t206\tduring\t3\t3\t1\t0",
    "device\t1\t206\t192.0.2.20\t02:11:22:33:44:55\tconsole-one\t1\treachable\t1\t7",
    "device\t1\t206\t192.0.2.22\t-\tunknown-device\t0\tnone\t1\t0",
    "device\t1\t206\t192.0.2.23\t02:11:22:33:44:57\tlaptop-one\t1\treachable\t1\t0",
    "sample\t1\t30000\t1700000060\t500\trecovering\t3\t3\t1\t0",
    "device\t1\t500\t192.0.2.20\t02:11:22:33:44:55\tconsole-one\t1\treachable\t1\t1",
    "device\t1\t500\t192.0.2.23\t02:11:22:33:44:57\tlaptop-one\t1\treachable\t0\t0",
    "device\t1\t500\t192.0.2.24\t02:11:22:33:44:58\tnew-device\t1\treachable\t1\t1"
}, "\n") .. "\n")
json = d.export_event(dir, 20000)
assert(json:find('"offset_ms":700000', 1, true),
    "activity rows beyond ten minutes were discarded from a long event")
assert(json:find('"truncated":false', 1, true),
    "valid long-event activity was incorrectly marked truncated")

write("activity.tsv",
    "-10000\tpre\t4\t3\t1\t1\t8\t0\t0\t10\n" ..
    "5000\tduring\t4\t3\t2\t1\t9\t1\t0\t11\n" ..
    "25000\trecovering\t4\t3\t1\t0\t0\t0\t1\t12\n")
json = d.export_event(dir, 20000)
assert(json:find('"activity":{"state":"recorded"', 1, true),
    "aggregate activity timeline was not exported")
assert(json:find('"phase":"pre"', 1, true)
    and json:find('"phase":"during"', 1, true)
    and json:find('"phase":"recovering"', 1, true),
    "activity timeline phases were lost")
assert(json:find('"joins":1', 1, true) and json:find('"leaves":1', 1, true),
    "aggregate join/leave changes were lost")
assert(json:find('"activity_devices":{"state":"recorded"', 1, true),
    "identified device activity was not exported")
assert(json:find('"ip":"192.0.2.20"', 1, true)
    and json:find('"mac":"02:11:22:33:44:55"', 1, true)
    and json:find('"hostname":"console-one"', 1, true)
    and json:find('"neighbor":"reachable"', 1, true)
    and json:find('"connections":7', 1, true),
    "device identity and connection-state fields were lost: " .. json)
assert(json:find('"kind":"changed"', 1, true)
    and json:find('"kind":"unobserved"', 1, true)
    and json:find('"kind":"observed"', 1, true)
    and json:find('"kind":"changed"') and not json:find("198%.51%.100%."),
    "device change observations were not derived from adjacent complete samples")
assert(json:find('"seq":206', 1, true) and json:find('"seq":500', 1, true),
    "activity sampling incorrectly requires collector sequence numbers to be consecutive")
assert(json:find("station%-join\\trai0\\t02:11:22:33:44:55"),
    "Wi-Fi station MAC or access change was not retained")

write("activity-leases.tsv",
    "queue\t1\t01234567-89ab-cdef\t3\n" ..
    "lease\t1\t1125\t1700000031\tadd\t192.0.2.25\t02:11:22:33:44:60\tarriving-device\t-\t-\t01234567-89ab-cdef\t1\tduring\n" ..
    "lease\t1\t2250\t1700000032\told\t192.0.2.26\t02:11:22:33:44:60\tarriving-device\t192.0.2.25\t02:11:22:33:44:60\t01234567-89ab-cdef\t2\trecovering\n" ..
    "lease\t1\t3000\t1700000033\tadd\t192.0.2.256\t02:11:22:33:44:60\tinvalid-arrival\t-\t-\t01234567-89ab-cdef\t3\tduring\n")
write("activity-wifi.tsv",
    "sample\t1\t-5000\t1700000025\tpre\t1\t0\n" ..
    "station\t1\t-5000\t1700000025\tpre\twlan0\t02:11:22:33:44:55\t25\n" ..
    "sample\t1\t1125\t1700000031\tduring\t2\t0\n" ..
    "station\t1\t1125\t1700000031\tduring\twlan0\t02:11:22:33:44:55\t35\n" ..
    "station\t1\t1125\t1700000031\tduring\twlan0\t02:11:22:33:44:56\t5\n" ..
    "sample\t1\t2000\t1700000032\tduring\t2\t0\n" ..
    "station\t1\t2000\t1700000032\tduring\twlan1\t02:11:22:33:44:55\t40\n" ..
    "station\t1\t2000\t1700000032\tduring\twlan0\t02:11:22:33:44:57\t5\n")
write("activity-wifi.truncated", "1\n")
json = d.export_event(dir, 20000)
local missing_evidence = {}
local function require_evidence(condition, label)
    if not condition then missing_evidence[#missing_evidence + 1] = label end
end
require_evidence(json:find('"offset_ms":1125', 1, true), "DHCP event timing")
require_evidence(json:find('"source":"dhcp","action":"add","kind":"dhcp-add"', 1, true),
    "DHCP arrival")
require_evidence(json:find('"kind":"lease-association"', 1, true), "lease reassociation")
require_evidence(json:find('"previous_ip":"192.0.2.25"', 1, true), "previous lease address")
require_evidence(json:find('"lease_events_truncated":true', 1, true), "lease truncation")
require_evidence(json:find('"wifi_station_events_missing":false', 1, true), "Wi-Fi availability")
require_evidence(json:find('"wifi_station_events_truncated":true', 1, true), "Wi-Fi truncation")
require_evidence(json:find('"wifi_station_events"', 1, true), "Wi-Fi events field")
require_evidence(json:find('"interface":"wlan0"', 1, true), "Wi-Fi station interface")
require_evidence(json:find('"phase":"pre","interface":"wlan0"', 1, true), "pre-event Wi-Fi sample")
require_evidence(json:find('"phase":"during","interface":"wlan1"', 1, true),
    "during-event Wi-Fi interface")
require_evidence(json:find('"kind":"observed"', 1, true), "initial Wi-Fi observation")
require_evidence(json:find('"kind":"join"', 1, true), "Wi-Fi join")
require_evidence(json:find('"kind":"changed"', 1, true), "Wi-Fi interface change")
require_evidence(json:find('"kind":"leave"', 1, true), "Wi-Fi unobserved station")
require_evidence(json:find('"previous_interface":"wlan0"', 1, true), "previous Wi-Fi interface")
require_evidence(not json:find("invalid%-arrival"), "invalid DHCP identity leaked")
assert(#missing_evidence == 0,
    "DHCP/Wi-Fi evidence missing: " .. table.concat(missing_evidence, ", "))
local lease_export = json
json = d.export_event(dir, 20000)
assert(json == lease_export, "event-owned lease sidecar was consumed on re-export")
os.remove(dir .. "/activity-wifi.truncated")
write("activity-wifi.tsv",
    "sample\t1\t-5000\t1700000030\tpre\t1\t0\n" ..
    "station\t1\t-5000\t1700000030\tpre\twlan0\t02:11:22:33:44:55\t25\n" ..
    "sample\t1\t1125\t1700000031\tduring\t1\t0\n" ..
    "station\t1\t1125\t1700000031\tduring\twlan0\tbad-mac\t25\n" ..
    "sample\t1\t2000\t1700000032\tduring\t1\t0\n" ..
    "station\t1\t2000\t1700000032\tduring\twlan0\t02:11:22:33:44:56\t5\n")
json = d.export_event(dir, 20000)
assert(json:find('"wifi_station_events_truncated":true', 1, true)
    and json:find('"wifi_station_events_missing":false', 1, true)
    and json:find('"mac":"02:11:22:33:44:55"', 1, true)
    and not json:find("bad%-mac")
    and json:find('"kind":"observed"', 1, true)
    and not json:find('"kind":"leave"', 1, true),
    "valid Wi-Fi records were lost or malformed records were exported")
local large_wifi = {}
write("during.tsv", "")
for sample_index = 1, 4 do
    local offset = (sample_index - 2) * 2000
    local epoch = 1700000030 + offset / 1000
    local phase = offset < 0 and "pre" or "during"
    large_wifi[#large_wifi + 1] = string.format(
        "sample\t1\t%d\t%d\t%s\t32\t0\n", offset, epoch, phase)
    for station_index = 1, 32 do
        local suffix = (sample_index - 1) * 32 + station_index
        large_wifi[#large_wifi + 1] = string.format(
            "station\t1\t%d\t%d\t%s\twlan0\t02:11:22:33:44:%02x\t25\n",
            offset, epoch, phase, suffix)
    end
end
write("activity-wifi.tsv", table.concat(large_wifi))
json = d.export_event(dir, 8192)
assert(#json <= 8192
    and json:find('"wifi_station_events_truncated":true', 1, true)
    and json:find('"truncated":true', 1, true),
    "Wi-Fi evidence exceeded the JSON byte budget or hid its truncation")
write("activity-wifi.tsv",
    "sample\t1\t-5000\t1700000030\tpre\t1\t0\n" ..
    "station\t1\t-5000\t1700000030\tpre\twlan0\t02:11:22:33:44:55\t25\n" ..
    "sample\t1\t70000\t1700000105\tduring\t1\t0\n" ..
    "station\t1\t70000\t1700000105\tduring\twlan0\t02:11:22:33:44:56\t5\n")
json = d.export_event(dir, 20000)
assert(json:find('"kind":"observed"', 1, true)
    and not json:find('"kind":"leave"', 1, true),
    "an interval over 60 seconds inferred a station leave")
write("activity-wifi.tsv",
    "sample\t1\t-60000\t1700000030\tpre\t1\t0\n" ..
    "station\t1\t-60000\t1700000030\tpre\twlan0\t02:11:22:33:44:55\t25\n" ..
    "sample\t1\t0\t1700000090\tduring\t1\t0\n" ..
    "station\t1\t0\t1700000090\tduring\twlan0\t02:11:22:33:44:56\t5\n")
json = d.export_event(dir, 20000)
assert(json:find('"kind":"join"', 1, true)
    and json:find('"kind":"leave"', 1, true),
    "a regular 60-second Wi-Fi cadence was not compared")
write("activity-wifi.tsv",
    "sample\t1\t-60000\t1700000030\tpre\t1\t0\n" ..
    "station\t1\t-60000\t1700000030\tpre\twlan0\t02:11:22:33:44:55\t25\n" ..
    "sample\t1\t0\t1700000090\tduring\t1\t1\n" ..
    "station\t1\t0\t1700000090\tduring\twlan0\t02:11:22:33:44:56\t5\n")
json = d.export_event(dir, 20000)
assert(json:find('"gap_before":true', 1, true)
    and json:find('"kind":"observed"', 1, true)
    and not json:find('"kind":"join"', 1, true)
    and not json:find('"kind":"leave"', 1, true),
    "a sample after a known Wi-Fi gap inferred join or leave")
write("activity-wifi.missing", "1\n")
json = d.export_event(dir, 20000)
assert(json:find('"wifi_station_events_missing":true', 1, true),
    "Wi-Fi missing evidence was not reported")
write("activity-wifi.tsv", "sample\t1\t-5000\t1700000030\tpre\t0\t0\n")
os.remove(dir .. "/activity-wifi.missing")
os.remove(dir .. "/activity-wifi.truncated")
os.remove(dir .. "/activity-wifi.gap")
json = d.export_event(dir, 20000)
assert(json:find('"wifi_station_events_available":true', 1, true)
    and json:find('"wifi_station_events_missing":false', 1, true)
    and json:find('"wifi_station_events_truncated":false', 1, true),
    "successful empty Wi-Fi sample was treated as missing or truncated")
write("activity-wifi.gap", "")
json = d.export_event(dir, 20000)
assert(json:find('"wifi_station_events_truncated":true', 1, true),
    "an unpaired Wi-Fi gap marker was not exported as truncation")
os.remove(dir .. "/activity-wifi.gap")
write("activity-leases.missing", "1\n")
json = d.export_event(dir, 20000)
assert(json:find('"lease_events_missing":true', 1, true), "DHCP capture loss was hidden")
write("activity-leases.capture", "configured\n")
os.remove(dir .. "/activity-leases.capture.missing")
json = d.export_event(dir, 20000)
assert(json:find('"lease_capture_state":"configured"', 1, true)
    and json:find('"lease_capture_state_missing":false', 1, true),
    "configured DHCP capture state was not exported")
write("activity-leases.capture", "conflict\n")
json = d.export_event(dir, 20000)
assert(json:find('"lease_capture_state":"conflict"', 1, true),
    "DHCP hook conflict state was not exported")
write("activity-leases.capture", "absent\n")
json = d.export_event(dir, 20000)
assert(json:find('"lease_capture_state":"absent"', 1, true)
    and json:find('"lease_capture_state_missing":false', 1, true),
    "an absent DHCP hook was changed to an unknown state")
write("activity-leases.capture", "unexpected-state\n")
json = d.export_event(dir, 20000)
assert(json:find('"lease_capture_state":"unknown"', 1, true)
    and json:find('"lease_capture_state_missing":true', 1, true),
    "invalid DHCP capture state was presented as verified")
os.remove(dir .. "/activity-leases.tsv")
os.remove(dir .. "/activity-leases.missing")
os.remove(dir .. "/activity-leases.capture")
os.remove(dir .. "/activity-leases.capture.missing")
json = d.export_event(dir, 20000)
assert(json:find('"lease_events":[]', 1, true)
    and json:find('"lease_events_missing":false', 1, true)
    and json:find('"lease_capture_state":""', 1, true)
    and json:find('"lease_capture_state_missing":false', 1, true)
    and json:find('"seq":206', 1, true), "old device activity exports were broken by lease evidence")

write("activity-devices.tsv",
    "sample\t1\t0\t1700000000\t20\tpre\t1\t1\t1\t0\n" ..
    "device\t1\t20\t192.0.2.256\t02:11:22:33:44:55\tinvalid-ip\t1\treachable\t1\t1\n")
json = d.export_event(dir, 20000)
assert(json:find('"activity_devices":{"state":"recorded"', 1, true)
    and json:find('"truncated":true', 1, true)
    and not json:find("invalid%-ip"),
    "invalid device TSV was exported as valid identity")

write("activity-devices.tsv",
    "sample\t1\t0\t1700000000\t30\tpre\t1\t1\t1\t0\n" ..
    "device\t1\t30\t192.0.2.30\t02:11:22:33:44:59\tstale-test\t1\treachable\t1\t1\n")
write("activity-devices.stale", "1\n")
json = d.export_event(dir, 20000)
assert(json:find('"activity_devices":{"state":"recorded"', 1, true)
    and json:find('"stale":true', 1, true),
    "stale device input was not reported")
write("activity-devices.truncated", "1\n")
json = d.export_event(dir, 20000)
assert(json:find('"truncated":true', 1, true),
    "device activity truncation was not reported")
os.remove(dir .. "/activity-devices.tsv")
write("activity-devices.missing", "1\n")
json = d.export_event(dir, 20000)
assert(json:find('"activity_devices":{"state":"unavailable","missing":true', 1, true),
    "missing device activity was not represented honestly")
os.remove(dir .. "/activity-devices.missing")
os.remove(dir .. "/activity-devices.truncated")
os.remove(dir .. "/activity-devices.stale")
write("activity.stale", "1\n")
json = d.export_event(dir, 20000)
assert(json:find('"stale":true', 1, true),
    "stale activity history was not flagged")
write("activity.truncated", "1\n")
json = d.export_event(dir, 20000)
assert(json:find('"truncated":true', 1, true),
    "activity truncation was not flagged")
os.remove(dir .. "/activity.tsv")
write("activity.missing", "1\n")
json = d.export_event(dir, 20000)
assert(json:find('"state":"unavailable"', 1, true)
    and json:find('"missing":true', 1, true),
    "missing activity source was not represented honestly")
os.remove(dir .. "/activity.missing")

write("event.meta", "id=activity-device-budget\nend_state=recovered\n")
write("pre.tsv", "")
write("during.tsv", "")
write("recover.tsv", "")
write("portal.tsv", "")
write("upstream.tsv", "")
write("probe-dns.tsv", "")
write("probe-http.tsv", "")
write("snapshots/fingerprint_001.txt", "")
local budget_device_rows = {}
for sequence_index, sequence in ipairs({200, 206}) do
    local offset = sequence_index == 1 and -30000 or 0
    local phase = sequence_index == 1 and "pre" or "recovering"
    budget_device_rows[#budget_device_rows + 1] = string.format(
        "sample\t1\t%d\t1700001000\t%d\t%s\t64\t64\t1\t0",
        offset, sequence, phase)
    for device_index = 1, 64 do
        local mac_suffix = string.format("%02x", device_index)
        local host = string.rep("n", 54) .. tostring(device_index)
        local connections = sequence_index == 1 and 0 or 1
        budget_device_rows[#budget_device_rows + 1] = string.format(
            "device\t1\t%d\t198.51.100.%d\t02:11:22:33:44:%s\t%s\t1\treachable\t1\t%d",
            sequence, device_index, mac_suffix, host, connections)
    end
end
write("activity-devices.tsv", table.concat(budget_device_rows, "\n") .. "\n")
local device_budget = 8000
json = d.export_event(dir, device_budget)
assert(#json <= device_budget,
    "two retained device sample groups exceeded the JSON byte budget")
assert(json:find('"activity_devices":{"state":"recorded"', 1, true)
    and json:find('"truncated":true', 1, true),
    "device-level budget pruning did not report truncation")
assert(json:find('"seq":200', 1, true) and json:find('"seq":206', 1, true),
    "device budget pruning discarded the first or last sample group")
assert(json:find('"ip":"198.51.100.1"', 1, true)
    and json:find('"ip":"198.51.100.64"', 1, true),
    "device budget pruning did not preserve sample endpoint identities")
assert(json:find('"complete":false', 1, true)
    and json:find('"changes":[]', 1, true),
    "pruned device samples still claim completeness or derived changes")

local bounded_rows = {}
local exact_limit_rows = {}
for sequence = 1, 128 do
    local phase = "during"
    if sequence == 1 then phase = "pre" end
    if sequence == 128 then phase = "recovering" end
    local slot = sequence == 2 and 17 or 1
    exact_limit_rows[#exact_limit_rows + 1] = probe(sequence, sequence, 0,
        "http", slot, 0, 204, "http-response", "-", "-", "-", "-", "-", "-",
        sequence, phase)
end
write("probe-dns.tsv", "")
write("probe-http.tsv", table.concat(exact_limit_rows))
-- Keep the event-export budget above the fixture size so this assertion
-- isolates the probe reader's 128-row limit.
json = d.export_event(dir, 100000)
assert(json:find('"seq":1,', 1, true) and json:find('"seq":2,', 1, true)
    and json:find('"seq":128,', 1, true),
    "an exact-limit probe file lost its first, second, or last row")
assert(json:find('"slot":17', 1, true),
    "an HTTP probe from slot 17 was omitted")
assert(json:find('"probe_truncated":false', 1, true),
    "an exact-limit probe file was incorrectly reported as truncated")

exact_limit_rows[#exact_limit_rows + 1] = probe(129, 129, 0, "http", 1, 0,
    204, "http-response", "-", "-", "-", "-", "-", "-", 129, "recovering")
write("probe-http.tsv", table.concat(exact_limit_rows))
json = d.export_event(dir, 100000)
assert(not json:find('"seq":1,', 1, true) and json:find('"seq":2,', 1, true)
    and json:find('"seq":129,', 1, true),
    "a 129-row probe file did not discard only its oldest row")
assert(json:find('"probe_truncated":true', 1, true),
    "a 129-row probe file was not reported as truncated")

for sequence = 1, 140 do
    local phase = "during"
    if sequence == 1 then phase = "pre" end
    if sequence == 140 then phase = "recovering" end
    bounded_rows[#bounded_rows + 1] = probe(200 + sequence,
        tostring(20 + sequence), 25, "http", 1, 0, 204, "http-response", "-",
        0.001, 0.002, 0.003, 0.020, 0.025, sequence, phase)
end
write("probe-dns.tsv", "")
write("probe-http.tsv", table.concat(bounded_rows))
json = d.export_event(dir, 5000)
assert(#json <= 5000, "probe rows exceeded the event export byte budget")
assert(json:find('"probe_truncated":true', 1, true),
    "probe row trimming was not reported")
assert(json:find('"truncated":true', 1, true),
    "probe row trimming did not set overall truncation")
assert(json:find('"dns":[]', 1, true), "empty DNS history was not preserved")
assert(json:find('"phase":"recovering"', 1, true),
    "probe budget trim discarded the recovery result")

print("diagnostics portal tests PASSED")

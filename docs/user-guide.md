# User guide

The LuCI page shows device observations, network health, evidence, traffic totals, UPnP mappings, shaping, and blocking.

## Install and upgrade

Build and verify a package on a workstation. Install it through an administrator-controlled package workflow for the target router. Keep a configuration and evidence backup before upgrading. Do not publish those backups or the management endpoint used for a particular installation.

After installation, open the router's LuCI page and choose the device monitor under **Status**.

## Read the device table

The recent-visible view combines DHCP leases, neighbor observations, and connection-table sources. It does not prove that a device is currently using the network. Hostnames, IP addresses, and random MAC addresses are observations, not ownership proof.

## Record an outage

1. Use **Record network problem now** when a slowdown or outage is visible.
2. Note the local time, duration, and affected applications.
3. Review and download the event from the Events view.
4. Compare pre-event, during-event, and recovery observations. Start with WAN, route, and gateway state, then review DNS, HTTP, authentication, policy, and kernel counters.

An absent automatic event does not prove that every client was healthy. Short or application-specific failures may stay below the confirmation threshold.

## Read DNS and HTTP probe details

While the configured health checks remain healthy and no event is active, the watcher refreshes its complete upstream comparison whenever it is older than five minutes. Event exports include that bounded comparison only when it is still fresh at event start, followed by probe rows captured while the event is active and during recovery. If no recent complete comparison is available, the event starts without baseline rows. DNS rows distinguish queries through the router's local resolver from queries to the configured upstream resolver. They include the result category and answer count. Categories distinguish successful lookups, no answer, NXDOMAIN, timeout, and resolver errors. Answer counts do not establish that both resolvers returned the same addresses. HTTP rows include the response status and curl's DNS lookup, TCP connect, TLS handshake, first-response-byte, and total timings when available.

The probe timeline can show whether name resolution failed, a TCP connection did not complete, TLS failed, an HTTP server responded with an error, or the path recovered. Curl categories distinguish DNS resolution, TCP connection, TLS, timeout, transfer errors, and HTTP responses. A dash means that a timing or result was unavailable for that probe. The configured hostnames, URLs, DNS answer addresses, response bodies, and headers are not included in these rows.

Probe history is bounded. Check `probe_truncated` in the event metadata when interpreting an incomplete timeline. `truncated` also indicates that the overall event export reached its size budget.

## Configure network probes

The package leaves DNS, public ICMP, domain HTTP, literal-IP HTTP, portal, and fixed upstream-node targets empty. Add endpoints that are appropriate and reachable in your network before relying on those probe layers. For example, these documentation-only values show the UCI shape and must be replaced with real administrator-selected endpoints:

```sh
uci set devmon.main.dns_host='example.org'
uci set devmon.main.dns_server='192.0.2.53'
uci add_list devmon.main.pub_target='203.0.113.10'
uci add_list devmon.main.http_target='http://example.org/'
uci add_list devmon.main.ip_target='http://198.51.100.10/'
uci commit devmon
/etc/init.d/devmon restart
```

The numeric addresses above are reserved documentation examples and will not serve as usable probe destinations. Configuration accepts actual private-LAN addresses, hostnames, URLs, and router-specific portal paths supplied by the administrator. The runtime uses observed client IPs, MAC addresses, and DHCP hostnames in device evidence so administrators can diagnose their own network. Those identifiers remain visible in local exports and are not anonymized.

## Read device activity around an event

When recent collector samples are available, an event includes both aggregate activity and a bounded device timeline from before the event, during the outage, and during recovery. Device rows include the observed LAN IP, MAC, DHCP hostname, lease presence, neighbor-cache state, conntrack presence, and connection count. Wi-Fi station changes include the station MAC and interface name.

The timeline reports when a device first appears in adjacent complete samples, changes, or is no longer observed. “No longer observed” describes the collector's inputs and does not establish that a device physically disconnected. DHCP lease removal, a stale neighbor entry, missing or skipped samples, and collector limits can affect what appears. Review each source field alongside the change. The timeline does not prove that a device caused an outage. Check `activity_devices.missing`, `stale`, and `truncated` before comparing samples. These exports retain private-LAN device identifiers for diagnosis, so review them before sharing.

## Interpret evidence

- WAN and default route describe the router's local path.
- Gateway ICMP describes the first hop for that probe.
- Public ICMP, DNS, HTTP, and literal-IP HTTP describe their configured endpoints.
- Portal evidence is read-only and only available when an administrator configures portal endpoints.
- LAN and Wi-Fi snapshots describe the router's local interfaces, not an entire upstream broadcast domain.
- Conntrack, NFQUEUE, softnet, AQM, and RTT counters have different meanings and must not be combined into one loss number.
- Evidence classifications summarize supporting observations. They do not identify a unique root cause.

## Shaping and blocking

Device blocking and total shaping are independent settings. Installation leaves enforcement disabled unless the existing configuration says otherwise. The UI reports planned rules and kernel readback separately. A readback error must remain visible.

Blocking applies to the supported IPv4 forwarded path. It does not isolate a LAN, cover every IPv6 path, or prove device identity. Total shaping uses the selected backend and can have offload coverage limits. Adaptive downlink control is bounded and returns to the last confirmed rate when a probe becomes stale.

## Traffic, storage, and privacy

Live state is kept in `/tmp/devmon`. Evidence, usage ledgers, capacity history, and optional protocol/domain summaries are bounded by configured file, row, and write budgets. Truncation is reported and must not be treated as a complete backup.

Exports can contain client IPs, MACs, DHCP hostnames, connection counts, and local topology observations. Inspect them before sharing. The plugin does not upload data automatically, save credentials, follow authentication actions, or infer ownership from network observations.

## Windows client probe

`tools/devmon-client-probe.ps1` is an optional PowerShell 5.1 client-side probe. Supply the router and test endpoints explicitly when using it. `-SelfTest` uses loopback only. It records bounded local JSONL, marks sleep and network-change gaps, and performs no upload. The local log includes the selected network-interface alias and configured ICMP, TCP, and DNS targets, so inspect it before sharing.

## Validation

Run the full suite on Linux with real BusyBox and Lua 5.1. Windows checks cover PowerShell 5.1 parsing and offline UI/client behavior. A Windows skip is not a Linux/BusyBox pass.

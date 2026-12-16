# luci-app-devmon

A lightweight LuCI plugin for device-level connection monitoring, outage evidence, traffic accounting, shaping, blocking, and UPnP inspection on OpenWrt-family routers. The router runtime uses BusyBox `ash`, Lua 5.1, and existing system libraries.

- Device table with connection counts, rates, identity observations, and search.
- Layered network health checks and bounded local evidence exports.
- Independent device blocking, total shaping, schedules, and status readback.
- Daily and monthly traffic totals with optional protocol/domain summaries.
- Read-only UPnP mapping view.

## Installation

Build a package on a workstation, then install it through the router's normal package-management workflow. The public source contains no real installation addresses, credentials, deployment transcripts, or private router automation. Reserved documentation addresses are used only in examples.

```sh
python build-ipk.py
python build-ipk.py --verify dist/luci-app-devmon_<version>_all.ipk
```

Keep the router configuration and evidence directory backed up before upgrading. Use the management interface or an administrator-owned deployment wrapper to upload the verified package.

## Documentation

- [User guide](docs/user-guide.md)
- [Architecture and maintenance](docs/architecture.md)
- [Roadmap](docs/roadmap.md)

## Privacy

The plugin can observe client IP addresses, MAC addresses, DHCP hostnames, connection summaries, and local network state. Evidence and history stay on the router until an administrator exports them. Review an export before sharing it. The plugin does not upload data automatically and does not infer ownership or misconduct from hostnames, addresses, random MACs, traffic, or arrival order.

## Development and validation

```sh
sh tests/run-tests.sh
python build-ipk.py
```

GitHub Actions runs the complete Linux/BusyBox behavior suite, Lua and JavaScript checks, Python syntax checks, native helper builds, QEMU smoke tests, and reproducible package verification. The Windows job is limited to PowerShell 5.1 parsing and offline client/UI checks.

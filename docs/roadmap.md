# Roadmap

This public roadmap describes product work without recording a particular installation, account, network, or deployment history.

## Current priorities

1. Keep the Linux/BusyBox behavior suite representative of the router runtime.
2. Preserve evidence boundaries when clocks jump, probes time out, processes stop, or writes are interrupted.
3. Keep shaping and blocking ownership explicit and fail closed when kernel readback is incomplete.
4. Improve UI accessibility and narrow-screen operation without adding a frontend framework.
5. Validate traffic accounting against synthetic fixtures and administrator-controlled test networks.

## Acceptance conditions

| Area | Required evidence |
|---|---|
| Runtime compatibility | BusyBox `ash -n`, Lua 5.1 parsing, fixture behavior, and Linux file/lock/process semantics |
| Package quality | Reproducible package, expected executable modes, package self-verification, and no test or private files in the package |
| Network control | Ownership checks, atomic updates, rollback on failed readback, and no changes to foreign kernel objects |
| Evidence | Bounded files, explicit unknown states, old-format compatibility, and no fabricated history |
| UI | JavaScript syntax, renderer contracts, keyboard access, and explicit error states |
| Privacy | No credentials, personal workstation paths, production addresses, private logs, or raw evidence in public source or history |

## Known boundaries

Traffic accounting can only describe paths visible to the selected backend. Hardware offload, encrypted protocols, dynamic identities, and IPv6 can reduce coverage. A successful probe describes the configured endpoint and observation window. It does not prove that every application or client is healthy.

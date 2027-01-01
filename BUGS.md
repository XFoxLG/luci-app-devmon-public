# Known issues

## BUG-20261230-01 — event close can leave pending DNS markers behind

- Trigger: the watcher is terminated with SIGKILL during a local DNS lookup, or after saving the local row but before removing the worker marker. Restart recovery or a later normal event close then encounters pending markers.
- The close path must reconcile each marker with the saved `dns-local` rows while holding the probe lock. Missing rows require `probes.truncated`; a worker-only marker for an already-saved row is stale and must be removed so a later event does not inherit it.
- Classification: event lifecycle and evidence-integrity defect.
- State: fix and regression coverage passed in Ubuntu GitHub Actions run 52792452194 and again in run 52800856745.

### Follow-up — event start validates pending markers with a worker lease

- Trigger: the DNS worker can leave `$WDIR/probe-dns.pending` after writing its marker and before committing the matching `dns-local` row or clearing the marker.
- Fix: `event_start` checks that the marker belongs to the current watcher generation and copies it into the new event only while the kernel-managed exclusive `probe-dns.worker.lock` lease is held. A free lease means the DNS worker no longer owns the pending lookup, so the stale worker-only marker is discarded instead of being copied into the next event. Shutdown requests stop through the generation marker and waits for the worker; it does not signal a saved DNS PID.
- State: lease-based marker inheritance and cleanup are covered by BusyBox regressions for normal close, TERM, worker-shell SIGKILL with a live resolver retaining the lease, and restart recovery. Ubuntu Actions run `53093601413` passed for PR head `8401a0083dc1b71d96ea13191d2cdf8a5be23cf3`.

## DNS worker PID reuse after shell exit

- The earlier PID-based concern is closed. `probe_dns_worker_running` now tests the kernel-managed exclusive `probe-dns.worker.lock` lease. `finish_watch_workers` requests DNS stop with the current generation marker and waits for the child without signaling the stored DNS worker PID.
- The BusyBox integration case kills the DNS worker shell while its resolver child remains alive. It verifies that the child retains the lease, restart recovery closes pending evidence as truncated without waiting for the resolver, and no late DNS row is published.
- State: closed at PR head `c1c217c27816ea6ea5aa9c385ce956cf89f52b15`. Ubuntu Actions run `53084317414` passed.

## watcher-owned child PID can be reused before a later signal

- Trigger: `portal_guard_start` records curl's numeric PID in `portal.pid`. The fetch owner may reap curl in `wait_child_exit`, while the guard still retains the old number and sends TERM followed by KILL. `finish_watch_workers` signals every recorded worker, shares one timeout counter across workers, and after any timeout sends KILL to every original PID, including children already reaped. Sleep traps and the WAN capture watchdog also retain numeric child PIDs across waits.
- Classification: process lifecycle and cross-process integrity defect.
- State: concrete signal paths confirmed by source audit. Replace unsafe post-reap signals and add BusyBox lifecycle regressions before release.

## stale watcher sweep can signal a reused process

- Trigger: `sweep_scan` reads `/proc/<pid>/cmdline`, then sends a signal using only the decimal PID. If the observed process exits and the PID is reused before `kill`, the signal can reach another process. The service shared lock does not itself exclude two watcher instances.
- Classification: process lifecycle and service singleton defect.
- State: check-to-signal race confirmed by source audit. Fix and concurrent-start regression remain pending.

## Capture-helper publication after watcher restart

- The production publish path holds the probe-record lock and validates the current generation, event ID, close marker, and output directory before moving capture output.
- Regression coverage holds the production helper at its tcpdump boundary, runs production restart recovery, reuses the spool for a new event, and confirms that the stale helper cannot publish into either event. A separate helper-SIGKILL case verifies that cleanup retries after the capture lease is released.
- State: closed at PR head `c1c217c27816ea6ea5aa9c385ce956cf89f52b15`. Ubuntu Actions run `53084317414` passed.

## Full package omits traffic-control runtime dependencies

- Trigger: a fresh install or preserved shaping configuration can start the service without the `tc` command or IFB kernel interface support. Cleanup and scheduler paths then cannot perform their required traffic-control operations.
- Evidence: the current package control depends on `kmod-sched-core` but omits the `tc` provider and `kmod-ifb`. The pinned CatWrt package metadata exposes ABI-matched `kmod-sched-core` and `kmod-ifb`, and its build config includes `tc-full`. OpenWrt 24.10's `tc-tiny` and `tc-full` both provide the virtual package name `tc`.
- Classification: package installation contract.
- State: the package control now declares `tc` and `kmod-ifb`, and the builder rejects packages missing `tc`, `kmod-ifb`, or `kmod-sched-core`. The PR Ubuntu `build` check runs the behavior suite and package builder.

## Resolved regression-test findings

- Earlier Ubuntu failures involving asynchronous outage assertions, BusyBox signal targets, fake tcpdump selection, cleanup retry coverage, extracted DNS stop helpers, fixture cleanup, startup reseeding, and executable modes were corrected.
- Ubuntu Actions run `53084317414` passed the complete `build` job for PR head `c1c217c27816ea6ea5aa9c385ce956cf89f52b15`. Its behavior suite includes the DNS close, TERM, SIGKILL, restart recovery, lease-retention, and capture-generation regressions.

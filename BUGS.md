# Known issues

## BUG-20261230-01 — event close can leave pending DNS markers behind

- Trigger: the watcher is terminated with SIGKILL during a local DNS lookup, or after saving the local row but before removing the worker marker. Restart recovery or a later normal event close then encounters pending markers.
- The close path must reconcile each marker with the saved `dns-local` rows while holding the probe lock. Missing rows require `probes.truncated`; a worker-only marker for an already-saved row is stale and must be removed so a later event does not inherit it.
- Classification: event lifecycle and evidence-integrity defect.
- State: fix and regression coverage passed in Ubuntu GitHub Actions run 52792452194 and again in run 52800856745.

### Follow-up — event start can inherit a stale worker marker

- Trigger: the DNS worker dies after writing `$WDIR/probe-dns.pending` but before committing the matching `dns-local` row or clearing its marker. A later normal event close records `probes.truncated` but leaves the worker-only marker because its producer is already gone.
- Fix: `event_start` now inherits a pending marker only when `dns_worker_pid` is a live, non-zombie process. A marker from a dead generation is discarded instead of being copied into the next event.
- State: fix and regression coverage added; Ubuntu GitHub Actions validation recorded in PR #1.

## 52792452194 — reaped DNS worker PID can be reused

- Trigger: the DNS worker exits after writing its pending marker. BusyBox ash may reap it during a later foreground wait while the watcher continues. If the numeric PID is reused, `probe_dns_worker_running` can treat the unrelated live process as the worker and inherit the stale marker. On watcher shutdown, `finish_watch_workers` can send TERM and then KILL to the reused PID.
- Classification: event evidence integrity and process lifecycle defect.
- State: trigger confirmed on the target BusyBox ash and by the watcher control flow. Fix and true BusyBox ash lifecycle regression remain pending.

## watcher-owned child PID can be reused before a later signal

- Trigger: `portal_guard_start` records curl's numeric PID in `portal.pid`. The fetch owner may reap curl in `wait_child_exit`, while the guard still retains the old number and sends TERM followed by KILL. `finish_watch_workers` signals every recorded worker, shares one timeout counter across workers, and after any timeout sends KILL to every original PID, including children already reaped. Sleep traps and the WAN capture watchdog also retain numeric child PIDs across waits.
- Classification: process lifecycle and cross-process integrity defect.
- State: concrete signal paths confirmed by source audit. Replace unsafe post-reap signals and add BusyBox lifecycle regressions before release.

## stale watcher sweep can signal a reused process

- Trigger: `sweep_scan` reads `/proc/<pid>/cmdline`, then sends a signal using only the decimal PID. If the observed process exits and the PID is reused before `kill`, the signal can reach another process. The service shared lock does not itself exclude two watcher instances.
- Classification: process lifecycle and service singleton defect.
- State: check-to-signal race confirmed by source audit. Fix and concurrent-start regression remain pending.

## SIGKILL recovery can race an orphaned capture helper

- Trigger: after the watcher is SIGKILLed, its WAN capture helper and watchdog can outlive it. Restart recovery can close or export the old event while the helper still holds the old event output path and later publishes its capture result.
- Classification: event evidence integrity and child lifecycle defect.
- State: reachable from event-owned capture startup and restart recovery. Add event-generation ownership and a BusyBox SIGKILL recovery regression.

## Current regression-test findings

### Capture-helper SIGKILL fixture may kill only its shell wrapper

- Trigger: `tests/ip-http-probe-tests.sh` launches `run_test_ash` as a background function, then sends SIGKILL to `$!`. Git Bash produced distinct wrapper and child PIDs in the same invocation pattern, so the capture script may remain alive and clean itself after the barrier is released. BusyBox ash behavior has not yet been verified.
- Classification: test reliability defect in capture recovery coverage.
- State: corrected in the working tree. The fixture starts BusyBox ash directly, kills that process, and confirms the tcpdump child remains alive. Ubuntu CI is pending.

### Outage test can assert before DNS results are published

- Trigger: `tests/run-tests.sh` exits its polling loop when the watcher first reaches `suspect`, while DNS, HTTP and IP probe results publish asynchronously. The next assertions require a fresh DNS age and all four failed endpoint layers, so a slow runner can observe an incomplete sample and fail nondeterministically.
- Classification: test synchronization defect.
- State: corrected in the working tree. Polling now waits for parsed status with an escalated state, fresh DNS age, four failed endpoint layers and zero public successes. Ubuntu CI is pending.

### Capture cleanup retry fixture does not run the watcher heartbeat

- Trigger: the SIGKILL test starts `devmon-watch.sh` with `DEVMON_DNS_TEST_ONCE=1`, which runs only `dns_worker_loop` and exits. It never reaches the production main loop where the new heartbeat cleanup call runs, so the test cannot prove retry cleanup after the capture lease is released.
- Classification: integration-test coverage defect.
- State: corrected in the working tree. The regression starts the normal watcher entry point with a one-second test interval and waits for its heartbeat. Ubuntu CI is pending.

### Capture cleanup failure blocks watcher shutdown and restart recovery

- Trigger: `capture_work_cleanup` returns nonzero during startup or a heartbeat after a capture work directory cannot be opened or removed. Exiting the watcher before recovery skips unclosed-event recovery at startup, or skips worker shutdown and event close during a heartbeat.
- Classification: watcher lifecycle and event recovery defect.
- State: the lease-open and removal operations now run in a subshell, so a failed `exec` redirection cannot terminate the watcher. Regression coverage keeps the watcher alive through the heartbeat failure and verifies graceful worker and event shutdown. A fresh Ubuntu Actions run is pending.

### DNS worker result contains escaped JSON quotes

- Trigger: the watcher publishes `dns.result` using a `printf` format containing backslash-escaped quotes. The Ubuntu outage test observed literal backslashes in the file, so `read_bg_results` could not parse `mono` and kept DNS age at `-1`.
- Classification: DNS result serialization defect.
- State: the worker now writes ordinary JSON quotes. A regression parses the production worker result as JSON and checks its monotonic timestamp. The combined Ubuntu run 53020630160 failed later in the independent heartbeat-cleanup case; a fresh end-to-end Actions run is pending.

### Lifecycle-test failure cleanup can leave children and work directories

- Trigger: the capture SIGKILL fixture fails before its tcpdump stub observes the release file, or the watcher behavior test exits through a new `fail` branch while its watcher remains active. The current EXIT handlers can remove the fixture directory without ensuring those background processes have stopped.
- Classification: test-harness process and temporary-directory leak.
- State: the capture fixture now releases and waits for its tcpdump stub on exit. The full watcher test now has an EXIT cleanup that stops and reaps its watcher and removes its temporary workspace. Bash syntax and whitespace checks pass; Ubuntu behavior verification is pending.

### GitHub REST update dropped a shipped script executable bit

- Trigger: public Actions run 53028642786 checked out `ipk/data/usr/bin/devmon-watch.sh` as mode `100644`, so the `Executable bits on shipped scripts` step stopped before behavior tests. The preceding tree had mode `100755`.
- Classification: CI repository metadata defect in the REST content-update path.
- State: the Git-native mode-only fix is committed. Ubuntu run 53041588645 passed the shipped-script executable-bit check and later failed in `watch-state-tests.sh`.


### Watch-state fixtures seed DNS results before watcher startup

- Trigger: `tests/watch-state-tests.sh` seeds `dns.result` before starting the watcher, while suppressing `nslookup` so no worker republishes it. The current startup path removes `dns.result` to prevent a prior generation's result from being reused. The fixture then runs without DNS evidence, causing state, baseline, and shutdown assertions to fail together.
- Classification: test-fixture lifecycle mismatch after generation-scoped DNS result invalidation.
- State: confirmed by the production startup path and Ubuntu run 53041588645. `start_watch` now waits until startup has cleared stale results before reseeding the fixture. Local Bash syntax and Git whitespace checks pass. Ubuntu behavior verification is pending.

### DNS TERM fixture can signal a wrapper instead of BusyBox ash

- Trigger: Ubuntu run 53068789199 for commit 13a1f98 waited 200 iterations for `probe-dns.stop` after sending TERM to `dns_harness_pid`; the stop marker never appeared. `start_supervised_dns_worker` backgrounds the `run_test_ash` function, which then starts BusyBox ash as a separate child. The saved `$!` can identify the function wrapper rather than the BusyBox supervisor with the TERM trap.
- Classification: test-harness signal-target defect.
- State: the supervised launcher now replaces its wrapper with BusyBox ash before recording `$!`. Public Ubuntu run 53072332165 confirmed this TERM case passes, then failed later because the stale-capture fixture did not select its fake tcpdump.

### Capture-generation fixture does not select its fake tcpdump

- Trigger: Ubuntu Actions run 53072332165 stopped waiting for `capture.entered` in the stale-generation capture test. The fixture creates a tcpdump stub, but the production helper reads `DEVMON_TCPDUMP_CMD` and otherwise runs `tcpdump` from `PATH`, so the stub never writes the marker.
- Classification: test-fixture command injection defect.
- State: the fixture now passes the stub through `DEVMON_TCPDUMP_CMD`. Run 53075663692 passed this capture case and failed later in the worker-stop fixture.

### Worker-stop fixture omits the DNS stop helper

- Trigger: run 53075663692 printed `probe_dns_request_stop: not found` in the extracted `finish_watch_workers` fixture. Because the fixture copied only `finish_watch_workers`, its new dependency was undefined and the stop test marked worker shutdown as failed.
- Classification: test-harness integration defect. This failure does not establish a production DNS-stop failure.
- State: the fixture now extracts the production stop helper and supplies its private watch directory and generation. Public Ubuntu Actions must verify the correction.

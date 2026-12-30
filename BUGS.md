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

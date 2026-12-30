# Known issues

## BUG-20261230-01 — event close can leave pending DNS markers behind

- Trigger: the watcher is terminated with SIGKILL during a local DNS lookup, or after saving the local row but before removing the worker marker. Restart recovery or a later normal event close then encounters pending markers.
- The close path must reconcile each marker with the saved `dns-local` rows while holding the probe lock. Missing rows require `probes.truncated`; a worker-only marker for an already-saved row is stale and must be removed so a later event does not inherit it.
- Classification: event lifecycle and evidence-integrity defect.
- State: fix and regression coverage implemented. Ubuntu CI verification pending.

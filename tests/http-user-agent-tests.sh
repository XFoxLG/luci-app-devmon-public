#!/bin/sh
# Real curl, loopback only. Inspect headers at the receiving HTTP server.
set -eu
ROOT="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
for candidate in python3 python; do
    if command -v "$candidate" >/dev/null 2>&1; then
        exec "$candidate" "$ROOT/http-user-agent-tests.py"
    fi
done
printf '%s\n' 'FAIL: Python 3 is required for HTTP User-Agent header tests' >&2
exit 1

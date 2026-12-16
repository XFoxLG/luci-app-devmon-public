#!/bin/sh
# Host-side, loopback-only tests. No packets go to the router or public peers.
set -eu
ROOT="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
for candidate in python3 python; do
    if command -v "$candidate" >/dev/null 2>&1; then
        exec "$candidate" "$ROOT/session-load-tests.py"
    fi
done
printf '%s\n' 'SKIP: Python 3 is required for the PC-side session probe tests'

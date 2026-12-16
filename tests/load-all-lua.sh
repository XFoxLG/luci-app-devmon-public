#!/bin/sh
# Parse every tracked Lua file with the target Lua 5.1 runtime. Loading is
# intentionally separate from execution: LuCI modules need router-only globals,
# but syntax errors and malformed literals must still fail before packaging.
set -eu

LUA_BIN="${1:-lua5.1}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

git ls-files '*.lua' | while IFS= read -r file; do
    F="$file" "$LUA_BIN" -e \
        'local fn, err = loadfile(os.getenv("F")); assert(fn, err)'
done

echo "all tracked Lua files load"

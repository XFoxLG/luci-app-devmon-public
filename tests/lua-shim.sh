#!/bin/sh
# Windows-stand-in for `lua`, so the behaviour suites can run on the
# workstation that develops them instead of only on the CI runner.
#
# Why this exists: the native Windows Lua 5.1 build (lua.exe, MSVC runtime)
# writes "\r\n" to a pipe instead of "\n". The shell here is MSYS/Git Bash, and
# the engine reads the planner's output with `read -r` on tab-separated fields,
# where the stray CR becomes part of the last field: a block rule's "-" MAC
# turns into "-\r", the MAC-less rule then takes the MAC branch and the steady
# state never settles. CI runs a real Linux Lua and is unaffected, so the fix
# belongs in the local harness, not in the shipped code.
#
# Contract: print exactly like lua would, i.e. convert the process's CRLF back
# to LF, and keep the exit code. Arguments are forwarded verbatim, including
# the `-` that means "read the script from stdin".
#
# Point DEVMON_REAL_LUA at the binary if it lives elsewhere.
set -u

real_lua="${DEVMON_REAL_LUA:-}"
if [ -z "$real_lua" ]; then
    for candidate in lua lua5.1 lua5.1.exe lua.exe; do
        resolved=$(command -v "$candidate" 2>/dev/null) || continue
        case "$resolved" in
            *lua-shim*) continue ;;
        esac
        real_lua="$resolved"
        break
    done
fi
[ -n "$real_lua" ] || {
    echo "lua-shim: no real lua binary found" >&2
    exit 127
}

tmp_dir="${TMPDIR:-/tmp}"
stdout_file=$(mktemp "$tmp_dir/devmon-lua-shim-out.XXXXXX") || exit 1
stderr_file=$(mktemp "$tmp_dir/devmon-lua-shim-err.XXXXXX") || {
    rm -f "$stdout_file"
    exit 1
}
cleanup() {
    rm -f "$stdout_file" "$stderr_file"
}
trap cleanup EXIT HUP INT TERM

"$real_lua" "$@" >"$stdout_file" 2>"$stderr_file"
status=$?
sed 's/\r$//' "$stdout_file"
sed 's/\r$//' "$stderr_file" >&2
exit "$status"

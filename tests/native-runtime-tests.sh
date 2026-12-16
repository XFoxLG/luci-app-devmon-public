#!/bin/sh
set -eu

ROOT=$(cd "$(dirname "$0")" && pwd)
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT HUP INT TERM

CC_BIN=${CC:-cc}
if command -v "$CC_BIN" >/dev/null 2>&1; then
    "$CC_BIN" -std=c99 -O2 -Wall -Wextra -Werror \
        -o "$WORK/devmon-runtime" "$ROOT/../native/devmon-runtime.c"

    before=$("$WORK/devmon-runtime" mono-ms)
    after=$("$WORK/devmon-runtime" mono-ms)
    case "$before:$after" in
        ''|*[!0-9:]*)
            echo "FAIL: mono-ms did not print integers: $before/$after" >&2
            exit 1
            ;;
    esac
    [ "$after" -ge "$before" ] || {
        echo "FAIL: monotonic clock moved backwards" >&2
        exit 1
    }

    start=$("$WORK/devmon-runtime" mono-ms)
    "$WORK/devmon-runtime" sleep-ms 500
    end=$("$WORK/devmon-runtime" mono-ms)
    elapsed=$((end - start))
    [ "$elapsed" -ge 450 ] && [ "$elapsed" -le 1000 ] || {
        echo "FAIL: 500 ms wait took ${elapsed} ms" >&2
        exit 1
    }

    for bad in '' 0 -1 1x 600001; do
        if "$WORK/devmon-runtime" sleep-ms "$bad" >/dev/null 2>&1; then
            echo "FAIL: invalid sleep accepted: [$bad]" >&2
            exit 1
        fi
    done

    if "$WORK/devmon-runtime" unknown >/dev/null 2>&1; then
        echo "FAIL: unknown command accepted" >&2
        exit 1
    fi
else
    echo "SKIP: native C helper test (no host C compiler; CI cross-build covers it)"
fi

WRAPPER="$ROOT/../ipk/data/usr/libexec/devmon/devmon-runtime"
mkdir -p "$WORK/helpers"
cat > "$WORK/helpers/devmon-runtime-aarch64" <<'EOF'
#!/bin/sh
printf 'aarch64:%s\n' "$*"
EOF
cat > "$WORK/helpers/devmon-runtime-mipsel" <<'EOF'
#!/bin/sh
printf 'mipsel:%s\n' "$*"
EOF
chmod +x "$WORK/helpers/devmon-runtime-aarch64" "$WORK/helpers/devmon-runtime-mipsel"

selected=$(DEVMON_RUNTIME_DIR="$WORK/helpers" DEVMON_RUNTIME_ARCH=aarch64 \
    sh "$WRAPPER" mono-ms)
[ "$selected" = "aarch64:mono-ms" ] || {
    echo "FAIL: aarch64 wrapper selection: $selected" >&2
    exit 1
}
selected=$(DEVMON_RUNTIME_DIR="$WORK/helpers" DEVMON_RUNTIME_ARCH=mipsel \
    sh "$WRAPPER" sleep-ms 500)
[ "$selected" = "mipsel:sleep-ms 500" ] || {
    echo "FAIL: mipsel wrapper selection: $selected" >&2
    exit 1
}

cat > "$WORK/fake-lua" <<'EOF'
#!/bin/sh
printf 'sleep_ms=%s args=%s\n' "${DEVMON_SLEEP_MS:-}" "$*" > "$DEVMON_TEST_LUA_LOG"
exit 0
EOF
chmod +x "$WORK/fake-lua"
: > "$WORK/lua.log"
DEVMON_RUNTIME_DIR="$WORK/empty" DEVMON_RUNTIME_ARCH=unknown \
    DEVMON_RUNTIME_LUA="$WORK/fake-lua" DEVMON_TEST_LUA_LOG="$WORK/lua.log" \
    sh "$WRAPPER" sleep-ms 500
grep -q 'sleep_ms=500' "$WORK/lua.log" || {
    echo "FAIL: Lua fallback did not receive the millisecond deadline" >&2
    exit 1
}
grep -q 'nixio' "$WORK/lua.log" || {
    echo "FAIL: Lua fallback did not run the nixio path" >&2
    exit 1
}
if DEVMON_RUNTIME_DIR="$WORK/empty" DEVMON_RUNTIME_ARCH=unknown \
    DEVMON_RUNTIME_LUA="$WORK/missing-lua" \
    sh "$WRAPPER" sleep-ms 500 >/dev/null 2>&1; then
    echo "FAIL: missing native helper and Lua fallback reported success" >&2
    exit 1
fi

echo "native runtime tests PASSED"

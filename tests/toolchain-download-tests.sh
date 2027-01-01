#!/bin/sh
set -eu

repo_root=$(CDPATH= cd "$(dirname "$0")/.." && pwd)
test_dir=$(mktemp -d /tmp/devmon-toolchain-download.XXXXXX)
cleanup() {
    rm -f "$test_dir/bin/curl" "$test_dir/calls" "$test_dir/archive" "$test_dir/expected" "$test_dir/mismatch"
    rmdir "$test_dir/bin" "$test_dir"
}
trap cleanup EXIT HUP INT TERM
mkdir "$test_dir/bin"
cat > "$test_dir/bin/curl" <<'CURL'
#!/bin/sh
count_file=${CURL_TEST_STATE:?}
output=
resume=0
while [ "$#" -gt 0 ]; do
    case "$1" in
        --output)
            output=$2
            shift 2
            ;;
        --continue-at)
            [ "$2" = "-" ] || exit 90
            resume=1
            shift 2
            ;;
        *)
            shift
            ;;
    esac
done
[ -n "$output" ] || exit 91
if [ "${CURL_TEST_MODE:-resume}" = mismatch ]; then
    printf 'incorrect-content' > "$output"
    exit 0
fi
count=0
if [ -f "$count_file" ]; then
    count=$(cat "$count_file")
fi
count=$((count + 1))
printf '%s\n' "$count" > "$count_file"
case "$count" in
    1)
        [ "$resume" -eq 0 ] || exit 92
        printf 'partial-' > "$output"
        exit 18
        ;;
    2)
        [ "$resume" -eq 1 ] || exit 93
        printf 'complete' >> "$output"
        exit 0
        ;;
    *)
        exit 94
        ;;
esac
CURL
chmod +x "$test_dir/bin/curl"
printf 'partial-complete' > "$test_dir/expected"
checksum=$(sha256sum "$test_dir/expected")
checksum=${checksum%% *}
CURL_TEST_STATE="$test_dir/calls" PATH="$test_dir/bin:$PATH" sh "$repo_root/tools/download-openwrt-toolchain.sh" "$checksum" 'https://example.invalid/toolchain.tar.zst' "$test_dir/archive"
[ "$(cat "$test_dir/calls")" -eq 2 ]
cmp -s "$test_dir/expected" "$test_dir/archive"
if CURL_TEST_MODE=mismatch CURL_TEST_STATE="$test_dir/calls" PATH="$test_dir/bin:$PATH" sh "$repo_root/tools/download-openwrt-toolchain.sh" "$checksum" 'https://example.invalid/toolchain.tar.zst' "$test_dir/mismatch"; then
    printf 'checksum mismatch was accepted\n' >&2
    exit 1
fi
printf 'resumable toolchain download tests PASSED\n'

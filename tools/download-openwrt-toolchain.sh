#!/usr/bin/env bash
set -u

if [[ "$#" -ne 3 ]]; then
    printf 'usage: %s SHA256 URL OUTPUT\n' "$0" >&2
    exit 2
fi

checksum=$1
url=$2
output=$3
max_attempts=6
attempt=1

curl_args=(
    --fail
    --location
    --http1.1
    --silent
    --show-error
    --connect-timeout 30
    --max-time 300
    --output "$output"
    "$url"
)

download_once() {
    if [[ -s "$output" ]]; then
        curl "${curl_args[@]}" --continue-at -
    else
        curl "${curl_args[@]}"
    fi
}

while (( attempt <= max_attempts )); do
    if download_once; then
        curl_status=0
    else
        curl_status=$?
    fi

    if (( curl_status == 0 )); then
        if printf '%s  %s\n' "$checksum" "$output" | sha256sum --check -; then
            exit 0
        fi
        printf 'OpenWrt toolchain checksum mismatch: %s\n' "$output" >&2
        exit 1
    fi

    if [[ -s "$output" ]] && printf '%s  %s\n' "$checksum" "$output" | sha256sum --check --status -; then
        printf '%s  %s\n' "$checksum" "$output" | sha256sum --check -
        exit 0
    fi

    bytes=0
    if [[ -f "$output" ]]; then
        bytes=$(wc -c < "$output")
    fi
    printf 'OpenWrt toolchain download attempt %s/%s failed (curl exit %s, retained %s bytes)\n' \
        "$attempt" "$max_attempts" "$curl_status" "$bytes" >&2

    if (( attempt == max_attempts )); then
        exit "$curl_status"
    fi
    attempt=$((attempt + 1))
    sleep 2
done

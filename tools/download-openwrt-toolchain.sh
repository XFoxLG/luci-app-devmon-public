#!/bin/sh
set -u
if [ "$#" -ne 3 ]; then echo "usage: $0 SHA256 URL OUTPUT" >&2; exit 2; fi
checksum=$1
url=$2
output=$3
attempt=1
while [ "$attempt" -le 6 ]; do
    if [ -s "$output" ]; then
        if curl --fail --location --http1.1 --silent --show-error --connect-timeout 30 --max-time 300 --continue-at - --output "$output" "$url"; then curl_status=0; else curl_status=$?; fi
    else
        if curl --fail --location --http1.1 --silent --show-error --connect-timeout 30 --max-time 300 --output "$output" "$url"; then curl_status=0; else curl_status=$?; fi
    fi
    if [ "$curl_status" -eq 0 ]; then
        if printf '%s  %s\n' "$checksum" "$output" | sha256sum --check -; then exit 0; fi
        echo "OpenWrt toolchain checksum mismatch: $output" >&2
        exit 1
    fi
    if [ -s "$output" ] && printf '%s  %s\n' "$checksum" "$output" | sha256sum --check --status -; then
        printf '%s  %s\n' "$checksum" "$output" | sha256sum --check -
        exit 0
    fi
    bytes=0
    if [ -f "$output" ]; then bytes=$(wc -c < "$output"); fi
    printf 'OpenWrt toolchain download attempt %s/6 failed (curl exit %s, retained %s bytes)\n' "$attempt" "$curl_status" "$bytes" >&2
    if [ "$attempt" -eq 6 ]; then exit "$curl_status"; fi
    attempt=$((attempt + 1))
    sleep 2
done

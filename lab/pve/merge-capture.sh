#!/bin/bash
# Merge the internal/external capture streams for one hour (or all files).
#
#   merge-capture.sh <internal-dir> <external-dir> <out.pcap> [prefix...]
#
# Each prefix selects files whose name starts with it; hour 00 of a day passes
# both the current day's 00 prefix and the previous day's 23 prefix (rotation
# is not clock-aligned). With no prefix every file is merged. tcpslice merges
# by timestamp, producing a single pcap with each packet exactly once.
set -euo pipefail

internal=${1:?internal capture directory}
external=${2:?external capture directory}
out=${3:?output pcap}
shift 3

shopt -s nullglob
files=()
if [ "$#" -eq 0 ]; then
    files=("$internal"/*.pcap "$external"/*.pcap)
else
    for prefix in "$@"; do
        files+=("$internal/$prefix"*.pcap "$external/$prefix"*.pcap)
    done
fi
if [ "${#files[@]}" -eq 0 ]; then
    echo "no capture files in $internal or $external${*:+ for $*}" >&2
    exit 1
fi

command -v tcpslice >/dev/null || { echo "tcpslice is not installed" >&2; exit 1; }
tcpslice -w "$out" "${files[@]}"

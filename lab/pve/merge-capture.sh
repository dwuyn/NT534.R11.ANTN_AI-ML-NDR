#!/bin/bash
# Merge the internal/external capture streams for one hour (or all files).
#
#   merge-capture.sh <internal-dir> <external-dir> <out.pcap> [hour-prefix]
#
# Both streams start together and rotate hourly, so the hour prefix usually
# matches; merging by prefix keeps one hour per replay input. tcpslice merges
# by timestamp, producing a single pcap with each packet exactly once.
set -euo pipefail

internal=${1:?internal capture directory}
external=${2:?external capture directory}
out=${3:?output pcap}
hour=${4:-}

shopt -s nullglob
if [ -n "$hour" ]; then
    files=("$internal/$hour"*.pcap "$external/$hour"*.pcap)
else
    files=("$internal"/*.pcap "$external"/*.pcap)
fi
if [ "${#files[@]}" -eq 0 ]; then
    echo "no capture files in $internal or $external${hour:+ for $hour}" >&2
    exit 1
fi

command -v tcpslice >/dev/null || { echo "tcpslice is not installed" >&2; exit 1; }
tcpslice -w "$out" "${files[@]}"

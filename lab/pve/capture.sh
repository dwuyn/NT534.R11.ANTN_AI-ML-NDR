#!/bin/bash
# Two-stream capture on vmbr1.
#
# Guests are /32 with the host as gateway, so a routed LAN<->LAN packet enters
# vmbr1 from the source veth and leaves it again towards the destination veth:
# a plain tcpdump on vmbr1 records it twice (Zeek then logs duplicate DNS/SSH
# transactions and spurious retransmissions). Capture the two classes apart:
#   internal: LAN -> LAN, ingress only (-Q in) => exactly one copy per direction
#   external: everything else, both directions => request and response are both
#             kept (host -> guest is egress on vmbr1 and would be lost by -Q in)
# Each stream keeps its own hourly rotation; merge an hour with merge-capture.sh.
set -euo pipefail

ROOT=${NDR_PCAP_ROOT:-/mnt/hdd-other/ndr-lab/pcap}
LAN="10.77.0.0/24"
INTERNAL_FILTER="src net $LAN and dst net $LAN"
# Everything received/sent on vmbr1 that the internal stream does not already
# hold, plus host->guest traffic: 10.77.0.1 is the routed gateway, so its
# replies to guests are egress and are not captured by the internal -Q in
# stream. Guest->gateway stays in the internal stream (ingress, no duplicate).
EXTERNAL_FILTER="not (src net $LAN and dst net $LAN) or src host 10.77.0.1"

mkdir -p "$ROOT/internal" "$ROOT/external"

tcpdump -i vmbr1 -Q in -s 0 -U -G 3600 -Z root \
    -w "$ROOT/internal/%Y%m%dT%H%M%S.pcap" "$INTERNAL_FILTER" &
internal=$!
tcpdump -i vmbr1 -s 0 -U -G 3600 -Z root \
    -w "$ROOT/external/%Y%m%dT%H%M%S.pcap" "$EXTERNAL_FILTER" &
external=$!

cleanup() {
    kill "$internal" "$external" 2>/dev/null || true
    wait "$internal" "$external" 2>/dev/null || true
}
trap cleanup TERM INT

# If either stream dies, restart the unit rather than capture silently half the
# traffic (systemd Restart=always starts both again).
wait -n "$internal" "$external"
cleanup

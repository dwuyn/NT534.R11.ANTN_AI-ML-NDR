#!/bin/bash
# NDR lab NAT and attacker isolation. Idempotent; re-applied on boot by
# ndr-firewall.service. The attacker container may reach the LAN only, so it
# can never exfiltrate to the Internet.
set -euo pipefail

LAN=10.77.0.0/24
WAN=10.88.0.0/24

sysctl -q -w net.ipv4.ip_forward=1

ensure() {
    local table=$1
    shift
    iptables -t "$table" -C "$@" 2>/dev/null || iptables -t "$table" -A "$@"
}

# LAN (and only the LAN) is NATed out of the physical uplink.
ensure nat POSTROUTING -s "$LAN" -o vmbr0 -j MASQUERADE

# Return traffic for established flows, then attacker -> LAN, then drop the
# rest of the attacker's forwarded traffic.
iptables -C FORWARD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT 2>/dev/null ||
    iptables -I FORWARD 1 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
iptables -C FORWARD -s "$WAN" -d "$LAN" -j ACCEPT 2>/dev/null ||
    iptables -I FORWARD 2 -s "$WAN" -d "$LAN" -j ACCEPT
iptables -C FORWARD -s "$WAN" -j DROP 2>/dev/null ||
    iptables -I FORWARD 3 -s "$WAN" -j DROP

# bootstrap.sh removes its temporary provisioning NAT; make sure it stays gone.
iptables -t nat -D POSTROUTING -s "$WAN" -o vmbr0 -j MASQUERADE 2>/dev/null || true

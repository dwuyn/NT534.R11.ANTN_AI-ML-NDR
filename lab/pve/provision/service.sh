#!/bin/bash
# ndr-service (CT 202): unbound resolver with the exfil.lab forward, rsync
# target, nmap for the inventory action, smbclient for the nightly benign
# backup read, node-exporter.
set -euo pipefail
source /tmp/ndr-common.sh

apt-get install -y -qq --no-install-recommends unbound unbound-anchor nmap smbclient
if [ ! -s /var/lib/unbound/root.key ]; then
    unbound-anchor -a /var/lib/unbound/root.key || true
fi

cat > /etc/unbound/unbound.conf.d/ndr-lab.conf <<'EOF'
server:
    interface: 0.0.0.0
    access-control: 10.77.0.0/24 allow
    access-control: 127.0.0.0/8 allow
    do-ip6: no
    verbosity: 1
    # The attacker's authoritative server answers with lab-only fake records.
    domain-insecure: "exfil.lab"

forward-zone:
    name: "exfil.lab"
    forward-addr: 10.88.0.20

forward-zone:
    name: "."
    forward-addr: 1.1.1.1
    forward-addr: 8.8.8.8
EOF
unbound-checkconf
systemctl enable --now unbound
systemctl restart unbound

install -d -o labadmin -g labadmin /srv/backup

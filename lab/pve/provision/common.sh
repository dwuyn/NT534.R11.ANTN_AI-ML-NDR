#!/bin/bash
# Shared guest setup for the ndr Linux containers (run inside the CT).
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
: "${NDR_LAB_SSH_PASSWORD:?}"

apt-get update -qq
apt-get install -y -qq --no-install-recommends \
    ca-certificates curl openssh-server openssh-client rsync \
    ntpsec-ntpdate iproute2 procps prometheus-node-exporter

if ! id labadmin >/dev/null 2>&1; then
    useradd -m -s /bin/bash labadmin
fi
echo "labadmin:${NDR_LAB_SSH_PASSWORD}" | chpasswd

if ! grep -q '^PasswordAuthentication yes' /etc/ssh/sshd_config; then
    sed -i 's/^#\?PasswordAuthentication.*/PasswordAuthentication yes/' /etc/ssh/sshd_config
    grep -q '^PasswordAuthentication yes' /etc/ssh/sshd_config ||
        echo 'PasswordAuthentication yes' >> /etc/ssh/sshd_config
fi
systemctl enable --now ssh >/dev/null 2>&1 || systemctl restart ssh

install -d -o labadmin -g labadmin /srv/backup
systemctl enable --now prometheus-node-exporter >/dev/null 2>&1 ||
    systemctl restart prometheus-node-exporter

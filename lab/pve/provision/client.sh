#!/bin/bash
# ndr-client1..3 (CT 210-212): attack tooling plus benign traffic tools.
set -euo pipefail
source /tmp/ndr-common.sh

apt-get install -y -qq --no-install-recommends \
    nmap masscan hydra smbclient python3 python3-pip python3-impacket \
    iodine bind9-dnsutils

# Debian's python3-impacket ships only a subset of the example scripts; the
# D6 variants need psexec/smbexec/atexec, so install upstream impacket too.
python3 -m pip install --break-system-packages -q impacket

install -d -m 0755 /opt/ndr-sim

for tool in impacket-psexec impacket-smbexec impacket-atexec \
            impacket-wmiexec impacket-atexec nmap masscan hydra smbclient \
            iodine dnscat2; do
    command -v "$tool" >/dev/null || { echo "missing tool: $tool" >&2; exit 1; }
done

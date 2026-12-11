#!/bin/bash
# ndr-client1..3 (CT 210-212): attack tooling plus benign traffic tools.
set -euo pipefail
source /tmp/ndr-common.sh

apt-get install -y -qq --no-install-recommends \
    nmap masscan hydra smbclient sshpass python3 python3-pip \
    iodine bind9-dnsutils

# Debian's python3-impacket ships only a subset of the example scripts; the
# D6 variants need psexec/smbexec/atexec, so install upstream impacket and
# expose its entry points on the default PATH used by pct exec.
python3 -m pip install --break-system-packages --ignore-installed -q impacket
for script in /usr/local/bin/impacket-*; do
    [ -e "$script" ] && ln -sf "$script" "/usr/bin/$(basename "$script")"
done
# impacket 0.13 installs the example scripts under their bare .py names.
for tool in psexec smbexec wmiexec atexec; do
    if [ -f "/usr/local/bin/$tool.py" ]; then
        ln -sf "/usr/local/bin/$tool.py" "/usr/bin/impacket-$tool"
    fi
done

install -d -m 0755 /opt/ndr-sim

for tool in impacket-psexec impacket-smbexec impacket-atexec \
            impacket-wmiexec impacket-atexec nmap masscan hydra smbclient \
            iodine dnscat2; do
    command -v "$tool" >/dev/null || { echo "missing tool: $tool" >&2; exit 1; }
done

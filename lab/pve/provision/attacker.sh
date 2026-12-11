#!/bin/bash
# ndr-attacker (CT 201): C2 listener + authoritative DNS server sims, iodine
# and dnscat2 servers. The firewall keeps this guest off the Internet after
# provisioning.
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive

apt-get update -qq
apt-get install -y -qq --no-install-recommends \
    python3 iproute2 openssl iodine ruby ruby-dev bundler libssl-dev \
    gcc make git build-essential ca-certificates

install -d -m 0755 /opt/ndr-sim
install -m 0755 /tmp/ndr-sim/*.py /opt/ndr-sim/

if [ ! -x /usr/local/bin/dnscat2 ]; then
    rm -rf /tmp/dnscat2-src
    git clone --depth 1 -q https://github.com/iagox86/dnscat2.git /tmp/dnscat2-src
    make -s -C /tmp/dnscat2-src/client
    install -m 0755 /tmp/dnscat2-src/client/dnscat /usr/local/bin/dnscat2
    rm -rf /opt/dnscat2
    cp -a /tmp/dnscat2-src /opt/dnscat2
    (cd /opt/dnscat2/server && bundle install --quiet >/dev/null)
    cat > /usr/local/bin/dnscat2-server <<'EOF'
#!/bin/sh
cd /opt/dnscat2/server && exec ruby dnscat2.rb "$@"
EOF
    chmod 0755 /usr/local/bin/dnscat2-server
fi

command -v iodined >/dev/null
command -v dnscat2-server >/dev/null
command -v ss >/dev/null

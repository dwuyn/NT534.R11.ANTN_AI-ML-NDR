#!/bin/bash
# ndr-replay (CT 220): Docker for the pinned Zeek/Suricata replay, uv + repo.
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive

apt-get update -qq
apt-get install -y -qq --no-install-recommends docker.io docker-cli curl ca-certificates git libgomp1

systemctl enable --now docker
systemctl restart docker

if [ ! -x /usr/local/bin/uv ]; then
    curl -LsSf https://astral.sh/uv/install.sh | UV_INSTALL_DIR=/usr/local/bin sh
fi
ln -sf /usr/local/bin/uv /usr/bin/uv
ln -sf /usr/local/bin/uvx /usr/bin/uvx

cd /data/repo
/usr/local/bin/uv sync --no-dev
docker pull zeek/zeek:9.0.1
docker pull jasonish/suricata:8.0

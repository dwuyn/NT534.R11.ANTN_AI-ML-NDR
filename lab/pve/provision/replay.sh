#!/bin/bash
# ndr-replay (CT 220): Docker for the pinned Zeek/Suricata replay, uv + repo.
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive

apt-get update -qq
apt-get install -y -qq --no-install-recommends docker.io curl ca-certificates git

systemctl enable --now docker
systemctl restart docker

if ! command -v uv >/dev/null; then
    curl -LsSf https://astral.sh/uv/install.sh | UV_INSTALL_DIR=/usr/local/bin sh
fi

cd /data/repo
uv sync --no-dev
docker pull zeek/zeek:9.0.1
docker pull jasonish/suricata:8.0

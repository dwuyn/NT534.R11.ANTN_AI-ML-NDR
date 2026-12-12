#!/bin/bash
# Run one seeded attack day with the lab secrets loaded (hydra/impacket need
# NDR_LAB_SSH_PASSWORD / NDR_LAB_SMB_PASSWORD) and the repo as cwd so the
# variant split file resolves.
set -euo pipefail

[ -s /etc/ndr-lab/secrets.env ] || { echo "missing /etc/ndr-lab/secrets.env" >&2; exit 1; }
set -a
# shellcheck disable=SC1091
source /etc/ndr-lab/secrets.env
set +a
cd /opt/ndr-lab/repo
export NDR_LAB_ATTACK_OUT=${NDR_LAB_ATTACK_OUT:-/mnt/hdd-other/ndr-lab/attacks}
exec /usr/local/bin/uv run -q --project /opt/ndr-lab/repo ndr labgen attack "$@"

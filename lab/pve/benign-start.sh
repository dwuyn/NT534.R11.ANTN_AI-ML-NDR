#!/bin/bash
# Start one benign day for a timer instance without keeping the timer's
# service active: the generator runs as a transient systemd unit, so the
# daily timer can arm its next elapse and a service restart cannot double-run
# the day (an already-active generator is left untouched).
set -euo pipefail

instance=${1:?usage: ndr-benign-start.sh <instance>}
unit="ndr-benign-gen-$instance"

if systemctl is-active --quiet "$unit.service"; then
    echo "benign generator $unit already running"
    exit 0
fi
systemctl reset-failed "$unit.service" 2>/dev/null || true

exec systemd-run \
    --unit="$unit" \
    --collect \
    --quiet \
    --property=EnvironmentFile=/etc/ndr-lab/secrets.env \
    --property=WorkingDirectory=/opt/ndr-lab/repo \
    --property=RuntimeMaxSec=86400 \
    --property=SyslogIdentifier="$unit" \
    /usr/local/bin/uv run -q --project /opt/ndr-lab/repo \
        ndr labgen benign --profile "$instance" --day today

#!/bin/bash
# Build the unattended answer ISO for ndr-win from the lab/pve templates.
#
#   build-answer-iso.sh <build-dir> <output-iso> [secrets.env]
#
# The generated secrets are substituted into autounattend.xml / ndr-setup.ps1;
# windows_exporter.msi is downloaded once and reused from the build directory.
set -euo pipefail

SELF_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
BUILD=${1:?build directory}
OUT=${2:?output iso}
SECRETS=${3:-/etc/ndr-lab/secrets.env}

# shellcheck disable=SC1090
set -a
source "$SECRETS"
set +a
: "${NDR_LAB_WIN_ADMIN_PASSWORD:?}"
: "${NDR_LAB_SMB_PASSWORD:?}"

install -d -m 0755 "$BUILD"
sed -e "s|@@ADMIN_PASSWORD@@|${NDR_LAB_WIN_ADMIN_PASSWORD}|g" \
    "$SELF_DIR/autounattend.xml" > "$BUILD/autounattend.xml"
sed -e "s|@@SMB_PASSWORD@@|${NDR_LAB_SMB_PASSWORD}|g" \
    "$SELF_DIR/ndr-setup.ps1" > "$BUILD/ndr-setup.ps1"
cp "$SELF_DIR/ndr-setup.cmd" "$BUILD/ndr-setup.cmd"

if [ ! -s "$BUILD/windows_exporter.msi" ]; then
    curl -fsSL -o "$BUILD/windows_exporter.msi" \
        https://github.com/prometheus-community/windows_exporter/releases/download/v0.32.2/windows_exporter-0.32.2-amd64.msi
fi

genisoimage -quiet -J -R -V NDRUNATTEND -o "$OUT" "$BUILD"
echo "wrote $OUT"

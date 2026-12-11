#!/bin/bash
# Task 4 smoke gate: one plain run per attack family, then a real replay of
# the captured traffic through the pinned Zeek/Suricata containers.
#
#   lab/pve/smoke.sh                    # 10 minutes per family (~50 min)
#   SMOKE_SECONDS=120 lab/pve/smoke.sh  # short form (< 15 min)
#
# Run as root on the PVE host after bootstrap.sh. Exits 0 only when all five
# detector families produced labels and the replay logs are non-empty.
set -euo pipefail

LAB_ROOT=${NDR_LAB_ROOT:-/mnt/hdd-other/ndr-lab}
REPO=${NDR_HOST_REPO:-/opt/ndr-lab/repo}
SECONDS_PER_RUN=${SMOKE_SECONDS:-600}
RUN_TS=$(date +%Y%m%dT%H%M%S)
OUT="$LAB_ROOT/smoke/$RUN_TS"
ATTACKS="$OUT/attacks"
PCAP="$OUT/smoke.pcap"
LABELS="$OUT/labels.json"
ALL_LABELS="$OUT/all-labels.json"

[ "$(id -u)" -eq 0 ] || { echo "smoke must run as root on the PVE host" >&2; exit 1; }
UV=/usr/local/bin/uv
[ -x "$UV" ] || { echo "uv is not installed; run bootstrap.sh first" >&2; exit 1; }
[ -s /etc/ndr-lab/secrets.env ] || { echo "missing /etc/ndr-lab/secrets.env" >&2; exit 1; }
set -a
# shellcheck disable=SC1091
source /etc/ndr-lab/secrets.env
set +a
mkdir -p "$OUT" "$ATTACKS"
chown -R 100000:100000 "$OUT"

cleanup() {
    if [ -n "${CAPTURE_PID:-}" ]; then
        kill "$CAPTURE_PID" 2>/dev/null || true
        wait "$CAPTURE_PID" 2>/dev/null || true
    fi
}
trap cleanup EXIT

echo "==> capturing $PCAP"
tcpdump -i vmbr1 -s 0 -U -w "$PCAP" &
CAPTURE_PID=$!
sleep 2

# Seed an HTTPS flow so ssl.log is covered even though the plain D5 beacon is
# HTTP; the 30-minute benign verification covers SSL from normal browsing too.
pct exec 210 -- curl -fsS --max-time 60 -o /dev/null https://www.wikipedia.org/ || true
# Seed a complete SMB2 tree-connect/upload so smb_mapping/smb_files are covered
# even when the D6 impacket run is refused by SVCManager (non-admin labuser).
pct exec 210 --keep-env 1 -- sh -c 'smbclient //10.77.0.40/share \
    -U "labuser%$NDR_LAB_SMB_PASSWORD" \
    -c "ls; put /etc/hostname smoke-upload.txt; get smoke-upload.txt /tmp/smoke-upload.txt" \
    >/dev/null 2>&1 || true'

echo "==> running one plain variant per family (${SECONDS_PER_RUN}s each)"
NDR_LAB_ATTACK_OUT="$ATTACKS" "$UV" run --project "$REPO" python - \
    "$SECONDS_PER_RUN" "$ALL_LABELS" "$LABELS" "$OUT" <<'PY'
import json
import sys
import time
from pathlib import Path

from ndr.labgen.attacks import (
    LAN_SERVICE,
    LAN_VICTIM,
    LAN_WINDOWS,
    VARIANTS,
    WAN_ATTACKER,
    AttackRun,
    run_attack,
)

seconds = float(sys.argv[1])
all_labels_path = Path(sys.argv[2])
labels_path = Path(sys.argv[3])
out = Path(sys.argv[4])
# ndr/lab.py rejects D6 until Task 8; replay still gets the other four.
REPLAYABLE = {"D2", "D3", "D5", "D7"}
PEER = {
    "D2": LAN_VICTIM,
    "D3": LAN_VICTIM,
    "D5": WAN_ATTACKER,
    "D6": LAN_WINDOWS,
    "D7": LAN_SERVICE,
}

runs = []
for detector in ("D2", "D3", "D5", "D6", "D7"):
    variant = next(v for v in VARIANTS[detector] if not v.evasive)
    params = dict(variant.params)
    params["duration"] = seconds
    params.setdefault("guest", 210)
    now = time.time()
    runs.append(
        AttackRun(
            detector=detector,
            variant_id=variant.variant_id,
            evasive=False,
            attacker_ip=WAN_ATTACKER,
            victim_ip=PEER[detector],
            start_ts=now,
            end_ts=now + seconds,
            params=params,
        )
    )

labels = []
for run in runs:
    print(f"==> {run.detector}/{run.variant_id}", flush=True)
    labels.append(run_attack(run))

all_labels_path.write_text(
    json.dumps([label.model_dump(mode="json") for label in labels], indent=2),
    encoding="utf-8",
)
labels_path.write_text(
    json.dumps(
        [
            label.model_dump(mode="json")
            for label in labels
            if label.expected_detection[0] in REPLAYABLE
        ],
        indent=2,
    ),
    encoding="utf-8",
)
found = {label.expected_detection[0] for label in labels}
expected = {"D2", "D3", "D5", "D6", "D7"}
if found != expected:
    raise SystemExit(f"labels missing detectors: {sorted(expected - found)}")
print(f"==> labels for {', '.join(sorted(found))} written to {all_labels_path}")
PY

cleanup
trap - EXIT
echo "==> captured $(stat -c %s "$PCAP") bytes"

echo "==> replaying in CT 220"
CT_OUT="/data/smoke/$RUN_TS/replay"
pct exec 220 -- bash -lc "cd /data/repo && uv run ndr labgen replay \
    --pcap /data/smoke/$RUN_TS/smoke.pcap \
    --labels /data/smoke/$RUN_TS/labels.json \
    --out $CT_OUT \
    --site /data/zeek-site \
    --rules /data/rules/latest"

RAW="$OUT/replay/raw"
require_log() {
    local name=$1
    local file="$RAW/$name"
    if [ ! -s "$file" ]; then
        echo "SMOKE FAIL: $file is missing or empty" >&2
        exit 1
    fi
    echo "    $name: $(wc -l < "$file") lines"
}

echo "==> checking replay logs"
for name in conn.log dns.log http.log ssl.log ssh.log eve.json; do
    require_log "$name"
done
shopt -s nullglob
smb_logs=("$RAW"/smb_*.log)
if [ "${#smb_logs[@]}" -eq 0 ]; then
    echo "SMOKE FAIL: no non-empty smb_*.log in $RAW" >&2
    exit 1
fi
for file in "${smb_logs[@]}"; do
    [ -s "$file" ] || { echo "SMOKE FAIL: $file is empty" >&2; exit 1; }
    echo "    $(basename "$file"): $(wc -l < "$file") lines"
done

echo "SMOKE OK ($OUT)"

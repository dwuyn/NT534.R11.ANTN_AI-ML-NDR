#!/bin/bash
# Daily collection driver for the PVE lab (ndr-daily.timer, 01:10).
#
# For the requested day (default yesterday):
#   1. merge the internal/external capture streams per hour and replay each
#      merged pcap through the pinned Zeek/Suricata containers;
#   2. build the run manifest (one-hour benign runs per LAN host, minus hours
#      overlapping an attack for that attack's hosts, plus the attack labels);
#   3. prepare lab-v3 run directories and run dataset QC.
set -euo pipefail

LAB_ROOT=${NDR_LAB_ROOT:-/mnt/hdd-other/ndr-lab}
REPO=${NDR_HOST_REPO:-/opt/ndr-lab/repo}
UV=/usr/local/bin/uv

DAY_ARG=yesterday
while [ "$#" -gt 0 ]; do
    case "$1" in
        --day)
            DAY_ARG=${2:?--day needs a value}
            shift 2
            ;;
        *)
            echo "unknown argument: $1" >&2
            exit 2
            ;;
    esac
done

command -v "$UV" >/dev/null || { echo "uv is not installed" >&2; exit 1; }
if ! DAY=$(date -d "$DAY_ARG" +%F 2>/dev/null); then
    echo "invalid --day $DAY_ARG (use yesterday, today or YYYY-MM-DD)" >&2
    exit 2
fi
DAY_COMPACT=${DAY//-/}
LOGS="$LAB_ROOT/logs"
mkdir -p "$LOGS"
# Tee everything; the cron/timer journal keeps the exit status.
exec > >(tee -a "$LOGS/daily-$DAY.log") 2>&1

echo "==> daily collection for $DAY ($(date -Is))"
RULES_DATE=${NDR_RULES_DATE:-$(cat "$LAB_ROOT/rules/pinned" 2>/dev/null || date +%Y%m%d)}
RULES_DIR="$LAB_ROOT/rules/$RULES_DATE"
[ -s "$RULES_DIR/suricata.rules" ] || {
    echo "missing rules snapshot $RULES_DIR" >&2
    exit 1
}

MERGE="$LAB_ROOT/merge/$DAY"
RAW="$LAB_ROOT/raw/$DAY"
RUNS="$LAB_ROOT/runs/$DAY"
MANIFEST="$LAB_ROOT/manifests/$DAY.json"
mkdir -p "$MERGE" "$RAW" "$RUNS" "$LAB_ROOT/manifests"
chown -R 100000:100000 "$MERGE" "$RAW"
echo '[]' > "$LAB_ROOT/empty-labels.json"
chmod 0644 "$LAB_ROOT/empty-labels.json"

# --------------------------------------------------------------------------
# 1. merge and replay every captured hour of the day
# --------------------------------------------------------------------------
declare -A hour_prefixes=()
for file in "$LAB_ROOT/pcap/internal/${DAY_COMPACT}T"*.pcap \
            "$LAB_ROOT/pcap/external/${DAY_COMPACT}T"*.pcap; do
    [ -e "$file" ] || continue
    base=$(basename "$file")
    hour_prefixes["${base:0:11}"]=1
done

if [ "${#hour_prefixes[@]}" -eq 0 ]; then
    echo "==> no capture files for $DAY; nothing to collect yet"
    exit 0
fi

# Disk guard (ruling R27): do not start new merges when the lab volume is
# nearly full; capture keeps running and a later run catches up.
AVAIL_KB=$(df -Pk "$LAB_ROOT" | awk 'NR==2 {print $4}')
if [ "${AVAIL_KB:-0}" -lt $((25 * 1024 * 1024)) ]; then
    echo "free space on $LAB_ROOT is $((AVAIL_KB / 1024 / 1024)) GB (< 25 GB);" \
         "skipping new merges for $DAY; capture continues" >&2
    exit 1
fi

mapfile -t prefixes < <(printf '%s\n' "${!hour_prefixes[@]}" | sort)
for prefix in "${prefixes[@]}"; do
    hour=${prefix:9:2}
    merged="$MERGE/$hour.pcap"
    if [ ! -s "$merged" ]; then
        echo "==> merge hour $hour"
        /usr/local/sbin/ndr-merge-capture.sh \
            "$LAB_ROOT/pcap/internal" "$LAB_ROOT/pcap/external" \
            "$merged" "$prefix"
    fi
    raw_hour="$RAW/$hour"
    if [ -s "$raw_hour/raw/conn.log" ]; then
        echo "==> hour $hour already replayed"
        continue
    fi
    echo "==> replay hour $hour"
    rm -rf "$raw_hour"
    pct exec 220 -- bash -lc "cd /data/repo && uv run ndr labgen replay \
        --pcap /data/merge/$DAY/$hour.pcap \
        --labels /data/empty-labels.json \
        --out /data/raw/$DAY/$hour \
        --site /data/zeek-site \
        --rules /data/rules/$RULES_DATE"
done

# --------------------------------------------------------------------------
# 2. run manifest: benign hours per host + the day's attacks
# --------------------------------------------------------------------------
available_hours=()
for raw_hour in "$RAW"/*; do
    [ -d "$raw_hour" ] || continue
    [ -s "$raw_hour/raw/conn.log" ] || continue
    available_hours+=(--hour "$((10#$(basename "$raw_hour")))")
done
labels_file="$LAB_ROOT/labels/labels-$DAY.json"
manifest_args=(labgen day-manifest --day "$DAY" --out "$MANIFEST")
if [ -s "$labels_file" ]; then
    manifest_args+=(--labels "$labels_file")
fi
if [ "${#available_hours[@]}" -gt 0 ]; then
    manifest_args+=("${available_hours[@]}")
fi
echo "==> build manifest"
"$UV" run -q --project "$REPO" ndr "${manifest_args[@]}"

# --------------------------------------------------------------------------
# 3. prepare run directories and QC
# --------------------------------------------------------------------------
rm -rf "$RUNS"
raw_dirs=()
for raw_hour in "$RAW"/*; do
    [ -s "$raw_hour/raw/conn.log" ] || continue
    raw_dirs+=("$raw_hour/raw")
done
if [ "${#raw_dirs[@]}" -eq 0 ]; then
    echo "no replayed hours to prepare for $DAY" >&2
    exit 1
fi
echo "==> prepare lab-v3 runs"
"$UV" run -q --project "$REPO" python - "$MANIFEST" "$RUNS" "${raw_dirs[@]}" <<'PY'
import json
import sys
from bisect import bisect_left
from pathlib import Path

from ndr.lab import load_lab_manifest
from ndr.labgen.replay import prepare_lab_v3

manifest = Path(sys.argv[1])
out = Path(sys.argv[2])
raws = [Path(value) for value in sys.argv[3:]]
runs = load_lab_manifest(manifest)

# A benign host-hour with no connection events (e.g. the attacker outside an
# attack window) cannot become a run; drop it before prepare_lab_v3, which
# requires conn events for every window.
times: list[float] = []
for raw in raws:
    connector = raw / "conn.log"
    if not connector.is_file():
        continue
    for line in connector.read_text(encoding="utf-8").splitlines():
        try:
            times.append(float(json.loads(line)["ts"]))
        except (json.JSONDecodeError, KeyError, TypeError, ValueError):
            continue
times.sort()
kept = []
for run in runs:
    start = bisect_left(times, run.start_ts.timestamp())
    end = bisect_left(times, run.end_ts.timestamp())
    if end > start:
        kept.append(run)
filtered = manifest.with_name(manifest.stem + "-filtered.json")
filtered.write_text(
    json.dumps([run.model_dump(mode="json") for run in kept], indent=2) + "\n",
    encoding="utf-8",
)
print(f"dropped {len(runs) - len(kept)} run windows without conn events")
paths = prepare_lab_v3(raws, filtered, out)
print(f"prepared {len(paths)} lab-v3 runs in {out}")
PY

echo "==> dataset QC"
"$UV" run -q --project "$REPO" ndr dataset-qc \
    --runs "$RUNS" --json "$RUNS/qc.json"

# QC "clean" means dataset-qc completed and wrote its report; QC warnings
# (duplicate_capture, coverage, attack_peer_contact) are logged but do not
# block retention. A replay/prepare/QC *failure* exits earlier and keeps the
# pcaps.
[ -s "$RUNS/qc.json" ] || { echo "dataset-qc did not write $RUNS/qc.json" >&2; exit 1; }
python3 - "$RUNS/qc.json" <<'PY'
import json
import sys

report = json.load(open(sys.argv[1], encoding="utf-8"))
print(
    "QC:",
    f"runs={report.get('flagged_runs') and len(report['flagged_runs'])}",
    f"duplicate_groups={len(report.get('duplicate_captures', []))}",
    f"flagged_sources={report.get('flagged_sources', [])}",
)
PY

# Retention (ruling R27): compress the day's hourly raw captures (files older
# than 10 minutes so the currently written hour is untouched), keep the
# compressed copies for 48 h, then delete only those. Prepared runs and the
# replay manifest stay permanent. Merged pcaps are reproducible from the
# compressed raw streams and are removed after a clean prepare/QC.
echo "==> compressing $DAY raw captures"
compressed=0
if command -v zstd >/dev/null 2>&1; then
    while IFS= read -r -d '' file; do
        zstd -3 -q --rm "$file"
        compressed=$((compressed + 1))
    done < <(find "$LAB_ROOT/pcap/internal" "$LAB_ROOT/pcap/external" \
        -maxdepth 1 -type f -name "${DAY_COMPACT}T*.pcap" -mmin +10 -print0)
else
    while IFS= read -r -d '' file; do
        gzip -6 "$file"
        compressed=$((compressed + 1))
    done < <(find "$LAB_ROOT/pcap/internal" "$LAB_ROOT/pcap/external" \
        -maxdepth 1 -type f -name "${DAY_COMPACT}T*.pcap" -mmin +10 -print0)
fi
echo "==> compressed $compressed hourly capture files"
rm -f "$MERGE"/*.pcap

deleted=0
for pattern in '*.pcap.zst' '*.pcap.gz'; do
    while IFS= read -r -d '' file; do
        rm -f "$file"
        deleted=$((deleted + 1))
    done < <(find "$LAB_ROOT/pcap/internal" "$LAB_ROOT/pcap/external" \
        -maxdepth 1 -type f -name "$pattern" -mmin +2880 -print0)
done
echo "==> retention deleted $deleted compressed captures older than 48 h"
echo "==> daily collection for $DAY complete"

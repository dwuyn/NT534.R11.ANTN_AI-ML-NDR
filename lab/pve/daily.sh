#!/bin/bash
# Daily collection driver for the PVE lab (ndr-daily.timer, 01:10).
#
# For the requested day (default yesterday):
#   1. merge the internal/external capture streams per closed hour and replay
#      each merged pcap through the pinned Zeek/Suricata containers;
#   2. build the run manifest (one-hour benign runs per LAN host, minus hours
#      overlapping an attack for that attack's hosts, plus the attack labels);
#   3. prepare lab-v3 run directories, slice benign runs per host, run QC;
#   4. compress earlier days' captures once their QC is clean (R62); the
#      compressed copies are kept forever, never deleted.
set -euo pipefail
shopt -s nullglob

LAB_ROOT=${NDR_LAB_ROOT:-/mnt/hdd-other/ndr-lab}
REPO=${NDR_HOST_REPO:-/opt/ndr-lab/repo}
UV=/usr/local/bin/uv

DAY_ARG=yesterday
DAY_EXPLICIT=0
DRY_RUN=0
while [ "$#" -gt 0 ]; do
    case "$1" in
        --day)
            DAY_ARG=${2:?--day needs a value}
            DAY_EXPLICIT=1
            shift 2
            ;;
        --dry-run)
            DRY_RUN=1
            shift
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
LOGS="$LAB_ROOT/logs"
mkdir -p "$LOGS" "$LAB_ROOT/tmp"
# Tee everything; the cron/timer journal keeps the exit status.
exec > >(tee -a "$LOGS/daily-$DAY.log") 2>&1

echo "==> daily collection for $DAY ($(date -Is))"
RULES_DATE=${NDR_RULES_DATE:-$(cat "$LAB_ROOT/rules/pinned" 2>/dev/null || date +%Y%m%d)}
RULES_DIR="$LAB_ROOT/rules/$RULES_DATE"
[ -s "$RULES_DIR/suricata.rules" ] || {
    echo "missing rules snapshot $RULES_DIR" >&2
    exit 1
}

# Process one collection day. It is a function so the bounded catch-up sweep
# can replay an older pending day through exactly the same pipeline.
process_day() {
    local DAY=$1
    local DAY_COMPACT=${DAY//-/}
    local PREV_DAY PREV_COMPACT
    PREV_DAY=$(date -d "$DAY -1 day" +%F)
    PREV_COMPACT=${PREV_DAY//-/}

MERGE="$LAB_ROOT/merge/$DAY"
RAW="$LAB_ROOT/raw/$DAY"
RUNS="$LAB_ROOT/runs/$DAY"
MANIFEST="$LAB_ROOT/manifests/$DAY.json"
QC_HISTORY="$LAB_ROOT/qc-history/$DAY.jsonl"
mkdir -p "$MERGE" "$RAW" "$RUNS" "$LAB_ROOT/manifests" "$LAB_ROOT/qc-history"
chown -R 100000:100000 "$MERGE" "$RAW"
echo '[]' > "$LAB_ROOT/empty-labels.json"
chmod 0644 "$LAB_ROOT/empty-labels.json"

compress_file() {
    local file=$1
    # R62: compressed captures are kept, so there is no deletion clock; leave
    # zstd/gzip's original mtime as the capture's provenance.
    if command -v zstd >/dev/null 2>&1; then
        zstd -3 -q --rm "$file"
    else
        gzip -6 "$file"
    fi
}

# --------------------------------------------------------------------------
# 0. retention of earlier days runs BEFORE the disk guard, so a nearly full
#    volume can free space before deciding whether to skip new work.
# --------------------------------------------------------------------------
echo "==> retention sweep before new work"
# R34/R62: only days strictly before $DAY, with every captured hour replayed
# (.complete) and a clean QC record may be compressed. The day being processed
# is never touched, and the compressed copies are kept (no deletion window).
retention_list=$(mktemp)
if ! "$UV" run -q --project "$REPO" python - "$LAB_ROOT" "$DAY" \
    <<'PY' > "$retention_list"
import json
import sys
from collections import defaultdict
from datetime import date, datetime
from pathlib import Path

from ndr.labgen.daily import retention_candidates

root = Path(sys.argv[1])
qc_history = root / "qc-history"
runs_root = root / "runs"

# Flags inherent to the lab's per-host one-hour benign windows: an idle host
# (or a partial first day) leaves coverage gaps, Suricata flow rows share a
# timestamp, and byte-identical slices of one hour are duplicates. Any other
# flag means the replay/prepare output is suspect and its captures must stay
# raw so the day can be replayed.
STRUCTURAL_FLAGS = frozenset(
    {
        "window_coverage",
        "internal_gap",
        "distinct_ts:eve",
        "exact_duplicates:eve",
        "duplicate_capture",
    }
)


def newest_complete(day: date) -> float:
    """Newest ``.complete`` marker time under ``raw/<day>`` (0 when none)."""

    directory = root / "raw" / day.isoformat()
    return max(
        (
            marker.stat().st_mtime
            for marker in directory.glob("*/.complete")
            if marker.is_file()
        ),
        default=0.0,
    )


def qc_flags(day: date) -> set[str] | None:
    """Flags recorded for ``day``; ``None`` when no fresh QC evidence exists."""

    newest = newest_complete(day)
    history = qc_history / f"{day.isoformat()}.jsonl"
    if history.is_file():
        entries = [
            line
            for line in history.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        if entries:
            try:
                summary = json.loads(entries[-1])
            except json.JSONDecodeError:
                summary = {}
            flags = summary.get("flags")
            if flags is not None:
                # A QC line older than the last replay describes other data;
                # keep the day raw and let the next pass re-audit it.
                try:
                    checked = datetime.fromisoformat(
                        summary["checked_at"]
                    ).timestamp()
                except (KeyError, TypeError, ValueError):
                    return None
                if checked < newest:
                    return None
                return set(flags)
    # Older history entries predate the ``flags`` summary; the day's full QC
    # report is still on disk, and it must also be newer than the last replay.
    report = runs_root / day.isoformat() / "qc.json"
    if not report.is_file() or report.stat().st_mtime < newest:
        return None
    try:
        data = json.loads(report.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return None
    flags = set(data.get("flags") or [])
    for source in (data.get("sources") or {}).values():
        flags.update(source.get("flags") or [])
    for run in (data.get("runs") or {}).values():
        flags.update(run.get("flags") or [])
    return flags


by_day: dict[date, list[Path]] = defaultdict(list)
for path in retention_candidates(
    root / "pcap", root / "raw", qc_history, sys.argv[2]
):
    by_day[datetime.strptime(path.name[:8], "%Y%m%d").date()].append(path)

for day, files in sorted(by_day.items()):
    flags = qc_flags(day)
    if flags is None:
        print(
            f"retention: {day} has no fresh QC evidence; keeping captures raw",
            file=sys.stderr,
        )
        continue
    unexpected = sorted(flags - STRUCTURAL_FLAGS)
    if unexpected:
        print(
            f"retention: {day} QC is not clean ({', '.join(unexpected)});"
            " keeping captures raw",
            file=sys.stderr,
        )
        continue
    for path in files:
        print(path)
PY
then
    rm -f "$retention_list"
    echo "retention selector failed; refusing to run" >&2
    return 1
fi
mapfile -t retention_files < "$retention_list"
rm -f "$retention_list"
if [ "$DRY_RUN" -eq 1 ]; then
    for file in "${retention_files[@]}"; do
        echo "would compress $file"
    done
    echo "==> dry run: ${#retention_files[@]} captures would be compressed"
    return 0
fi
for file in "${retention_files[@]}"; do
    # Extra safety for a capture that is somehow still being written.
    if [ -n "$(find "$file" -maxdepth 0 -mmin -10 -print -quit)" ]; then
        continue
    fi
    compress_file "$file"
done
echo "==> retention compressed ${#retention_files[@]} captures (kept, R62)"

# Disk guard (ruling R27): do not start new merges when the lab volume is
# nearly full; capture keeps running and a later run catches up.
AVAIL_KB=$(df -Pk "$LAB_ROOT" | awk 'NR==2 {print $4}')
if [ "${AVAIL_KB:-0}" -lt $((25 * 1024 * 1024)) ]; then
    echo "free space on $LAB_ROOT is $((AVAIL_KB / 1024 / 1024)) GB (< 25 GB);" \
         "skipping new merges for $DAY; capture continues" >&2
    return 1
fi

# --------------------------------------------------------------------------
# 1. merge and replay every closed hour of the day
# --------------------------------------------------------------------------
declare -A hour_prefixes=()
for file in "$LAB_ROOT/pcap/internal/${DAY_COMPACT}T"*.pcap \
            "$LAB_ROOT/pcap/external/${DAY_COMPACT}T"*.pcap; do
    [ -e "$file" ] || continue
    base=$(basename "$file")
    hour_prefixes["${base:0:11}"]=1
done
# Already-replayed hours whose captures are compressed (or whose pcap is gone)
for raw_hour in "$RAW"/*; do
    [ -f "$raw_hour/.complete" ] || continue
    hour=$(basename "$raw_hour")
    hour_prefixes["${DAY_COMPACT}T$hour"]=1
done
# Rotation is not clock-aligned: the previous day's last file can hold the
# first minutes of this day, so hour 00 also merges that tail.
prev_prefix="${PREV_COMPACT}T23"
prev_files=("$LAB_ROOT/pcap/internal/${prev_prefix}"*.pcap* \
            "$LAB_ROOT/pcap/external/${prev_prefix}"*.pcap*)
if [ "${#prev_files[@]}" -gt 0 ]; then
    hour_prefixes["${DAY_COMPACT}T00"]=1
fi

last_pcap_ts() {
    local file=$1
    case "$file" in
        *.pcap.zst)
            zstd -d -q -c "$file" | tcpdump -r - -tt -n 2>/dev/null |
                awk 'END {print $1}'
            ;;
        *.pcap.gz)
            gzip -dc "$file" | tcpdump -r - -tt -n 2>/dev/null |
                awk 'END {print $1}'
            ;;
        *)
            tcpdump -r "$file" -tt -n 2>/dev/null | awk 'END {print $1}'
            ;;
    esac
}

# Legacy raw dirs from before the .complete marker: write a marker only when
# the replay actually covers the capture window (last conn >= pcap last - 120
# s); otherwise drop the raw dir so the normal replay path rebuilds it.
for raw_hour in "$RAW"/*; do
    [ -d "$raw_hour/raw" ] || continue
    [ -s "$raw_hour/raw/conn.log" ] || continue
    [ -f "$raw_hour/.complete" ] && continue
    hour=$(basename "$raw_hour")
    sources=("$LAB_ROOT/pcap/internal/${DAY_COMPACT}T$hour"*.pcap* \
             "$LAB_ROOT/pcap/external/${DAY_COMPACT}T$hour"*.pcap*)
    if [ "${#sources[@]}" -eq 0 ]; then
        echo "==> legacy hour $hour has no source captures; leaving raw as is"
        continue
    fi
    if [ -n "$(find "$LAB_ROOT/pcap/internal" "$LAB_ROOT/pcap/external" \
        -maxdepth 1 -type f -name "${DAY_COMPACT}T$hour*.pcap" -mmin -10 \
        -print -quit)" ]; then
        echo "==> legacy hour $hour capture still open; will replay"
        rm -rf "$raw_hour"
        continue
    fi
    pcap_last=0
    for source in "${sources[@]}"; do
        last=$(last_pcap_ts "$source")
        if awk -v a="$last" -v b="$pcap_last" 'BEGIN {exit !(a > b)}'; then
            pcap_last=$last
        fi
    done
    conn_last=$(python3 - "$raw_hour/raw/conn.log" <<'PY'
import json
import sys

last = 0.0
for line in open(sys.argv[1], encoding="utf-8"):
    try:
        last = max(last, float(json.loads(line)["ts"]))
    except (json.JSONDecodeError, KeyError, TypeError, ValueError):
        continue
print(last)
PY
)
    if [ -n "$pcap_last" ] && awk -v c="$conn_last" -v p="$pcap_last" \
        'BEGIN {exit !(c >= p - 120)}'; then
        printf 'legacy=1\nconn_last_ts=%s\npcap_last_ts=%s\nreplayed_at=%s\n' \
            "$conn_last" "$pcap_last" "$(date -Is)" > "$raw_hour/.complete"
        echo "==> marked legacy replay hour $hour complete"
    else
        echo "==> legacy hour $hour replay does not cover the capture; will replay"
        rm -rf "$raw_hour"
    fi
done

if [ "${#hour_prefixes[@]}" -eq 0 ]; then
    echo "==> no capture files or completed hours for $DAY; nothing to collect yet"
    return 0
fi

mapfile -t prefixes < <(printf '%s\n' "${!hour_prefixes[@]}" | sort)
for key in "${prefixes[@]}"; do
    hour=${key:9:2}
    raw_hour="$RAW/$hour"
    if [ -f "$raw_hour/.complete" ]; then
        echo "==> hour $hour already replayed"
        continue
    fi
    merge_prefixes=("$key")
    if [ "$hour" = "00" ] && [ "${#prev_files[@]}" -gt 0 ]; then
        merge_prefixes+=("$prev_prefix")
    fi
    open_file=""
    for prefix in "${merge_prefixes[@]}"; do
        open_file=$(find "$LAB_ROOT/pcap/internal" "$LAB_ROOT/pcap/external" \
            -maxdepth 1 -type f -name "${prefix}*.pcap" -mmin -10 \
            -print -quit)
        [ -n "$open_file" ] && break
    done
    if [ -n "$open_file" ]; then
        echo "==> hour $hour capture still open (or modified < 10 min); skipping"
        continue
    fi
    merged="$MERGE/$hour.pcap"
    rm -f "$merged"
    echo "==> merge hour $hour"
    NDR_MERGE_TMPDIR="$LAB_ROOT/tmp" \
        /usr/local/sbin/ndr-merge-capture.sh \
        "$LAB_ROOT/pcap/internal" "$LAB_ROOT/pcap/external" \
        "$merged" "${merge_prefixes[@]}" || {
        echo "merge failed for hour $hour" >&2
        return 1
    }
    echo "==> replay hour $hour"
    rm -rf "$raw_hour"
    pct exec 220 -- bash -lc "cd /data/repo && uv run ndr labgen replay \
        --pcap /data/merge/$DAY/$hour.pcap \
        --labels /data/empty-labels.json \
        --out /data/raw/$DAY/$hour \
        --site /data/zeek-site \
        --rules /data/rules/$RULES_DATE"
    sha=$(sha256sum "$merged" | awk '{print $1}')
    printf 'pcap_sha256=%s\nreplayed_at=%s\n' "$sha" "$(date -Is)" \
        > "$raw_hour/.complete"
    # The merged pcap is no longer needed once its raw logs are written.
    rm -f "$merged"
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
if [ "${#available_hours[@]}" -eq 0 ]; then
    echo "no replayed hours to prepare for $DAY" >&2
    return 1
fi
labels_file="$LAB_ROOT/labels/labels-$DAY.json"
manifest_args=(labgen day-manifest --day "$DAY" --out "$MANIFEST")
if [ -s "$labels_file" ]; then
    manifest_args+=(--labels "$labels_file")
fi
manifest_args+=("${available_hours[@]}")
echo "==> build manifest"
"$UV" run -q --project "$REPO" ndr "${manifest_args[@]}"

# --------------------------------------------------------------------------
# 3. prepare run directories (per-host benign slicing) and QC
# --------------------------------------------------------------------------
rm -rf "$RUNS"
raw_dirs=()
for raw_hour in "$RAW"/*; do
    [ -s "$raw_hour/raw/conn.log" ] || continue
    raw_dirs+=("$raw_hour/raw")
done
echo "==> prepare lab-v3 runs"
"$UV" run -q --project "$REPO" python - "$MANIFEST" "$RUNS" "${raw_dirs[@]}" <<'PY'
import json
import sys
from pathlib import Path

from ndr.lab import load_lab_manifest
from ndr.labgen.daily import filter_runs_with_conn, slice_benign_runs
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
kept, missing_attacks = filter_runs_with_conn(runs, times)
if missing_attacks:
    raise SystemExit(
        "attack runs with no conn events: " + ", ".join(missing_attacks)
    )
filtered = manifest.with_name(manifest.stem + "-filtered.json")
filtered.write_text(
    json.dumps([run.model_dump(mode="json") for run in kept], indent=2) + "\n",
    encoding="utf-8",
)
print(f"dropped {len(runs) - len(kept)} run windows without conn events")
paths = prepare_lab_v3(raws, filtered, out)

# R28: slice benign runs by originating host so a flow appears in exactly one
# benign run; attack traffic stays only in the attacker's run.
counts = slice_benign_runs(paths, kept)
print(f"sliced {len(counts)} benign runs by originating host")

# A host may originate no traffic in an hour; its sliced benign run is empty
# and would otherwise be an identical duplicate of another empty run. Drop it
# from both the run tree and the manifest.
empty_benign = {
    run.run_id
    for run in kept
    if run.kind == "benign"
    and not (out / run.run_id / "conn.jsonl").stat().st_size
}
if empty_benign:
    import shutil

    for run_id in sorted(empty_benign):
        shutil.rmtree(out / run_id, ignore_errors=True)
    kept = [run for run in kept if run.run_id not in empty_benign]
    filtered.write_text(
        json.dumps(
            [run.model_dump(mode="json") for run in kept], indent=2
        )
        + "\n",
        encoding="utf-8",
    )
    print(f"dropped {len(empty_benign)} empty benign runs")

print(f"prepared {len(paths)} lab-v3 runs in {out}")
PY

echo "==> dataset QC"
"$UV" run -q --project "$REPO" ndr dataset-qc \
    --runs "$RUNS" --json "$RUNS/qc.json"
[ -s "$RUNS/qc.json" ] || { echo "dataset-qc did not write $RUNS/qc.json" >&2; return 1; }
python3 - "$RUNS/qc.json" "$QC_HISTORY" <<'PY'
import json
import sys
from datetime import UTC, datetime
from pathlib import Path

report = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
source_flags = {
    flag
    for source in report.get("sources", {}).values()
    for flag in source.get("flags") or []
}
run_flags = {
    flag
    for run in report.get("runs", {}).values()
    for flag in run.get("flags") or []
}
summary = {
    "checked_at": datetime.now(UTC).isoformat(),
    "runs": len(report.get("runs", {})),
    "flagged_runs": len(report.get("flagged_runs", [])),
    "duplicate_groups": len(report.get("duplicate_captures", [])),
    "flagged_sources": report.get("flagged_sources", []),
    # The next day's retention sweep only compresses a day whose flags are all
    # structural; the full set is recorded here so it needs no run directory.
    "flags": sorted(
        set(report.get("flags") or []) | source_flags | run_flags
    ),
}
with Path(sys.argv[2]).open("a", encoding="utf-8") as handle:
    handle.write(json.dumps(summary, sort_keys=True) + "\n")
print(
    f"QC: runs={summary['runs']} flagged={summary['flagged_runs']} "
    f"duplicate_groups={summary['duplicate_groups']} "
    f"flagged_sources={summary['flagged_sources']}"
)
PY

# The processed day's captures are intentionally left untouched. The next
# day's sweep compresses them only after the whole day has replayed, prepared
# and passed a clean QC (see step 0); a partial or flagged day is never
# compressed. Compressed captures are kept (R62), never deleted.
echo "==> daily collection for $DAY complete"
}

process_day "$DAY"

# Default (timer) invocations sweep the bounded catch-up window: a host that
# was off at 01:10, or a run that failed, leaves days that would otherwise be
# lost. Explicit --day runs keep their single-day behaviour. At most two
# catch-up days run per invocation to bound the timer's runtime; any remaining
# days are picked up by the next invocation.
if [ "$DAY_EXPLICIT" -eq 0 ] && [ "$DRY_RUN" -eq 0 ]; then
    today=$(date +%F)
    catch_up_list=$(mktemp)
    catch_up_days=()
    if "$UV" run -q --project "$REPO" python - "$LAB_ROOT/pcap" \
        "$LAB_ROOT/runs" "$today" <<'PY' > "$catch_up_list"
import sys
from datetime import date
from pathlib import Path

from ndr.labgen.daily import pending_days

for day in pending_days(
    Path(sys.argv[1]), Path(sys.argv[2]), date.fromisoformat(sys.argv[3])
):
    print(day.isoformat())
PY
    then
        mapfile -t catch_up_days < "$catch_up_list"
    else
        echo "catch-up scan failed; continuing" >&2
    fi
    rm -f "$catch_up_list"

    caught=0
    for day in "${catch_up_days[@]}"; do
        [ "$day" = "$DAY" ] && continue
        # Never delete or overwrite a day that already has a prepared QC.
        if [ -s "$LAB_ROOT/runs/$day/qc.json" ]; then
            continue
        fi
        if [ "$caught" -ge 2 ]; then
            echo "==> catch-up deferred; more pending days remain"
            break
        fi
        echo "==> catch-up $day"
        set +e
        ( set -e; process_day "$day" )
        status=$?
        set -e
        if [ "$status" -ne 0 ]; then
            echo "catch-up $day failed with status $status" >&2
        fi
        caught=$((caught + 1))
    done
fi

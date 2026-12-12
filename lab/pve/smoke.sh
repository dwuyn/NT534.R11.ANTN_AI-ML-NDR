#!/bin/bash
# Task 4 smoke gate: one plain run per attack family, then a real replay of
# the captured traffic through the pinned Zeek/Suricata containers.
#
#   lab/pve/smoke.sh                    # 10 minutes per family (~50 min)
#   SMOKE_SECONDS=120 lab/pve/smoke.sh  # short form (< 15 min)
#
# Run as root on the PVE host after bootstrap.sh. Exits 0 only when every
# detector family produced evidence attributable to its own run: a Zeek NDR
# notice (or Suricata alert) for D2/D3/D5/D7 and, for D6, a Suricata
# SMB/DCERPC alert or SMB mapping/DCE-RPC records from the attacker to the
# Windows host.
set -euo pipefail

LAB_ROOT=${NDR_LAB_ROOT:-/mnt/hdd-other/ndr-lab}
REPO=${NDR_HOST_REPO:-/opt/ndr-lab/repo}
SECONDS_PER_RUN=${SMOKE_SECONDS:-600}
RUN_TS=$(date +%Y%m%dT%H%M%S)
OUT="$LAB_ROOT/smoke/$RUN_TS"
CAPTURE="$OUT/capture"
ATTACKS="$OUT/attacks"
PCAP="$OUT/smoke.pcap"
LABELS="$OUT/labels.json"

[ "$(id -u)" -eq 0 ] || { echo "smoke must run as root on the PVE host" >&2; exit 1; }
UV=/usr/local/bin/uv
[ -x "$UV" ] || { echo "uv is not installed; run bootstrap.sh first" >&2; exit 1; }
[ -s /etc/ndr-lab/secrets.env ] || { echo "missing /etc/ndr-lab/secrets.env" >&2; exit 1; }
command -v tcpslice >/dev/null || { echo "tcpslice is not installed" >&2; exit 1; }
RULES_DATE=${NDR_RULES_DATE:-$(cat "$LAB_ROOT/rules/pinned" 2>/dev/null || date +%Y%m%d)}
RULES_DIR="$LAB_ROOT/rules/$RULES_DATE"
[ -s "$RULES_DIR/suricata.rules" ] || { echo "missing rules snapshot $RULES_DIR" >&2; exit 1; }

set -a
# shellcheck disable=SC1091
source /etc/ndr-lab/secrets.env
set +a
mkdir -p "$OUT" "$ATTACKS" "$CAPTURE/internal" "$CAPTURE/external"
chown -R 100000:100000 "$OUT"

cleanup() {
    if [ -n "${INTERNAL_PID:-}" ]; then
        kill "$INTERNAL_PID" 2>/dev/null || true
    fi
    if [ -n "${EXTERNAL_PID:-}" ]; then
        kill "$EXTERNAL_PID" 2>/dev/null || true
    fi
    wait "$INTERNAL_PID" "$EXTERNAL_PID" 2>/dev/null || true
}
trap cleanup EXIT

LAN="10.77.0.0/24"
echo "==> capturing into $CAPTURE"
tcpdump -i vmbr1 -Q in -s 0 -U -w "$CAPTURE/internal/%Y%m%dT%H%M%S.pcap" \
    "src net $LAN and dst net $LAN" &
INTERNAL_PID=$!
tcpdump -i vmbr1 -s 0 -U -w "$CAPTURE/external/%Y%m%dT%H%M%S.pcap" \
    "not (src net $LAN and dst net $LAN) or src host 10.77.0.1" &
EXTERNAL_PID=$!
sleep 2

echo "==> running one plain variant per family (${SECONDS_PER_RUN}s each)"
NDR_LAB_ATTACK_OUT="$ATTACKS" "$UV" run --project "$REPO" python - \
    "$SECONDS_PER_RUN" "$LABELS" <<'PY'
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
from ndr.labgen.benign import LAB_GUESTS

seconds = float(sys.argv[1])
labels_path = Path(sys.argv[2])
# The on-wire peer of the malicious host (ledger R10); the source guest is the
# label's attacker, matching where the traffic really comes from.
ATTACKER = LAB_GUESTS["client1"].address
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
    params["guest"] = LAB_GUESTS["client1"].vmid
    now = time.time()
    runs.append(
        AttackRun(
            detector=detector,
            variant_id=variant.variant_id,
            evasive=False,
            attacker_ip=ATTACKER,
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

labels_path.write_text(
    json.dumps([label.model_dump(mode="json") for label in labels], indent=2),
    encoding="utf-8",
)
found = {label.expected_detection[0] for label in labels}
expected = {"D2", "D3", "D5", "D6", "D7"}
if found != expected:
    raise SystemExit(f"labels missing detectors: {sorted(expected - found)}")
print(f"==> labels for {', '.join(sorted(found))} written to {labels_path}")
PY

cleanup
trap - EXIT
shopt -s nullglob
captures=("$CAPTURE/internal"/*.pcap "$CAPTURE/external"/*.pcap)
if [ "${#captures[@]}" -eq 0 ]; then
    echo "SMOKE FAIL: no capture files" >&2
    exit 1
fi
tcpslice -w "$PCAP" "${captures[@]}"
chmod 0644 "$PCAP" "$LABELS"
echo "==> merged $(stat -c %s "$PCAP") bytes from ${#captures[@]} streams"

echo "==> replaying in CT 220 (rules $RULES_DATE)"
CT_OUT="/data/smoke/$RUN_TS/replay"
pct exec 220 -- bash -lc "cd /data/repo && uv run ndr labgen replay \
    --pcap /data/smoke/$RUN_TS/smoke.pcap \
    --labels /data/smoke/$RUN_TS/labels.json \
    --out $CT_OUT \
    --site /data/zeek-site \
    --rules /data/rules/$RULES_DATE"

echo "==> asserting per-run detection evidence"
python3 - "$OUT/replay" "$LABELS" <<'PY'
import json
import sys
from collections import Counter
from pathlib import Path

replay = Path(sys.argv[1])
labels = json.loads(Path(sys.argv[2]).read_text())
NOTICE = {
    "D2": "NDR::Port_Scan",
    "D3": "NDR::SSH_Bruteforce",
    "D5": "NDR::C2_Beacon",
    "D7": "NDR::DNS_Tunneling",
}


def records(path: Path) -> list[dict]:
    if not path.is_file() or not path.stat().st_size:
        return []
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


event_types: Counter[str] = Counter()
failures: list[str] = []
for label in labels:
    detector = label["expected_detection"][0]
    run_dir = replay / label["run_id"]
    if not (run_dir / "conn.jsonl").is_file() or not (run_dir / "conn.jsonl").stat().st_size:
        failures.append(f"{detector}: no conn events in {run_dir}")
        continue
    attacker = label["attacker_ip"]
    peer = label["victim_ip"]
    notices = records(run_dir / "notice.jsonl")
    eve = records(run_dir / "eve.jsonl")
    run_events: Counter[str] = Counter()
    for record in eve:
        run_events[record.get("event_type", "?")] += 1
        event_types[record.get("event_type", "?")] += 1

    if detector in NOTICE:
        hits = [
            n
            for n in notices
            if n.get("note") == NOTICE[detector]
            and n.get("src") == attacker
            and (detector not in {"D5", "D7"} or n.get("dst") == peer)
        ]
        if not hits:
            failures.append(
                f"{detector}: no {NOTICE[detector]} notice from {attacker}"
            )
        else:
            print(f"    {detector}: {NOTICE[detector]} from {attacker} (n={len(hits)})")
        if detector == "D5" and not run_events["http"]:
            failures.append("D5: Suricata logged no HTTP event for the beacon run")
        if detector == "D3" and not run_events["ssh"]:
            failures.append("D3: Suricata logged no SSH event for the hydra run")
        continue

    # D6: ET Open may not fire for impacket's refused SVCManager; accept a
    # Suricata SMB/DCERPC alert from the attacker to Windows, otherwise require
    # the SMB mapping / DCE-RPC records for attacker -> Windows.
    alert_hits = [
        e
        for e in eve
        if e.get("event_type") == "alert"
        and e.get("src_ip") == attacker
        and e.get("dest_ip") == peer
        and (
            e.get("dest_port") == 445
            or "smb" in str(e.get("app_proto", "")).lower()
            or "dce" in str(e.get("app_proto", "")).lower()
            or "smb" in json.dumps(e.get("alert", {})).lower()
            or "dce" in json.dumps(e.get("alert", {})).lower()
        )
    ]
    smb = [
        r
        for name in ("smb_mapping.jsonl", "smb_files.jsonl", "dce_rpc.jsonl")
        for r in records(run_dir / name)
        if r.get("id.orig_h") == attacker and r.get("id.resp_h") == peer
    ]
    if alert_hits:
        print(f"    D6: Suricata alert(s) from {attacker} -> {peer} (n={len(alert_hits)})")
    elif smb or run_events["smb"] or run_events["dcerpc"]:
        print(
            f"    D6: smb/dce_rpc evidence from {attacker} -> {peer} "
            f"(zeek n={len(smb)}, eve smb={run_events['smb']}, "
            f"eve dcerpc={run_events['dcerpc']}; ET Open fired no alert)"
        )
    else:
        failures.append(
            f"D6: no Suricata alert and no smb_mapping/dce_rpc records from "
            f"{attacker} -> {peer}"
        )

# App-layer proof that Suricata parsed the TCP streams (checksum validation
# off): http from the D5 beacon, ssh from the D3 hydra run, smb/dcerpc from D6.
print("    eve event types:", dict(sorted(event_types.items())))
print(f"    tls events: {event_types['tls']} (plain beacon is HTTP; TLS is "
      "verified on the benign capture)")
if failures:
    print("SMOKE FAIL:", file=sys.stderr)
    for failure in failures:
        print(f"  {failure}", file=sys.stderr)
    raise SystemExit(1)
PY

echo "SMOKE OK ($OUT)"

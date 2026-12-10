"""D2 port-scan features for connection windows."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Iterable, Sequence

from ndr.contracts import Entity, FeatureSnapshot, Window
from ndr.features.baseline import BaselineProfile
from ndr.features.conn import interval_cv, port_entropy
from ndr.features.windows import group_windows, select_window_pairs, window_type
from ndr.zeek import ConnRecord

SCAN_WINDOW_SECONDS = 300
SCAN_WINDOW_HOP_SECONDS = 60
SCAN_MIN_EVENTS = 10
SCAN_FEATURE_SET_VERSION = "v0.5.0"

SCAN_FEATURE_NAMES: tuple[str, ...] = (
    "scan_unique_ports",
    "scan_unique_hosts",
    "scan_failed_ratio",
    "scan_syn_ratio",
    "scan_port_entropy",
    "scan_rate",
    "scan_interval_cv",
    "scan_new_host_ratio",
    "scan_service_null_ratio",
)

FAILED_STATES = frozenset({"S0", "REJ", "RSTO", "RSTR"})


def compute_scan_features(
    records: Sequence[ConnRecord],
    baseline: BaselineProfile,
    window_sec: int = SCAN_WINDOW_SECONDS,
) -> dict[str, float]:
    if not records:
        raise ValueError("cannot compute scan features for an empty window")

    count = float(len(records))
    unique_hosts = {record.resp_h for record in records}
    new_hosts = sum(1 for record in records if record.resp_h not in baseline.dst_host_counts)
    failed = sum(1 for record in records if record.conn_state in FAILED_STATES)
    syn_only = sum(1 for record in records if record.conn_state == "S0")

    return {
        "scan_unique_ports": float(len({record.resp_p for record in records})),
        "scan_unique_hosts": float(len(unique_hosts)),
        "scan_failed_ratio": failed / count,
        "scan_syn_ratio": syn_only / count,
        "scan_port_entropy": port_entropy([record.resp_p for record in records]),
        "scan_rate": count / window_sec,
        "scan_interval_cv": interval_cv([record.ts for record in records]),
        "scan_new_host_ratio": new_hosts / count,
        "scan_service_null_ratio": sum(
            1 for record in records if record.service in (None, "")
        )
        / count,
    }


def _utc(timestamp: float) -> datetime:
    return datetime.fromtimestamp(timestamp, tz=timezone.utc)


def build_scan_snapshots(
    records: Iterable[ConnRecord],
    baseline: BaselineProfile,
    min_events: int = SCAN_MIN_EVENTS,
    window_sec: int = SCAN_WINDOW_SECONDS,
    hop_sec: int = SCAN_WINDOW_HOP_SECONDS,
    limit: int | None = None,
    seed: int = 0,
    stats: dict | None = None,
) -> list[FeatureSnapshot]:
    snapshots: list[FeatureSnapshot] = []
    pairs, total = select_window_pairs(
        (
            pair
            for pair in group_windows(
                records, window_sec=window_sec, hop_sec=hop_sec
            )
            if len(pair[1]) >= min_events
        ),
        limit,
        seed,
    )
    if stats is not None:
        stats["total_windows"] = total
    for key, window_records in pairs:
        start = key.start_ts
        snapshots.append(
            FeatureSnapshot(
                snapshot_id=f"fs-scan-{int(start)}-{window_sec}-{key.src_ip}",
                feature_set_version=SCAN_FEATURE_SET_VERSION,
                window=Window(
                    start=_utc(start),
                    end=_utc(start + window_sec),
                    size_sec=window_sec,
                    type=window_type(window_sec, hop_sec),
                ),
                entity=Entity(src_ip=key.src_ip),
                features=compute_scan_features(window_records, baseline, window_sec),
                context={
                    "conn_count": len(window_records),
                    "uids": sorted({record.uid for record in window_records})[:100],
                },
            )
        )
    return snapshots

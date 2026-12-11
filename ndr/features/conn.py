"""Feature extraction for connection windows."""

from __future__ import annotations

import math
from collections import Counter
from datetime import datetime, timezone
from statistics import fmean, pstdev
from typing import Iterable, Sequence

from ndr.contracts import Entity, FeatureSnapshot, Window
from ndr.features.baseline import BaselineProfile
from ndr.features.windows import (
    MIN_EVENTS,
    WINDOW_HOP_SECONDS,
    WINDOW_SECONDS,
    group_windows,
    select_window_pairs,
    window_type,
)
from ndr.zeek import ConnRecord

FEATURE_SET_VERSION = "v0.3.1"

FEATURE_NAMES: tuple[str, ...] = (
    "dst_host_diversity",
    "dst_port_diversity",
    "failed_ratio",
    "syn_only_ratio",
    "bytes_out_per_conn",
    "bytes_in_per_conn",
    "bytes_ratio",
    "bytes_per_pkt",
    "duration_cv",
    "service_null_ratio",
    "scan_interval_cv",
)

#: ``RSTO``/``RSTR`` after application data is a normal teardown, not a
#: failure (Zeek's own scan policy only counts reset connections that carried
#: no bytes); the scan walk and the ratio share this definition.
RST_STATES = frozenset({"RSTO", "RSTR"})
SYN_FAILURE_STATES = frozenset({"S0", "REJ"})


def is_failed_conn(record: ConnRecord) -> bool:
    """Port-scan failure: no handshake, refused, or reset with no payload."""

    if record.conn_state in SYN_FAILURE_STATES:
        return True
    return (
        record.conn_state in RST_STATES
        and record.orig_bytes + record.resp_bytes == 0
    )


#: ``RSTOS0`` (originator reset before a responder SYN-ACK) is a TRW failure.
#: ``SH`` is ambiguous: Zeek documents it as "originator closed, responder
#: inactive" and it often describes a mid-stream FIN teardown with history
#: ``F`` (no SYN ever captured), so it is failure evidence only when the
#: history shows the connection started with a SYN.
TRW_NO_RESPONSE_STATES = frozenset({"RSTOS0"})
#: Mid-stream captures (no SYN at all) carry no first-contact evidence.
TRW_UNKNOWN_STATES = frozenset({"OTH"})


def scan_first_contact_outcome(record: ConnRecord) -> bool | None:
    """TRW evidence for one first contact: success, failure, or unknown.

    ``None`` means the connection state cannot tell whether the scanner got a
    response: mid-stream ``OTH`` records, and ``SH`` records whose Zeek
    history does not start with ``S`` (a FIN teardown captured after the
    handshake, common in benign traffic).  Skipping them avoids counting a
    spurious success or a spurious failure.
    """

    state = record.conn_state
    if state in TRW_UNKNOWN_STATES:
        return None
    if state in TRW_NO_RESPONSE_STATES:
        return False
    if state == "SH":
        history = record.history or ""
        return False if history.startswith("S") else None
    return not is_failed_conn(record)


def port_entropy(ports: Sequence[int | str]) -> float:
    total = len(ports)
    if total == 0:
        return 0.0
    counts = Counter(ports)
    value = -sum(
        (count / total) * math.log2(count / total) for count in counts.values()
    )
    return float(value) if value else 0.0


def interval_cv(timestamps: Sequence[float]) -> float:
    if len(timestamps) < 3:
        return 0.0
    ordered = sorted(timestamps)
    intervals = [later - earlier for earlier, later in zip(ordered, ordered[1:])]
    mean = fmean(intervals)
    if mean <= 0.0:
        return 0.0
    return float(pstdev(intervals) / mean)


def _diversity(values: Sequence[int | str]) -> float:
    """Normalized entropy ``H(values) / log2(n)`` in ``0..1``.

    A single-connection window scores 0 like a window that repeats one
    destination, so sparse windows are not anomalies by construction.
    """

    if len(values) <= 1:
        return 0.0
    return port_entropy(values) / math.log2(len(values))


def record_hosts(records: Sequence[ConnRecord]) -> list[str]:
    return [record.resp_h for record in records]


def record_ports(records: Sequence[ConnRecord]) -> list[int]:
    return [record.resp_p for record in records]


def compute_conn_features(
    records: Sequence[ConnRecord],
    baseline: BaselineProfile,
    window_sec: int = WINDOW_SECONDS,
) -> dict[str, float]:
    """Scale-free behaviour features for one host window.

    Absolute volume and rate are deliberately absent: they encode the capture
    environment (network size, host role) and fail the §6.4 environment probe.
    Fan-out is expressed as per-connection ratios, and byte volume as bytes
    per connection, so a server's normal load and a laptop's first burst share
    one distribution shape.
    """

    if not records:
        raise ValueError("cannot compute features for an empty window")

    count = float(len(records))
    failed = sum(1 for record in records if is_failed_conn(record))
    syn_only = sum(1 for record in records if record.conn_state == "S0")
    bytes_out = float(sum(record.orig_bytes for record in records))
    bytes_in = float(sum(record.resp_bytes for record in records))
    packets = sum(record.orig_pkts + record.resp_pkts for record in records)
    durations = [record.duration for record in records if record.duration is not None]
    duration_mean = float(fmean(durations)) if durations else 0.0
    duration_std = float(pstdev(durations)) if durations else 0.0
    duration_cv = duration_std / duration_mean if duration_mean > 0.0 else 0.0

    return {
        "dst_host_diversity": _diversity(record_hosts(records)),
        "dst_port_diversity": _diversity(record_ports(records)),
        "failed_ratio": failed / count,
        "syn_only_ratio": syn_only / count,
        "bytes_out_per_conn": bytes_out / count,
        "bytes_in_per_conn": bytes_in / count,
        "bytes_ratio": bytes_out / (bytes_in + 1.0),
        "bytes_per_pkt": (bytes_out + bytes_in) / max(1, packets),
        "duration_cv": duration_cv,
        "service_null_ratio": sum(
            1 for record in records if record.service in (None, "")
        )
        / count,
        "scan_interval_cv": interval_cv([record.ts for record in records]),
    }


def _utc(timestamp: float) -> datetime:
    return datetime.fromtimestamp(timestamp, tz=timezone.utc)


def build_snapshots(
    records: Iterable[ConnRecord],
    baseline: BaselineProfile,
    min_events: int = MIN_EVENTS,
    window_sec: int = WINDOW_SECONDS,
    hop_sec: int = WINDOW_HOP_SECONDS,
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
                snapshot_id=f"fs-{int(start)}-{window_sec}-{key.src_ip}",
                feature_set_version=FEATURE_SET_VERSION,
                window=Window(
                    start=_utc(start),
                    end=_utc(start + window_sec),
                    size_sec=window_sec,
                    type=window_type(window_sec, hop_sec),
                ),
                entity=Entity(src_ip=key.src_ip),
                features=compute_conn_features(window_records, baseline, window_sec),
                context={
                    "conn_count": len(window_records),
                    "uids": sorted({record.uid for record in window_records})[:100],
                },
            )
        )
    return snapshots

"""D2 port-scan features for connection windows.

The window counts answer *what happened in five minutes*; they are
environment-scale proxies on their own (a /16 makes every destination look
seen, a busy proxy looks like a scanner). Two additions make the score
transferable:

* **TRW sequential test** (Jung, Paxson, Berger, Balakrishnan, IEEE S&P 2004)
  over first contacts only — repeats of the same destination, even on other
  ports, carry no evidence, and a failure is a handshake failure or a reset
  with no payload (Zeek's scan policy), not an ordinary reset teardown.
* **Scale-free fan-out shape** — normalized port/host entropy plus the
  TAPS-style ``max(ports/host, hosts/port)`` ratio, instead of raw unique
  counts, so a vertical and a horizontal scan look alike regardless of the
  address space.

The benign first-contact success probability ``theta0`` comes from the
leave-one-run-out benign baseline, the only environment-dependent parameter
of the walk.
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Iterable, Mapping, Sequence

from ndr.contracts import Entity, FeatureSnapshot, Window
from ndr.features.baseline import (
    FIRST_CONTACT_HORIZON_SECONDS,
    BaselineProfile,
)
from ndr.features.conn import (
    interval_cv,
    is_failed_conn,
    port_entropy,
    scan_first_contact_outcome,
)
from ndr.features.heuristics import raw_score, scan_contributions
from ndr.features.layer0 import (
    LAYER0_ALL_FEATURES,
    Layer0Index,
    zero_layer0_features,
)
from ndr.features.long_window import (
    LONG_WINDOW_CONN_FEATURES,
    LongWindowIndex,
)
from ndr.features.windows import group_windows, select_window_pairs, window_type
from ndr.zeek import ConnRecord

SCAN_WINDOW_SECONDS = 300
SCAN_WINDOW_HOP_SECONDS = 60
SCAN_MIN_EVENTS = 10
SCAN_FEATURE_SET_VERSION = "v0.9.0"

#: TRW steps: a failure multiplies the likelihood ratio by
#: (1-theta1)/(1-theta0), a success by theta1/theta0.  The alert bound is the
#: paper's ``(1-beta)/alpha`` for ``alpha = beta = 0.01``.  For continuous
#: monitoring the walk is clamped at the neutral point 0 so a long run of
#: benign successes cannot accumulate credit that masks a later scan; a
#: positive floor would instead keep sparse benign failures above zero forever.
TRW_SCANNER_SUCCESS = 0.2
TRW_ALERT_LLR = math.log((1.0 - 0.01) / 0.01)
TRW_LOWER_LLR = 0.0

SCAN_FEATURE_NAMES: tuple[str, ...] = (
    "scan_unique_ports",
    "scan_unique_hosts",
    "scan_failed_ratio",
    "scan_syn_ratio",
    "scan_port_entropy",
    "scan_host_entropy",
    "scan_port_entropy_norm",
    "scan_host_entropy_norm",
    "scan_ports_per_host",
    "scan_hosts_per_port",
    "scan_fanout_shape",
    "scan_rate",
    "scan_interval_cv",
    "scan_novel_dst_ratio",
    "scan_no_payload_ratio",
    # Distinct failed destinations. Ratios cannot tell a client retrying one
    # dead service from a scan, and normal traffic dilutes them.
    "scan_failed_targets",
    "scan_failed_hosts",
    "scan_failed_ports",
    "scan_trw_llr",
    "scan_trw_alert",
) + LONG_WINDOW_CONN_FEATURES + LAYER0_ALL_FEATURES


@dataclass
class ScanTracker:
    """Per-source streaming state: first-contact walk and destination novelty."""

    theta0: float = 0.8
    horizon_seconds: float = FIRST_CONTACT_HORIZON_SECONDS
    llr: float = 0.0
    last_seen: dict[str, float] = field(default_factory=dict)
    first_seen: dict[str, float] = field(default_factory=dict)
    #: Destinations already contacted on the benign corpus.  The baseline
    #: mapping is shared read-only (never mutated) instead of copied: copying
    #: it per source doubles a potentially huge table and was the audit
    #: MemoryError under the 7 GB guard.
    seeded: Mapping[str, int] = field(default_factory=dict)
    frontier: float | None = None

    @classmethod
    def from_baseline(cls, baseline: BaselineProfile) -> ScanTracker:
        return cls(
            theta0=baseline.first_contact_success(),
            seeded=baseline.dst_host_counts,
        )

    def observe(self, records: Sequence[ConnRecord], end_ts: float) -> None:
        """Consume the newly observed slice and update the walk.

        ``group_windows`` emits a source's windows in increasing end order, so
        everything at or after the previous end is exactly the new 60 s slice.
        """

        frontier = self.frontier
        fail_step = math.log(
            (1.0 - TRW_SCANNER_SUCCESS) / (1.0 - self.theta0)
        )
        success_step = math.log(TRW_SCANNER_SUCCESS / self.theta0)
        last_seen = self.last_seen
        for record in records:
            if frontier is not None and record.ts < frontier:
                continue
            destination = record.resp_h
            previous = last_seen.get(destination)
            if previous is None or record.ts - previous > self.horizon_seconds:
                self.first_seen.setdefault(destination, record.ts)
                if destination not in self.seeded:
                    outcome = scan_first_contact_outcome(record)
                    if outcome is not None:
                        step = fail_step if outcome is False else success_step
                        # Continuous-monitoring TRW (Jung et al. §III-B):
                        # reset at the neutral point so benign successes do
                        # not build credit that masks a later scan, while an
                        # isolated benign failure still counts as its own
                        # evidence only (a positive floor would freeze it).
                        self.llr = max(TRW_LOWER_LLR, self.llr + step)
            last_seen[destination] = record.ts
        self.frontier = end_ts

    def novel_dst_ratio(
        self, records: Sequence[ConnRecord], window_start: float
    ) -> float:
        """Fraction of the window's destinations first contacted in the window."""

        destinations = {record.resp_h for record in records}
        if not destinations:
            return 0.0
        novel = sum(
            1
            for destination in destinations
            if destination not in self.seeded
            and self.first_seen.get(destination, -math.inf) >= window_start
        )
        return novel / len(destinations)


def _normalized_entropy(count: int, entropy: float) -> float:
    if count <= 1:
        return 0.0
    return entropy / math.log2(count)


def compute_scan_features(
    records: Sequence[ConnRecord],
    baseline: BaselineProfile,
    window_sec: int = SCAN_WINDOW_SECONDS,
    trw_llr: float | None = None,
    novel_dst_ratio: float | None = None,
) -> dict[str, float]:
    """Feature dict for one source window.

    ``trw_llr``/``novel_dst_ratio`` come from the streaming
    :class:`ScanTracker` in :func:`build_scan_snapshots`; a direct call without
    history falls back to a fresh walk over the window and the benign baseline.
    """

    if not records:
        raise ValueError("cannot compute scan features for an empty window")

    if trw_llr is None or novel_dst_ratio is None:
        tracker = ScanTracker.from_baseline(baseline)
        end = max(record.ts for record in records)
        tracker.observe(records, end)
        if trw_llr is None:
            trw_llr = tracker.llr
        if novel_dst_ratio is None:
            novel_dst_ratio = tracker.novel_dst_ratio(
                records, min(record.ts for record in records)
            )

    count = float(len(records))
    hosts = {record.resp_h for record in records}
    ports = {record.resp_p for record in records}
    failures = [record for record in records if is_failed_conn(record)]
    failed = len(failures)
    syn_only = sum(1 for record in records if record.conn_state == "S0")
    port_bits = port_entropy([record.resp_p for record in records])
    host_bits = port_entropy([record.resp_h for record in records])
    port_norm = _normalized_entropy(len(records), port_bits)
    host_norm = _normalized_entropy(len(records), host_bits)
    ports_per_host = len(ports) / max(1, len(hosts))
    hosts_per_port = len(hosts) / max(1, len(ports))
    # Entropy shape is scale-free and symmetric.  The raw fan-out ratio is
    # only evidence of scanning when contacts fail: a client that reaches
    # many hosts on one or two common ports (CDN, update, backup) has a
    # large hosts/port ratio and no failures, and must not be rewarded for
    # it.  A real scan opens many ports/hosts *and* leaves failed contacts.
    fanout_ratio = math.log1p(max(ports_per_host, hosts_per_port))
    fanout_shape = port_norm + host_norm + fanout_ratio * (failed / count)
    alert = min(1.0, max(0.0, float(trw_llr)) / TRW_ALERT_LLR)

    return {
        "scan_unique_ports": float(len(ports)),
        "scan_unique_hosts": float(len(hosts)),
        "scan_failed_ratio": failed / count,
        "scan_syn_ratio": syn_only / count,
        "scan_port_entropy": port_bits,
        "scan_host_entropy": host_bits,
        "scan_port_entropy_norm": port_norm,
        "scan_host_entropy_norm": host_norm,
        "scan_ports_per_host": ports_per_host,
        "scan_hosts_per_port": hosts_per_port,
        "scan_fanout_shape": fanout_shape,
        "scan_rate": count / window_sec,
        "scan_interval_cv": interval_cv([record.ts for record in records]),
        "scan_novel_dst_ratio": float(novel_dst_ratio),
        "scan_no_payload_ratio": sum(
            1
            for record in records
            if record.orig_bytes == 0 and record.resp_bytes == 0
        )
        / count,
        "scan_failed_targets": float(
            len({(record.resp_h, record.resp_p) for record in failures})
        ),
        "scan_failed_hosts": float(len({record.resp_h for record in failures})),
        "scan_failed_ports": float(len({record.resp_p for record in failures})),
        "scan_trw_llr": float(trw_llr),
        "scan_trw_alert": alert,
    }


def _tracked_pairs(
    records: Iterable[ConnRecord],
    baseline: BaselineProfile,
    min_events: int,
    window_sec: int,
    hop_sec: int,
):
    """Yield ``(key, records, llr, novel_ratio)`` for every eligible window.

    The walk is advanced for *every* window group, including groups below
    ``min_events``, so a quiet minute cannot create a hole in the source's
    first-contact history.
    """

    trackers: dict[str, ScanTracker] = {}
    for key, window_records in group_windows(
        records, window_sec=window_sec, hop_sec=hop_sec
    ):
        tracker = trackers.get(key.src_ip)
        if tracker is None:
            tracker = ScanTracker.from_baseline(baseline)
            trackers[key.src_ip] = tracker
        end = key.start_ts + window_sec
        tracker.observe(window_records, end)
        if len(window_records) < min_events:
            continue
        yield (
            key,
            window_records,
            tracker.llr,
            tracker.novel_dst_ratio(window_records, key.start_ts),
        )


def _utc(timestamp: float) -> datetime:
    return datetime.fromtimestamp(timestamp, tz=timezone.utc)



def _snapshot_for_window(
    key,
    window_records: list[ConnRecord],
    llr: float,
    novel: float,
    baseline: BaselineProfile,
    window_sec: int,
    hop_sec: int,
    long_window: LongWindowIndex,
    layer0: Layer0Index | None,
) -> FeatureSnapshot:
    start = key.start_ts
    end_ts = start + window_sec
    features = compute_scan_features(
        window_records,
        baseline,
        window_sec,
        trw_llr=llr,
        novel_dst_ratio=novel,
    )
    features.update(long_window.features(key.src_ip, end_ts=end_ts))
    heuristic = raw_score(scan_contributions(features))
    features.update(
        layer0.features(key.src_ip, start=start, end=end_ts)
        if layer0 is not None
        else zero_layer0_features()
    )
    features["l0_heuristic"] = heuristic
    return FeatureSnapshot(
        snapshot_id=f"fs-scan-{int(start)}-{window_sec}-{key.src_ip}",
        feature_set_version=SCAN_FEATURE_SET_VERSION,
        window=Window(
            start=_utc(start),
            end=_utc(start + window_sec),
            size_sec=window_sec,
            type=window_type(window_sec, hop_sec),
        ),
        entity=Entity(src_ip=key.src_ip),
        features=features,
        context={
            "conn_count": len(window_records),
            "uids": sorted({record.uid for record in window_records})[:100],
        },
    )


def build_scan_snapshots(
    records: Iterable[ConnRecord],
    baseline: BaselineProfile,
    min_events: int = SCAN_MIN_EVENTS,
    window_sec: int = SCAN_WINDOW_SECONDS,
    hop_sec: int = SCAN_WINDOW_HOP_SECONDS,
    limit: int | None = None,
    seed: int = 0,
    stats: dict | None = None,
    layer0: Layer0Index | None = None,
) -> list[FeatureSnapshot]:
    snapshots: list[FeatureSnapshot] = []
    all_records = list(records)
    long_window = LongWindowIndex(all_records)
    pairs = _tracked_pairs(
        all_records,
        baseline,
        min_events,
        window_sec,
        hop_sec,
    )
    if limit is None or limit <= 0:
        # Build snapshots as windows stream by; a caller scoring a multi-
        # million-row capture must not hold every overlapping bucket at once.
        total = 0
        for key, window_records, llr, novel in pairs:
            total += 1
            snapshots.append(
                _snapshot_for_window(
                    key,
                    window_records,
                    llr,
                    novel,
                    baseline,
                    window_sec,
                    hop_sec,
                    long_window,
                    layer0,
                )
            )
    else:
        sampled, total = select_window_pairs(pairs, limit, seed)
        snapshots.extend(
            _snapshot_for_window(
                key,
                window_records,
                llr,
                novel,
                baseline,
                window_sec,
                hop_sec,
                long_window,
                layer0,
            )
            for key, window_records, llr, novel in sampled
        )
    if stats is not None:
        stats["total_windows"] = total
    return snapshots

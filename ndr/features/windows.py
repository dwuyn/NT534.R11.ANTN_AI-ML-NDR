"""Window grouping for connection records."""

from __future__ import annotations

import math
import random
from bisect import bisect_right
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from typing import Literal

from ndr.zeek import ConnRecord, DnsRecord

WINDOW_SECONDS = 300
WINDOW_HOP_SECONDS = 60
MIN_EVENTS = 1


def window_starts(ts: float, window_sec: int, hop_sec: int) -> list[float]:
    """Every start ``s = k * hop_sec`` whose window contains ``ts``.

    A window starting at ``s`` covers ``[s, s + window_sec)``, so overlapping
    windows are included and the result is sorted ascending.
    """
    first_k = math.floor((ts - window_sec) / hop_sec) + 1
    last_k = math.floor(ts / hop_sec)
    return [float(k * hop_sec) for k in range(first_k, last_k + 1)]


def window_type(
    window_sec: int, hop_sec: int | None
) -> Literal["tumbling", "sliding"]:
    if hop_sec is not None and 0 < hop_sec < window_sec:
        return "sliding"
    return "tumbling"


def record_window_starts(
    ts: float, window_sec: int, hop_sec: int | None
) -> tuple[float, ...]:
    if hop_sec is None or hop_sec >= window_sec:
        return (float(math.floor(ts / window_sec) * window_sec),)
    return tuple(window_starts(ts, window_sec, hop_sec))


@dataclass(frozen=True)
class WindowKey:
    src_ip: str
    start_ts: float


def group_windows(
    records: Iterable[ConnRecord],
    window_sec: int = WINDOW_SECONDS,
    hop_sec: int | None = None,
) -> Iterator[tuple[WindowKey, list[ConnRecord]]]:
    buckets: dict[WindowKey, list[ConnRecord]] = {}
    for record in records:
        for start in record_window_starts(record.ts, window_sec, hop_sec):
            key = WindowKey(src_ip=record.orig_h, start_ts=start)
            buckets.setdefault(key, []).append(record)

    for key in sorted(buckets, key=lambda item: (item.start_ts, item.src_ip)):
        # Pop the bucket so a caller that consumes windows lazily can release
        # each window's records; a multi-million-row capture otherwise keeps
        # every overlapping bucket alive until the sweep ends.
        yield key, sorted(buckets.pop(key), key=lambda record: (record.ts, record.uid))


BEACON_WINDOW_SECONDS = 900
BEACON_WINDOW_HOP_SECONDS = 300
BEACON_MIN_EVENTS = 8


@dataclass(frozen=True)
class HostPairKey:
    src_ip: str
    dst_ip: str
    dst_port: int
    proto: str
    start_ts: float


def group_host_pair_windows(
    records: Iterable[ConnRecord],
    window_sec: int = BEACON_WINDOW_SECONDS,
    hop_sec: int | None = None,
    min_events: int = 1,
    entity_min_events: int | None = None,
    entity_window_sec: float = 21600.0,
) -> Iterator[tuple[HostPairKey, list[ConnRecord]]]:
    """Group records into sliding host-pair windows, lowest memory first.

    Grouping by ``(pair, start)`` materialises one bucket per overlapping
    window, so a scan-like capture creates ~``W / H`` buckets per record before
    ``min_events`` can drop them; a 1.9 GB confirmed-level run reached 12 GB
    RSS that way. Grouping by pair first keeps one list per pair, prunes
    windows the emission gate rejects before they exist, and sorts only the
    surviving windows. Output order, record order inside a window, and the
    reservoir sample drawn downstream are identical to sweeping every
    ``(pair, start)`` bucket.

    A window survives when it has ``min_events`` records *or* the pair has
    ``entity_min_events`` connections in the ``entity_window_sec`` seconds
    ending at the window end. The second arm lets a jittered 600 s beacon
    produce a snapshot even when a single 900 s or 3600 s window holds fewer
    than ``min_events`` events; calibration uses the same gate.
    """

    if min_events < 1:
        raise ValueError(f"min_events must be >= 1, got {min_events}")
    pairs: dict[tuple[str, str, int, str], list[ConnRecord]] = {}
    for record in records:
        pair = (record.orig_h, record.resp_h, record.resp_p, record.proto)
        pairs.setdefault(pair, []).append(record)

    windows: list[
        tuple[float, str, str, int, str, list[ConnRecord]]
    ] = []
    for (src_ip, dst_ip, dst_port, proto), pair_records in pairs.items():
        by_start: dict[float, list[ConnRecord]] = {}
        for record in pair_records:
            for start in record_window_starts(
                record.ts, window_sec, hop_sec
            ):
                by_start.setdefault(start, []).append(record)
        entity_ts = (
            sorted(record.ts for record in pair_records)
            if entity_min_events is not None
            else None
        )
        for start, window_records in by_start.items():
            if len(window_records) >= min_events:
                windows.append(
                    (start, src_ip, dst_ip, dst_port, proto, window_records)
                )
                continue
            if entity_ts is None or entity_min_events is None:
                continue
            end = start + window_sec
            entity_count = bisect_right(entity_ts, end) - bisect_right(
                entity_ts, end - entity_window_sec
            )
            if entity_count >= entity_min_events:
                windows.append(
                    (start, src_ip, dst_ip, dst_port, proto, window_records)
                )
    windows.sort(key=lambda item: item[:5])

    for start, src_ip, dst_ip, dst_port, proto, window_records in windows:
        yield (
            HostPairKey(
                src_ip=src_ip,
                dst_ip=dst_ip,
                dst_port=dst_port,
                proto=proto,
                start_ts=start,
            ),
            sorted(window_records, key=lambda record: (record.ts, record.uid)),
        )


DNS_WINDOW_SECONDS = 300
DNS_WINDOW_HOP_SECONDS = 60
DNS_MIN_EVENTS = 10


@dataclass(frozen=True)
class DnsKey:
    src_ip: str
    parent_domain: str
    start_ts: float


def group_dns_windows(
    records: Iterable[DnsRecord],
    window_sec: int = DNS_WINDOW_SECONDS,
    hop_sec: int | None = None,
    min_events: int = 1,
    entity_min_events: int | None = None,
    entity_window_sec: float = 21600.0,
) -> Iterator[tuple[DnsKey, list[DnsRecord]]]:
    """Group DNS records into (host, parent domain, start) windows.

    A window survives when it has ``min_events`` queries *or* the (source,
    parent domain) entity has ``entity_min_events`` queries in the
    ``entity_window_sec`` seconds ending at the window end, so a slow
    one-query-per-minute exfiltration still yields D7 snapshots.
    """

    from ndr.features.dns import parent_domain

    buckets: dict[DnsKey, list[DnsRecord]] = {}
    entity_ts: dict[tuple[str, str], list[float]] = {}
    for record in records:
        parent = parent_domain(record.query)
        entity_ts.setdefault((record.orig_h, parent), []).append(record.ts)
        for start in record_window_starts(record.ts, window_sec, hop_sec):
            key = DnsKey(
                src_ip=record.orig_h,
                parent_domain=parent,
                start_ts=start,
            )
            buckets.setdefault(key, []).append(record)

    if entity_min_events is not None:
        ordered_entity_ts = {
            key: sorted(values) for key, values in entity_ts.items()
        }
    else:
        ordered_entity_ts = {}

    for key in sorted(
        buckets, key=lambda item: (item.start_ts, item.src_ip, item.parent_domain)
    ):
        bucket = buckets[key]
        if len(bucket) >= min_events:
            pass
        elif entity_min_events is not None:
            end = key.start_ts + window_sec
            timestamps = ordered_entity_ts[(key.src_ip, key.parent_domain)]
            entity_count = bisect_right(timestamps, end) - bisect_right(
                timestamps, end - entity_window_sec
            )
            if entity_count < entity_min_events:
                continue
        else:
            continue
        yield key, sorted(bucket, key=lambda record: (record.ts, record.uid))


def select_window_pairs(
    pairs: Iterable[tuple[object, list]],
    limit: int | None,
    seed: int,
) -> tuple[list[tuple[object, list]], int]:
    """Reservoir-sample window keys before any feature computation.

    A multi-day conn log can produce millions of windows; building every
    ``FeatureSnapshot`` first and sampling afterwards makes peak memory
    unbounded. Sampling the ``(key, records)`` pairs keeps at most ``limit``
    record lists alive, and returns the pre-sampling window count so the
    audit can scale the observation days.
    """

    if limit is None or limit <= 0:
        items = list(pairs)
        return items, len(items)
    rng = random.Random(seed)
    reservoir: list[tuple[object, list]] = []
    total = 0
    for item in pairs:
        total += 1
        if len(reservoir) < limit:
            reservoir.append(item)
        else:
            position = rng.randrange(total)
            if position < limit:
                reservoir[position] = item
    return reservoir, total

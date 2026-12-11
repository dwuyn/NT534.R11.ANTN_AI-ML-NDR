"""Long-window aggregates for slow and evasive behaviour.

A 300 s scan window sees a ``-T1`` probe as one or two connections, and a
600 s-jitter beacon disappears under the 900 s D5 window's noise floor. The
spec's answer is a second, longer view of the same source host: 1800 s,
3600 s and 21600 s (6 h) aggregates attached to every detector snapshot.

The builders emit thousands of overlapping windows per host, so a snapshot
never rescans the capture. :class:`LongWindowIndex` groups the records once,
sorts each host's timestamps and answers every ``(host, end_ts, horizon)``
query with two bisects plus prefix sums; the two non-prefix aggregates (the
range maximum quiet gap and the DNS range-distinct name count) use a sparse
table and a block-sorted index, both linear in the records.

Horizons longer than the available capture are computed over what exists --
the feature never pads missing history with zeros -- and ``lw_coverage_sec``
reports how many seconds of history the window really had, capped at 6 h, so
a model can tell a cold start from six hours of quiet.
"""

from __future__ import annotations

import math
from array import array
from bisect import bisect_left, bisect_right
from collections.abc import Collection, Iterable, Sequence
from functools import lru_cache
from statistics import fmean, pstdev

from ndr.features.conn import is_failed_conn
from ndr.zeek import ConnRecord, DnsRecord

LONG_WINDOW_VERSION = "0.1.0"

DEFAULT_CONN_HORIZONS: tuple[int, ...] = (1800, 3600, 21600)
DEFAULT_DNS_HORIZONS: tuple[int, ...] = (3600, 21600)
MAX_COVERAGE_SECONDS = 21600.0

#: Service classes carried by ``lw{h}_port_classes``. Everything else is the
#: ``other`` class: the feature measures how many service families a source
#: touched, not how many ports, so a busy host is not rewarded for its scale.
PORT_CLASSES: tuple[int, ...] = (22, 53, 80, 139, 443, 445, 123, 3389)
_PORT_CLASS_INDEX = {port: index for index, port in enumerate(PORT_CLASSES)}
_OTHER_CLASS = len(PORT_CLASSES)

#: A DNS label at least this long is tunnel-sized. The lab's evasive DNS
#: variant uses 24-character labels; ordinary names rarely reach 20.
LONG_LABEL_MIN = 24

_BLOCK = 256


def _conn_suffixes() -> tuple[str, ...]:
    return (
        "conns",
        "new_dsts",
        "fail_ratio",
        "port_classes",
        "active_seconds",
    )


def _dns_suffixes() -> tuple[str, ...]:
    return ("unique_names", "long_label_ratio", "entropy_mean")


def long_window_conn_feature_names(
    horizons: Sequence[int] = DEFAULT_CONN_HORIZONS,
) -> tuple[str, ...]:
    """Feature names :func:`LongWindowIndex.features` emits, in order."""

    names = [
        f"lw{horizon}_{suffix}"
        for horizon in horizons
        for suffix in _conn_suffixes()
    ]
    if 21600 in horizons:
        names.extend(("lw21600_first_contact_cv", "lw21600_max_gap_ratio"))
    names.append("lw_coverage_sec")
    return tuple(names)


def long_window_dns_feature_names(
    horizons: Sequence[int] = DEFAULT_DNS_HORIZONS,
) -> tuple[str, ...]:
    """Feature names :func:`LongWindowDnsIndex.features` emits, in order."""

    names = [
        f"lw{horizon}_{suffix}"
        for horizon in horizons
        for suffix in _dns_suffixes()
    ]
    names.append("lw_coverage_sec")
    return tuple(names)


LONG_WINDOW_CONN_FEATURES: tuple[str, ...] = long_window_conn_feature_names()
LONG_WINDOW_DNS_FEATURES: tuple[str, ...] = long_window_dns_feature_names()


def _coverage(ts: Sequence[float], end_ts: float) -> float:
    if not ts or ts[0] > end_ts:
        return 0.0
    return min(MAX_COVERAGE_SECONDS, end_ts - ts[0])


class _SparseMax:
    """Range maximum over ``values`` with a sparse table over block maxima."""

    __slots__ = ("values", "levels")

    def __init__(self, values: Sequence[float]) -> None:
        self.values = values
        block_max = [
            max(values[index : index + _BLOCK])
            for index in range(0, len(values), _BLOCK)
        ]
        levels: list[array] = [array("d", block_max)]
        width = 1
        while (width << 1) <= len(block_max):
            previous = levels[-1]
            half = width
            levels.append(
                array(
                    "d",
                    (
                        max(
                            previous[index],
                            previous[index + half],
                        )
                        for index in range(len(block_max) - (width << 1) + 1)
                    ),
                )
            )
            width <<= 1
        self.levels = levels

    def query(self, start: int, end: int) -> float:
        if start >= end:
            return 0.0
        values = self.values
        first_block = start // _BLOCK
        last_block = (end - 1) // _BLOCK
        if first_block == last_block:
            return max(values[start:end])
        result = max(values[start : (first_block + 1) * _BLOCK])
        result = max(result, max(values[last_block * _BLOCK : end]))
        left = first_block + 1
        right = last_block
        if left < right:
            level = (right - left).bit_length() - 1
            span = 1 << level
            result = max(
                result,
                self.levels[level][left],
                self.levels[level][right - span],
            )
        return result


class _RangeLess:
    """Count of ``values[i] < threshold`` for ``i`` in ``[start, end)``.

    Used for the DNS range-distinct count: a query name occurs in a window
    iff its previous occurrence is before the window start. Blocks of sorted
    values keep the query at a few hundred bisects (plus one 256-item scan at
    each edge) instead of a full subarray scan per snapshot.
    """

    __slots__ = ("values", "blocks")

    def __init__(self, values: Sequence[int]) -> None:
        self.values = values
        self.blocks = [
            sorted(values[index : index + _BLOCK])
            for index in range(0, len(values), _BLOCK)
        ]

    def count(self, start: int, end: int, threshold: int) -> int:
        if start >= end:
            return 0
        values = self.values
        first_block = start // _BLOCK
        last_block = (end - 1) // _BLOCK
        if first_block == last_block:
            return sum(1 for value in values[start:end] if value < threshold)
        count = sum(
            1 for value in values[start : (first_block + 1) * _BLOCK]
            if value < threshold
        )
        count += sum(
            1 for value in values[last_block * _BLOCK : end] if value < threshold
        )
        for block in range(first_block + 1, last_block):
            count += bisect_left(self.blocks[block], threshold)
        return count


class _ConnSlot:
    __slots__ = (
        "ts",
        "unique_prefix",
        "fail_prefix",
        "second_prefix",
        "class_prefix",
        "first_positions",
        "gap_max",
    )

    def __init__(self, records: Iterable[ConnRecord]) -> None:
        ordered = sorted(records, key=lambda record: (record.ts, record.uid))
        count = len(ordered)
        ts = [record.ts for record in ordered]
        unique_prefix = [0] * (count + 1)
        fail_prefix = [0] * (count + 1)
        second_prefix = [0] * (count + 1)
        first_positions: list[int] = []
        seen: set[str] = set()
        previous_second: int | None = None
        class_ids: list[int] = []
        for index, record in enumerate(ordered):
            unique_prefix[index + 1] = unique_prefix[index]
            if record.resp_h not in seen:
                seen.add(record.resp_h)
                unique_prefix[index + 1] += 1
                first_positions.append(index)
            fail_prefix[index + 1] = fail_prefix[index] + (
                1 if is_failed_conn(record) else 0
            )
            second = math.floor(record.ts)
            second_prefix[index + 1] = second_prefix[index] + (
                1 if second != previous_second else 0
            )
            previous_second = second
            class_ids.append(_PORT_CLASS_INDEX.get(record.resp_p, _OTHER_CLASS))

        class_prefix: list[list[int]] = []
        for class_id in range(_OTHER_CLASS + 1):
            prefix = [0] * (count + 1)
            running = 0
            for index, value in enumerate(class_ids):
                if value == class_id:
                    running += 1
                prefix[index + 1] = running
            class_prefix.append(prefix)

        gaps = [0.0] * count
        for index in range(1, count):
            gaps[index] = ts[index] - ts[index - 1]

        self.ts = ts
        self.unique_prefix = unique_prefix
        self.fail_prefix = fail_prefix
        self.second_prefix = second_prefix
        self.class_prefix = class_prefix
        self.first_positions = first_positions
        self.gap_max = _SparseMax(gaps)

    def features(
        self, end_ts: float, horizons: Sequence[int]
    ) -> dict[str, float]:
        ts = self.ts
        result: dict[str, float] = {}
        for horizon in horizons:
            low = bisect_right(ts, end_ts - horizon)
            high = bisect_right(ts, end_ts)
            count = high - low
            result[f"lw{horizon}_conns"] = float(count)
            result[f"lw{horizon}_new_dsts"] = float(
                self.unique_prefix[high] - self.unique_prefix[low]
            )
            result[f"lw{horizon}_fail_ratio"] = (
                (self.fail_prefix[high] - self.fail_prefix[low]) / count
                if count
                else 0.0
            )
            result[f"lw{horizon}_port_classes"] = float(
                sum(
                    1
                    for class_prefix in self.class_prefix
                    if class_prefix[high] - class_prefix[low] > 0
                )
            )
            seconds = self.second_prefix[high] - self.second_prefix[low]
            # A window that cuts inside a whole second still observed that
            # second active; its marker record sits just before the boundary.
            if (
                low > 0
                and low < len(ts)
                and math.floor(ts[low]) == math.floor(ts[low - 1])
            ):
                seconds += 1
            result[f"lw{horizon}_active_seconds"] = float(seconds)

        if 21600 in horizons:
            low_6h = bisect_right(ts, end_ts - 21600)
            high_6h = bisect_right(ts, end_ts)
            first_low = bisect_left(self.first_positions, low_6h)
            first_high = bisect_left(self.first_positions, high_6h)
            if first_high - first_low >= 3:
                # The first-contact timestamps are already in time order
                # (``first_positions`` ascends with ``ts``), so their interval
                # CV is computed without sorting the slice per snapshot.
                first_contacts = [
                    ts[self.first_positions[index]]
                    for index in range(first_low, first_high)
                ]
                intervals = [
                    later - earlier
                    for earlier, later in zip(
                        first_contacts, first_contacts[1:]
                    )
                ]
                mean = fmean(intervals)
                first_contact_cv = (
                    pstdev(intervals) / mean if mean > 0.0 else 0.0
                )
            else:
                first_contact_cv = 0.0
            gap = (
                self.gap_max.query(low_6h + 1, high_6h)
                if high_6h - low_6h >= 2
                else 0.0
            )
            result["lw21600_first_contact_cv"] = float(first_contact_cv)
            result["lw21600_max_gap_ratio"] = float(gap / 21600.0)
        result["lw_coverage_sec"] = _coverage(ts, end_ts)
        return result


@lru_cache(maxsize=100_000)
def _dns_metrics(query: str) -> tuple[int, float]:
    """``(label length, character entropy)`` under the query's eTLD+1."""

    from ndr.features.dns import char_entropy, lexical_text

    text = lexical_text(query)
    return len(text), float(char_entropy(text))


class _DnsSlot:
    __slots__ = ("ts", "distinct_names", "long_prefix", "entropy_prefix")

    def __init__(self, records: Iterable[DnsRecord]) -> None:
        ordered = sorted(records, key=lambda record: (record.ts, record.uid))
        ts = [record.ts for record in ordered]
        count = len(ordered)
        previous: dict[str, int] = {}
        previous_positions: list[int] = []
        long_prefix = [0] * (count + 1)
        entropy_prefix = [0.0] * (count + 1)
        for index, record in enumerate(ordered):
            name = record.query
            previous_positions.append(previous.get(name, -1))
            previous[name] = index
            length, entropy = _dns_metrics(name)
            long_prefix[index + 1] = long_prefix[index] + (
                1 if length >= LONG_LABEL_MIN else 0
            )
            entropy_prefix[index + 1] = entropy_prefix[index] + entropy
        self.ts = ts
        self.distinct_names = _RangeLess(previous_positions)
        self.long_prefix = long_prefix
        self.entropy_prefix = entropy_prefix

    def features(
        self, end_ts: float, horizons: Sequence[int]
    ) -> dict[str, float]:
        ts = self.ts
        result: dict[str, float] = {}
        for horizon in horizons:
            low = bisect_right(ts, end_ts - horizon)
            high = bisect_right(ts, end_ts)
            count = high - low
            result[f"lw{horizon}_unique_names"] = float(
                self.distinct_names.count(low, high, low)
            )
            result[f"lw{horizon}_long_label_ratio"] = (
                (self.long_prefix[high] - self.long_prefix[low]) / count
                if count
                else 0.0
            )
            result[f"lw{horizon}_entropy_mean"] = (
                (self.entropy_prefix[high] - self.entropy_prefix[low]) / count
                if count
                else 0.0
            )
        result["lw_coverage_sec"] = _coverage(ts, end_ts)
        return result


def _empty_conn_features(horizons: Sequence[int]) -> dict[str, float]:
    result = {name: 0.0 for name in long_window_conn_feature_names(horizons)}
    return result


def _empty_dns_features(horizons: Sequence[int]) -> dict[str, float]:
    return {name: 0.0 for name in long_window_dns_feature_names(horizons)}


class LongWindowIndex:
    """Pre-sorted per-source connection history for repeated window queries."""

    __slots__ = ("_slots",)

    def __init__(self, records: Iterable[ConnRecord]) -> None:
        grouped: dict[str, list[ConnRecord]] = {}
        for record in records:
            grouped.setdefault(record.orig_h, []).append(record)
        self._slots = {
            src_ip: _ConnSlot(host_records)
            for src_ip, host_records in grouped.items()
        }

    def features(
        self,
        src_ip: str,
        *,
        end_ts: float,
        horizons: Sequence[int] = DEFAULT_CONN_HORIZONS,
    ) -> dict[str, float]:
        slot = self._slots.get(src_ip)
        if slot is None:
            return _empty_conn_features(horizons)
        return slot.features(end_ts, horizons)


class LongWindowDnsIndex:
    """Pre-sorted per-source DNS history for repeated window queries."""

    __slots__ = ("_slots",)

    def __init__(
        self,
        records: Iterable[DnsRecord],
        *,
        exclude_hosts: Collection[str] = (),
    ) -> None:
        excluded = set(exclude_hosts)
        grouped: dict[str, list[DnsRecord]] = {}
        for record in records:
            if record.resp_p != 53 or record.orig_h in excluded:
                continue
            grouped.setdefault(record.orig_h, []).append(record)
        self._slots = {
            src_ip: _DnsSlot(host_records)
            for src_ip, host_records in grouped.items()
        }

    def features(
        self,
        src_ip: str,
        *,
        end_ts: float,
        horizons: Sequence[int] = DEFAULT_DNS_HORIZONS,
    ) -> dict[str, float]:
        slot = self._slots.get(src_ip)
        if slot is None:
            return _empty_dns_features(horizons)
        return slot.features(end_ts, horizons)


def long_window_features(
    records: Sequence[ConnRecord],
    *,
    end_ts: float,
    horizons: Sequence[int] = DEFAULT_CONN_HORIZONS,
) -> dict[str, float]:
    """Long-window connection aggregates for one source entity.

    ``records`` are the entity's connections; the window is
    ``(end_ts - h, end_ts]`` for each horizon. The builder path uses
    :class:`LongWindowIndex` instead so the capture is sorted once per build.
    """

    if not records:
        return _empty_conn_features(horizons)
    return _ConnSlot(records).features(end_ts, horizons)


def long_window_dns_features(
    records: Sequence[DnsRecord],
    *,
    end_ts: float,
    horizons: Sequence[int] = DEFAULT_DNS_HORIZONS,
    exclude_hosts: Collection[str] = (),
) -> dict[str, float]:
    """Long-window DNS aggregates for one source entity.

    ``exclude_hosts`` removes resolver/forwarder sources: the spec scores
    client queries only, and a busy caching resolver looks like a tunnel.
    """

    excluded = set(exclude_hosts)
    filtered = [
        record
        for record in records
        if record.resp_p == 53 and record.orig_h not in excluded
    ]
    if not filtered:
        return _empty_dns_features(horizons)
    return _DnsSlot(filtered).features(end_ts, horizons)

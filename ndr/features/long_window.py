"""Long-window aggregates for slow and evasive behaviour.

A 300 s scan window sees a ``-T1`` probe as one or two connections, and a
600 s-jitter beacon disappears under the 900 s D5 window's noise floor. The
spec's answer is a second, longer view: 1800 s, 3600 s and 21600 s (6 h)
aggregates attached to every detector snapshot, plus entity-level 6 h
aggregates for the D5 host pair and the D7 (source, domain) entity.

The builders emit thousands of overlapping windows per host, so a snapshot
never rescans the capture. The index classes group the records once, sort
each entity's timestamps and answer every ``(entity, end_ts)`` query with two
bisects plus prefix sums; range-distinct destination/name counts and the range
maximum quiet gap use block indices, both linear in the records.

Every window aggregate is computed only from the records inside the window:
``lw{h}_new_dsts`` is the number of distinct destinations in
``(end_ts - h, end_ts]`` and a "first contact" is a destination's first
occurrence inside that window. Nothing depends on how much history the
caller happened to load, so training and serving agree. ``lw_coverage_sec``
reports how long the loaded capture has been running before ``end_ts``
(measured from the capture start, capped at 6 h), so a model can tell a cold
start from six hours of quiet.
"""

from __future__ import annotations

import math
from array import array
from bisect import bisect_left, bisect_right
from collections.abc import Collection, Iterable, Sequence
from functools import lru_cache
from statistics import fmean, median, pstdev

from ndr.features.conn import is_failed_conn
from ndr.zeek import ConnRecord, DnsRecord

LONG_WINDOW_VERSION = "0.1.0"

DEFAULT_CONN_HORIZONS: tuple[int, ...] = (1800, 3600, 21600)
DEFAULT_DNS_HORIZONS: tuple[int, ...] = (3600, 21600)
MAX_COVERAGE_SECONDS = 21600.0
#: Entity-level context window (D5 pair, D7 source+domain): the same 6 h
#: state horizon the stream worker rebuilds.
ENTITY_WINDOW_SECONDS = 21600.0
#: ``*_insufficient`` is 1.0 below three intervals (four contacts).
ENTITY_MIN_INTERVALS = 3
#: Intervals shorter than this are intra-burst chatter, not beacon periods;
#: they are collapsed before the pair/entity interval statistics.
BURST_GAP_SECONDS = 1.0
#: Median/MAD use at most this many of the most recent collapsed intervals.
INTERVAL_TAIL = 512

#: Service classes carried by ``lw{h}_port_classes``. Everything else is the
#: ``other`` class: the feature measures how many service families a source
#: touched, not how many ports, so a busy host is not rewarded for its scale.
PORT_CLASSES: tuple[int, ...] = (22, 53, 80, 139, 443, 445, 123, 3389)
_PORT_CLASS_INDEX = {port: index for index, port in enumerate(PORT_CLASSES)}
_OTHER_CLASS = len(PORT_CLASSES)

#: D5 host-pair 6 h aggregates (same window end as the snapshot).
LONG_WINDOW_PAIR_FEATURES: tuple[str, ...] = (
    "lwp_count",
    "lwp_interval_cv",
    "lwp_interval_median",
    "lwp_interval_mad_ratio",
    "lwp_insufficient",
)

#: D7 (source, parent domain) 6 h aggregates.
LONG_WINDOW_DNS_ENTITY_FEATURES: tuple[str, ...] = (
    "lwd_count",
    "lwd_unique_names",
    "lwd_label_len_mean",
    "lwd_label_entropy_mean",
    "lwd_interval_cv",
    "lwd_insufficient",
)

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
    return ("unique_names", "label_len_mean", "entropy_mean")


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


def _coverage(data_start: float | None, end_ts: float) -> float:
    if data_start is None or data_start > end_ts:
        return 0.0
    return min(MAX_COVERAGE_SECONDS, end_ts - data_start)


def _entity_bounds(ts: Sequence[float], end_ts: float) -> tuple[int, int]:
    return bisect_right(ts, end_ts - ENTITY_WINDOW_SECONDS), bisect_right(
        ts, end_ts
    )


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
                        max(previous[index], previous[index + half])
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


class _DistinctIndex:
    """Distinct values in ``[start, end)`` and their first positions.

    For a value occurring at position ``i``, ``previous[i]`` is its previous
    occurrence (or -1). It is distinct in a window iff ``previous[i] < start``,
    which is independent of how much history was loaded. Blocks sorted by
    ``previous`` answer counts with a handful of bisects; the first-occurrence
    positions are enumerated only when a caller needs their timestamps.

    Used for destinations (``lw{h}_new_dsts``) and DNS names.
    """

    __slots__ = ("previous", "block_previous", "block_positions")

    def __init__(self, previous: Sequence[int]) -> None:
        self.previous = previous
        block_previous: list[list[int]] = []
        block_positions: list[list[int]] = []
        for start in range(0, len(previous), _BLOCK):
            entries = sorted(
                (value, start + offset)
                for offset, value in enumerate(previous[start : start + _BLOCK])
            )
            block_previous.append([entry[0] for entry in entries])
            block_positions.append([entry[1] for entry in entries])
        self.block_previous = block_previous
        self.block_positions = block_positions

    def count(self, start: int, end: int, threshold: int) -> int:
        if start >= end:
            return 0
        previous = self.previous
        first_block = start // _BLOCK
        last_block = (end - 1) // _BLOCK
        if first_block == last_block:
            return sum(1 for value in previous[start:end] if value < threshold)
        count = sum(
            1
            for value in previous[start : (first_block + 1) * _BLOCK]
            if value < threshold
        )
        count += sum(
            1 for value in previous[last_block * _BLOCK : end] if value < threshold
        )
        for block in range(first_block + 1, last_block):
            count += bisect_left(self.block_previous[block], threshold)
        return count

    def positions(self, start: int, end: int, threshold: int) -> list[int]:
        """Positions in time order whose previous occurrence is below ``start``."""

        if start >= end:
            return []
        previous = self.previous
        first_block = start // _BLOCK
        last_block = (end - 1) // _BLOCK
        positions: list[int] = []
        if first_block == last_block:
            for position in range(start, end):
                if previous[position] < threshold:
                    positions.append(position)
            return positions
        for position in range(start, (first_block + 1) * _BLOCK):
            if previous[position] < threshold:
                positions.append(position)
        for position in range(last_block * _BLOCK, end):
            if previous[position] < threshold:
                positions.append(position)
        for block in range(first_block + 1, last_block):
            stop = bisect_left(self.block_previous[block], threshold)
            positions.extend(self.block_positions[block][:stop])
        positions.sort()
        return positions


class _EntityIntervals:
    """Interval statistics of one entity's 6 h history.

    Intervals below :data:`BURST_GAP_SECONDS` are collapsed (a burst of
    connections seconds apart is one contact, not a regular period). The CV
    uses prefix sums of the collapsed intervals, so a query is O(log n) plus
    the tail scan; the median and MAD look only at the most recent
    :data:`INTERVAL_TAIL` intervals, keeping the per-query cost bounded on a
    busy pair.
    """

    __slots__ = ("ts", "count_prefix", "sum_prefix", "sumsq_prefix")

    def __init__(self, ts: Sequence[float]) -> None:
        self.ts = ts
        count = len(ts)
        count_prefix = [0] * (count + 1)
        sum_prefix = [0.0] * (count + 1)
        sumsq_prefix = [0.0] * (count + 1)
        for position in range(1, count):
            delta = ts[position] - ts[position - 1]
            hit = 1 if delta >= BURST_GAP_SECONDS else 0
            count_prefix[position + 1] = count_prefix[position] + hit
            sum_prefix[position + 1] = sum_prefix[position] + (
                delta if hit else 0.0
            )
            sumsq_prefix[position + 1] = sumsq_prefix[position] + (
                delta * delta if hit else 0.0
            )
        self.count_prefix = count_prefix
        self.sum_prefix = sum_prefix
        self.sumsq_prefix = sumsq_prefix

    def _tail(self, low: int, high: int) -> tuple[float, float]:
        ts = self.ts
        values: list[float] = []
        position = high - 1
        while position > low and len(values) < INTERVAL_TAIL:
            delta = ts[position] - ts[position - 1]
            if delta >= BURST_GAP_SECONDS:
                values.append(delta)
            position -= 1
        center = float(median(values))
        if center > 0.0:
            mad_ratio = float(
                median(abs(value - center) for value in values) / center
            )
        else:
            mad_ratio = 0.0
        return center, mad_ratio

    def stats(self, low: int, high: int) -> tuple[float, float, float, bool]:
        """``(cv, median, mad_ratio, insufficient)`` for the window [low, high)."""

        if high - low < 2:
            return 0.0, 0.0, 0.0, True
        intervals = (
            self.count_prefix[high] - self.count_prefix[low + 1]
        )
        if intervals < ENTITY_MIN_INTERVALS:
            return 0.0, 0.0, 0.0, True
        total = self.sum_prefix[high] - self.sum_prefix[low + 1]
        total_sq = self.sumsq_prefix[high] - self.sumsq_prefix[low + 1]
        mean = total / intervals
        if mean > 0.0:
            variance = max(0.0, total_sq / intervals - mean * mean)
            cv = math.sqrt(variance) / mean
        else:
            cv = 0.0
        center, mad_ratio = self._tail(low, high)
        return float(cv), center, mad_ratio, False


class _ConnSlot:
    __slots__ = (
        "ts",
        "fail_prefix",
        "second_prefix",
        "class_prefix",
        "distinct_dsts",
        "gap_max",
    )

    def __init__(self, records: Iterable[ConnRecord]) -> None:
        ordered = sorted(records, key=lambda record: (record.ts, record.uid))
        count = len(ordered)
        ts = [record.ts for record in ordered]
        fail_prefix = [0] * (count + 1)
        second_prefix = [0] * (count + 1)
        previous_second: int | None = None
        class_ids: list[int] = []
        last_dst: dict[str, int] = {}
        previous_dst: list[int] = []
        for index, record in enumerate(ordered):
            fail_prefix[index + 1] = fail_prefix[index] + (
                1 if is_failed_conn(record) else 0
            )
            second = math.floor(record.ts)
            second_prefix[index + 1] = second_prefix[index] + (
                1 if second != previous_second else 0
            )
            previous_second = second
            class_ids.append(_PORT_CLASS_INDEX.get(record.resp_p, _OTHER_CLASS))
            previous_dst.append(last_dst.get(record.resp_h, -1))
            last_dst[record.resp_h] = index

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
        self.fail_prefix = fail_prefix
        self.second_prefix = second_prefix
        self.class_prefix = class_prefix
        self.distinct_dsts = _DistinctIndex(previous_dst)
        self.gap_max = _SparseMax(gaps)

    def features(
        self,
        end_ts: float,
        horizons: Sequence[int],
        data_start: float | None,
    ) -> dict[str, float]:
        ts = self.ts
        result: dict[str, float] = {}
        for horizon in horizons:
            low = bisect_right(ts, end_ts - horizon)
            high = bisect_right(ts, end_ts)
            count = high - low
            result[f"lw{horizon}_conns"] = float(count)
            result[f"lw{horizon}_new_dsts"] = float(
                self.distinct_dsts.count(low, high, low)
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
            first_positions = self.distinct_dsts.positions(
                low_6h, high_6h, low_6h
            )
            if len(first_positions) >= 3:
                first_contacts = [ts[position] for position in first_positions]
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
        result["lw_coverage_sec"] = _coverage(data_start, end_ts)
        return result


@lru_cache(maxsize=100_000)
def _dns_metrics(query: str) -> tuple[int, float]:
    """``(leftmost label length, leftmost label entropy)`` for one query."""

    from ndr.features.dns import char_entropy, query_labels

    labels = query_labels(query)
    label = labels[0] if labels else ""
    return len(label), float(char_entropy(label))


class _DnsSlot:
    __slots__ = (
        "ts",
        "distinct_names",
        "label_prefix",
        "entropy_prefix",
    )

    def __init__(self, records: Iterable[DnsRecord]) -> None:
        ordered = sorted(records, key=lambda record: (record.ts, record.uid))
        ts = [record.ts for record in ordered]
        count = len(ordered)
        last_name: dict[str, int] = {}
        previous_name: list[int] = []
        label_prefix = [0] * (count + 1)
        entropy_prefix = [0.0] * (count + 1)
        for index, record in enumerate(ordered):
            name = record.query
            previous_name.append(last_name.get(name, -1))
            last_name[name] = index
            length, entropy = _dns_metrics(name)
            label_prefix[index + 1] = label_prefix[index] + length
            entropy_prefix[index + 1] = entropy_prefix[index] + entropy
        self.ts = ts
        self.distinct_names = _DistinctIndex(previous_name)
        self.label_prefix = label_prefix
        self.entropy_prefix = entropy_prefix

    def features(
        self,
        end_ts: float,
        horizons: Sequence[int],
        data_start: float | None,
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
            result[f"lw{horizon}_label_len_mean"] = (
                (self.label_prefix[high] - self.label_prefix[low]) / count
                if count
                else 0.0
            )
            result[f"lw{horizon}_entropy_mean"] = (
                (self.entropy_prefix[high] - self.entropy_prefix[low]) / count
                if count
                else 0.0
            )
        result["lw_coverage_sec"] = _coverage(data_start, end_ts)
        return result


class _PairSlot:
    __slots__ = ("ts", "intervals")

    def __init__(self, records: Iterable[ConnRecord]) -> None:
        self.ts = sorted(record.ts for record in records)
        self.intervals = _EntityIntervals(self.ts)

    def count(self, end_ts: float) -> int:
        low, high = _entity_bounds(self.ts, end_ts)
        return high - low

    def features(self, end_ts: float) -> dict[str, float]:
        low, high = _entity_bounds(self.ts, end_ts)
        cv, center, mad_ratio, insufficient = self.intervals.stats(low, high)
        return {
            "lwp_count": float(high - low),
            "lwp_interval_cv": cv,
            "lwp_interval_median": center,
            "lwp_interval_mad_ratio": mad_ratio,
            "lwp_insufficient": 1.0 if insufficient else 0.0,
        }


class _DnsEntitySlot:
    __slots__ = (
        "ts",
        "intervals",
        "distinct_names",
        "label_prefix",
        "entropy_prefix",
    )

    def __init__(self, records: Iterable[DnsRecord]) -> None:
        ordered = sorted(records, key=lambda record: (record.ts, record.uid))
        ts = [record.ts for record in ordered]
        count = len(ordered)
        last_name: dict[str, int] = {}
        previous_name: list[int] = []
        label_prefix = [0] * (count + 1)
        entropy_prefix = [0.0] * (count + 1)
        for index, record in enumerate(ordered):
            name = record.query
            previous_name.append(last_name.get(name, -1))
            last_name[name] = index
            length, entropy = _dns_metrics(name)
            label_prefix[index + 1] = label_prefix[index] + length
            entropy_prefix[index + 1] = entropy_prefix[index] + entropy
        self.ts = ts
        self.intervals = _EntityIntervals(ts)
        self.distinct_names = _DistinctIndex(previous_name)
        self.label_prefix = label_prefix
        self.entropy_prefix = entropy_prefix

    def count(self, end_ts: float) -> int:
        low, high = _entity_bounds(self.ts, end_ts)
        return high - low

    def features(self, end_ts: float) -> dict[str, float]:
        low, high = _entity_bounds(self.ts, end_ts)
        count = high - low
        cv, _center, _mad_ratio, insufficient = self.intervals.stats(low, high)
        return {
            "lwd_count": float(count),
            "lwd_unique_names": float(
                self.distinct_names.count(low, high, low)
            ),
            "lwd_label_len_mean": (
                (self.label_prefix[high] - self.label_prefix[low]) / count
                if count
                else 0.0
            ),
            "lwd_label_entropy_mean": (
                (self.entropy_prefix[high] - self.entropy_prefix[low]) / count
                if count
                else 0.0
            ),
            "lwd_interval_cv": cv,
            "lwd_insufficient": 1.0 if insufficient else 0.0,
        }


def _empty_conn_features(horizons: Sequence[int]) -> dict[str, float]:
    return {name: 0.0 for name in long_window_conn_feature_names(horizons)}


def _empty_dns_features(horizons: Sequence[int]) -> dict[str, float]:
    return {name: 0.0 for name in long_window_dns_feature_names(horizons)}


def _empty_pair_features() -> dict[str, float]:
    return {name: 0.0 for name in LONG_WINDOW_PAIR_FEATURES}


def _empty_dns_entity_features() -> dict[str, float]:
    return {name: 0.0 for name in LONG_WINDOW_DNS_ENTITY_FEATURES}


class LongWindowIndex:
    """Pre-sorted per-source connection history for repeated window queries."""

    __slots__ = ("_slots", "_data_start")

    def __init__(self, records: Iterable[ConnRecord]) -> None:
        grouped: dict[str, list[ConnRecord]] = {}
        data_start: float | None = None
        for record in records:
            if data_start is None or record.ts < data_start:
                data_start = record.ts
            grouped.setdefault(record.orig_h, []).append(record)
        self._slots = {
            src_ip: _ConnSlot(host_records)
            for src_ip, host_records in grouped.items()
        }
        self._data_start = data_start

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
        return slot.features(end_ts, horizons, self._data_start)


class LongWindowDnsIndex:
    """Pre-sorted per-source DNS history for repeated window queries."""

    __slots__ = ("_slots", "_data_start")

    def __init__(
        self,
        records: Iterable[DnsRecord],
        *,
        exclude_hosts: Collection[str] = (),
    ) -> None:
        excluded = set(exclude_hosts)
        grouped: dict[str, list[DnsRecord]] = {}
        data_start: float | None = None
        for record in records:
            if data_start is None or record.ts < data_start:
                data_start = record.ts
            if record.resp_p != 53 or record.orig_h in excluded:
                continue
            grouped.setdefault(record.orig_h, []).append(record)
        self._slots = {
            src_ip: _DnsSlot(host_records)
            for src_ip, host_records in grouped.items()
        }
        self._data_start = data_start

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
        return slot.features(end_ts, horizons, self._data_start)


class LongWindowPairIndex:
    """6 h aggregates per D5 host pair ``(src, dst, dst_port, proto)``."""

    __slots__ = ("_slots",)

    def __init__(self, records: Iterable[ConnRecord]) -> None:
        grouped: dict[tuple[str, str, int, str], list[ConnRecord]] = {}
        for record in records:
            key = (record.orig_h, record.resp_h, record.resp_p, record.proto)
            grouped.setdefault(key, []).append(record)
        self._slots = {
            key: _PairSlot(pair_records)
            for key, pair_records in grouped.items()
        }

    def count(
        self, src_ip: str, dst_ip: str, dst_port: int, proto: str, *, end_ts: float
    ) -> int:
        slot = self._slots.get((src_ip, dst_ip, dst_port, proto))
        return 0 if slot is None else slot.count(end_ts)

    def features(
        self,
        src_ip: str,
        dst_ip: str,
        dst_port: int,
        proto: str,
        *,
        end_ts: float,
    ) -> dict[str, float]:
        slot = self._slots.get((src_ip, dst_ip, dst_port, proto))
        if slot is None:
            return _empty_pair_features()
        return slot.features(end_ts)


class LongWindowDnsEntityIndex:
    """6 h aggregates per D7 ``(source, parent domain)`` entity."""

    __slots__ = ("_slots",)

    def __init__(self, records: Iterable[DnsRecord]) -> None:
        from ndr.features.dns import parent_domain

        grouped: dict[tuple[str, str], list[DnsRecord]] = {}
        for record in records:
            key = (record.orig_h, parent_domain(record.query))
            grouped.setdefault(key, []).append(record)
        self._slots = {
            key: _DnsEntitySlot(entity_records)
            for key, entity_records in grouped.items()
        }

    def count(self, src_ip: str, domain: str, *, end_ts: float) -> int:
        slot = self._slots.get((src_ip, domain))
        return 0 if slot is None else slot.count(end_ts)

    def features(
        self, src_ip: str, domain: str, *, end_ts: float
    ) -> dict[str, float]:
        slot = self._slots.get((src_ip, domain))
        if slot is None:
            return _empty_dns_entity_features()
        return slot.features(end_ts)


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
    data_start = min(record.ts for record in records)
    return _ConnSlot(records).features(end_ts, horizons, data_start)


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
    data_start = min((record.ts for record in records), default=None)
    filtered = [
        record
        for record in records
        if record.resp_p == 53 and record.orig_h not in excluded
    ]
    if not filtered:
        return _empty_dns_features(horizons)
    return _DnsSlot(filtered).features(end_ts, horizons, data_start)

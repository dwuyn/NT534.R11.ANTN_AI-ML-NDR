"""Event-time micro-batching and the rolling 6 h state buffer."""

from __future__ import annotations

import bisect
import math
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from typing import Any

DEFAULT_BATCH_SEC = 60
DEFAULT_LATENESS_SEC = 120
DEFAULT_HORIZON_SEC = 21600


@dataclass(frozen=True)
class Batch:
    """One aligned, closed event-time bucket."""

    start: float
    end: float
    events: tuple[dict[str, Any], ...]


def _event_ts(event: dict[str, Any]) -> float:
    """Numeric ``ts`` of a raw log record, as derived during log preparation.

    Zeek logs carry ``ts`` directly; Suricata eve records carry an ISO
    ``timestamp`` that the offline path rewrites to a numeric ``ts``.  An
    event that reaches the worker without a usable ``ts`` is a bug worth
    surfacing, so it is rejected instead of silently dropped.
    """

    timestamp = event.get("ts") if isinstance(event, dict) else None
    if (
        isinstance(timestamp, bool)
        or not isinstance(timestamp, (int, float))
        or not math.isfinite(float(timestamp))
    ):
        raise ValueError(f"missing or invalid ts: {timestamp!r}")
    return float(timestamp)


def _bucket_start(ts: float, batch_sec: int) -> float:
    return math.floor(ts / batch_sec) * batch_sec


class _BatchStream(Iterator[Batch]):
    """Iterator over the batches of one buffer, carrying the late count.

    ``batch_events`` sorts the whole caller buffer, so the batches are known
    before iteration starts and ``dropped_late`` is available even before the
    iterator is consumed.
    """

    __slots__ = ("_batches", "_index", "dropped_late")

    def __init__(self, batches: list[Batch], dropped_late: int) -> None:
        self._batches = batches
        self._index = 0
        self.dropped_late = dropped_late

    def __iter__(self) -> _BatchStream:
        return self

    def __next__(self) -> Batch:
        if self._index >= len(self._batches):
            raise StopIteration
        batch = self._batches[self._index]
        self._index += 1
        return batch


def batch_events(
    events: Iterable[dict[str, Any]],
    *,
    batch_sec: int = DEFAULT_BATCH_SEC,
    lateness_sec: int = DEFAULT_LATENESS_SEC,
) -> Iterator[Batch]:
    """Group raw log records into aligned event-time micro-batches.

    The buffer is sorted by ``ts`` and the newest record fixes the watermark:
    ``newest_bucket_end - lateness_sec``.  Records older than that watermark
    are dropped as late (a record exactly at it is kept);
    ``dropped_late`` on the returned iterator reports how many.  Every
    remaining record is emitted in the aligned ``batch_sec`` bucket that
    contains its ``ts``, in ascending event-time order.
    """

    if batch_sec <= 0:
        raise ValueError(f"batch_sec must be positive, got {batch_sec}")
    if lateness_sec < 0:
        raise ValueError(f"lateness_sec must be >= 0, got {lateness_sec}")

    ordered = [(_event_ts(event), event) for event in events]
    ordered.sort(key=lambda pair: pair[0])
    if not ordered:
        return _BatchStream([], 0)

    newest_end = _bucket_start(ordered[-1][0], batch_sec) + batch_sec
    watermark = newest_end - lateness_sec

    batches: list[Batch] = []
    dropped_late = 0
    group_start = 0.0
    group_events: list[dict[str, Any]] = []
    started = False
    for ts, event in ordered:
        if ts < watermark:
            dropped_late += 1
            continue
        start = _bucket_start(ts, batch_sec)
        if not started or start != group_start:
            if started:
                batches.append(
                    Batch(
                        group_start,
                        group_start + batch_sec,
                        tuple(group_events),
                    )
                )
            started = True
            group_start = start
            group_events = []
        group_events.append(event)
    if started:
        batches.append(
            Batch(group_start, group_start + batch_sec, tuple(group_events))
        )

    return _BatchStream(batches, dropped_late)


class RollingState:
    """Sorted buffer of raw events covering the last ``horizon_sec`` seconds.

    The buffer is bounded by eviction at snapshot time: ``snapshot(end_ts)``
    first discards every event older than ``end_ts - horizon_sec`` and then
    returns the retained events in event-time order.
    """

    __slots__ = ("_dropped_late", "_events", "_horizon_sec")

    def __init__(self, *, horizon_sec: int = DEFAULT_HORIZON_SEC) -> None:
        if horizon_sec <= 0:
            raise ValueError(
                f"horizon_sec must be positive, got {horizon_sec}"
            )
        self._horizon_sec = horizon_sec
        self._events: list[dict[str, Any]] = []
        self._dropped_late = 0

    @property
    def dropped_late(self) -> int:
        """Events evicted as older than the snapshot's retention horizon."""

        return self._dropped_late

    def add(self, event: dict[str, Any]) -> None:
        """Insert one raw event, keeping the buffer sorted by ``ts``."""

        _event_ts(event)
        bisect.insort(self._events, event, key=_event_ts)

    def snapshot(self, end_ts: float) -> list[dict[str, Any]]:
        """Retain ``end_ts - horizon_sec <= ts`` and return the buffer."""

        cutoff = end_ts - self._horizon_sec
        expired = bisect.bisect_left(self._events, cutoff, key=_event_ts)
        if expired:
            del self._events[:expired]
            self._dropped_late += expired
        return list(self._events)


def rebuild_from_events(
    events: Iterable[dict[str, Any]],
    *,
    now: float,
    horizon_sec: int = DEFAULT_HORIZON_SEC,
) -> RollingState:
    """Rebuild the rolling state from the last ``horizon_sec`` of logs.

    Restarting the worker must yield the same buffer as incremental ``add``
    of every record that would still be retained, so events outside
    ``[now - horizon_sec, now]`` are skipped before insertion.
    """

    state = RollingState(horizon_sec=horizon_sec)
    earliest = now - horizon_sec
    for event in events:
        ts = _event_ts(event)
        if earliest <= ts <= now:
            state.add(event)
    return state

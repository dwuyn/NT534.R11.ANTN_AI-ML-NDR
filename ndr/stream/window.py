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
    """One closed, aligned event-time bucket."""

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
    return float(math.floor(ts / batch_sec) * batch_sec)


class BatchStream(Iterator[Batch]):
    """Batches emitted from one buffer, with cross-call bookkeeping.

    ``dropped_late`` counts the events this call discarded: those older than
    the newest bucket end minus ``lateness_sec`` and those belonging to a
    window that ends at or before ``last_emitted_end`` (already emitted by a
    previous call).  ``last_emitted_end`` is the end of the last emitted
    window and must be passed to the next call; ``pending`` holds the events
    of the open trailing window, which must be prepended to the next call's
    buffer (unless the stream is flushed).
    """

    __slots__ = (
        "_batches",
        "_index",
        "dropped_late",
        "last_emitted_end",
        "pending",
    )

    def __init__(
        self,
        batches: list[Batch],
        *,
        dropped_late: int = 0,
        last_emitted_end: float | None = None,
        pending: Iterable[dict[str, Any]] = (),
    ) -> None:
        self._batches = batches
        self._index = 0
        self.dropped_late = dropped_late
        self.last_emitted_end = last_emitted_end
        self.pending = tuple(pending)

    def __iter__(self) -> BatchStream:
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
    flush: bool = False,
    last_emitted_end: float | None = None,
) -> BatchStream:
    """Group raw log records into aligned event-time micro-batches.

    The buffer is sorted by ``ts`` and the newest record fixes the
    intra-buffer watermark ``newest_bucket_end - lateness_sec``; records older
    than it are dropped as late (a record exactly at it is kept) and reported
    by ``dropped_late``.  Only windows that end at or before the newest
    record's ``ts`` are emitted, so the open trailing window is returned in
    ``pending`` instead of being emitted early; ``flush=True`` emits it too
    (tests and batch mode).

    A live caller threads the bookkeeping between calls::

        stream = batch_events(buffer)
        for batch in stream:
            ...
        buffer = [*stream.pending, *new_events]
        stream = batch_events(
            buffer, last_emitted_end=stream.last_emitted_end
        )

    Passing ``last_emitted_end`` keeps a straggler from re-emitting an
    already emitted ``(start, end)`` window; such events are counted in
    ``dropped_late`` as well.
    """

    if batch_sec <= 0:
        raise ValueError(f"batch_sec must be positive, got {batch_sec}")
    if lateness_sec < 0:
        raise ValueError(f"lateness_sec must be >= 0, got {lateness_sec}")

    ordered = [(_event_ts(event), event) for event in events]
    ordered.sort(key=lambda pair: pair[0])
    if not ordered:
        return BatchStream([], last_emitted_end=last_emitted_end)

    newest_ts = ordered[-1][0]
    newest_end = _bucket_start(newest_ts, batch_sec) + batch_sec
    watermark = newest_end - lateness_sec

    groups: list[tuple[float, list[dict[str, Any]]]] = []
    dropped_late = 0
    for ts, event in ordered:
        if ts < watermark:
            dropped_late += 1
            continue
        start = _bucket_start(ts, batch_sec)
        if not groups or groups[-1][0] != start:
            groups.append((start, []))
        groups[-1][1].append(event)

    batches: list[Batch] = []
    pending: tuple[dict[str, Any], ...] = ()
    emitted_end = last_emitted_end
    for start, group in groups:
        end = start + batch_sec
        if emitted_end is not None and end <= emitted_end:
            dropped_late += len(group)
            continue
        if not flush and end > newest_ts:
            pending = tuple(group)
            continue
        batches.append(Batch(start, end, tuple(group)))
        emitted_end = end

    return BatchStream(
        batches,
        dropped_late=dropped_late,
        last_emitted_end=emitted_end,
        pending=pending,
    )


class RollingState:
    """Sorted buffer of raw events covering the last ``horizon_sec`` seconds.

    The state owns lateness: ``add`` updates the high-water mark and drops any
    event older than ``max_ts_seen - lateness_sec``, counting it in
    ``dropped_late``.  The buffer is bounded by eviction at snapshot time:
    ``snapshot(end_ts)`` discards every event older than
    ``end_ts - horizon_sec`` (counted in ``evicted``) and returns the retained
    events up to ``end_ts`` in event-time order.
    """

    __slots__ = (
        "_dropped_late",
        "_evicted",
        "_events",
        "_horizon_sec",
        "_lateness_sec",
        "_max_ts",
    )

    def __init__(
        self,
        *,
        horizon_sec: int = DEFAULT_HORIZON_SEC,
        lateness_sec: int = DEFAULT_LATENESS_SEC,
    ) -> None:
        if horizon_sec <= 0:
            raise ValueError(
                f"horizon_sec must be positive, got {horizon_sec}"
            )
        if lateness_sec < 0:
            raise ValueError(
                f"lateness_sec must be >= 0, got {lateness_sec}"
            )
        self._horizon_sec = horizon_sec
        self._lateness_sec = lateness_sec
        self._events: list[dict[str, Any]] = []
        self._max_ts = -math.inf
        self._dropped_late = 0
        self._evicted = 0

    @property
    def dropped_late(self) -> int:
        """Events rejected by ``add`` as older than the lateness watermark."""

        return self._dropped_late

    @property
    def evicted(self) -> int:
        """Events discarded by snapshots as older than the horizon."""

        return self._evicted

    def _register(self, ts: float) -> bool:
        """Update ``max_ts_seen`` first, then report whether ``ts`` is late."""

        if ts > self._max_ts:
            self._max_ts = ts
            return False
        return ts < self._max_ts - self._lateness_sec

    def add(self, event: dict[str, Any]) -> None:
        """Insert one event, dropping it when it is older than lateness."""

        ts = _event_ts(event)
        if self._register(ts):
            self._dropped_late += 1
            return
        bisect.insort(self._events, event, key=_event_ts)

    def snapshot(self, end_ts: float) -> list[dict[str, Any]]:
        """Retain ``ts >= end_ts - horizon_sec`` and return the retained
        events with ``ts <= end_ts``."""

        cutoff = end_ts - self._horizon_sec
        expired = bisect.bisect_left(self._events, cutoff, key=_event_ts)
        if expired:
            del self._events[:expired]
            self._evicted += expired
        upper = bisect.bisect_right(self._events, end_ts, key=_event_ts)
        return self._events[:upper]


def rebuild_from_events(
    events: Iterable[dict[str, Any]],
    *,
    now: float,
    horizon_sec: int = DEFAULT_HORIZON_SEC,
    lateness_sec: int = DEFAULT_LATENESS_SEC,
) -> RollingState:
    """Rebuild the rolling state from the last ``horizon_sec`` of logs.

    Events outside ``[now - horizon_sec, now]`` are skipped.  The survivors
    are fed in their original (arrival) order so the lateness drops match
    incremental ``add`` exactly, then sorted once for bulk insertion instead
    of one ``insort`` per event.
    """

    state = RollingState(
        horizon_sec=horizon_sec, lateness_sec=lateness_sec
    )
    earliest = now - horizon_sec
    kept: list[tuple[float, dict[str, Any]]] = []
    for event in events:
        ts = _event_ts(event)
        if not earliest <= ts <= now:
            continue
        if state._register(ts):
            state._dropped_late += 1
            continue
        kept.append((ts, event))
    kept.sort(key=lambda pair: pair[0])
    state._events = [event for _, event in kept]
    return state

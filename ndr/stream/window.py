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

    ``dropped_late`` counts the events this call discarded: new arrivals
    strictly before ``last_emitted_end`` (already emitted windows) and new
    arrivals older than ``max_ts_seen - lateness_sec``.  An arrival exactly at
    ``last_emitted_end`` opens the next window and is kept.

    The other attributes must be threaded into the next call at the caller
    level: ``last_emitted_end`` is the end of the last emitted window,
    ``max_ts_seen`` the high-water mark shared with the state, and ``pending``
    the events of the still-open windows.
    """

    __slots__ = (
        "_batches",
        "_index",
        "dropped_late",
        "last_emitted_end",
        "max_ts_seen",
        "pending",
    )

    def __init__(
        self,
        batches: list[Batch],
        *,
        dropped_late: int = 0,
        last_emitted_end: float | None = None,
        max_ts_seen: float | None = None,
        pending: Iterable[dict[str, Any]] = (),
    ) -> None:
        self._batches = batches
        self._index = 0
        self.dropped_late = dropped_late
        self.last_emitted_end = last_emitted_end
        self.max_ts_seen = max_ts_seen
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
    hold_sec: float = 0.0,
    flush: bool = False,
    pending: Iterable[dict[str, Any]] = (),
    last_emitted_end: float | None = None,
    max_ts_seen: float | None = None,
) -> BatchStream:
    """Group new log records into aligned event-time micro-batches.

    ``events`` are the new arrivals; ``pending`` carries the still-open
    window returned by the previous call.  Lateness applies only to new
    arrivals: an arrival is dropped (and counted in ``dropped_late``) when it
    is strictly before ``last_emitted_end`` or older than
    ``max_ts_seen - lateness_sec``, the same watermark ``RollingState`` uses.
    Held ``pending`` events are never dropped by lateness.

    Every accepted event is placed in the aligned ``[start, end)`` window
    containing its ``ts``.  A window is emitted once the high-water mark is
    ``hold_sec`` past its end; the still-open windows are returned in
    ``pending`` unless ``flush=True`` (tests and batch mode).  Log families
    reach a live caller out of order, so it must hold windows for its whole
    lateness allowance or stragglers inside that allowance are lost.  It
    threads the returned state between calls::

        stream = batch_events(buffer)
        for batch in stream:
            ...
        stream = batch_events(
            new_events,
            pending=stream.pending,
            last_emitted_end=stream.last_emitted_end,
            max_ts_seen=stream.max_ts_seen,
        )

    Passing ``last_emitted_end`` keeps a straggler from re-emitting an
    already emitted ``(start, end)`` window.
    """

    if batch_sec <= 0:
        raise ValueError(f"batch_sec must be positive, got {batch_sec}")
    if lateness_sec < 0:
        raise ValueError(f"lateness_sec must be >= 0, got {lateness_sec}")

    carried = [(_event_ts(event), event) for event in pending]
    arrivals = [(_event_ts(event), event) for event in events]

    seen = max_ts_seen
    if seen is None:
        seen = -math.inf
    for ts, _ in carried:
        if ts > seen:
            seen = ts

    accepted = list(carried)
    dropped_late = 0
    for ts, event in arrivals:
        if ts > seen:
            seen = ts
        if last_emitted_end is not None and ts < last_emitted_end:
            dropped_late += 1
            continue
        if ts < seen - lateness_sec:
            dropped_late += 1
            continue
        accepted.append((ts, event))

    accepted.sort(key=lambda pair: pair[0])
    groups: list[tuple[float, list[dict[str, Any]]]] = []
    for ts, event in accepted:
        start = _bucket_start(ts, batch_sec)
        if not groups or groups[-1][0] != start:
            groups.append((start, []))
        groups[-1][1].append(event)

    batches: list[Batch] = []
    open_events: list[dict[str, Any]] = []
    emitted_end = last_emitted_end
    for start, group in groups:
        end = start + batch_sec
        if emitted_end is not None and end <= emitted_end:
            dropped_late += len(group)
            continue
        if not flush and end > seen - hold_sec:
            open_events.extend(group)
            continue
        batches.append(Batch(start, end, tuple(group)))
        emitted_end = end

    return BatchStream(
        batches,
        dropped_late=dropped_late,
        last_emitted_end=emitted_end,
        max_ts_seen=None if seen == -math.inf else seen,
        pending=open_events,
    )


class RollingState:
    """Sorted buffer of raw events covering the last ``horizon_sec`` seconds.

    The state owns lateness: ``add`` updates the high-water mark and drops any
    event older than ``max_ts_seen - lateness_sec``, counting it in
    ``dropped_late``.  ``add`` is order-sensitive, so callers must feed events
    in ascending event time; ``rebuild_from_events`` sorts before adding.

    The buffer is bounded by eviction at snapshot time: ``snapshot(end_ts)``
    discards every event older than ``end_ts - horizon_sec`` (counted in
    ``evicted``) and returns the retained events up to ``end_ts`` in
    event-time order.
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

    @property
    def max_ts_seen(self) -> float | None:
        """High-water mark shared with the batcher, ``None`` while empty."""

        return None if self._max_ts == -math.inf else self._max_ts

    def add(
        self,
        event: dict[str, Any],
        *,
        lateness_sec: float | None = None,
    ) -> None:
        """Insert one event, dropping it when it is older than lateness.

        The high-water mark is updated first, so an event that advances it is
        never late.  Feed events in ascending time; a descending arrival older
        than ``max_ts_seen - lateness_sec`` is dropped and counted.
        ``lateness_sec`` overrides the state default for this event only; the
        stream worker uses it to accept a connection that closes long after
        its start timestamp.
        """

        limit = self._lateness_sec if lateness_sec is None else lateness_sec
        ts = _event_ts(event)
        if ts > self._max_ts:
            self._max_ts = ts
        elif ts < self._max_ts - limit:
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

    Events outside ``[now - horizon_sec, now]`` are skipped, and survivors are
    sorted ascending by ``ts`` before being fed through the public ``add``
    path, so the state is order-independent here even though ``add`` itself
    requires ascending arrival.
    """

    state = RollingState(
        horizon_sec=horizon_sec, lateness_sec=lateness_sec
    )
    earliest = now - horizon_sec
    filtered: list[tuple[float, dict[str, Any]]] = []
    for event in events:
        ts = _event_ts(event)
        if earliest <= ts <= now:
            filtered.append((ts, event))
    filtered.sort(key=lambda pair: pair[0])
    for _, event in filtered:
        state.add(event)
    return state

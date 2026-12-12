from __future__ import annotations

import random
from typing import Any

import pytest

from ndr.stream.window import (
    BatchStream,
    RollingState,
    batch_events,
    rebuild_from_events,
)


def test_late_events_are_dropped_and_counted() -> None:
    events = [{"ts": 1000.0}, {"ts": 1000.5}, {"ts": 800.0}]
    batches = batch_events(events, batch_sec=60, lateness_sec=120, flush=True)
    assert [e["ts"] for b in batches for e in b.events] == [1000.0, 1000.5]
    assert batches.dropped_late == 1


def test_event_exactly_lateness_behind_batch_end_is_kept() -> None:
    events = [{"ts": 1000.0}, {"ts": 900.0}]
    batches = batch_events(events, batch_sec=60, lateness_sec=120, flush=True)
    assert [e["ts"] for b in batches for e in b.events] == [900.0, 1000.0]
    assert batches.dropped_late == 0


def test_event_one_second_beyond_lateness_is_dropped() -> None:
    events = [{"ts": 1000.0}, {"ts": 899.0}]
    batches = batch_events(events, batch_sec=60, lateness_sec=120, flush=True)
    assert [e["ts"] for b in batches for e in b.events] == [1000.0]
    assert batches.dropped_late == 1


def test_batches_are_aligned_to_buckets_and_sorted() -> None:
    events = [{"ts": 1000.5}, {"ts": 950.0}, {"ts": 900.0}, {"ts": 930.0}]
    batches = list(
        batch_events(events, batch_sec=60, lateness_sec=120, flush=True)
    )
    assert [(b.start, b.end) for b in batches] == [
        (900.0, 960.0),
        (960.0, 1020.0),
    ]
    assert all(isinstance(b.start, float) for b in batches)
    assert all(isinstance(b.end, float) for b in batches)
    assert [e["ts"] for b in batches for e in b.events] == [
        900.0,
        930.0,
        950.0,
        1000.5,
    ]


def test_open_bucket_is_buffered_without_flush() -> None:
    events = [{"ts": 1000.0}, {"ts": 1010.0}]
    stream = batch_events(events, batch_sec=60, lateness_sec=120)
    assert isinstance(stream, BatchStream)
    assert list(stream) == []
    assert [e["ts"] for e in stream.pending] == [1000.0, 1010.0]
    assert stream.last_emitted_end is None
    assert stream.dropped_late == 0


def test_closed_bucket_is_emitted_without_flush() -> None:
    events = [{"ts": 1000.0}, {"ts": 1020.0}]
    stream = batch_events(events, batch_sec=60, lateness_sec=120)
    batches = list(stream)
    assert [(b.start, b.end) for b in batches] == [(960.0, 1020.0)]
    assert [e["ts"] for b in batches for e in b.events] == [1000.0]
    assert [e["ts"] for e in stream.pending] == [1020.0]
    assert stream.last_emitted_end == 1020.0


def test_flush_emits_the_open_trailing_bucket() -> None:
    stream = batch_events([{"ts": 1000.0}], batch_sec=60, flush=True)
    batches = list(stream)
    assert [(b.start, b.end) for b in batches] == [(960.0, 1020.0)]
    assert stream.pending == ()
    assert stream.last_emitted_end == 1020.0


def test_second_call_does_not_reemit_an_emitted_window() -> None:
    first = batch_events([{"ts": 1000.0}, {"ts": 1010.0}])
    assert list(first) == []
    assert first.last_emitted_end is None

    second = batch_events(
        [*first.pending, {"ts": 1030.0}],
        last_emitted_end=first.last_emitted_end,
    )
    emitted = list(second)
    assert [(b.start, b.end) for b in emitted] == [(960.0, 1020.0)]
    assert [e["ts"] for b in emitted for e in b.events] == [1000.0, 1010.0]
    assert [e["ts"] for e in second.pending] == [1030.0]
    assert second.last_emitted_end == 1020.0

    straggler = batch_events(
        [{"ts": 1015.0}], last_emitted_end=second.last_emitted_end
    )
    assert list(straggler) == []
    assert straggler.dropped_late == 1
    assert straggler.last_emitted_end == 1020.0
    assert straggler.pending == ()


def test_empty_buffer_emits_nothing() -> None:
    stream = batch_events([], flush=True)
    assert list(stream) == []
    assert stream.dropped_late == 0
    assert stream.pending == ()


@pytest.mark.parametrize(
    "event",
    [
        {"ts": "1000"},
        {"ts": True},
        {},
        {"ts": float("nan")},
        {"ts": float("inf")},
        {"ts": float("-inf")},
    ],
)
def test_invalid_ts_is_rejected(event: dict[str, Any]) -> None:
    state = RollingState()
    with pytest.raises(ValueError, match="ts"):
        state.add(event)
    with pytest.raises(ValueError, match="ts"):
        batch_events([event])


def test_state_drops_events_late_beyond_lateness() -> None:
    state = RollingState(horizon_sec=21600, lateness_sec=120)
    state.add({"ts": 1000.0})
    state.add({"ts": 700.0})
    assert state.dropped_late == 1
    assert [e["ts"] for e in state.snapshot(1000.0)] == [1000.0]


def test_state_keeps_out_of_order_events_within_lateness() -> None:
    state = RollingState(lateness_sec=120)
    state.add({"ts": 1000.0})
    state.add({"ts": 950.0})
    assert state.dropped_late == 0
    assert [e["ts"] for e in state.snapshot(1000.0)] == [950.0, 1000.0]


def test_state_evicts_beyond_horizon() -> None:
    state = RollingState(horizon_sec=60)
    state.add({"ts": 1000.0})
    state.add({"ts": 1100.0})
    assert [e["ts"] for e in state.snapshot(1100.0)] == [1100.0]
    assert state.evicted == 1
    assert state.dropped_late == 0


def test_snapshot_is_bounded_above_by_end_ts() -> None:
    state = RollingState(horizon_sec=21600)
    state.add({"ts": 100.0})
    state.add({"ts": 500.0})
    assert [e["ts"] for e in state.snapshot(200.0)] == [100.0]
    assert [e["ts"] for e in state.snapshot(500.0)] == [100.0, 500.0]
    assert state.evicted == 0


def test_rebuild_matches_incremental_state_for_shuffled_input() -> None:
    rng = random.Random(20261212)
    now = 10000.0
    horizon = 600
    events = [
        {"ts": rng.uniform(now - horizon - 300.0, now + 300.0)}
        for _ in range(500)
    ]
    rng.shuffle(events)

    rebuilt = rebuild_from_events(events, now=now, horizon_sec=horizon)
    incremental = RollingState(horizon_sec=horizon)
    for event in events:
        if now - horizon <= event["ts"] <= now:
            incremental.add(event)

    assert rebuilt.snapshot(now) == incremental.snapshot(now)
    assert rebuilt.dropped_late == incremental.dropped_late
    assert rebuilt.evicted == 0
    assert incremental.evicted == 0


def test_rebuild_matches_reversed_incremental_add() -> None:
    events = [{"ts": float(ts)} for ts in range(1000, 1400, 10)]
    reversed_events = list(reversed(events))

    rebuilt = rebuild_from_events(reversed_events, now=1400.0)
    incremental = RollingState()
    for event in reversed_events:
        incremental.add(event)

    assert rebuilt.snapshot(1400.0) == incremental.snapshot(1400.0)
    assert rebuilt.dropped_late == incremental.dropped_late > 0


def test_rebuild_excludes_events_outside_horizon() -> None:
    events = [{"ts": 940.0}, {"ts": 980.0}, {"ts": 1000.0}, {"ts": 1300.0}]
    state = rebuild_from_events(events, now=1100.0, horizon_sec=120)
    assert state.dropped_late == 0
    assert state.evicted == 0
    assert [e["ts"] for e in state.snapshot(1100.0)] == [980.0, 1000.0]

from __future__ import annotations

import random
from typing import Any

import pytest

from ndr.stream.window import RollingState, batch_events, rebuild_from_events


def test_late_events_are_dropped_and_counted() -> None:
    events = [{"ts": 1000.0}, {"ts": 1000.5}, {"ts": 800.0}]
    batches = batch_events(events, batch_sec=60, lateness_sec=120)
    assert [e["ts"] for b in batches for e in b.events] == [1000.0, 1000.5]
    assert batches.dropped_late == 1


def test_event_exactly_lateness_behind_batch_end_is_kept() -> None:
    events = [{"ts": 1000.0}, {"ts": 900.0}]
    batches = batch_events(events, batch_sec=60, lateness_sec=120)
    assert [e["ts"] for b in batches for e in b.events] == [900.0, 1000.0]
    assert batches.dropped_late == 0


def test_event_one_second_beyond_lateness_is_dropped() -> None:
    events = [{"ts": 1000.0}, {"ts": 899.0}]
    batches = batch_events(events, batch_sec=60, lateness_sec=120)
    assert [e["ts"] for b in batches for e in b.events] == [1000.0]
    assert batches.dropped_late == 1


def test_batches_are_aligned_to_buckets_and_sorted() -> None:
    events = [{"ts": 1000.5}, {"ts": 950.0}, {"ts": 900.0}, {"ts": 930.0}]
    batches = list(batch_events(events, batch_sec=60, lateness_sec=120))
    assert [(b.start, b.end) for b in batches] == [
        (900.0, 960.0),
        (960.0, 1020.0),
    ]
    assert [e["ts"] for b in batches for e in b.events] == [
        900.0,
        930.0,
        950.0,
        1000.5,
    ]


def test_empty_buffer_emits_nothing() -> None:
    batches = batch_events([])
    assert list(batches) == []
    assert batches.dropped_late == 0


@pytest.mark.parametrize(
    "event",
    [{"ts": "1000"}, {"ts": True}, {}, {"ts": float("nan")}],
)
def test_invalid_ts_is_rejected(event: dict[str, Any]) -> None:
    state = RollingState()
    with pytest.raises(ValueError, match="ts"):
        state.add(event)
    with pytest.raises(ValueError, match="ts"):
        batch_events([event])


def test_rebuild_matches_incremental_state() -> None:
    events = [
        {"ts": float(ts), "orig_h": "10.77.0.11", "resp_h": "10.88.0.20"}
        for ts in range(1000, 2000, 7)
    ]
    incremental = RollingState(horizon_sec=21600)
    for event in events:
        incremental.add(event)
    rebuilt = rebuild_from_events(events, now=2000.0)
    assert rebuilt.snapshot(2000.0) == incremental.snapshot(2000.0)


def test_rebuild_matches_incremental_add_for_random_order() -> None:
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


def test_rebuild_excludes_events_outside_horizon() -> None:
    events = [{"ts": 940.0}, {"ts": 980.0}, {"ts": 1000.0}, {"ts": 1300.0}]
    state = rebuild_from_events(events, now=1100.0, horizon_sec=120)
    assert [e["ts"] for e in state.snapshot(1100.0)] == [980.0, 1000.0]


def test_state_evicts_beyond_horizon() -> None:
    state = RollingState(horizon_sec=60)
    state.add({"ts": 1000.0})
    state.add({"ts": 1100.0})
    assert [e["ts"] for e in state.snapshot(1100.0)] == [1100.0]
    assert state.dropped_late == 1

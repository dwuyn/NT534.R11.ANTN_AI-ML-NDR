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


def test_event_exactly_lateness_behind_max_ts_is_kept() -> None:
    events = [{"ts": 1000.0}, {"ts": 880.0}]
    batches = batch_events(events, batch_sec=60, lateness_sec=120, flush=True)
    assert [e["ts"] for b in batches for e in b.events] == [880.0, 1000.0]
    assert batches.dropped_late == 0


def test_event_one_second_beyond_lateness_is_dropped() -> None:
    events = [{"ts": 1000.0}, {"ts": 879.0}]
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
    assert stream.max_ts_seen == 1010.0
    assert stream.dropped_late == 0


def test_hold_keeps_every_bucket_open_until_stragglers_are_due() -> None:
    first = batch_events(
        [{"ts": 1000.0}, {"ts": 1050.0}, {"ts": 1130.0}], hold_sec=120
    )
    assert list(first) == []
    second = batch_events(
        [{"ts": 1015.0}, {"ts": 1140.0}],
        hold_sec=120,
        pending=first.pending,
        last_emitted_end=first.last_emitted_end,
        max_ts_seen=first.max_ts_seen,
    )
    assert [[e["ts"] for e in b.events] for b in second] == [[1000.0, 1015.0]]
    assert [e["ts"] for e in second.pending] == [1050.0, 1130.0, 1140.0]
    assert second.dropped_late == 0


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
        [{"ts": 1030.0}],
        pending=first.pending,
        last_emitted_end=first.last_emitted_end,
        max_ts_seen=first.max_ts_seen,
    )
    emitted = list(second)
    assert [(b.start, b.end) for b in emitted] == [(960.0, 1020.0)]
    assert [e["ts"] for b in emitted for e in b.events] == [1000.0, 1010.0]
    assert [e["ts"] for e in second.pending] == [1030.0]
    assert second.last_emitted_end == 1020.0
    assert second.max_ts_seen == 1030.0

    straggler = batch_events(
        [{"ts": 1015.0}],
        last_emitted_end=second.last_emitted_end,
        max_ts_seen=second.max_ts_seen,
    )
    assert list(straggler) == []
    assert straggler.dropped_late == 1
    assert straggler.last_emitted_end == 1020.0
    assert straggler.pending == ()


def test_pending_window_is_emitted_when_the_newest_event_closes_it() -> None:
    first = batch_events([{"ts": 1000.0}, {"ts": 1010.0}])
    second = batch_events(
        [{"ts": 1085.0}],
        pending=first.pending,
        last_emitted_end=first.last_emitted_end,
        max_ts_seen=first.max_ts_seen,
    )
    batches = list(second)
    assert [(b.start, b.end) for b in batches] == [(960.0, 1020.0)]
    assert [e["ts"] for b in batches for e in b.events] == [1000.0, 1010.0]
    assert second.dropped_late == 0
    assert [e["ts"] for e in second.pending] == [1085.0]


def test_pending_window_survives_an_arbitrarily_large_gap() -> None:
    first = batch_events([{"ts": 1000.0}, {"ts": 1010.0}])
    second = batch_events(
        [{"ts": 5000.0}],
        pending=first.pending,
        last_emitted_end=first.last_emitted_end,
        max_ts_seen=first.max_ts_seen,
    )
    batches = list(second)
    assert [(b.start, b.end) for b in batches] == [(960.0, 1020.0)]
    assert [e["ts"] for b in batches for e in b.events] == [1000.0, 1010.0]
    assert second.dropped_late == 0
    assert [e["ts"] for e in second.pending] == [5000.0]


def test_batcher_and_state_agree_on_a_late_but_retained_event() -> None:
    state = RollingState(horizon_sec=21600, lateness_sec=120)
    state.add({"ts": 1150.0})
    first = batch_events([{"ts": 1150.0}])
    assert list(first) == []

    state.add({"ts": 1035.0})
    second = batch_events(
        [{"ts": 1035.0}],
        pending=first.pending,
        last_emitted_end=first.last_emitted_end,
        max_ts_seen=first.max_ts_seen,
    )
    emitted = list(second)

    assert [e["ts"] for b in emitted for e in b.events] == [1035.0]
    assert second.dropped_late == 0
    assert state.dropped_late == 0
    assert [e["ts"] for e in state.snapshot(1150.0)] == [1035.0, 1150.0]


def test_new_arrival_uses_the_shared_max_ts_watermark() -> None:
    stream = batch_events([{"ts": 1800.0}], max_ts_seen=2000.0)
    assert list(stream) == []
    assert stream.dropped_late == 1
    assert stream.max_ts_seen == 2000.0


def test_empty_buffer_emits_nothing() -> None:
    stream = batch_events([], flush=True)
    assert list(stream) == []
    assert stream.dropped_late == 0
    assert stream.pending == ()
    assert stream.max_ts_seen is None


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


def test_state_add_is_order_sensitive_for_descending_input() -> None:
    events = [{"ts": float(ts)} for ts in range(1000, 1400, 10)]
    state = RollingState()
    for event in reversed(events):
        state.add(event)

    assert state.dropped_late == 27
    kept = state.snapshot(1390.0)
    assert len(kept) + state.dropped_late == len(events)
    assert [e["ts"] for e in kept] == [
        float(ts) for ts in range(1270, 1400, 10)
    ]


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
    filtered = sorted(
        (e for e in events if now - horizon <= e["ts"] <= now),
        key=lambda e: e["ts"],
    )
    incremental = RollingState(horizon_sec=horizon)
    for event in filtered:
        incremental.add(event)

    assert rebuilt.snapshot(now) == incremental.snapshot(now)
    assert rebuilt.dropped_late == incremental.dropped_late == 0
    assert rebuilt.evicted == incremental.evicted == 0


def test_rebuild_sorts_input_and_has_no_late_drops() -> None:
    events = [{"ts": float(ts)} for ts in range(1400, 1000, -10)]
    rebuilt = rebuild_from_events(events, now=1400.0)

    assert rebuilt.dropped_late == 0
    assert [e["ts"] for e in rebuilt.snapshot(1400.0)] == [
        float(ts) for ts in range(1010, 1401, 10)
    ]


def test_rebuild_excludes_events_outside_horizon() -> None:
    events = [{"ts": 940.0}, {"ts": 980.0}, {"ts": 1000.0}, {"ts": 1300.0}]
    state = rebuild_from_events(events, now=1100.0, horizon_sec=120)
    assert state.dropped_late == 0
    assert state.evicted == 0
    assert [e["ts"] for e in state.snapshot(1100.0)] == [980.0, 1000.0]


def test_arrival_exactly_at_last_emitted_end_is_kept() -> None:
    stream = batch_events(
        [{"ts": 1020.0}],
        last_emitted_end=1020.0,
        max_ts_seen=1020.0,
    )
    assert stream.dropped_late == 0
    assert list(stream) == []
    assert [e["ts"] for e in stream.pending] == [1020.0]


def test_state_exposes_the_shared_high_water_mark() -> None:
    state = RollingState(horizon_sec=21600, lateness_sec=120)
    assert state.max_ts_seen is None
    state.add({"ts": 1000.0})
    state.add({"ts": 900.0})
    assert state.max_ts_seen == 1000.0

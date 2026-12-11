from __future__ import annotations

import math

import pytest

from ndr.features.baseline import BaselineProfile
from ndr.features.beacon import build_beacon_snapshots
from ndr.features.brute import AuthRecord, group_auth_windows
from ndr.features.conn import build_snapshots, compute_conn_features
from ndr.features.scan import build_scan_snapshots, compute_scan_features
from ndr.features.windows import (
    group_host_pair_windows,
    group_windows,
    record_window_starts,
    window_starts,
)
from ndr.zeek import ConnRecord

BASE_TS = 1_700_000_000.0


def _conn(
    ts: float,
    uid: str,
    *,
    src: str = "10.0.0.1",
    dst: str = "10.0.0.2",
    port: int = 80,
) -> ConnRecord:
    return ConnRecord(
        ts=ts,
        uid=uid,
        orig_h=src,
        orig_p=50000,
        resp_h=dst,
        resp_p=port,
        proto="tcp",
        service="http",
        duration=1.0,
        orig_bytes=100,
        resp_bytes=200,
        orig_pkts=2,
        resp_pkts=2,
        conn_state="SF",
    )


@pytest.fixture
def baseline() -> BaselineProfile:
    return BaselineProfile(
        feature_set_version="v0.2.0",
        port_counts={80: 100, 443: 100},
        total_conns=200,
        num_ports=2,
        host_pairs={"10.0.0.1|10.0.0.2"},
        dst_host_counts={"10.0.0.2": 200},
    )


@pytest.fixture
def conn_records_10min() -> list[ConnRecord]:
    return [
        _conn(
            BASE_TS + index * 10.0,
            f"C{index}",
            dst="10.0.0.2" if index % 2 else "10.0.0.3",
            port=80 if index % 3 else 443,
        )
        for index in range(61)
    ]


@pytest.fixture
def beacon_records_1h() -> list[ConnRecord]:
    return [
        _conn(
            BASE_TS + index * 60.0,
            f"B{index}",
            dst="10.0.0.2",
            port=443,
        )
        for index in range(61)
    ]


def test_window_starts_cover_overlaps() -> None:
    assert window_starts(125.0, window_sec=300, hop_sec=60) == [
        -120.0,
        -60.0,
        0.0,
        60.0,
        120.0,
    ]


def test_tumbling_when_hop_equals_window() -> None:
    assert window_starts(125.0, 300, 300) == [0.0]


def test_group_windows_hop_assigns_overlapping_windows() -> None:
    records = [_conn(0.0, "A"), _conn(100.0, "B")]
    grouped = list(group_windows(records, window_sec=300, hop_sec=60))
    assert {key.start_ts for key, _ in grouped} == {
        -240.0,
        -180.0,
        -120.0,
        -60.0,
        0.0,
        60.0,
    }
    for key, window_records in grouped:
        for record in window_records:
            assert key.start_ts <= record.ts < key.start_ts + 300


def test_group_windows_defaults_to_tumbling() -> None:
    records = [_conn(0.0, "A"), _conn(100.0, "B")]
    grouped = list(group_windows(records, window_sec=300))
    assert {key.start_ts for key, _ in grouped} == {0.0}


def test_group_auth_windows_accepts_hop() -> None:
    records = [
        AuthRecord(
            ts=0.0,
            uid="a0",
            src_ip="10.0.0.1",
            dst_ip="10.0.0.9",
            dst_port=22,
            service="ssh",
            success=False,
            failed=True,
            attempts=1,
            client="hydra",
            reply_code=None,
            orig_bytes=10,
        ),
        AuthRecord(
            ts=100.0,
            uid="a1",
            src_ip="10.0.0.1",
            dst_ip="10.0.0.9",
            dst_port=22,
            service="ssh",
            success=False,
            failed=True,
            attempts=1,
            client="hydra",
            reply_code=None,
            orig_bytes=10,
        ),
    ]
    grouped = list(group_auth_windows(records, window_sec=300, hop_sec=60))
    assert len(grouped) == 6
    for key, window_records in grouped:
        for record in window_records:
            assert key.start_ts <= record.ts < key.start_ts + 300


def test_sliding_snapshots_are_marked_and_unique(
    conn_records_10min: list[ConnRecord], baseline: BaselineProfile
) -> None:
    snaps = build_scan_snapshots(
        conn_records_10min, baseline, min_events=1, window_sec=300, hop_sec=60
    )
    assert {s.window.type for s in snaps} == {"sliding"}
    assert len({s.snapshot_id for s in snaps}) == len(snaps)


def test_beacon_two_scales_have_distinct_ids(
    beacon_records_1h: list[ConnRecord], baseline: BaselineProfile
) -> None:
    a = build_beacon_snapshots(
        beacon_records_1h, baseline, 8, window_sec=900, hop_sec=300
    )
    b = build_beacon_snapshots(
        beacon_records_1h, baseline, 8, window_sec=3600, hop_sec=300
    )
    assert not {s.snapshot_id for s in a} & {s.snapshot_id for s in b}


def test_features_use_window_sec_argument(
    conn_records_10min: list[ConnRecord], baseline: BaselineProfile
) -> None:
    features = compute_scan_features(
        conn_records_10min, baseline, window_sec=600
    )
    assert features["scan_rate"] == pytest.approx(len(conn_records_10min) / 600)


def test_conn_default_min_events_is_one_and_features_are_finite(
    baseline: BaselineProfile,
) -> None:
    single = [_conn(BASE_TS, "only")]
    snapshots = build_snapshots(single, baseline)
    assert snapshots
    assert {snapshot.window.type for snapshot in snapshots} == {"sliding"}
    assert all(
        math.isfinite(value) for snapshot in snapshots for value in snapshot.features.values()
    )
    features = compute_conn_features(single, baseline)
    assert all(math.isfinite(value) for value in features.values())


def _reference_host_pair_windows(
    records: list[ConnRecord], window_sec: int, hop_sec: int, min_events: int
):
    buckets: dict[tuple, list[ConnRecord]] = {}
    for record in records:
        for start in record_window_starts(record.ts, window_sec, hop_sec):
            key = (start, record.orig_h, record.resp_h, record.resp_p, record.proto)
            buckets.setdefault(key, []).append(record)
    for key in sorted(buckets):
        if len(buckets[key]) < min_events:
            continue
        yield key, sorted(buckets[key], key=lambda record: (record.ts, record.uid))


def test_group_host_pair_windows_matches_full_bucketing_after_pruning() -> None:
    """Bounded pair grouping must reproduce the swept buckets exactly.

    Scanning traffic creates one (pair, start) bucket per record; the old
    implementation materialised all of them before dropping the buckets below
    ``min_events``. Grouping by pair first must yield the same windows, with
    the same records and order, so D5 features and reservoir samples do not
    change.
    """

    records: list[ConnRecord] = []
    for index in range(40):  # scan-like: a fresh destination per record
        records.append(
            _conn(
                BASE_TS + index * 20.0,
                f"S{index}",
                dst=f"10.9.0.{index}",
                port=23,
            )
        )
    for index in range(20):  # two busy host pairs with sliding windows
        records.append(
            _conn(BASE_TS + index * 30.0, f"A{index}", dst="10.0.0.5", port=443)
        )
        records.append(
            _conn(BASE_TS + index * 45.0, f"B{index}", dst="10.0.0.6", port=8080)
        )

    expected = list(
        _reference_host_pair_windows(records, 900, 300, 8)
    )
    actual = list(group_host_pair_windows(records, 900, 300, min_events=8))

    assert len(actual) < len(
        list(_reference_host_pair_windows(records, 900, 300, 1))
    )
    assert [
        (key.start_ts, key.src_ip, key.dst_ip, key.dst_port, key.proto)
        for key, _ in actual
    ] == [key for key, _ in expected]
    assert [[record.uid for record in bucket] for _, bucket in actual] == [
        [record.uid for record in bucket] for _, bucket in expected
    ]

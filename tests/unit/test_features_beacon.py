from __future__ import annotations

import random

import pytest

from ndr.features.baseline import BaselineProfile
from ndr.features.beacon import (
    autocorr_lag1,
    build_beacon_snapshots,
    compute_beacon_features,
)
from ndr.features.heuristics import beacon_contributions, raw_score
from ndr.zeek import ConnRecord


def _records() -> list[ConnRecord]:
    return [
        ConnRecord(
            ts=index * 30.0,
            uid=f"C{index}",
            orig_h="10.0.0.1",
            orig_p=50000 + index,
            resp_h="10.0.0.2",
            resp_p=443,
            proto="tcp",
            service="ssl",
            duration=0.2,
            orig_bytes=1200,
            resp_bytes=800,
            orig_pkts=2,
            resp_pkts=2,
            conn_state="SF",
        )
        for index in range(20)
    ]


def _baseline() -> BaselineProfile:
    return BaselineProfile(
        feature_set_version="v0.2.0",
        port_counts={443: 100},
        total_conns=100,
        num_ports=1,
        host_pairs={"10.0.0.1|10.0.0.2"},
        dst_host_counts={"10.0.0.2": 100},
    )


def _conn(ts: float, uid: str, size: int, resp_bytes: int = 0) -> ConnRecord:
    return ConnRecord(
        ts=ts,
        uid=uid,
        orig_h="10.0.0.1",
        orig_p=50000,
        resp_h="10.0.0.2",
        resp_p=443,
        proto="tcp",
        service="ssl",
        duration=0.2,
        orig_bytes=size,
        resp_bytes=resp_bytes,
        orig_pkts=2,
        resp_pkts=1,
        conn_state="SF",
    )


def records_every(step: float, n: int, size: int = 512) -> list[ConnRecord]:
    """``n`` connections exactly ``step`` seconds apart, all ``size`` bytes."""
    return [_conn(index * step, f"E{index}", size) for index in range(n)]


def records_jitter(
    step: float, jitter: float, n: int, seed: int
) -> list[ConnRecord]:
    """``n`` connections every ``step`` seconds ± ``jitter`` × ``step``."""
    rng = random.Random(seed)
    return [
        _conn((index + rng.uniform(-jitter, jitter)) * step, f"J{index}", 512)
        for index in range(n)
    ]


@pytest.fixture()
def baseline() -> BaselineProfile:
    return _baseline()


def test_golden_beacon_window_features() -> None:
    features = compute_beacon_features(
        _records(), _baseline(), 0.0, window_sec=600
    )
    assert features["conn_count"] == pytest.approx(20)
    assert features["conn_rate"] == pytest.approx(20 / 600)
    assert features["interval_mean"] == pytest.approx(30)
    assert features["interval_std"] == pytest.approx(0)
    assert features["interval_cv"] == pytest.approx(0)
    assert features["interval_median"] == pytest.approx(30)
    assert features["interval_mad"] == pytest.approx(0)
    assert features["interval_min"] == pytest.approx(30)
    assert features["interval_max"] == pytest.approx(30)
    assert features["autocorr_lag1"] == pytest.approx(0)
    assert features["same_size_ratio"] == pytest.approx(1)
    assert features["bytes_out_mean"] == pytest.approx(1200)
    assert features["bytes_in_mean"] == pytest.approx(800)
    assert features["bytes_cv"] == pytest.approx(0)
    assert features["duration_mean"] == pytest.approx(0.2)
    assert features["duration_cv"] == pytest.approx(0)
    assert features["failed_ratio"] == pytest.approx(0)
    assert features["dst_rarity"] == pytest.approx(0)
    assert features["host_pair_novelty_ratio"] == pytest.approx(0)
    assert features["fft_peak_ratio"] > 0.25
    assert features["fft_entropy"] < 0.9
    assert 0.3 < features["periodicity_score"] <= 1.0
    assert features["periodic_service"] == pytest.approx(0)
    assert features["dst_source_fanout"] == pytest.approx(1)


def test_beacon_features_default_to_fifteen_minute_windows() -> None:
    features = compute_beacon_features(_records(), _baseline(), 0.0)
    assert features["conn_rate"] == pytest.approx(20 / 900)


def test_autocorr_lag1_edges() -> None:
    assert autocorr_lag1([1, 2, 1, 2]) == pytest.approx(-0.75)
    assert autocorr_lag1([5, 5, 5]) == 0.0
    assert autocorr_lag1([1]) == 0.0


def test_build_beacon_snapshots_entity_and_min_events() -> None:
    baseline = _baseline()
    assert build_beacon_snapshots(_records()[:5], baseline) == []
    snapshots = build_beacon_snapshots(_records(), baseline)
    assert len(snapshots) == 4
    assert {snapshot.window.type for snapshot in snapshots} == {"sliding"}
    entity = snapshots[0].entity
    assert entity.type == "host_pair"
    assert entity.src_ip == "10.0.0.1"
    assert entity.dst_ip == "10.0.0.2"
    assert entity.dst_port == 443
    assert entity.proto == "tcp"
    assert snapshots[0].feature_set_version == "v0.7.0"
    assert snapshots[0].window.size_sec == 900


def test_snapshot_ids_distinguish_proto_for_same_host_pair_port() -> None:
    records = [
        ConnRecord(
            ts=0.0,
            uid=uid,
            orig_h="10.0.0.1",
            orig_p=50000,
            resp_h="10.0.0.2",
            resp_p=443,
            proto=proto,
            service=None,
            duration=0.2,
            orig_bytes=100,
            resp_bytes=50,
            orig_pkts=2,
            resp_pkts=2,
            conn_state="SF",
        )
        for uid, proto in (("C0", "tcp"), ("C1", "udp"))
    ]
    snapshots = build_beacon_snapshots(records, _baseline(), min_events=1)
    ids = [snapshot.snapshot_id for snapshot in snapshots]
    assert {snapshot.entity.proto for snapshot in snapshots} == {"tcp", "udp"}
    assert len(ids) == len(set(ids))


def test_snapshot_context_records_level() -> None:
    snapshots = build_beacon_snapshots(
        _records(),
        _baseline(),
        window_sec=3600,
        hop_sec=300,
        level="confirmed",
    )
    assert {snapshot.context["level"] for snapshot in snapshots} == {
        "confirmed"
    }
    assert {snapshot.window.size_sec for snapshot in snapshots} == {3600}


def test_perfect_beacon_scores_one(baseline: BaselineProfile) -> None:
    f = compute_beacon_features(
        records_every(60.0, n=60, size=512), baseline, start_ts=0.0, window_sec=3600
    )
    assert f["ts_skew"] == pytest.approx(1.0) and f["ts_madm"] == pytest.approx(1.0)
    assert f["ts_conn"] == pytest.approx(1.0) and f["ds_madm"] == pytest.approx(1.0)
    assert f["ds_smallness"] == pytest.approx(1.0 - 512 / 65535)
    assert raw_score(beacon_contributions(f)) == pytest.approx(
        0.7 + 0.3 * (1.0 + 1.0 + (1.0 - 512 / 65535)) / 3.0
    )


def test_jittered_beacon_below_perfect(baseline: BaselineProfile) -> None:
    f = compute_beacon_features(
        records_jitter(60.0, 0.5, n=60, seed=1), baseline, 0.0, window_sec=3600
    )
    assert 0.3 < raw_score(beacon_contributions(f)) < 1.0


def test_ds_uses_both_directions_and_smallness(
    baseline: BaselineProfile,
) -> None:
    records = [
        _conn(
            index * 60.0,
            f"R{index}",
            100,
            resp_bytes=2000 if index % 2 else 800,
        )
        for index in range(10)
    ]
    features = compute_beacon_features(records, baseline, 0.0, window_sec=900)
    sizes = sorted(100 + (2000 if index % 2 else 800) for index in range(10))
    center = (sizes[4] + sizes[5]) / 2.0
    mad = sorted(abs(size - center) for size in sizes)
    expected_mad = (mad[4] + mad[5]) / 2.0
    assert features["ds_madm"] == pytest.approx(
        1.0 - min(1.0, expected_mad / 32.0)
    )
    assert features["ds_smallness"] == pytest.approx(
        1.0 - min(1.0, center / 65535.0)
    )
    expected_share = sum(
        100 / (100 + (2000 if index % 2 else 800)) for index in range(10)
    ) / 10.0
    assert features["orig_share"] == pytest.approx(expected_share)


def test_acf_peak_survives_jitter(baseline: BaselineProfile) -> None:
    features = compute_beacon_features(
        records_jitter(60.0, 0.1, n=50, seed=3),
        baseline,
        0.0,
        window_sec=3600,
    )
    assert features["n_periods"] >= 40
    assert features["acf_peak"] >= 0.35
    assert features["acf_multi"] >= 1


def test_ts_conn_requires_window_coverage(baseline: BaselineProfile) -> None:
    records = [_conn(index * 10.0, f"B{index}", 100) for index in range(8)]
    features = compute_beacon_features(records, baseline, 0.0, window_sec=900)
    expected_coverage = 70.0 / (900.0 - 10.0)
    assert features["coverage"] == pytest.approx(expected_coverage)
    assert features["ts_conn"] == pytest.approx(expected_coverage)


def test_periodic_service_and_destination_fanout_features() -> None:
    baseline = BaselineProfile(
        feature_set_version="v0.5.0",
        port_counts={123: 100},
        total_conns=100,
        num_ports=1,
        host_pairs={
            "10.0.0.1|10.0.0.2",
            "10.0.0.3|10.0.0.2",
            "10.0.0.4|10.0.0.2",
            "10.0.0.1|10.0.0.9",
        },
        dst_host_counts={"10.0.0.2": 300, "10.0.0.9": 1},
    )
    ntp = [
        ConnRecord(
            ts=index * 60.0,
            uid=f"N{index}",
            orig_h="10.0.0.1",
            orig_p=123,
            resp_h="10.0.0.2",
            resp_p=123,
            proto="udp",
            service="ntp",
            duration=0.01,
            orig_bytes=48,
            resp_bytes=48,
            orig_pkts=1,
            resp_pkts=1,
            conn_state="SF",
        )
        for index in range(8)
    ]
    features = compute_beacon_features(ntp, baseline, 0.0, window_sec=900)
    assert features["periodic_service"] == pytest.approx(1.0)
    # Three benign sources contact 10.0.0.2, one contacts 10.0.0.9.
    assert features["dst_source_fanout"] == pytest.approx(3)

    c2 = [
        ConnRecord(
            ts=index * 60.0,
            uid=f"C{index}",
            orig_h="10.0.0.1",
            orig_p=50000,
            resp_h="10.0.0.9",
            resp_p=8443,
            proto="tcp",
            service=None,
            duration=0.1,
            orig_bytes=100,
            resp_bytes=100,
            orig_pkts=1,
            resp_pkts=1,
            conn_state="SF",
        )
        for index in range(8)
    ]
    c2_features = compute_beacon_features(c2, baseline, 0.0, window_sec=900)
    assert c2_features["periodic_service"] == pytest.approx(0.0)
    assert c2_features["dst_source_fanout"] == pytest.approx(1)

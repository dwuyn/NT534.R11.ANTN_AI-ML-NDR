from __future__ import annotations

import math

import pytest

from ndr.contracts import FeatureSnapshot
from ndr.features.baseline import BaselineProfile
from ndr.features.conn import (
    build_snapshots,
    compute_conn_features,
    interval_cv,
    port_entropy,
)
from ndr.zeek import ConnRecord


def _records() -> list[ConnRecord]:
    records: list[ConnRecord] = []
    for index in range(20):
        port = 80 if index < 10 else 443
        service = "http" if port == 80 else "https"
        records.append(
            ConnRecord(
                ts=index * 0.5,
                uid=f"C{index}",
                orig_h="10.0.0.1",
                orig_p=50000 + index,
                resp_h="10.0.0.2",
                resp_p=port,
                proto="tcp",
                service=service,
                duration=1.0,
                orig_bytes=100,
                resp_bytes=200,
                orig_pkts=2,
                resp_pkts=2,
                conn_state="SF",
            )
        )
    return records


def _baseline() -> BaselineProfile:
    return BaselineProfile(
        feature_set_version="v0.3.0",
        port_counts={80: 10, 443: 10},
        total_conns=20,
        num_ports=2,
        host_pairs={"10.0.0.1|10.0.0.2"},
    )


def test_golden_window_features() -> None:
    features = compute_conn_features(_records(), _baseline())
    assert features["dst_host_diversity"] == pytest.approx(0)
    assert features["dst_port_diversity"] == pytest.approx(1 / math.log2(20))
    assert features["failed_ratio"] == pytest.approx(0)
    assert features["syn_only_ratio"] == pytest.approx(0)
    assert features["bytes_out_per_conn"] == pytest.approx(100)
    assert features["bytes_in_per_conn"] == pytest.approx(200)
    assert features["bytes_ratio"] == pytest.approx(2000 / 4001)
    assert features["bytes_per_pkt"] == pytest.approx(75)
    assert features["duration_cv"] == pytest.approx(0)
    assert features["service_null_ratio"] == pytest.approx(0)
    assert features["scan_interval_cv"] == pytest.approx(0)


def test_sparse_window_is_not_a_ratio_outlier() -> None:
    single = compute_conn_features(_records()[:1], _baseline())
    assert single["dst_host_diversity"] == 0.0
    assert single["dst_port_diversity"] == 0.0
    repeated = compute_conn_features(_records()[:10], _baseline())
    assert repeated["dst_host_diversity"] == 0.0


def test_feature_names_are_scale_free() -> None:
    from ndr.features.conn import FEATURE_NAMES

    # No absolute volume/rate feature may appear in a public-trained model.
    forbidden = {
        "conn_count",
        "unique_dst_hosts",
        "unique_dst_ports",
        "bytes_out",
        "bytes_in",
        "duration_mean",
        "duration_std",
        "scan_rate",
        "dst_port_rarity",
        "host_pair_novelty_ratio",
        "port_entropy",
    }
    assert not forbidden & set(FEATURE_NAMES)


def test_port_entropy_edges() -> None:
    assert port_entropy([80]) == 0.0
    assert port_entropy([80, 80, 443, 443]) == pytest.approx(1.0)


def test_interval_cv_edges() -> None:
    assert interval_cv([0.0, 1.0, 2.0]) == pytest.approx(0.0)
    assert interval_cv([0.0, 0.0]) == pytest.approx(0.0)


def test_missing_durations_are_zero() -> None:
    records = [
        ConnRecord(
            ts=float(index),
            uid=f"C{index}",
            orig_h="10.0.0.1",
            orig_p=50000 + index,
            resp_h="10.0.0.2",
            resp_p=80,
            proto="tcp",
            service="http",
            duration=None,
            orig_bytes=10,
            resp_bytes=20,
            orig_pkts=1,
            resp_pkts=1,
            conn_state="SF",
        )
        for index in range(20)
    ]
    features = compute_conn_features(records, _baseline())
    assert features["duration_cv"] == 0.0


def test_rst_after_data_is_not_a_failure() -> None:
    records = [
        ConnRecord(
            ts=float(index),
            uid=f"R{index}",
            orig_h="10.0.0.1",
            orig_p=50000 + index,
            resp_h="10.0.0.2",
            resp_p=443,
            proto="tcp",
            service="ssl",
            duration=2.0,
            orig_bytes=500,
            resp_bytes=900,
            orig_pkts=3,
            resp_pkts=4,
            conn_state="RSTO",
        )
        for index in range(20)
    ]
    features = compute_conn_features(records, _baseline())
    assert features["failed_ratio"] == 0.0


def test_build_snapshots_min_events_and_sliding_windows() -> None:
    baseline = _baseline()
    assert build_snapshots(_records()[:19], baseline, min_events=20) == []
    snapshots = build_snapshots(_records(), baseline)
    assert len(snapshots) == 5
    assert {snapshot.window.type for snapshot in snapshots} == {"sliding"}
    assert len({snapshot.snapshot_id for snapshot in snapshots}) == 5
    for snapshot in snapshots:
        assert isinstance(snapshot, FeatureSnapshot)
        assert snapshot.feature_set_version == "v0.3.0"
        assert snapshot.entity.src_ip == "10.0.0.1"
        assert snapshot.window.size_sec == 300
        assert snapshot.context["conn_count"] == 20

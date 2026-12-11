from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

import pytest

from ndr.contracts import Entity, FeatureSnapshot, Window
from ndr.features.baseline import (
    BaselineProfile,
    build_raw_profile,
    finalize_profile,
    load_profile,
    save_profile,
)
from ndr.zeek import ConnRecord


def _snapshot(values: dict[str, float]) -> FeatureSnapshot:
    moment = datetime(2026, 1, 1, tzinfo=timezone.utc)
    return FeatureSnapshot(
        snapshot_id="fs-test",
        feature_set_version="v0.1.0",
        window=Window(start=moment, end=moment, size_sec=300),
        entity=Entity(src_ip="10.0.0.1"),
        features=values,
    )


def test_port_freq_laplace() -> None:
    profile = BaselineProfile(
        feature_set_version="v0.1.0",
        port_counts={80: 10, 443: 10},
        total_conns=20,
        num_ports=2,
        host_pairs=set(),
    )
    assert profile.port_freq(80) == pytest.approx(0.5)
    assert profile.port_freq(8080) == pytest.approx(1 / 22)


def test_finalize_profile_mean_std_and_zero_std() -> None:
    profile = BaselineProfile(
        feature_set_version="v0.1.0",
        port_counts={},
        total_conns=0,
        num_ports=0,
        host_pairs=set(),
    )
    profile = finalize_profile(
        profile,
        [_snapshot({"a": 1.0, "b": 2.0}), _snapshot({"a": 3.0, "b": 2.0})],
    )
    assert profile.feature_mean["a"] == pytest.approx(2.0)
    assert profile.feature_std["a"] == pytest.approx(1.0)
    assert profile.feature_mean["b"] == pytest.approx(2.0)
    assert profile.feature_std["b"] == pytest.approx(1.0)


def test_profile_json_roundtrip(tmp_path: Path) -> None:
    profile = BaselineProfile(
        feature_set_version="v0.1.0",
        port_counts={80: 3, 443: 7},
        total_conns=10,
        num_ports=2,
        host_pairs={"10.0.0.1|10.0.0.2"},
        dst_host_counts={"10.0.0.2": 7},
        feature_mean={"a": 1.0},
        feature_std={"a": 0.5},
        first_contact_failures=3,
        first_contact_observations=10,
    )
    path = tmp_path / "baseline.json"
    save_profile(profile, path)
    loaded = load_profile(path)
    assert loaded.port_counts == {80: 3, 443: 7}
    assert loaded.host_pairs == {"10.0.0.1|10.0.0.2"}
    assert loaded.dst_host_counts == {"10.0.0.2": 7}
    assert loaded.feature_mean == {"a": 1.0}
    assert loaded.feature_std == {"a": 0.5}
    assert loaded.first_contact_failures == 3
    assert loaded.first_contact_observations == 10


def test_dst_host_freq_laplace() -> None:
    profile = BaselineProfile(
        feature_set_version="v0.2.0",
        port_counts={},
        total_conns=10,
        num_ports=0,
        host_pairs=set(),
        dst_host_counts={"10.0.0.2": 9},
    )
    assert profile.dst_host_freq("10.0.0.2") == pytest.approx(10 / 11)
    assert profile.dst_host_freq("10.0.0.9") == pytest.approx(1 / 11)


def _conn(ts: float, dst: str, state: str) -> ConnRecord:
    return ConnRecord(
        ts=ts,
        uid=f"C{ts}",
        orig_h="10.0.0.1",
        orig_p=40000,
        resp_h=dst,
        resp_p=443,
        proto="tcp",
        service=None,
        duration=None,
        orig_bytes=0,
        resp_bytes=0,
        orig_pkts=0,
        resp_pkts=0,
        conn_state=state,
    )


def test_first_contact_success_uses_first_contact_only() -> None:
    profile = build_raw_profile(
        [
            _conn(0.0, "10.0.0.2", "S0"),
            _conn(1.0, "10.0.0.2", "SF"),
            _conn(2.0, "10.0.0.3", "SF"),
        ]
    )
    assert profile.first_contact_observations == 2
    assert profile.first_contact_failures == 1
    assert profile.first_contact_success() == pytest.approx(0.5)


def test_first_contact_success_defaults_when_unknown() -> None:
    profile = BaselineProfile(
        feature_set_version="v0.3.0",
        port_counts={},
        total_conns=0,
        num_ports=0,
        host_pairs=set(),
    )
    assert profile.first_contact_success() == pytest.approx(0.8)


def test_dst_source_fanout_counts_distinct_baseline_sources() -> None:
    profile = BaselineProfile(
        feature_set_version="v0.5.0",
        port_counts={},
        total_conns=4,
        num_ports=0,
        host_pairs={
            "10.0.0.1|10.0.0.2",
            "10.0.0.3|10.0.0.2",
            "10.0.0.3|10.0.0.2",
            "10.0.0.3|10.0.0.9",
        },
    )
    assert profile.dst_source_fanout("10.0.0.2") == 2
    assert profile.dst_source_fanout("10.0.0.9") == 1
    assert profile.dst_source_fanout("198.51.100.7") == 0


def test_combine_baselines_keeps_destination_fanout_truthful() -> None:
    from ndr.audit import combine_baselines
    from ndr.features.baseline import build_raw_profile
    from ndr.zeek import ConnRecord

    def conn(src: str, dst: str) -> ConnRecord:
        return ConnRecord(
            ts=0.0,
            uid=f"{src}-{dst}",
            orig_h=src,
            orig_p=50000,
            resp_h=dst,
            resp_p=443,
            proto="tcp",
            service=None,
            duration=0.1,
            orig_bytes=1,
            resp_bytes=1,
            orig_pkts=1,
            resp_pkts=1,
            conn_state="SF",
        )

    first = build_raw_profile([conn("10.0.0.1", "10.0.0.2")])
    second = build_raw_profile([conn("10.0.0.3", "10.0.0.2")])
    assert first.dst_source_fanout("10.0.0.2") == 1
    merged = combine_baselines([first, second], lambda: build_raw_profile([]))
    # The cached index of the first profile must not leak into the merge.
    assert merged.dst_source_fanout("10.0.0.2") == 2

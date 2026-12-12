from __future__ import annotations

import time

import numpy as np
import pytest

from ndr.features.baseline import BaselineProfile
from ndr.features.beacon import (
    BEACON_FEATURE_NAMES,
    build_beacon_snapshots,
)
from ndr.features.calibration import BenignCalibrator, score_rows
from ndr.features.dns import (
    DNS_FEATURE_NAMES,
    build_dns_snapshots,
)
from ndr.features.dns_baseline import DnsBaselineProfile
from ndr.features.heuristics import beacon_guard, dns_guard
from ndr.features.long_window import (
    DEFAULT_CONN_HORIZONS,
    LONG_WINDOW_CONN_FEATURES,
    LONG_WINDOW_DNS_ENTITY_FEATURES,
    LONG_WINDOW_DNS_FEATURES,
    LONG_WINDOW_PAIR_FEATURES,
    LongWindowDnsIndex,
    LongWindowIndex,
    LongWindowPairIndex,
    long_window_dns_features,
    long_window_features,
)
from ndr.features.scan import SCAN_FEATURE_NAMES, build_scan_snapshots
from ndr.zeek import ConnRecord, DnsRecord


def _conn(
    ts: float,
    uid: str,
    *,
    src="10.77.0.11",
    dst="10.88.0.20",
    port=443,
    failed=False,
) -> ConnRecord:
    return ConnRecord(
        ts=ts,
        uid=uid,
        orig_h=src,
        orig_p=40000,
        resp_h=dst,
        resp_p=port,
        proto="tcp",
        service=None,
        duration=0.1,
        orig_bytes=0 if failed else 100,
        resp_bytes=0 if failed else 200,
        orig_pkts=3,
        resp_pkts=4,
        conn_state="S0" if failed else "SF",
        history=None,
    )


def _conns(
    interval: float,
    count: int,
    *,
    src="10.77.0.11",
    dst="10.88.0.20",
    port=443,
):
    return [
        _conn(1000.0 + index * interval, f"C{index}", src=src, dst=dst, port=port)
        for index in range(count)
    ]


JITTER = (1.0, 0.55, 1.45, 0.7, 1.3, 0.6, 1.4, 0.75, 1.25, 0.55, 1.45, 1.0)


def _jittered_beacon(period: float, count: int, *, seed_ts=1000.0):
    records: list[ConnRecord] = []
    ts = seed_ts
    for index in range(count):
        records.append(_conn(ts, f"B{index}"))
        ts += period * JITTER[index % len(JITTER)]
    return records


def _irregular_pair(dst: str, port: int, intervals, *, src="10.77.0.12"):
    records = [_conn(1000.0, "I0", src=src, dst=dst, port=port)]
    ts = 1000.0
    for index, interval in enumerate(intervals, start=1):
        ts += interval
        records.append(_conn(ts, f"I{index}", src=src, dst=dst, port=port))
    return records


def _dns(ts: float, uid: str, *, src="10.77.0.11", query="abcdefghij.example.com"):
    return DnsRecord(
        ts=ts,
        uid=uid,
        orig_h=src,
        orig_p=53000,
        resp_h="10.77.0.30",
        resp_p=53,
        proto="udp",
        query=query,
        qtype_name="A",
        rcode_name="NOERROR",
    )


def _baseline() -> BaselineProfile:
    return BaselineProfile(
        feature_set_version="v0.7.0",
        port_counts={443: 100},
        total_conns=100,
        num_ports=1,
        host_pairs={"10.77.0.11|10.88.0.20"},
        dst_host_counts={"10.88.0.20": 100},
    )


def _dns_baseline() -> DnsBaselineProfile:
    return DnsBaselineProfile(
        feature_set_version="v0.6.0",
        parent_counts={"example.com": 10},
        subdomain_counts={"abcdefghij": 10},
        total_queries=10,
    )


def test_slow_beacon_shows_low_cv_on_six_hour_horizon():
    fast = long_window_features(_conns(10, 60), end_ts=2000.0)
    slow = long_window_features(_conns(600, 30), end_ts=20000.0)
    assert slow["lw21600_first_contact_cv"] < 0.05
    assert fast["lw3600_conns"] == 60


def test_new_destinations_counted_once_per_destination():
    records = _conns(5, 4) + _conns(5, 2, dst="10.77.0.10", port=22)
    features = long_window_features(records, end_ts=1100.0)
    assert features["lw1800_new_dsts"] == 2


def test_dns_excludes_resolver_and_measures_labels():
    records = [
        DnsRecord(
            ts=1000.0,
            uid="D1",
            orig_h="10.77.0.11",
            orig_p=53000,
            resp_h="10.77.0.30",
            resp_p=53,
            proto="udp",
            query="YWFhYWFhYWFhYWFhYWFhYWFhYWFhYQ.exfil.lab",
            qtype_name="A",
            rcode_name="NOERROR",
        ),
        DnsRecord(
            ts=1010.0,
            uid="D2",
            orig_h="10.77.0.30",
            orig_p=53001,
            resp_h="10.88.0.20",
            resp_p=53,
            proto="udp",
            query="a.exfil.lab",
            qtype_name="A",
            rcode_name="NOERROR",
        ),
    ]
    features = long_window_dns_features(records, end_ts=1100.0, exclude_hosts={"10.77.0.30"})
    assert features["lw3600_unique_names"] == 1
    assert features["lw3600_label_len_mean"] > 20
    assert features["lw3600_entropy_mean"] > 0.0


def test_partial_history_is_not_padded_and_coverage_reports_the_gap():
    records = _conns(60, 61)
    features = long_window_features(records, end_ts=4600.0)
    # All 61 connections fall in the 6 h window, but only one hour of history
    # exists; nothing is invented for the missing five hours.
    assert features["lw21600_conns"] == 61
    assert features["lw_coverage_sec"] == pytest.approx(3600.0)


def test_coverage_is_capped_at_the_six_hour_horizon():
    records = _conns(60, 380)
    features = long_window_features(records, end_ts=1000.0 + 61 * 365)
    assert features["lw_coverage_sec"] == pytest.approx(21600.0)


def test_coverage_is_measured_from_the_builder_data_start():
    records = _conns(60, 100, src="10.77.0.99") + [
        _conn(5000.0 + index * 60.0, f"Late{index}", src="10.77.0.11")
        for index in range(40)
    ]
    index = LongWindowIndex(records)
    features = index.features("10.77.0.11", end_ts=9000.0)
    # The host's own first record is at 5000 s, but the capture started at
    # 1000 s; coverage reports the capture history, not the host's.
    assert features["lw_coverage_sec"] == pytest.approx(8000.0)


def test_empty_entity_returns_the_full_zero_vector():
    features = LongWindowIndex([]).features("10.0.0.1", end_ts=100.0)
    assert tuple(features) == LONG_WINDOW_CONN_FEATURES
    assert all(value == 0.0 for value in features.values())
    dns = LongWindowDnsIndex([]).features("10.0.0.1", end_ts=100.0)
    assert tuple(dns) == LONG_WINDOW_DNS_FEATURES
    assert all(value == 0.0 for value in dns.values())


def test_fail_ratio_port_classes_and_active_seconds():
    records = [
        _conn(1000.0 + index, f"F{index}", port=port, failed=failed)
        for index, (port, failed) in enumerate(
            ((22, False), (443, False), (445, False), (8080, True))
        )
    ]
    features = long_window_features(records, end_ts=1100.0)
    assert features["lw1800_fail_ratio"] == pytest.approx(0.25)
    assert features["lw1800_port_classes"] == 4.0
    assert features["lw1800_active_seconds"] == 4.0


def test_dns_unique_names_counts_distinct_queries_once():
    records = [
        _dns(1000.0, "D1", query="one.example.com"),
        _dns(1010.0, "D2", query="one.example.com"),
        _dns(1020.0, "D3", query="two.example.com"),
    ]
    features = long_window_dns_features(records, end_ts=1100.0)
    assert features["lw3600_unique_names"] == 2.0
    assert features["lw3600_label_len_mean"] == pytest.approx(3.0)


def test_new_dsts_is_independent_of_loaded_history():
    records = [
        _conn(
            1000.0 + index * 60.0,
            f"H{index}",
            dst=f"10.88.0.{1 + index % 4}",
        )
        for index in range(30 * 60)
    ]
    end_ts = records[-1].ts
    full = LongWindowIndex(records).features("10.77.0.11", end_ts=end_ts)
    recent = [
        record for record in records if record.ts >= end_ts - 22200.0
    ]
    cut = LongWindowIndex(recent).features("10.77.0.11", end_ts=end_ts)
    for horizon in DEFAULT_CONN_HORIZONS:
        assert full[f"lw{horizon}_new_dsts"] == cut[f"lw{horizon}_new_dsts"]
    assert full["lw3600_new_dsts"] == 4.0


def test_scan_snapshots_carry_the_long_window_block():
    records = [
        _conn(900.0 + index * 10.0, f"S{index}", dst="10.88.0.20", port=443)
        for index in range(40)
    ]
    snapshots = build_scan_snapshots(records, _baseline(), min_events=10)
    assert snapshots
    assert tuple(snapshots[0].features) == SCAN_FEATURE_NAMES
    assert snapshots[-1].features["lw3600_conns"] > 0.0
    assert snapshots[-1].features["lw_coverage_sec"] >= 0.0


def test_dns_snapshots_drop_resolver_sources_entirely():
    client = [_dns(1000.0 + index * 10.0, f"C{index}") for index in range(20)]
    resolver = [
        _dns(1000.0 + index * 10.0, f"R{index}", src="10.77.0.30")
        for index in range(20)
    ]
    snapshots = build_dns_snapshots(
        client + resolver,
        _dns_baseline(),
        min_events=5,
        resolvers={"10.77.0.30"},
    )
    assert snapshots
    assert all(snapshot.entity.src_ip != "10.77.0.30" for snapshot in snapshots)
    assert {snapshot.entity.src_ip for snapshot in snapshots} == {"10.77.0.11"}
    assert tuple(snapshots[0].features) == (
        DNS_FEATURE_NAMES
    )


@pytest.mark.parametrize("period", (600.0, 900.0))
def test_slow_jittered_beacon_emits_confirmed_windows(period: float):
    records = _jittered_beacon(period, 12)
    snapshots = build_beacon_snapshots(
        records, _baseline(), min_events=8, window_sec=3600, hop_sec=300
    )
    assert snapshots
    assert {snapshot.window.size_sec for snapshot in snapshots} == {3600}
    features = snapshots[-1].features
    assert features["lwp_count"] >= 8
    assert features["lwp_insufficient"] == 0.0
    assert features["lwp_interval_cv"] < 0.4


def test_pair_aggregates_separate_beacon_from_benign_browsing():
    beacon = _jittered_beacon(600.0, 12)
    benign_a = _irregular_pair(
        "10.88.0.31", 443, [1.0, 5000.0, 1.0, 5000.0, 1.0, 5000.0, 1.0]
    )
    benign_b = _irregular_pair(
        "10.88.0.32", 80, [2.0, 4800.0, 3.0, 5200.0, 1.0, 4600.0, 2.0]
    )
    snapshots = build_beacon_snapshots(
        beacon + benign_a + benign_b,
        _baseline(),
        min_events=8,
        window_sec=3600,
        hop_sec=300,
    )

    def last_pair(dst: str, port: int) -> dict[str, float]:
        candidates = [
            snapshot
            for snapshot in snapshots
            if snapshot.entity.dst_ip == dst
            and snapshot.entity.dst_port == port
        ]
        assert candidates
        return max(candidates, key=lambda item: item.window.end).features

    beacon_features = last_pair("10.88.0.20", 443)
    assert beacon_features["lwp_insufficient"] == 0.0
    assert beacon_features["lwp_interval_cv"] < 0.4
    assert beacon_features["lwp_interval_median"] == pytest.approx(600.0, rel=0.5)
    for dst, port in (("10.88.0.31", 443), ("10.88.0.32", 80)):
        features = last_pair(dst, port)
        assert (
            features["lwp_insufficient"] == 1.0
            or features["lwp_interval_cv"] > 1.0
        )


def test_benign_host_without_a_repeated_pair_has_no_snapshots():
    records = [
        _conn(1000.0 + index * 5.0, f"N{index}", dst=f"10.88.0.{index + 1}")
        for index in range(40)
    ]
    assert build_beacon_snapshots(records, _baseline(), min_events=8) == []


def test_slow_dns_exfil_emits_windows_through_the_entity_gate():
    records = [
        _dns(1000.0 + index * 60.0, f"E{index}", query=f"x{index}.exfil.lab")
        for index in range(24)
    ]
    snapshots = build_dns_snapshots(records, _dns_baseline(), min_events=10)
    assert snapshots
    assert {snapshot.window.size_sec for snapshot in snapshots} == {300}
    features = snapshots[-1].features
    assert features["lwd_count"] == 24.0
    assert features["lwd_insufficient"] == 0.0
    assert features["lwd_unique_names"] == 24.0
    assert features["lwd_interval_cv"] == pytest.approx(0.0)


def test_index_answers_two_thousand_snapshots_over_fifty_thousand_records():
    count = 50_000
    interval = 21600.0 / count
    records = [
        ConnRecord(
            ts=1000.0 + index * interval,
            uid=f"P{index}",
            orig_h="10.77.0.11",
            orig_p=40000 + index % 1000,
            resp_h=f"10.88.0.{1 + index % 200}",
            resp_p=(443, 80, 22, 53)[index % 4],
            proto="tcp",
            service=None,
            duration=0.1,
            orig_bytes=100,
            resp_bytes=200,
            orig_pkts=3,
            resp_pkts=4,
            conn_state="SF",
            history="ShADadFf",
        )
        for index in range(count)
    ]
    started = time.perf_counter()
    index_view = LongWindowIndex(records)
    for step in range(2000):
        end_ts = 1000.0 + 21600.0 * step / 2000
        features = index_view.features("10.77.0.11", end_ts=end_ts)
        assert features["lw21600_conns"] >= 0.0
    elapsed = time.perf_counter() - started
    assert elapsed < 5.0, f"{elapsed:.2f}s for 2000 snapshots"
    assert len(DEFAULT_CONN_HORIZONS) == 3


def test_d5_and_d7_snapshots_carry_declared_feature_keys_in_order():
    beacon_snapshots = build_beacon_snapshots(
        _jittered_beacon(600.0, 12),
        _baseline(),
        min_events=8,
        window_sec=3600,
        hop_sec=300,
    )
    assert beacon_snapshots
    assert tuple(beacon_snapshots[0].features) == BEACON_FEATURE_NAMES
    assert LONG_WINDOW_PAIR_FEATURES == tuple(
        name for name in BEACON_FEATURE_NAMES if name.startswith("lwp_")
    )

    dns_snapshots = build_dns_snapshots(
        [
            _dns(1000.0 + index * 60.0, f"E{index}", query=f"x{index}.exfil.lab")
            for index in range(24)
        ],
        _dns_baseline(),
        min_events=10,
    )
    assert dns_snapshots
    assert tuple(dns_snapshots[0].features) == DNS_FEATURE_NAMES
    assert LONG_WINDOW_DNS_ENTITY_FEATURES == tuple(
        name for name in DNS_FEATURE_NAMES if name.startswith("lwd_")
    )


def test_gate_only_windows_pass_guards_and_can_alert():
    beacon_snapshots = build_beacon_snapshots(
        _jittered_beacon(600.0, 12),
        _baseline(),
        min_events=8,
        window_sec=3600,
        hop_sec=300,
    )
    gate_only = [
        snapshot
        for snapshot in beacon_snapshots
        if snapshot.features["conn_count"] < 8
        and snapshot.features["lwp_count"] >= 8
    ]
    assert gate_only
    beacon_features = gate_only[-1].features
    assert beacon_guard(beacon_features)

    dns_snapshots = build_dns_snapshots(
        [
            _dns(1000.0 + index * 60.0, f"E{index}", query=f"x{index}.exfil.lab")
            for index in range(24)
        ],
        _dns_baseline(),
        min_events=10,
    )
    dns_gate_only = [
        snapshot
        for snapshot in dns_snapshots
        if snapshot.features["unique_subdomains"] < 10
        and snapshot.features["lwd_unique_names"] >= 10
    ]
    assert dns_gate_only
    dns_features = dns_gate_only[-1].features
    assert dns_guard(dns_features)

    calibrator = BenignCalibrator.fit([0.0], days=1.0, name="fixture")
    p_value = calibrator.p_values(np.asarray([1.0]), ["fixture"])
    for guard, features in (
        (beacon_guard, beacon_features),
        (dns_guard, dns_features),
    ):
        rows = score_rows(
            calibrator,
            p_value,
            0.5,
            [guard(features)],
        )
        assert rows[0].is_alert


def test_bursty_pair_gets_high_interval_mad_ratio():
    gaps = [10.0, 5000.0, 60.0, 9000.0, 30.0, 3000.0]
    records: list[ConnRecord] = []
    ts = 1000.0
    uid = 0
    for gap in gaps:
        for offset in range(5):
            records.append(_conn(ts + offset * 0.1, f"Z{uid}"))
            uid += 1
        ts += gap
    snapshots = build_beacon_snapshots(
        records, _baseline(), min_events=8, window_sec=3600, hop_sec=300
    )
    assert snapshots
    features = snapshots[-1].features
    assert features["lwp_count"] == 30.0
    assert features["lwp_insufficient"] == 0.0
    assert features["lwp_interval_mad_ratio"] > 0.5


def test_busy_pair_queries_are_bounded():
    interval = 21600.0 / 4000
    records = [
        _conn(1000.0 + burst * interval + offset * 0.05, f"W{burst}-{offset}")
        for burst in range(4000)
        for offset in range(10)
    ]
    started = time.perf_counter()
    index = LongWindowPairIndex(records)
    for step in range(72):
        end_ts = 1000.0 + 21600.0 * (step + 1) / 72
        features = index.features(
            "10.77.0.11", "10.88.0.20", 443, "tcp", end_ts=end_ts
        )
        assert features["lwp_count"] >= 0.0
    elapsed = time.perf_counter() - started
    assert elapsed < 0.5, f"{elapsed:.2f}s for 72 busy-pair queries"

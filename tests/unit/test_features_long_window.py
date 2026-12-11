from __future__ import annotations

import time

import pytest

from ndr.features.baseline import BaselineProfile
from ndr.features.dns import DNS_FEATURE_NAMES, build_dns_snapshots
from ndr.features.dns_baseline import DnsBaselineProfile
from ndr.features.long_window import (
    DEFAULT_CONN_HORIZONS,
    LONG_WINDOW_CONN_FEATURES,
    LONG_WINDOW_DNS_FEATURES,
    LongWindowDnsIndex,
    LongWindowIndex,
    long_window_dns_features,
    long_window_features,
)
from ndr.features.scan import SCAN_FEATURE_NAMES, build_scan_snapshots
from ndr.zeek import ConnRecord, DnsRecord


def _conns(interval: float, count: int, *, src="10.77.0.11", dst="10.88.0.20", port=443):
    return [
        ConnRecord(
            ts=1000.0 + index * interval,
            uid=f"C{index}",
            orig_h=src,
            orig_p=40000 + index,
            resp_h=dst,
            resp_p=port,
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


def _scan_baseline() -> BaselineProfile:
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


def test_dns_excludes_resolver_and_counts_long_labels():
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
    assert features["lw3600_long_label_ratio"] == 1.0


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


def test_empty_entity_returns_the_full_zero_vector():
    features = LongWindowIndex([]).features("10.0.0.1", end_ts=100.0)
    assert tuple(features) == LONG_WINDOW_CONN_FEATURES
    assert all(value == 0.0 for value in features.values())
    dns = LongWindowDnsIndex([]).features("10.0.0.1", end_ts=100.0)
    assert tuple(dns) == LONG_WINDOW_DNS_FEATURES
    assert all(value == 0.0 for value in dns.values())


def test_fail_ratio_port_classes_and_active_seconds():
    records = [
        ConnRecord(
            ts=1000.0 + index,
            uid=f"F{index}",
            orig_h="10.77.0.11",
            orig_p=40000 + index,
            resp_h="10.88.0.20",
            resp_p=port,
            proto="tcp",
            service=None,
            duration=None,
            orig_bytes=0 if failed else 10,
            resp_bytes=0,
            orig_pkts=0,
            resp_pkts=0,
            conn_state="S0" if failed else "SF",
            history=None,
        )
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
    assert features["lw3600_long_label_ratio"] == 0.0


def test_scan_snapshots_carry_the_long_window_block():
    records = [
        ConnRecord(
            ts=900.0 + index * 10.0,
            uid=f"S{index}",
            orig_h="10.77.0.11",
            orig_p=50000 + index,
            resp_h="10.88.0.20",
            resp_p=443,
            proto="tcp",
            service="ssl",
            duration=0.1,
            orig_bytes=100,
            resp_bytes=200,
            orig_pkts=1,
            resp_pkts=1,
            conn_state="SF",
            history="ShADadFf",
        )
        for index in range(40)
    ]
    snapshots = build_scan_snapshots(records, _scan_baseline(), min_events=10)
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
    assert tuple(snapshots[0].features) == DNS_FEATURE_NAMES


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

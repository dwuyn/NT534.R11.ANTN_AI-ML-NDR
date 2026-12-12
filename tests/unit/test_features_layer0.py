"""Layer-0 features from Zeek notices and Suricata alerts."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

import ndr.features.layer0 as layer0_module
from ndr.features.beacon import BEACON_FEATURE_NAMES, build_beacon_snapshots
from ndr.features.baseline import BaselineProfile
from ndr.features.brute import (
    BRUTE_FEATURE_NAMES,
    AuthRecord,
    BruteBaselineProfile,
    build_brute_snapshots,
)
from ndr.features.dns import DNS_FEATURE_NAMES, build_dns_snapshots
from ndr.features.dns_baseline import DnsBaselineProfile
from ndr.features.heuristics import (
    beacon_heuristic_score,
    brute_contributions,
    dns_contributions,
    lateral_contributions,
    raw_score,
    scan_contributions,
)
from ndr.features.lateral import (
    LATERAL_FEATURE_NAMES,
    LateralBaselineProfile,
    LateralEvent,
    build_lateral_snapshots,
)
from ndr.features.layer0 import (
    LAYER0_ALL_FEATURES,
    LAYER0_FEATURES,
    LAYER0_VERSION,
    Layer0Index,
    NoticeRecord,
    SuricataAlert,
    layer0_features,
    load_layer0,
)
from ndr.features.scan import SCAN_FEATURE_NAMES, build_scan_snapshots
from ndr.zeek import ConnRecord, DnsRecord


def _conn(
    ts: float,
    src: str = "10.77.0.11",
    dst: str = "10.88.0.20",
    port: int = 443,
) -> ConnRecord:
    return ConnRecord(
        ts=ts,
        uid=f"C{int(ts * 1000)}",
        orig_h=src,
        orig_p=40000,
        resp_h=dst,
        resp_p=port,
        proto="tcp",
        service="https",
        duration=1.0,
        orig_bytes=100,
        resp_bytes=100,
        orig_pkts=2,
        resp_pkts=2,
        conn_state="SF",
        history=None,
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


def _brute_baseline() -> BruteBaselineProfile:
    return BruteBaselineProfile(
        feature_set_version="v0.8.0",
        client_counts={"OpenSSH_9.3": 100},
        total_auth=100,
    )


def _dns_baseline() -> DnsBaselineProfile:
    return DnsBaselineProfile(
        feature_set_version="v0.6.0",
        parent_counts={"example.com": 100},
        subdomain_counts={"ab": 100},
        total_queries=100,
    )


def _lateral_baseline() -> LateralBaselineProfile:
    return LateralBaselineProfile(
        feature_set_version="v0.9.0",
        path_counts={"\\\\b\\ADMIN$": 2},
        host_pairs={"10.0.0.9|10.0.0.8"},
        total_events=4,
    )


def test_notice_counts_are_per_host_and_window():
    notices = [
        NoticeRecord(1000.0, "10.77.0.11", "NDR::Port_Scan", ""),
        NoticeRecord(1005.0, "10.77.0.11", "NDR::Port_Scan", ""),
        NoticeRecord(1006.0, "10.77.0.12", "NDR::Port_Scan", ""),
        NoticeRecord(5000.0, "10.77.0.11", "NDR::Port_Scan", ""),
        NoticeRecord(1010.0, "10.77.0.11", "Weird::Activity", ""),
    ]
    features = layer0_features(
        notices, [], src_ip="10.77.0.11", start=900.0, end=2000.0
    )
    assert features["l0_notice_port_scan"] == 2
    assert features["l0_notice_other"] == 1
    assert features["l0_notice_total"] == 3


def test_suricata_severity_and_missing_files(tmp_path):
    alerts = [
        SuricataAlert(
            1000.0,
            "10.77.0.11",
            "10.88.0.20",
            2000000,
            "Attempted Administrator Privilege Gain",
            1,
        )
    ]
    features = layer0_features(
        [], alerts, src_ip="10.77.0.11", start=900.0, end=2000.0
    )
    assert features["l0_suricata_sev_1"] == 1
    assert features["l0_suricata_cat_attempted_admin"] == 1
    assert load_layer0(tmp_path) == ([], [])


def test_layer0_feature_block_is_complete_and_ordered():
    features = layer0_features(
        [], [], src_ip="10.77.0.11", start=0.0, end=1.0
    )
    assert tuple(features) == LAYER0_FEATURES
    assert set(features) == set(LAYER0_FEATURES)
    assert all(value == 0.0 for value in features.values())
    assert LAYER0_ALL_FEATURES == LAYER0_FEATURES + ("l0_heuristic",)
    assert LAYER0_VERSION == "0.1.0"


@pytest.mark.parametrize(
    ("note", "slug"),
    [
        ("NDR::Port_Scan", "port_scan"),
        ("NDR::SSH_Bruteforce", "ssh_bruteforce"),
        ("NDR::FTP_Bruteforce", "ftp_bruteforce"),
        ("NDR::C2_Beacon", "c2_beacon"),
        ("NDR::DNS_Tunneling", "dns_tunneling"),
        ("Intel::Notice", "intel"),
        ("Weird::Activity", "other"),
    ],
)
def test_notice_names_map_by_suffix(note: str, slug: str) -> None:
    features = layer0_features(
        [NoticeRecord(1.0, "10.77.0.11", note, "")],
        [],
        src_ip="10.77.0.11",
        start=0.0,
        end=2.0,
    )
    assert features[f"l0_notice_{slug}"] == 1


@pytest.mark.parametrize(
    ("category", "slug"),
    [
        ("Attempted Administrator Privilege Gain", "attempted_admin"),
        ("Potential Corporate Privacy Violation", "policy_violation"),
        ("A Network Trojan was detected", "trojan"),
        ("Malware Command and Control Activity Detected", "malware"),
        ("Detection of a Network Scan", "other"),
    ],
)
def test_suricata_categories_map_by_keyword(category: str, slug: str) -> None:
    features = layer0_features(
        [],
        [SuricataAlert(1.0, "10.77.0.11", "10.88.0.20", 1, category, 2)],
        src_ip="10.77.0.11",
        start=0.0,
        end=2.0,
    )
    assert features[f"l0_suricata_cat_{slug}"] == 1


def test_window_bounds_are_inclusive():
    notices = [
        NoticeRecord(99.0, "10.77.0.11", "NDR::Port_Scan", ""),
        NoticeRecord(100.0, "10.77.0.11", "NDR::Port_Scan", ""),
        NoticeRecord(200.0, "10.77.0.11", "NDR::Port_Scan", ""),
        NoticeRecord(201.0, "10.77.0.11", "NDR::Port_Scan", ""),
    ]
    features = layer0_features(
        notices, [], src_ip="10.77.0.11", start=100.0, end=200.0
    )
    assert features["l0_notice_port_scan"] == 2


def test_load_layer0_parses_notice_and_eve_files(tmp_path: Path) -> None:
    notices = [
        {"ts": 1000.0, "src": "10.77.0.11", "note": "NDR::Port_Scan", "sub": "scan"},
        {"ts": 1001.0, "id.orig_h": "10.77.0.12", "note": "NDR::C2_Beacon"},
        {"ts": 1002.0, "id.orig_h": "10.77.0.13", "note": "Intel::Notice"},
        {"ts": 1003.0, "note": "NDR::DNS_Tunneling"},
    ]
    alerts = [
        {
            "ts": 1002.5,
            "event_type": "alert",
            "src_ip": "10.77.0.11",
            "dest_ip": "10.88.0.20",
            "alert": {
                "signature_id": 2000001,
                "category": "A Network Trojan was detected",
                "severity": 2,
            },
        },
        {
            "timestamp": "1970-01-01T00:16:45.500000+0000",
            "event_type": "alert",
            "src_ip": "10.77.0.11",
            "dest_ip": "10.88.0.21",
            "alert": {
                "signature_id": 2000002,
                "category": "Malware Command and Control Activity Detected",
                "severity": 3,
            },
        },
        {"event_type": "flow", "src_ip": "10.77.0.11"},
        {"event_type": "alert", "timestamp": "not-a-time", "src_ip": "10.77.0.11"},
    ]
    notice_path = tmp_path / "notice.jsonl"
    notice_path.write_text(
        "\n".join(json.dumps(item) for item in notices) + "\n", encoding="utf-8"
    )
    (tmp_path / "eve.jsonl").write_text(
        "\n".join(json.dumps(item) for item in alerts) + "\n", encoding="utf-8"
    )

    loaded_notices, loaded_alerts = load_layer0(tmp_path)

    assert loaded_notices == [
        NoticeRecord(1000.0, "10.77.0.11", "NDR::Port_Scan", "scan"),
        NoticeRecord(1001.0, "10.77.0.12", "NDR::C2_Beacon", ""),
        NoticeRecord(1002.0, "10.77.0.13", "Intel::Notice", ""),
    ]
    assert [alert.ts for alert in loaded_alerts] == [1002.5, 1005.5]
    assert [(alert.category, alert.severity) for alert in loaded_alerts] == [
        ("A Network Trojan was detected", 2),
        ("Malware Command and Control Activity Detected", 3),
    ]
    assert loaded_alerts[0].signature_id == 2000001
    assert loaded_alerts[0].dst == "10.88.0.20"


def test_index_answers_repeated_queries_without_rescanning():
    notices = [
        NoticeRecord(float(index), "10.77.0.11", "NDR::Port_Scan", "")
        for index in range(100)
    ]
    index = Layer0Index(notices, [])
    assert index.features("10.77.0.11", start=0.0, end=9.0)[
        "l0_notice_port_scan"
    ] == 10.0
    assert index.features("10.77.0.11", start=50.0, end=59.0)[
        "l0_notice_port_scan"
    ] == 10.0
    assert index.features("10.77.0.12", start=0.0, end=99.0)[
        "l0_notice_total"
    ] == 0.0


def test_builders_merge_layer0_block_in_declared_order() -> None:
    notices = [
        NoticeRecord(1000.0, "10.77.0.11", "NDR::Port_Scan", ""),
        NoticeRecord(50.0, "10.0.0.1", "NDR::SSH_Bruteforce", ""),
        NoticeRecord(1000.0, "10.77.0.11", "NDR::C2_Beacon", ""),
        NoticeRecord(100.0, "10.0.0.9", "Intel::Notice", ""),
        NoticeRecord(100.0, "10.77.0.11", "NDR::DNS_Tunneling", ""),
    ]
    alerts = [
        SuricataAlert(
            1000.0,
            "10.77.0.11",
            "10.88.0.20",
            2000000,
            "Attempted Administrator Privilege Gain",
            1,
        )
    ]
    layer0 = Layer0Index(notices, alerts)

    scan_records = [_conn(900.0 + index * 10.0) for index in range(40)]
    scan_snapshots = build_scan_snapshots(
        scan_records, _scan_baseline(), min_events=10, layer0=layer0
    )
    assert scan_snapshots
    scan_snapshot = next(
        snapshot
        for snapshot in scan_snapshots
        if snapshot.window.start.timestamp() <= 1000.0 < snapshot.window.end.timestamp()
    )
    assert tuple(scan_snapshot.features) == SCAN_FEATURE_NAMES
    assert scan_snapshot.features["l0_notice_port_scan"] == 1.0
    assert scan_snapshot.features["l0_suricata_sev_1"] == 1.0

    brute_records = [
        AuthRecord(
            ts=float(index * 10),
            uid=f"B{index}",
            src_ip="10.0.0.1",
            dst_ip="10.0.0.9",
            dst_port=22,
            service="ssh",
            success=False,
            failed=True,
            attempts=1,
            client="hydra",
            reply_code=None,
            orig_bytes=100,
        )
        for index in range(10)
    ]
    brute_snapshots = build_brute_snapshots(
        brute_records, _brute_baseline(), min_events=5, layer0=layer0
    )
    assert brute_snapshots
    assert tuple(brute_snapshots[0].features) == BRUTE_FEATURE_NAMES
    assert brute_snapshots[0].features["l0_notice_ssh_bruteforce"] == 1.0

    beacon_records = [
        _conn(900.0 + index * 100.0) for index in range(10)
    ]
    beacon_snapshots = build_beacon_snapshots(
        beacon_records,
        _scan_baseline(),
        min_events=8,
        window_sec=900,
        hop_sec=300,
        layer0=layer0,
    )
    assert beacon_snapshots
    assert tuple(beacon_snapshots[0].features) == BEACON_FEATURE_NAMES
    assert any(
        snapshot.features["l0_notice_c2_beacon"] == 1.0
        for snapshot in beacon_snapshots
    )

    lateral_events = [
        LateralEvent(
            ts=float(index * 100),
            uid=f"L{index}",
            src_ip="10.0.0.9",
            dst_ip="10.0.0.8",
            kind="mapping",
            path="\\\\b\\ADMIN$",
        )
        for index in range(3)
    ]
    lateral_snapshots = build_lateral_snapshots(
        lateral_events, _lateral_baseline(), min_events=3, layer0=layer0
    )
    assert lateral_snapshots
    assert tuple(lateral_snapshots[0].features) == LATERAL_FEATURE_NAMES
    assert lateral_snapshots[0].features["l0_notice_intel"] == 1.0

    dns_records = [
        DnsRecord(
            ts=float(index * 60),
            uid=f"D{index}",
            orig_h="10.77.0.11",
            orig_p=40000,
            resp_h="10.88.0.53",
            resp_p=53,
            proto="udp",
            query=f"sub{index}.exfil.example.com",
            qtype_name="A",
            answers=(),
            ttls=(),
            rcode_name=None,
        )
        for index in range(12)
    ]
    dns_snapshots = build_dns_snapshots(
        dns_records, _dns_baseline(), min_events=5, layer0=layer0
    )
    assert dns_snapshots
    assert tuple(dns_snapshots[0].features) == DNS_FEATURE_NAMES
    assert any(
        snapshot.features["l0_notice_dns_tunneling"] == 1.0
        for snapshot in dns_snapshots
    )


@pytest.mark.parametrize(
    ("names", "heuristic", "build"),
    [
        (
            SCAN_FEATURE_NAMES,
            lambda f: raw_score(scan_contributions(f)),
            lambda layer0: build_scan_snapshots(
                [_conn(900.0 + index * 10.0) for index in range(40)],
                _scan_baseline(),
                min_events=10,
                layer0=layer0,
            ),
        ),
        (
            BRUTE_FEATURE_NAMES,
            lambda f: raw_score(brute_contributions(f)),
            lambda layer0: build_brute_snapshots(
                [
                    AuthRecord(
                        ts=float(index * 10),
                        uid=f"B{index}",
                        src_ip="10.0.0.1",
                        dst_ip="10.0.0.9",
                        dst_port=22,
                        service="ssh",
                        success=False,
                        failed=True,
                        attempts=1,
                        client="hydra",
                        reply_code=None,
                        orig_bytes=100,
                    )
                    for index in range(10)
                ],
                _brute_baseline(),
                min_events=5,
                layer0=layer0,
            ),
        ),
        (
            BEACON_FEATURE_NAMES,
            beacon_heuristic_score,
            lambda layer0: build_beacon_snapshots(
                [_conn(900.0 + index * 100.0) for index in range(10)],
                _scan_baseline(),
                min_events=8,
                window_sec=900,
                hop_sec=300,
                layer0=layer0,
            ),
        ),
        (
            LATERAL_FEATURE_NAMES,
            lambda f: raw_score(lateral_contributions(f)),
            lambda layer0: build_lateral_snapshots(
                [
                    LateralEvent(
                        ts=float(index * 100),
                        uid=f"L{index}",
                        src_ip="10.0.0.9",
                        dst_ip="10.0.0.8",
                        kind="mapping",
                        path="\\\\b\\ADMIN$",
                    )
                    for index in range(3)
                ],
                _lateral_baseline(),
                min_events=3,
                layer0=layer0,
            ),
        ),
        (
            DNS_FEATURE_NAMES,
            lambda f: raw_score(dns_contributions(f)),
            lambda layer0: build_dns_snapshots(
                [
                    DnsRecord(
                        ts=float(index * 60),
                        uid=f"D{index}",
                        orig_h="10.77.0.11",
                        orig_p=40000,
                        resp_h="10.88.0.53",
                        resp_p=53,
                        proto="udp",
                        query=f"sub{index}.exfil.example.com",
                        qtype_name="A",
                        rcode_name=None,
                        answers=(),
                        ttls=(),
                    )
                    for index in range(12)
                ],
                _dns_baseline(),
                min_events=5,
                layer0=layer0,
            ),
        ),
    ],
)
def test_l0_heuristic_matches_detector_heuristic(names, heuristic, build) -> None:
    snapshots = build(None)
    assert snapshots
    for snapshot in snapshots:
        assert tuple(snapshot.features) == names
        expected = heuristic(
            {
                name: value
                for name, value in snapshot.features.items()
                if not name.startswith("l0_")
            }
        )
        assert snapshot.features["l0_heuristic"] == pytest.approx(expected)


def test_l0_heuristic_is_independent_of_layer0_data() -> None:
    records = [_conn(900.0 + index * 10.0) for index in range(40)]
    empty = build_scan_snapshots(records, _scan_baseline(), min_events=10)
    notices = [
        NoticeRecord(record.ts, "10.77.0.11", "NDR::Port_Scan", "")
        for record in records
    ]
    alerts = [
        SuricataAlert(
            record.ts,
            "10.77.0.11",
            "10.88.0.20",
            2000000,
            "Attempted Administrator Privilege Gain",
            1,
        )
        for record in records
    ]
    populated = build_scan_snapshots(
        records,
        _scan_baseline(),
        min_events=10,
        layer0=Layer0Index(notices, alerts),
    )
    assert len(empty) == len(populated)
    assert any(
        snapshot.features["l0_notice_total"] > 0.0 for snapshot in populated
    )
    assert any(
        snapshot.features["l0_suricata_total"] > 0.0 for snapshot in populated
    )
    for empty_snapshot, populated_snapshot in zip(empty, populated):
        assert populated_snapshot.features["l0_heuristic"] == pytest.approx(
            empty_snapshot.features["l0_heuristic"]
        )


def test_index_queries_have_a_constant_bisect_work_bound(monkeypatch) -> None:
    notices = [
        NoticeRecord(float(index), "10.77.0.7", "NDR::Port_Scan", "")
        for index in range(50_000)
    ]
    index = Layer0Index(notices, [])
    calls = {"left": 0, "right": 0, "group": 0}
    real_left = layer0_module.bisect_left
    real_right = layer0_module.bisect_right
    real_group = layer0_module._group

    def left(values, value):
        calls["left"] += 1
        return real_left(values, value)

    def right(values, value):
        calls["right"] += 1
        return real_right(values, value)

    def group(values):
        calls["group"] += 1
        return real_group(values)

    monkeypatch.setattr(layer0_module, "bisect_left", left)
    monkeypatch.setattr(layer0_module, "bisect_right", right)
    monkeypatch.setattr(layer0_module, "_group", group)

    queries = 2_000
    for end_ts in range(queries):
        index.features(
            "10.77.0.7", start=float(end_ts), end=float(end_ts + 300)
        )

    # Only port_scan is non-empty: two O(log n) bisects per query. The group
    # count stays zero because the 50 000 timestamps are indexed once, not
    # rescanned or re-grouped per query.
    assert calls["left"] == calls["right"] == queries
    assert calls["group"] == 0

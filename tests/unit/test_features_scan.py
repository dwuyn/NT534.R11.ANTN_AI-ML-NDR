from __future__ import annotations

import math

import pytest

from ndr.features.baseline import BaselineProfile
from ndr.features.scan import (
    SCAN_FEATURE_NAMES,
    build_scan_snapshots,
    compute_scan_features,
)
from ndr.zeek import ConnRecord

PORTS = (80, 80, 443, 443, 22, 22, 8080, 3306, 53, 123, 3389, 5900)
STATES = ("S0", "S0", "S0", "S0", "S0", "REJ", "REJ", "RSTO", "RSTR", "SF", "SF", "SF")


def _records() -> list[ConnRecord]:
    records: list[ConnRecord] = []
    for index, (port, state) in enumerate(zip(PORTS, STATES)):
        records.append(
            ConnRecord(
                ts=900.0 + index * 10.0,
                uid=f"C{index}",
                orig_h="10.0.0.1",
                orig_p=50000 + index,
                resp_h="10.0.0.2" if index < 6 else "10.0.0.3",
                resp_p=port,
                proto="tcp",
                service="http" if port in (80, 8080) else None,
                duration=0.1 if state == "SF" else None,
                orig_bytes=100 if state == "SF" else 0,
                resp_bytes=200 if state == "SF" else 0,
                orig_pkts=1 if state == "SF" else 0,
                resp_pkts=1 if state == "SF" else 0,
                conn_state=state,
            )
        )
    return records


def _baseline() -> BaselineProfile:
    return BaselineProfile(
        feature_set_version="v0.6.2",
        port_counts={80: 100, 443: 100},
        total_conns=200,
        num_ports=2,
        host_pairs={"10.0.0.1|10.0.0.2"},
        dst_host_counts={"10.0.0.2": 200},
    )


def test_golden_scan_window_features() -> None:
    features = compute_scan_features(_records(), _baseline())
    assert tuple(features) == tuple(
        name for name in SCAN_FEATURE_NAMES
        if not name.startswith(("lw", "l0_"))
    )
    assert features["scan_unique_ports"] == pytest.approx(9)
    assert features["scan_unique_hosts"] == pytest.approx(2)
    assert features["scan_failed_ratio"] == pytest.approx(9 / 12)
    assert features["scan_syn_ratio"] == pytest.approx(5 / 12)
    assert features["scan_port_entropy"] == pytest.approx(
        0.5 * math.log2(6) + 0.5 * math.log2(12)
    )
    assert features["scan_host_entropy"] == pytest.approx(1.0)
    assert features["scan_port_entropy_norm"] == pytest.approx(
        (0.5 * math.log2(6) + 0.5 * math.log2(12)) / math.log2(12)
    )
    assert features["scan_host_entropy_norm"] == pytest.approx(1.0 / math.log2(12))
    assert features["scan_ports_per_host"] == pytest.approx(9 / 2)
    assert features["scan_hosts_per_port"] == pytest.approx(2 / 9)
    assert features["scan_fanout_shape"] == pytest.approx(
        (0.5 * math.log2(6) + 0.5 * math.log2(12)) / math.log2(12)
        + 1.0 / math.log2(12)
        + math.log1p(9 / 2) * 9 / 12
    )
    assert features["scan_rate"] == pytest.approx(12 / 300)
    assert features["scan_interval_cv"] == pytest.approx(0)
    assert features["scan_novel_dst_ratio"] == pytest.approx(0.5)
    assert features["scan_no_payload_ratio"] == pytest.approx(0.75)
    # Nine failed contacts cover six distinct (host, port) targets on two
    # hosts and six ports; repeated retries of one dead service stay at one.
    assert features["scan_failed_targets"] == pytest.approx(6)
    assert features["scan_failed_hosts"] == pytest.approx(2)
    assert features["scan_failed_ports"] == pytest.approx(6)
    # First contact with 10.0.0.3 is a REJ failure; 10.0.0.2 is known from
    # the benign baseline and does not update the walk.
    assert features["scan_trw_llr"] == pytest.approx(math.log(4))
    assert features["scan_trw_alert"] == pytest.approx(math.log(4) / math.log(99))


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
            conn_state="RSTO" if index % 2 else "RSTR",
        )
        for index in range(12)
    ]
    features = compute_scan_features(records, _baseline())
    assert features["scan_failed_ratio"] == 0.0


def test_trw_counts_first_contact_only() -> None:
    records = [
        ConnRecord(
            ts=index * 6.0,
            uid=f"T{index}",
            orig_h="10.0.0.9",
            orig_p=50000 + index,
            resp_h="10.0.0.50",
            resp_p=443,
            proto="tcp",
            service=None,
            duration=None,
            orig_bytes=0,
            resp_bytes=0,
            orig_pkts=0,
            resp_pkts=0,
            conn_state="S0",
        )
        for index in range(60)
    ]
    snapshots = build_scan_snapshots(records, _baseline(), min_events=10)
    assert snapshots
    # Repeated probes of the same dead destination are ignored by the walk.
    assert all(
        snapshot.features["scan_trw_llr"] == pytest.approx(math.log(4))
        for snapshot in snapshots
    )


def test_trw_accumulates_horizontal_scan() -> None:
    records = [
        ConnRecord(
            ts=index * 2.0,
            uid=f"H{index}",
            orig_h="10.0.0.9",
            orig_p=50000 + index,
            resp_h=f"10.0.1.{index}",
            resp_p=445,
            proto="tcp",
            service=None,
            duration=None,
            orig_bytes=0,
            resp_bytes=0,
            orig_pkts=0,
            resp_pkts=0,
            conn_state="S0",
        )
        for index in range(60)
    ]
    snapshots = build_scan_snapshots(records, _baseline(), min_events=10)
    assert snapshots
    assert snapshots[-1].features["scan_trw_llr"] > snapshots[0].features["scan_trw_llr"]
    assert snapshots[-1].features["scan_trw_alert"] == pytest.approx(1.0)


def test_build_scan_snapshots_entity_and_min_events() -> None:
    baseline = _baseline()
    assert build_scan_snapshots(_records()[:5], baseline) == []

    snapshots = build_scan_snapshots(_records(), baseline)
    assert len(snapshots) == 4
    assert {snapshot.window.type for snapshot in snapshots} == {"sliding"}
    assert len({snapshot.snapshot_id for snapshot in snapshots}) == 4
    snapshot = snapshots[0]
    assert snapshot.snapshot_id == "fs-scan-720-300-10.0.0.1"
    assert snapshot.feature_set_version == "v0.9.0"
    assert snapshot.window.size_sec == 300
    assert snapshot.entity.type == "host"
    assert snapshot.entity.src_ip == "10.0.0.1"
    assert snapshot.context["conn_count"] == 12
    assert len(snapshot.context["uids"]) == 12
    assert snapshot.context["uids"][0] == "C0"


def test_scan_tracker_shares_baseline_seed_table() -> None:
    from ndr.features.scan import ScanTracker

    baseline = _baseline()
    tracker = ScanTracker.from_baseline(baseline)
    # The huge benign destination table must be referenced, not copied.
    assert tracker.seeded is baseline.dst_host_counts

    # A shared (read-only) seed table walks exactly like a private copy.
    copied = ScanTracker(
        theta0=baseline.first_contact_success(),
        seeded=set(baseline.dst_host_counts),
    )
    records = _records()
    end = max(record.ts for record in records)
    for walker in (tracker, copied):
        walker.observe(records, end)
    assert tracker.llr == copied.llr
    assert tracker.first_seen == copied.first_seen
    assert tracker.novel_dst_ratio(records, min(record.ts for record in records)) == (
        copied.novel_dst_ratio(records, min(record.ts for record in records))
    )
    # Membership only: later baseline edits stay visible without leaking writes.
    assert set(baseline.dst_host_counts) == {"10.0.0.2"}


def _walk_conn(
    ts: float,
    destination: str,
    state: str,
    *,
    port: int = 443,
    payload: int = 0,
    history: str | None = None,
) -> ConnRecord:
    return ConnRecord(
        ts=ts,
        uid=f"W{ts}",
        orig_h="10.0.0.9",
        orig_p=40000,
        resp_h=destination,
        resp_p=port,
        proto="tcp",
        service=None,
        duration=1.0 if payload else None,
        orig_bytes=payload,
        resp_bytes=payload,
        orig_pkts=1 if payload else 0,
        resp_pkts=1 if payload else 0,
        conn_state=state,
        history=history,
    )


def test_trw_no_response_states_fail_and_oth_is_skipped() -> None:
    from ndr.features.conn import scan_first_contact_outcome
    from ndr.features.scan import ScanTracker

    # RSTOS0 is always a failure. SH is only failure evidence when the Zeek
    # history shows a SYN; a mid-stream FIN teardown (history "F") or a
    # record without history is unknown, not a success or a failure.
    assert scan_first_contact_outcome(_walk_conn(0, "a", "RSTOS0")) is False
    assert (
        scan_first_contact_outcome(_walk_conn(0, "a", "SH", history="ShADFf"))
        is False
    )
    assert scan_first_contact_outcome(_walk_conn(0, "a", "SH", history="F")) is None
    assert scan_first_contact_outcome(_walk_conn(0, "a", "SH")) is None
    assert scan_first_contact_outcome(_walk_conn(0, "a", "OTH")) is None
    assert scan_first_contact_outcome(_walk_conn(0, "a", "SF", payload=10)) is True

    fail_step = math.log((1.0 - 0.2) / (1.0 - 0.8))
    tracker = ScanTracker(theta0=0.8, seeded={})
    tracker.observe(
        [_walk_conn(0.0, "1.1.1.1", "SH", history="S")], 0.0
    )
    assert tracker.llr == pytest.approx(fail_step)
    tracker.observe([_walk_conn(1.0, "2.2.2.2", "OTH")], 1.0)
    assert tracker.llr == pytest.approx(fail_step)
    tracker.observe(
        [_walk_conn(2.0, "3.3.3.3", "SH", history="F")], 2.0
    )
    assert tracker.llr == pytest.approx(fail_step)
    tracker.observe([_walk_conn(3.0, "4.4.4.4", "SF", payload=10)], 3.0)
    assert tracker.llr == pytest.approx(0.0)
    tracker.observe([_walk_conn(4.0, "5.5.5.5", "RSTOS0")], 4.0)
    assert tracker.llr == pytest.approx(fail_step)


def test_trw_lower_bound_recovers_after_many_benign_successes() -> None:
    baseline = BaselineProfile(
        feature_set_version="v0.6.2",
        port_counts={443: 1},
        total_conns=1,
        num_ports=1,
        host_pairs=set(),
        first_contact_failures=20,
        first_contact_observations=100,
    )
    records = [
        _walk_conn(
            index * 10.0,
            f"52.1.{index // 250}.{index % 250}",
            "SF",
            payload=500,
        )
        for index in range(300)
    ]
    scan_start = 300 * 10.0 + 600.0
    records += [
        _walk_conn(
            scan_start + index,
            f"10.9.{index // 250}.{index % 250}",
            "S0",
            port=23,
        )
        for index in range(200)
    ]
    snapshots = build_scan_snapshots(records, baseline)
    final = snapshots[-1].features
    # Without the continuous-monitoring lower bound the 300 benign first
    # contacts would leave the walk at about -138 and mask the scan.
    assert final["scan_trw_llr"] > 0.0
    assert final["scan_trw_alert"] == pytest.approx(1.0)


def test_fanout_ratio_only_rewards_failed_fanout() -> None:
    benign = [
        _walk_conn(
            float(index),
            f"10.0.0.{index % 11 + 1}",
            "SF",
            port=443 if index % 2 else 80,
            payload=500,
        )
        for index in range(22)
    ]
    benign_features = compute_scan_features(benign, _baseline())
    assert benign_features["scan_failed_ratio"] == 0.0
    assert benign_features["scan_fanout_shape"] == pytest.approx(
        benign_features["scan_port_entropy_norm"]
        + benign_features["scan_host_entropy_norm"]
    )

    scanned = [
        _walk_conn(
            float(index),
            f"10.0.0.{index % 11 + 1}",
            "S0",
            port=443 if index % 2 else 80,
        )
        for index in range(22)
    ]
    scan_features = compute_scan_features(scanned, _baseline())
    ratio = math.log1p(
        max(scan_features["scan_ports_per_host"], scan_features["scan_hosts_per_port"])
    )
    assert scan_features["scan_failed_ratio"] == 1.0
    assert scan_features["scan_fanout_shape"] == pytest.approx(
        scan_features["scan_port_entropy_norm"]
        + scan_features["scan_host_entropy_norm"]
        + ratio
    )

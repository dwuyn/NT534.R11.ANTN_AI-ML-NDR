import json
import math
from pathlib import Path

import pytest

from ndr.features.brute import (
    AuthRecord,
    BruteBaselineProfile,
    build_brute_snapshots,
    compute_brute_features,
    load_auth_records,
)


def _baseline() -> BruteBaselineProfile:
    return BruteBaselineProfile(
        feature_set_version="v0.5.0",
        client_counts={"OpenSSH_9.3": 100},
        total_auth=100,
    )


def _ssh_records(count: int = 10, success_last: bool = True) -> list[AuthRecord]:
    return [
        AuthRecord(
            ts=float(index * 10),
            uid=f"c{index}",
            src_ip="10.0.0.1",
            dst_ip="10.0.0.9",
            dst_port=22,
            service="ssh",
            success=(success_last and index == count - 1),
            failed=not (success_last and index == count - 1),
            attempts=1,
            client="hydra",
            reply_code=None,
            orig_bytes=100,
        )
        for index in range(count)
    ]


def test_golden_ssh_window_features() -> None:
    features = compute_brute_features(_ssh_records(), _baseline())

    assert features["auth_fail_count"] == 9
    assert features["auth_fail_ratio"] == pytest.approx(0.9)
    assert features["auth_conn_count"] == 10
    assert features["auth_unique_dst"] == 1
    assert features["auth_interval_cv"] == pytest.approx(0.0)
    assert features["auth_bytes_per_attempt"] == pytest.approx(100.0)
    assert features["ssh_client_banner_rarity"] == pytest.approx(math.log2(101))
    assert features["ftp_530_ratio"] == pytest.approx(0.0)
    assert features["auth_fails_before_success"] == pytest.approx(6.0)
    assert features["auth_success_after_burst"] == pytest.approx(1.0)
    assert features["ssh_unresolved_count"] == pytest.approx(0.0)


def test_unresolved_ssh_sessions_are_counted_without_touching_attempts() -> None:
    records = _ssh_records()
    unresolved = [
        _record(ts=float(i), uid=f"u{i}", attempts=0, failed=False, client="OpenSSH")
        for i in range(7)
    ]
    features = compute_brute_features([*records, *unresolved], _baseline())

    assert features["ssh_unresolved_count"] == pytest.approx(7.0)
    assert features["auth_conn_count"] == pytest.approx(10.0)
    assert features["auth_fail_count"] == pytest.approx(9.0)


def test_only_unresolved_sessions_keep_the_window_scoreable() -> None:
    # ML-only D3 must open a scored window for an OpenSSH brute force whose
    # every session has no auth verdict; outcome counts stay zero.
    records = [_record(attempts=0, failed=False)] * 5
    features = compute_brute_features(records, _baseline())

    assert features["ssh_unresolved_count"] == pytest.approx(5.0)
    assert features["auth_conn_count"] == pytest.approx(0.0)
    assert features["auth_fail_count"] == pytest.approx(0.0)
    assert features["auth_fail_ratio"] == pytest.approx(0.0)
    assert features["auth_interval_cv"] == pytest.approx(0.0)


def test_success_before_failure_does_not_set_flag() -> None:
    records = _ssh_records(count=5, success_last=False)
    records[0] = AuthRecord(
        ts=0.0,
        uid="c0",
        src_ip="10.0.0.1",
        dst_ip="10.0.0.9",
        dst_port=22,
        service="ssh",
        success=True,
        failed=False,
        attempts=1,
        client="hydra",
        reply_code=None,
        orig_bytes=100,
    )
    features = compute_brute_features(records, _baseline())
    assert features["auth_fails_before_success"] == pytest.approx(0.0)
    assert features["auth_success_after_burst"] == pytest.approx(0.0)


def test_ftp_window_features() -> None:
    records = [
        AuthRecord(
            ts=float(index * 5),
            uid=f"f{index}",
            src_ip="10.0.0.2",
            dst_ip="10.0.0.9",
            dst_port=21,
            service="ftp",
            success=index < 5,
            failed=index >= 5,
            attempts=1,
            client=None,
            reply_code=230 if index < 5 else 530,
            orig_bytes=200,
        )
        for index in range(10)
    ]
    features = compute_brute_features(records, _baseline())

    assert features["auth_fail_count"] == 5
    assert features["auth_fail_ratio"] == pytest.approx(0.5)
    assert features["ftp_530_ratio"] == pytest.approx(0.5)
    assert features["ssh_client_banner_rarity"] == pytest.approx(0.0)
    assert features["auth_fails_before_success"] == pytest.approx(0.0)
    assert features["auth_success_after_burst"] == pytest.approx(0.0)
    assert features["auth_bytes_per_attempt"] == pytest.approx(200.0)


def test_build_brute_snapshots_drops_small_windows() -> None:
    assert build_brute_snapshots(_ssh_records(4), _baseline()) == []
    snapshots = build_brute_snapshots(_ssh_records(10), _baseline())
    assert len(snapshots) == 5
    assert {snapshot.window.type for snapshot in snapshots} == {"sliding"}
    assert len({snapshot.snapshot_id for snapshot in snapshots}) == 5
    snapshot = snapshots[0]
    assert snapshot.feature_set_version == "v0.10.0"
    assert snapshot.entity.type == "host"
    assert snapshot.entity.src_ip == "10.0.0.1"
    assert snapshot.context["service"] == "ssh"
    assert {item.context["auth_events"] for item in snapshots} == {6, 10}
    assert snapshot.snapshot_id == "fs-brute--240-300-10.0.0.1-ssh"


def test_load_auth_records_joins_conn_bytes(tmp_path: Path) -> None:
    run_dir = tmp_path / "run"
    run_dir.mkdir()

    def conn(uid: str, orig_bytes: int) -> dict:
        return {
            "ts": 1.0,
            "uid": uid,
            "id": {
                "orig_h": "10.0.0.1",
                "orig_p": 40000,
                "resp_h": "10.0.0.9",
                "resp_p": 22,
            },
            "proto": "tcp",
            "orig_bytes": orig_bytes,
        }

    (run_dir / "conn.jsonl").write_text(
        "\n".join(json.dumps(item) for item in (conn("c1", 111), conn("c2", 222)))
        + "\n",
        encoding="utf-8",
    )
    (run_dir / "ssh.jsonl").write_text(
        json.dumps(
            {
                "ts": 1.0,
                "uid": "c1",
                "id": {
                    "orig_h": "10.0.0.1",
                    "orig_p": 40000,
                    "resp_h": "10.0.0.9",
                    "resp_p": 22,
                },
                "auth_success": True,
                "auth_attempts": 3,
                "client": "OpenSSH_9.3",
            }
        )
        + "\n",
        encoding="utf-8",
    )
    (run_dir / "ftp.jsonl").write_text(
        json.dumps(
            {
                "ts": 2.0,
                "uid": "c2",
                "id": {
                    "orig_h": "10.0.0.1",
                    "orig_p": 40001,
                    "resp_h": "10.0.0.9",
                    "resp_p": 21,
                },
                "user": "admin",
                "command": "PASS",
                "reply_code": 530,
            }
        )
        + "\n",
        encoding="utf-8",
    )

    records = load_auth_records(run_dir)
    assert [record.service for record in records] == ["ssh", "ftp"]

    ssh, ftp = records
    assert ssh.success is True
    assert ssh.failed is False
    assert ssh.attempts == 3
    assert ssh.orig_bytes == 111
    assert ftp.success is False
    assert ftp.failed is True
    assert ftp.reply_code == 530
    assert ftp.orig_bytes == 222


def test_load_auth_records_missing_logs_are_empty(tmp_path: Path) -> None:
    run_dir = tmp_path / "empty"
    run_dir.mkdir()
    assert load_auth_records(run_dir) == []


def _record(**overrides) -> AuthRecord:
    values = dict(
        ts=0.0,
        uid="c0",
        src_ip="10.0.0.1",
        dst_ip="10.0.0.9",
        dst_port=22,
        service="ssh",
        success=False,
        failed=True,
        attempts=1,
        client="hydra",
        reply_code=None,
        orig_bytes=0,
    )
    values.update(overrides)
    return AuthRecord(**values)


def test_ssh_attempts_are_counted_not_connections() -> None:
    features = compute_brute_features(
        [_record(ts=0.0, attempts=100)], _baseline()
    )

    assert features["auth_fail_count"] == pytest.approx(100.0)
    assert features["auth_fail_ratio"] == pytest.approx(1.0)
    assert features["auth_conn_count"] == pytest.approx(1.0)


def test_ssh_success_keeps_failed_attempts_before_it() -> None:
    features = compute_brute_features(
        [_record(ts=0.0, attempts=5, success=True, failed=False)], _baseline()
    )

    assert features["auth_fail_count"] == pytest.approx(4.0)
    assert features["auth_fail_ratio"] == pytest.approx(0.8)


def test_zero_attempt_ssh_records_are_not_auth_events(tmp_path: Path) -> None:
    run_dir = tmp_path / "run"
    run_dir.mkdir()
    (run_dir / "ssh.jsonl").write_text(
        json.dumps(
            {
                "ts": 1.0,
                "uid": "c1",
                "id": {
                    "orig_h": "10.0.0.1",
                    "orig_p": 40000,
                    "resp_h": "10.0.0.9",
                    "resp_p": 22,
                },
                "auth_attempts": 0,
                "client": "SSH-2.0-OpenSSH_9.3",
            }
        )
        + "\n",
        encoding="utf-8",
    )

    assert load_auth_records(run_dir) == []
    kept = load_auth_records(run_dir, include_unresolved=True)
    assert [(record.attempts, record.failed) for record in kept] == [(0, False)]


def test_ftp_only_user_and_pass_commands_are_attempts(tmp_path: Path) -> None:
    run_dir = tmp_path / "run"
    run_dir.mkdir()
    rows = [
        {"command": "PASV", "reply_code": 227},
        {"command": "USER", "reply_code": 331},
        {"command": "PASS", "reply_code": 530},
        {"command": "STOR", "reply_code": 226},
    ]
    (run_dir / "ftp.jsonl").write_text(
        "\n".join(
            json.dumps(
                {
                    "ts": float(index),
                    "uid": f"f{index}",
                    "id": {
                        "orig_h": "10.0.0.2",
                        "orig_p": 40000,
                        "resp_h": "10.0.0.9",
                        "resp_p": 21,
                    },
                    **row,
                }
            )
            for index, row in enumerate(rows)
        )
        + "\n",
        encoding="utf-8",
    )

    records = load_auth_records(run_dir)
    assert [record.command for record in records] == ["USER", "PASS"]
    assert [record.failed for record in records] == [False, True]
    assert [record.attempts for record in records] == [1, 1]
    # USER/331 is not a failure; only the PASS/530 is.
    assert [record.failed_attempts for record in records] == [0.0, 1.0]


def test_success_after_burst_needs_three_failures() -> None:
    two = [_record(ts=0.0), _record(ts=10.0), _record(ts=20.0, success=True, failed=False)]
    three = [
        _record(ts=0.0),
        _record(ts=10.0),
        _record(ts=20.0),
        _record(ts=30.0, success=True, failed=False),
    ]

    assert compute_brute_features(two, _baseline())["auth_success_after_burst"] == 0.0
    burst = compute_brute_features(three, _baseline())
    assert burst["auth_fails_before_success"] == 3.0
    assert burst["auth_success_after_burst"] == 1.0


def test_failures_older_than_a_minute_do_not_count_before_success() -> None:
    records = [
        _record(ts=0.0),
        _record(ts=10.0),
        _record(ts=20.0),
        _record(ts=200.0, success=True, failed=False),
    ]

    features = compute_brute_features(records, _baseline())
    assert features["auth_fails_before_success"] == 0.0
    assert features["auth_success_after_burst"] == 0.0

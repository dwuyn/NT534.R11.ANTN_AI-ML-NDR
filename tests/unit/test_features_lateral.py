from __future__ import annotations

import json
import math
from pathlib import Path

import pytest

from ndr.features.lateral import (
    LATERAL_FEATURE_NAMES,
    LATERAL_WINDOW_SECONDS,
    LateralBaselineProfile,
    LateralEvent,
    build_lateral_snapshots,
    build_raw_lateral_profile,
    compute_lateral_features,
    group_lateral_windows,
    load_lateral_events,
    load_lateral_profile,
    save_lateral_profile,
)


def _baseline() -> LateralBaselineProfile:
    return LateralBaselineProfile(
        feature_set_version="v0.8.0",
        path_counts={
            "\\\\b\\ADMIN$": 2,
            "\\\\c\\C$": 2,
        },
        host_pairs={"10.0.0.1|10.0.0.2"},
        total_events=4,
    )


def _golden_events() -> list[LateralEvent]:
    source = "10.0.0.1"
    return [
        LateralEvent(
            ts=1.0,
            uid="C1",
            src_ip=source,
            dst_ip="10.0.0.2",
            kind="mapping",
            path="\\\\b\\ADMIN$",
        ),
        LateralEvent(
            ts=2.0,
            uid="C2",
            src_ip=source,
            dst_ip="10.0.0.3",
            kind="mapping",
            path="\\\\c\\C$",
        ),
        LateralEvent(
            ts=3.0,
            uid="C3",
            src_ip=source,
            dst_ip="10.0.0.4",
            kind="mapping",
            path="\\\\d\\C$",
        ),
        LateralEvent(
            ts=10.0,
            uid="C4",
            src_ip=source,
            dst_ip="10.0.0.2",
            kind="file",
            path="\\\\b\\ADMIN$",
            action="write",
            name="svc.exe",
            size=71_680,
        ),
        LateralEvent(
            ts=20.0,
            uid="C5",
            src_ip=source,
            dst_ip="10.0.0.2",
            kind="dce_rpc",
            endpoint="svcctl",
            operation="CreateServiceW",
            named_pipe="\\pipe\\svcctl",
        ),
        LateralEvent(
            ts=30.0,
            uid="C6",
            src_ip=source,
            dst_ip="10.0.0.3",
            kind="dce_rpc",
            endpoint="ITaskSchedulerService",
            operation="SchRpcRun",
        ),
        LateralEvent(
            ts=40.0,
            uid="C7",
            src_ip=source,
            dst_ip="10.0.0.4",
            kind="file",
            path="\\\\d\\C$",
            action="read",
            name="notes.txt",
            size=1024,
        ),
    ]


def test_golden_window_features() -> None:
    features = compute_lateral_features(_golden_events(), _baseline(), 0.0)

    assert set(features) == {
        name for name in LATERAL_FEATURE_NAMES
        if not name.startswith(("lw", "l0_"))
    }
    assert features["smb_unique_dsts"] == 3.0
    assert features["smb_admin_share_count"] == 5.0
    assert features["smb_mapping_rarity"] == pytest.approx(
        (1.0 + 1.0 + math.log2(6.0)) / 3.0
    )
    assert features["admin_connect"] == 1.0
    assert features["service_binary_write_count"] == 1.0
    assert features["svc_creation_count"] == 1.0
    assert features["task_creation_count"] == 1.0
    assert features["wmi_exec_count"] == 0.0
    assert features["wmi_event_count"] == 0.0
    assert features["dcom_activate"] == 0.0
    assert features["atsvc_count"] == 0.0
    assert features["psexec_pipe"] == 1.0
    # ADMIN$/C$ connect to .2 at ts 1, payload write to .2 at ts 10,
    # svcctl CreateServiceW on .2 at ts 20: the chain uses the same target.
    assert features["psexec_chain"] == 1.0
    assert features["chain_delta"] == pytest.approx(10.0)
    assert features["exec_without_write"] == 0.0
    assert features["new_host_pair_count"] == 2.0
    assert features["graph_out_degree"] == 3.0
    assert features["graph_new_edges"] == 2.0
    assert features["dst_criticality"] == 0.0


def test_rpc_allowlist_is_exact() -> None:
    events = [
        LateralEvent(
            ts=1.0,
            uid="C1",
            src_ip="10.0.0.1",
            dst_ip="10.0.0.2",
            kind="dce_rpc",
            endpoint="svcctl",
            operation="CreateKey",
        ),
        LateralEvent(
            ts=2.0,
            uid="C2",
            src_ip="10.0.0.1",
            dst_ip="10.0.0.2",
            kind="dce_rpc",
            endpoint="svcctl",
            operation="OpenServiceW",
        ),
        LateralEvent(
            ts=3.0,
            uid="C3",
            src_ip="10.0.0.1",
            dst_ip="10.0.0.2",
            kind="dce_rpc",
            endpoint="IWbemServices",
            operation="ExecMethod",
        ),
    ]
    features = compute_lateral_features(events, _baseline(), 0.0)
    assert features["svc_creation_count"] == 0.0
    assert features["wmi_exec_count"] == 1.0
    assert features["psexec_chain"] == 0.0
    assert features["exec_without_write"] == 1.0


def test_dcom_and_wmi_event_primitives() -> None:
    events = [
        LateralEvent(
            ts=1.0,
            uid="C1",
            src_ip="10.0.0.1",
            dst_ip="10.0.0.2",
            kind="dce_rpc",
            endpoint="IRemoteSCMActivator",
            operation="RemoteGetClassObject",
        ),
        LateralEvent(
            ts=2.0,
            uid="C2",
            src_ip="10.0.0.1",
            dst_ip="10.0.0.2",
            kind="dce_rpc",
            endpoint="IWbemServices",
            operation="PutInstance",
        ),
    ]
    features = compute_lateral_features(events, _baseline(), 0.0)
    assert features["dcom_activate"] == 1.0
    assert features["wmi_event_count"] == 1.0
    assert features["exec_without_write"] == 1.0


def test_chain_requires_same_destination() -> None:
    events = [
        LateralEvent(
            ts=1.0,
            uid="C1",
            src_ip="10.0.0.1",
            dst_ip="10.0.0.2",
            kind="file",
            path="\\\\b\\ADMIN$",
            action="write",
            name="svc.exe",
            size=1000,
        ),
        LateralEvent(
            ts=5.0,
            uid="C2",
            src_ip="10.0.0.1",
            dst_ip="10.0.0.3",
            kind="dce_rpc",
            endpoint="svcctl",
            operation="CreateServiceW",
        ),
    ]
    features = compute_lateral_features(events, _baseline(), 0.0)
    assert features["psexec_chain"] == 0.0
    assert features["chain_delta"] == 0.0
    assert features["exec_without_write"] == 1.0


def test_service_binary_write_is_extension_agnostic() -> None:
    events = [
        LateralEvent(
            ts=1.0,
            uid="C1",
            src_ip="10.0.0.1",
            dst_ip="10.0.0.2",
            kind="file",
            path="\\\\b\\C$",
            action="SMB::FILE_OPEN",
            name="Windows\\Temp\\a1b2c3",
            size=200_000,
        )
    ]
    features = compute_lateral_features(events, _baseline(), 0.0)
    assert features["service_binary_write_count"] == 1.0

    benign = [
        LateralEvent(
            ts=1.0,
            uid="C1",
            src_ip="10.0.0.1",
            dst_ip="10.0.0.2",
            kind="file",
            path="\\\\b\\C$",
            action="SMB::FILE_OPEN",
            name="Windows\\Temp\\readme.txt",
            size=200_000,
        )
    ]
    assert (
        compute_lateral_features(benign, _baseline(), 0.0)[
            "service_binary_write_count"
        ]
        == 0.0
    )


def test_smb_unique_dsts_excludes_dce_only_destinations() -> None:
    events = [
        LateralEvent(
            ts=1.0,
            uid="C1",
            src_ip="10.0.0.1",
            dst_ip="10.0.0.2",
            kind="mapping",
            path="\\\\b\\ADMIN$",
        ),
        LateralEvent(
            ts=2.0,
            uid="C2",
            src_ip="10.0.0.1",
            dst_ip="10.0.0.3",
            kind="file",
            action="read",
            name="a.txt",
        ),
        LateralEvent(
            ts=3.0,
            uid="C3",
            src_ip="10.0.0.1",
            dst_ip="10.0.0.4",
            kind="dce_rpc",
            endpoint="svcctl",
            operation="CreateServiceW",
        ),
    ]
    features = compute_lateral_features(events, _baseline(), 0.0)
    assert features["smb_unique_dsts"] == 2.0
    assert features["graph_out_degree"] == 3.0
    assert features["new_host_pair_count"] == 2.0
    assert features["graph_new_edges"] == 2.0


def test_group_and_build_snapshots() -> None:
    events = [
        LateralEvent(
            ts=float(index),
            uid=f"C{index}",
            src_ip="10.0.0.9",
            dst_ip="10.0.0.8",
            kind="mapping",
            path="\\\\b\\ADMIN$",
        )
        for index in range(2)
    ]
    assert build_lateral_snapshots(events, _baseline()) == []

    events = [
        LateralEvent(
            ts=float(index * 100),
            uid=f"C{index}",
            src_ip="10.0.0.9",
            dst_ip="10.0.0.8",
            kind="mapping",
            path="\\\\b\\ADMIN$",
        )
        for index in range(3)
    ]
    snapshots = build_lateral_snapshots(events, _baseline())
    # Sliding 600/60 windows: every window that contains all three events.
    assert len(snapshots) > 1
    for snapshot in snapshots:
        assert snapshot.entity.type == "host"
        assert snapshot.entity.src_ip == "10.0.0.9"
        assert snapshot.window.size_sec == LATERAL_WINDOW_SECONDS
        assert snapshot.context["event_count"] == 3
    assert snapshots[-1].snapshot_id == "fs-lateral-0-10.0.0.9"

    tumbling = build_lateral_snapshots(events, _baseline(), hop_sec=None)
    assert len(tumbling) == 1
    assert tumbling[0].snapshot_id == "fs-lateral-0-10.0.0.9"

    windows = list(group_lateral_windows(events, hop_sec=None))
    assert len(windows) == 1
    assert windows[0][0].src_ip == "10.0.0.9"


def test_load_lateral_events_joins_logs(tmp_path: Path) -> None:
    run_dir = tmp_path / "run"
    run_dir.mkdir()
    mapping = {
        "ts": 1,
        "uid": "M1",
        "id": {
            "orig_h": "10.0.0.1",
            "orig_p": 50000,
            "resp_h": "10.0.0.2",
            "resp_p": 445,
        },
        "path": "\\\\b\\ADMIN$",
        "service": "ADMIN$",
    }
    files = {
        "ts": 2,
        "uid": "F1",
        "id": {
            "orig_h": "10.0.0.1",
            "orig_p": 50000,
            "resp_h": "10.0.0.2",
            "resp_p": 445,
        },
        "action": "write",
        "path": "\\\\b\\ADMIN$",
        "name": "svc.exe",
        "size": 100,
    }
    dce = {
        "ts": 3,
        "uid": "D1",
        "id": {
            "orig_h": "10.0.0.1",
            "orig_p": 50000,
            "resp_h": "10.0.0.2",
            "resp_p": 445,
        },
        "endpoint": "svcctl",
        "operation": "CreateServiceW",
        "named_pipe": "\\pipe\\svcctl",
    }
    (run_dir / "smb_mapping.jsonl").write_text(
        json.dumps(mapping) + "\n", encoding="utf-8"
    )
    (run_dir / "smb_files.jsonl").write_text(
        json.dumps(files) + "\n", encoding="utf-8"
    )
    (run_dir / "dce_rpc.jsonl").write_text(
        json.dumps(dce) + "\n", encoding="utf-8"
    )

    events = load_lateral_events(run_dir)
    assert [event.kind for event in events] == ["mapping", "file", "dce_rpc"]
    assert events[1].name == "svc.exe"
    assert events[2].operation == "CreateServiceW"
    assert events[2].named_pipe == "\\pipe\\svcctl"

    (run_dir / "smb_files.jsonl").unlink()
    (run_dir / "dce_rpc.jsonl").unlink()
    assert len(load_lateral_events(run_dir)) == 1


def test_profile_roundtrip(tmp_path: Path) -> None:
    profile = build_raw_lateral_profile(_golden_events())
    assert "10.0.0.1|10.0.0.2" in profile.host_pairs
    assert profile.dst_in_degree == {
        "10.0.0.2": 1,
        "10.0.0.3": 1,
        "10.0.0.4": 1,
    }

    path = tmp_path / "lateral_baseline.json"
    save_lateral_profile(profile, path)
    loaded = load_lateral_profile(path)
    assert loaded.path_counts == profile.path_counts
    assert loaded.host_pairs == profile.host_pairs
    assert loaded.dst_in_degree == profile.dst_in_degree
    assert loaded.total_events == profile.total_events

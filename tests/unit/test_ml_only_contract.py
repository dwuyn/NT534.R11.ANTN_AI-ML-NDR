from __future__ import annotations

import json
import shutil
from datetime import UTC, datetime
from pathlib import Path

import pytest
from two_component_helpers import (
    ATTACK_SRC,
    BASE_TS,
    BENIGN_SRC,
    VICTIM,
    build_training_corpus,
    train_detector_fixture,
    write_run,
    write_target_runs,
)

from ndr.contracts import (
    Entity,
    FeatureSnapshot,
    GroundTruthRun,
    ModelMetadata,
    Window,
)
from ndr.features.beacon import BEACON_FEATURE_NAMES
from ndr.features.brute import BRUTE_FEATURE_NAMES, load_brute_profile
from ndr.features.baseline import load_profile
from ndr.features.dns import DNS_FEATURE_NAMES
from ndr.features.dns_baseline import load_dns_profile
from ndr.features.lateral import (
    LATERAL_FEATURE_NAMES,
    load_lateral_events,
    load_lateral_profile,
)
from ndr.features.scan import SCAN_FEATURE_NAMES
from ndr.lab import (
    LabTrainingRefused,
    _ml_only_row_label,
    train_lab_detector,
    train_lab_models,
)
from ndr.recalibrate import recalibrate_model
from ndr.runtime import run_infer, score_snapshots
from ndr.splits import RunSplit
from ndr.two_component import (
    IFOREST_SCORER,
    ML_ONLY_CONTRACT,
    TWO_COMPONENT_SCORER,
    ml_only_features,
    score_two_component,
    snapshots_for_run,
    validate_ml_only,
)

FULL_FEATURES = {
    "D2": SCAN_FEATURE_NAMES,
    "D3": BRUTE_FEATURE_NAMES,
    "D5": BEACON_FEATURE_NAMES,
    "D6": LATERAL_FEATURE_NAMES,
    "D7": DNS_FEATURE_NAMES,
}


def _ml_only_fixture(
    tmp_path: Path, detector: str, *, budget: float = 1000.0, iforest_only: bool = False
):
    root = tmp_path / detector
    benign, attacks, calibration = build_training_corpus(root / "runs", detector)
    split = RunSplit(train=benign + attacks, calibration=calibration, report=[])
    model_dir = root / "model"
    metadata = train_lab_detector(
        detector,
        split,
        model_dir,
        fp_budget_per_day=budget,
        ml_only=True,
        iforest_only=iforest_only,
    )
    return root, split, model_dir, metadata


@pytest.mark.parametrize("detector", sorted(FULL_FEATURES))
def test_ml_only_training_versions_contract_without_rule_features(
    tmp_path: Path, detector: str
) -> None:
    root, _split, model_dir, metadata = _ml_only_fixture(tmp_path, detector)

    assert metadata.training["ml_contract"] == ML_ONLY_CONTRACT
    assert metadata.feature_set_version == ML_ONLY_CONTRACT
    assert metadata.scorer == TWO_COMPONENT_SCORER
    assert metadata.calibration["m"] == 2
    assert metadata.features == list(ml_only_features(detector))
    assert not any(name.startswith("l0_") for name in metadata.features)
    assert set(metadata.features) < set(FULL_FEATURES[detector])
    dumped = metadata.model_dump_json()
    assert "calibration_guard_windows" not in dumped
    assert "guard_eligible_windows" not in dumped
    validate_ml_only(model_dir, metadata)

    attack = root / "runs" / f"{detector}-at0"
    kwargs = {"level": "suspicion"} if detector == "D5" else {}
    snapshots = snapshots_for_run(detector, model_dir, attack, metadata, **kwargs)
    assert snapshots
    assert not any(
        name.startswith("l0_") for snapshot in snapshots for name in snapshot.features
    )
    events = score_two_component(model_dir, snapshots, **kwargs)
    assert len(events) == len(snapshots)
    assert all(event.is_alert == (event.score >= event.threshold) for event in events)

    if detector == "D3":
        profile = load_brute_profile(model_dir / "baseline.json")
    elif detector == "D6":
        profile = load_lateral_profile(model_dir / "lateral_baseline.json")
    elif detector == "D7":
        profile = load_dns_profile(model_dir / "dns_baseline.json")
    else:
        profile = load_profile(model_dir / "baseline.json")
    assert profile.feature_set_version == ML_ONLY_CONTRACT


@pytest.mark.parametrize("detector", sorted(FULL_FEATURES))
def test_low_count_single_event_windows_are_scored_without_guards(
    tmp_path: Path, detector: str
) -> None:
    root, _split, model_dir, metadata = _ml_only_fixture(tmp_path, detector)
    low_count = write_run(
        root / "runs",
        f"{detector}-single",
        detector,
        kind="benign",
        variant="browsing",
        start=BASE_TS + 900000,
        duration=10.0,
        step=30.0,
    )
    kwargs = {"level": "suspicion"} if detector == "D5" else {}
    snapshots = snapshots_for_run(detector, model_dir, low_count, metadata, **kwargs)
    assert snapshots
    events = score_two_component(model_dir, snapshots, **kwargs)
    assert len(events) == len(snapshots)
    assert all(event.is_alert == (event.score >= event.threshold) for event in events)


def test_rule_logs_do_not_mutate_ml_only_features_or_scores(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root, _split, model_dir, metadata = _ml_only_fixture(tmp_path, "D2")
    source = root / "runs" / "D2-at0"
    clean = root / "runs" / "clean"
    dirty = root / "runs" / "dirty"
    shutil.copytree(source, clean)
    shutil.copytree(source, dirty)
    (clean / "run.json").write_text(
        (clean / "run.json").read_text(encoding="utf-8").replace(
            "D2-at0", "clean"
        ),
        encoding="utf-8",
    )
    (dirty / "run.json").write_text(
        (dirty / "run.json").read_text(encoding="utf-8").replace(
            "D2-at0", "dirty"
        ),
        encoding="utf-8",
    )
    (dirty / "notice.jsonl").write_text(
        json.dumps(
            {
                "ts": BASE_TS + 10000,
                "uid": "n1",
                "src": "10.88.0.20",
                "note": "NDR::Port_Scan",
            }
        )
        + "\n",
        encoding="utf-8",
    )
    (dirty / "eve.jsonl").write_text(
        json.dumps(
            {
                "ts": BASE_TS + 10001,
                "timestamp": "2026-02-02T04:00:01Z",
                "event_type": "alert",
                "src_ip": "10.88.0.20",
                "dest_ip": "10.77.0.10",
                "alert": {
                    "signature_id": 1,
                    "category": "attempted-admin",
                    "severity": 2,
                },
            }
        )
        + "\n",
        encoding="utf-8",
    )

    from ndr.features.layer0 import Layer0Index

    def fail_layer0(*_args, **_kwargs):
        raise AssertionError("ML-only snapshots loaded rule logs")

    monkeypatch.setattr(Layer0Index, "from_run_dir", fail_layer0)
    clean_snapshots = snapshots_for_run("D2", model_dir, clean, metadata)
    dirty_snapshots = snapshots_for_run("D2", model_dir, dirty, metadata)
    assert [snapshot.features for snapshot in clean_snapshots] == [
        snapshot.features for snapshot in dirty_snapshots
    ]
    clean_events = score_two_component(model_dir, clean_snapshots)
    dirty_events = score_two_component(model_dir, dirty_snapshots)
    shape = lambda events: [
        (event.score, event.threshold, event.is_alert, event.rarity)
        for event in events
    ]
    assert shape(clean_events) == shape(dirty_events)


def test_iforest_only_diagnostic_and_packaged_m1_fallback(tmp_path: Path) -> None:
    root, _split, model_dir, metadata = _ml_only_fixture(tmp_path, "D2")
    attack = root / "runs" / "D2-at0"
    snapshots = snapshots_for_run("D2", model_dir, attack, metadata)
    combined = score_two_component(model_dir, snapshots)
    diagnostic = score_two_component(model_dir, snapshots, iforest_only=True)
    assert combined and diagnostic
    assert all(event.model.type == "classification" for event in combined)
    assert all(event.model.type == "anomaly" for event in diagnostic)
    assert all(
        event.is_alert == (event.score >= event.threshold) for event in diagnostic
    )

    fallback_dir = tmp_path / "fallback"
    benign, attacks, calibration = build_training_corpus(
        tmp_path / "fallback-runs", "D2"
    )
    fallback = train_lab_detector(
        "D2",
        RunSplit(train=benign + attacks, calibration=calibration, report=[]),
        fallback_dir,
        fp_budget_per_day=1000.0,
        ml_only=True,
        iforest_only=True,
    )
    assert fallback.scorer == IFOREST_SCORER
    assert fallback.calibration["m"] == 1
    assert fallback.training["iforest_only"] is True
    assert fallback.training["supervised_supported"] is False
    assert not (fallback_dir / "supervised.joblib").exists()
    validate_ml_only(fallback_dir, fallback)
    packaged = score_two_component(
        fallback_dir, snapshots_for_run("D2", fallback_dir, attack, fallback)
    )
    assert packaged and all(
        event.is_alert == (event.score >= event.threshold) for event in packaged
    )

    legacy = tmp_path / "legacy"
    train_detector_fixture(legacy, "D2")
    with pytest.raises(ValueError, match="zeek-ml-v1"):
        score_two_component(legacy, snapshots, iforest_only=True)


@pytest.mark.parametrize(
    ("detector", "iforest_only", "m"),
    [("D2", False, 2), ("D2", True, 1), ("D5", False, 2)],
)
def test_recalibration_preserves_ml_contract_and_m1_separately(
    tmp_path: Path, detector: str, iforest_only: bool, m: int
) -> None:
    root, _split, model_dir, metadata = _ml_only_fixture(
        tmp_path, detector, iforest_only=iforest_only
    )
    target = write_target_runs(tmp_path / "target", detector, ("b1", "b2", "b3", "b4"))
    out = tmp_path / "recalibrated"
    updated = recalibrate_model(model_dir, target, out, fp_budget_per_day=1000.0)

    assert updated.training["ml_contract"] == ML_ONLY_CONTRACT
    assert updated.feature_set_version == ML_ONLY_CONTRACT
    assert updated.features == metadata.features
    assert updated.scorer == metadata.scorer
    assert updated.calibration["m"] == m
    assert updated.training["components"] == m
    assert updated.training["calibration_source"] == "target"
    assert updated.calibration_source == "target"
    assert updated.stage == "staging"
    assert updated.training["iforest_runs"] == ["b1"]
    assert updated.training["calibration_runs"] == ["b2", "b3", "b4"]
    dumped = updated.model_dump_json()
    assert "calibration_guard_windows" not in dumped
    assert "guard_eligible_windows" not in dumped
    validate_ml_only(out, updated)
    if m == 1:
        assert not (out / "supervised.joblib").exists()
        assert not (out / "calibration_supervised.npz").exists()
    else:
        supervised = (
            "supervised_suspicion.joblib"
            if detector == "D5"
            else "supervised.joblib"
        )
        calibration = (
            "calibration_suspicion_supervised.npz"
            if detector == "D5"
            else "calibration_supervised.npz"
        )
        assert (out / supervised).is_file()
        assert (out / calibration).is_file()

    attack = root / "runs" / f"{detector}-at0"
    kwargs = {"level": "suspicion"} if detector == "D5" else {}
    snapshots = snapshots_for_run(detector, out, attack, updated, **kwargs)
    assert snapshots
    events = score_two_component(out, snapshots, **kwargs)
    assert all(event.is_alert == (event.score >= event.threshold) for event in events)


def test_old_target_artifact_is_not_upgraded_by_stamping_marker(
    tmp_path: Path,
) -> None:
    legacy = tmp_path / "legacy"
    train_detector_fixture(legacy, "D2")
    target = write_target_runs(tmp_path / "target", "D2", ("b1", "b2", "b3"))
    old_target = tmp_path / "old-target"
    metadata = recalibrate_model(legacy, target, old_target, fp_budget_per_day=1000.0)
    assert "ml_contract" not in metadata.training

    stamped = tmp_path / "stamped"
    shutil.copytree(old_target, stamped)
    payload = json.loads((stamped / "metadata.json").read_text(encoding="utf-8"))
    payload["training"]["ml_contract"] = ML_ONLY_CONTRACT
    (stamped / "metadata.json").write_text(
        json.dumps(payload), encoding="utf-8"
    )
    stamped_meta = type(metadata).model_validate(payload)
    with pytest.raises(ValueError, match="feature_set_version|feature list"):
        validate_ml_only(stamped, stamped_meta)
    with pytest.raises(ValueError, match="feature_set_version|feature list"):
        recalibrate_model(stamped, target, tmp_path / "stamped-out")


def test_ml_only_training_falls_back_when_no_matched_positives(
    tmp_path: Path,
) -> None:
    root = tmp_path / "no-positive"
    benign, attacks, calibration = build_training_corpus(root / "runs", "D2")
    for attack in attacks:
        manifest = json.loads((attack / "run.json").read_text(encoding="utf-8"))
        manifest["attacker_ip"] = "10.99.99.99"
        (attack / "run.json").write_text(
            json.dumps(manifest), encoding="utf-8"
        )
    metadata = train_lab_detector(
        "D2",
        RunSplit(train=benign + attacks, calibration=calibration, report=[]),
        root / "model",
        fp_budget_per_day=1000.0,
        ml_only=True,
    )
    assert metadata.scorer == IFOREST_SCORER
    assert metadata.calibration["m"] == 1
    assert metadata.training["iforest_only"] is True
    assert metadata.training["supervised_supported"] is False
    assert "supervised candidate unavailable" in metadata.training["fallback_reason"]
    assert not (root / "model" / "supervised.joblib").exists()
    validate_ml_only(root / "model", metadata)


def test_artifact_rejection_and_runtime_mixed_root(tmp_path: Path) -> None:
    root, _split, model_dir, metadata = _ml_only_fixture(tmp_path, "D2")
    validate_ml_only(model_dir, metadata)

    def tampered(name: str):
        copy = tmp_path / name
        shutil.copytree(model_dir, copy)
        return copy, json.loads((copy / "metadata.json").read_text(encoding="utf-8"))

    for name, mutate, match in [
        (
            "bad-contract",
            lambda d: d["training"].__setitem__("ml_contract", "old"),
            "ml_contract",
        ),
        (
            "bad-version",
            lambda d: d.__setitem__("feature_set_version", "v0.8.0"),
            "feature_set_version",
        ),
        (
            "bad-features",
            lambda d: d.__setitem__("features", ["l0_heuristic"] * len(d["features"])),
            "feature list",
        ),
    ]:
        copy, payload = tampered(name)
        mutate(payload)
        (copy / "metadata.json").write_text(
            json.dumps(payload), encoding="utf-8"
        )
        bad = type(metadata).model_validate(payload)
        with pytest.raises(ValueError, match=match):
            validate_ml_only(copy, bad)

    missing_component = tmp_path / "missing-component"
    shutil.copytree(model_dir, missing_component)
    (missing_component / "supervised.joblib").unlink()
    with pytest.raises(ValueError, match="missing or empty component artifact"):
        validate_ml_only(missing_component, metadata)

    missing_profile = tmp_path / "missing-profile"
    shutil.copytree(model_dir, missing_profile)
    (missing_profile / "baseline.json").unlink()
    with pytest.raises(ValueError, match="missing baseline.json"):
        validate_ml_only(missing_profile, metadata)

    legacy = tmp_path / "legacy"
    train_detector_fixture(legacy, "D2")
    legacy_meta = type(metadata).model_validate_json(
        (legacy / "metadata.json").read_text(encoding="utf-8")
    )
    with pytest.raises(ValueError, match="ml_contract"):
        validate_ml_only(legacy, legacy_meta)

    mixed_splits = tmp_path / "mixed-runs"
    build_training_corpus(mixed_splits, "D2")
    with pytest.raises(ValueError, match="mixed legacy and zeek-ml-v1"):
        run_infer(
            mixed_splits,
            tmp_path / "mixed-out",
            {"scan": model_dir, "brute": legacy},
        )
    with pytest.raises(ValueError, match="export-elk"):
        run_infer(
            root / "runs",
            tmp_path / "elk-out",
            {"scan": model_dir},
            export_elk=True,
        )

    summary = run_infer(
        root / "runs",
        tmp_path / "ml-out",
        {"scan": model_dir},
    )
    assert summary["ml_contract"] == ML_ONLY_CONTRACT
    assert summary["exported_alerts"] == 0
    assert summary["total_detections"] > 0
    alerts = [
        json.loads(line)
        for line in (tmp_path / "ml-out" / "alerts.jsonl")
        .read_text(encoding="utf-8")
        .splitlines()
        if line
    ]
    assert len(alerts) == summary["total_alerts"]


def test_train_lab_models_ml_only_writes_versioned_manifest(tmp_path: Path) -> None:
    root = tmp_path / "runs"
    benign, attacks, calibration = build_training_corpus(root, "D6")
    splits = tmp_path / "splits.json"
    splits.write_text(
        json.dumps(
            {
                "D6": {
                    "train": [path.name for path in benign + attacks],
                    "calibration": [path.name for path in calibration],
                    "report": [],
                }
            }
        ),
        encoding="utf-8",
    )
    out = tmp_path / "models"
    manifest = train_lab_models(root, splits, out, ml_only=True)
    entry = manifest["models"]["lateral"]
    assert entry["ml_contract"] == ML_ONLY_CONTRACT
    assert entry["scorer"] == TWO_COMPONENT_SCORER
    assert entry["supervised_supported"] is True
    metadata = ModelMetadata.model_validate_json(
        (out / "lateral" / "metadata.json").read_text(encoding="utf-8")
    )
    assert metadata.training["splits_sha256"] == manifest["splits_sha256"]
    validate_ml_only(out / "lateral", metadata)
    assert (out / "SHA256SUMS").is_file()


def test_ml_only_labels_respect_entity_and_window_overlap() -> None:
    attack = GroundTruthRun.model_validate(
        {
            "run_id": "attack-1",
            "scenario": "port_scan",
            "kind": "attack",
            "variant": "nmap_fast",
            "start_ts": "2026-03-01T10:00:00Z",
            "end_ts": "2026-03-01T10:05:00Z",
            "attacker_ip": "10.88.0.20",
            "victim_ip": "10.77.0.10",
            "tool": "synthetic",
            "expected_detection": ["D2"],
        }
    )

    def snapshot(src: str, start: str, end: str) -> FeatureSnapshot:
        return FeatureSnapshot(
            snapshot_id=f"snap-{src}-{start}",
            feature_set_version=ML_ONLY_CONTRACT,
            window=Window(
                start=start,
                end=end,
                size_sec=300,
                type="tumbling",
            ),
            entity=Entity(src_ip=src),
            features={},
        )

    assert _ml_only_row_label(
        snapshot("10.88.0.20", "2026-03-01T10:02:00Z", "2026-03-01T10:07:00Z"),
        [attack],
    ) == (1, "nmap_fast")
    assert _ml_only_row_label(
        snapshot("10.88.0.20", "2026-03-01T10:10:00Z", "2026-03-01T10:15:00Z"),
        [attack],
    ) == (0, None)
    assert _ml_only_row_label(
        snapshot("10.77.0.11", "2026-03-01T10:02:00Z", "2026-03-01T10:07:00Z"),
        [attack],
    ) == (0, None)


def _d6_snapshot(src: str, start: float, end: float) -> FeatureSnapshot:
    return FeatureSnapshot(
        snapshot_id=f"snap-d6-{src}-{int(start)}",
        feature_set_version=ML_ONLY_CONTRACT,
        window=Window(
            start=datetime.fromtimestamp(start, UTC),
            end=datetime.fromtimestamp(end, UTC),
            size_sec=int(end - start),
            type="sliding",
        ),
        entity=Entity(src_ip=src),
        features={},
    )


def _d6_run(
    root: Path,
    run_id: str,
    variant: str,
    *,
    start: float = BASE_TS,
    duration: float = 10.0,
    step: float | None = None,
    attack: bool = True,
    source: str | None = None,
) -> tuple[GroundTruthRun, Path]:
    run_dir = write_run(
        root,
        run_id,
        "D6",
        kind="attack" if attack else "benign",
        variant=variant,
        start=start,
        duration=duration,
        attack=attack,
        source=source,
        step=step,
    )
    run = GroundTruthRun.model_validate_json(
        (run_dir / "run.json").read_text(encoding="utf-8")
    )
    return run, run_dir


def _d6_template(run_dir: Path, name: str) -> dict:
    line = next(
        line
        for line in (run_dir / f"{name}.jsonl").read_text(
            encoding="utf-8"
        ).splitlines()
        if line.strip()
    )
    return json.loads(line)


def _write_jsonl(path: Path, records: list[dict]) -> None:
    path.write_text(
        "".join(json.dumps(record) + "\n" for record in records),
        encoding="utf-8",
    )


def test_d6_ml_only_label_requires_in_run_correlated_evidence(
    tmp_path: Path,
) -> None:
    root = tmp_path / "runs"
    attack, attack_dir = _d6_run(root, "D6-rpc", "psexec")
    events = load_lateral_events(attack_dir)
    snapshot = _d6_snapshot(ATTACK_SRC, BASE_TS, BASE_TS + 600)

    # Direct RPC behavior from the same run, source, victim and window.
    assert _ml_only_row_label(
        snapshot,
        [attack],
        detector="D6",
        current_run=attack,
        current_events=events,
    ) == (1, "psexec")

    # Same-source overlapping benign SMB uploads are not execution evidence.
    rpc_template = _d6_template(attack_dir, "dce_rpc")
    mapping = _d6_template(attack_dir, "smb_mapping")
    file_event = _d6_template(attack_dir, "smb_files")
    mapping.update(
        ts=BASE_TS + 1,
        path="\\\\10.77.0.10\\share",
        uid="M-upload",
    )
    file_event.update(
        ts=BASE_TS + 2,
        path="\\\\10.77.0.10\\share",
        name="upload-deadbeef.txt",
        action="SMB::FILE_OPEN",
        size=12,
        uid="F-upload",
    )
    _write_jsonl(attack_dir / "smb_mapping.jsonl", [mapping])
    _write_jsonl(attack_dir / "smb_files.jsonl", [file_event])
    _write_jsonl(attack_dir / "dce_rpc.jsonl", [])
    assert _ml_only_row_label(
        snapshot,
        [attack],
        detector="D6",
        current_run=attack,
        current_events=load_lateral_events(attack_dir),
    ) is None

    # Wrong peer RPC (source or victim) is not corroboration either.
    for run_id, field, value in (
        ("D6-wrong-src", "id.orig_h", "10.99.0.9"),
        ("D6-wrong-dst", "id.resp_h", "10.99.0.9"),
    ):
        wrong_run, wrong_dir = _d6_run(
            root, run_id, "psexec", start=BASE_TS + 20000
        )
        rpc = dict(rpc_template)
        rpc.update(ts=BASE_TS + 20002)
        rpc[field] = value
        _write_jsonl(wrong_dir / "dce_rpc.jsonl", [rpc])
        assert _ml_only_row_label(
            _d6_snapshot(ATTACK_SRC, BASE_TS + 20000, BASE_TS + 20600),
            [wrong_run],
            detector="D6",
            current_run=wrong_run,
            current_events=load_lateral_events(wrong_dir),
        ) is None

    # Unrelated entities and benign administrative operations stay eligible
    # negatives instead of being excluded or promoted.
    assert _ml_only_row_label(
        _d6_snapshot("10.77.0.99", BASE_TS, BASE_TS + 600),
        [attack],
        detector="D6",
        current_run=attack,
        current_events=load_lateral_events(attack_dir),
    ) == (0, None)
    benign, benign_dir = _d6_run(
        root,
        "D6-benign",
        "browsing",
        start=BASE_TS,
        attack=False,
        source=BENIGN_SRC,
    )
    assert _ml_only_row_label(
        _d6_snapshot(BENIGN_SRC, BASE_TS, BASE_TS + 600),
        [attack, benign],
        detector="D6",
        current_run=benign,
        current_events=load_lateral_events(benign_dir),
    ) == (0, None)


def test_d6_ml_only_label_requires_event_inside_run_and_window(
    tmp_path: Path,
) -> None:
    root = tmp_path / "runs"
    # RPC inside the run but before the snapshot window that overlaps the run.
    attack, attack_dir = _d6_run(
        root,
        "D6-late-window",
        "psexec",
        start=BASE_TS,
        duration=1800.0,
        step=1800.0,
    )
    assert _ml_only_row_label(
        _d6_snapshot(ATTACK_SRC, BASE_TS + 600, BASE_TS + 1200),
        [attack],
        detector="D6",
        current_run=attack,
        current_events=load_lateral_events(attack_dir),
    ) is None

    # RPC inside the window but after the run interval.
    attack2, attack2_dir = _d6_run(
        root, "D6-late-event", "psexec", start=BASE_TS + 20000
    )
    rpc = _d6_template(attack2_dir, "dce_rpc")
    rpc.update(ts=BASE_TS + 20000 + 20, uid="R-late")
    _write_jsonl(attack2_dir / "dce_rpc.jsonl", [rpc])
    assert _ml_only_row_label(
        _d6_snapshot(ATTACK_SRC, BASE_TS + 20000, BASE_TS + 20600),
        [attack2],
        detector="D6",
        current_run=attack2,
        current_events=load_lateral_events(attack2_dir),
    ) is None


def test_d6_ml_only_label_respects_current_run_identity(
    tmp_path: Path,
) -> None:
    root = tmp_path / "runs"
    run_a, dir_a = _d6_run(
        root, "D6-a", "psexec", start=BASE_TS, duration=20.0, step=20.0
    )
    run_b, dir_b = _d6_run(
        root,
        "D6-b",
        "smbexec",
        start=BASE_TS + 15.0,
        duration=20.0,
        step=20.0,
    )
    events_a = load_lateral_events(dir_a)
    events_b = load_lateral_events(dir_b)
    overlapping = _d6_snapshot(ATTACK_SRC, BASE_TS, BASE_TS + 600)

    assert _ml_only_row_label(
        overlapping,
        [run_a, run_b],
        detector="D6",
        current_run=run_a,
        current_events=events_a,
    ) == (1, "psexec")
    assert _ml_only_row_label(
        overlapping,
        [run_a, run_b],
        detector="D6",
        current_run=run_b,
        current_events=events_b,
    ) == (1, "smbexec")

    # A window from run A's folder that overlaps only run B must not inherit
    # run B's variant, and overlapping unverifiable traffic is not negative.
    b_only = _d6_snapshot(ATTACK_SRC, BASE_TS + 25.0, BASE_TS + 625.0)
    assert _ml_only_row_label(
        b_only,
        [run_a, run_b],
        detector="D6",
        current_run=run_a,
        current_events=events_a,
    ) is None

    # A benign-run snapshot overlapping a same-source attack run is likewise
    # excluded instead of becoming a negative label.
    benign, benign_dir = _d6_run(
        root,
        "D6-benign-overlap",
        "browsing",
        start=BASE_TS,
        duration=20.0,
        step=20.0,
        attack=False,
        source=ATTACK_SRC,
    )
    assert _ml_only_row_label(
        overlapping,
        [run_a, run_b],
        detector="D6",
        current_run=benign,
        current_events=load_lateral_events(benign_dir),
    ) is None


def test_d6_smb_only_label_requires_matching_share_records(
    tmp_path: Path,
) -> None:
    root = tmp_path / "runs"
    attack, attack_dir = _d6_run(
        root, "D6-smb", "smb_valid_account", duration=20.0
    )
    mapping = _d6_template(attack_dir, "smb_mapping")
    file_event = _d6_template(attack_dir, "smb_files")
    ipc = dict(
        mapping,
        ts=BASE_TS + 1,
        path="\\\\10.77.0.10\\IPC$",
        uid="M-ipc",
    )
    share = dict(
        mapping,
        ts=BASE_TS + 2,
        path="\\\\10.77.0.10\\share",
        uid="M-share",
    )
    share_file = dict(
        file_event,
        ts=BASE_TS + 3,
        path="\\\\10.77.0.10\\share",
        name="<share_root>",
        action="SMB::FILE_OPEN",
        size=0,
        uid="F-share",
    )
    _write_jsonl(attack_dir / "smb_mapping.jsonl", [ipc, share])
    _write_jsonl(attack_dir / "smb_files.jsonl", [share_file])
    _write_jsonl(attack_dir / "dce_rpc.jsonl", [])
    snapshot = _d6_snapshot(ATTACK_SRC, BASE_TS, BASE_TS + 600)
    assert _ml_only_row_label(
        snapshot,
        [attack],
        detector="D6",
        current_run=attack,
        current_events=load_lateral_events(attack_dir),
    ) == (1, "smb_valid_account")

    # Only IPC$ pipe mapping is not a relevant share record.
    _write_jsonl(attack_dir / "smb_mapping.jsonl", [ipc])
    _write_jsonl(attack_dir / "smb_files.jsonl", [])
    assert _ml_only_row_label(
        snapshot,
        [attack],
        detector="D6",
        current_run=attack,
        current_events=load_lateral_events(attack_dir),
    ) is None

    # Same share record with the wrong victim peer is not corroboration.
    wrong = dict(share)
    wrong["id.resp_h"] = "10.77.0.99"
    _write_jsonl(attack_dir / "smb_mapping.jsonl", [wrong])
    assert _ml_only_row_label(
        snapshot,
        [attack],
        detector="D6",
        current_run=attack,
        current_events=load_lateral_events(attack_dir),
    ) is None


def test_d6_ml_only_refusal_reports_skipped_without_aborting_batch(
    tmp_path: Path,
) -> None:
    root = tmp_path / "runs"
    d2_benign, d2_attacks, d2_calibration = build_training_corpus(
        root, "D2"
    )
    d6_benign, d6_attacks, d6_calibration = build_training_corpus(
        root, "D6"
    )
    for attack in d6_attacks:
        # Archived train attack folders only contain unrelated share traffic.
        (attack / "dce_rpc.jsonl").write_text("", encoding="utf-8")
    d6_split = RunSplit(
        train=d6_benign + d6_attacks,
        calibration=d6_calibration,
        report=[],
    )
    with pytest.raises(
        LabTrainingRefused,
        match=r"D6: supervised model unavailable.*corroborated positive",
    ):
        train_lab_detector(
            "D6", d6_split, tmp_path / "direct-d6", ml_only=True
        )
    assert not (tmp_path / "direct-d6").exists()

    existing = tmp_path / "existing-d6"
    existing.mkdir()
    metadata_path = existing / "metadata.json"
    metadata_path.write_text("existing bundle", encoding="utf-8")
    with pytest.raises(ValueError, match="D6 model directory must be empty"):
        train_lab_detector("D6", d6_split, existing, ml_only=True)
    assert metadata_path.read_text(encoding="utf-8") == "existing bundle"

    explicit_iforest = train_lab_detector(
        "D6",
        d6_split,
        tmp_path / "iforest-d6",
        fp_budget_per_day=1000.0,
        ml_only=True,
        iforest_only=True,
    )
    assert explicit_iforest.scorer == IFOREST_SCORER
    assert explicit_iforest.calibration["m"] == 1
    assert explicit_iforest.training["iforest_only"] is True
    assert explicit_iforest.training["supervised_supported"] is False
    assert not (tmp_path / "iforest-d6" / "supervised.joblib").exists()
    validate_ml_only(tmp_path / "iforest-d6", explicit_iforest)

    splits = tmp_path / "splits.json"
    splits.write_text(
        json.dumps(
            {
                "D2": {
                    "train": [
                        path.name for path in d2_benign + d2_attacks
                    ],
                    "calibration": [path.name for path in d2_calibration],
                    "report": [],
                },
                "D6": {
                    "train": [
                        path.name for path in d6_benign + d6_attacks
                    ],
                    "calibration": [path.name for path in d6_calibration],
                    "report": [],
                },
            }
        ),
        encoding="utf-8",
    )
    out = tmp_path / "models"
    manifest = train_lab_models(root, splits, out, ml_only=True)
    lateral = manifest["models"]["lateral"]
    assert lateral["status"] == "skipped"
    assert "D6" in lateral["reason"]
    assert "supervised model unavailable" in lateral["reason"]
    assert "corroborated positive windows" in lateral["reason"]
    assert not (out / "lateral").exists()
    assert manifest["models"]["scan"]["scorer"] == TWO_COMPONENT_SCORER
    assert (out / "scan" / "metadata.json").is_file()
    assert (out / "SHA256SUMS").is_file()


def test_d1_ml_only_reuses_anomaly_with_contract_marker(tmp_path: Path) -> None:
    from ndr.synth.generate import generate
    from ndr.splits import ordered_split

    corpus = tmp_path / "d1"
    generate(out_dir=corpus, seed=7, benign_runs=48, attack_runs=2)
    model_dir = tmp_path / "anomaly"
    metadata = train_lab_detector(
        "D1",
        ordered_split(corpus),
        model_dir,
        fp_budget_per_day=5.0,
        ml_only=True,
    )
    assert metadata.training["ml_contract"] == ML_ONLY_CONTRACT
    assert metadata.training["corroboration_only"] is True
    assert metadata.feature_set_version == ML_ONLY_CONTRACT
    assert metadata.scorer == IFOREST_SCORER
    assert load_profile(model_dir / "baseline.json").feature_set_version == (
        ML_ONLY_CONTRACT
    )
    validate_ml_only(model_dir, metadata)

    run_dir = sorted(
        path.parent
        for path in corpus.glob("*/run.json")
        if json.loads(path.read_text(encoding="utf-8"))["kind"] == "benign"
    )[0]
    events = score_snapshots(
        "D1",
        run_dir.parent,
        model_dir,
        tmp_path / "d1.jsonl",
    )
    assert events
    assert all(event.rule.id == "NDR-ML-ANOM-001" for event in events)

    one_run = tmp_path / "d1-runs"
    one_run.mkdir()
    (one_run / "benign-0").symlink_to(run_dir.resolve())
    summary = run_infer(
        one_run, tmp_path / "d1-infer", {"anomaly": model_dir}
    )
    assert summary["ml_contract"] == ML_ONLY_CONTRACT
    assert summary["total_detections"] > 0
    assert summary["total_alerts"] == 0

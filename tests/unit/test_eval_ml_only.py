from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

import ndr.eval_ml_only as eval_ml_only
from ndr.contracts import (
    DetectionEvent,
    Entity,
    FeatureSnapshot,
    GroundTruthRun,
    ModelInfo,
    ModelMetadata,
    Rarity,
    RuleInfo,
    Window,
)
from ndr.eval_ml_only import (
    MISSING_EVIDENCE,
    ML_CONTRACT,
    ML_DETECTORS,
    evaluate_ml_only,
)
from ndr.two_component import (
    IFOREST_SCORER,
    TWO_COMPONENT_SCORER,
    ml_only_features,
)

DAY = datetime(2026, 3, 2, tzinfo=UTC).timestamp()
HOUR = 3600.0
VICTIM = "10.77.0.10"
BENIGN_SRC = "10.77.0.11"
ATTACK_SRC = "10.88.0.20"
MODEL_KEY = "beacon"
DETECTOR = "D5"


def _iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, UTC).isoformat()


def _write_run(
    root: Path,
    run_id: str,
    *,
    kind: str,
    variant: str,
    start: float,
    duration: float,
) -> Path:
    run_dir = root / run_id
    run_dir.mkdir(parents=True)
    record = GroundTruthRun(
        run_id=run_id,
        scenario="benign" if kind == "benign" else "c2_beaconing",
        kind=kind,
        variant=variant,
        start_ts=_iso(start),
        end_ts=_iso(start + duration),
        attacker_ip=ATTACK_SRC if kind == "attack" else None,
        victim_ip=VICTIM,
        tool="synthetic_lab",
        source="lab-v3",
        expected_detection=[DETECTOR] if kind == "attack" else [],
        notes="evasive=true" if kind == "attack" else "",
    )
    (run_dir / "run.json").write_text(
        record.model_dump_json(), encoding="utf-8"
    )
    return run_dir


def _append(path: Path, payloads: list[dict]) -> None:
    with path.open("a", encoding="utf-8") as handle:
        for payload in payloads:
            handle.write(json.dumps(payload) + "\n")


def _notice(ts: float, src: str, note: str) -> dict:
    return {
        "ts": ts,
        "uid": f"n-{int(ts)}",
        "src": src,
        "dst": VICTIM,
        "note": note,
    }


def _eve(ts: float, src: str) -> dict:
    return {
        "ts": ts,
        "timestamp": _iso(ts),
        "event_type": "alert",
        "src_ip": src,
        "dest_ip": VICTIM,
        "alert": {
            "signature": "TEST archived alert",
            "signature_id": 1,
            "category": "Test",
            "severity": 2,
        },
    }


def _write_contract_artifacts(model_dir: Path, *, iforest_only: bool) -> None:
    for level in ("suspicion", "confirmed"):
        if not iforest_only:
            (model_dir / f"supervised_{level}.joblib").write_bytes(b"dummy")
            (model_dir / f"calibration_{level}_supervised.npz").write_bytes(
                b"dummy"
            )
        (model_dir / f"iforest_{level}.joblib").write_bytes(b"dummy")
        (model_dir / f"calibration_{level}_iforest.npz").write_bytes(b"dummy")
    (model_dir / "baseline.json").write_text(
        json.dumps(
            {
                "feature_set_version": ML_CONTRACT,
                "port_counts": {},
                "total_conns": 0,
                "num_ports": 0,
                "host_pairs": [],
            }
        ),
        encoding="utf-8",
    )


def _build_fixture(tmp_path: Path) -> dict[str, Path]:
    runs_root = tmp_path / "corpus"
    runs_root.mkdir()
    sections: dict[str, list[str]] = {
        "train": [],
        "calibration": [],
        "report": [],
    }
    train_runs = [
        ("train-benign-a", "benign", "browsing", DAY + 8 * HOUR, 1800),
        ("train-benign-b", "benign", "browsing", DAY + 9 * HOUR, 1800),
        ("train-attack-a", "attack", "beacon_https", DAY + 12 * HOUR, 900),
        ("train-attack-b", "attack", "beacon_jitter", DAY + 13 * HOUR, 900),
    ]
    for run_id, kind, variant, start, duration in train_runs:
        _write_run(
            runs_root, run_id, kind=kind, variant=variant,
            start=start, duration=duration,
        )
        sections["train"].append(run_id)
    for index in range(2):
        run_id = f"cal-benign-{index}"
        _write_run(
            runs_root, run_id, kind="benign", variant="browsing",
            start=DAY + (2 + index) * 86400 + 8 * HOUR, duration=86400,
        )
        sections["calibration"].append(run_id)

    benign_a = _write_run(
        runs_root, "report-benign-a", kind="benign", variant="browsing",
        start=DAY + 6 * 86400 + 8 * HOUR, duration=1800,
    )
    _write_run(
        runs_root, "report-benign-b", kind="benign", variant="browsing",
        start=DAY + 6 * 86400 + 9 * HOUR, duration=1800,
    )
    attack_a = _write_run(
        runs_root, "report-attack-a", kind="attack", variant="beacon_https",
        start=DAY + 6 * 86400 + 12 * HOUR, duration=900,
    )
    _write_run(
        runs_root, "report-attack-b", kind="attack",
        variant="beacon_jitter",
        start=DAY + 6 * 86400 + 13 * HOUR, duration=900,
    )
    sections["report"].extend(
        ["report-benign-a", "report-benign-b", "report-attack-a",
         "report-attack-b"]
    )
    report_day = DAY + 6 * 86400
    _append(
        benign_a / "notice.jsonl",
        [_notice(report_day + 8 * HOUR + 60, BENIGN_SRC, "NDR::C2_Beacon")],
    )
    _append(
        benign_a / "eve.jsonl",
        [_eve(report_day + 8 * HOUR + 120, BENIGN_SRC)],
    )
    _append(
        attack_a / "notice.jsonl",
        [_notice(report_day + 12 * HOUR + 60, ATTACK_SRC, "NDR::C2_Beacon")],
    )
    _append(
        attack_a / "eve.jsonl",
        [_eve(report_day + 12 * HOUR + 120, ATTACK_SRC)],
    )

    splits_path = tmp_path / "splits.json"
    splits_path.write_text(
        json.dumps({DETECTOR: sections}, indent=2) + "\n",
        encoding="utf-8",
    )

    models_root = tmp_path / "models"
    model_dir = models_root / MODEL_KEY
    model_dir.mkdir(parents=True)
    metadata = ModelMetadata(
        model_name=MODEL_KEY,
        version="zeek-ml-v1-test",
        created_at=datetime(2026, 12, 21, tzinfo=UTC),
        feature_set_version=ML_CONTRACT,
        features=list(ml_only_features(DETECTOR)),
        threshold=0.95,
        normalization={},
        scorer=TWO_COMPONENT_SCORER,
        calibration_source="lab",
        calibration={
            "m": 2.0,
            "levels": {
                "suspicion": {"alpha": 0.01, "benign_windows": 400.0},
                "confirmed": {"alpha": 0.01, "benign_windows": 400.0},
            },
        },
        training={
            "detector": DETECTOR,
            "ml_contract": ML_CONTRACT,
            "runs": [run_id for run_id, *_ in train_runs
                     if run_id.startswith("train-benign")],
            "attack_runs": [run_id for run_id, *_ in train_runs
                            if run_id.startswith("train-attack")],
            "calibration_runs": sections["calibration"],
        },
    )
    (model_dir / "metadata.json").write_text(
        metadata.model_dump_json(indent=2), encoding="utf-8"
    )
    _write_contract_artifacts(model_dir, iforest_only=False)
    splits_sha256 = hashlib.sha256(splits_path.read_bytes()).hexdigest()
    (models_root / "MANIFEST.json").write_text(
        json.dumps(
            {
                "commit": "test-commit",
                "splits_sha256": splits_sha256,
                "models": {
                    MODEL_KEY: {
                        "detector": DETECTOR,
                        "scorer": TWO_COMPONENT_SCORER,
                    }
                },
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    return {
        "runs_root": runs_root,
        "splits_path": splits_path,
        "models": models_root,
        "model_dir": model_dir,
    }


def _fake_snapshots(detector, model_dir, run_dir, metadata=None, *,
                    level=None, popularity_baseline=None):
    manifest = json.loads(
        (Path(run_dir) / "run.json").read_text(encoding="utf-8")
    )
    run_id = manifest["run_id"]
    start = datetime.fromisoformat(
        manifest["start_ts"].replace("Z", "+00:00")
    )
    end = start + timedelta(seconds=300)
    src = manifest["attacker_ip"] or BENIGN_SRC
    return [
        FeatureSnapshot(
            snapshot_id=f"snap-{run_id}-{level}",
            feature_set_version="test",
            window=Window(
                start=start,
                end=end,
                size_sec=300,
                type="tumbling",
            ),
            entity=Entity(
                type="host_pair",
                src_ip=src,
                dst_ip=VICTIM,
                dst_port=443,
                proto="tcp",
            ),
            features={},
            context={"run_id": run_id, "level": level},
        )
    ]


def _fake_detection(
    snapshot: FeatureSnapshot, *, iforest: bool, is_alert: bool
):
    return DetectionEvent(
        timestamp=snapshot.window.end,
        rule=RuleInfo(
            id="NDR-ML-BEACON-001",
            name="ML C2 Beaconing",
            version="zeek-ml-v1-test",
        ),
        model=ModelInfo(
            name="beacon-iforest" if iforest else "beacon",
            version="zeek-ml-v1-test",
            type="anomaly" if iforest else "classification",
        ),
        score=0.99 if is_alert else 0.2,
        threshold=0.95,
        is_alert=is_alert,
        top_features=[],
        entity=snapshot.entity,
        window=snapshot.window,
        uids=[],
        snapshot_id=snapshot.snapshot_id,
        rarity=Rarity(
            p_value=0.001,
            expected_fp_per_day=0.1,
            beyond_benign_range=True,
        ),
    )


@pytest.fixture
def scoring_calls(monkeypatch):
    calls: list[dict] = []

    def fake_score_two_component(
        model_dir,
        snapshots,
        *,
        level=None,
        budget=None,
        iforest_only=False,
    ):
        calls.append(
            {
                "level": level,
                "iforest_only": iforest_only,
                "snapshots": len(snapshots),
            }
        )
        events = []
        for snapshot in snapshots:
            run_id = snapshot.context["run_id"]
            if iforest_only:
                fire = run_id == "report-attack-a"
            else:
                fire = run_id in {
                    "report-attack-a",
                    "report-attack-b",
                    "report-benign-a",
                }
            events.append(
                _fake_detection(
                    snapshot, iforest=iforest_only, is_alert=fire
                )
            )
        return events

    monkeypatch.setattr(
        eval_ml_only, "snapshots_for_run", _fake_snapshots
    )
    monkeypatch.setattr(
        eval_ml_only, "score_two_component", fake_score_two_component
    )
    return calls


def test_diagnostic_metrics_overlap_fp_and_delays(tmp_path: Path, scoring_calls):
    paths = _build_fixture(tmp_path)
    out = tmp_path / "eval.json"
    result = evaluate_ml_only(
        paths["runs_root"], paths["splits_path"], paths["models"], out
    )

    assert result["diagnostic_only"] is True
    assert result["independent"] is False
    assert result["ml_contract"] == ML_CONTRACT
    assert result["provenance"]["splits_sha256"] == (
        hashlib.sha256(paths["splits_path"].read_bytes()).hexdigest()
    )
    assert result["provenance"]["manifest_matches_split"] is True
    assert result["decision"]["overall"] == "hold"
    assert result["decision"]["certified"] is False
    assert result["decision"]["deploy"] is False
    for name in MISSING_EVIDENCE:
        assert result["evidence"]["inputs"][name]["status"] == "missing"

    # Score each D5 level once per arm on the concatenated report rows rather
    # than reloading the model artifacts per run or window.
    assert scoring_calls == [
        {"level": "suspicion", "iforest_only": False, "snapshots": 4},
        {"level": "suspicion", "iforest_only": True, "snapshots": 4},
        {"level": "confirmed", "iforest_only": False, "snapshots": 4},
        {"level": "confirmed", "iforest_only": True, "snapshots": 4},
    ]

    detector = result["detectors"][DETECTOR]
    assert detector["status"] == "evaluated"
    assert detector["levels"] == {"suspicion": 4, "confirmed": 4}
    assert detector["level_alerts"] == {
        "suspicion": {"combined": 3, "iforest": 1},
        "confirmed": {"combined": 3, "iforest": 1},
    }
    arms = detector["arms"]
    assert set(arms) == {
        "ml_combined",
        "ml_iforest",
        "zeek_script",
        "suricata",
        "archived_rules",
    }
    assert detector["rule_log_coverage"] == {
        "report_runs": 4,
        "zeek_notice_runs": 2,
        "suricata_eve_runs": 2,
        "zeek_logs_available_for_all": False,
        "suricata_logs_available_for_all": False,
    }
    assert arms["ml_combined"]["recall"] == 1.0
    assert arms["ml_combined"]["detected"] == 2
    assert arms["ml_combined"]["detections"] == 6
    assert arms["ml_combined"]["alerts"] == 3
    assert arms["ml_combined"]["fp_alerts"] == 1
    assert arms["ml_combined"]["fp_per_day"] == 24.0
    assert arms["ml_combined"]["mttd_sec"] == 300.0
    assert arms["ml_iforest"]["recall"] == 0.5
    assert arms["ml_iforest"]["detected"] == 1
    assert arms["ml_iforest"]["detections"] == 2
    assert arms["ml_iforest"]["alerts"] == 1
    assert arms["ml_iforest"]["fp_alerts"] == 0
    assert arms["ml_iforest"]["fp_per_day"] == 0.0
    assert arms["zeek_script"]["recall"] == 0.5
    assert arms["zeek_script"]["fp_per_day"] == 24.0
    assert arms["zeek_script"]["mttd_sec"] == 60.0
    assert arms["suricata"]["recall"] == 0.5
    assert arms["suricata"]["fp_per_day"] == 24.0
    assert arms["suricata"]["mttd_sec"] == 120.0
    assert arms["archived_rules"]["recall"] == 0.5
    assert arms["archived_rules"]["fp_alerts"] == 2
    assert arms["archived_rules"]["fp_per_day"] == 48.0
    assert arms["archived_rules"]["mttd_sec"] == 60.0

    vs_zeek = detector["comparisons"]["ml_combined_vs_zeek_script"]
    assert vs_zeek["run_overlap"] == {
        "attack_runs": 2,
        "model_detected": 2,
        "reference_detected": 1,
        "both": 1,
        "model_only": 1,
        "reference_only": 0,
        "neither": 0,
        "union": 2,
        "model_only_runs": ["report-attack-b"],
        "reference_only_runs": [],
        "both_runs": ["report-attack-a"],
        "neither_runs": [],
    }
    assert vs_zeek["incremental_tp"]["count"] == 1
    assert vs_zeek["incremental_tp"]["runs"] == ["report-attack-b"]
    assert vs_zeek["incremental_tp"]["rate_of_all_attacks"] == 0.5
    assert vs_zeek["incremental_tp"]["rate_of_all_attacks_ci"] == pytest.approx(
        [0.09452865480086614, 0.9054713451991339]
    )
    assert vs_zeek["incremental_tp"]["rule_missed_attacks"] == 1
    assert vs_zeek["incremental_tp"]["rate_of_rule_missed"] == 1.0
    assert vs_zeek["incremental_tp"]["rate_of_rule_missed_ci"] == (
        pytest.approx([0.20654329147389294, 1.0])
    )
    assert vs_zeek["benign_fp"]["days"] == pytest.approx(1.0 / 24.0)
    assert vs_zeek["benign_fp"]["model_count"] == 1
    assert vs_zeek["benign_fp"]["reference_count"] == 1
    assert vs_zeek["benign_fp"]["model_per_day"] == 24.0
    assert vs_zeek["benign_fp"]["reference_per_day"] == 24.0
    assert vs_zeek["benign_fp"]["delta_per_day"] == 0.0
    assert vs_zeek["benign_fp"]["model_ci"] == pytest.approx(
        [0.6076273916229575, 133.71944138253357]
    )
    assert vs_zeek["delays"]["model_mttd_sec"] == 300.0
    assert vs_zeek["delays"]["reference_mttd_sec"] == 60.0
    assert vs_zeek["delays"]["model_minus_reference_sec"] == 240.0
    assert vs_zeek["delays"]["model_only_mttd_sec"] == 300.0
    assert vs_zeek["delays"]["samples"] == {
        "model_detected": 2,
        "reference_detected": 1,
        "overlap": 1,
        "model_only": 1,
        "reference_only": 0,
    }
    assert vs_zeek["per_run"]["report-attack-a"]["status"] == "both"
    assert vs_zeek["per_run"]["report-attack-a"]["model_delay_sec"] == 300.0
    assert vs_zeek["per_run"]["report-attack-a"]["reference_delay_sec"] == 60.0
    assert vs_zeek["per_run"]["report-attack-b"]["status"] == "model_only"
    assert vs_zeek["per_run"]["report-attack-b"]["reference_delay_sec"] is None

    vs_suricata = detector["comparisons"]["ml_combined_vs_suricata"]
    assert vs_suricata["benign_fp"]["delta_per_day"] == 0.0
    assert vs_suricata["delays"]["model_minus_reference_sec"] == 180.0

    vs_rules = detector["comparisons"]["ml_combined_vs_archived_rules"]
    assert vs_rules["benign_fp"]["model_count"] == 1
    assert vs_rules["benign_fp"]["reference_count"] == 2
    assert vs_rules["benign_fp"]["reference_per_day"] == 48.0
    assert vs_rules["benign_fp"]["delta_per_day"] == -24.0

    vs_iforest = detector["comparisons"]["ml_combined_vs_ml_iforest"]
    assert vs_iforest["run_overlap"]["both_runs"] == ["report-attack-a"]
    assert vs_iforest["run_overlap"]["model_only_runs"] == ["report-attack-b"]
    assert vs_iforest["incremental_tp"]["count"] == 1
    assert vs_iforest["benign_fp"]["delta_per_day"] == 24.0

    # The global arms use the same fixed report support as the D5 detector.
    assert result["arms"]["ml_combined"]["recall"] == 1.0
    assert result["arms"]["ml_combined"]["fp_per_day"] == 24.0
    assert result["arms"]["ml_iforest"]["recall"] == 0.5
    assert result["arms"]["zeek_script"]["fp_per_day"] == 24.0
    assert result["arms"]["suricata"]["fp_per_day"] == 24.0
    assert result["arms"]["archived_rules"]["fp_per_day"] == 48.0
    assert result["comparisons"]["ml_combined_vs_zeek_script"][
        "incremental_tp"
    ]["runs"] == ["report-attack-b"]

    assert json.loads(out.read_text(encoding="utf-8")) == result


def test_decisions_hold_with_missing_evidence_and_d1_unsupported(
    tmp_path: Path, scoring_calls
):
    paths = _build_fixture(tmp_path)
    result = evaluate_ml_only(
        paths["runs_root"],
        paths["splits_path"],
        paths["models"],
        tmp_path / "eval.json",
    )

    assert set(result["decisions"]) == set(ML_DETECTORS)
    for detector in ML_DETECTORS:
        decision = result["decisions"][detector]
        assert decision["decision"] == "hold"
        assert decision["certified"] is False
        assert decision["deploy"] is False
        assert decision["diagnostic_only"] is True
        for reason in (
            "target_benign_missing",
            "independent_labeled_report_missing",
            "probe_missing",
            "volume_missing",
        ):
            assert reason in decision["reasons"]
        assert decision["missing_evidence"] == list(MISSING_EVIDENCE)
    assert "corroboration_only" in result["decisions"]["D1"]["reasons"]
    assert result["detectors"]["D1"]["status"] == "unsupported"
    assert result["detectors"]["D1"]["corroboration_only"] is True
    assert result["detectors"]["D2"]["status"] == "unsupported"
    assert result["detectors"]["D2"]["reason"] == (
        "detector not present in split manifest"
    )
    assert "split_missing" in result["decisions"]["D2"]["reasons"]
    assert result["detectors"][DETECTOR]["status"] == "evaluated"
    assert result["decision"]["reasons"] == [
        "target_benign_missing",
        "independent_labeled_report_missing",
        "probe_missing",
        "volume_missing",
    ]
    assert result["evidence"]["pve_report_files"] == [
        "data/lab-v3/eval/eval.json",
        "data/lab-v3/eval/eval-matched.json",
    ]
    unsupported = {
        entry["detector"] for entry in result["coverage"]["unsupported"]
    }
    assert unsupported == {"D1", "D2", "D3", "D6", "D7"}


def test_m1_iforest_scorer_is_accepted_as_contract_candidate(
    tmp_path: Path, scoring_calls
):
    paths = _build_fixture(tmp_path)
    metadata_path = paths["model_dir"] / "metadata.json"
    metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
    metadata["scorer"] = IFOREST_SCORER
    metadata["calibration"]["m"] = 1.0
    metadata_path.write_text(json.dumps(metadata), encoding="utf-8")
    for name in (
        "supervised_suspicion.joblib",
        "supervised_confirmed.joblib",
        "calibration_suspicion_supervised.npz",
        "calibration_confirmed_supervised.npz",
    ):
        (paths["model_dir"] / name).unlink()
    _write_contract_artifacts(paths["model_dir"], iforest_only=True)

    result = evaluate_ml_only(
        paths["runs_root"],
        paths["splits_path"],
        paths["models"],
        tmp_path / "eval.json",
    )

    assert result["detectors"][DETECTOR]["status"] == "evaluated"
    assert result["decisions"][DETECTOR]["decision"] == "hold"


def test_validate_ml_only_refuses_missing_artifact(
    tmp_path: Path, monkeypatch
):
    paths = _build_fixture(tmp_path)
    (paths["model_dir"] / "calibration_suspicion_iforest.npz").unlink()

    def fail_if_scored(*args, **kwargs):  # pragma: no cover - must not run
        raise AssertionError("model missing an artifact was scored")

    monkeypatch.setattr(eval_ml_only, "snapshots_for_run", fail_if_scored)
    monkeypatch.setattr(eval_ml_only, "score_two_component", fail_if_scored)
    result = evaluate_ml_only(
        paths["runs_root"],
        paths["splits_path"],
        paths["models"],
        tmp_path / "eval.json",
    )

    entry = result["detectors"][DETECTOR]
    assert entry["status"] == "unsupported"
    assert entry["reason_code"] == "model_invalid"
    assert "missing or empty" in entry["reason"]
    assert result["decisions"][DETECTOR]["decision"] == "hold"
    assert "model_invalid" in result["decisions"][DETECTOR]["reasons"]


def test_old_model_without_ml_contract_is_refused_as_diagnostic(
    tmp_path: Path, monkeypatch
):
    paths = _build_fixture(tmp_path)
    metadata_path = paths["model_dir"] / "metadata.json"
    metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
    del metadata["training"]["ml_contract"]
    metadata_path.write_text(json.dumps(metadata), encoding="utf-8")

    def fail_if_scored(*args, **kwargs):  # pragma: no cover - must not run
        raise AssertionError("old diagnostic model was scored")

    monkeypatch.setattr(
        eval_ml_only, "snapshots_for_run", fail_if_scored
    )
    monkeypatch.setattr(
        eval_ml_only, "score_two_component", fail_if_scored
    )
    result = evaluate_ml_only(
        paths["runs_root"],
        paths["splits_path"],
        paths["models"],
        tmp_path / "eval.json",
    )

    assert result["arms"] == {}
    assert result["comparisons"] == {}
    entry = result["detectors"][DETECTOR]
    assert entry["status"] == "unsupported"
    assert entry["reason_code"] == "model_contract_missing"
    assert "diagnostic only" in entry["reason"]
    assert result["decisions"][DETECTOR]["decision"] == "hold"
    assert "model_contract_missing" in result["decisions"][DETECTOR]["reasons"]
    assert result["diagnostic_only"] is True
    assert result["independent"] is False


def test_model_metadata_split_provenance_mismatch_is_refused(
    tmp_path: Path, monkeypatch
):
    paths = _build_fixture(tmp_path)
    metadata_path = paths["model_dir"] / "metadata.json"
    metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
    metadata["training"]["splits_sha256"] = "not-the-supplied-split"
    metadata_path.write_text(json.dumps(metadata), encoding="utf-8")

    def fail_if_scored(*args, **kwargs):  # pragma: no cover - must not run
        raise AssertionError("model with mismatched split provenance scored")

    monkeypatch.setattr(eval_ml_only, "snapshots_for_run", fail_if_scored)
    monkeypatch.setattr(eval_ml_only, "score_two_component", fail_if_scored)
    result = evaluate_ml_only(
        paths["runs_root"],
        paths["splits_path"],
        paths["models"],
        tmp_path / "eval.json",
    )

    entry = result["detectors"][DETECTOR]
    assert entry["status"] == "unsupported"
    assert entry["reason_code"] == "model_split_mismatch"
    assert result["decisions"][DETECTOR]["decision"] == "hold"
    assert "model_split_mismatch" in result["decisions"][DETECTOR]["reasons"]


def test_split_hash_and_manifest_provenance_are_validated(
    tmp_path: Path, scoring_calls
):
    paths = _build_fixture(tmp_path)
    paths["splits_path"].write_text(
        paths["splits_path"].read_text(encoding="utf-8") + "\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="splits_sha256"):
        evaluate_ml_only(
            paths["runs_root"],
            paths["splits_path"],
            paths["models"],
            tmp_path / "eval.json",
        )

    (paths["models"] / "MANIFEST.json").unlink()
    with pytest.raises(FileNotFoundError):
        evaluate_ml_only(
            paths["runs_root"],
            paths["splits_path"],
            paths["models"],
            tmp_path / "eval.json",
        )

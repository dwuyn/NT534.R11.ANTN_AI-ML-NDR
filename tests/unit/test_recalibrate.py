from __future__ import annotations

import json
import shutil
from datetime import UTC, datetime
from pathlib import Path

import numpy as np
import pytest

from ndr.cli import main
from ndr.contracts import GroundTruthRun, ModelMetadata
from ndr.features.calibration import BenignCalibrator
from ndr.recalibrate import recalibrate_model

BASE_TS = 1_800_000_000.0
HOUR = 3600.0


def _utc(timestamp: float) -> datetime:
    return datetime.fromtimestamp(timestamp, tz=UTC)


def _write_conn_runs(
    root: Path,
    count: int,
    *,
    seconds: float = HOUR,
    step: float = 10.0,
    prefix: str = "target",
) -> list[Path]:
    root.mkdir(parents=True, exist_ok=True)
    dirs: list[Path] = []
    for index in range(count):
        start = BASE_TS + index * 7200
        run_dir = root / f"{prefix}-{index}"
        run_dir.mkdir()
        run = GroundTruthRun(
            run_id=run_dir.name,
            scenario="target-benign",
            kind="benign",
            variant="target-browsing",
            start_ts=_utc(start),
            end_ts=_utc(start + seconds),
            tool="benign",
            expected_detection=["D2"],
            source="target",
        )
        (run_dir / "run.json").write_text(
            run.model_dump_json(indent=2), encoding="utf-8"
        )
        rows = []
        timestamp = start
        index_row = 0
        while timestamp < start + seconds:
            rows.append(
                {
                    "ts": timestamp,
                    "uid": f"C{run_dir.name}-{index_row}",
                    "id": {
                        "orig_h": f"10.1.0.{index + 1}",
                        "orig_p": 40000 + index_row,
                        "resp_h": f"198.18.0.{index_row % 7 + 1}",
                        "resp_p": (80, 443, 53, 8080)[index_row % 4],
                    },
                    "proto": "tcp",
                    "service": "http",
                    "duration": 0.2,
                    "orig_bytes": 100,
                    "resp_bytes": 200,
                    "orig_pkts": 1,
                    "resp_pkts": 1,
                    "conn_state": "SF",
                }
            )
            timestamp += step
            index_row += 1
        (run_dir / "conn.jsonl").write_text(
            "".join(json.dumps(row, sort_keys=True) + "\n" for row in rows),
            encoding="utf-8",
        )
        dirs.append(run_dir)
    return dirs


def _train_scan_model(tmp_path: Path) -> Path:
    from ndr.scan.train import train_scan
    from ndr.splits import ordered_split
    from ndr.synth.scan import generate_scan_corpus

    corpus = tmp_path / "corpus"
    model = tmp_path / "model"
    generate_scan_corpus(corpus, seed=7, benign_runs=8, attack_runs=6)
    train_scan(ordered_split(corpus), model, fp_budget_per_day=50.0)
    return model


def test_recalibrate_refits_only_the_calibrator(tmp_path: Path) -> None:
    model = _train_scan_model(tmp_path)
    before_baseline = (model / "baseline.json").read_bytes()
    before = ModelMetadata.model_validate_json(
        (model / "metadata.json").read_text(encoding="utf-8")
    )
    target_runs = _write_conn_runs(tmp_path / "target", 5)
    out = tmp_path / "recalibrated"

    metadata = recalibrate_model(model, target_runs, out, fp_budget_per_day=50.0)

    assert (out / "baseline.json").read_bytes() == before_baseline
    assert (out / "calibration.npz").is_file()
    assert (out / "metadata.json").is_file()
    assert metadata.feature_set_version == before.feature_set_version
    assert metadata.features == before.features
    assert metadata.training["calibration_source"] == "target"
    assert metadata.training["calibration_runs"] == [path.name for path in target_runs]
    assert metadata.calibration["fp_budget_per_day"] == 50.0
    calibrator = BenignCalibrator.load(out / "calibration.npz")
    assert calibrator.days == pytest.approx(5 * HOUR / 86400.0)
    assert metadata.threshold == pytest.approx(calibrator.threshold(50.0))


def test_recalibrate_refuses_feature_set_mismatch(tmp_path: Path) -> None:
    model = _train_scan_model(tmp_path)
    metadata = ModelMetadata.model_validate_json(
        (model / "metadata.json").read_text(encoding="utf-8")
    )
    broken = tmp_path / "broken"
    shutil.copytree(model, broken)
    metadata.features = ["not_a_scan_feature"]
    (broken / "metadata.json").write_text(
        metadata.model_dump_json(indent=2), encoding="utf-8"
    )
    target_runs = _write_conn_runs(tmp_path / "target", 2)

    with pytest.raises(ValueError, match="feature"):
        recalibrate_model(broken, target_runs, tmp_path / "out")


def test_recalibrate_refuses_attack_runs(tmp_path: Path) -> None:
    model = _train_scan_model(tmp_path)
    runs = _write_conn_runs(tmp_path / "target", 2)
    run = GroundTruthRun.model_validate_json(
        (runs[0] / "run.json").read_text(encoding="utf-8")
    )
    attack = run.model_copy(update={"run_id": "attack", "kind": "attack"})
    (runs[0] / "run.json").write_text(attack.model_dump_json(), encoding="utf-8")

    with pytest.raises(ValueError, match="benign"):
        recalibrate_model(model, runs, tmp_path / "out")


def test_recalibrate_refuses_qc_failed_target(tmp_path: Path) -> None:
    model = _train_scan_model(tmp_path)
    runs = _write_conn_runs(tmp_path / "target", 1)
    path = runs[0] / "conn.jsonl"
    rows = path.read_text(encoding="utf-8").splitlines()
    collapsed = []
    for line in rows:
        row = json.loads(line)
        row["ts"] = BASE_TS
        collapsed.append(json.dumps(row, sort_keys=True))
    path.write_text("\n".join(collapsed) + "\n", encoding="utf-8")

    with pytest.raises(ValueError, match="rdrecalibrate|qc|distinct_ts"):
        recalibrate_model(model, runs, tmp_path / "out")


def test_recalibrate_refuses_insufficient_benign_windows(tmp_path: Path) -> None:
    model = _train_scan_model(tmp_path)
    # An hour of one event per minute passes coverage QC but never reaches the
    # D2 min_events floor, so there is nothing to calibrate on.
    runs = _write_conn_runs(tmp_path / "target", 1, step=60.0)
    with pytest.raises(ValueError, match="window"):
        recalibrate_model(model, runs, tmp_path / "out")


def test_recalibrate_cli(tmp_path: Path) -> None:
    model = _train_scan_model(tmp_path)
    _write_conn_runs(tmp_path / "target", 5)
    out = tmp_path / "out"

    code = main(
        [
            "recalibrate",
            "--model",
            str(model),
            "--runs",
            str(tmp_path / "target"),
            "--out",
            str(out),
            "--fp-budget",
            "50",
        ]
    )

    assert code == 0
    assert np.isfinite(
        ModelMetadata.model_validate_json(
            (out / "metadata.json").read_text(encoding="utf-8")
        ).threshold
    )


def _target_dirs(corpus: Path) -> list[Path]:
    return sorted(
        path.parent
        for path in corpus.glob("*/run.json")
        if json.loads(path.read_text(encoding="utf-8"))["kind"] == "benign"
    )


def test_recalibrate_d7_round_trip_uses_flat_calibration_keys(
    tmp_path: Path,
) -> None:
    from ndr.dns.train import train_dns
    from ndr.splits import ordered_split
    from ndr.synth.dns import generate_dns_corpus

    corpus = tmp_path / "dns"
    model = tmp_path / "model-d7"
    generate_dns_corpus(corpus, seed=7, benign_runs=8, attack_runs=5)
    train_dns(ordered_split(corpus), model, fp_budget_per_day=500.0)
    target = _target_dirs(corpus)

    metadata = recalibrate_model(
        model, target, tmp_path / "d7-out", fp_budget_per_day=500.0
    )

    loaded = ModelMetadata.model_validate_json(
        (tmp_path / "d7-out" / "metadata.json").read_text(encoding="utf-8")
    )
    assert metadata == loaded
    assert loaded.calibration
    assert all(isinstance(value, float) for value in loaded.calibration.values())
    assert "lgbm_n_benign" in loaded.calibration
    assert "heuristic_n_benign" in loaded.calibration
    BenignCalibrator.load(tmp_path / "d7-out" / "calibration_lgbm.npz")
    BenignCalibrator.load(tmp_path / "d7-out" / "calibration_heuristic.npz")


def test_recalibrate_d5_round_trip_loads_every_level_calibrator(
    tmp_path: Path,
) -> None:
    from ndr.beacon.train import train_beacon
    from ndr.splits import ordered_split
    from ndr.synth.beacon import generate_beacon_corpus

    corpus = tmp_path / "beacon"
    model = tmp_path / "model-d5"
    generate_beacon_corpus(corpus, seed=7, benign_runs=10, attack_runs=6)
    train_beacon(ordered_split(corpus), model, fp_budget_per_day=1000.0)
    target = _target_dirs(corpus)

    metadata = recalibrate_model(
        model, target, tmp_path / "d5-out", fp_budget_per_day=1000.0
    )

    loaded = ModelMetadata.model_validate_json(
        (tmp_path / "d5-out" / "metadata.json").read_text(encoding="utf-8")
    )
    assert metadata == loaded
    assert all(isinstance(value, float) for value in loaded.calibration.values())
    for level in ("suspicion", "confirmed"):
        for component in ("heuristic", "iforest", "novelty"):
            BenignCalibrator.load(
                tmp_path / "d5-out" / f"calibration_{level}_{component}.npz"
            )


def test_recalibrate_d4_round_trip(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from ndr.features.malware import MALWARE_FEATURE_SET_VERSION
    from ndr.malware.train import train_malware
    from ndr.splits import ordered_split
    from ndr.synth.malware import generate_malware_corpus

    # The synthetic benign runs are shorter than the 300 s QC coverage grid
    # (flagged window_coverage); QC refusal itself is covered by the tests
    # above, so this test isolates the recalibration round trip.
    monkeypatch.setattr("ndr.recalibrate.qc_run", lambda _: {"flags": []})

    corpus = tmp_path / "malware"
    model = tmp_path / "model-d4"
    generate_malware_corpus(corpus, seed=7, benign_runs=20, attack_runs=6)
    train_malware(ordered_split(corpus), model, seed=7, fp_budget_per_day=50.0)
    target = _target_dirs(corpus)

    metadata = recalibrate_model(
        model, target, tmp_path / "d4-out", fp_budget_per_day=50.0
    )

    loaded = ModelMetadata.model_validate_json(
        (tmp_path / "d4-out" / "metadata.json").read_text(encoding="utf-8")
    )
    assert metadata == loaded
    assert loaded.model_name == "malware_heuristic"
    assert loaded.feature_set_version == MALWARE_FEATURE_SET_VERSION
    assert loaded.training["calibration_source"] == "target"
    assert loaded.training["previous_calibration_source"] == "public"
    assert (tmp_path / "d4-out" / "download_baseline.json").is_file()
    calibrator = BenignCalibrator.load(tmp_path / "d4-out" / "calibration.npz")
    assert metadata.threshold == pytest.approx(calibrator.threshold(50.0))


def test_recalibrate_d6_round_trip(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from ndr.features.lateral import LATERAL_FEATURE_SET_VERSION
    from ndr.lateral.train import train_lateral
    from ndr.splits import ordered_split
    from ndr.synth.lateral import generate_lateral_corpus

    monkeypatch.setattr("ndr.recalibrate.qc_run", lambda _: {"flags": []})

    corpus = tmp_path / "lateral"
    model = tmp_path / "model-d6"
    generate_lateral_corpus(corpus, seed=7, benign_runs=140, attack_runs=18)
    train_lateral(ordered_split(corpus), model, seed=7, fp_budget_per_day=50.0)
    target = _target_dirs(corpus)

    metadata = recalibrate_model(
        model, target, tmp_path / "d6-out", fp_budget_per_day=50.0
    )

    loaded = ModelMetadata.model_validate_json(
        (tmp_path / "d6-out" / "metadata.json").read_text(encoding="utf-8")
    )
    assert metadata == loaded
    assert loaded.model_name == "lateral_rule"
    assert loaded.feature_set_version == LATERAL_FEATURE_SET_VERSION
    assert loaded.training["calibration_source"] == "target"
    assert loaded.training["previous_calibration_source"] == "public"
    assert (tmp_path / "d6-out" / "lateral_baseline.json").is_file()
    calibrator = BenignCalibrator.load(tmp_path / "d6-out" / "calibration.npz")
    assert metadata.threshold == pytest.approx(calibrator.threshold(50.0))

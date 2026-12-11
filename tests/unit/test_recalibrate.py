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
            failed = index_row % 12 == 0 or 60 <= index_row < 80
            rows.append(
                {
                    "ts": timestamp,
                    "uid": f"C{run_dir.name}-{index_row}",
                    "id": {
                        "orig_h": f"10.1.0.{index + 1}",
                        "orig_p": 40000 + index_row,
                        "resp_h": f"198.18.{index}.{index_row}",
                        "resp_p": (80, 443, 53, 8080)[index_row % 4],
                    },
                    "proto": "tcp",
                    "service": "http",
                    "duration": None if failed else 0.2,
                    "orig_bytes": 0 if failed else 100,
                    "resp_bytes": 0 if failed else 200,
                    "orig_pkts": 0 if failed else 1,
                    "resp_pkts": 0 if failed else 1,
                    "conn_state": "S0" if failed else "SF",
                    "history": "S" if failed else "ShADadFf",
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


def test_recalibrate_refits_calibrator_and_scan_baseline(tmp_path: Path) -> None:
    from ndr.features.baseline import load_profile
    from ndr.features.scan import build_scan_snapshots
    from ndr.zeek import iter_conn_jsonl

    model = _train_scan_model(tmp_path)
    before_baseline = (model / "baseline.json").read_bytes()
    before = ModelMetadata.model_validate_json(
        (model / "metadata.json").read_text(encoding="utf-8")
    )
    target_runs = _write_conn_runs(tmp_path / "target", 5)
    out = tmp_path / "recalibrated"

    metadata = recalibrate_model(model, target_runs, out, fp_budget_per_day=50.0)

    # theta0 and the known-destination set are target-environment parameters.
    # The profile is built from the first third of the target runs, so the
    # calibration windows are scored out-of-sample (novelty/TRW non-zero).
    assert (out / "baseline.json").read_bytes() != before_baseline
    profile = load_profile(out / "baseline.json")
    assert profile.feature_set_version == before.feature_set_version
    assert set(profile.dst_host_counts) == {
        f"198.18.0.{index}" for index in range(360)
    }
    assert sum(profile.dst_host_counts.values()) == 360
    assert profile.first_contact_success() == pytest.approx(1 - 48 / 360)
    assert metadata.training["theta0"] == pytest.approx(1 - 48 / 360)
    assert metadata.training["known_destinations"] == 360

    calibration_snapshots = []
    for run_dir in target_runs[1:]:
        calibration_snapshots.extend(
            build_scan_snapshots(
                iter_conn_jsonl(run_dir / "conn.jsonl"), profile
            )
        )
    assert calibration_snapshots
    assert any(
        snapshot.features["scan_novel_dst_ratio"] > 0.0
        for snapshot in calibration_snapshots
    )
    assert any(
        snapshot.features["scan_trw_alert"] > 0.0
        for snapshot in calibration_snapshots
    )

    assert (out / "calibration.npz").is_file()
    assert (out / "metadata.json").is_file()
    assert metadata.feature_set_version == before.feature_set_version
    assert metadata.features == before.features
    assert metadata.training["calibration_source"] == "target"
    assert metadata.training["profile_runs"] == ["target-0"]
    assert metadata.training["calibration_slice_runs"] == [
        "target-1",
        "target-2",
        "target-3",
        "target-4",
    ]
    assert metadata.training["calibration_runs"] == [
        path.name for path in target_runs
    ]
    assert metadata.calibration["fp_budget_per_day"] == 50.0
    calibrator = BenignCalibrator.load(out / "calibration.npz")
    assert calibrator.days == pytest.approx(4 * HOUR / 86400.0)
    assert metadata.threshold == pytest.approx(calibrator.threshold(50.0))


def test_recalibrate_accepts_sparse_auxiliary_logs(tmp_path: Path) -> None:
    model = _train_scan_model(tmp_path)
    target = _write_conn_runs(tmp_path / "target", 5)
    for name in ("smb_files.jsonl", "dce_rpc.jsonl"):
        (target[0] / name).write_text(
            '{"ts": 1800000001.0, "uid": "x"}\n', encoding="utf-8"
        )

    metadata = recalibrate_model(
        model, target, tmp_path / "out", fp_budget_per_day=50.0
    )

    assert metadata.training["calibration_source"] == "target"


def test_recalibrate_d2_needs_two_target_benign_runs(tmp_path: Path) -> None:
    model = _train_scan_model(tmp_path)
    target = _write_conn_runs(tmp_path / "one-target", 1)

    with pytest.raises(ValueError, match="needs >= 2 target benign runs"):
        recalibrate_model(model, target, tmp_path / "out", fp_budget_per_day=50.0)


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
    # D2 min_events floor, so the profile slice has nothing to calibrate on.
    runs = _write_conn_runs(tmp_path / "target", 2, step=60.0)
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
    generate_dns_corpus(corpus, seed=7, benign_runs=12, attack_runs=5)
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
    guard_windows = loaded.training["calibration_guard_windows"]
    assert loaded.calibration["guard_windows"] == guard_windows
    assert loaded.calibration["lgbm_n_benign"] == guard_windows
    assert loaded.calibration["heuristic_n_benign"] == guard_windows
    for prefix in ("lgbm", "heuristic"):
        assert loaded.calibration[f"{prefix}_windows_per_day"] == pytest.approx(
            guard_windows / loaded.calibration[f"{prefix}_days"]
        )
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
        info = loaded.training["levels"][level]
        guard_windows = info["guard_windows"]
        assert guard_windows == info["heuristic"]["n_benign"]
        assert info["iforest"]["n_benign"] == guard_windows
        assert info["novelty"]["n_benign"] == guard_windows
        assert loaded.calibration[f"{level}_guard_windows"] == guard_windows
        assert loaded.calibration[f"{level}_heuristic_n_benign"] == guard_windows
        assert info["heuristic"]["windows_per_day"] == pytest.approx(
            guard_windows / info["heuristic"]["days"]
        )
        for component in ("heuristic", "iforest", "novelty"):
            BenignCalibrator.load(
                tmp_path / "d5-out" / f"calibration_{level}_{component}.npz"
            )


def test_recalibrate_d7_heuristic_model_round_trip(tmp_path: Path) -> None:
    from ndr.dns.train import train_dns_heuristic
    from ndr.splits import ordered_split
    from ndr.synth.dns import generate_dns_corpus

    corpus = tmp_path / "dns-h"
    model = tmp_path / "model-d7-h"
    generate_dns_corpus(corpus, seed=7, benign_runs=12, attack_runs=5)
    train_dns_heuristic(ordered_split(corpus), model, fp_budget_per_day=500.0)
    target = _target_dirs(corpus)

    metadata = recalibrate_model(
        model, target, tmp_path / "d7-h-out", fp_budget_per_day=500.0
    )

    loaded = ModelMetadata.model_validate_json(
        (tmp_path / "d7-h-out" / "metadata.json").read_text(encoding="utf-8")
    )
    assert metadata == loaded
    assert loaded.scorer == "heuristic"
    assert "heuristic_n_benign" in loaded.calibration
    guard_windows = loaded.training["calibration_guard_windows"]
    assert loaded.calibration["guard_windows"] == guard_windows
    assert loaded.calibration["heuristic_n_benign"] == guard_windows
    assert loaded.calibration["heuristic_windows_per_day"] == pytest.approx(
        guard_windows / loaded.calibration["heuristic_days"]
    )
    assert not (tmp_path / "d7-h-out" / "calibration_lgbm.npz").exists()
    BenignCalibrator.load(tmp_path / "d7-h-out" / "calibration_heuristic.npz")


def test_recalibrate_d5_heuristic_only_round_trip(tmp_path: Path) -> None:
    from ndr.beacon.train import train_beacon
    from ndr.splits import ordered_split
    from ndr.synth.beacon import generate_beacon_corpus

    corpus = tmp_path / "beacon"
    model = tmp_path / "model-d5-heuristic"
    generate_beacon_corpus(corpus, seed=7, benign_runs=10, attack_runs=6)
    train_beacon(
        ordered_split(corpus),
        model,
        fp_budget_per_day=1000.0,
        scorer="heuristic",
    )
    target = _target_dirs(corpus)

    metadata = recalibrate_model(
        model, target, tmp_path / "d5-heuristic-out", fp_budget_per_day=1000.0
    )

    assert metadata.scorer == "heuristic"
    assert not (tmp_path / "d5-heuristic-out" / "iforest.joblib").exists()
    for level in ("suspicion", "confirmed"):
        BenignCalibrator.load(
            tmp_path / "d5-heuristic-out" / f"calibration_{level}_heuristic.npz"
        )
        assert not (
            tmp_path / "d5-heuristic-out" / f"calibration_{level}_iforest.npz"
        ).exists()


def _write_target_beacon_run(
    root: Path,
    run_id: str,
    *,
    src: str,
    dst: str,
    dst_port: int,
    seconds: float = 4 * HOUR,
    step: float = 60.0,
) -> Path:
    run_dir = root / run_id
    run_dir.mkdir(parents=True)
    run = GroundTruthRun(
        run_id=run_id,
        scenario="target-beacon",
        kind="benign",
        variant="target-beacon",
        start_ts=_utc(BASE_TS),
        end_ts=_utc(BASE_TS + seconds),
        tool="benign",
        expected_detection=["D5"],
        source="target",
    )
    (run_dir / "run.json").write_text(
        run.model_dump_json(indent=2), encoding="utf-8"
    )
    rows = []
    timestamp = BASE_TS
    index = 0
    while timestamp < BASE_TS + seconds:
        rows.append(
            {
                "ts": timestamp,
                "uid": f"{run_id}-{index}",
                "id": {
                    "orig_h": src,
                    "orig_p": 50000 + index,
                    "resp_h": dst,
                    "resp_p": dst_port,
                },
                "proto": "tcp",
                "service": "ssl" if dst_port == 443 else "-",
                "duration": 0.2,
                "orig_bytes": 400,
                "resp_bytes": 400,
                "orig_pkts": 2,
                "resp_pkts": 2,
                "conn_state": "SF",
            }
        )
        timestamp += step
        index += 1
    (run_dir / "conn.jsonl").write_text(
        "".join(json.dumps(row, sort_keys=True) + "\n" for row in rows),
        encoding="utf-8",
    )
    return run_dir


def _max_beacon_score(
    tmp_path: Path,
    model: Path,
    run_dir: Path,
    dst: str,
    size_sec: int,
) -> float | None:
    from ndr.beacon.score import score_beacon

    one = tmp_path / f"score-{model.name}-{run_dir.name}"
    one.mkdir()
    (one / run_dir.name).symlink_to(run_dir, target_is_directory=True)
    events = score_beacon(one, model, tmp_path / f"{one.name}.jsonl")
    scores = [
        event.score
        for event in events
        if event.entity.dst_ip == dst and event.window.size_sec == size_sec
    ]
    return max(scores) if scores else None


def test_recalibrate_d5_refreshes_popularity_allowlist(tmp_path: Path) -> None:
    from ndr.beacon.train import train_beacon
    from ndr.features.baseline import load_profile
    from ndr.splits import ordered_split
    from ndr.synth.beacon import generate_beacon_corpus

    corpus = tmp_path / "beacon"
    model = tmp_path / "model-d5-popularity"
    generate_beacon_corpus(corpus, seed=7, benign_runs=8, attack_runs=5)
    train_beacon(
        ordered_split(corpus),
        model,
        fp_budget_per_day=1000.0,
        scorer="heuristic",
    )

    target_popular = "10.9.0.200"  # contacted by all three target sources
    public_popular = "198.51.100.10"  # benign_update destination in the public corpus
    target = tmp_path / "target"
    target_runs = [
        _write_target_beacon_run(
            target,
            f"target-popular-{index}",
            src=f"10.9.0.{index + 1}",
            dst=target_popular,
            dst_port=8443,
        )
        for index in range(3)
    ]
    target_runs += [
        _write_target_beacon_run(
            target,
            f"target-public-{index}",
            src=f"10.9.0.{index + 4}",
            dst=public_popular,
            dst_port=443,
        )
        for index in range(2)
    ]

    # Before recalibration the public popularity baseline drives the allowlist:
    # the public-only popular destination is zeroed, the target-only one is not.
    assert (
        _max_beacon_score(
            tmp_path, model, target_runs[3], public_popular, 900
        )
        == 0.0
    )
    assert (
        _max_beacon_score(
            tmp_path, model, target_runs[0], target_popular, 900
        )
        > 0.5
    )

    out = tmp_path / "recalibrated"
    metadata = recalibrate_model(
        model, target_runs, out, fp_budget_per_day=1000.0
    )
    popularity = load_profile(out / "popularity.json")
    assert popularity.dst_source_fanout(target_popular) == 3
    assert popularity.dst_source_fanout(public_popular) == 2
    assert metadata.training["allowlist"]["popularity_source"] == "target"
    assert metadata.training["allowlist"]["popularity_runs"] == [
        run.name for run in target_runs
    ]

    # After recalibration the target baseline drives the allowlist: the
    # target-popular destination is zeroed and the public-only one is not.
    assert (
        _max_beacon_score(
            tmp_path, out, target_runs[0], target_popular, 900
        )
        == 0.0
    )
    assert (
        _max_beacon_score(
            tmp_path, out, target_runs[3], public_popular, 900
        )
        > 0.5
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

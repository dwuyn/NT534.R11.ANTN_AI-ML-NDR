from __future__ import annotations

from pathlib import Path

import pytest

from ndr.anomaly.report import build_report
from ndr.anomaly.score import score
from ndr.anomaly.train import discover_runs, train
from ndr.contracts import DetectionEvent
from ndr.features.baseline import load_profile
from ndr.features.conn import FEATURE_NAMES, build_snapshots
from ndr.splits import ordered_split
from ndr.synth.generate import generate
from ndr.zeek import iter_conn_jsonl

# One hour per benign run: the calibration section (ceil(n/4) runs) must span
# at least 2/Fp days for the conformal threshold to resolve. 48 benign runs
# give 12 calibration runs = 0.5 day at Fp = 5 FP/day.
BENIGN_RUNS = 48


def runs_by_scenario(corpus: Path) -> dict[str, str]:
    return {run.scenario: run.run_id for run, _ in discover_runs(corpus)}


@pytest.fixture(scope="module")
def synthetic_pipeline(tmp_path_factory: pytest.TempPathFactory) -> dict:
    base = tmp_path_factory.mktemp("d1_pipeline")
    synthetic = base / "synth"
    model = base / "model"
    detections_path = base / "detections.jsonl"
    report_path = base / "report.md"

    generate(
        synthetic,
        seed=7,
        benign_runs=BENIGN_RUNS,
        attack_runs=4,
        benign_minutes=60,
    )
    metadata = train(ordered_split(synthetic), model, seed=7)
    events = score(synthetic, model, detections_path)
    summary = build_report(detections_path, synthetic, report_path)
    return {
        "synthetic": synthetic,
        "model": model,
        "detections_path": detections_path,
        "report_path": report_path,
        "metadata": metadata,
        "events": events,
        "summary": summary,
    }


def test_synthetic_pipeline_end_to_end(synthetic_pipeline: dict) -> None:
    synthetic = synthetic_pipeline["synthetic"]
    model = synthetic_pipeline["model"]
    detections_path = synthetic_pipeline["detections_path"]
    report_path = synthetic_pipeline["report_path"]
    metadata = synthetic_pipeline["metadata"]
    events = synthetic_pipeline["events"]
    summary = synthetic_pipeline["summary"]

    assert metadata.features == list(FEATURE_NAMES)
    assert metadata.training["windows"] >= 100

    assert len(events) >= 100

    lines = [
        line
        for line in detections_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    assert len(lines) == len(events)
    for line in lines:
        DetectionEvent.model_validate_json(line)

    baseline = load_profile(model / "baseline.json")
    expected_snapshots = 0
    for _, conn_path in discover_runs(synthetic):
        expected_snapshots += len(
            build_snapshots(list(iter_conn_jsonl(conn_path)), baseline)
        )
    assert len(events) == expected_snapshots

    run_ids = runs_by_scenario(synthetic)
    assert summary["runs"][run_ids["attack_fast_scan"]]["detected"]
    assert summary["runs"][run_ids["attack_slow_scan"]]["detected"]

    benign_windows = 0
    benign_alerts = 0
    for run, _ in discover_runs(synthetic):
        if run.kind != "benign":
            continue
        overlaps = [
            event
            for event in events
            if event.window.start < run.end_ts and event.window.end > run.start_ts
        ]
        benign_windows += len(overlaps)
        benign_alerts += sum(1 for event in overlaps if event.is_alert)
    assert benign_windows > 0
    assert benign_alerts / benign_windows < 0.10

    report_text = report_path.read_text(encoding="utf-8")
    assert "attack_fast_scan" in report_text
    assert "attack_exfil" in report_text
    assert "FP/day" in report_text


def test_d1_threshold_comes_from_calibration(tmp_path: Path) -> None:
    corpus = tmp_path / "synth"
    generate(
        corpus,
        seed=7,
        benign_runs=BENIGN_RUNS,
        attack_runs=4,
    )
    meta = train(ordered_split(corpus), tmp_path / "model", seed=7)
    assert meta.scorer == "iforest"
    assert 0.99 <= meta.threshold < 1.0
    assert meta.calibration["windows_per_day"] > 0
    events = score(corpus, tmp_path / "model", tmp_path / "d1.jsonl")
    assert all(e.rarity is not None for e in events)
    assert all(0.0 < e.rarity.p_value <= 1.0 for e in events)


@pytest.mark.xfail(
    strict=True,
    raises=AssertionError,
    reason=(
        "D1 is corroboration-only (spec §5.5): its 6 exfil windows score "
        "p≈0.06 against alpha≈0.00065, inside the held-out benign range"
    ),
)
def test_d1_detects_exfil(synthetic_pipeline: dict) -> None:
    run_ids = runs_by_scenario(synthetic_pipeline["synthetic"])
    assert synthetic_pipeline["summary"]["runs"][run_ids["attack_exfil"]]["detected"]


@pytest.mark.xfail(
    strict=True,
    raises=AssertionError,
    reason=(
        "D1 is corroboration-only (spec §5.5): its 9 beacon windows score "
        "p≈0.07 against alpha≈0.00065, inside the held-out benign range"
    ),
)
def test_d1_detects_beacon(synthetic_pipeline: dict) -> None:
    run_ids = runs_by_scenario(synthetic_pipeline["synthetic"])
    assert synthetic_pipeline["summary"]["runs"][run_ids["attack_beacon"]]["detected"]

from __future__ import annotations

from pathlib import Path

from ndr.anomaly.train import discover_runs
from ndr.brute.score import score_brute
from ndr.brute.train import train_brute
from ndr.contracts import ModelMetadata
from ndr.features.brute import (
    build_brute_snapshots,
    load_auth_records,
    load_brute_profile,
)
from ndr.features.heuristics import brute_guard
from ndr.splits import ordered_split
from ndr.synth.brute import generate_brute_corpus

# 18 benign runs put 5 auth-rich runs (>= 200 benign windows) in the
# calibration quarter; the benign scenarios without auth events contribute
# no windows. The 2.5 h calibration quarter needs F >= 19.2, so this
# synthetic corpus trains with F = 50 while production keeps F = 1 on
# corpora spanning >= 2 days.
BENIGN_RUNS = 18
FP_BUDGET_PER_DAY = 50.0


def snapshot_features(
    corpus: Path, model_dir: Path
) -> dict[str, dict[str, float]]:
    """Rebuild brute-force snapshots with the model baseline, keyed by id."""

    baseline = load_brute_profile(model_dir / "baseline.json")
    metadata = ModelMetadata.model_validate_json(
        (model_dir / "metadata.json").read_text(encoding="utf-8")
    )
    min_events = int(metadata.training["min_events"])

    features: dict[str, dict[str, float]] = {}
    for _, ssh_path in discover_runs(corpus, "ssh.jsonl"):
        snapshots = build_brute_snapshots(
            load_auth_records(ssh_path.parent),
            baseline,
            min_events=min_events,
        )
        for snapshot in snapshots:
            features[snapshot.snapshot_id] = snapshot.features
    return features


def test_brute_heuristic_pipeline(tmp_path: Path) -> None:
    corpus = tmp_path / "s"
    model = tmp_path / "m"
    generate_brute_corpus(
        corpus, seed=7, benign_runs=BENIGN_RUNS, attack_runs=6
    )

    meta = train_brute(
        ordered_split(corpus),
        model,
        fp_budget_per_day=FP_BUDGET_PER_DAY,
    )

    assert meta.scorer == "heuristic"
    assert not (model / "lgbm.joblib").exists()
    assert not (model / "calibrator.joblib").exists()
    for artifact in ("baseline.json", "calibration.npz", "metadata.json"):
        assert (model / artifact).is_file()
    assert meta.calibration["fp_budget_per_day"] == FP_BUDGET_PER_DAY

    events = score_brute(corpus, model, tmp_path / "d3.jsonl")
    alerts = [event for event in events if event.is_alert]
    features_of = snapshot_features(corpus, model)
    assert alerts
    assert all(brute_guard(features_of[event.snapshot_id]) for event in alerts)
    assert all(event.top_features[0].shap is not None for event in alerts)

from __future__ import annotations

from pathlib import Path

from ndr.anomaly.train import discover_runs
from ndr.features.baseline import load_profile
from ndr.features.heuristics import scan_guard
from ndr.features.scan import build_scan_snapshots
from ndr.scan.score import score_scan
from ndr.scan.train import train_scan
from ndr.splits import ordered_split
from ndr.synth.scan import generate_scan_corpus
from ndr.zeek import iter_conn_jsonl

# The synthetic calibration quarter spans 1 h, and the conformal calibrator
# needs >= 2/F calibration benign days, so F must be at least 48 on this
# corpus. Production keeps F = 1 on a corpus spanning >= 2 days.
FP_BUDGET_PER_DAY = 50.0


def snapshot_features(
    corpus: Path, model_dir: Path
) -> dict[str, dict[str, float]]:
    """Rebuild scan snapshots with the model baseline, keyed by snapshot id."""

    baseline = load_profile(model_dir / "baseline.json")
    features: dict[str, dict[str, float]] = {}
    for _, conn_path in discover_runs(corpus):
        snapshots = build_scan_snapshots(
            list(iter_conn_jsonl(conn_path)), baseline
        )
        for snapshot in snapshots:
            features[snapshot.snapshot_id] = snapshot.features
    return features


def test_scan_heuristic_pipeline(tmp_path: Path) -> None:
    corpus = tmp_path / "s"
    model = tmp_path / "m"
    generate_scan_corpus(corpus, seed=7, benign_runs=8, attack_runs=6)

    meta = train_scan(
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

    events = score_scan(corpus, model, tmp_path / "d2.jsonl")
    alerts = [event for event in events if event.is_alert]
    features_of = snapshot_features(corpus, model)
    assert alerts
    assert all(scan_guard(features_of[event.snapshot_id]) for event in alerts)
    assert all(event.top_features[0].shap is not None for event in alerts)

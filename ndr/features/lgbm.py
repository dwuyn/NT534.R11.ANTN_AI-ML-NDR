"""LightGBM helpers shared by the supervised detector slices."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

import numpy as np
from lightgbm import LGBMClassifier

from ndr.contracts import GroundTruthRun
from ndr.features.calibration import BenignCalibrator, calibrate_benign


def lgbm_params(seed: int) -> dict[str, Any]:
    """Small-data LightGBM parameters (spec §4.4 Global Constraints)."""

    return {
        "n_estimators": 100,
        "learning_rate": 0.05,
        "num_leaves": 8,
        "min_child_samples": 5,
        "subsample": 0.9,
        "colsample_bytree": 0.9,
        "class_weight": "balanced",
        "random_state": seed,
        "n_jobs": -1,
        "verbose": -1,
    }


def fit_lgbm(
    x_train: np.ndarray,
    y_train: np.ndarray,
    seed: int = 42,
) -> tuple[LGBMClassifier, dict[str, Any]]:
    """Fit the constrained supervised LightGBM and return its params."""

    params = lgbm_params(seed)
    model = LGBMClassifier(**params)
    model.fit(x_train, y_train)
    return model, params


def raw_scores(model: LGBMClassifier, matrix: np.ndarray) -> np.ndarray:
    """LightGBM log-odds raw score per row (``predict(raw_score=True)``)."""

    return np.asarray(model.predict(matrix, raw_score=True), dtype=float)


def fit_calibrated_lgbm(
    x_train: np.ndarray,
    y_train: np.ndarray,
    x_calibration: np.ndarray,
    calibration_runs: Sequence[GroundTruthRun],
    calibrator_name: str,
    fp_budget_per_day: float,
    seed: int = 42,
) -> tuple[LGBMClassifier, dict[str, Any], BenignCalibrator, float]:
    """Fit the constrained LightGBM and calibrate its log-odds on benign windows."""

    model, params = fit_lgbm(x_train, y_train, seed)
    calibrator, threshold = calibrate_benign(
        raw_scores(model, x_calibration),
        calibration_runs,
        calibrator_name,
        fp_budget_per_day,
    )
    return model, params, calibrator, threshold

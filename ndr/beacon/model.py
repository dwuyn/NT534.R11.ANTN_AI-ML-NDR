"""Shared D5 model helpers: raw anomaly score, SHAP and explanations."""

from __future__ import annotations

import math
from collections.abc import Mapping
from typing import Sequence

import numpy as np

from ndr.contracts import FeatureSnapshot, TopFeature
from ndr.features.baseline import BaselineProfile


def component_contributions(
    components: Mapping[str, Mapping[str, float]],
    ranges: Mapping[str, float],
) -> dict[str, float]:
    """Scale each component's feature terms by that component's benign spread.

    The heuristic terms are bounded by their fixed weights, while
    ``dst_rarity`` is unbounded, so ranking raw terms makes the novelty
    component dominate every explanation. Dividing each term by the raw range
    observed on the benign calibration slice makes one unit of explanation one
    benign-range for every component. A component with no spread (or a
    missing range) keeps its raw terms.
    """

    scaled: dict[str, float] = {}
    for component, contributions in components.items():
        span = float(ranges.get(component, 0.0))
        if not math.isfinite(span) or span <= 0.0:
            span = 1.0
        for name, value in contributions.items():
            scaled[name] = float(value) / span
    return scaled


def anomaly_raw(iforest, matrix: np.ndarray) -> np.ndarray:
    return -iforest.decision_function(matrix)


def shap_matrix(lgbm, matrix: np.ndarray) -> np.ndarray:
    contributions = np.asarray(
        lgbm.booster_.predict(matrix, pred_contrib=True), dtype=float
    )
    if contributions.ndim == 1:
        contributions = contributions.reshape(1, -1)
    return contributions[:, :-1]


def top_features(
    snapshot: FeatureSnapshot,
    baseline: BaselineProfile,
    contributions: np.ndarray,
    names: Sequence[str],
) -> list[TopFeature]:
    features = [
        TopFeature(
            name=name,
            value=float(snapshot.features[name]),
            z=float(
                (snapshot.features[name] - baseline.feature_mean.get(name, 0.0))
                / (baseline.feature_std.get(name, 1.0) or 1.0)
            ),
            shap=float(contribution),
        )
        for name, contribution in zip(names, contributions)
    ]
    return sorted(features, key=lambda feature: abs(feature.shap or 0.0), reverse=True)[
        :3
    ]

"""Supervised lab models with variant-grouped cross-validation (spec §5.2).

This module is pure: it consumes an in-memory :class:`LabDataset` and returns
fitted estimators and metric dicts. No file, environment or network access
lives here; the training pipeline (Task 8) builds the dataset and persists the
results.

Cross-validation keeps every attack variant whole: rows of one variant never
appear in both the train and the test side of a fold, so a held-out variant
measures generalisation instead of memorisation. Benign rows carry no variant
id, and grouping them all under ``benign`` would place them in a single fold;
instead they are cut into ``n_splits`` contiguous time chunks (the dataset is
in time order) and dealt round-robin to the folds. Each fold therefore holds
one contiguous benign time slice plus one or more complete attack variants.

``recall_at_fpr`` is the attack-row recall at the score threshold equal to the
99th percentile of the fold's benign scores, i.e. the operating point where
benign rows contribute about 1 % false positives.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

import numpy as np
from lightgbm import LGBMClassifier
from sklearn.metrics import average_precision_score

LGBM_PARAMS: dict[str, Any] = {
    "n_estimators": 100,
    "num_leaves": 8,
    "min_child_samples": 5,
    "learning_rate": 0.05,
    "subsample": 0.8,
    "subsample_freq": 1,
    "colsample_bytree": 0.8,
    "random_state": 13,
    "verbose": -1,
}

BENIGN_GROUP = "benign"
_FPR_QUANTILE = 0.99
_MIN_SPLITS = 2
_MAX_SPLITS = 5


@dataclass(frozen=True)
class LabDataset:
    matrix: np.ndarray
    labels: np.ndarray
    groups: list[str]
    feature_names: list[str]


def _merged_params(params: Mapping[str, Any] | None) -> dict[str, Any]:
    merged = dict(LGBM_PARAMS)
    if params is not None:
        unknown = sorted(set(params) - set(LGBM_PARAMS))
        if unknown:
            raise ValueError(
                "unsupported LightGBM parameter(s): "
                f"{', '.join(unknown)}; only LGBM_PARAMS keys are accepted"
            )
        merged.update(params)
    if merged["n_estimators"] > 100:
        raise ValueError(f"n_estimators must be <= 100, got {merged['n_estimators']}")
    if merged["num_leaves"] > 8:
        raise ValueError(f"num_leaves must be <= 8, got {merged['num_leaves']}")
    if merged["min_child_samples"] < 5:
        raise ValueError(
            f"min_child_samples must be >= 5, got {merged['min_child_samples']}"
        )
    return merged


def fold_assignments(
    groups: Sequence[str], n_splits: int, attack_groups: Sequence[str]
) -> list[int]:
    """Assign every row to exactly one fold, keeping benign rows in every fold.

    Benign rows (group == ``benign``) are split into ``n_splits`` contiguous
    chunks in the order they appear and dealt round-robin to the folds.
    ``attack_groups`` names the variants that contain at least one attack row;
    only those are cycled over the folds, each assigned whole by first
    appearance, so no variant is ever split between two folds. A non-benign
    group missing from ``attack_groups`` is a mislabelled dataset and raises.
    """

    if n_splits < _MIN_SPLITS:
        raise ValueError(f"need at least {_MIN_SPLITS} folds, got {n_splits}")
    group_list = list(groups)
    attack_set = set(attack_groups)
    unlabelled = sorted(
        {
            group
            for group in group_list
            if group != BENIGN_GROUP and group not in attack_set
        }
    )
    if unlabelled:
        raise ValueError(
            "non-benign groups without any attack row: " + ", ".join(unlabelled)
        )
    benign_positions = [
        index for index, group in enumerate(group_list) if group == BENIGN_GROUP
    ]
    if len(benign_positions) < n_splits:
        raise ValueError(
            f"need at least {n_splits} benign rows for every fold to hold one, "
            f"got {len(benign_positions)}"
        )

    assignments = [0] * len(group_list)
    chunks = np.array_split(np.asarray(benign_positions), n_splits)
    for fold, chunk in enumerate(chunks):
        for position in chunk:
            assignments[int(position)] = fold

    variant_folds: dict[str, int] = {}
    for index, group in enumerate(group_list):
        if group == BENIGN_GROUP:
            continue
        fold = variant_folds.setdefault(group, len(variant_folds) % n_splits)
        assignments[index] = fold
    return assignments


def train_supervised(
    dataset: LabDataset, *, params: Mapping[str, Any] | None = None
) -> tuple[Any, dict[str, float]]:
    """Fit a LightGBM classifier under the hard complexity caps.

    ``params`` overrides individual :data:`LGBM_PARAMS` entries; exceeding any
    cap (``n_estimators <= 100``, ``num_leaves <= 8``,
    ``min_child_samples >= 5``) raises :class:`ValueError`. Returns the fitted
    model and its PR-AUC on the training rows.
    """

    model = LGBMClassifier(**_merged_params(params))
    model.fit(dataset.matrix, dataset.labels)
    scores = model.predict_proba(dataset.matrix)[:, 1]
    metrics = {"pr_auc": float(average_precision_score(dataset.labels, scores))}
    return model, metrics


def cross_validate_by_group(dataset: LabDataset) -> dict[str, float]:
    """Variant-grouped CV returning mean PR-AUC, recall@1% FPR and fold count.

    ``n_splits`` is ``min(5, number of distinct attack variants)``. Folds that
    end up without benign or without attack rows are skipped and not counted;
    fewer than two usable folds raises :class:`ValueError`.
    """

    labels = np.asarray(dataset.labels)
    attack_variants = {
        group for group, label in zip(dataset.groups, labels) if label == 1
    }
    n_splits = min(_MAX_SPLITS, len(attack_variants))
    if n_splits < _MIN_SPLITS:
        raise ValueError(
            f"need at least {_MIN_SPLITS} attack variants for grouped CV, "
            f"got {len(attack_variants)}: fewer than 2 usable folds"
        )

    assignments = np.asarray(
        fold_assignments(dataset.groups, n_splits, attack_variants)
    )
    params = _merged_params(None)
    pr_aucs: list[float] = []
    recalls: list[float] = []
    for fold in range(n_splits):
        test_mask = assignments == fold
        test_labels = labels[test_mask]
        if not np.any(test_labels == 1) or not np.any(test_labels == 0):
            continue
        train_mask = ~test_mask
        model = LGBMClassifier(**params)
        model.fit(dataset.matrix[train_mask], labels[train_mask])
        scores = model.predict_proba(dataset.matrix[test_mask])[:, 1]
        attack_scores = scores[test_labels == 1]
        benign_scores = scores[test_labels == 0]
        threshold = float(np.quantile(benign_scores, _FPR_QUANTILE))
        pr_aucs.append(float(average_precision_score(test_labels, scores)))
        recalls.append(float(np.mean(attack_scores >= threshold)))

    if len(pr_aucs) < _MIN_SPLITS:
        raise ValueError(
            f"fewer than {_MIN_SPLITS} usable folds ({len(pr_aucs)} of {n_splits})"
        )
    return {
        "pr_auc": sum(pr_aucs) / len(pr_aucs),
        "recall_at_fpr": sum(recalls) / len(recalls),
        "folds": float(len(pr_aucs)),
    }

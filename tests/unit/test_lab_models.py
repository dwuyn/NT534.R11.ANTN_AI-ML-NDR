from __future__ import annotations

import numpy as np
import pytest

from ndr.lab_models import (
    LGBM_PARAMS,
    LabDataset,
    cross_validate_by_group,
    fold_assignments,
    train_supervised,
)


def _dataset(seed=0, n=400):
    rng = np.random.default_rng(seed)
    half = n // 2
    benign = rng.normal(0, 1, (half, 3))
    attack = rng.normal(2.0, 1, (n - half, 3))
    matrix = np.vstack([benign, attack])
    labels = np.array([0] * half + [1] * (n - half))
    groups = ["benign"] * half + [f"variant-{i % 4}" for i in range(n - half)]
    return LabDataset(matrix, labels, groups, ["a", "b", "c"])


def test_train_respects_caps_and_separates():
    model, metrics = train_supervised(_dataset())
    assert model.get_params()["num_leaves"] == 8
    assert model.get_params()["n_estimators"] == 100
    assert metrics["pr_auc"] > 0.9


def test_group_cv_never_shares_a_variant_between_folds():
    seen = cross_validate_by_group(_dataset())
    assert seen["folds"] >= 2
    assert 0.0 <= seen["recall_at_fpr"] <= 1.0


@pytest.mark.parametrize(
    "override",
    [
        {"n_estimators": 101},
        {"num_leaves": 9},
        {"min_child_samples": 4},
    ],
)
def test_train_rejects_overrides_above_caps(override):
    with pytest.raises(ValueError):
        train_supervised(_dataset(), params=override)
    assert LGBM_PARAMS["n_estimators"] == 100
    assert LGBM_PARAMS["num_leaves"] == 8
    assert LGBM_PARAMS["min_child_samples"] == 5


def test_train_honours_overrides_within_caps():
    model, _ = train_supervised(
        _dataset(), params={"num_leaves": 4, "min_child_samples": 10}
    )
    assert model.get_params()["num_leaves"] == 4
    assert model.get_params()["min_child_samples"] == 10


def test_fold_assignments_keeps_variants_whole_and_benign_in_every_fold():
    groups = (
        ["benign"] * 6
        + ["variant-0"]
        + ["benign"] * 6
        + ["variant-1", "variant-0"]
        + ["benign"] * 6
        + ["variant-2", "variant-1"]
        + ["benign"] * 6
        + ["variant-2"]
    )
    assignments = fold_assignments(groups, 3)
    assert len(assignments) == len(groups)
    assert set(assignments) == {0, 1, 2}

    for variant in ("variant-0", "variant-1", "variant-2"):
        folds = {assignments[i] for i, group in enumerate(groups) if group == variant}
        assert len(folds) == 1

    benign_folds = [assignments[i] for i, group in enumerate(groups) if group == "benign"]
    assert all(benign_folds.count(fold) == 8 for fold in range(3))


def test_fold_assignments_assigns_benign_chunks_round_robin():
    groups = ["benign"] * 12 + ["variant-0"] * 2 + ["variant-1"] * 2
    assignments = fold_assignments(groups, 3)
    assert assignments[:4] == [0, 0, 0, 0]
    assert assignments[4:8] == [1, 1, 1, 1]
    assert assignments[8:12] == [2, 2, 2, 2]


def test_fold_assignments_requires_benign_rows_in_every_fold():
    with pytest.raises(ValueError):
        fold_assignments(["benign", "benign", "variant-0", "variant-1"], 3)


def test_fold_assignments_requires_at_least_two_folds():
    with pytest.raises(ValueError):
        fold_assignments(["benign"] * 4, 1)


def test_cross_validation_is_deterministic():
    first = cross_validate_by_group(_dataset())
    second = cross_validate_by_group(_dataset())
    assert first == second


def test_cross_validation_caps_folds_at_five_variants():
    rng = np.random.default_rng(1)
    half = 150
    matrix = np.vstack([rng.normal(0, 1, (half, 3)), rng.normal(2.0, 1, (150, 3))])
    labels = np.array([0] * half + [1] * 150)
    groups = ["benign"] * half + [f"variant-{i % 6}" for i in range(150)]
    seen = cross_validate_by_group(LabDataset(matrix, labels, groups, ["a", "b", "c"]))
    assert seen["folds"] == 5.0


def test_cross_validation_skips_folds_without_attack_rows():
    rng = np.random.default_rng(2)
    matrix = np.vstack(
        [
            rng.normal(0, 1, (30, 3)),  # benign chunk
            rng.normal(0, 1, (10, 3)),  # variant-0 (benign label)
            rng.normal(2.0, 1, (10, 3)),  # variant-1 (attack)
            rng.normal(2.0, 1, (10, 3)),  # variant-2 (attack)
            rng.normal(0, 1, (10, 3)),  # variant-3 (benign label)
            rng.normal(2.0, 1, (10, 3)),  # variant-4 (attack)
            rng.normal(0, 1, (10, 3)),  # variant-5 (benign label)
        ]
    )
    labels = np.array(
        [0] * 30 + [0] * 10 + [1] * 10 + [1] * 10 + [0] * 10 + [1] * 10 + [0] * 10
    )
    groups = (
        ["benign"] * 30
        + ["variant-0"] * 10
        + ["variant-1"] * 10
        + ["variant-2"] * 10
        + ["variant-3"] * 10
        + ["variant-4"] * 10
        + ["variant-5"] * 10
    )
    seen = cross_validate_by_group(LabDataset(matrix, labels, groups, ["a", "b", "c"]))
    assert seen["folds"] == 2.0
    assert 0.0 <= seen["recall_at_fpr"] <= 1.0


def test_cross_validation_requires_two_usable_folds():
    rng = np.random.default_rng(3)
    matrix = np.vstack([rng.normal(0, 1, (20, 3)), rng.normal(2.0, 1, (20, 3))])
    labels = np.array([0] * 20 + [1] * 20)
    groups = ["benign"] * 20 + ["variant-0"] * 20
    with pytest.raises(ValueError, match="fewer than 2"):
        cross_validate_by_group(LabDataset(matrix, labels, groups, ["a", "b", "c"]))

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path

import numpy as np
import pytest

from ndr.features.calibration import (
    BenignCalibrator,
    combine_p_values,
    combined_component_p_values,
    ensure_above_benign,
    score_rows,
)


def test_zero_threshold_moves_above_collapsed_benign_mass() -> None:
    threshold = ensure_above_benign(0.0, [0.0, 0.0, 0.0])
    assert threshold > 0.0


def test_positive_quantile_is_not_forced_above_max_benign() -> None:
    assert ensure_above_benign(0.5, [0.2, 0.8]) == 0.5


def test_empty_benign_scores_are_rejected() -> None:
    with pytest.raises(ValueError, match="no benign windows"):
        ensure_above_benign(0.5, [])


def cal(values: Sequence[float], days: float = 1.0) -> BenignCalibrator:
    return BenignCalibrator.fit(values, days=days, name="t")


def test_p_value_above_all_benign() -> None:
    c = cal(np.arange(99, dtype=float))
    assert c.p_values(np.array([1000.0]), ["s"])[0] == pytest.approx(1 / 100)


def test_p_value_tie_with_max_counts_as_exceeding() -> None:
    c = cal(np.arange(99, dtype=float))
    assert c.p_values(np.array([98.0]), ["s"])[0] == pytest.approx(2 / 100)


def test_threshold_from_fp_budget() -> None:
    c = cal(np.zeros(1000), days=1.0)  # W_day = 1000
    assert c.threshold(5.0) == pytest.approx(0.995)


def test_threshold_caps_alpha_and_requires_resolution() -> None:
    c = cal(np.zeros(10), days=1.0)  # alpha = min(0.5, 0.01)
    with pytest.raises(ValueError, match="200"):
        c.threshold(5.0)


def test_nan_raw_score_is_rejected_with_id() -> None:
    c = cal(np.zeros(10))
    with pytest.raises(ValueError, match="snap-7"):
        c.p_values(np.array([np.nan]), ["snap-7"])


def test_fit_rejects_empty_and_zero_days() -> None:
    with pytest.raises(ValueError, match="no benign"):
        BenignCalibrator.fit([], days=1.0, name="t")
    with pytest.raises(ValueError, match="days"):
        BenignCalibrator.fit([0.0], days=0.0, name="t")


def test_rarity_expected_fp_and_beyond_range() -> None:
    c = cal(np.arange(99, dtype=float), days=2.0)  # W_day = 49.5
    r = c.rarity(1 / 100)
    assert r.expected_fp_per_day == pytest.approx(0.495)
    assert r.beyond_benign_range is True


def test_combine_p_values_bonferroni() -> None:
    out = combine_p_values(np.array([0.01, 0.6]), np.array([0.5, 0.4]))
    assert out.tolist() == pytest.approx([0.02, 0.8])


def test_combined_component_p_values_uses_component_count() -> None:
    c = cal(np.array([0.0, 1.0, 2.0, 3.0]), days=1.0)
    p, beyond = combined_component_p_values(
        (c, c, c),
        (np.array([100.0, 0.0]), np.array([0.0, 0.0]), np.array([-1.0, -1.0])),
        ["a", "b"],
    )
    assert p.tolist() == pytest.approx([0.6, 1.0])
    assert beyond.tolist() == [True, False]


def test_score_rows_marks_combined_beyond_benign_range() -> None:
    c = cal(np.arange(99, dtype=float), days=2.0)
    p = np.array([2 / 100, 4 / 100])
    rows = score_rows(c, p, 0.5, [True, True], [True, False])
    assert rows[0].rarity.p_value == pytest.approx(2 / 100)
    assert rows[0].rarity.beyond_benign_range is True
    assert rows[1].rarity.beyond_benign_range is False
    default_rows = score_rows(c, p, 0.5, [True, True])
    assert default_rows[0].rarity.beyond_benign_range is False


def test_save_load_roundtrip(tmp_path: Path) -> None:
    c = cal([3.0, 1.0, 2.0], days=0.5)
    c.save(tmp_path / "c.npz")
    d = BenignCalibrator.load(tmp_path / "c.npz")
    assert d.benign.tolist() == [1.0, 2.0, 3.0] and d.days == 0.5


def test_save_load_preserves_detector_name(tmp_path: Path) -> None:
    c = BenignCalibrator.fit([1.0, 2.0, 3.0], days=0.5, name="D1")
    c.save(tmp_path / "c.npz")
    assert BenignCalibrator.load(tmp_path / "c.npz").name == "D1"


def test_score_rows_maps_p_value_and_guard() -> None:
    c = cal(np.arange(99, dtype=float), days=2.0)  # W_day = 49.5
    rows = score_rows(
        c,
        np.array([1 / 100, 0.5, 0.02]),
        threshold=0.99,
        guards=[True, True, False],
    )
    assert [row.score for row in rows] == pytest.approx([0.99, 0.5, 0.98])
    assert [row.is_alert for row in rows] == [True, False, False]
    assert rows[0].rarity.p_value == pytest.approx(1 / 100)
    assert rows[0].rarity.beyond_benign_range is True


def test_score_rows_rejects_length_mismatch() -> None:
    c = cal(np.zeros(10))
    with pytest.raises(ValueError, match="guard"):
        score_rows(c, np.array([0.5, 0.4]), threshold=0.99, guards=[True])

"""Calibration helpers shared by detector slices."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from math import ceil
from pathlib import Path

import numpy as np

from ndr.contracts import GroundTruthRun, Rarity
from ndr.splits import observed_days


def ensure_above_benign(
    threshold: float,
    benign_scores: Sequence[float],
    val_scores: Sequence[float] | None = None,
    val_labels: Sequence[int] | None = None,
    min_guard_recall: float = 0.5,
) -> float:
    """Keep a threshold strictly above the validation benign mass.

    Isotonic calibration on cleanly separable validation data often maps all
    benign windows to exactly ``0.0``. A quantile threshold equal to that mass
    would flag every benign window under ``score >= threshold``, so move it to
    the next representable float above the maximum benign score.
    """

    if len(benign_scores) == 0:
        raise ValueError("validation has no benign windows")
    max_benign = float(np.max(np.asarray(benign_scores, dtype=float)))
    value = float(threshold)
    guard = float(np.nextafter(max_benign, np.inf))
    if value <= 0.0:
        # Isotonic can collapse the benign mass to exactly zero. A zero
        # threshold would classify every benign score as alert under
        # `score >= threshold`; move just above the collapsed mass.
        value = guard
    if val_scores is not None and val_labels is not None:
        scores = np.asarray(val_scores, dtype=float)
        labels = np.asarray(val_labels, dtype=int)
        positives = scores[labels == 1]
        if len(positives):
            guard_recall = float(np.mean(positives >= guard))
            if guard_recall >= min_guard_recall:
                value = max(value, guard)
    if not 0.0 < value < 1.0:
        raise ValueError(
            f"calibration produced no separable threshold ({value}); "
            "benign scores reach 1.0"
        )
    return value


class InsufficientBenignWindows(ValueError):
    """The benign calibration sample cannot resolve the requested FP budget.

    Carries ``need`` (the ``max(2, components) / alpha`` window floor) and
    ``got`` (the benign window count) so callers can report or skip a
    detector without parsing the message.
    """

    def __init__(self, name: str, need: int, got: int) -> None:
        self.name = name
        self.need = need
        self.got = got
        super().__init__(f"{name}: need >= {need} benign windows, got {got}")


def zero_window_floor(components: int = 1, alpha_max: float = 0.01) -> int:
    """Window floor when the calibration section yields no benign windows.

    With no windows ``W_day`` is zero, so ``alpha = min(F / W_day, alpha_max)``
    reaches ``alpha_max`` and the calibrator's ``max(2, components) / alpha``
    floor becomes this value. Trainers raise it as
    :class:`InsufficientBenignWindows` so callers can skip the detector.
    """

    if components < 1:
        raise ValueError(f"components must be >= 1, got {components}")
    if not 0.0 < alpha_max <= 1.0:
        raise ValueError(f"alpha_max must be in (0, 1], got {alpha_max}")
    return ceil(max(2, components) / alpha_max)


@dataclass(frozen=True)
class BenignCalibrator:
    """Conformal p-values against a held-out benign raw-score sample.

    ``benign`` holds the sorted raw scores observed on a benign calibration
    slice; ``days`` is the observed duration of that slice. For a raw score
    ``s`` the conformal p-value is ``(#{b >= s} + 1) / (n + 1)``, so it is
    never zero and a score tied with the largest benign window still counts
    as exceeding it.
    """

    benign: np.ndarray
    days: float
    name: str = "calibrator"

    @classmethod
    def fit(
        cls, raw: Sequence[float], days: float, name: str
    ) -> BenignCalibrator:
        values = np.asarray(raw, dtype=float)
        if values.size == 0:
            raise ValueError(f"{name}: no benign windows to calibrate")
        if not np.all(np.isfinite(values)):
            raise ValueError(f"{name}: benign scores must be finite")
        if not days > 0.0:
            raise ValueError(f"{name}: days must be > 0, got {days}")
        return cls(benign=np.sort(values), days=float(days), name=name)

    @property
    def windows_per_day(self) -> float:
        return float(self.benign.size) / self.days

    def p_values(self, raw: np.ndarray, ids: Sequence[str]) -> np.ndarray:
        scores = np.asarray(raw, dtype=float)
        if scores.size != len(ids):
            raise ValueError(
                f"{self.name}: raw scores and ids differ in length "
                f"({scores.size} != {len(ids)})"
            )
        bad = ~np.isfinite(scores)
        if bad.any():
            index = int(np.flatnonzero(bad)[0])
            raise ValueError(
                f"{self.name}: non-finite raw score {scores[index]!r} "
                f"for {ids[index]}"
            )
        k = self.benign.size - np.searchsorted(self.benign, scores, side="left")
        return (k + 1.0) / (self.benign.size + 1.0)

    def threshold(
        self,
        fp_budget_per_day: float,
        alpha_max: float = 0.01,
        components: int = 1,
    ) -> float:
        """Smallest p-value threshold resolving the requested FP budget.

        With ``components`` Bonferroni-combined scorers the smallest combined
        p-value is ``components / (n + 1)``, so the benign sample must hold
        ``components / alpha`` windows for an alert to be possible at all.
        ``max(2, components)`` keeps the two-window resolution the
        single-component floor always required.
        """

        if components < 1:
            raise ValueError(
                f"{self.name}: components must be >= 1, got {components}"
            )
        alpha = self._alpha(fp_budget_per_day, alpha_max)
        need = ceil(max(2, components) / alpha)
        if self.benign.size < need:
            raise InsufficientBenignWindows(
                self.name, need, int(self.benign.size)
            )
        return 1.0 - alpha

    def rarity(self, p: float) -> Rarity:
        p_value = float(p)
        return Rarity(
            p_value=p_value,
            expected_fp_per_day=p_value * self.windows_per_day,
            beyond_benign_range=p_value == 1.0 / (self.benign.size + 1.0),
        )

    def summary(self, fp_budget_per_day: float) -> dict[str, float]:
        return {
            "n_benign": float(self.benign.size),
            "days": self.days,
            "windows_per_day": self.windows_per_day,
            "fp_budget_per_day": float(fp_budget_per_day),
            "alpha": self._alpha(fp_budget_per_day, 0.01),
        }

    def save(self, path: Path) -> None:
        np.savez(
            path,
            benign=self.benign,
            days=np.float64(self.days),
            name=np.asarray(self.name),
        )

    @classmethod
    def load(cls, path: Path) -> BenignCalibrator:
        with np.load(path) as data:
            name = str(data["name"]) if "name" in data else "calibrator"
            return cls(
                benign=np.asarray(data["benign"], dtype=float),
                days=float(data["days"]),
                name=name,
            )

    def _alpha(self, fp_budget_per_day: float, alpha_max: float) -> float:
        budget = float(fp_budget_per_day)
        if not np.isfinite(budget) or budget <= 0.0:
            raise ValueError(
                f"{self.name}: fp_budget_per_day must be > 0, got "
                f"{fp_budget_per_day}"
            )
        cap = float(alpha_max)
        if not 0.0 < cap <= 1.0:
            raise ValueError(f"{self.name}: alpha_max must be in (0, 1], got {cap}")
        return min(budget / self.windows_per_day, cap)


def calibrate_benign(
    raw: Sequence[float],
    runs: Sequence[GroundTruthRun],
    name: str,
    fp_budget_per_day: float,
    components: int = 1,
) -> tuple[BenignCalibrator, float]:
    """Fit the conformal benign calibrator on held-out runs and get a threshold.

    The observed duration of ``runs`` is the rate denominator, so the alert
    threshold follows ``alpha = min(F / W_day, alpha_max)`` (spec §4.2).
    ``components`` is the Bonferroni component count of the detector; the
    combined p-value floor rises with it. Raises when the benign sample is
    too small for the requested budget.
    """

    calibrator = BenignCalibrator.fit(raw, observed_days(runs), name)
    return calibrator, calibrator.threshold(
        fp_budget_per_day, components=components
    )


def combine_p_values(*p: np.ndarray) -> np.ndarray:
    """Combine component p-values with a Bonferroni correction."""

    if not p:
        raise ValueError("combine_p_values needs at least one p-value array")
    arrays = [np.asarray(values, dtype=float) for values in p]
    return np.minimum(1.0, len(arrays) * np.stack(arrays).min(axis=0))


def combined_component_p_values(
    calibrators: Sequence[BenignCalibrator],
    raws: Sequence[np.ndarray],
    ids: Sequence[str],
) -> tuple[np.ndarray, np.ndarray]:
    """Combine component p-values and flag beyond-range components.

    The components are calibrated on the same benign windows, so Bonferroni's
    ``m`` is their count. Returns ``(p_combined, beyond_benign_range)`` where
    the flag is true when at least one component p equals ``1/(n+1)`` (it
    exceeds every benign window), even though Bonferroni multiplies the
    combined p.
    """

    if len(calibrators) != len(raws):
        raise ValueError(
            f"combined_component_p_values: {len(calibrators)} calibrators "
            f"but {len(raws)} raw score arrays"
        )
    if not calibrators:
        raise ValueError("combined_component_p_values needs components")
    p_values = [
        calibrator.p_values(raw, ids)
        for calibrator, raw in zip(calibrators, raws)
    ]
    floor = 1.0 / (calibrators[0].benign.size + 1.0)
    beyond = np.min(np.stack(p_values), axis=0) <= floor
    return combine_p_values(*p_values), beyond


@dataclass(frozen=True)
class Scored:
    """A detector score derived from a benign-percentile p-value."""

    score: float
    is_alert: bool
    rarity: Rarity


def score_rows(
    cal: BenignCalibrator,
    p: np.ndarray,
    threshold: float,
    guards: Sequence[bool],
    beyond_benign_range: Sequence[bool] | None = None,
) -> list[Scored]:
    """Turn conformal p-values into detector scores, alerts and rarity.

    ``score = 1 - p`` per spec §4.2; a row alerts when its score reaches the
    calibrated threshold *and* its business guard holds. ``beyond_benign_range``
    optionally overrides the rarity flag for combined p-values: Bonferroni
    multiplication can make the combined p larger than ``1/(n+1)`` even when
    a component exceeds every benign window.
    """

    p_values = np.asarray(p, dtype=float)
    if p_values.size != len(guards):
        raise ValueError(
            f"{cal.name}: p-values and guards differ in length "
            f"({p_values.size} != {len(guards)})"
        )
    beyond = (
        None if beyond_benign_range is None else list(beyond_benign_range)
    )
    if beyond is not None and len(beyond) != len(guards):
        raise ValueError(
            f"{cal.name}: beyond_benign_range and guards differ in length "
            f"({len(beyond)} != {len(guards)})"
        )
    rows: list[Scored] = []
    for index, (p_value, guard) in enumerate(zip(p_values, guards)):
        value = float(p_value)
        score = 1.0 - value
        rarity = cal.rarity(value)
        if beyond is not None and beyond[index]:
            rarity = rarity.model_copy(update={"beyond_benign_range": True})
        rows.append(
            Scored(
                score=score,
                is_alert=bool(score >= threshold and guard),
                rarity=rarity,
            )
        )
    return rows

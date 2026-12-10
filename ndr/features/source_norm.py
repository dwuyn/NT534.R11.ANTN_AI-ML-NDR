"""Per-environment rank normalization fitted only on benign windows.

Public corpora differ in absolute scale (bytes, rates, host counts) even when
their behaviour is identical, so an absolute feature leaks the environment.
:class:`SourceNormalizer` replaces each value by its percentile inside the
benign windows of the same environment. Rank ties are broken by a seeded
uniform draw inside the tied block, so a discrete feature cannot leave a
constant mass at one percentile and a probe cannot recover the source from the
tie pattern.

The tables are fitted on the benign windows the caller passes in: audit folds
pass train/calibration-fold benign only. Environments and features with no
benign window raise instead of silently normalizing against another source.
"""

from __future__ import annotations

import hashlib
import json
import zlib
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path

import numpy as np


def _tie_fraction(seed: int, feature: str, value: float) -> float:
    """Deterministic uniform draw inside a tied block.

    The draw is keyed by the seed, feature and value, never by the
    environment: an environment-specific draw would inject the source identity
    the transform is meant to remove whenever a benign feature is discrete.
    """

    payload = f"{seed}|{feature}|{value.hex()}".encode()
    digest = hashlib.blake2b(payload, digest_size=8).digest()
    return int.from_bytes(digest, "big") / float(1 << 64)


@dataclass(frozen=True)
class SourceNormalizer:
    feature_names: tuple[str, ...]
    tables: dict[str, dict[str, np.ndarray]] = field(default_factory=dict)
    seed: int = 42

    @classmethod
    def fit(
        cls,
        rows: Iterable[tuple[str, Mapping[str, float]]],
        feature_names: Sequence[str],
        seed: int = 42,
    ) -> SourceNormalizer:
        """Build per-environment percentile tables from benign windows."""

        names = tuple(feature_names)
        if not names:
            raise ValueError("SourceNormalizer needs at least one feature")
        raw: dict[str, dict[str, list[float]]] = {}
        count = 0
        for environment, features in rows:
            if not environment:
                raise ValueError("row missing environment key")
            missing = [name for name in names if name not in features]
            if missing:
                raise ValueError(
                    f"row for {environment!r} missing feature(s): "
                    f"{', '.join(missing)}"
                )
            bucket = raw.setdefault(
                environment, {name: [] for name in names}
            )
            for name in names:
                value = float(features[name])
                if not np.isfinite(value):
                    raise ValueError(
                        f"non-finite {name}={value!r} for {environment!r}"
                    )
                bucket[name].append(value)
            count += 1
        if count == 0:
            raise ValueError("SourceNormalizer.fit got no benign windows")

        tables = {
            environment: {
                name: np.sort(np.asarray(values, dtype=float))
                for name, values in per_feature.items()
            }
            for environment, per_feature in raw.items()
        }
        return cls(feature_names=names, tables=tables, seed=int(seed))

    def environments(self) -> tuple[str, ...]:
        return tuple(sorted(self.tables))

    def _percentile(
        self, environment: str, feature: str, values: np.ndarray, value: float
    ) -> float:
        total = values.size
        low = int(np.searchsorted(values, value, side="left"))
        high = int(np.searchsorted(values, value, side="right"))
        if low == high:
            return low / total
        if high - low == 1:
            # A unique value sits between its neighbours; mid-rank keeps the
            # transform monotone instead of adding noise to every observation.
            return (low + 0.5) / total
        draw = _tie_fraction(self.seed, feature, value)
        return (low + draw * (high - low)) / total

    def transform(
        self, environment: str, features: Mapping[str, float]
    ) -> dict[str, float]:
        """Rank-transform one window inside its own environment's benign table."""

        table = self.tables.get(environment)
        if table is None:
            raise KeyError(
                f"no benign normalization table for environment "
                f"{environment!r} (seen: {', '.join(self.environments()) or 'none'})"
            )
        missing = [name for name in self.feature_names if name not in features]
        if missing:
            raise ValueError(
                f"features for {environment!r} missing: {', '.join(missing)}"
            )
        transformed: dict[str, float] = {}
        for name in self.feature_names:
            value = float(features[name])
            if not np.isfinite(value):
                raise ValueError(
                    f"non-finite {name}={value!r} for environment {environment!r}"
                )
            transformed[name] = self._percentile(
                environment, name, table[name], value
            )
        return transformed

    def transform_matrix(
        self, environment: str, matrix: np.ndarray
    ) -> np.ndarray:
        """Rank-transform a whole window matrix for one environment."""

        table = self.tables.get(environment)
        if table is None:
            raise KeyError(
                f"no benign normalization table for environment {environment!r}"
            )
        values = np.asarray(matrix, dtype=float)
        if values.ndim != 2 or values.shape[1] != len(self.feature_names):
            raise ValueError(
                f"expected a matrix with {len(self.feature_names)} columns, "
                f"got {values.shape}"
            )
        transformed = np.empty_like(values)
        for position, name in enumerate(self.feature_names):
            column = table[name]
            total = column.size
            data = values[:, position]
            low = np.searchsorted(column, data, side="left")
            high = np.searchsorted(column, data, side="right")
            transformed[:, position] = low / total
            unique_values = high > low
            if not unique_values.any():
                continue
            tied = (high - low) > 1
            single = unique_values & ~tied
            transformed[single, position] = (low[single] + 0.5) / total
            if not tied.any():
                continue
            # Draw once per observation, uniformly inside its tied block.
            # A value-keyed draw would map every duplicate to the same
            # percentile, which the environment probe then reads as source
            # leakage.
            rng = np.random.default_rng(
                self.seed ^ zlib.crc32(name.encode("utf-8"))
            )
            positions = np.flatnonzero(tied)
            draws = rng.random(positions.size)
            transformed[positions, position] = (
                low[positions] + draws
            ) / total
        return transformed

    def transform_rows(
        self, rows: Iterable[tuple[str, Mapping[str, float]]]
    ) -> list[dict[str, float]]:
        return [self.transform(environment, features) for environment, features in rows]

    def save(self, path: Path) -> None:
        payload = {
            "seed": self.seed,
            "feature_names": list(self.feature_names),
            "environments": {
                environment: {
                    name: values.tolist() for name, values in per_feature.items()
                }
                for environment, per_feature in self.tables.items()
            },
        }
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(
            json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )

    @classmethod
    def load(cls, path: Path) -> SourceNormalizer:
        payload = json.loads(Path(path).read_text(encoding="utf-8"))
        names = tuple(str(name) for name in payload["feature_names"])
        tables = {
            str(environment): {
                str(name): np.asarray(values, dtype=float)
                for name, values in per_feature.items()
            }
            for environment, per_feature in payload["environments"].items()
        }
        return cls(
            feature_names=names,
            tables=tables,
            seed=int(payload.get("seed", 42)),
        )

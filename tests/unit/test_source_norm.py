from __future__ import annotations

import json
from pathlib import Path

import pytest

from ndr.features.source_norm import SourceNormalizer


def _rows(environment: str, values: list[float]) -> list[tuple[str, dict[str, float]]]:
    return [(environment, {"f": value}) for value in values]


def _fit(*groups: tuple[str, list[float]]) -> SourceNormalizer:
    rows: list[tuple[str, dict[str, float]]] = []
    for environment, values in groups:
        rows.extend(_rows(environment, values))
    return SourceNormalizer.fit(rows, ("f",), seed=7)


def test_fit_builds_one_table_per_environment() -> None:
    normalizer = _fit(("a", [0.0, 10.0]), ("b", [100.0, 200.0]))

    assert sorted(normalizer.tables) == ["a", "b"]
    assert normalizer.tables["a"]["f"].tolist() == [0.0, 10.0]
    assert normalizer.tables["b"]["f"].tolist() == [100.0, 200.0]


def test_transform_is_monotone_and_in_unit_interval() -> None:
    normalizer = _fit(("a", [0.0, 1.0, 2.0, 3.0, 4.0]))

    values = [
        normalizer.transform("a", {"f": value})["f"]
        for value in (-1.0, 0.0, 1.0, 2.5, 4.0, 99.0)
    ]

    assert values == sorted(values)
    assert values[0] == 0.0
    assert values[-1] == 1.0
    assert all(0.0 <= value <= 1.0 for value in values)


def test_transform_uses_environment_table_not_global_scale() -> None:
    normalizer = _fit(("small", [1.0, 2.0, 3.0]), ("large", [1000.0, 2000.0, 3000.0]))

    small = normalizer.transform("small", {"f": 2.0})["f"]
    large = normalizer.transform("large", {"f": 2000.0})["f"]

    assert small == pytest.approx(large, abs=0.05)


def test_ties_are_broken_by_a_seeded_draw_inside_the_tied_block() -> None:
    normalizer = _fit(("a", [5.0, 5.0, 5.0, 5.0]))

    first = normalizer.transform("a", {"f": 5.0})["f"]
    second = normalizer.transform("a", {"f": 5.0})["f"]

    assert first == second
    assert 0.0 <= first <= 1.0


def test_identical_tables_transform_identically_across_environments() -> None:
    normalizer = _fit(("a", [5.0] * 50), ("b", [5.0] * 50))

    left = normalizer.transform("a", {"f": 5.0})["f"]
    right = normalizer.transform("b", {"f": 5.0})["f"]

    assert left == right
    assert left != 0.5


def test_transform_refuses_unknown_environment() -> None:
    normalizer = _fit(("a", [1.0, 2.0]))

    with pytest.raises(KeyError, match="unseen"):
        normalizer.transform("unseen", {"f": 1.0})


def test_fit_refuses_missing_features_and_empty_rows() -> None:
    with pytest.raises(ValueError, match="no benign windows"):
        SourceNormalizer.fit([], ("f",))

    with pytest.raises(ValueError, match="missing feature"):
        SourceNormalizer.fit([("a", {"g": 1.0})], ("f",))


def test_json_round_trip_preserves_transform(tmp_path: Path) -> None:
    normalizer = _fit(("a", [0.0, 1.0, 2.0]), ("b", [4.0, 5.0]))
    path = tmp_path / "normalizer.json"
    normalizer.save(path)

    loaded = SourceNormalizer.load(path)

    assert loaded.feature_names == normalizer.feature_names
    for environment in normalizer.tables:
        for name, values in normalizer.tables[environment].items():
            assert loaded.tables[environment][name].tolist() == values.tolist()
    assert loaded.transform("b", {"f": 5.0}) == normalizer.transform("b", {"f": 5.0})
    assert json.loads(path.read_text(encoding="utf-8"))["environments"]


def test_transform_matrix_matches_scalar_transform() -> None:
    normalizer = _fit(("a", [0.0, 1.0, 2.0, 2.0, 5.0]))
    matrix = [[0.0], [2.0], [2.0], [9.0], [-1.0]]

    transformed = normalizer.transform_matrix("a", matrix)

    for row, expected in zip(matrix, transformed):
        assert expected[0] == normalizer.transform("a", {"f": row[0]})["f"]

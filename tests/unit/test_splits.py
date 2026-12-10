from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

import pytest

from ndr.contracts import GroundTruthRun
from ndr.splits import load_runs, load_splits, observed_days, ordered_split


def run(
    run_id: str = "run-00",
    kind: str = "benign",
    start: str = "2026-12-01T00:00:00Z",
    end: str = "2026-12-01T01:00:00Z",
    variant: str = "base",
) -> GroundTruthRun:
    return GroundTruthRun(
        run_id=run_id,
        scenario="test",
        kind=kind,
        variant=variant,
        start_ts=datetime.fromisoformat(start.replace("Z", "+00:00")),
        end_ts=datetime.fromisoformat(end.replace("Z", "+00:00")),
        tool="pytest",
    )


def _write_run(root: Path, record: GroundTruthRun, filename: str | None = None) -> Path:
    run_dir = root / record.run_id
    run_dir.mkdir(parents=True)
    (run_dir / "run.json").write_text(record.model_dump_json(), encoding="utf-8")
    if filename is not None:
        (run_dir / filename).write_text("", encoding="utf-8")
    return run_dir


def make_runs(root: Path, benign: int, attack: int) -> Path:
    for index in range(attack):
        _write_run(root, run(run_id=f"attack-{index:02d}", kind="attack"))
    for index in range(benign):
        _write_run(root, run(run_id=f"benign-{index:02d}", kind="benign"))
    return root


def test_ordered_split_partitions_by_kind(tmp_path: Path) -> None:
    corpus = make_runs(tmp_path, benign=6, attack=6)
    split = ordered_split(corpus)
    names = lambda paths: [p.name for p in paths]
    assert names(split.train) == [
        "attack-00",
        "attack-01",
        "attack-02",
        "benign-00",
        "benign-01",
        "benign-02",
    ]
    assert names(split.calibration) == ["benign-03", "benign-04"]
    assert names(split.report) == [
        "attack-03",
        "attack-04",
        "attack-05",
        "benign-05",
    ]


def test_ordered_split_stratifies_benign_variants(tmp_path: Path) -> None:
    # Four CDN runs, two update runs and two attack runs: every benign
    # family must land in train and calibration, and the 4-run family also
    # in report.
    for index in range(4):
        _write_run(tmp_path, run(f"cdn-{index:02d}", variant="cdn"))
    for index in range(2):
        _write_run(tmp_path, run(f"update-{index:02d}", variant="update"))
    for index in range(2):
        _write_run(tmp_path, run(f"attack-{index:02d}", kind="attack"))

    split = ordered_split(tmp_path)
    names = lambda paths: [p.name for p in paths]

    assert names(split.train) == [
        "attack-00",
        "cdn-00",
        "cdn-01",
        "update-00",
    ]
    assert names(split.calibration) == ["cdn-02", "update-01"]
    assert names(split.report) == ["attack-01", "cdn-03"]


def test_ordered_split_small_variant_takes_train_first(tmp_path: Path) -> None:
    _write_run(tmp_path, run("cdn-00", variant="cdn"))
    for index in range(4):
        _write_run(tmp_path, run(f"update-{index:02d}", variant="update"))

    split = ordered_split(tmp_path)
    names = lambda paths: [p.name for p in paths]

    assert names(split.train) == ["cdn-00", "update-00", "update-01"]
    assert names(split.calibration) == ["update-02"]
    assert names(split.report) == ["update-03"]


def test_ordered_split_needs_benign_in_every_part(tmp_path: Path) -> None:
    # A single-run family can only fill train, leaving calibration empty.
    with pytest.raises(ValueError, match="benign"):
        ordered_split(make_runs(tmp_path, benign=1, attack=2))


def test_ordered_split_without_attacks_has_empty_attack_parts(tmp_path: Path) -> None:
    split = ordered_split(make_runs(tmp_path, benign=4, attack=0))
    assert [p.name for p in split.train] == ["benign-00", "benign-01"]
    assert [p.name for p in split.calibration] == ["benign-02"]
    assert [p.name for p in split.report] == ["benign-03"]


def test_load_splits_rejects_overlap(tmp_path: Path) -> None:
    root = make_runs(tmp_path, benign=3, attack=0)
    path = tmp_path / "splits.json"
    path.write_text(
        json.dumps(
            {
                "D1": {
                    "train": ["benign-00"],
                    "calibration": ["benign-00"],
                    "report": ["benign-01"],
                }
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="benign-00"):
        load_splits(path, root)


def test_load_splits_resolves_run_dirs(tmp_path: Path) -> None:
    root = make_runs(tmp_path, benign=3, attack=0)
    path = tmp_path / "splits.json"
    path.write_text(
        json.dumps(
            {
                "D1": {
                    "train": ["benign-00"],
                    "calibration": ["benign-01"],
                    "report": ["benign-02"],
                }
            }
        ),
        encoding="utf-8",
    )
    splits = load_splits(path, root)
    assert [p.name for p in splits["D1"].train] == ["benign-00"]
    assert all((p / "run.json").is_file() for p in splits["D1"].calibration)


def test_load_splits_rejects_run_dir_without_manifest(tmp_path: Path) -> None:
    root = make_runs(tmp_path, benign=2, attack=0)
    (root / "benign-02").mkdir()
    path = tmp_path / "splits.json"
    path.write_text(
        json.dumps(
            {
                "D1": {
                    "train": ["benign-00"],
                    "calibration": ["benign-01"],
                    "report": ["benign-02"],
                }
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(FileNotFoundError, match="run.json"):
        load_splits(path, root)


def test_load_runs_pairs_manifest_with_log(tmp_path: Path) -> None:
    root = tmp_path / "corpus"
    first = _write_run(root, run(run_id="benign-00"), filename="conn.jsonl")
    second = _write_run(root, run(run_id="benign-01"), filename="conn.jsonl")
    loaded = load_runs([second, first], "conn.jsonl")
    assert [record.run_id for record, _ in loaded] == ["benign-00", "benign-01"]
    assert loaded[0][1] == first / "conn.jsonl"


def test_load_runs_requires_requested_log(tmp_path: Path) -> None:
    root = tmp_path / "corpus"
    run_dir = _write_run(root, run())
    with pytest.raises(FileNotFoundError, match="conn.jsonl"):
        load_runs([run_dir], "conn.jsonl")


def test_observed_days_sums_run_durations() -> None:
    runs = [
        run(start="2026-12-01T00:00:00Z", end="2026-12-01T12:00:00Z"),
        run(start="2026-12-02T00:00:00Z", end="2026-12-02T06:00:00Z"),
    ]
    assert observed_days(runs) == pytest.approx(0.75)


def test_observed_days_rejects_zero_duration() -> None:
    with pytest.raises(ValueError, match="duration"):
        observed_days(
            [run(start="2026-12-01T00:00:00Z", end="2026-12-01T00:00:00Z")]
        )


def test_load_splits_ignores_underscore_metadata(tmp_path: Path) -> None:
    root = make_runs(tmp_path, benign=3, attack=0)
    path = tmp_path / "splits.json"
    path.write_text(
        json.dumps(
            {
                "_note": "v0 - metadata only",
                "D1": {
                    "train": ["benign-00"],
                    "calibration": ["benign-01"],
                    "report": ["benign-02"],
                },
            }
        ),
        encoding="utf-8",
    )
    splits = load_splits(path, root)
    assert set(splits) == {"D1"}


def test_load_splits_rejects_empty_calibration(tmp_path: Path) -> None:
    root = make_runs(tmp_path, benign=3, attack=0)
    path = tmp_path / "splits.json"
    path.write_text(
        json.dumps(
            {
                "D1": {
                    "train": ["benign-00"],
                    "calibration": [],
                    "report": ["benign-01", "benign-02"],
                }
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="calibration"):
        load_splits(path, root)

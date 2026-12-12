from __future__ import annotations

import json
import shutil
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

import pytest

from ndr.contracts import GroundTruthRun
from ndr.splits import (
    build_lab_v3_split,
    load_runs,
    load_splits,
    observed_days,
    ordered_split,
    parse_day_ranges,
    write_lab_v3_split,
)


def run(
    run_id: str = "run-00",
    kind: str = "benign",
    start: str = "2026-12-01T00:00:00Z",
    end: str = "2026-12-01T01:00:00Z",
    variant: str = "base",
    expected_detection: tuple[str, ...] = (),
) -> GroundTruthRun:
    return GroundTruthRun(
        run_id=run_id,
        scenario="test",
        kind=kind,
        variant=variant,
        start_ts=datetime.fromisoformat(start.replace("Z", "+00:00")),
        end_ts=datetime.fromisoformat(end.replace("Z", "+00:00")),
        tool="pytest",
        expected_detection=list(expected_detection),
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


LAB_V3_DATES = {
    1: "2026-12-01",
    2: "2026-12-02",
    3: "2026-12-03",
    4: "2026-12-04",
    5: "2026-12-05",
    6: "2026-12-06",
    7: "2026-12-07",
}


def _lab_v3_corpus(tmp_path: Path) -> tuple[Path, Path]:
    root = tmp_path / "corpus"
    for index, day in LAB_V3_DATES.items():
        _write_run(
            root,
            run(
                run_id=f"benign-{index:02d}",
                variant="daily",
                start=f"{day}T00:00:00Z",
                end=f"{day}T01:00:00Z",
            ),
        )
    _write_run(
        root,
        run(
            run_id="attack-nmap",
            kind="attack",
            variant="nmap_fast",
            start="2026-12-01T10:00:00Z",
            end="2026-12-01T10:10:00Z",
            expected_detection=("D2",),
        ),
    )
    _write_run(
        root,
        run(
            run_id="attack-nmap-2",
            kind="attack",
            variant="nmap_fast",
            start="2026-12-02T10:00:00Z",
            end="2026-12-02T10:10:00Z",
            expected_detection=("D2",),
        ),
    )
    _write_run(
        root,
        run(
            run_id="attack-beacon",
            kind="attack",
            variant="beacon_https",
            start="2026-12-06T10:00:00Z",
            end="2026-12-06T11:00:00Z",
            expected_detection=("D5",),
        ),
    )
    _write_run(
        root,
        run(
            run_id="attack-beacon-2",
            kind="attack",
            variant="beacon_https",
            start="2026-12-07T10:00:00Z",
            end="2026-12-07T11:00:00Z",
            expected_detection=("D5",),
        ),
    )
    variants = tmp_path / "variants.json"
    variants.write_text(
        json.dumps(
            {
                "variants": {
                    "nmap_fast": "train",
                    "beacon_https": "report",
                }
            }
        ),
        encoding="utf-8",
    )
    return root, variants


def _names(paths) -> list[str]:
    return [path.name for path in paths]


def test_build_lab_v3_split_routes_benign_and_attacks_by_day(
    tmp_path: Path,
) -> None:
    root, variants = _lab_v3_corpus(tmp_path)
    split = build_lab_v3_split(root, variants)
    assert set(split) == {"D1", "D2", "D5"}
    assert _names(split["D1"].train) == [
        "benign-01",
        "attack-nmap",
        "benign-02",
        "attack-nmap-2",
    ]
    assert _names(split["D1"].calibration) == [
        "benign-03",
        "benign-04",
        "benign-05",
    ]
    assert _names(split["D1"].report) == [
        "benign-06",
        "attack-beacon",
        "benign-07",
        "attack-beacon-2",
    ]
    assert _names(split["D2"].train) == [
        "benign-01",
        "attack-nmap",
        "benign-02",
        "attack-nmap-2",
    ]
    assert _names(split["D2"].report) == ["benign-06", "benign-07"]
    assert _names(split["D5"].train) == ["benign-01", "benign-02"]
    assert _names(split["D5"].report) == [
        "benign-06",
        "attack-beacon",
        "benign-07",
        "attack-beacon-2",
    ]
    attack_names = [
        name
        for section in ("train", "calibration", "report")
        for name in _names(getattr(split["D1"], section))
        if name.startswith("attack-")
    ]
    assert sorted(attack_names) == [
        "attack-beacon",
        "attack-beacon-2",
        "attack-nmap",
        "attack-nmap-2",
    ]
    assert not [
        name
        for name in _names(split["D1"].calibration)
        if name.startswith("attack-")
    ]


def test_build_lab_v3_split_round_trips_through_load_splits(
    tmp_path: Path,
) -> None:
    root, variants = _lab_v3_corpus(tmp_path)
    out = tmp_path / "splits.json"
    write_lab_v3_split(build_lab_v3_split(root, variants), out)
    loaded = load_splits(out, root)
    assert set(loaded) == {"D1", "D2", "D5"}
    assert _names(loaded["D1"].report) == [
        "benign-06",
        "attack-beacon",
        "benign-07",
        "attack-beacon-2",
    ]
    assert _names(loaded["D5"].calibration)[0] == "benign-03"


def test_build_lab_v3_split_reads_nested_day_folders(tmp_path: Path) -> None:
    # ``daily.sh`` writes ``runs/<day>/<run-id>``; copying per-day folders
    # into a corpus root must still find every manifest.
    root, variants = _lab_v3_corpus(tmp_path)
    expected = build_lab_v3_split(root, variants)

    nested = tmp_path / "nested"
    for index, run_dir in enumerate(sorted(root.iterdir())):
        target = nested / f"day-{index:02d}" / run_dir.name
        target.parent.mkdir(parents=True)
        shutil.move(str(run_dir), target)
    # A second copy of one run under another day folder shares its run_id and
    # must be deduplicated rather than counted twice.
    source = next(nested.glob("*/benign-01"))
    duplicate = nested / "day-99" / "benign-01"
    duplicate.parent.mkdir()
    shutil.copytree(source, duplicate)

    split = build_lab_v3_split(nested, variants)
    for detector in ("D1", "D2", "D5"):
        for section in ("train", "calibration", "report"):
            assert _names(getattr(split[detector], section)) == _names(
                getattr(expected[detector], section)
            )
    assert _names(split["D1"].train).count("benign-01") == 1


def test_build_lab_v3_split_rejects_attack_on_calibration_day(
    tmp_path: Path,
) -> None:
    root, variants = _lab_v3_corpus(tmp_path)
    _write_run(
        root,
        run(
            run_id="attack-cal",
            kind="attack",
            variant="nmap_fast",
            start="2026-12-03T10:00:00Z",
            end="2026-12-03T10:10:00Z",
            expected_detection=("D2",),
        ),
    )
    with pytest.raises(ValueError, match="calibration day"):
        build_lab_v3_split(root, variants)


def test_build_lab_v3_split_rejects_unmapped_report_variant(
    tmp_path: Path,
) -> None:
    root, variants = _lab_v3_corpus(tmp_path)
    variants.write_text(
        json.dumps({"variants": {"nmap_fast": "train"}}), encoding="utf-8"
    )
    with pytest.raises(ValueError, match="not classified"):
        build_lab_v3_split(root, variants)


def test_build_lab_v3_split_rejects_variant_on_the_wrong_day(
    tmp_path: Path,
) -> None:
    root, variants = _lab_v3_corpus(tmp_path)
    variants.write_text(
        json.dumps(
            {"variants": {"nmap_fast": "train", "beacon_https": "train"}}
        ),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="mapped to train"):
        build_lab_v3_split(root, variants)


def test_build_lab_v3_split_rejects_runs_outside_the_day_ranges(
    tmp_path: Path,
) -> None:
    root, variants = _lab_v3_corpus(tmp_path)
    _write_run(
        root,
        run(
            run_id="benign-08",
            variant="daily",
            start="2026-12-08T00:00:00Z",
            end="2026-12-08T01:00:00Z",
        ),
    )
    with pytest.raises(ValueError, match="outside"):
        build_lab_v3_split(root, variants)


def test_build_lab_v3_split_matches_eval_day_numbering(
    tmp_path: Path,
) -> None:
    from ndr.eval_lab import _run_day

    root = tmp_path / "corpus"
    dates = [
        date(2026, 12, 12) + timedelta(days=offset) for offset in range(7)
    ]
    for index, day in enumerate(dates, start=1):
        # Local 00:30 is 17:30Z on the previous UTC day.
        _write_run(
            root,
            run(
                run_id=f"benign-{index:02d}",
                variant="daily",
                start=f"{day.isoformat()}T00:30:00+07:00",
                end=f"{day.isoformat()}T01:30:00+07:00",
            ),
        )
    attacks = (
        ("attack-train-1", "nmap_fast", dates[0]),
        ("attack-train-2", "nmap_fast", dates[1]),
        ("attack-report-1", "beacon_https", dates[5]),
        ("attack-report-2", "beacon_https", dates[6]),
    )
    records = []
    for run_id, variant, day in attacks:
        record = run(
            run_id=run_id,
            kind="attack",
            variant=variant,
            start=f"{day.isoformat()}T10:00:00+07:00",
            end=f"{day.isoformat()}T11:00:00+07:00",
            expected_detection=("D2" if variant == "nmap_fast" else "D5",),
        )
        _write_run(root, record)
        records.append(record)
    variants = tmp_path / "variants.json"
    variants.write_text(
        json.dumps(
            {
                "variants": {
                    "nmap_fast": "train",
                    "beacon_https": "report",
                }
            }
        ),
        encoding="utf-8",
    )
    split = build_lab_v3_split(root, variants)

    train_dates = {
        _run_day(record)
        for record in records
        if record.variant == "nmap_fast"
    }
    report_dates = {
        _run_day(record)
        for record in records
        if record.variant == "beacon_https"
    }
    assert train_dates == {dates[0], dates[1]}
    assert report_dates == {dates[5], dates[6]}
    name_dates = {
        f"benign-{index:02d}": day
        for index, day in enumerate(dates, start=1)
    }
    assert {
        name_dates[path.name]
        for path in split["D1"].train
        if path.name.startswith("benign-")
    } == train_dates
    assert {
        name_dates[path.name]
        for path in split["D1"].report
        if path.name.startswith("benign-")
    } == report_dates
    assert {
        name_dates[path.name] for path in split["D1"].calibration
    } == set(dates[2:5])
    assert _names(split["D1"].train) == [
        "benign-01",
        "attack-train-1",
        "benign-02",
        "attack-train-2",
    ]
    assert _names(split["D1"].report) == [
        "benign-06",
        "attack-report-1",
        "benign-07",
        "attack-report-2",
    ]


def test_parse_day_ranges() -> None:
    assert parse_day_ranges("1-2") == frozenset({1, 2})
    assert parse_day_ranges("3,6-7") == frozenset({3, 6, 7})
    with pytest.raises(ValueError):
        parse_day_ranges("0-1")
    with pytest.raises(ValueError):
        parse_day_ranges("5-4")


def test_split_v3_cli_writes_manifest(tmp_path: Path, capsys) -> None:
    from ndr import cli

    root, variants = _lab_v3_corpus(tmp_path)
    out = tmp_path / "splits.json"
    code = cli.main(
        [
            "split-v3",
            "--runs",
            str(root),
            "--variants",
            str(variants),
            "--out",
            str(out),
        ]
    )
    assert code == 0
    payload = json.loads(out.read_text(encoding="utf-8"))
    assert set(payload) == {"D1", "D2", "D5"}
    assert payload["D2"]["train"] == [
        "benign-01",
        "attack-nmap",
        "benign-02",
        "attack-nmap-2",
    ]
    assert "wrote 3 detector splits" in capsys.readouterr().out

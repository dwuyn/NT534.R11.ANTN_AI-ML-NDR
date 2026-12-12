"""Explicit train/calibration/report run splits for ML training and calibration."""

from __future__ import annotations

import json
import math
from collections.abc import Collection, Mapping, Sequence
from datetime import date
from pathlib import Path

from ndr.contracts import GroundTruthRun, StrictModel
from ndr.labgen.day import lab_day

MANIFEST_NAME = "run.json"
SECTIONS = ("train", "calibration", "report")


class RunSplit(StrictModel):
    """Run directories (each holding a ``run.json``) per split section."""

    train: list[Path]
    calibration: list[Path]
    report: list[Path]


def _read_run(run_dir: Path) -> GroundTruthRun:
    manifest = run_dir / MANIFEST_NAME
    if not manifest.is_file():
        raise FileNotFoundError(manifest)
    try:
        return GroundTruthRun.model_validate_json(manifest.read_text(encoding="utf-8"))
    except Exception as exc:
        raise ValueError(f"{manifest}: {exc}") from exc


def load_runs(
    run_dirs: Sequence[Path], filename: str = "conn.jsonl"
) -> list[tuple[GroundTruthRun, Path]]:
    """Load explicit run directories, sorted by ``run_id``.

    The explicit-directory equivalent of :func:`ndr.anomaly.train.discover_runs`.
    """
    loaded = [(_read_run(run_dir), run_dir) for run_dir in run_dirs]
    loaded.sort(key=lambda item: item[0].run_id)
    runs: list[tuple[GroundTruthRun, Path]] = []
    for record, run_dir in loaded:
        data_path = run_dir / filename
        if not data_path.is_file():
            raise FileNotFoundError(data_path)
        runs.append((record, data_path))
    return runs


def benign_runs(
    runs: Sequence[tuple[GroundTruthRun, Path]],
    section: str,
    attacks_allowed: bool = False,
) -> list[tuple[GroundTruthRun, Path]]:
    """Select benign runs from one split section.

    Calibration sections must hold only benign runs so no attack window can
    leak into the benign score distribution. Train sections may carry attack
    runs for supervised baselines; they are filtered out here.
    """

    benign = [(run, path) for run, path in runs if run.kind == "benign"]
    if not benign:
        raise ValueError(f"no benign runs in split.{section}")
    if not attacks_allowed and len(benign) != len(runs):
        ignored = [run.run_id for run, _ in runs if run.kind != "benign"]
        raise ValueError(
            f"split.{section} must hold only benign runs, got attack runs: "
            f"{', '.join(ignored)}"
        )
    return benign


def ordered_split(input_dir: Path) -> RunSplit:
    """Deterministic split stratified by benign ``variant``.

    Benign runs are grouped by variant (sorted by ``run_id`` within a group)
    and each group independently gets ``ceil(n/2)`` train, ``ceil(n/4)``
    calibration and the rest report. This keeps every benign family (CDN
    browsing, updates, ...) in both train and calibration, so a family seen
    only in calibration cannot sit at the top of the benign score range.
    Families with fewer than three runs allocate train first, then
    calibration. Attack runs keep the original half/rest split.
    """

    manifests = sorted(input_dir.glob(f"*/{MANIFEST_NAME}"))
    if not manifests:
        raise ValueError(f"no {MANIFEST_NAME} under {input_dir}")
    runs = sorted(
        ((_read_run(path.parent), path.parent) for path in manifests),
        key=lambda item: (item[0].run_id, item[1].name),
    )

    benign_by_variant: dict[str, list[Path]] = {}
    attack: list[Path] = []
    for record, run_dir in runs:
        if record.kind == "benign":
            benign_by_variant.setdefault(record.variant, []).append(run_dir)
        else:
            attack.append(run_dir)

    train_benign: list[Path] = []
    calibration_benign: list[Path] = []
    report_benign: list[Path] = []
    for group in benign_by_variant.values():
        count = len(group)
        if count >= 3:
            train_count = math.ceil(count / 2)
            calibration_count = math.ceil(count / 4)
        else:
            train_count = min(1, count)
            calibration_count = count - train_count
        train_benign.extend(group[:train_count])
        calibration_benign.extend(
            group[train_count : train_count + calibration_count]
        )
        report_benign.extend(group[train_count + calibration_count :])

    if min(len(train_benign), len(calibration_benign)) < 1:
        raise ValueError(
            "need at least 1 benign run in train and calibration "
            f"(got {len(train_benign)} train, {len(calibration_benign)} "
            f"calibration from {len(runs) - len(attack)} benign runs); "
            "add runs until every variant reaches train and calibration"
        )

    train_attack = math.ceil(len(attack) / 2)

    return RunSplit(
        train=attack[:train_attack] + train_benign,
        calibration=calibration_benign,
        report=attack[train_attack:] + report_benign,
    )


def load_splits(path: Path, runs_root: Path) -> dict[str, RunSplit]:
    """Load a ``{"D1": {...}}`` manifest; entries are relative to ``runs_root``."""
    payload = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(payload, dict):
        raise ValueError(f"{path}: expected an object mapping dataset to split")

    splits: dict[str, RunSplit] = {}
    for dataset, raw in payload.items():
        if dataset.startswith("_"):
            continue
        split = RunSplit.model_validate(raw)
        if not split.calibration:
            raise ValueError(
                f"{path}: dataset {dataset} has an empty calibration section; "
                "thresholds must be calibrated on held-out benign runs"
            )
        seen: dict[str, str] = {}
        resolved: dict[str, list[Path]] = {}
        for section in SECTIONS:
            run_dirs: list[Path] = []
            for entry in getattr(split, section):
                run_dir = entry if entry.is_absolute() else runs_root / entry
                if not (run_dir / MANIFEST_NAME).is_file():
                    raise FileNotFoundError(run_dir / MANIFEST_NAME)
                if run_dir.name in seen:
                    raise ValueError(
                        f"run {run_dir.name} appears in both "
                        f"{seen[run_dir.name]} and {section} (dataset {dataset})"
                    )
                seen[run_dir.name] = section
                run_dirs.append(run_dir)
            resolved[section] = run_dirs
        splits[dataset] = RunSplit(**resolved)
    return splits


def parse_day_ranges(spec: str) -> frozenset[int]:
    """Parse ``1-2`` or ``3,5-7`` into 1-based ``lab_day`` (+07) indices.

    Day 1 is the lab-local collection day of the first train attack run.
    """

    days: set[int] = set()
    for chunk in spec.split(","):
        chunk = chunk.strip()
        if not chunk:
            raise ValueError(f"empty day range in {spec!r}")
        low, separator, high = chunk.partition("-")
        try:
            first = int(low)
            last = int(high) if separator else first
        except ValueError:
            raise ValueError(f"invalid day range {chunk!r}") from None
        if first < 1 or last < first:
            raise ValueError(f"invalid day range {chunk!r}")
        days.update(range(first, last + 1))
    return frozenset(days)


def load_variant_map(path: Path) -> dict[str, str]:
    """Load ``variant_id -> "train"|"report"`` from a lab-v3 split file.

    Unlike the collection loader this does not require every registry
    variant, because a corpus may only hold a subset; an attack variant
    missing from the map still raises when the generator routes it.
    """

    path = Path(path)
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise ValueError(f"variant split file not found: {path}") from None
    except json.JSONDecodeError as exc:
        raise ValueError(f"{path}: invalid JSON: {exc.msg}") from exc
    variants = payload.get("variants") if isinstance(payload, dict) else None
    if not isinstance(variants, dict):
        raise ValueError(f"{path}: expected an object with a 'variants' object")
    mapping: dict[str, str] = {}
    for variant, section in variants.items():
        if not isinstance(section, str) or section not in {"train", "report"}:
            raise ValueError(f"{path}: {variant}: invalid split {section!r}")
        mapping[str(variant)] = section
    return mapping


def _record_day(record: GroundTruthRun) -> date:
    """Lab-local (+07) collection day, matching ``ndr.eval_lab._run_day``."""

    return lab_day(record.start_ts.timestamp())


def build_lab_v3_split(
    runs_root: Path,
    variants_path: Path,
    *,
    train_days: Collection[int] = (1, 2),
    calibration_days: Collection[int] = (3, 4, 5),
    report_days: Collection[int] = (6, 7),
) -> dict[str, RunSplit]:
    """Build per-detector splits from a lab-v3 corpus and variant map.

    Day 1 is the lab-local (+07) day of the earliest train attack run. The
    train and report day sets come from the attack runs' lab days, exactly as
    ``ndr.eval_lab`` derives them, and must match the configured ranges, so
    benign runs can never shift the numbering (R64). Benign runs land in the
    section holding their lab day; attack runs are routed by their variant's
    train/report mapping. Calibration days stay attack-free. ``D1`` receives
    every run (it is scored on all runs) while each other detector receives the
    attacks that name it in ``expected_detection``.
    """

    runs_root = Path(runs_root)
    manifests = sorted(runs_root.glob(f"**/{MANIFEST_NAME}"))
    if not manifests:
        raise ValueError(f"no {MANIFEST_NAME} under {runs_root}")
    runs: list[tuple[GroundTruthRun, Path]] = []
    seen: set[str] = set()
    for manifest in manifests:
        record = _read_run(manifest.parent)
        if record.run_id in seen:
            # ``daily.sh`` nests runs as ``runs/<day>/<run-id>``; a corpus that
            # also holds flat copies has the same run twice. Keep the first
            # manifest in sorted order and ignore the duplicate.
            continue
        seen.add(record.run_id)
        runs.append((record, manifest.parent))
    runs.sort(key=lambda item: (item[0].start_ts, item[0].run_id))

    variants = load_variant_map(variants_path)

    # Train/report day sets come from the attack runs' lab days, the same way
    # eval_lab derives them; benign runs never anchor or renumber the schedule.
    attack_days: dict[date, str] = {}
    for record, _ in runs:
        if record.kind != "attack":
            continue
        mapped = variants.get(record.variant)
        if mapped is None:
            raise ValueError(
                f"{record.run_id}: attack variant {record.variant!r} is not "
                f"classified in {variants_path}"
            )
        day = _record_day(record)
        previous = attack_days.get(day)
        if previous is not None and previous != mapped:
            raise ValueError(
                f"attack day {day.isoformat()} mixes {previous} and {mapped} "
                "variants"
            )
        attack_days[day] = mapped
    train_dates = {
        day for day, section in attack_days.items() if section == "train"
    }
    if not train_dates:
        raise ValueError(
            f"{runs_root}: no train attack runs to anchor collection day 1"
        )
    first_train = min(train_dates)

    section_days: dict[int, str] = {}
    for name, days in (
        ("train", train_days),
        ("calibration", calibration_days),
        ("report", report_days),
    ):
        for day in days:
            if day < 1:
                raise ValueError(f"{name} day index must be >= 1, got {day}")
            if day in section_days:
                raise ValueError(
                    f"day {day} appears in both {section_days[day]} and {name}"
                )
            section_days[day] = name
    if not section_days:
        raise ValueError("at least one day range is required")

    def day_index(day: date) -> int:
        return (day - first_train).days + 1

    for day, section in sorted(attack_days.items()):
        index = day_index(day)
        configured = section_days.get(index)
        if configured != section:
            raise ValueError(
                f"attack day {day.isoformat()} (day {index}) falls on a "
                f"{configured or 'unconfigured'} day but its variant is "
                f"mapped to {section}"
            )
    for section in ("train", "report"):
        actual = {
            day_index(day)
            for day, mapped in attack_days.items()
            if mapped == section
        }
        configured = {
            day for day, name in section_days.items() if name == section
        }
        if actual != configured:
            raise ValueError(
                f"{section} attack days {sorted(actual)} do not match the "
                f"configured {section} days {sorted(configured)}"
            )

    attack_detectors = {
        detector
        for record, _ in runs
        if record.kind == "attack"
        for detector in record.expected_detection
    }
    detectors = sorted({"D1", *attack_detectors})
    routed: dict[str, dict[str, list[tuple[GroundTruthRun, Path]]]] = {
        detector: {section: [] for section in SECTIONS}
        for detector in detectors
    }

    for record, run_dir in runs:
        index = day_index(_record_day(record))
        section = section_days.get(index)
        if section is None:
            raise ValueError(
                f"{record.run_id}: lab day {index} is outside the configured "
                "train/calibration/report day ranges"
            )
        if record.kind == "benign":
            for detector in detectors:
                routed[detector][section].append((record, run_dir))
            continue
        if not record.expected_detection:
            raise ValueError(
                f"{record.run_id}: attack run names no expected_detection"
            )
        for detector in sorted({*record.expected_detection, "D1"}):
            routed[detector][section].append((record, run_dir))

    split: dict[str, RunSplit] = {}
    for detector in detectors:
        sections = {
            section: [
                run_dir.relative_to(runs_root)
                for _, run_dir in routed[detector][section]
            ]
            for section in SECTIONS
        }
        split[detector] = RunSplit(**sections)
    return split


def write_lab_v3_split(split: Mapping[str, RunSplit], path: Path) -> None:
    """Write a ``RunSplit`` manifest with run paths relative to the corpus."""

    payload = {
        detector: {
            section: [
                run_dir.as_posix()
                for run_dir in getattr(run_split, section)
            ]
            for section in SECTIONS
        }
        for detector, run_split in sorted(split.items())
    }
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    tmp.replace(path)


def observed_days(runs: Sequence[GroundTruthRun]) -> float:
    """Total observed run duration in days; rates are expressed per observed day."""
    total_seconds = 0.0
    for record in runs:
        seconds = (record.end_ts - record.start_ts).total_seconds()
        if seconds <= 0:
            raise ValueError(
                f"run {record.run_id} has non-positive duration ({seconds}s)"
            )
        total_seconds += seconds
    return total_seconds / 86400.0

"""Adapter for the labeled public sources under ``data/datasets/<source>``.

A public source directory holds ``labels.json`` (a ``runs`` list plus the
source license/citation) and Zeek JSON logs under ``raw/``. Each label names a
run window and the raw directory those logs live in, so the adapter can reuse
the lab materializer instead of a second slicing implementation. Every run
gets ``GroundTruthRun.source`` set, and the prepared runs are QC-audited once
so the audit never has to guess which benign sources are trustworthy.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import tempfile
from collections import OrderedDict
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path

from ndr.contracts import GroundTruthRun
from ndr.dataqc import qc_runs, write_qc
from ndr.lab import prepare_lab_runs

LABELS_NAME = "labels.json"
RUN_ID_RE = re.compile(r"^[A-Za-z0-9._-]+$")
DETECTORS = frozenset({"D1", "D2", "D3", "D4", "D5", "D6", "D7"})
# ``family``, ``citation`` and ``raw_dir`` are label bookkeeping, not run
# contract fields; they are consumed here so ``GroundTruthRun`` stays strict.
RUN_FIELDS = frozenset(
    {
        "run_id",
        "source",
        "scenario",
        "kind",
        "variant",
        "family",
        "tool",
        "attacker_ip",
        "victim_ip",
        "start_ts",
        "end_ts",
        "expected_detection",
        "notes",
        "citation",
        "raw_dir",
        "environment",
        "cv_group",
        "mitre_tactic",
        "mitre_technique",
    }
)


@dataclass(frozen=True)
class PublicSource:
    root: Path
    source: str
    license: str
    citation: str
    runs: tuple[GroundTruthRun, ...]


def discover_run_dirs(root: Path) -> list[Path]:
    """Every directory holding a ``run.json``, following symlinked run dirs.

    Prepared corpora such as ``data/runs/d7-cic`` are symlink farms; a plain
    ``os.walk`` skips them and the audit would silently see no runs.
    """

    root = Path(root)
    if (root / "run.json").is_file():
        return [root]
    if not root.is_dir():
        raise ValueError(f"{root}: runs directory not found")
    found: list[Path] = []
    seen: set[str] = set()
    for dirpath, dirnames, filenames in os.walk(root, followlinks=True):
        real = os.path.realpath(dirpath)
        if real in seen:
            dirnames[:] = []
            continue
        seen.add(real)
        if "run.json" in filenames:
            found.append(Path(dirpath))
    return sorted(found, key=lambda path: str(path))


def _ensure_empty_directory(path: Path, label: str) -> None:
    if not path.exists():
        return
    if not path.is_dir():
        raise ValueError(f"{path}: {label} must be a directory")
    if next(path.iterdir(), None) is not None:
        raise ValueError(f"{path}: {label} must be empty")


def _parse_run(
    item: object,
    index: int,
    path: Path,
    default_source: str,
    root: Path,
) -> GroundTruthRun:
    if not isinstance(item, Mapping):
        raise ValueError(f"{path}[{index}]: expected a JSON object")
    unknown = sorted(set(item) - RUN_FIELDS)
    if unknown:
        raise ValueError(
            f"{path}[{index}]: unknown label field(s): {', '.join(unknown)}"
        )
    payload = {
        key: value
        for key, value in item.items()
        if key not in {"family", "citation", "raw_dir"}
    }
    raw_dir = item.get("raw_dir")
    payload.setdefault("source", default_source)
    if payload.get("source") is None:
        raise ValueError(f"{path}[{index}]: run has no source")
    if "scenario" not in payload:
        raise ValueError(f"{path}[{index}]: run has no scenario")
    payload.setdefault("tool", "unknown")
    try:
        run = GroundTruthRun.model_validate(payload)
    except Exception as exc:
        raise ValueError(f"{path}[{index}]: {exc}") from exc
    if not RUN_ID_RE.fullmatch(run.run_id):
        raise ValueError(f"{path}[{index}]: invalid run_id {run.run_id!r}")
    if run.start_ts >= run.end_ts:
        raise ValueError(f"{run.run_id}: start_ts must be before end_ts")
    unsupported = [
        detector
        for detector in run.expected_detection
        if detector not in DETECTORS
    ]
    if unsupported:
        raise ValueError(
            f"{run.run_id}: unsupported detector(s) {', '.join(unsupported)}"
        )
    if raw_dir is not None:
        if not isinstance(raw_dir, str):
            raise ValueError(f"{path}[{index}]: raw_dir must be a string")
        resolved = root / raw_dir
        if not resolved.is_dir():
            raise FileNotFoundError(f"{resolved}: raw_dir not found")
    return run


def load_public_labels(source_dir: Path) -> PublicSource:
    """Parse ``labels.json`` and validate every run and raw directory."""

    root = Path(source_dir)
    path = root / LABELS_NAME
    if not path.is_file():
        raise FileNotFoundError(path)
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"{path}: invalid JSON: {exc.msg}") from exc
    if isinstance(payload, list):
        payload = {"runs": payload}
    if not isinstance(payload, Mapping):
        raise ValueError(f"{path}: expected an object with a runs list")
    runs_payload = payload.get("runs")
    if not isinstance(runs_payload, list):
        raise ValueError(f"{path}: expected a runs list")
    default_source = payload.get("source")
    if not isinstance(default_source, str) or not default_source:
        default_source = root.name

    runs: list[GroundTruthRun] = []
    seen: set[str] = set()
    for index, item in enumerate(runs_payload):
        run = _parse_run(item, index, path, default_source, root)
        if run.run_id in seen:
            raise ValueError(f"{path}: duplicate run_id {run.run_id}")
        seen.add(run.run_id)
        runs.append(run)
    if not runs:
        raise ValueError(f"{path}: no runs")

    return PublicSource(
        root=root,
        source=str(payload.get("source") or default_source),
        license=str(payload.get("license") or ""),
        citation=str(payload.get("citation") or ""),
        runs=tuple(sorted(runs, key=lambda run: (run.start_ts, run.run_id))),
    )


def _raw_root(root: Path, item: Mapping) -> Path:
    raw_dir = item.get("raw_dir")
    if isinstance(raw_dir, str):
        return root / raw_dir
    return root / "raw"


def _raw_groups(
    root: Path, runs: Iterable[tuple[GroundTruthRun, Mapping]]
) -> OrderedDict[Path, list[GroundTruthRun]]:
    grouped: OrderedDict[Path, list[GroundTruthRun]] = OrderedDict()
    for run, item in runs:
        grouped.setdefault(_raw_root(root, item), []).append(run)
    return grouped


def prepare_public_source(source_dir: Path, out_dir: Path) -> dict:
    """Materialize every labeled run and write ``qc.json`` beside the runs.

    Runs are grouped by their raw directory so each Zeek log is read once per
    group instead of once per run. The output directory must be absent or
    empty; a failed materialization leaves it untouched.
    """

    root = Path(source_dir)
    out = Path(out_dir)
    labels_path = root / LABELS_NAME
    try:
        payload = json.loads(labels_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"{labels_path}: invalid JSON: {exc.msg}") from exc
    items = payload.get("runs") if isinstance(payload, Mapping) else payload
    if not isinstance(items, list):
        raise ValueError(f"{labels_path}: expected a runs list")
    source = load_public_labels(root)
    items_by_id = {}
    for item in items:
        if isinstance(item, Mapping) and isinstance(item.get("run_id"), str):
            items_by_id[item["run_id"]] = item
    grouped = _raw_groups(
        root, [(run, items_by_id[run.run_id]) for run in source.runs]
    )

    _ensure_empty_directory(out, "output directory")
    existed = out.exists()
    out.parent.mkdir(parents=True, exist_ok=True)
    staging = Path(
        tempfile.mkdtemp(prefix=f".{out.name}-", dir=out.parent)
    )
    moved: list[Path] = []
    try:
        for index, (raw_root, runs) in enumerate(grouped.items()):
            group_out = staging / f"group-{index}"
            prepare_lab_runs([raw_root], runs, group_out)
            if not out.exists():
                out.mkdir()
            for run in runs:
                source_dir_run = group_out / run.run_id
                destination = out / run.run_id
                if destination.exists():
                    raise ValueError(
                        f"{destination}: duplicate prepared run {run.run_id}"
                    )
                shutil.move(str(source_dir_run), str(destination))
                moved.append(destination)
        qc = qc_runs(out)
        write_qc(qc, out / "qc.json")
    except Exception:
        if not existed and out.exists():
            shutil.rmtree(out, ignore_errors=True)
        else:
            for destination in moved:
                shutil.rmtree(destination, ignore_errors=True)
        raise
    finally:
        shutil.rmtree(staging, ignore_errors=True)

    return {
        "source": source.source,
        "out": str(out),
        "runs": len(source.runs),
        "run_ids": [run.run_id for run in source.runs],
        "flagged_runs": list(qc["flagged_runs"]),
        "flagged_sources": list(qc["flagged_sources"]),
    }

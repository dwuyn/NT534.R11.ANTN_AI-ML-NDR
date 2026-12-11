"""Offline adapter for raw Zeek lab logs and the synthetic run contract."""

from __future__ import annotations

import gzip
import hashlib
import json
import math
import re
import shutil
import subprocess
from collections import OrderedDict
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import TextIO

from ndr.anomaly.score import score
from ndr.anomaly.train import train
from ndr.beacon.score import score_beacon
from ndr.beacon.train import train_beacon
from ndr.brute.score import score_brute
from ndr.brute.train import train_brute
from ndr.contracts import GroundTruthRun, ModelMetadata
from ndr.dns.score import score_dns
from ndr.dns.train import train_dns
from ndr.evaluation import detection_matches_run, evaluate
from ndr.features.calibration import InsufficientBenignWindows
from ndr.reporting.model_card import write_model_card
from ndr.risk.engine import (
    build_alerts,
    load_detections,
    load_enrichment,
    write_alerts,
)
from ndr.risk.report import build_risk_report
from ndr.scan.score import score_scan
from ndr.scan.train import train_scan
from ndr.splits import RunSplit, load_runs, load_splits

LAB_LOG_TYPES = (
    "conn",
    "dns",
    "ssh",
    "ftp",
    "http",
    "files",
    "ssl",
    "intel",
    "smb_mapping",
    "smb_files",
    "dce_rpc",
    "notice",
    "eve",
)
LAB_LOG_FILENAMES = {
    "conn": ("conn.log", "conn.log.gz"),
    "dns": ("dns.log", "dns.log.gz"),
    "ssh": ("ssh.log", "ssh.log.gz"),
    "ftp": ("ftp.log", "ftp.log.gz"),
    "http": ("http.log", "http.log.gz"),
    "files": ("files.log", "files.log.gz"),
    "ssl": ("ssl.log", "ssl.log.gz"),
    "intel": ("intel.log", "intel.log.gz"),
    "smb_mapping": ("smb_mapping.log", "smb_mapping.log.gz"),
    "smb_files": ("smb_files.log", "smb_files.log.gz"),
    "dce_rpc": ("dce_rpc.log", "dce_rpc.log.gz"),
    "notice": ("notice.log", "notice.log.gz"),
    "eve": ("eve.json", "eve.json.gz"),
}
LAB_ATTACK_SCENARIOS = frozenset(
    {
        "port_scan",
        "brute_force",
        "c2_beaconing",
        "lateral_movement",
        "dns_tunneling",
    }
)
# D6 runs are accepted for preparation/labelling; D6 model training is wired in
# Task 8 (LAB_MODEL_DIRS/trainers stay unchanged here).
LAB_SUPPORTED_DETECTORS = frozenset({"D1", "D2", "D3", "D5", "D6", "D7"})
LAB_RUN_ID_RE = re.compile(r"^[A-Za-z0-9._-]+$")
LAB_MODEL_DIRS = {
    "D1": "anomaly",
    "D2": "scan",
    "D3": "brute",
    "D5": "beacon",
    "D7": "dns",
}
LAB_TRAINERS = {
    "D1": train,
    "D2": train_scan,
    "D3": train_brute,
    "D5": train_beacon,
    "D7": train_dns,
}
LAB_SCORERS = {
    "D1": score,
    "D2": score_scan,
    "D3": score_brute,
    "D5": score_beacon,
    "D7": score_dns,
}
LAB_RUN_FILENAMES = {
    "D1": "conn.jsonl",
    "D2": "conn.jsonl",
    "D3": "ssh.jsonl",
    "D5": "conn.jsonl",
    "D7": "dns.jsonl",
}
LAB_SEEDED_DETECTORS = frozenset({"D1", "D5", "D7"})


def load_lab_manifest(path: Path) -> list[GroundTruthRun]:
    path = Path(path)
    if not path.is_file():
        raise FileNotFoundError(path)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"{path}: invalid JSON: {exc.msg}") from exc
    if not isinstance(data, list):
        raise ValueError(f"{path}: expected a JSON list")

    runs: list[GroundTruthRun] = []
    seen: set[str] = set()
    for index, item in enumerate(data):
        if not isinstance(item, dict):
            raise ValueError(f"{path}[{index}]: expected a JSON object")
        try:
            run = GroundTruthRun.model_validate(item)
        except Exception as exc:
            raise ValueError(f"{path}[{index}]: {exc}") from exc
        if not LAB_RUN_ID_RE.fullmatch(run.run_id):
            raise ValueError(
                f"{path}[{index}]: invalid run_id {run.run_id!r}"
            )
        if run.run_id in seen:
            raise ValueError(f"{path}: duplicate run_id {run.run_id}")
        seen.add(run.run_id)
        if run.start_ts >= run.end_ts:
            raise ValueError(f"{run.run_id}: start_ts must be before end_ts")
        if run.kind == "attack" and run.scenario not in LAB_ATTACK_SCENARIOS:
            raise ValueError(
                f"{run.run_id}: unsupported lab attack scenario "
                f"{run.scenario!r}"
            )
        for detector in run.expected_detection:
            if detector not in LAB_SUPPORTED_DETECTORS:
                raise ValueError(
                    f"{run.run_id}: unsupported detector {detector!r}"
                )
        runs.append(run)

    return sorted(runs, key=lambda run: (run.start_ts, run.run_id))


def _ensure_empty_directory(path: Path, label: str) -> None:
    if not path.exists():
        return
    if not path.is_dir():
        raise ValueError(f"{path}: {label} must be a directory")
    if next(path.iterdir(), None) is not None:
        raise ValueError(f"{path}: {label} must be empty")


def _eve_timestamp(path: Path, lineno: int, event: dict) -> float:
    """Suricata eve lines carry an ISO ``timestamp`` but no numeric ``ts``."""

    raw = event.get("timestamp")
    if not isinstance(raw, str) or not raw:
        raise ValueError(f"{path}:{lineno}: missing or invalid timestamp")
    try:
        parsed = datetime.fromisoformat(raw)
    except ValueError as exc:
        raise ValueError(f"{path}:{lineno}: invalid timestamp: {raw}") from exc
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.timestamp()


def _parse_raw_event(
    path: Path, lineno: int, line: str, log_type: str = ""
) -> dict:
    try:
        event = json.loads(line)
    except json.JSONDecodeError as exc:
        raise ValueError(f"{path}:{lineno}: invalid JSON: {exc.msg}") from exc
    if not isinstance(event, dict):
        raise ValueError(f"{path}:{lineno}: expected a JSON object")
    if log_type == "eve":
        event["ts"] = _eve_timestamp(path, lineno, event)
    timestamp = event.get("ts")
    if (
        isinstance(timestamp, bool)
        or not isinstance(timestamp, (int, float))
        or not math.isfinite(float(timestamp))
    ):
        raise ValueError(f"{path}:{lineno}: missing or invalid ts")
    return event


class _BoundedLogWriters:
    """Append-only run log writers with a bounded number of open files.

    The D1 public corpus holds hundreds of runs; one handle per
    (run, log type) would exceed the per-process file limit. Handles open
    lazily in append mode and the least recently used is closed past
    ``max_open``.
    """

    def __init__(self, out_dir: Path, max_open: int = 256) -> None:
        if max_open < 1:
            raise ValueError(f"max_open must be >= 1, got {max_open}")
        self._out_dir = out_dir
        self._max_open = max_open
        self._handles: OrderedDict[tuple[str, str], TextIO] = OrderedDict()

    def write(self, run_id: str, log_type: str, line: str) -> None:
        key = (run_id, log_type)
        handle = self._handles.pop(key, None)
        if handle is None:
            handle = (self._out_dir / run_id / f"{log_type}.jsonl").open(
                "a", encoding="utf-8"
            )
        self._handles[key] = handle
        handle.write(line)
        if len(self._handles) > self._max_open:
            _, oldest = self._handles.popitem(last=False)
            oldest.close()

    def close(self) -> None:
        for handle in self._handles.values():
            handle.close()
        self._handles.clear()


def prepare_lab_runs(
    raw_roots: Sequence[Path],
    manifest: Sequence[GroundTruthRun],
    out_dir: Path,
    require_events: bool = True,
    max_open_files: int = 256,
) -> list[Path]:
    roots = [Path(root) for root in raw_roots]
    for root in roots:
        if not root.is_dir():
            raise ValueError(f"{root}: raw log directory not found")

    out_dir = Path(out_dir)
    existed = out_dir.exists()
    _ensure_empty_directory(out_dir, "output directory")
    if not existed:
        out_dir.mkdir(parents=True)

    runs = sorted(manifest, key=lambda run: (run.start_ts, run.run_id))
    for run in runs:
        (out_dir / run.run_id).mkdir()

    counts = {run.run_id: 0 for run in runs}
    # Zeek reuses one uid across many dns/http/... transactions, so only the
    # serialized event identifies a duplicate (overlapping raw roots). Store
    # a fixed-size digest per (run, log type) to keep memory bounded.
    seen: dict[tuple[str, str], set[bytes]] = {}
    files_found = False

    for run in runs:
        for log_type in LAB_LOG_TYPES:
            (out_dir / run.run_id / f"{log_type}.jsonl").write_text(
                "", encoding="utf-8"
            )
    writers = _BoundedLogWriters(out_dir, max_open=max_open_files)
    try:
        for root in roots:
            for log_type, filenames in LAB_LOG_FILENAMES.items():
                for filename in filenames:
                    path = root / filename
                    if not path.is_file():
                        continue
                    files_found = True
                    opener = gzip.open if path.suffix == ".gz" else open
                    with opener(path, "rt", encoding="utf-8") as handle:
                        for lineno, line in enumerate(handle, start=1):
                            if not line.strip():
                                continue
                            event = _parse_raw_event(path, lineno, line, log_type)
                            timestamp = float(event["ts"])
                            serialized = json.dumps(event, sort_keys=True)
                            digest = hashlib.blake2b(
                                serialized.encode("utf-8"), digest_size=16
                            ).digest()
                            for run in runs:
                                if not (
                                    run.start_ts.timestamp()
                                    <= timestamp
                                    < run.end_ts.timestamp()
                                ):
                                    continue
                                bucket = seen.setdefault(
                                    (run.run_id, log_type), set()
                                )
                                if digest in bucket:
                                    continue
                                bucket.add(digest)
                                writers.write(
                                    run.run_id, log_type, serialized + "\n"
                                )
                                counts[run.run_id] += 1

        if not files_found:
            raise ValueError(
                f"no supported Zeek log files under {', '.join(map(str, roots))}"
            )
        if require_events:
            for run in runs:
                if counts[run.run_id] == 0:
                    raise ValueError(
                        f"{run.run_id}: no supported events in manifest window"
                    )
        for run in runs:
            (out_dir / run.run_id / "run.json").write_text(
                run.model_dump_json(indent=2), encoding="utf-8"
            )
    except Exception:
        if not existed and out_dir.exists():
            shutil.rmtree(out_dir, ignore_errors=True)
        raise
    finally:
        writers.close()

    return [out_dir / run.run_id for run in sorted(runs, key=lambda item: item.run_id)]


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _git_commit() -> str:
    result = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=Path(__file__).resolve().parent,
        check=False,
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        return "unknown"
    return result.stdout.strip() or "unknown"


def _require_lab_splits(splits: Mapping[str, RunSplit]) -> None:
    expected = set(LAB_MODEL_DIRS)
    if set(splits) == expected:
        return
    missing = sorted(expected - set(splits))
    extra = sorted(set(splits) - expected)
    raise ValueError(
        "lab split manifest must define exactly "
        f"{sorted(expected)}; missing {missing}, unexpected {extra}"
    )


def _write_sha256sums(out_dir: Path) -> None:
    lines: list[str] = []
    for path in sorted(out_dir.rglob("*")):
        if not path.is_file() or path.name == "SHA256SUMS":
            continue
        relative = path.relative_to(out_dir).as_posix()
        lines.append(f"{_sha256_file(path)}  {relative}")
    (out_dir / "SHA256SUMS").write_text("\n".join(lines) + "\n", encoding="utf-8")


def train_or_skip(
    split: RunSplit, out_dir: Path, train_fn, **train_kwargs
) -> tuple[ModelMetadata | None, dict]:
    """Train one detector, or report why its calibration sample is too small.

    A corpus shorter than ``max(2, components) / alpha`` benign windows cannot
    resolve the production FP budget. That resolution failure skips the
    detector with the measured counts instead of fabricating a model; every
    other error propagates.
    """

    try:
        model = train_fn(split, out_dir=out_dir, **train_kwargs)
    except InsufficientBenignWindows as exc:
        return None, {
            "status": "skipped",
            "reason": (
                "insufficient benign windows for calibration: "
                f"{exc.got} < {exc.need}"
            ),
        }
    return model, {
        "model": model.model_name,
        "threshold": model.threshold,
        "metrics": model.metrics,
    }


def train_lab_models(
    runs_root: Path,
    splits_path: Path,
    out_dir: Path,
    seed: int = 42,
) -> dict:
    """Train the five lab detectors from an explicit split manifest.

    Writes ``MANIFEST.json`` (git commit, split hash, per-model scorer and
    calibration), one model card per trained detector, and ``SHA256SUMS`` for
    every artifact. Detectors whose calibration sample cannot resolve the
    production FP budget are recorded as skipped and produce no model dir.
    """

    runs_root = Path(runs_root)
    splits_path = Path(splits_path)
    out_dir = Path(out_dir)
    splits = load_splits(splits_path, runs_root)
    _require_lab_splits(splits)
    _ensure_empty_directory(out_dir, "models directory")
    out_dir.mkdir(parents=True, exist_ok=True)

    commit = _git_commit()
    models: dict[str, dict] = {}
    for detector, model_name in LAB_MODEL_DIRS.items():
        model_dir = out_dir / model_name
        kwargs: dict = {}
        if detector in LAB_SEEDED_DETECTORS:
            kwargs["seed"] = seed
        model, entry = train_or_skip(
            splits[detector],
            model_dir,
            LAB_TRAINERS[detector],
            **kwargs,
        )
        if model is None:
            models[model_name] = {"detector": detector, **entry}
            continue
        models[model_name] = {
            "detector": detector,
            "model": model.model_name,
            "threshold": model.threshold,
            "scorer": model.scorer,
            "calibration": model.calibration,
            "metrics": model.metrics,
        }
        write_model_card(model_dir, out_dir / "cards" / f"{model_name}.md")

    manifest = {
        "commit": commit,
        "created_at": datetime.now(UTC).isoformat(),
        "splits_sha256": _sha256_file(splits_path),
        "models": models,
    }
    (out_dir / "MANIFEST.json").write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    _write_sha256sums(out_dir)
    return manifest


def _stage_report_runs(
    workdir: Path, splits: Mapping[str, RunSplit]
) -> dict[str, Path]:
    staging: dict[str, Path] = {}
    for detector in LAB_MODEL_DIRS:
        stage = workdir / "report-runs" / detector
        stage.mkdir(parents=True, exist_ok=True)
        for run_dir in splits[detector].report:
            destination = stage / run_dir.name
            if destination.exists() or destination.is_symlink():
                raise ValueError(
                    f"{detector}: duplicate report run {run_dir.name}"
                )
            destination.symlink_to(run_dir.resolve())
        staging[detector] = stage
    return staging


def run_lab_eval(
    runs_root: Path,
    splits_path: Path,
    models_dir: Path,
    workdir: Path,
    enrichment_path: Path | None = None,
) -> dict:
    """Score only the report split of each trained lab detector.

    The report runs are staged as symlinks under ``workdir/report-runs/<D>``
    so each scorer only sees its own detector's held-out runs. The summary
    holds the §7.2 :func:`ndr.evaluation.evaluate` output per detector and
    over their union; detectors without a trained model are listed as skipped.
    """

    runs_root = Path(runs_root)
    splits_path = Path(splits_path)
    models_dir = Path(models_dir)
    workdir = Path(workdir)
    splits = load_splits(splits_path, runs_root)
    _require_lab_splits(splits)

    manifest_path = models_dir / "MANIFEST.json"
    if not manifest_path.is_file():
        raise FileNotFoundError(manifest_path)
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    splits_sha256 = _sha256_file(splits_path)
    recorded_sha256 = manifest.get("splits_sha256")
    if recorded_sha256 != splits_sha256:
        raise ValueError(
            f"{manifest_path}: splits_sha256 {recorded_sha256!r} does not "
            f"match {splits_sha256} for {splits_path}"
        )
    manifest_models = (
        manifest["models"] if isinstance(manifest.get("models"), dict) else {}
    )

    _ensure_empty_directory(workdir, "workdir")
    workdir.mkdir(parents=True, exist_ok=True)

    detections_dir = workdir / "detections"
    detections_dir.mkdir(parents=True, exist_ok=True)
    staging = _stage_report_runs(workdir, splits)
    enrichment = load_enrichment(enrichment_path)

    detectors: dict[str, dict] = {}
    skipped: list[dict[str, str]] = []
    all_events = []
    records_by_id: dict[str, GroundTruthRun] = {}
    report_runs: dict[str, list[GroundTruthRun]] = {}

    for detector in LAB_MODEL_DIRS:
        report_dirs = splits[detector].report
        if not report_dirs:
            raise ValueError(f"split for {detector} has no report runs")
        report_runs[detector] = [
            record
            for record, _ in load_runs(report_dirs, LAB_RUN_FILENAMES[detector])
        ]

    for detector, model_name in LAB_MODEL_DIRS.items():
        model_dir = models_dir / model_name
        if not (model_dir / "metadata.json").is_file():
            reason = manifest_models.get(model_name, {}).get(
                "reason", "model not trained"
            )
            skipped.append({"detector": detector, "reason": reason})
            continue
        runs = report_runs[detector]
        events = LAB_SCORERS[detector](
            input_dir=staging[detector],
            model_dir=model_dir,
            out_path=detections_dir / f"{model_name}.jsonl",
        )
        alerts = build_alerts(events, enrichment)
        metrics = evaluate(alerts, events, runs)
        if detector == "D1":
            # D1 is corroboration-only (spec §5.5): report its window-level
            # FP/day, and keep its attack runs out of the aggregate metrics.
            detectors[detector] = {
                "model": model_name,
                "runs": [record.run_id for record in runs],
                "corroboration_only": True,
                "detector_fp_per_day": metrics["detector_fp_per_day"],
            }
            attack_runs = [record for record in runs if record.kind == "attack"]
            all_events.extend(
                event
                for event in events
                if not any(
                    detection_matches_run(event, run) for run in attack_runs
                )
            )
            for record in runs:
                if record.kind != "attack":
                    records_by_id.setdefault(record.run_id, record)
            continue
        metrics["runs"] = [record.run_id for record in runs]
        metrics["model"] = model_name
        detectors[detector] = metrics
        all_events.extend(events)
        for record in runs:
            records_by_id.setdefault(record.run_id, record)

    alerts_path = workdir / "alerts.jsonl"
    if detectors:
        total_records = list(records_by_id.values())
        total_alerts = build_alerts(all_events, enrichment)
        total: dict | None = evaluate(total_alerts, all_events, total_records)
        total["runs"] = [record.run_id for record in total_records]
        total["detectors"] = sorted(detectors)
    else:
        total = None
        total_alerts = []

    write_alerts(total_alerts, alerts_path)
    summary: dict = {
        "detectors": detectors,
        "skipped": skipped,
        "total": total,
    }
    if detectors:
        summary["risk"] = build_risk_report(
            alerts_path=alerts_path,
            input_dir=detections_dir,
            out_path=workdir / "risk.md",
        )

    (workdir / "summary.json").write_text(
        json.dumps(summary, indent=2, sort_keys=True), encoding="utf-8"
    )

    lines = ["# Lab NDR evaluation", ""]
    if detectors:
        lines.extend(
            [
                "| detector | model | runs | run_recall | alert_fp_per_day | detector_fp_per_day |",
                "|---|---|---:|---:|---:|---:|",
            ]
        )
        for detector, entry in detectors.items():
            detector_fp = sum(
                item["value"] for item in entry["detector_fp_per_day"].values()
            )
            corroboration_only = entry.get("corroboration_only", False)
            run_recall = (
                "-"
                if corroboration_only
                else f"{entry['run_recall']['value']:.2f}"
            )
            alert_fp = (
                "-"
                if corroboration_only
                else f"{entry['alert_fp_per_day']['value']:.2f}"
            )
            lines.append(
                f"| {detector} | {entry['model']} | {len(entry['runs'])} | "
                f"{run_recall} | {alert_fp} | {detector_fp:.2f} |"
            )
    else:
        lines.append("No detector trained; report metrics are null.")
    if skipped:
        lines.extend(["", "## Skipped detectors", ""])
        for entry in skipped:
            lines.append(f"- {entry['detector']}: {entry['reason']}")
    (workdir / "lab.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return summary

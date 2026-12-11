"""Train the public D1–D7 model set from per-detector split configs.

Each ``configs/public/<Dx>.json`` names explicit train/calibration/report run
directories relative to ``--runs`` and the public FP budget. Unlike lab
training, this path never skips a detector: a calibration slice that cannot
resolve the budget floor is a configuration error and aborts the build.

The public command writes and hashes a complete, self-describing artifact set:
model directories (scorer artifacts + metadata with
``calibration_source="public"``), ``public-eval.json``/``.md`` on each
detector's report split, one card per model, ``MANIFEST.json`` (commit, config
hashes, calibration summary, audit decision) and ``SHA256SUMS``.
"""

from __future__ import annotations

import hashlib
import inspect
import json
import math
import re
import subprocess
import tempfile
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from ndr.anomaly.train import train as train_anomaly
from ndr.beacon.train import train_beacon
from ndr.brute.train import train_brute
from ndr.contracts import GroundTruthRun, ModelMetadata
from ndr.dns.train import train_dns, train_dns_heuristic
from ndr.evaluation import (
    _alert_other_destination_overlaps,
    alert_matches_run,
    evaluate,
    poisson_rate_interval,
)
from ndr.features.calibration import InsufficientBenignWindows
from ndr.lateral.train import train_lateral
from ndr.malware.train import train_malware
from ndr.risk.engine import build_alerts
from ndr.runtime import (
    DETECTOR_KEYS,
    DETECTOR_MODELS,
    DETECTOR_SCORERS,
)
from ndr.scan.train import train_scan
from ndr.splits import SECTIONS, RunSplit, load_runs, observed_days

DETECTOR_LOGS = {
    "D1": "conn.jsonl",
    "D2": "conn.jsonl",
    "D3": "ssh.jsonl",
    "D4": "http.jsonl",
    "D5": "conn.jsonl",
    "D6": "smb_mapping.jsonl",
    "D7": "dns.jsonl",
}

CONFIG_FIELDS = frozenset(
    {
        "detector",
        "scorer",
        "fp_budget_per_day",
        "min_events",
        "train",
        "calibration",
        "report",
        "notes",
    }
)
REQUIRED_FIELDS = CONFIG_FIELDS - {"notes"}
DEPLOYMENT_NOTE = (
    "Ngưỡng hiệu chỉnh trên benign public — phải chạy `ndr recalibrate` "
    "trên benign của mạng đích trước khi triển khai"
)


@dataclass(frozen=True)
class PublicTrainer:
    """Trainer, the config-driven kwargs it accepts, and the scorer it writes.

    ``fixed`` holds kwargs the chosen scorer requires regardless of config
    (e.g. D5's heuristic must tell ``train_beacon`` which arm to fit).
    ``fixed_min_events`` pins trainers that have no ``min_events`` parameter,
    so a config value can never be silently ignored.
    """

    train: Callable[..., ModelMetadata]
    kwargs: frozenset[str]
    metadata_scorer: str
    fixed: tuple[tuple[str, object], ...] = ()
    fixed_min_events: int | None = None


PUBLIC_TRAINERS: dict[tuple[str, str], PublicTrainer] = {
    ("D1", "iforest"): PublicTrainer(
        train_anomaly,
        frozenset({"fp_budget_per_day", "seed"}),
        "iforest",
        fixed_min_events=1,
    ),
    ("D2", "heuristic"): PublicTrainer(
        train_scan,
        frozenset({"fp_budget_per_day"}),
        "heuristic",
        fixed_min_events=10,
    ),
    ("D3", "heuristic"): PublicTrainer(
        train_brute,
        frozenset({"fp_budget_per_day", "min_events"}),
        "heuristic",
    ),
    ("D4", "heuristic"): PublicTrainer(
        train_malware,
        frozenset({"fp_budget_per_day", "seed"}),
        "heuristic",
        fixed_min_events=1,
    ),
    ("D5", "heuristic"): PublicTrainer(
        train_beacon,
        frozenset({"fp_budget_per_day", "min_events", "seed"}),
        "heuristic",
        # BEACON_SCORER_HEURISTIC in the pub-t5 API; defaults to the
        # three-component scorecard otherwise.
        fixed=(("scorer", "heuristic"),),
    ),
    ("D6", "heuristic"): PublicTrainer(
        train_lateral,
        frozenset({"fp_budget_per_day", "seed"}),
        "heuristic",
        fixed_min_events=3,
    ),
    ("D7", "heuristic"): PublicTrainer(
        train_dns_heuristic,
        frozenset({"fp_budget_per_day", "min_events"}),
        "heuristic",
    ),
    ("D7", "lgbm"): PublicTrainer(
        train_dns,
        frozenset({"fp_budget_per_day", "min_events", "seed"}),
        "lgbm+heuristic",
    ),
}
SCORERS: dict[str, Callable[..., list]] = dict(DETECTOR_SCORERS)

HEADING_RE = re.compile(r"^(#{1,6})\s+(.*)$")
DECISION_KEYWORDS = ("quyết định", "decision")
LIMIT_KEYWORDS = ("hạn chế", "giới hạn", "limit")
REPORT_KEYWORDS = ("report split", "report-split", "metric report")


@dataclass(frozen=True)
class PublicConfig:
    detector: str
    scorer: str
    fp_budget_per_day: float
    min_events: int
    train: tuple[str, ...]
    calibration: tuple[str, ...]
    report: tuple[str, ...]
    notes: str
    path: Path
    sha256: str

    @property
    def filename(self) -> str:
        return self.path.name


@dataclass(frozen=True)
class AuditDoc:
    path: Path
    decision: str
    limits: str
    report: str = ""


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
    return result.stdout.strip() or "unknown"


def _ensure_empty_directory(path: Path, label: str) -> None:
    if not path.exists():
        return
    if not path.is_dir():
        raise ValueError(f"{path}: {label} must be a directory")
    if next(path.iterdir(), None) is not None:
        raise ValueError(f"{path}: {label} must be empty")


def _run_entries(path: Path, payload: Mapping, field: str) -> tuple[str, ...]:
    raw = payload[field]
    if not isinstance(raw, list) or not raw:
        raise ValueError(f"{path}: {field} must be a non-empty list")
    entries: list[str] = []
    for index, item in enumerate(raw):
        if not isinstance(item, str) or not item:
            raise ValueError(f"{path}: {field}[{index}] must be a path string")
        entry = Path(item)
        if entry.is_absolute():
            raise ValueError(
                f"{path}: {field}[{index}] must be relative to --runs, got {item!r}"
            )
        if ".." in entry.parts:
            raise ValueError(f"{path}: {field}[{index}] must not escape --runs")
        entries.append(entry.as_posix())
    return tuple(entries)


def _load_config(path: Path) -> PublicConfig:
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"{path}: invalid JSON: {exc.msg}") from exc
    if not isinstance(payload, Mapping):
        raise ValueError(f"{path}: expected a JSON object")
    unknown = sorted(set(payload) - CONFIG_FIELDS)
    if unknown:
        raise ValueError(f"{path}: unknown field(s): {', '.join(unknown)}")
    missing = sorted(REQUIRED_FIELDS - set(payload))
    if missing:
        raise ValueError(f"{path}: missing field(s): {', '.join(missing)}")

    detector = payload["detector"]
    if detector not in DETECTOR_KEYS:
        raise ValueError(f"{path}: unknown detector {detector!r}")
    if path.stem != detector:
        raise ValueError(
            f"{path}: file {path.name} must be named {detector}.json "
            f"(config says detector {detector})"
        )
    scorer = payload["scorer"]
    if not isinstance(scorer, str) or (detector, scorer) not in PUBLIC_TRAINERS:
        supported = sorted(
            name for candidate, name in PUBLIC_TRAINERS if candidate == detector
        )
        raise ValueError(
            f"{path}: detector {detector} has no public trainer for scorer "
            f"{scorer!r}; supported: {', '.join(supported)}"
        )
    budget = payload["fp_budget_per_day"]
    if (
        isinstance(budget, bool)
        or not isinstance(budget, (int, float))
        or not math.isfinite(budget)
        or budget <= 0.0
    ):
        raise ValueError(
            f"{path}: fp_budget_per_day must be a positive finite number"
        )
    min_events = payload["min_events"]
    if (
        isinstance(min_events, bool)
        or not isinstance(min_events, int)
        or min_events < 1
    ):
        raise ValueError(f"{path}: min_events must be an integer >= 1")
    notes = payload.get("notes", "")
    if not isinstance(notes, str):
        raise ValueError(f"{path}: notes must be a string")

    return PublicConfig(
        detector=detector,
        scorer=scorer,
        fp_budget_per_day=float(budget),
        min_events=min_events,
        train=_run_entries(path, payload, "train"),
        calibration=_run_entries(path, payload, "calibration"),
        report=_run_entries(path, payload, "report"),
        notes=notes,
        path=path,
        sha256=_sha256_file(path),
    )


def load_public_configs(configs_dir: Path) -> dict[str, PublicConfig]:
    """Load ``<Dx>.json`` configs, keyed by detector; every field is checked."""

    configs_dir = Path(configs_dir)
    if not configs_dir.is_dir():
        raise ValueError(f"{configs_dir}: configs directory not found")
    paths = sorted(configs_dir.glob("*.json"))
    if not paths:
        raise ValueError(f"{configs_dir}: no <Dx>.json config files")
    configs: dict[str, PublicConfig] = {}
    for path in paths:
        config = _load_config(path)
        configs[config.detector] = config
    return configs


def _read_run(run_dir: Path) -> GroundTruthRun:
    manifest = run_dir / "run.json"
    if not manifest.is_file():
        raise FileNotFoundError(manifest)
    return GroundTruthRun.model_validate_json(
        manifest.read_text(encoding="utf-8")
    )


def build_split(config: PublicConfig, runs_root: Path) -> RunSplit:
    """Resolve ``config``'s relative run lists under ``runs_root``."""

    runs_root = Path(runs_root)
    seen: dict[str, str] = {}
    resolved: dict[str, list[Path]] = {}
    for section in SECTIONS:
        run_dirs: list[Path] = []
        for entry in getattr(config, section):
            run_dir = runs_root / entry
            if not (run_dir / "run.json").is_file():
                raise FileNotFoundError(run_dir / "run.json")
            name = run_dir.name
            if name in seen:
                if seen[name] == section:
                    raise ValueError(
                        f"{config.filename}: run {name} appears twice in {section}"
                    )
                raise ValueError(
                    f"{config.filename}: run {name} appears in both "
                    f"{seen[name]} and {section}"
                )
            seen[name] = section
            run_dirs.append(run_dir)
        resolved[section] = run_dirs
    return RunSplit(**resolved)


def _section(text: str, keywords: Sequence[str]) -> str | None:
    lines = text.splitlines()
    start = None
    level = 0
    for index, line in enumerate(lines):
        match = HEADING_RE.match(line)
        if match and any(
            keyword in match.group(2).lower() for keyword in keywords
        ):
            start = index + 1
            level = len(match.group(1))
            break
    if start is None:
        return None
    body: list[str] = []
    for line in lines[start:]:
        match = HEADING_RE.match(line)
        if match and len(match.group(1)) <= level:
            break
        body.append(line)
    return "\n".join(body).strip()


def read_audit_doc(path: Path) -> AuditDoc:
    """Extract the decision, report-split and limitations sections."""

    path = Path(path)
    if not path.is_file():
        raise FileNotFoundError(path)
    text = path.read_text(encoding="utf-8")
    decision = _section(text, DECISION_KEYWORDS)
    if not decision:
        raise ValueError(
            f"{path}: audit doc needs a decision section "
            "(heading 'Quyết định' or 'Decision')"
        )
    limits = _section(text, LIMIT_KEYWORDS) or ""
    report = _section(text, REPORT_KEYWORDS) or ""
    return AuditDoc(
        path=path, decision=decision, limits=limits, report=report
    )


def _select_configs(
    configs: Mapping[str, PublicConfig], detectors: Iterable[str] | None
) -> list[PublicConfig]:
    if detectors is None:
        missing = sorted(set(DETECTOR_KEYS) - set(configs))
        if missing:
            label = "config" if len(missing) == 1 else "configs"
            raise ValueError(
                f"missing {', '.join(missing)} ({label}); public-train builds "
                "the complete D1..D7 set (pass --detectors for a partial rebuild)"
            )
        return [configs[detector] for detector in DETECTOR_KEYS]
    requested = list(dict.fromkeys(detectors))
    unknown = [detector for detector in requested if detector not in DETECTOR_KEYS]
    if unknown:
        raise ValueError(f"unknown detector(s): {', '.join(unknown)}")
    missing = [detector for detector in requested if detector not in configs]
    if missing:
        raise ValueError(f"no config for {', '.join(missing)}")
    return [configs[detector] for detector in DETECTOR_KEYS if detector in requested]


def _trainer_kwargs(
    entry: PublicTrainer, config: PublicConfig, seed: int
) -> dict[str, object]:
    kwargs: dict[str, object] = {
        "fp_budget_per_day": config.fp_budget_per_day
    }
    if "min_events" in entry.kwargs:
        kwargs["min_events"] = config.min_events
    if "seed" in entry.kwargs:
        kwargs["seed"] = seed
    if entry.fixed:
        parameters = inspect.signature(entry.train).parameters
        var_keyword = any(
            parameter.kind is parameter.VAR_KEYWORD
            for parameter in parameters.values()
        )
        missing = [
            f"{key}={value!r}"
            for key, value in entry.fixed
            if key not in parameters and not var_keyword
        ]
        if missing:
            raise ValueError(
                f"{config.path}: detector {config.detector} scorer "
                f"{config.scorer!r} needs {', '.join(missing)}, but "
                f"{entry.train.__module__}.{entry.train.__qualname__} does not "
                "accept it; update PUBLIC_TRAINERS against the merged trainer API"
            )
        kwargs.update(dict(entry.fixed))
    return kwargs


def _check_min_events(config: PublicConfig, entry: PublicTrainer) -> None:
    if "min_events" in entry.kwargs or entry.fixed_min_events is None:
        return
    if config.min_events != entry.fixed_min_events:
        raise ValueError(
            f"{config.path}: detector {config.detector} trainer has no "
            f"min_events setting and uses {entry.fixed_min_events}, but the "
            f"config says min_events {config.min_events}"
        )


def _validate_trainer(
    config: PublicConfig, entry: PublicTrainer, seed: int
) -> None:
    """Fail before any training when the config cannot drive the trainer.

    Covers the fixed ``min_events`` of trainers that take no parameter and
    the fixed kwargs (e.g. D5's ``scorer="heuristic"``) the chosen scorer
    requires, so a broken public build aborts before writing any model.
    """

    _check_min_events(config, entry)
    _trainer_kwargs(entry, config, seed)


def _train_one(
    config: PublicConfig,
    split: RunSplit,
    entry: PublicTrainer,
    model_dir: Path,
    seed: int,
    audit: AuditDoc,
) -> ModelMetadata:
    try:
        metadata = entry.train(
            split, out_dir=model_dir, **_trainer_kwargs(entry, config, seed)
        )
    except InsufficientBenignWindows as exc:
        raise ValueError(
            f"{config.path}: detector {config.detector} calibration cannot "
            f"meet the public FP floor at {config.fp_budget_per_day}/day "
            f"({exc.name}: need >= {exc.need} benign windows, got {exc.got}); "
            "size the config for the floor instead of skipping the detector"
        ) from exc
    if metadata.scorer != entry.metadata_scorer:
        raise ValueError(
            f"{config.path}: detector {config.detector} scorer "
            f"{config.scorer!r} must train metadata scorer "
            f"{entry.metadata_scorer!r}, but {metadata.model_name} wrote "
            f"{metadata.scorer!r}"
        )
    reported = metadata.training.get("min_events")
    if reported is not None and int(reported) != config.min_events:
        raise ValueError(
            f"{config.path}: config min_events {config.min_events} but "
            f"{metadata.model_name} trained with min_events {reported}"
        )
    metadata.training["calibration_source"] = "public"
    metadata.training["fp_budget_per_day"] = config.fp_budget_per_day
    metadata.training["config_sha256"] = config.sha256
    metadata.training["config"] = str(config.path)
    metadata.training["audit_doc"] = str(audit.path)
    (model_dir / "metadata.json").write_text(
        metadata.model_dump_json(indent=2), encoding="utf-8"
    )
    return metadata


def _evaluate(
    config: PublicConfig,
    split: RunSplit,
    metadata: ModelMetadata,
    model_dir: Path,
    workdir: Path,
) -> dict:
    detector = config.detector
    detections_dir = workdir / "detections"
    detections_dir.mkdir(parents=True, exist_ok=True)
    records = load_runs(split.report, DETECTOR_LOGS[detector])
    events = []
    origins: dict[str, set[tuple[str, str]]] = {}
    seen: set[str] = set()
    for run, log_path in records:
        run_dir = log_path.parent
        if run_dir.name in seen:
            raise ValueError(f"{detector}: duplicate report run {run_dir.name}")
        seen.add(run_dir.name)
        stage = workdir / "report-runs" / detector / run_dir.name
        stage.mkdir(parents=True)
        (stage / run_dir.name).symlink_to(run_dir.resolve())
        run_events = SCORERS[detector](
            input_dir=stage,
            model_dir=model_dir,
            out_path=detections_dir / f"{detector}-{run.run_id}.jsonl",
        )
        events.extend(run_events)
        source = run.source or "unknown"
        for event in run_events:
            origins.setdefault(event.snapshot_id, set()).add((run.kind, source))
    alerts = build_alerts(events, {})
    kinds = {
        snapshot_id: {kind for kind, _ in values}
        for snapshot_id, values in origins.items()
    }
    metrics = evaluate(
        alerts, events, [run for run, _ in records], detection_run_kinds=kinds
    )
    benign_runs: dict[str, list[GroundTruthRun]] = {}
    for run, _ in records:
        if run.kind == "benign":
            benign_runs.setdefault(run.source or "unknown", []).append(run)
    attack_run = [run for run, _ in records if run.kind == "attack"]
    by_snapshot = {event.snapshot_id: event for event in events}
    fp_by_source: dict[str, int] = {}
    for alert in alerts:
        candidates = [
            run
            for run in attack_run
            if run.attacker_ip == alert.entities.get("src_ip")
        ]
        if any(
            alert_matches_run(alert, run, by_snapshot)
            or _alert_other_destination_overlaps(alert, run, by_snapshot)
            for run in candidates
        ):
            continue
        sources = {
            source
            for snapshot_id in alert.evidence.get("detections") or []
            for kind, source in origins.get(snapshot_id, ())
            if kind == "benign"
        }
        for source in sources:
            fp_by_source[source] = fp_by_source.get(source, 0) + 1
    per_source: dict[str, dict] = {}
    for source, runs in sorted(benign_runs.items()):
        days = observed_days(runs)
        count = fp_by_source.get(source, 0)
        low, high = poisson_rate_interval(count, days) if days > 0 else (0.0, 0.0)
        per_source[source] = {
            "alerts": count,
            "days": days,
            "per_day": count / days if days > 0 else 0.0,
            "ci_low": low,
            "ci_high": high,
        }
    if per_source:
        metrics["benign_fp_by_source"] = per_source
    if len(per_source) > 1:
        metrics["alert_fp_per_day"]["per_source_authoritative"] = True
        metrics["alert_fp_per_day"]["note"] = (
            "multi-source report split; use benign_fp_by_source, the blended "
            "rate is not for use"
        )
    metrics.update(
        {
            "model": metadata.model_name,
            "scorer": config.scorer,
            "fp_budget_per_day": config.fp_budget_per_day,
            "config_sha256": config.sha256,
            "runs": [run.run_id for run, _ in records],
        }
    )
    return metrics


def _source_counts(
    config: PublicConfig, split: RunSplit, cache: dict[Path, GroundTruthRun]
) -> dict[str, dict[str, int]]:
    counts: dict[str, dict[str, int]] = {}
    for section in SECTIONS:
        for run_dir in getattr(split, section):
            run = cache.setdefault(run_dir, _read_run(run_dir))
            source = run.source or run_dir.parent.name or "unknown"
            per_source = counts.setdefault(
                source, {name: 0 for name in SECTIONS}
            )
            per_source[section] += 1
    return counts


def _format_ci(value: float, low: float, high: float) -> str:
    return f"{value:.3f} (95% CI {low:.3f}–{high:.3f})"


def _write_evaluation(
    out_dir: Path, evaluation: dict, created_at: str
) -> None:
    (out_dir / "public-eval.json").write_text(
        json.dumps(evaluation, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    lines = [
        "# Public model evaluation",
        "",
        f"Report split per `<Dx>.json` config, created {created_at}.",
        "",
        "| detector | model | runs | report days | run recall | alert FP/day |",
        "|---|---|---:|---:|---:|---:|",
    ]
    for detector, entry in evaluation["detectors"].items():
        recall = entry["run_recall"]
        fp = entry["alert_fp_per_day"]
        if fp.get("per_source_authoritative"):
            fp_cell = f"{fp['count']} (blended — not for use; see per-source)"
        else:
            fp_cell = (
                f"{fp['count']} "
                f"({_format_ci(fp['value'], fp['ci_low'], fp['ci_high'])})"
            )
        lines.append(
            f"| {detector} | {entry['model']} | {len(entry['runs'])} | "
            f"{entry['report_days']:.4f} | "
            f"{recall['detected']}/{recall['total']} "
            f"({_format_ci(recall['value'], recall['ci_low'], recall['ci_high'])}) | "
            f"{fp_cell} |"
        )
    for detector, entry in evaluation["detectors"].items():
        lines.extend(
            [
                "",
                f"## {detector} — {entry['model']}",
                "",
                f"Audit doc: `{entry.get('audit_doc', '—')}`",
                "",
                "| benign source | alerts | days | FP/ngày (95% CI) |",
                "|---|---:|---:|---:|",
            ]
        )
        for source, payload in entry.get("benign_fp_by_source", {}).items():
            low = payload.get("ci_low")
            high = payload.get("ci_high")
            interval = (
                f" ({_format_ci(payload['per_day'], low, high)})"
                if low is not None and high is not None
                else ""
            )
            lines.append(
                f"| {source} | {payload['alerts']} | {payload['days']:.4f} | "
                f"{payload['per_day']:.3f}{interval} |"
            )
        lines.extend(
            [
                "",
                "| variant | detected | total |",
                "|---|---:|---:|",
            ]
        )
        for variant, counts in entry["recall_by_variant"].items():
            lines.append(
                f"| {variant} | {counts['detected']} | {counts['total']} |"
            )
    (out_dir / "public-eval.md").write_text(
        "\n".join(lines) + "\n", encoding="utf-8"
    )


def _write_card(
    out_dir: Path,
    config: PublicConfig,
    metadata: ModelMetadata,
    audit: AuditDoc,
    metrics: dict,
    sources: Mapping[str, Mapping[str, int]],
) -> Path:
    recall = metrics["run_recall"]
    fp = metrics["alert_fp_per_day"]
    calibration = ", ".join(
        f"{key}={value:.6g}" for key, value in sorted(metadata.calibration.items())
    ) or "—"
    lines = [
        f"# Card mô hình công khai {config.detector} — {metadata.model_name}",
        "",
        f"- Detector: {config.detector}",
        f"- Model: {metadata.model_name} ({metadata.version})",
        f"- Feature set: {metadata.feature_set_version}",
        f"- Scorer: {config.scorer}",
        f"- Ngân sách FP công khai: {config.fp_budget_per_day} alert/ngày",
        f"- min_events: {config.min_events}",
        f"- Ngưỡng: {metadata.threshold:.6g}",
        f"- Calibration: {calibration}",
        "- Calibration source: public",
        f"- Config: {config.path} (sha256 `{config.sha256}`)",
        f"- Audit: {audit.path}",
        "",
        "## Nguồn dữ liệu",
        "",
        "| Nguồn | train | calibration | report |",
        "|---|---:|---:|---:|",
    ]
    for source, counts in sorted(sources.items()):
        lines.append(
            f"| {source} | {counts['train']} | {counts['calibration']} | "
            f"{counts['report']} |"
        )
    lines.extend(
        [
            "",
            "## Metric report split (audit doc)",
            "",
            audit.report or "Xem audit doc.",
            "",
            "## Metric report split (public-eval, đo lại trên split report)",
            "",
            "Kết quả `public-eval` trên đúng split report của config; đối chiếu",
            "bảng report split trong audit doc.",
            "",
            f"- Run recall: {recall['detected']}/{recall['total']} = "
            f"{_format_ci(recall['value'], recall['ci_low'], recall['ci_high'])}",
        ]
    )
    by_source = metrics.get("benign_fp_by_source") or {}
    if by_source:
        for source, payload in sorted(by_source.items()):
            low = payload.get("ci_low")
            high = payload.get("ci_high")
            interval = (
                f" (95% CI {low:.3f}–{high:.3f})"
                if low is not None and high is not None
                else ""
            )
            lines.append(
                f"- Alert FP/ngày ({source}): {payload['alerts']} alert over "
                f"{payload['days']:.4f} ngày = {payload['per_day']:.3f}{interval}"
            )
    else:
        lines.extend(
            [
                f"- Report days: {metrics['report_days']:.4f}",
                f"- Alert FP/ngày: {fp['count']} = "
                f"{_format_ci(fp['value'], fp['ci_low'], fp['ci_high'])}",
            ]
        )
    for variant, counts in metrics["recall_by_variant"].items():
        lines.append(
            f"- Variant `{variant}`: {counts['detected']}/{counts['total']}"
        )
    lines.extend(
        [
            "",
            "## Quyết định (audit doc)",
            "",
            audit.decision,
            "",
            "## Giới hạn",
            "",
            audit.limits or "Xem audit doc.",
            "",
            DEPLOYMENT_NOTE,
            "",
        ]
    )
    card = out_dir / "cards" / f"{DETECTOR_MODELS[config.detector]}.md"
    card.parent.mkdir(parents=True, exist_ok=True)
    card.write_text("\n".join(lines), encoding="utf-8")
    return card


def _write_sha256sums(out_dir: Path) -> None:
    lines: list[str] = []
    for path in sorted(out_dir.rglob("*")):
        if not path.is_file() or path.name == "SHA256SUMS":
            continue
        lines.append(
            f"{_sha256_file(path)}  {path.relative_to(out_dir).as_posix()}"
        )
    (out_dir / "SHA256SUMS").write_text(
        "\n".join(lines) + "\n", encoding="utf-8"
    )


def _validate_split(
    config: PublicConfig,
    split: RunSplit,
    cache: dict[Path, GroundTruthRun],
) -> None:
    """Reject a split whose roles cannot train/calibrate/evaluate honestly."""

    for section in SECTIONS:
        for run_dir in getattr(split, section):
            cache.setdefault(run_dir, _read_run(run_dir))
    for run_dir in split.calibration:
        run = cache[run_dir]
        if run.kind != "benign":
            raise ValueError(
                f"{config.path}: calibration run {run.run_id} must be benign, "
                f"got {run.kind}"
            )
    if not any(cache[run_dir].kind == "benign" for run_dir in split.report):
        raise ValueError(
            f"{config.path}: report split needs at least one benign run to "
            "define FP/day"
        )


def enrich_benign_sources(
    evaluations: dict,
    configs: dict[str, PublicConfig],
    runs_root: Path,
) -> None:
    """Complete per-source benign FP counts for aggregated partial builds.

    Legacy partial evals may lack ``benign_fp_by_source``; a single-source
    split can be derived from the blended count, and a multi-source split with
    zero alerts has all-zero sources. A multi-source split with nonzero alerts
    but no attribution is ambiguous and must fail instead of reporting zeros.
    """

    for detector, config in configs.items():
        evaluation = evaluations[detector]
        grouped: dict[str, list[GroundTruthRun]] = {}
        for entry in config.report:
            run_dir = runs_root / entry
            run = GroundTruthRun.model_validate_json(
                (run_dir / "run.json").read_text(encoding="utf-8")
            )
            if run.kind == "benign":
                grouped.setdefault(run.source or "unknown", []).append(run)
        if not grouped:
            continue
        existing = evaluation.get("benign_fp_by_source", {})
        if not existing and len(grouped) > 1:
            if evaluation["alert_fp_per_day"]["count"] > 0:
                raise ValueError(
                    f"{detector}: multi-source report split without per-source "
                    "FP counts; rebuild this detector before assembling"
                )
            existing = {source: {"alerts": 0} for source in grouped}
        elif not existing:
            source = next(iter(grouped))
            existing = {source: {"alerts": evaluation["alert_fp_per_day"]["count"]}}
        for source, runs in sorted(grouped.items()):
            days = observed_days(runs)
            item = existing.setdefault(source, {"alerts": 0})
            count = item.get("alerts", 0)
            low, high = (
                poisson_rate_interval(count, days) if days > 0 else (0.0, 0.0)
            )
            item.update(
                {
                    "alerts": count,
                    "days": days,
                    "per_day": count / days if days > 0 else 0.0,
                    "ci_low": low,
                    "ci_high": high,
                }
            )
        evaluation["benign_fp_by_source"] = existing
        if len(grouped) > 1:
            evaluation["alert_fp_per_day"]["per_source_authoritative"] = True
            evaluation["alert_fp_per_day"]["note"] = (
                "multi-source report split; use benign_fp_by_source, the blended "
                "rate is not for use"
            )


def train_public_models(
    runs_root: Path,
    configs_dir: Path,
    audits_dir: Path,
    out_dir: Path,
    seed: int = 42,
    detectors: Iterable[str] | None = None,
) -> dict:
    """Train, evaluate and hash the configured public model set.

    ``detectors`` defaults to the complete D1–D7 set; a partial rebuild must
    name it explicitly. Any calibration floor violation aborts the build.
    """

    runs_root = Path(runs_root)
    configs_dir = Path(configs_dir)
    audits_dir = Path(audits_dir)
    out_dir = Path(out_dir)
    if not runs_root.is_dir():
        raise ValueError(f"{runs_root}: runs directory not found")
    configs = load_public_configs(configs_dir)
    selected = _select_configs(configs, detectors)

    cache: dict[Path, GroundTruthRun] = {}
    prepared: list[tuple[PublicConfig, RunSplit, PublicTrainer]] = []
    for config in selected:
        split = build_split(config, runs_root)
        _validate_split(config, split, cache)
        entry = PUBLIC_TRAINERS[(config.detector, config.scorer)]
        _validate_trainer(config, entry, seed)
        prepared.append((config, split, entry))

    audits = {
        config.detector: read_audit_doc(audits_dir / f"{config.detector}.md")
        for config in selected
    }
    _ensure_empty_directory(out_dir, "models directory")
    out_dir.mkdir(parents=True, exist_ok=True)

    created_at = datetime.now(UTC).isoformat()
    models: dict[str, dict] = {}
    evaluations: dict[str, dict] = {}
    cards: list[tuple[PublicConfig, ModelMetadata, dict]] = []

    with tempfile.TemporaryDirectory(prefix="public-train-") as scratch:
        workdir = Path(scratch)
        for config, split, entry in prepared:
            detector = config.detector
            model_dir = out_dir / DETECTOR_MODELS[detector]
            metadata = _train_one(
                config, split, entry, model_dir, seed, audits[detector]
            )
            evaluations[detector] = _evaluate(
                config, split, metadata, model_dir, workdir / detector
            )
            evaluations[detector]["audit_doc"] = str(
                audits[detector].path
            )
            sources = _source_counts(config, split, cache)
            cards.append((config, metadata, sources))
            model_key = DETECTOR_MODELS[detector]
            models[model_key] = {
                "detector": detector,
                "model": metadata.model_name,
                "version": metadata.version,
                "feature_set_version": metadata.feature_set_version,
                "scorer": config.scorer,
                "threshold": metadata.threshold,
                "fp_budget_per_day": config.fp_budget_per_day,
                "min_events": config.min_events,
                "calibration": metadata.calibration,
                "config": str(config.path),
                "config_sha256": config.sha256,
                "audit_doc": str(audits[detector].path),
                "decision": audits[detector].decision,
                "sources": sources,
                "report_runs": evaluations[detector]["runs"],
            }

    evaluation = {
        "created_at": created_at,
        "detectors": evaluations,
    }
    _write_evaluation(out_dir, evaluation, created_at)
    for config, metadata, sources in cards:
        _write_card(
            out_dir,
            config,
            metadata,
            audits[config.detector],
            evaluations[config.detector],
            sources,
        )

    source_totals: dict[str, int] = {}
    for run_dir, run in cache.items():
        source = run.source or run_dir.parent.name or "unknown"
        source_totals[source] = source_totals.get(source, 0) + 1
    manifest = {
        "commit": _git_commit(),
        "created_at": created_at,
        "runs_root": str(runs_root),
        "seed": seed,
        "sources": {
            source: {"runs": count}
            for source, count in sorted(source_totals.items())
        },
        "models": models,
    }
    (out_dir / "MANIFEST.json").write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    _write_sha256sums(out_dir)
    return manifest

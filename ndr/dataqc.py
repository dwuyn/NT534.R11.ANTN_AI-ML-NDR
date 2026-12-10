"""Quality control for prepared run directories.

A prepared run is only usable when its logs are real observations: the same
timestamp repeated for every row (a collapsed capture), exact duplicate rows,
DNS request and response rows split into separate ``uid`` values, or a run too
short to contain the detector windows all make the derived features lie. The
audit computes those ratios per run and per source and flags the thresholds in
:data:`QC_THRESHOLDS`; the audit gates benign roles, so a source that fails is
excluded and documented rather than silently used.

Window coverage uses the base 300 s / 60 s sliding window (D1/D2/D7): the
run's data must span every window it emits, and its last hops still produce
windows crossing the run end. Short slices therefore fail coverage even when
their rows are clean; a contiguous block of an hour or more passes.
"""

from __future__ import annotations

import json
import math
import os
from collections import defaultdict
from collections.abc import Sequence
from pathlib import Path

from ndr.contracts import GroundTruthRun

QC_WINDOW_SECONDS = 300
QC_WINDOW_HOP_SECONDS = 60
QC_THRESHOLDS = {
    "distinct_ts_ratio": 0.5,
    "exact_duplicate_ratio": 0.01,
    "dns_split_ratio": 0.2,
    "window_coverage": 0.8,
}
# The output is half-open (``run.end_ts`` is exclusive), so a record one second
# before the end still covers a window ending at the end.
COVERAGE_TOLERANCE_SECONDS = 1.0

def _iter_events(path: Path):
    with path.open("r", encoding="utf-8") as handle:
        for lineno, line in enumerate(handle, start=1):
            if not line.strip():
                continue
            try:
                event = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(f"{path}:{lineno}: invalid JSON: {exc.msg}") from exc
            if not isinstance(event, dict):
                raise ValueError(f"{path}:{lineno}: expected a JSON object")
            yield event, line.strip()


def _field(event: dict, name: str):
    value = event.get(name)
    if value is None and "." in name:
        parent, child = name.split(".", 1)
        nested = event.get(parent)
        if isinstance(nested, dict):
            value = nested.get(child)
    return value


def _dns_key(event: dict) -> tuple:
    return (
        _field(event, "id.orig_h"),
        _field(event, "id.orig_p"),
        event.get("trans_id"),
        event.get("query"),
    )


def _dns_split_ratio(keys: dict[tuple, list[tuple[str, bool, bool]]]) -> dict:
    """Fraction of DNS keys with request and response rows under distinct uids.

    Zeek normally logs one row per request carrying the response, so a split
    pair means the capture wrote the two sides as separate events with
    different ``uid`` values. One side lacks answers (and, in some exports,
    ``rcode``); the key is counted only when at least one row carries each.
    """

    split = 0
    for rows in keys.values():
        if len({uid for uid, _, _ in rows}) < 2:
            continue
        has_answers = any(answers for _, answers, _ in rows)
        lacks_answers = any(not answers for _, answers, _ in rows)
        has_rcode = any(rcode for _, _, rcode in rows)
        lacks_rcode = any(not rcode for _, _, rcode in rows)
        if (has_answers and lacks_answers) or (has_rcode and lacks_rcode):
            split += 1
    total = len(keys)
    return {
        "keys": total,
        "split_keys": split,
        "split_ratio": split / total if total else 0.0,
    }


def _coverage(
    start_ts: float,
    end_ts: float,
    observed: Sequence[float],
    window_seconds: int,
    hop_seconds: int,
) -> dict:
    """Fraction of the run's windows the run's own data fully covers.

    Windows start every ``hop_seconds`` between the run start and run end, so
    the last hops of a run produce windows that cross its end. Those are
    exactly the truncated windows a short slice hands to the detector, and a
    run under an hour keeps a large share of them.
    """

    if not observed or end_ts <= start_ts:
        return {"windows": 0, "full_windows": 0, "fraction": 0.0}
    first = math.ceil(start_ts / hop_seconds) * hop_seconds
    count = max(0, math.floor((end_ts - 1.0 - first) / hop_seconds) + 1)
    if count == 0:
        return {"windows": 0, "full_windows": 0, "fraction": 0.0}
    lowest = min(observed)
    highest = max(observed)
    full = 0
    for index in range(count):
        window_start = first + index * hop_seconds
        window_end = window_start + window_seconds
        if (
            window_end <= end_ts
            and lowest <= window_start
            and highest >= window_end - COVERAGE_TOLERANCE_SECONDS
        ):
            full += 1
    return {
        "windows": count,
        "full_windows": full,
        "fraction": full / count,
    }


def _log_stats(path: Path) -> tuple[dict, dict[tuple, list[tuple[str, bool, bool]]], list[float]]:
    timestamps: set[float] = set()
    seen: set[str] = set()
    duplicates = 0
    rows = 0
    observed: list[float] = []
    dns_keys: dict[tuple, list[tuple[str, bool, bool]]] = defaultdict(list)
    is_dns = path.stem == "dns"
    for event, line in _iter_events(path):
        rows += 1
        if line in seen:
            duplicates += 1
        else:
            seen.add(line)
        timestamp = event.get("ts")
        if isinstance(timestamp, (int, float)) and math.isfinite(float(timestamp)):
            value = float(timestamp)
            timestamps.add(value)
            observed.append(value)
        if is_dns:
            dns_keys[_dns_key(event)].append(
                (
                    str(event.get("uid", "")),
                    bool(event.get("answers")),
                    "rcode" in event,
                )
            )
    stats = {
        "rows": rows,
        "distinct_ts": len(timestamps),
        "distinct_ts_ratio": len(timestamps) / rows if rows else 1.0,
        "exact_duplicates": duplicates,
        "exact_duplicate_ratio": duplicates / rows if rows else 0.0,
    }
    return stats, dns_keys, observed


def _flags(logs: dict, dns: dict, coverage: dict) -> list[str]:
    flags: list[str] = []
    for name, stats in sorted(logs.items()):
        if stats["rows"] == 0:
            continue
        if stats["distinct_ts_ratio"] < QC_THRESHOLDS["distinct_ts_ratio"]:
            flags.append(f"distinct_ts:{name}")
        if (
            stats["exact_duplicate_ratio"]
            > QC_THRESHOLDS["exact_duplicate_ratio"]
        ):
            flags.append(f"exact_duplicates:{name}")
    if dns["keys"] and dns["split_ratio"] > QC_THRESHOLDS["dns_split_ratio"]:
        flags.append("dns_split")
    if coverage["fraction"] < QC_THRESHOLDS["window_coverage"]:
        flags.append("window_coverage")
    return flags


def qc_run(
    run_dir: Path,
    *,
    window_seconds: int = QC_WINDOW_SECONDS,
    hop_seconds: int = QC_WINDOW_HOP_SECONDS,
) -> dict:
    """Audit one prepared run directory holding ``run.json`` and JSON lines."""

    run_dir = Path(run_dir)
    manifest = run_dir / "run.json"
    run = GroundTruthRun.model_validate_json(
        manifest.read_text(encoding="utf-8")
    )
    logs: dict[str, dict] = {}
    dns_keys: dict[tuple, list[tuple[str, bool, bool]]] = defaultdict(list)
    observed: list[float] = []
    for path in sorted(run_dir.glob("*.jsonl")):
        stats, keys, timestamps = _log_stats(path)
        logs[path.stem] = stats
        observed.extend(timestamps)
        for key, rows in keys.items():
            dns_keys[key].extend(rows)
    dns = _dns_split_ratio(dns_keys)
    coverage = _coverage(
        run.start_ts.timestamp(),
        run.end_ts.timestamp(),
        observed,
        window_seconds,
        hop_seconds,
    )
    return {
        "run_id": run.run_id,
        "run_dir": str(run_dir),
        "source": run.variant,
        "kind": run.kind,
        "declared_seconds": run.end_ts.timestamp() - run.start_ts.timestamp(),
        "logs": logs,
        "dns": dns,
        "coverage": coverage,
        "flags": _flags(logs, dns, coverage),
    }


def _merge_logs(runs: Sequence[dict]) -> dict:
    merged: dict[str, dict] = {}
    for run in runs:
        for name, stats in run["logs"].items():
            entry = merged.setdefault(
                name,
                {
                    "rows": 0,
                    "distinct_ts": 0,
                    "exact_duplicates": 0,
                },
            )
            entry["rows"] += stats["rows"]
            entry["distinct_ts"] += stats["distinct_ts"]
            entry["exact_duplicates"] += stats["exact_duplicates"]
    for entry in merged.values():
        rows = entry["rows"]
        entry["distinct_ts_ratio"] = entry["distinct_ts"] / rows if rows else 1.0
        entry["exact_duplicate_ratio"] = (
            entry["exact_duplicates"] / rows if rows else 0.0
        )
    return merged


def _source_report(runs: Sequence[dict]) -> dict:
    logs = _merge_logs(runs)
    keys = sum(run["dns"]["keys"] for run in runs)
    split = sum(run["dns"]["split_keys"] for run in runs)
    dns = {
        "keys": keys,
        "split_keys": split,
        "split_ratio": split / keys if keys else 0.0,
    }
    windows = sum(run["coverage"]["windows"] for run in runs)
    full = sum(run["coverage"]["full_windows"] for run in runs)
    coverage = {
        "windows": windows,
        "full_windows": full,
        "fraction": full / windows if windows else 0.0,
    }
    return {
        "runs": len(runs),
        "logs": logs,
        "dns": dns,
        "coverage": coverage,
        "flags": _flags(logs, dns, coverage),
    }


def discover_runs(root: Path) -> list[Path]:
    """Every directory with a ``run.json``, without following symlinked runs."""

    root = Path(root)
    if not root.is_dir():
        raise ValueError(f"{root}: runs directory not found")
    paths: list[Path] = []
    seen: set[Path] = set()
    for dirpath, _dirnames, filenames in os.walk(root):
        if "run.json" not in filenames:
            continue
        path = Path(dirpath)
        resolved = path.resolve()
        if resolved in seen:
            continue
        seen.add(resolved)
        paths.append(path)
    return sorted(paths)


def qc_runs(
    root: Path,
    *,
    window_seconds: int = QC_WINDOW_SECONDS,
    hop_seconds: int = QC_WINDOW_HOP_SECONDS,
) -> dict:
    """Audit every prepared run under ``root`` and aggregate per source."""

    root = Path(root)
    paths = discover_runs(root)
    if not paths:
        raise ValueError(f"{root}: no run.json found")
    runs: dict[str, dict] = {}
    for path in paths:
        report = qc_run(
            path, window_seconds=window_seconds, hop_seconds=hop_seconds
        )
        report["run_dir"] = str(path.relative_to(root))
        # One physical run can be materialized into several detector corpora
        # (D1 copies the D3/D5 benign runs). Keep both audits but give the
        # copy a stable key instead of dropping or merging its rows.
        key = report["run_id"]
        if key in runs:
            key = f"{report['run_id']}@{path.parent.name}"
        if key in runs:
            raise ValueError(f"{path}: duplicate run_id {key}")
        runs[key] = report
    grouped: dict[str, list[dict]] = defaultdict(list)
    for report in runs.values():
        grouped[report["source"]].append(report)
    sources = {
        source: _source_report(source_runs)
        for source, source_runs in sorted(grouped.items())
    }
    return {
        "thresholds": dict(QC_THRESHOLDS),
        "window_seconds": window_seconds,
        "hop_seconds": hop_seconds,
        "runs": dict(sorted(runs.items())),
        "sources": sources,
        "flagged_runs": sorted(
            run_id for run_id, report in runs.items() if report["flags"]
        ),
        "flagged_sources": sorted(
            source for source, report in sources.items() if report["flags"]
        ),
    }


def write_qc(report: dict, path: Path) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )

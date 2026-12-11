"""Quality control for prepared run directories.

A prepared run is only usable when its logs are real observations: the same
timestamp repeated for every row (a collapsed capture), exact duplicate rows,
DNS request and response rows split into separate ``uid`` values or one-sided
rows, a capture whose events skip a stretch, or a benign window that overlaps
an attack window and contacts its peers all make the derived features lie. The
audit also flags broadcast/multicast attack victims and runs that are
byte-identical copies of another capture. Ratios are computed per log type
(the DNS log is checked on its own) and per source, with the thresholds in
:data:`QC_THRESHOLDS` overridable per invocation; a source that fails gates
benign roles instead of being silently used.

Window coverage splits the run into tumbling 300 s windows and reports the
fraction holding at least one event plus the largest gap between consecutive
events, so a capture whose events skip a stretch in the middle is flagged even
when its first and last timestamps span the interval.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import math
import os
from collections import defaultdict
from collections.abc import Mapping, Sequence
from pathlib import Path

from ndr.contracts import GroundTruthRun

QC_WINDOW_SECONDS = 300
QC_WINDOW_HOP_SECONDS = 60
QC_THRESHOLDS = {
    "distinct_ts_ratio": 0.5,
    "exact_duplicate_ratio": 0.01,
    "dns_split_ratio": 0.2,
    "window_coverage": 0.8,
    "max_gap_seconds": 900.0,
}
DETECTOR_DIRS = frozenset(
    {"d1", "d2", "d3", "d4", "d5", "d6", "d7"}
)
# For these scenarios the ``victim_ip`` is the external C2/resolver, so a
# benign run contacting it is contamination too.
C2_SCENARIOS = frozenset({"c2_beaconing", "dns_tunneling"})


def merged_thresholds(
    overrides: Mapping[str, float] | None = None,
) -> dict[str, float]:
    thresholds = dict(QC_THRESHOLDS)
    for key, value in (overrides or {}).items():
        if key not in thresholds:
            raise ValueError(
                f"unknown QC threshold {key!r}; expected "
                f"{sorted(thresholds)}"
            )
        thresholds[key] = float(value)
    return thresholds


def _iter_events(path: Path):
    """Yield ``(event, stripped_line, raw_line)`` with strict UTF-8 decoding.

    Bytes are read one line at a time so a corrupt byte reports the exact
    ``path:line`` instead of a lenient replacement character.
    """

    with path.open("rb") as handle:
        for lineno, raw in enumerate(handle, start=1):
            try:
                text = raw.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise ValueError(
                    f"{path}:{lineno}: invalid UTF-8: {exc.reason}"
                ) from exc
            line = text.strip()
            if not line:
                continue
            try:
                event = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(f"{path}:{lineno}: invalid JSON: {exc.msg}") from exc
            if not isinstance(event, dict):
                raise ValueError(f"{path}:{lineno}: expected a JSON object")
            yield event, line, raw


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


def _dns_split_ratio(
    keys: dict[tuple, list[tuple[str, bool, bool, bool]]],
    rows: int,
) -> dict:
    """Request/response split ratio plus one-sided DNS row fractions.

    Zeek normally logs one row per request carrying the response, so a split
    pair means the capture wrote the two sides as separate events with
    different ``uid`` values. One side lacks answers (and, in some exports,
    ``rcode``); the key is counted only when at least one row carries each.
    The row fractions expose asymmetric taps: a request-only row has no
    answers and a response-only row has no ``qtype``.
    """

    split = 0
    request_only = 0
    response_only = 0
    for key_rows in keys.values():
        if len({row[0] for row in key_rows}) < 2:
            continue
        has_answers = any(row[1] for row in key_rows)
        lacks_answers = any(not row[1] for row in key_rows)
        has_rcode = any(row[2] for row in key_rows)
        lacks_rcode = any(not row[2] for row in key_rows)
        if (has_answers and lacks_answers) or (has_rcode and lacks_rcode):
            split += 1
    for key_rows in keys.values():
        for row in key_rows:
            if not row[1]:
                request_only += 1
            if not row[3]:
                response_only += 1
    total = len(keys)
    return {
        "keys": total,
        "split_keys": split,
        "split_ratio": split / total if total else 0.0,
        "rows": rows,
        "request_only_ratio": request_only / rows if rows else 0.0,
        "response_only_ratio": response_only / rows if rows else 0.0,
    }


def _coverage(
    start_ts: float,
    end_ts: float,
    observed: Sequence[float],
    window_seconds: int,
    hop_seconds: int,
) -> dict:
    """Data-coverage fraction and largest internal gap.

    Windows are tumbling ``window_seconds`` slots from the run start. A window
    is covered when at least one event falls in it, so a run whose events miss
    a stretch in the middle is flagged even though its first and last
    timestamps span the whole interval. ``hop_seconds`` is kept for the report
    grid only.
    """

    empty = {
        "windows": 0,
        "covered_windows": 0,
        "fraction": 0.0,
        "max_gap_seconds": 0.0,
    }
    if end_ts <= start_ts or not observed:
        return empty
    values = sorted(
        float(value) for value in observed if start_ts <= value < end_ts
    )
    if not values:
        return empty
    count = max(
        1, math.ceil((end_ts - start_ts) / window_seconds)
    )
    covered = 0
    index = 0
    for slot in range(count):
        slot_start = start_ts + slot * window_seconds
        slot_end = slot_start + window_seconds
        while index < len(values) and values[index] < slot_start:
            index += 1
        if index < len(values) and values[index] < slot_end:
            covered += 1
    gap = max(
        (later - earlier for earlier, later in zip(values, values[1:])),
        default=0.0,
    )
    return {
        "windows": count,
        "covered_windows": covered,
        "fraction": covered / count,
        "max_gap_seconds": gap,
    }


def _log_stats(
    path: Path,
) -> tuple[dict, dict[tuple, list[tuple[str, bool, bool, bool]]], list[float], set[str]]:
    timestamps: set[float] = set()
    seen: set[str] = set()
    duplicates = 0
    rows = 0
    observed: list[float] = []
    peers: set[str] = set()
    digest = hashlib.sha256()
    file_sha256 = hashlib.sha256()
    dns_keys: dict[tuple, list[tuple[str, bool, bool, bool]]] = defaultdict(list)
    is_dns = path.stem == "dns"
    is_conn = path.stem == "conn"
    for event, line, raw in _iter_events(path):
        rows += 1
        digest.update(line.encode("utf-8"))
        digest.update(b"\n")
        file_sha256.update(raw)
        if line in seen:
            duplicates += 1
        else:
            seen.add(line)
        timestamp = event.get("ts")
        if isinstance(timestamp, (int, float)) and math.isfinite(float(timestamp)):
            value = float(timestamp)
            timestamps.add(value)
            observed.append(value)
        if is_conn:
            for name in ("id.orig_h", "id.resp_h"):
                peer = _field(event, name)
                if isinstance(peer, str) and peer:
                    peers.add(peer)
        if is_dns:
            dns_keys[_dns_key(event)].append(
                (
                    str(event.get("uid", "")),
                    bool(event.get("answers")),
                    "rcode" in event,
                    bool(event.get("qtype")),
                )
            )
    stats = {
        "rows": rows,
        "distinct_ts": len(timestamps),
        "distinct_ts_ratio": len(timestamps) / rows if rows else 1.0,
        "exact_duplicates": duplicates,
        "exact_duplicate_ratio": duplicates / rows if rows else 0.0,
        "digest": digest.hexdigest(),
        "sha256": file_sha256.hexdigest(),
        "first_ts": min(timestamps) if timestamps else None,
        "last_ts": max(timestamps) if timestamps else None,
    }
    return stats, dns_keys, observed, peers


def _flags(
    logs: dict,
    dns: dict,
    coverage: dict,
    thresholds: Mapping[str, float],
) -> list[str]:
    flags: list[str] = []
    for name, stats in sorted(logs.items()):
        if stats["rows"] == 0:
            continue
        if stats["distinct_ts_ratio"] < thresholds["distinct_ts_ratio"]:
            flags.append(f"distinct_ts:{name}")
        if (
            stats["exact_duplicate_ratio"]
            > thresholds["exact_duplicate_ratio"]
        ):
            flags.append(f"exact_duplicates:{name}")
    if dns["keys"] and dns["split_ratio"] > thresholds["dns_split_ratio"]:
        flags.append("dns_split")
    if coverage["fraction"] < thresholds["window_coverage"]:
        flags.append("window_coverage")
    return flags


def _is_broadcast_or_network(value: str) -> bool:
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return True
    if address.is_unspecified or address.is_multicast:
        return True
    if isinstance(address, ipaddress.IPv4Address):
        last = str(address).rsplit(".", 1)[-1]
        if last in {"0", "255"}:
            return True
    return False


def _attack_flags(run: GroundTruthRun) -> list[str]:
    flags: list[str] = []
    if run.victim_ip and _is_broadcast_or_network(run.victim_ip):
        flags.append("broadcast_victim")
    if run.attacker_ip and run.attacker_ip == run.victim_ip:
        flags.append("attacker_equals_victim")
    return flags


def qc_run(
    run_dir: Path,
    *,
    window_seconds: int = QC_WINDOW_SECONDS,
    hop_seconds: int = QC_WINDOW_HOP_SECONDS,
    thresholds: Mapping[str, float] | None = None,
) -> dict:
    """Audit one prepared run directory holding ``run.json`` and JSON lines."""

    limits = merged_thresholds(thresholds)
    run_dir = Path(run_dir)
    manifest = run_dir / "run.json"
    run = GroundTruthRun.model_validate_json(
        manifest.read_text(encoding="utf-8")
    )
    logs: dict[str, dict] = {}
    dns_keys: dict[tuple, list[tuple[str, bool, bool, bool]]] = defaultdict(list)
    observed: list[float] = []
    peers: set[str] = set()
    digest = hashlib.sha256()
    for path in sorted(run_dir.glob("*.jsonl")):
        stats, keys, timestamps, log_peers = _log_stats(path)
        logs[path.stem] = stats
        observed.extend(timestamps)
        peers.update(log_peers)
        digest.update(f"{path.stem}:{stats['digest']}\n".encode("utf-8"))
        for key, rows in keys.items():
            dns_keys[key].extend(rows)
    dns = _dns_split_ratio(
        dns_keys, logs.get("dns", {}).get("rows", 0)
    )
    coverage = _coverage(
        run.start_ts.timestamp(),
        run.end_ts.timestamp(),
        observed,
        window_seconds,
        hop_seconds,
    )
    flags = _flags(logs, dns, coverage, limits)
    warnings: list[str] = []
    start_ts = run.start_ts.timestamp()
    end_ts = run.end_ts.timestamp()
    for name, stats in sorted(logs.items()):
        if not stats["rows"]:
            continue
        if (
            stats["first_ts"] - start_ts > limits["max_gap_seconds"]
            or end_ts - stats["last_ts"] > limits["max_gap_seconds"]
        ):
            warnings.append(f"log_coverage:{name}")
    if (
        run.kind == "benign"
        and coverage["max_gap_seconds"] > limits["max_gap_seconds"]
    ):
        flags.append("internal_gap")
    if run.kind == "attack":
        flags.extend(_attack_flags(run))
    return {
        "run_id": run.run_id,
        "run_dir": str(run_dir),
        "source": run.source or run.variant,
        "kind": run.kind,
        "attacker_ip": run.attacker_ip,
        "victim_ip": run.victim_ip,
        "declared_seconds": run.end_ts.timestamp() - run.start_ts.timestamp(),
        "logs": logs,
        "dns": dns,
        "coverage": coverage,
        "peers": sorted(peers),
        "content_digest": digest.hexdigest(),
        "flags": flags,
        "warnings": warnings,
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


def _source_report(
    runs: Sequence[dict], thresholds: Mapping[str, float]
) -> dict:
    logs = _merge_logs(runs)
    keys = sum(run["dns"]["keys"] for run in runs)
    split = sum(run["dns"]["split_keys"] for run in runs)
    dns_rows = sum(run["dns"]["rows"] for run in runs)
    dns = {
        "keys": keys,
        "split_keys": split,
        "split_ratio": split / keys if keys else 0.0,
        "rows": dns_rows,
        "request_only_ratio": (
            sum(
                run["dns"]["request_only_ratio"] * run["dns"]["rows"]
                for run in runs
            )
            / dns_rows
            if dns_rows
            else 0.0
        ),
        "response_only_ratio": (
            sum(
                run["dns"]["response_only_ratio"] * run["dns"]["rows"]
                for run in runs
            )
            / dns_rows
            if dns_rows
            else 0.0
        ),
    }
    windows = sum(run["coverage"]["windows"] for run in runs)
    covered = sum(run["coverage"]["covered_windows"] for run in runs)
    coverage = {
        "windows": windows,
        "covered_windows": covered,
        "fraction": covered / windows if windows else 0.0,
        "max_gap_seconds": max(
            (run["coverage"]["max_gap_seconds"] for run in runs),
            default=0.0,
        ),
    }
    flags = _flags(logs, dns, coverage, thresholds)
    # A source fails QC when any of its runs fails: aggregating a collapsed
    # DNS log with clean logs would otherwise hide it.
    for extra in sorted(
        {flag for run in runs for flag in run["flags"]}
    ):
        if extra not in flags:
            flags.append(extra)
    return {
        "runs": len(runs),
        "logs": logs,
        "dns": dns,
        "coverage": coverage,
        "flagged_runs": sum(1 for run in runs if run["flags"]),
        "contaminated_runs": sum(
            1 for run in runs if "attack_peer_contact" in run["flags"]
        ),
        "duplicate_runs": sum(
            1 for run in runs if "duplicate_capture" in run["flags"]
        ),
        "flags": flags,
        "warnings": sorted({w for run in runs for w in run.get("warnings", [])}),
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


def _read_manifest(path: Path) -> GroundTruthRun:
    return GroundTruthRun.model_validate_json(
        (Path(path) / "run.json").read_text(encoding="utf-8")
    )


def _physical_identity(path: Path) -> tuple:
    """Manifest identity of the capture behind a run directory.

    Copies for different detectors may disagree on ``expected_detection`` and
    notes, but they describe the same run when id, variant, kind and interval
    match.
    """

    run = _read_manifest(path)
    return (run.run_id, run.variant, run.kind, run.start_ts, run.end_ts)


def _source_key(run: GroundTruthRun, path: Path, root: Path) -> str:
    """Dataset identity: what the contamination check groups by."""

    if run.source:
        return run.source
    parts = Path(path).relative_to(root).parts
    if len(parts) > 1 and parts[0].lower() not in DETECTOR_DIRS:
        return parts[0]
    return run.variant


def _role_key(run: GroundTruthRun, path: Path, root: Path) -> str:
    """Benign/attack role identity: ``(dataset, variant)``.

    Source flags are reported per role so an attack-run flag cannot gate the
    same dataset's benign runs; contamination still groups by dataset source
    so attack peers remain visible across variants.
    """

    return f"{_source_key(run, path, root)}/{run.variant}"


def _overlap(left: GroundTruthRun, right: GroundTruthRun) -> bool:
    return (
        left.start_ts < right.end_ts and right.start_ts < left.end_ts
    )


def qc_runs(
    root: Path,
    *,
    window_seconds: int = QC_WINDOW_SECONDS,
    hop_seconds: int = QC_WINDOW_HOP_SECONDS,
    thresholds: Mapping[str, float] | None = None,
) -> dict:
    """Audit every prepared run under ``root`` and aggregate per source."""

    limits = merged_thresholds(thresholds)
    root = Path(root)
    paths = discover_runs(root)
    if not paths:
        raise ValueError(f"{root}: no run.json found")
    runs: dict[str, dict] = {}
    manifests: dict[str, GroundTruthRun] = {}
    groups: dict[str, list[str]] = defaultdict(list)
    datasets: dict[str, list[str]] = defaultdict(list)
    seen: set[tuple] = set()
    for path in paths:
        identity = _physical_identity(path)
        # One physical run is materialized into several detector corpora
        # (D1/D3/D4/D5/D7 share the CIC benign blocks). Audit it once so the
        # source totals do not double-count the same capture.
        if identity in seen:
            continue
        seen.add(identity)
        run = _read_manifest(path)
        report = qc_run(
            path,
            window_seconds=window_seconds,
            hop_seconds=hop_seconds,
            thresholds=limits,
        )
        report["run_dir"] = str(path.relative_to(root))
        report["peers"] = sorted(report["peers"])
        if report["run_id"] in runs:
            raise ValueError(f"{path}: duplicate run_id {report['run_id']}")
        runs[report["run_id"]] = report
        manifests[report["run_id"]] = run
        dataset = _source_key(run, path, root)
        groups[_role_key(run, path, root)].append(report["run_id"])
        datasets[dataset].append(report["run_id"])

    duplicate_groups: list[list[str]] = []
    by_digest: dict[str, list[str]] = defaultdict(list)
    for run_id, report in runs.items():
        by_digest[report["content_digest"]].append(run_id)
    for run_ids in by_digest.values():
        if len(run_ids) < 2:
            continue
        duplicate_groups.append(sorted(run_ids))
        for run_id in run_ids:
            runs[run_id]["flags"].append("duplicate_capture")
    duplicate_groups.sort()

    for dataset_run_ids in datasets.values():
        attack_runs = [
            manifests[run_id]
            for run_id in dataset_run_ids
            if manifests[run_id].kind == "attack"
        ]
        if not attack_runs:
            continue
        for run_id in dataset_run_ids:
            run = manifests[run_id]
            if run.kind != "benign":
                continue
            overlapping = [
                attack for attack in attack_runs if _overlap(run, attack)
            ]
            if not overlapping:
                continue
            peers = set()
            for attack in overlapping:
                if attack.attacker_ip:
                    peers.add(attack.attacker_ip)
                if (
                    attack.scenario in C2_SCENARIOS
                    and attack.victim_ip
                ):
                    peers.add(attack.victim_ip)
            contacts = peers & set(runs[run_id]["peers"])
            if contacts:
                runs[run_id]["flags"].append("attack_peer_contact")
                runs[run_id]["contamination"] = {
                    "peers": sorted(contacts)
                }

    sources: dict[str, dict] = {}
    for key, source_run_ids in sorted(groups.items()):
        sources[key] = _source_report(
            [runs[run_id] for run_id in source_run_ids], limits
        )
    for report in runs.values():
        report.pop("peers", None)

    return {
        "thresholds": dict(limits),
        "window_seconds": window_seconds,
        "hop_seconds": hop_seconds,
        "runs": dict(sorted(runs.items())),
        "sources": sources,
        "duplicate_captures": duplicate_groups,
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

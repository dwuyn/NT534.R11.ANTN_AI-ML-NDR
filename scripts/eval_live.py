#!/usr/bin/env python3
"""Evaluate the live PVE D2/D3 attack runs against Elasticsearch evidence.

Inputs are the append-only ``live_attacks.py`` JSONL file and either
Elasticsearch indices (``ndr-ml-alerts``, ``ndr-rule-suricata``,
``ndr-ml-triage`` read with ``search_after`` pagination) or offline JSONL
files containing the same ``_source`` documents.  The observation window is
``[start, end]``.

Matching
--------
An alert's ``first_seen``/``last_seen`` are the *end* times of its first and
last 300 s detection windows, so its evidence covers
``[first_seen - 300 s, last_seen]``.  An ML alert matches an attack run when
the source IP and scenario are equal and that evidence overlaps the run.
Destination is not compared because ``service_sweep`` targets several hosts.

One alert matches at most one run: when several runs qualify, the run with
the nearest ``start_ts`` to the alert's start (tie broken by ``run_id``) wins.
Failed runs (``status: "failed"``) are excluded from recall but their matching
alerts are reported as ``failed_run_alerts``.

False positives are therefore counted only in clean time: outside
``[run start, run end + 20 min]`` of every run (one detection window plus one
alert group).  Unmatched alerts inside that
time are not FP but are listed as ``attack_unmatched`` (evidence overlaps a run
of the same source), ``residue`` (same source, later) or ``other_source``.
"""

from __future__ import annotations

import argparse
import json
import os
import statistics
import sys
from collections import Counter, defaultdict
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from ndr.contracts import GroundTruthRun
from ndr.elk import ElkConfig, post_json
from ndr.evaluation import poisson_rate_interval, wilson_interval
from ndr.llm.contracts import TriageRecord

ALERTS_INDEX = "ndr-ml-alerts"
SURICATA_INDEX = "ndr-rule-suricata"
TRIAGE_INDEX = "ndr-ml-triage"

DETECTOR_WINDOW_SECONDS: dict[str, float] = {"D2": 300.0, "D3": 300.0}
DEFAULT_WINDOW_SECONDS = 300.0
#: One 5 min detection window plus one 15 min alert group.
CONTAMINATION_SECONDS = 1200.0
SCENARIO_DETECTOR = {"port_scan": "D2", "brute_force": "D3"}
SURICATA_END_SLACK_SECONDS = 60.0


# ---------------------------------------------------------------------------
# Document normalization
# ---------------------------------------------------------------------------


def _get(document: Any, dotted_path: str) -> Any:
    """Read a field written either as nested objects or as a dotted key."""

    if not isinstance(document, Mapping):
        return None
    if dotted_path in document:
        return document[dotted_path]
    current: Any = document
    for part in dotted_path.split("."):
        if not isinstance(current, Mapping) or part not in current:
            return None
        current = current[part]
    return current


def _first(document: Mapping[str, Any], *paths: str) -> Any:
    for path in paths:
        value = _get(document, path)
        if value is not None and value != "":
            return value
    return None


def _as_text(value: Any) -> str | None:
    if isinstance(value, str):
        stripped = value.strip()
        return stripped or None
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return str(value)
    return None


def _parse_timestamp(value: Any) -> datetime | None:
    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, (int, float)) and not isinstance(value, bool):
        seconds = float(value)
        if abs(seconds) > 1e12:
            seconds /= 1000.0
        parsed = datetime.fromtimestamp(seconds, tz=UTC)
    elif isinstance(value, str):
        text = value.strip()
        if not text:
            return None
        try:
            parsed = datetime.fromisoformat(text)
        except ValueError:
            try:
                seconds = float(text)
            except ValueError:
                return None
            if abs(seconds) > 1e12:
                seconds /= 1000.0
            parsed = datetime.fromtimestamp(seconds, tz=UTC)
    else:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


@dataclass(frozen=True)
class AttackRecord:
    status: str
    exit_code: int | None
    detector: str
    variant: str
    repeat: int | None
    run: GroundTruthRun

    @property
    def failed(self) -> bool:
        return self.status == "failed"


@dataclass(frozen=True)
class NormalizedAlert:
    alert_id: str
    source_ip: str | None
    destination_ip: str | None
    scenario: str | None
    timestamp: datetime
    first_seen: datetime | None
    last_seen: datetime | None
    created: datetime | None

    @property
    def reference_time(self) -> datetime:
        return self.first_seen or self.timestamp

    @property
    def interval_start(self) -> datetime:
        if self.first_seen is not None and self.last_seen is not None:
            return min(self.first_seen, self.last_seen)
        return self.first_seen or self.last_seen or self.timestamp

    @property
    def interval_end(self) -> datetime:
        if self.first_seen is not None and self.last_seen is not None:
            return max(self.first_seen, self.last_seen)
        return self.last_seen or self.first_seen or self.timestamp


@dataclass(frozen=True)
class NormalizedRuleEvent:
    timestamp: datetime
    source_ip: str | None
    destination_ip: str | None
    rule_id: str | None
    rule_name: str | None


def _normalize_alert(document: Mapping[str, Any]) -> NormalizedAlert | None:
    alert_id = (
        _as_text(_first(document, "alert.id", "alert_id", "ndr.alert_id")) or ""
    )
    first_seen = _parse_timestamp(_get(document, "alert.first_seen"))
    last_seen = _parse_timestamp(_get(document, "alert.last_seen"))
    created = _parse_timestamp(_get(document, "event.created"))
    timestamp = _parse_timestamp(_first(document, "@timestamp", "timestamp"))
    if timestamp is None:
        timestamp = first_seen or last_seen or created
    if timestamp is None:
        return None
    source_ip = _as_text(_first(document, "source.ip", "src_ip"))
    destination_ip = _as_text(
        _first(document, "destination.ip", "dst_ip")
    )
    scenario = _as_text(_first(document, "ndr.scenario", "scenario"))
    return NormalizedAlert(
        alert_id=alert_id,
        source_ip=source_ip,
        destination_ip=destination_ip,
        scenario=scenario,
        timestamp=timestamp,
        first_seen=first_seen,
        last_seen=last_seen,
        created=created,
    )


def _normalize_rule_event(
    document: Mapping[str, Any],
) -> NormalizedRuleEvent | None:
    timestamp = _parse_timestamp(
        _first(document, "@timestamp", "timestamp", "event.created")
    )
    if timestamp is None:
        return None
    return NormalizedRuleEvent(
        timestamp=timestamp,
        source_ip=_as_text(_first(document, "source.ip", "src_ip")),
        destination_ip=_as_text(_first(document, "destination.ip", "dst_ip")),
        rule_id=_as_text(_first(document, "rule.id", "rule_id")),
        rule_name=_as_text(_first(document, "rule.name", "rule_name")),
    )


# ---------------------------------------------------------------------------
# File / Elasticsearch readers
# ---------------------------------------------------------------------------


def load_attacks(path: Path) -> list[AttackRecord]:
    """Read ``live_attacks.py`` JSONL output."""

    records: list[AttackRecord] = []
    for lineno, line in enumerate(
        Path(path).read_text(encoding="utf-8").splitlines(), start=1
    ):
        if not line.strip():
            continue
        try:
            payload = json.loads(line)
            run = GroundTruthRun.model_validate(payload["run"])
        except Exception as exc:
            raise ValueError(f"{path}:{lineno}: invalid attack record: {exc}") from exc
        detector = _as_text(payload.get("detector"))
        if detector is None:
            detector = run.expected_detection[0] if run.expected_detection else None
        if detector is None:
            detector = SCENARIO_DETECTOR.get(run.scenario, "")
        records.append(
            AttackRecord(
                status=str(payload.get("status", "ok")),
                exit_code=payload.get("exit_code"),
                detector=detector,
                variant=str(payload.get("variant", run.variant)),
                repeat=payload.get("repeat"),
                run=run,
            )
        )
    return records


def load_jsonl_sources(path: Path) -> list[dict[str, Any]]:
    """Read JSON lines of ``_source`` documents (optionally hit-wrapped)."""

    documents: list[dict[str, Any]] = []
    for lineno, line in enumerate(
        Path(path).read_text(encoding="utf-8").splitlines(), start=1
    ):
        if not line.strip():
            continue
        try:
            payload = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ValueError(f"{path}:{lineno}: invalid JSON: {exc}") from exc
        if isinstance(payload, Mapping) and isinstance(
            payload.get("_source"), Mapping
        ):
            documents.append(dict(payload["_source"]))
        elif isinstance(payload, Mapping):
            documents.append(dict(payload))
        else:
            raise TypeError(f"{path}:{lineno}: expected an object")
    return documents


def _sort_for(index: str) -> list[dict[str, Any]]:
    date_sort = {"order": "asc", "unmapped_type": "date"}
    keyword_sort = {"order": "asc", "unmapped_type": "keyword"}
    if index == ALERTS_INDEX:
        return [
            {"@timestamp": date_sort},
            {"alert.id.keyword": keyword_sort},
        ]
    if index == SURICATA_INDEX:
        return [
            {"@timestamp": date_sort},
            {"source.ip.keyword": keyword_sort},
            {"rule.id.keyword": keyword_sort},
        ]
    if index == TRIAGE_INDEX:
        return [
            {"@timestamp": date_sort},
            {"alert_id.keyword": keyword_sort},
        ]
    return [{"@timestamp": date_sort}]


def fetch_es_documents(
    config: ElkConfig,
    index: str,
    *,
    page_size: int = 1000,
) -> list[dict[str, Any]]:
    """Read every ``_source`` document of ``index`` using ``search_after``."""

    documents: list[dict[str, Any]] = []
    search_after: list[Any] | None = None
    sort = _sort_for(index)
    while True:
        body: dict[str, Any] = {
            "size": page_size,
            "track_total_hits": False,
            "query": {"match_all": {}},
            "sort": sort,
        }
        if search_after is not None:
            body["search_after"] = search_after
        raw = post_json(config, f"{index}/_search", json.dumps(body).encode("utf-8"))
        try:
            response = json.loads(raw)
            hits = response["hits"]["hits"]
        except (ValueError, TypeError, KeyError) as exc:
            raise RuntimeError(f"invalid Elasticsearch response for {index}") from exc
        if not isinstance(hits, list):
            raise TypeError(f"invalid Elasticsearch hits for {index}")
        for hit in hits:
            if not isinstance(hit, Mapping):
                continue
            source = hit.get("_source")
            if isinstance(source, Mapping):
                documents.append(dict(source))
        if len(hits) < page_size:
            break
        last = hits[-1]
        cursor = last.get("sort") if isinstance(last, Mapping) else None
        if not isinstance(cursor, list) or not cursor or cursor == search_after:
            break
        search_after = list(cursor)
    return documents


# ---------------------------------------------------------------------------
# Evaluation
# ---------------------------------------------------------------------------


def _run_tolerance(record: AttackRecord) -> float:
    detector = record.detector or ""
    return DETECTOR_WINDOW_SECONDS.get(detector, DEFAULT_WINDOW_SECONDS)


def _overlaps_run(alert: NormalizedAlert, record: AttackRecord) -> bool:
    """Same source and an evidence window that contains part of the run."""

    run = record.run
    if run.kind != "attack" or run.attacker_ip is None:
        return False
    if alert.source_ip != run.attacker_ip:
        return False
    window_start = alert.interval_start - timedelta(seconds=_run_tolerance(record))
    return window_start <= run.end_ts and alert.interval_end >= run.start_ts


def _alert_in_observation(
    alert: NormalizedAlert, start: datetime, end: datetime
) -> bool:
    return start <= alert.timestamp <= end


def _alert_matches(
    alert: NormalizedAlert, record: AttackRecord
) -> bool:
    """Source, scenario and window overlap."""

    return alert.scenario == record.run.scenario and _overlaps_run(alert, record)


def _recall_stats(detected: int, total: int) -> dict[str, Any]:
    low, high = wilson_interval(detected, total)
    return {
        "detected": detected,
        "total": total,
        "value": detected / total if total else 0.0,
        "ci_low": low,
        "ci_high": high,
    }


def _union_seconds(intervals: Sequence[tuple[datetime, datetime]]) -> float:
    if not intervals:
        return 0.0
    ordered = sorted(intervals)
    total = 0.0
    cur_start, cur_end = ordered[0]
    for start, end in ordered[1:]:
        if start <= cur_end:
            cur_end = max(cur_end, end)
        else:
            total += (cur_end - cur_start).total_seconds()
            cur_start, cur_end = start, end
    total += (cur_end - cur_start).total_seconds()
    return total


def _valid_success_triage(document: Mapping[str, Any]) -> bool:
    if _get(document, "status") != "ok":
        return False
    subset = {
        name: document[name]
        for name in TriageRecord.model_fields
        if name in document
    }
    try:
        record = TriageRecord.model_validate(subset)
    except ValueError:
        return False
    return record.status == "ok" and record.ai is not None


def _triage_alert_id(document: Mapping[str, Any]) -> str | None:
    return _as_text(
        _first(document, "alert_id", "alert.id", "ndr.alert_id")
    )


def _triage_timestamp(document: Mapping[str, Any]) -> datetime | None:
    return _parse_timestamp(
        # A growing alert is triaged again; the delay is to the first answer.
        _first(
            document, "first_triaged_at", "timestamp", "@timestamp", "event.ingested"
        )
    )


def evaluate_live(
    attacks: Sequence[AttackRecord],
    alert_documents: Sequence[Mapping[str, Any]],
    rule_documents: Sequence[Mapping[str, Any]],
    triage_documents: Sequence[Mapping[str, Any]],
    *,
    start: datetime,
    end: datetime,
) -> dict[str, Any]:
    """Compute the live acceptance metrics (see module docstring)."""

    if end <= start:
        raise ValueError("observation window end must be after start")

    active_records = [
        record
        for record in attacks
        if record.run.kind == "attack"
        and record.run.end_ts >= start
        and record.run.start_ts <= end
    ]
    successful = [record for record in active_records if not record.failed]
    failed = [record for record in active_records if record.failed]

    alerts = [
        alert
        for document in alert_documents
        if isinstance(document, Mapping)
        for alert in [_normalize_alert(document)]
        if alert is not None and _alert_in_observation(alert, start, end)
    ]
    rule_events = [
        event
        for document in rule_documents
        if isinstance(document, Mapping)
        for event in [_normalize_rule_event(document)]
        if event is not None
    ]

    # Assign every alert to at most one run (nearest start) before metrics.
    assigned: dict[int, AttackRecord] = {}
    detected_alerts: dict[str, list[NormalizedAlert]] = defaultdict(list)
    failed_run_alerts: list[tuple[NormalizedAlert, AttackRecord]] = []
    for alert_index, alert in enumerate(alerts):
        candidates = [
            record for record in active_records if _alert_matches(alert, record)
        ]
        if not candidates:
            continue
        reference = alert.reference_time
        chosen = min(
            candidates,
            key=lambda record: (
                abs((reference - record.run.start_ts).total_seconds()),
                record.run.run_id,
            ),
        )
        assigned[alert_index] = chosen
        if chosen.failed:
            failed_run_alerts.append((alert, chosen))
        else:
            detected_alerts[chosen.run.run_id].append(alert)

    detected_run_ids = set(detected_alerts)

    # (a) Recall by variant and detector, with Wilson 95% intervals.
    variant_totals: Counter[str] = Counter()
    variant_detected: Counter[str] = Counter()
    variant_detectors: dict[str, str] = {}
    detector_totals: Counter[str] = Counter()
    detector_detected: Counter[str] = Counter()
    d3_without_total = 0
    d3_without_detected = 0
    for record in successful:
        run = record.run
        hit = run.run_id in detected_run_ids
        variant_detectors.setdefault(record.variant, record.detector)
        variant_totals[record.variant] += 1
        detector_totals[record.detector] += 1
        if hit:
            variant_detected[record.variant] += 1
            detector_detected[record.detector] += 1
        if record.detector == "D3" and record.variant != "ssh_openssh":
            d3_without_total += 1
            if hit:
                d3_without_detected += 1

    recall_by_variant = {
        variant: _recall_stats(
            variant_detected[variant], variant_totals[variant]
        )
        for variant in sorted(variant_totals)
    }
    recall_by_detector = {
        detector: _recall_stats(
            detector_detected[detector], detector_totals[detector]
        )
        for detector in sorted(detector_totals)
    }
    if "D3" in detector_totals:
        recall_by_detector["D3_with_ssh_openssh"] = _recall_stats(
            detector_detected["D3"], detector_totals["D3"]
        )
        recall_by_detector["D3_without_ssh_openssh"] = _recall_stats(
            d3_without_detected, d3_without_total
        )

    # (b) Delay from run start to the first write (event.created) of the
    # first matching alert; event.ingested moves whenever an alert grows.
    delays: list[float] = []
    for record in successful:
        created = [
            alert.created
            for alert in detected_alerts.get(record.run.run_id, ())
            if alert.created is not None
        ]
        if created:
            delay = (min(created) - record.run.start_ts).total_seconds()
            delays.append(max(0.0, delay))
    delay_summary = {
        "median": statistics.median(delays) if delays else None,
        "max": max(delays) if delays else None,
        "count": len(delays),
    }

    # (c) Suricata rule-event match during [start, end + 60 s].
    rule_detected_ids: set[str] = set()
    for record in successful:
        run = record.run
        limit = run.end_ts + timedelta(seconds=SURICATA_END_SLACK_SECONDS)
        if any(
            event.source_ip == run.attacker_ip
            and run.start_ts <= event.timestamp <= limit
            for event in rule_events
        ):
            rule_detected_ids.add(run.run_id)
    successful_ids = {record.run.run_id for record in successful}
    ml_only = sorted(detected_run_ids - rule_detected_ids)
    rule_only = sorted(rule_detected_ids - detected_run_ids)
    both = sorted(detected_run_ids & rule_detected_ids)
    neither = sorted(successful_ids - detected_run_ids - rule_detected_ids)
    suricata_summary = {
        "ml_only": ml_only,
        "rule_only": rule_only,
        "both": both,
        "neither": neither,
        "counts": {
            "ml_only": len(ml_only),
            "rule_only": len(rule_only),
            "both": len(both),
            "neither": len(neither),
        },
    }

    # (d) FP over clean time: no run, and none that a window or alert still holds.
    contaminated: list[tuple[datetime, datetime, str | None]] = [
        (
            record.run.start_ts,
            record.run.end_ts + timedelta(seconds=CONTAMINATION_SECONDS),
            record.run.attacker_ip,
        )
        for record in attacks
        if record.run.kind == "attack"
    ]
    fp_counts: Counter[str] = Counter()
    fp_alert_ids: dict[str, list[str]] = defaultdict(list)
    unmatched: dict[str, list[NormalizedAlert]] = {
        "attack_unmatched": [],
        "residue": [],
        "other_source": [],
    }
    for alert_index, alert in enumerate(alerts):
        if alert_index in assigned:
            continue
        if any(_overlaps_run(alert, record) for record in active_records):
            unmatched["attack_unmatched"].append(alert)
            continue
        sources = {
            source
            for low, high, source in contaminated
            if low <= alert.timestamp <= high
        }
        if sources:
            group = "residue" if alert.source_ip in sources else "other_source"
            unmatched[group].append(alert)
            continue
        scenario = alert.scenario or "unknown"
        fp_counts[scenario] += 1
        fp_alert_ids[scenario].append(alert.alert_id)

    exposure_seconds = (end - start).total_seconds() - _union_seconds(
        [
            (max(start, low), min(end, high))
            for low, high, _ in contaminated
            if low < end and high > start
        ]
    )
    window_seconds = (end - start).total_seconds()
    fp_by_scenario: dict[str, Any] = {}
    for scenario in sorted({"port_scan", "brute_force"} | set(fp_counts)):
        count = fp_counts.get(scenario, 0)
        if exposure_seconds >= 1.0:
            exposure_days = exposure_seconds / 86400.0
            per_day = count / exposure_days
            ci_low, ci_high = poisson_rate_interval(count, exposure_days)
        else:
            exposure_days = 0.0
            per_day = None
            ci_low = None
            ci_high = None
        fp_by_scenario[scenario] = {
            "count": count,
            "exposure_seconds": exposure_seconds,
            "exposure_days": exposure_days,
            "per_day": per_day,
            "ci_low": ci_low,
            "ci_high": ci_high,
            "alert_ids": fp_alert_ids.get(scenario, []),
        }

    # (e) Triage coverage and handling time for alerts in the window.
    triage_by_alert: dict[str, list[Mapping[str, Any]]] = defaultdict(list)
    for document in triage_documents:
        if not isinstance(document, Mapping):
            continue
        alert_id = _triage_alert_id(document)
        if alert_id is not None:
            triage_by_alert[alert_id].append(document)

    success_count = error_count = none_count = invalid_count = 0
    triage_delays: list[float] = []
    for alert in alerts:
        documents = triage_by_alert.get(alert.alert_id, [])
        if not documents:
            none_count += 1
            continue
        success_doc = next(
            (
                document
                for document in documents
                if _valid_success_triage(document)
            ),
            None,
        )
        error_doc = next(
            (
                document
                for document in documents
                if _get(document, "status") == "error"
            ),
            None,
        )
        chosen_doc: Mapping[str, Any] | None
        if success_doc is not None:
            success_count += 1
            chosen_doc = success_doc
        elif error_doc is not None:
            error_count += 1
            chosen_doc = error_doc
        else:
            invalid_count += 1
            chosen_doc = None
        if chosen_doc is not None and alert.created is not None:
            triage_ts = _triage_timestamp(chosen_doc)
            if triage_ts is not None:
                triage_delays.append(
                    (triage_ts - alert.created).total_seconds()
                )

    total_alerts = len(alerts)
    denominator = total_alerts or 1
    triage_summary = {
        "alerts": total_alerts,
        "success": success_count,
        "error": error_count,
        "none": none_count,
        "invalid": invalid_count,
        "success_fraction": success_count / denominator if total_alerts else 0.0,
        "error_fraction": error_count / denominator if total_alerts else 0.0,
        "none_fraction": none_count / denominator if total_alerts else 0.0,
        "invalid_fraction": invalid_count / denominator if total_alerts else 0.0,
        "delay_seconds": {
            "median": statistics.median(triage_delays)
            if triage_delays
            else None,
            "count": len(triage_delays),
        },
    }

    failed_by_variant = Counter(
        record.variant for _, record in failed_run_alerts
    )
    return {
        "window": {
            "start": start.isoformat().replace("+00:00", "Z"),
            "end": end.isoformat().replace("+00:00", "Z"),
            "seconds": window_seconds,
        },
        "runs": {
            "total": len(active_records),
            "successful": len(successful),
            "failed": len(failed),
        },
        "failed_runs": [
            {
                "run_id": record.run.run_id,
                "detector": record.detector,
                "variant": record.variant,
                "start_ts": record.run.start_ts.isoformat().replace(
                    "+00:00", "Z"
                ),
                "end_ts": record.run.end_ts.isoformat().replace("+00:00", "Z"),
                "exit_code": record.exit_code,
            }
            for record in failed
        ],
        "recall_by_variant": recall_by_variant,
        "variant_detectors": variant_detectors,
        "recall_by_detector": recall_by_detector,
        "delay_seconds": delay_summary,
        "suricata": suricata_summary,
        "fp": fp_by_scenario,
        **{
            group: {
                "count": len(members),
                "by_scenario": dict(
                    sorted(
                        Counter(a.scenario or "unknown" for a in members).items()
                    )
                ),
                "alert_ids": [a.alert_id for a in members],
            }
            for group, members in unmatched.items()
        },
        "failed_run_alerts": {
            "count": len(failed_run_alerts),
            "by_variant": dict(sorted(failed_by_variant.items())),
            "alert_ids": [alert.alert_id for alert, _ in failed_run_alerts],
        },
        "triage": triage_summary,
    }


def evaluate_files(
    attacks_path: Path,
    alerts_path: Path,
    rules_path: Path,
    triage_path: Path,
    *,
    start: datetime,
    end: datetime,
) -> dict[str, Any]:
    """Offline evaluation from the four JSONL files."""

    return evaluate_live(
        load_attacks(attacks_path),
        load_jsonl_sources(alerts_path),
        load_jsonl_sources(rules_path),
        load_jsonl_sources(triage_path),
        start=start,
        end=end,
    )


def build_es_config(url: str) -> ElkConfig:
    """Build an ``ElkConfig`` from ``--es-url`` and the lab env vars."""

    api_key = os.environ.get("NDR_ES_API_KEY") or None
    if api_key is not None:
        return ElkConfig(url=url, api_key=api_key)
    username = os.environ.get("NDR_ES_USER") or None
    password = os.environ.get("NDR_ES_PASSWORD") or None
    return ElkConfig(url=url, username=username, password=password)


def _format_number(value: float | None, digits: int = 3) -> str:
    if value is None:
        return "-"
    return f"{value:.{digits}f}"


def format_table(result: Mapping[str, Any]) -> str:
    """Render a compact text table for the terminal."""

    lines: list[str] = []
    lines.append(
        "Variant                    Det  Detected/Total  Recall  Wilson95"
    )
    detector_for_variant: dict[str, str] = result.get("variant_detectors", {})
    for variant, stats in result["recall_by_variant"].items():
        lines.append(
            f"{variant:<26} {detector_for_variant.get(variant, '?'):<4} "
            f"{stats['detected']:>2}/{stats['total']:<2}        "
            f"{stats['value']:.3f}  "
            f"[{stats['ci_low']:.3f}, {stats['ci_high']:.3f}]"
        )
    for name, stats in result["recall_by_detector"].items():
        lines.append(
            f"{name:<26} {'-':<4} {stats['detected']:>2}/{stats['total']:<2}"
            f"        {stats['value']:.3f}  "
            f"[{stats['ci_low']:.3f}, {stats['ci_high']:.3f}]"
        )
    delay = result["delay_seconds"]
    lines.append(
        f"Delay (event.created - start): median="
        f"{_format_number(delay['median'], 1)}s "
        f"max={_format_number(delay['max'], 1)}s n={delay['count']}"
    )
    suricata = result["suricata"]["counts"]
    lines.append(
        "Suricata sets: "
        f"ml_only={suricata['ml_only']} rule_only={suricata['rule_only']} "
        f"both={suricata['both']} neither={suricata['neither']}"
    )
    for scenario, stats in result["fp"].items():
        lines.append(
            f"FP {scenario:<11} count={stats['count']} "
            f"exposure={stats['exposure_seconds']:.0f}s "
            f"per_day={_format_number(stats['per_day'], 3)} "
            f"CI=[{_format_number(stats['ci_low'], 3)}, "
            f"{_format_number(stats['ci_high'], 3)}]"
        )
    lines.append(
        f"attack_unmatched={result['attack_unmatched']['count']} "
        f"residue={result['residue']['count']} "
        f"other_source={result['other_source']['count']} "
        f"failed_run_alerts={result['failed_run_alerts']['count']} "
        f"failed_runs={result['runs']['failed']}"
    )
    triage = result["triage"]
    lines.append(
        f"Triage alerts={triage['alerts']} "
        f"success={triage['success']} ({triage['success_fraction']:.3f}) "
        f"error={triage['error']} ({triage['error_fraction']:.3f}) "
        f"none={triage['none']} ({triage['none_fraction']:.3f}) "
        f"invalid={triage['invalid']} "
        f"delay_median="
        f"{_format_number(triage['delay_seconds']['median'], 1)}s"
    )
    return "\n".join(lines)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--attacks", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--start", required=True)
    parser.add_argument("--end", required=True)
    parser.add_argument("--es-url")
    parser.add_argument("--alerts-file", type=Path)
    parser.add_argument("--rules-file", type=Path)
    parser.add_argument("--triage-file", type=Path)
    args = parser.parse_args(argv)

    start = _parse_timestamp(args.start)
    end = _parse_timestamp(args.end)
    if start is None or end is None:
        parser.error("--start and --end must be ISO timestamps")
    if end <= start:
        parser.error("--end must be after --start")

    offline_files = [args.alerts_file, args.rules_file, args.triage_file]
    if args.es_url:
        if any(offline_files):
            parser.error("--es-url cannot be combined with offline JSONL files")
        try:
            config = build_es_config(args.es_url)
        except ValueError as exc:
            parser.error(str(exc))
        alert_docs = fetch_es_documents(config, ALERTS_INDEX)
        rule_docs = fetch_es_documents(config, SURICATA_INDEX)
        triage_docs = fetch_es_documents(config, TRIAGE_INDEX)
    else:
        if not all(offline_files):
            parser.error(
                "provide --es-url or all of --alerts-file, --rules-file, "
                "--triage-file"
            )
        alert_docs = load_jsonl_sources(args.alerts_file)
        rule_docs = load_jsonl_sources(args.rules_file)
        triage_docs = load_jsonl_sources(args.triage_file)

    result = evaluate_live(
        load_attacks(args.attacks),
        alert_docs,
        rule_docs,
        triage_docs,
        start=start,
        end=end,
    )
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(
        json.dumps(result, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    print(format_table(result))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

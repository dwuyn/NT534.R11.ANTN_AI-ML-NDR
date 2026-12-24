"""Idempotent Elasticsearch sink for streamed detections, alerts and health.

Writes use ``_bulk`` with deterministic document ids so a replay can never
duplicate a detection, an alert or a heartbeat.  Elasticsearch being down or
rejecting documents never raises out of the streaming loop: retryable failures
go to a JSONL spool that :meth:`ElasticSink.flush_spool` replays, permanent
rejections and unreadable spool files are quarantined under ``dead/``.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import socket
import time
from collections.abc import Mapping, Sequence
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ndr.contracts import AlertEvent, DetectionEvent
from ndr.elk import ElkConfig, post_json

logger = logging.getLogger(__name__)

DETECTIONS_INDEX = "ndr-ml-detections"
ALERTS_INDEX = "ndr-ml-alerts"
HEALTH_INDEX = "ndr-ml-health"
RAW_HISTORY_INDEX = "ndr-ml-raw"

_BULK_PATH = "_bulk?refresh=true"

#: First-ingest bookkeeping kept next to the workdir so a restart reuses the
#: original ``event.ingested`` and a Kibana ``timestamp_override`` lookback
#: does not treat a re-index as a new alert.
_ALERT_STATE_FILE = "alert-ingest.json"
_ALERT_STATE_TTL_SEC = 24 * 60 * 60.0
_ALERT_STATE_MAX = 10_000
_ALERT_LAST_SEEN_BUCKET_SEC = 60.0

# One bulk operation: the action line and the document body that follows it.
Entry = tuple[dict[str, dict[str, str]], dict[str, Any]]


def detection_doc_id(event: DetectionEvent, level: str | None = None) -> str:
    """Deterministic id for one detection level of one window and entity."""

    entity = event.entity
    key = (
        f"{event.rule.id}|{entity.type}|{entity.src_ip}|{entity.dst_ip}|"
        f"{entity.dst_port}|{event.window.start.isoformat()}|{level or ''}"
    )
    return hashlib.sha256(key.encode("utf-8")).hexdigest()[:32]


def _json_timestamp(value: datetime) -> str:
    """UTC ISO timestamp in the same form Pydantic's JSON mode emits."""

    return value.isoformat().replace("+00:00", "Z")


def alert_doc(
    alert: AlertEvent,
    *,
    ingested: str | None = None,
    created: str | None = None,
    ml_only: bool = False,
) -> dict[str, Any]:
    """Map a fused alert to the ECS-ish document ``ndr-response`` consumes.

    ``source.ip`` and ``destination.ip`` prefer ``AlertEvent.entities``.  A
    rule-only alert shapes its entity like the scenario's ML detector, so a
    scan/malware alert can lack a destination there; the rule seeds' original
    destinations are preserved under ``evidence.rule_dst_ips`` /
    ``rule_dst_ports`` and fill the ECS fields deterministically.
    ``ingested`` lets the sink reuse the first time this alert id was written;
    a fresh stamp on every re-index would make a Kibana rule keyed on
    ``event.ingested`` re-fire the same incident.  ``created`` is the first
    write of this alert id and never moves, so it dates the first notice an
    analyst could have seen.
    """

    entities = alert.entities
    evidence = alert.evidence
    ingested = ingested or _json_timestamp(datetime.now(timezone.utc))
    first_seen = alert.first_seen or alert.timestamp
    last_seen = alert.last_seen or alert.timestamp
    rules = evidence.get("rules") or []
    document: dict[str, Any] = {
        "@timestamp": _json_timestamp(alert.timestamp),
        "event": {
            "kind": "alert",
            "dataset": "ndr.alerts",
            "module": "ndr-ml" if ml_only else "ndr-risk",
            "category": ["network", "intrusion_detection"],
            # Ingestion time, not event time: a spool replay or a backlog
            # window inserted long after ``@timestamp`` must still be seen by
            # a Kibana rule that looks back from now.  The sink pins this to
            # the first write of the alert id.
            "ingested": ingested,
            "created": created or ingested,
        },
        "alert": {
            "id": alert.alert_id,
            "status": alert.status,
            "first_seen": _json_timestamp(first_seen),
            "last_seen": _json_timestamp(last_seen),
            "count": alert.count,
        },
        "rule": {"id": rules[0] if rules else ""},
        "ndr.risk": alert.risk,
        "ndr.level": alert.level,
        "ndr.alert_id": alert.alert_id,
        "ndr.evidence": dict(evidence),
        "mitre": {
            "tactic": list(alert.mitre.tactic),
            "technique": list(alert.mitre.technique),
        },
        "response": {
            "recommended": alert.response.recommended,
            "auto_action": alert.response.auto_action,
            "approval_required": alert.response.approval_required,
        },
    }
    if ml_only:
        # No score/response fields used by the old Kibana auto-response rule.
        del document["ndr.risk"], document["response"]
        document["ndr.confidence"] = alert.confidence
    if alert.scenario is not None:
        document["ndr.scenario"] = alert.scenario

    source_ip = entities.get("src_ip")
    if source_ip:
        document["source"] = {"ip": source_ip}
    rule_dst_ips = evidence.get("rule_dst_ips") or []
    destination_ip = entities.get("dst_ip") or (
        rule_dst_ips[0] if rule_dst_ips else None
    )
    if destination_ip:
        document["destination"] = {"ip": destination_ip}
    port = entities.get("dst_port")
    if port is None:
        rule_dst_ports = evidence.get("rule_dst_ports") or []
        port = rule_dst_ports[0] if rule_dst_ports else None
    if port is not None:
        try:
            document.setdefault("destination", {})["port"] = int(port)
        except (TypeError, ValueError):
            pass
    proto = entities.get("proto")
    if proto:
        document["network"] = {"transport": proto}
    return document


def _alert_fingerprint(alert: AlertEvent) -> str:
    """Content summary deciding whether an alert needs re-indexing.

    ``@timestamp``, risk, level and count stay fixed for a closed incident
    and ``last_seen`` only moves when a detection joins it; bucketing it to
    the Kibana rule interval keeps a repeated identical rewrite out of the
    bulk request (every such rewrite bumps ``_version`` and re-fires a
    ``timestamp_override`` rule).
    """

    last_seen = alert.last_seen or alert.timestamp
    bucket = int(last_seen.timestamp() // _ALERT_LAST_SEEN_BUCKET_SEC)
    return json.dumps([alert.risk, alert.level, alert.count, bucket])


#: Risk at which the shipped Kibana rule fires (``ndr.risk >= 60``).  A first
#: crossing must be visible to a rule that looks back on ingestion time.
_ALERT_RISK_THRESHOLD = 60.0
_ALERT_LEVEL_RANK = {
    "low": 0,
    "medium": 1,
    "high": 2,
    "critical": 3,
}


def _alert_escalates(record: Mapping[str, Any], alert: AlertEvent) -> bool:
    """True when a rewrite raises the signal or first crosses the rule line.

    Risk and level only move upward for one incident id (an ML seed joins a
    rule-only alert, corroboration bonuses add risk), so an increase is an
    escalation that must be published immediately; a count/last-seen rewrite
    at the same risk and level keeps the pinned ingestion time.
    """

    previous = record.get("risk")
    risk = float(alert.risk)
    if isinstance(previous, bool) or not isinstance(previous, (int, float)):
        # No baseline (first write or a state file from before this field):
        # re-stamp rather than risk hiding an escalation.
        return True
    if risk > float(previous):
        return True
    if float(previous) < _ALERT_RISK_THRESHOLD <= risk:
        return True
    previous_level = record.get("level")
    if not isinstance(previous_level, str):
        previous_level = None
    return _ALERT_LEVEL_RANK.get(alert.level, 0) > _ALERT_LEVEL_RANK.get(
        previous_level, 0
    )


def _document(model: DetectionEvent) -> dict[str, Any]:
    document = model.model_dump(mode="json")
    document["@timestamp"] = document["timestamp"]
    return document


def _retryable(outcome: Mapping[str, Any]) -> bool:
    """429 and 5xx are transient; any other 4xx is a permanent rejection."""

    status = outcome.get("status")
    return not isinstance(status, int) or status == 429 or status >= 500


def _fsync_directory(path: Path) -> None:
    descriptor = os.open(path, os.O_RDONLY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _count_documents(directory: Path) -> int:
    if not directory.is_dir():
        return 0
    return sum(
        1
        for path in directory.glob("*.jsonl")
        for line in path.read_bytes().splitlines()
        if line.strip()
    )


class ElasticSink:
    """Bulk-index detections and alerts, spooling anything Elasticsearch rejects."""

    def __init__(
        self,
        config: ElkConfig,
        spool_dir: Path,
        *,
        detections_index: str = DETECTIONS_INDEX,
        alerts_index: str = ALERTS_INDEX,
        health_index: str = HEALTH_INDEX,
        ml_only: bool = False,
        feature_versions: Mapping[str, str] | None = None,
    ) -> None:
        self.config = config
        self.spool_dir = Path(spool_dir)
        self.detections_index = detections_index
        self.alerts_index = alerts_index
        self.health_index = health_index
        self.ml_only = ml_only
        self.feature_versions = feature_versions or {}
        self._alert_state_path = (
            self.spool_dir.parent / _ALERT_STATE_FILE
        )
        self._alert_state: dict[str, dict[str, Any]] | None = None

    @property
    def spool_pending(self) -> int:
        """Documents waiting in the live spool for the next flush."""

        return _count_documents(self.spool_dir)

    @property
    def dead_letters(self) -> int:
        """Documents quarantined after a permanent rejection."""

        return _count_documents(self.spool_dir / "dead")

    def index_detections(
        self, events: Sequence[DetectionEvent], *, level: str | None = None
    ) -> int:
        entries: list[Entry] = []
        for event in events:
            document = _document(event)
            if level is not None:
                document["ndr.level"] = level
            feature_version = self.feature_versions.get(event.model.name)
            if feature_version is not None:
                document["ndr.feature_set_version"] = feature_version
            entries.append(
                (
                    self._action(
                        self.detections_index, detection_doc_id(event, level)
                    ),
                    document,
                )
            )
        return self._index(entries)

    def index_history(self, events: Sequence[Mapping[str, Any]]) -> bool:
        """Persist warm-up records; Redis retains their backlog on any failure."""
        entries: list[Entry] = []
        for event in events:
            record = json.dumps(event, sort_keys=True, separators=(",", ":"))
            document = {
                "@timestamp": _json_timestamp(
                    datetime.fromtimestamp(float(event["ts"]), tz=timezone.utc)
                ),
                "record": record,
            }
            entries.append((
                self._action(RAW_HISTORY_INDEX, hashlib.sha256(record.encode()).hexdigest()),
                document,
            ))
        accepted, _, permanent = self._post_bulk(entries)
        if permanent:
            logger.error("%s rejected %d raw records; leaving entries in Redis",
                         RAW_HISTORY_INDEX, len(permanent))
        return accepted == len(entries)

    def index_alerts(self, alerts: Sequence[AlertEvent]) -> int:
        """Write changed alerts, pinning ``event.ingested`` against rewrite churn.

        An alert the worker re-emits unchanged would otherwise be rewritten
        every batch; the new ``_version`` makes Kibana treat it as a new
        signal, so identical content is not indexed again at all.  A rewrite
        that keeps the same risk and level reuses the first ingestion time,
        while a rising risk/level (or a first crossing of the Kibana rule
        threshold) is re-stamped so the rule's ingestion-time lookback sees
        the escalation.
        """

        if not alerts:
            return 0
        state = self._alert_state_store()
        stamp = _json_timestamp(datetime.now(timezone.utc))
        updates: dict[str, dict[str, Any]] = {}
        entries: list[Entry] = []
        for alert in alerts:
            record = state.get(alert.alert_id)
            if not isinstance(record, dict) or not isinstance(
                record.get("ingested"), str
            ):
                record = {
                    "created": stamp,
                    "ingested": stamp,
                    "ingested_ts": time.time(),
                    "fingerprint": None,
                    "risk": None,
                    "level": None,
                }
            fingerprint = _alert_fingerprint(alert)
            if self.ml_only:
                fingerprint += json.dumps(alert.evidence, sort_keys=True)
            if record.get("fingerprint") == fingerprint:
                continue
            ingested = record["ingested"]
            created = record.get("created") or ingested
            ingested_ts = record.get("ingested_ts")
            if self.ml_only or _alert_escalates(record, alert):
                ingested = stamp
                ingested_ts = time.time()
            updates[alert.alert_id] = {
                "created": created,
                "ingested": ingested,
                "ingested_ts": ingested_ts,
                "fingerprint": fingerprint,
                "risk": float(alert.risk),
                "level": alert.level,
            }
            entries.append(
                (
                    self._action(self.alerts_index, alert.alert_id),
                    alert_doc(
                        alert,
                        ingested=ingested,
                        created=created,
                        ml_only=self.ml_only,
                    ),
                )
            )
        accepted = self._index(entries)
        if updates:
            state.update(updates)
            self._save_alert_state()
        return accepted

    def _alert_state_store(self) -> dict[str, dict[str, Any]]:
        if self._alert_state is not None:
            return self._alert_state
        state: dict[str, dict[str, Any]] = {}
        try:
            raw = json.loads(
                self._alert_state_path.read_text(encoding="utf-8")
            )
        except (OSError, ValueError):
            raw = {}
        if isinstance(raw, dict):
            for key, value in raw.items():
                if isinstance(key, str) and isinstance(value, dict):
                    state[key] = value
        self._alert_state = state
        return state

    def _save_alert_state(self) -> None:
        state = self._alert_state or {}
        cutoff = time.time() - _ALERT_STATE_TTL_SEC
        kept = {
            key: value
            for key, value in state.items()
            if isinstance(value.get("ingested_ts"), (int, float))
            and value["ingested_ts"] >= cutoff
        }
        if len(kept) > _ALERT_STATE_MAX:
            newest = sorted(
                kept.items(),
                key=lambda item: item[1]["ingested_ts"],
                reverse=True,
            )[:_ALERT_STATE_MAX]
            kept = dict(newest)
        self._alert_state = kept
        temporary = self._alert_state_path.with_name(
            f".{self._alert_state_path.name}.tmp"
        )
        try:
            self._alert_state_path.parent.mkdir(parents=True, exist_ok=True)
            temporary.write_text(
                json.dumps(kept, sort_keys=True), encoding="utf-8"
            )
            temporary.replace(self._alert_state_path)
        except OSError as exc:
            # Losing the bookkeeping only costs a re-stamped ingestion time.
            logger.warning("could not persist alert ingest state: %s", exc)

    def heartbeat(self, payload: Mapping[str, Any]) -> None:
        """Write one health document, keyed by host and minute."""

        ts = payload.get("ts")
        if isinstance(ts, bool) or not isinstance(ts, (int, float)):
            ts = time.time()
        doc_id = f"{socket.gethostname()}|{int(ts // 60)}"
        self._index([(self._action(self.health_index, doc_id), dict(payload))])

    def flush_spool(self) -> int:
        """Replay spooled documents oldest-first.

        Permanently rejected documents and unreadable files are moved to
        ``dead/`` and replay continues; the first retryable failure keeps the
        remaining files in place for the next attempt.
        """

        if not self.spool_dir.is_dir():
            return 0
        accepted_total = 0
        for path in sorted(self.spool_dir.glob("*.jsonl")):
            try:
                entries = self._read_spool(path)
            except (ValueError, KeyError, TypeError):
                self._move_to_dead(path)
                continue
            if not entries:
                path.unlink(missing_ok=True)
                continue
            if self.ml_only:
                stamp = _json_timestamp(datetime.now(timezone.utc))
                for action, document in entries:
                    if action["index"]["_index"] == self.alerts_index:
                        document["event"]["ingested"] = stamp
            accepted, retryable, permanent = self._post_bulk(entries)
            accepted_total += accepted
            if permanent:
                self._dead_letter(permanent, path.name)
            if retryable:
                # Keep retryable entries, in order, for the next flush;
                # deleting now would lose them.
                if len(retryable) != len(entries):
                    self._write_spool(path, retryable)
                break
            path.unlink(missing_ok=True)
        return accepted_total

    def _index(self, entries: Sequence[Entry]) -> int:
        if not entries:
            return 0
        if self.ml_only and next(self.spool_dir.glob("*.jsonl"), None) is not None:
            # Preserve evidence revisions and send older writes before newer ones.
            self._spool(entries)
            return 0
        accepted, retryable, permanent = self._post_bulk(entries)
        if permanent:
            self._dead_letter(permanent, self._new_name())
        if retryable:
            self._spool(retryable)
        return accepted

    def _post_bulk(
        self, entries: Sequence[Entry]
    ) -> tuple[int, list[Entry], list[Entry]]:
        """Send one bulk request.

        Returns the accepted count plus entries to retry later and entries
        rejected permanently (quarantine material).
        """

        try:
            body = post_json(self.config, _BULK_PATH, _encode_bulk(entries))
            response = json.loads(body)
        except (RuntimeError, ValueError):
            return 0, list(entries), []

        if not isinstance(response, dict):
            return 0, list(entries), []
        items = response.get("items")
        if not isinstance(items, list):
            if response.get("errors"):
                return 0, list(entries), []
            return len(entries), [], []

        accepted = 0
        retryable: list[Entry] = []
        permanent: list[Entry] = []
        for entry, item in zip(entries, items):
            outcome = next(iter(item.values()), {}) if isinstance(item, dict) else {}
            if not isinstance(outcome, dict):
                retryable.append(entry)
            elif outcome.get("error") is None:
                accepted += 1
            elif _retryable(outcome):
                retryable.append(entry)
            else:
                permanent.append(entry)
        retryable.extend(entries[len(items) :])
        return accepted, retryable, permanent

    @staticmethod
    def _action(index: str, doc_id: str) -> dict[str, dict[str, str]]:
        return {"index": {"_index": index, "_id": doc_id}}

    @staticmethod
    def _new_name() -> str:
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
        return f"{stamp}-{os.getpid()}.jsonl"

    @staticmethod
    def _unique_path(directory: Path, name: str) -> Path:
        path = directory / name
        counter = 1
        while path.exists():
            path = directory / f"{Path(name).stem}-{counter}{Path(name).suffix}"
            counter += 1
        return path

    def _spool(self, entries: Sequence[Entry]) -> Path:
        self.spool_dir.mkdir(parents=True, exist_ok=True)
        path = self._unique_path(self.spool_dir, self._new_name())
        self._write_spool(path, entries)
        return path

    def _dead_letter(self, entries: Sequence[Entry], name: str) -> Path:
        dead_dir = self.spool_dir / "dead"
        dead_dir.mkdir(parents=True, exist_ok=True)
        path = self._unique_path(dead_dir, name)
        self._write_spool(path, entries)
        return path

    def _move_to_dead(self, path: Path) -> Path:
        dead_dir = self.spool_dir / "dead"
        dead_dir.mkdir(parents=True, exist_ok=True)
        target = self._unique_path(dead_dir, path.name)
        path.replace(target)
        _fsync_directory(dead_dir)
        _fsync_directory(path.parent)
        return target

    def _write_spool(self, path: Path, entries: Sequence[Entry]) -> None:
        temporary = path.with_name(f".{path.name}.tmp")
        with temporary.open("w", encoding="utf-8") as handle:
            for action, document in entries:
                record = {"index": action["index"], "doc": document}
                handle.write(json.dumps(record) + "\n")
            handle.flush()
            os.fsync(handle.fileno())
        temporary.replace(path)
        _fsync_directory(path.parent)

    @staticmethod
    def _read_spool(path: Path) -> list[Entry]:
        entries: list[Entry] = []
        for line in path.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            record = json.loads(line)
            entries.append(({"index": record["index"]}, record["doc"]))
        return entries


def _encode_bulk(entries: Sequence[Entry]) -> bytes:
    lines: list[str] = []
    for action, document in entries:
        lines.append(json.dumps(action))
        lines.append(json.dumps(document))
    return ("\n".join(lines) + "\n").encode("utf-8")

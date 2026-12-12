"""Idempotent Elasticsearch sink for streamed detections, alerts and health.

Writes use ``_bulk`` with deterministic document ids so a replay can never
duplicate a detection, an alert or a heartbeat.  Elasticsearch being down or
rejecting documents never raises out of the streaming loop: the unsent
documents go to a JSONL spool that :meth:`ElasticSink.flush_spool` replays.
"""

from __future__ import annotations

import hashlib
import json
import os
import socket
import time
from collections.abc import Mapping, Sequence
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ndr.contracts import AlertEvent, DetectionEvent
from ndr.elk import ElkConfig, post_json

DETECTIONS_INDEX = "ndr-ml-detections"
ALERTS_INDEX = "ndr-ml-alerts"
HEALTH_INDEX = "ndr-ml-health"

_BULK_PATH = "_bulk?refresh=true"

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


def _document(model: DetectionEvent | AlertEvent) -> dict[str, Any]:
    document = model.model_dump(mode="json")
    document["@timestamp"] = document["timestamp"]
    return document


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
    ) -> None:
        self.config = config
        self.spool_dir = Path(spool_dir)
        self.detections_index = detections_index
        self.alerts_index = alerts_index
        self.health_index = health_index

    def index_detections(
        self, events: Sequence[DetectionEvent], *, level: str | None = None
    ) -> int:
        entries: list[Entry] = [
            (
                self._action(
                    self.detections_index, detection_doc_id(event, level)
                ),
                _document(event),
            )
            for event in events
        ]
        return self._index(entries)

    def index_alerts(self, alerts: Sequence[AlertEvent]) -> int:
        entries: list[Entry] = [
            (self._action(self.alerts_index, alert.alert_id), _document(alert))
            for alert in alerts
        ]
        return self._index(entries)

    def heartbeat(self, payload: Mapping[str, Any]) -> None:
        """Write one health document, keyed by host and minute."""

        ts = payload.get("ts")
        if isinstance(ts, bool) or not isinstance(ts, (int, float)):
            ts = time.time()
        doc_id = f"{socket.gethostname()}|{int(ts // 60)}"
        _, failed = self._post_bulk(
            [(self._action(self.health_index, doc_id), dict(payload))]
        )
        if failed:
            self._spool(failed)

    def flush_spool(self) -> int:
        """Replay spooled documents oldest-first; stop at the first failure."""

        if not self.spool_dir.is_dir():
            return 0
        accepted_total = 0
        for path in sorted(self.spool_dir.glob("*.jsonl")):
            entries = self._read_spool(path)
            if not entries:
                path.unlink(missing_ok=True)
                continue
            accepted, failed = self._post_bulk(entries)
            accepted_total += accepted
            if failed:
                # Keep whatever the server did not take, in order, for the
                # next flush; deleting now would lose the rejected documents.
                if len(failed) != len(entries):
                    self._write_spool(path, failed)
                break
            path.unlink(missing_ok=True)
        return accepted_total

    def _index(self, entries: Sequence[Entry]) -> int:
        if not entries:
            return 0
        accepted, failed = self._post_bulk(entries)
        if failed:
            self._spool(failed)
        return accepted

    def _post_bulk(self, entries: Sequence[Entry]) -> tuple[int, list[Entry]]:
        """Send one bulk request and return accepted count plus retry entries."""

        try:
            body = post_json(self.config, _BULK_PATH, _encode_bulk(entries))
            response = json.loads(body)
        except (RuntimeError, ValueError):
            return 0, list(entries)

        items = response.get("items")
        if not isinstance(items, list):
            if response.get("errors"):
                return 0, list(entries)
            return len(entries), []

        accepted = 0
        failed: list[Entry] = []
        for entry, item in zip(entries, items):
            outcome = next(iter(item.values()), {}) if isinstance(item, dict) else {}
            if outcome.get("error") is not None:
                failed.append(entry)
            else:
                accepted += 1
        failed.extend(entries[len(items) :])
        return accepted, failed

    @staticmethod
    def _action(index: str, doc_id: str) -> dict[str, dict[str, str]]:
        return {"index": {"_index": index, "_id": doc_id}}

    def _spool(self, entries: Sequence[Entry]) -> Path:
        self.spool_dir.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
        path = self.spool_dir / f"{stamp}-{os.getpid()}.jsonl"
        suffix = 1
        while path.exists():
            path = self.spool_dir / f"{stamp}-{os.getpid()}-{suffix}.jsonl"
            suffix += 1
        self._write_spool(path, entries)
        return path

    def _write_spool(self, path: Path, entries: Sequence[Entry]) -> None:
        temporary = path.with_name(f".{path.name}.tmp")
        with temporary.open("w", encoding="utf-8") as handle:
            for action, document in entries:
                record = {"index": action["index"], "doc": document}
                handle.write(json.dumps(record) + "\n")
        temporary.replace(path)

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

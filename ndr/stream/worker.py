"""Streaming worker: Redis ingest, micro-batches, scoring and Elasticsearch.

The worker is the online half of the same pipeline :func:`ndr.runtime.run_infer`
runs offline.  It moves raw log records from ``ndr:raw`` to
``ndr:processing``, groups them into event-time micro-batches, keeps a 6 h
rolling state, and scores every closed detection window through the shared
:func:`ndr.runtime.score_snapshots` seam — so a recorded run and the live
stream produce the same detections for the same log records.

Only this module talks to Redis; the scoring, batching and sink layers stay
importable and testable without a server.
"""

from __future__ import annotations

import hashlib
import json
import logging
import math
import os
import socket
import threading
import time
import tomllib
from collections import deque
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from ndr.contracts import (
    AlertEvent,
    DetectionEvent,
    GroundTruthRun,
    ModelMetadata,
)
from ndr.elk import ElkConfig, delete_json, post_json
from ndr.features.beacon import (
    BEACON_FEATURE_SET_VERSION,
    BEACON_LEVELS,
    BEACON_LEVEL_HOP_SECONDS,
)
from ndr.features.brute import (
    BRUTE_FEATURE_SET_VERSION,
    BRUTE_WINDOW_HOP_SECONDS,
)
from ndr.features.conn import FEATURE_SET_VERSION
from ndr.features.dns import DNS_FEATURE_SET_VERSION
from ndr.features.lateral import (
    LATERAL_FEATURE_SET_VERSION,
    LATERAL_HOP_SECONDS,
)
from ndr.features.layer0 import parse_alert, parse_notice
from ndr.features.malware import MALWARE_FEATURE_SET_VERSION
from ndr.features.scan import (
    SCAN_FEATURE_SET_VERSION,
    SCAN_WINDOW_HOP_SECONDS,
)
from ndr.features.windows import DNS_WINDOW_HOP_SECONDS, WINDOW_HOP_SECONDS
from ndr.risk.engine import RISK_WINDOW_SECONDS, build_alerts, rule_seed
from ndr.runtime import (
    DETECTOR_FILES,
    DETECTOR_KEYS,
    DETECTOR_MODELS,
    MODEL_KEYS,
    model_dirs_from_root,
    score_snapshots,
)
from ndr.stream.ml_alerts import ALERT_BUCKET_SECONDS, build_ml_alerts
from ndr.stream.sink import (
    ALERTS_INDEX,
    DETECTIONS_INDEX,
    HEALTH_INDEX,
    RAW_HISTORY_INDEX,
    ElasticSink,
)
from ndr.stream.window import RollingState, batch_events, rebuild_from_events
from ndr.zeek import (
    parse_conn_obj,
    parse_dce_rpc_obj,
    parse_dns_obj,
    parse_files_obj,
    parse_ftp_obj,
    parse_http_obj,
    parse_intel_obj,
    parse_smb_files_obj,
    parse_smb_mapping_obj,
    parse_ssh_obj,
    parse_ssl_obj,
)

logger = logging.getLogger(__name__)

#: Feature-set version each detector's metadata must match before scoring.
DETECTOR_FEATURE_VERSIONS: dict[str, str] = {
    "anomaly": FEATURE_SET_VERSION,
    "scan": SCAN_FEATURE_SET_VERSION,
    "brute": BRUTE_FEATURE_SET_VERSION,
    "malware": MALWARE_FEATURE_SET_VERSION,
    "beacon": BEACON_FEATURE_SET_VERSION,
    "lateral": LATERAL_FEATURE_SET_VERSION,
    "dns": DNS_FEATURE_SET_VERSION,
}

#: Window hop, or ``None`` for a detector whose windows end at arbitrary
#: seconds (D4's one-second download windows), so it is scored every batch.
DETECTOR_WINDOW_HOP: dict[str, int | None] = {
    "D1": WINDOW_HOP_SECONDS,
    "D2": SCAN_WINDOW_HOP_SECONDS,
    "D3": BRUTE_WINDOW_HOP_SECONDS,
    "D4": None,
    "D5": BEACON_LEVEL_HOP_SECONDS,
    "D6": LATERAL_HOP_SECONDS,
    "D7": DNS_WINDOW_HOP_SECONDS,
}

#: Key carrying the raw log family across batching/state and scratch files.
LOG_TYPE_KEY = "_ndr_log_type"

#: Log families a run directory holds; the batch scorers decide what they
#: read.  ``other`` is a parking file for records no detector consumes.
LOG_FILES: tuple[str, ...] = (
    "conn",
    "dns",
    "http",
    "ssh",
    "ftp",
    "files",
    "ssl",
    "smb_mapping",
    "smb_files",
    "dce_rpc",
    "notice",
    "eve",
    "intel",
    "other",
)

_ML_FAMILIES = frozenset(LOG_FILES) - {"files", "notice", "eve", "intel", "other"}

_ALERT_RETENTION_SEC = 2 * RISK_WINDOW_SECONDS
_HEARTBEAT_SEC = 60.0
_BLOCK_TIMEOUT_SEC = 1.0
_SCORING_BACKOFF_SEC = 2.0
_REBUILD_PAGE_SIZE = 10_000
_REPLAY_RETRY_SEC = 5.0
_BEACON_LEVEL_BY_WINDOW = {
    window_sec: level for level, window_sec in BEACON_LEVELS.items()
}

_INGEST_BATCH = "batch"
_INGEST_FEATURE = "feature"
_INGEST_LATE = "late"
_INGEST_SKIPPED = "skipped"


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class StreamConfig:
    """Everything the worker needs; loaded from TOML plus environment."""

    redis_url: str
    raw_list: str
    processing_list: str
    es: ElkConfig
    model_root: Path
    batch_sec: int
    lateness_sec: int
    horizon_sec: int
    workdir: Path
    detections_index: str = DETECTIONS_INDEX
    alerts_index: str = ALERTS_INDEX
    health_index: str = HEALTH_INDEX
    ml_only: bool = True

    @classmethod
    def load(cls, path: Path) -> StreamConfig:
        """Read a TOML config and apply the deployment environment overrides."""

        path = Path(path)
        data = tomllib.loads(path.read_text(encoding="utf-8"))
        es_table = data.get("es") or {}
        if not isinstance(es_table, dict):
            raise ValueError(f"{path}: [es] must be a table")

        url = os.environ.get("NDR_ES_URL") or es_table.get("url")
        if not url:
            raise ValueError("NDR_ES_URL or [es].url is required")
        env_api_key = os.environ.get("NDR_ES_API_KEY")
        api_key = env_api_key or es_table.get("api_key")
        ca_cert = es_table.get("ca_cert")
        # An API key from the environment replaces the TOML basic-auth pair;
        # ElkConfig refuses both at once.
        username = None if env_api_key else es_table.get("username")
        password = None if env_api_key else es_table.get("password")
        es = ElkConfig(
            url=str(url),
            index=str(es_table.get("index") or "ndr-alerts"),
            api_key=str(api_key) if api_key else None,
            username=username,
            password=password,
            ca_cert=Path(ca_cert) if ca_cert else None,
            timeout=float(es_table.get("timeout", 30.0)),
        )

        def value(env: str, key: str, default: Any = None) -> Any:
            raw = os.environ.get(env)
            return raw if raw is not None else data.get(key, default)

        redis_url = value("NDR_REDIS_URL", "redis_url", "redis://localhost:6379/0")
        model_root = value("NDR_MODEL_ROOT", "model_root")
        if model_root is None:
            raise ValueError("NDR_MODEL_ROOT or model_root is required")
        workdir = value("NDR_WORKDIR", "workdir", "/var/lib/ndr-stream")

        return cls(
            redis_url=str(redis_url),
            raw_list=str(value("NDR_RAW_LIST", "raw_list", "ndr:raw")),
            processing_list=str(
                value("NDR_PROCESSING_LIST", "processing_list", "ndr:processing")
            ),
            es=es,
            model_root=Path(str(model_root)),
            batch_sec=int(value("NDR_BATCH_SEC", "batch_sec", 60)),
            lateness_sec=int(value("NDR_LATENESS_SEC", "lateness_sec", 120)),
            horizon_sec=int(value("NDR_HORIZON_SEC", "horizon_sec", 21600)),
            workdir=Path(str(workdir)),
            detections_index=str(
                value(
                    "NDR_ES_INDEX_DETECTIONS",
                    "detections_index",
                    DETECTIONS_INDEX,
                )
            ),
            alerts_index=str(
                value("NDR_ES_INDEX_ALERTS", "alerts_index", ALERTS_INDEX)
            ),
            health_index=str(
                value("NDR_ES_INDEX_HEALTH", "health_index", HEALTH_INDEX)
            ),
        )


# ---------------------------------------------------------------------------
# Model guards
# ---------------------------------------------------------------------------


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _verify_checksums(model_root: Path) -> set[str]:
    """Check every listed digest; return the listed relative paths."""

    checksums = model_root / "SHA256SUMS"
    if not checksums.is_file():
        raise FileNotFoundError(checksums)
    listed: set[str] = set()
    for lineno, line in enumerate(
        checksums.read_text(encoding="utf-8").splitlines(), start=1
    ):
        if not line.strip():
            continue
        parts = line.split(None, 1)
        if len(parts) != 2:
            raise ValueError(f"{checksums}:{lineno}: malformed checksum line")
        expected, name = parts[0].strip().lower(), parts[1].strip()
        if name.startswith("*"):
            name = name[1:]
        path = model_root / name
        if not path.is_file():
            raise ValueError(f"SHA256SUMS lists missing file {name}")
        actual = _sha256(path)
        if actual != expected:
            raise ValueError(
                f"{name}: SHA256 mismatch ({actual} != {expected})"
            )
        listed.add(Path(name).as_posix())
    return listed


def _calibration_source(metadata: ModelMetadata) -> str | None:
    top = getattr(metadata, "calibration_source", None)
    if top:
        return str(top)
    source = metadata.training.get("calibration_source")
    return str(source) if source is not None else None


def load_models(model_root: Path, *, ml_only: bool = False) -> dict[str, Path]:
    """Validate a deployment model root and return its detector directories.

    The verification order is fixed by the deployment contract: the root must
    exist, ``SHA256SUMS`` must verify every listed artifact and list every
    file a detector loads, each detector's ``metadata.json`` must parse, its
    ``feature_set_version`` must equal the code constant that will score it,
    and it must record ``calibration_source == "target"``.  A public or lab
    calibration is a deployment error, never a silent fallback.
    """

    model_root = Path(model_root)
    if not model_root.is_dir():
        raise FileNotFoundError(f"{model_root}: model directory not found")
    listed = _verify_checksums(model_root)
    dirs = model_dirs_from_root(model_root)
    for key in MODEL_KEYS:
        directory = dirs.get(key)
        if directory is None:
            continue
        for path in sorted(directory.rglob("*")):
            if not path.is_file():
                continue
            relative = path.relative_to(model_root).as_posix()
            if relative not in listed:
                raise ValueError(
                    f"{key}: {relative} is not listed in SHA256SUMS"
                )
        metadata_path = directory / "metadata.json"
        try:
            metadata = ModelMetadata.model_validate_json(
                metadata_path.read_text(encoding="utf-8")
            )
        except Exception as exc:
            raise ValueError(f"{key}: cannot read metadata.json: {exc}") from exc
        if ml_only:
            from ndr.two_component import detector_from_metadata, validate_ml_only

            try:
                validate_ml_only(directory, metadata)
            except ValueError as exc:
                raise ValueError(f"{key}: ML-only bundle rejected: {exc}") from exc
            if DETECTOR_MODELS.get(detector_from_metadata(metadata)) != key:
                raise ValueError(f"{key}: ML-only detector does not match directory")
        elif metadata.feature_set_version != DETECTOR_FEATURE_VERSIONS[key]:
            raise ValueError(
                f"{key}: feature_set_version {metadata.feature_set_version} "
                f"!= {DETECTOR_FEATURE_VERSIONS[key]}"
            )
        source = _calibration_source(metadata)
        if source != "target":
            raise ValueError(
                f"{key}: calibration_source {source!r} != 'target'"
            )
        if ml_only and metadata.stage != "production":
            raise ValueError(f"{key}: ML-only candidate has not been promoted")
    return dirs


# ---------------------------------------------------------------------------
# Raw-event normalisation and log-family inference
# ---------------------------------------------------------------------------

_LOG_NAME_ALIASES = {
    "conn": "conn",
    "dns": "dns",
    "http": "http",
    "ssh": "ssh",
    "ftp": "ftp",
    "files": "files",
    "file": "files",
    "ssl": "ssl",
    "smb_mapping": "smb_mapping",
    "smb_files": "smb_files",
    "dce_rpc": "dce_rpc",
    "notice": "notice",
    "eve": "eve",
    "intel": "intel",
}


def _basename_log(path: Any) -> str | None:
    if not isinstance(path, str) or not path:
        return None
    name = Path(path).name
    for suffix in (".jsonl", ".json", ".log"):
        if name.endswith(suffix):
            name = name[: -len(suffix)]
            break
    return _LOG_NAME_ALIASES.get(name.lower())


def _structural_log_type(event: Mapping[str, Any]) -> str | None:
    if "event_type" in event:
        return "eve"
    if "indicator" in event and "indicator_type" in event:
        return "intel"
    if "note" in event:
        return "notice"
    if "action" in event and "name" in event and "size" in event:
        return "smb_files"
    if "fuid" in event:
        return "files"
    if "ja3" in event or "ja4" in event or "server_name" in event:
        return "ssl"
    if "endpoint" in event or "named_pipe" in event:
        return "dce_rpc"
    if "query" in event:
        return "dns"
    if "method" in event or "uri" in event or "user_agent" in event:
        return "http"
    if "auth_attempts" in event or "auth_success" in event:
        return "ssh"
    if "command" in event and "reply_code" in event:
        return "ftp"
    if "path" in event and "service" in event:
        return "smb_mapping"
    if "proto" in event and ("id" in event or "id.orig_h" in event):
        return "conn"
    return None


def log_type_of(event: Mapping[str, Any]) -> str:
    """Best-effort log family of a raw record, ``other`` when unknown."""

    explicit = event.get(LOG_TYPE_KEY) or event.get("log_type")
    if isinstance(explicit, str):
        name = _LOG_NAME_ALIASES.get(explicit.lower())
        if name is not None:
            return name
    log = event.get("log")
    if isinstance(log, dict):
        file_info = log.get("file")
        if isinstance(file_info, dict):
            name = _basename_log(file_info.get("path"))
            if name is not None:
                return name
        name = _basename_log(log.get("file_path"))
        if name is not None:
            return name
    dataset = event.get("event")
    if isinstance(dataset, dict):
        value = dataset.get("dataset")
        if isinstance(value, str) and "." in value:
            name = _LOG_NAME_ALIASES.get(value.rsplit(".", 1)[1].lower())
            if name is not None:
                return name
    return _structural_log_type(event) or "other"


def _iso_ts(value: Any) -> float | None:
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.timestamp()


def normalize_event(
    payload: Mapping[str, Any], *, log_type: str | None = None
) -> dict[str, Any]:
    """Return ``payload`` with a numeric ``ts`` and a log-family tag.

    Zeek records carry ``ts``; Suricata eve records carry an ISO
    ``timestamp`` that the offline preparation rewrites to ``ts``.  Filebeat
    may only leave ``@timestamp`` on a rebuilt document, so it is the last
    resort.  A record without a usable timestamp raises instead of being
    silently dropped.
    """

    if not isinstance(payload, dict):
        raise ValueError(f"expected a JSON object, got {type(payload).__name__}")
    event = payload
    ts = event.get("ts")
    if (
        isinstance(ts, bool)
        or not isinstance(ts, (int, float))
        or not math.isfinite(float(ts))
    ):
        parsed = _iso_ts(event.get("timestamp"))
        if parsed is None:
            parsed = _iso_ts(event.get("@timestamp"))
        if parsed is None:
            raise ValueError(f"missing or invalid ts: {ts!r}")
        event["ts"] = parsed
    if log_type is not None:
        family = _LOG_NAME_ALIASES.get(log_type.lower())
        if family is None:
            raise ValueError(f"unknown log type {log_type!r}")
        event[LOG_TYPE_KEY] = family
    else:
        tag = event.get(LOG_TYPE_KEY)
        if not isinstance(tag, str) or tag not in _LOG_NAME_ALIASES:
            event[LOG_TYPE_KEY] = log_type_of(event)
    return event


def _rule_seed_from_event(
    event: Mapping[str, Any],
) -> DetectionEvent | None:
    """Build the D8 rule seed for one normalised notice/eve record.

    Reuses the public layer-0 parsers so a live notice/alert and the offline
    ``Layer0Index`` agree on timestamps and source hosts.  The rule scenario
    is derived by :func:`ndr.risk.engine.rule_seed` from the notice name or
    Suricata category, so this path and the batch evaluator cannot drift.
    Records that are not alerts (or lack a source) yield ``None``.
    """

    family = log_type_of(event)
    if family == "notice":
        notice = parse_notice(event)
        if notice is None:
            return None
        destination = event.get("dst") or event.get("id.resp_h")
        return rule_seed(
            notice.ts,
            notice.src,
            str(destination) if destination else "",
            name=notice.note,
            scenario="",
        )
    if family == "eve":
        alert = parse_alert(event)
        if alert is None:
            return None
        return rule_seed(
            alert.ts,
            alert.src,
            alert.dst,
            name=alert.category or str(alert.signature_id),
            scenario="",
            signature_id=alert.signature_id or None,
        )
    return None


def _conn_duration(event: Mapping[str, Any]) -> float | None:
    """Positive connection duration for a ``conn`` record, else ``None``.

    Zeek writes a conn record when the connection closes but keeps ``ts`` at
    the start, so a long connection arrives far behind the event-time
    watermark; its duration extends how late it may legitimately be.
    """

    if log_type_of(event) != "conn":
        return None
    value = event.get("duration")
    if (
        isinstance(value, bool)
        or not isinstance(value, (int, float))
        or not math.isfinite(float(value))
    ):
        return None
    duration = float(value)
    return duration if duration > 0.0 else None


# ---------------------------------------------------------------------------
# Scratch run directory
# ---------------------------------------------------------------------------


class _RunWriter:
    """Append replayed records to a scratch prepared run directory.

    The batch scorers consume a directory, not an in-memory sequence, so the
    worker keeps one append-only scratch run and periodically compacts it to
    the rolling state.  The directory is truncated at startup: a restarted
    process rebuilds the horizon from Elasticsearch and must never append it
    on top of the previous process's scratch.
    """

    def __init__(self, base: Path) -> None:
        self.runs_dir = Path(base) / "runs"
        self.run_dir = self.runs_dir / "stream"
        self.detections_dir = Path(base) / "detections"
        self.run_dir.mkdir(parents=True, exist_ok=True)
        self.detections_dir.mkdir(parents=True, exist_ok=True)
        self._handles: dict[str, Any] = {}
        for name in LOG_FILES:
            (self.run_dir / f"{name}.jsonl").write_text("", encoding="utf-8")
        (self.run_dir / "run.json").write_text(
            GroundTruthRun(
                run_id="stream",
                scenario="live",
                kind="benign",
                variant="stream",
                start_ts=datetime(1970, 1, 1, tzinfo=UTC),
                end_ts=datetime(1970, 1, 1, 0, 1, tzinfo=UTC),
                tool="stream",
                notes="live stream scratch run",
            ).model_dump_json(indent=2),
            encoding="utf-8",
        )
        self.written = 0

    def append(self, event: Mapping[str, Any]) -> None:
        name = log_type_of(event)
        handle = self._handles.get(name)
        if handle is None:
            handle = (self.run_dir / f"{name}.jsonl").open(
                "a", encoding="utf-8"
            )
            self._handles[name] = handle
        handle.write(json.dumps(event) + "\n")
        self.written += 1

    def flush(self) -> None:
        for handle in self._handles.values():
            handle.flush()

    def rewrite(self, events: Iterable[Mapping[str, Any]]) -> None:
        self.close_handles()
        groups: dict[str, list[Mapping[str, Any]]] = {
            name: [] for name in LOG_FILES
        }
        for event in events:
            groups[log_type_of(event)].append(event)
        for name, items in groups.items():
            with (self.run_dir / f"{name}.jsonl").open(
                "w", encoding="utf-8"
            ) as handle:
                for item in items:
                    handle.write(json.dumps(item) + "\n")
        self.written = sum(len(items) for items in groups.values())

    def close_handles(self) -> None:
        for handle in self._handles.values():
            handle.flush()
            handle.close()
        self._handles.clear()


# ---------------------------------------------------------------------------
# Batched processor
# ---------------------------------------------------------------------------


class _StreamProcessor:
    """Event-time batching plus window scoring, independent of Redis/ES."""

    def __init__(
        self, config: StreamConfig, model_dirs: Mapping[str, Path]
    ) -> None:
        self.config = config
        self.model_dirs = dict(model_dirs)
        self.state = RollingState(
            horizon_sec=config.horizon_sec,
            lateness_sec=config.lateness_sec,
        )
        self.writer = _RunWriter(Path(config.workdir) / "scoring")
        self.pending: tuple[dict[str, Any], ...] = ()
        self.last_emitted_end: float | None = None
        self.max_ts_seen: float | None = None
        self.scored_through: float | None = None
        self.rebuilt_max_ts: float | None = None
        self.rebuilt_uids: set[str] = set()
        self.events = 0
        self.batches = 0
        self.detections = 0
        self.scoring_errors = 0
        self.skipped_rebuilt = 0
        self.skipped_unconsumed = 0
        self._batch_dropped_late = 0
        self._pending_ends: deque[float] = deque()
        self._detector_scored: dict[str, float | None] = {
            detector: None for detector in DETECTOR_KEYS
        }
        self.model_metadata = _model_metadata(self.model_dirs)

    # -- counters -------------------------------------------------------

    @property
    def dropped_late(self) -> int:
        """Events rejected as late, counted once across state and batching."""

        return self.state.dropped_late + self._batch_dropped_late

    @property
    def has_pending_scores(self) -> bool:
        return bool(self._pending_ends)

    # -- ingest ---------------------------------------------------------

    def seed(self, events: Iterable[Mapping[str, Any]], *, now: float) -> None:
        """Rebuild the rolling state and scratch files from recovered logs.

        The recovered horizon is only feature history: the last aligned batch
        boundary at or below its newest event becomes the emission watermark,
        so a restart emits only windows that close *after* it and never
        rewrites pre-restart detection documents with truncated-history
        scores.
        """

        self.state = rebuild_from_events(
            (event for event in events if self._accepts_family(event)),
            now=now,
            horizon_sec=self.config.horizon_sec,
            lateness_sec=self.config.lateness_sec,
        )
        retained = self.state.snapshot(now)
        for event in retained:
            self.writer.append(event)
        # Only conn uids matter for the long-connection exception: a TLS or
        # SSH log record for the same session is already in ES while the conn
        # record only closes after the restart, so its uid must not make the
        # late conn look like a rebuilt duplicate.
        self.rebuilt_uids = {
            event["uid"]
            for event in retained
            if log_type_of(event) == "conn"
            and isinstance(event.get("uid"), str)
        }
        self.events += len(retained)
        self.max_ts_seen = self.state.max_ts_seen
        self.rebuilt_max_ts = self.max_ts_seen
        boundary = (
            None
            if self.max_ts_seen is None
            else math.floor(self.max_ts_seen / self.config.batch_sec)
            * self.config.batch_sec
        )
        self.last_emitted_end = boundary
        self.scored_through = boundary
        self._detector_scored = {
            detector: boundary for detector in DETECTOR_KEYS
        }

    def _accepts_family(self, event: Mapping[str, Any]) -> bool:
        return not self.config.ml_only or log_type_of(event) in _ML_FAMILIES

    def ingest(self, event: dict[str, Any]) -> str:
        """Batch one normalised arrival and return what happened to it."""

        if not self._accepts_family(event):
            self.skipped_unconsumed += 1
            return _INGEST_SKIPPED

        ts = float(event["ts"])
        duration = _conn_duration(event)
        if self.rebuilt_max_ts is not None and ts <= self.rebuilt_max_ts:
            uid = event.get("uid")
            missing_conn = (
                duration is not None
                and (not isinstance(uid, str) or uid not in self.rebuilt_uids)
            )
            if not missing_conn:
                # The rebuild already contains this record (or it is older
                # than the recovered horizon); replaying the backlog must not
                # count it again, and it is not "late".  A connection that
                # closed only after the restart is not in the rebuilt set:
                # its start predates the watermark, so let it continue as a
                # long-connection feature arrival instead of dropping it.
                self.skipped_rebuilt += 1
                return _INGEST_SKIPPED

        effective_lateness = float(self.config.lateness_sec) + (
            duration or 0.0
        )
        stream = batch_events(
            [event],
            batch_sec=self.config.batch_sec,
            lateness_sec=effective_lateness,
            hold_sec=self.config.lateness_sec,
            pending=self.pending,
            last_emitted_end=self.last_emitted_end,
            max_ts_seen=self.max_ts_seen,
        )
        self.pending = stream.pending
        self.last_emitted_end = stream.last_emitted_end
        self.max_ts_seen = stream.max_ts_seen
        dropped = stream.dropped_late
        for batch in stream:
            self._pending_ends.append(batch.end)
            self.batches += 1
        self.events += 1

        if dropped == 0:
            return _INGEST_BATCH if self._store(event, effective_lateness) else _INGEST_LATE

        if duration and self._within_lateness(ts, effective_lateness):
            # A long connection that closed after its start-time window was
            # emitted is still feature history for windows that close later;
            # accept it once, but never re-emit the already scored window.
            if self._store(event, effective_lateness):
                return _INGEST_FEATURE
            return _INGEST_LATE
        self._batch_dropped_late += dropped
        return _INGEST_LATE

    def _within_lateness(self, ts: float, lateness: float) -> bool:
        if self.max_ts_seen is None:
            return True
        return ts >= self.max_ts_seen - lateness

    def _store(self, event: dict[str, Any], lateness: float) -> bool:
        before = self.state.dropped_late
        self.state.add(event, lateness_sec=lateness)
        if self.state.dropped_late > before:
            return False
        self.writer.append(event)
        return True

    def feed(
        self, events: Iterable[Mapping[str, Any]]
    ) -> list[DetectionEvent]:
        """Add arrivals and score every window they close (parity path)."""

        scored: list[DetectionEvent] = []
        for raw in events:
            if not self._accepts_family(raw):
                continue
            self.ingest(normalize_event(dict(raw)))
            while self.has_pending_scores:
                scored.extend(self.drain_one())
        return scored

    def flush(self) -> None:
        """Emit the open trailing batch into the pending-score queue."""

        stream = batch_events(
            [],
            batch_sec=self.config.batch_sec,
            lateness_sec=self.config.lateness_sec,
            flush=True,
            pending=self.pending,
            last_emitted_end=self.last_emitted_end,
            max_ts_seen=self.max_ts_seen,
        )
        self.pending = stream.pending
        self.last_emitted_end = stream.last_emitted_end
        for batch in stream:
            self._pending_ends.append(batch.end)
            self.batches += 1

    def finish(self) -> list[DetectionEvent]:
        """Score the windows left beyond the last closed batch."""

        if self.max_ts_seen is None:
            return []
        scored = self._score(None)
        self.detections += len(scored)
        return scored

    def drain_one(self) -> list[DetectionEvent]:
        """Score exactly one queued closed batch; retryable on failure."""

        end = self._pending_ends[0]
        scored = self._score(end)
        self._pending_ends.popleft()
        self.scored_through = end
        self._compact()
        self.detections += len(scored)
        return scored

    # -- scoring --------------------------------------------------------

    def _score(self, end: float | None) -> list[DetectionEvent]:
        self.writer.flush()
        end_dt = None if end is None else datetime.fromtimestamp(end, tz=UTC)
        scored: list[DetectionEvent] = []
        updated: dict[str, float | None] = {}
        for detector in DETECTOR_KEYS:
            if end is not None and not self._grid_closes(detector, end):
                continue
            key = DETECTOR_MODELS[detector]
            model_dir = self.model_dirs.get(key)
            if model_dir is None:
                continue
            start_ts = self._detector_scored.get(detector)
            start_dt = (
                None
                if start_ts is None
                else datetime.fromtimestamp(start_ts, tz=UTC)
            )
            out_path = self.writer.detections_dir / DETECTOR_FILES[detector]
            events = score_snapshots(
                detector,
                self.writer.runs_dir,
                Path(model_dir),
                out_path,
            )
            for event in events:
                if start_dt is not None and event.window.end <= start_dt:
                    continue
                if end_dt is not None and event.window.end > end_dt:
                    continue
                scored.append(event)
            updated[detector] = (
                end if end is not None else self.max_ts_seen
            )
        # Only advance the per-detector watermarks once every detector in
        # this batch scored: a failure must let the retry emit them all.
        self._detector_scored.update(updated)
        return scored

    def _grid_closes(self, detector: str, end: float) -> bool:
        hop = DETECTOR_WINDOW_HOP.get(detector)
        if hop is None:
            return True
        if hop % self.config.batch_sec:
            # The batch cadence does not land on every grid boundary; scoring
            # every batch is the only way not to starve the detector.
            return True
        return int(round(end)) % hop == 0

    def _compact(self) -> None:
        # Compact from the newest event seen, not the batch end: the arrival
        # that closed this batch lies beyond `end` and must stay in scratch.
        horizon_end = self.max_ts_seen
        if horizon_end is None:
            return
        retained = self.state.snapshot(horizon_end)
        stale = self.writer.written - len(retained)
        if stale > 1024 and stale * 2 > self.writer.written:
            self.writer.rewrite(retained)

    def close(self) -> None:
        self.writer.close_handles()


def detection_level(event: DetectionEvent) -> str | None:
    """D5 window level of a detection, ``None`` for the other detectors.

    One D5 model directory produces both levels; their windows can share a
    start, so the sink's document id and ``ndr.level`` need the level.
    """

    if event.rule.id != "NDR-ML-BEACON-001":
        return None
    return _BEACON_LEVEL_BY_WINDOW.get(event.window.size_sec)


def _model_metadata(model_dirs: Mapping[str, Path]) -> dict[str, ModelMetadata]:
    models: dict[str, ModelMetadata] = {}
    for key, directory in model_dirs.items():
        try:
            metadata = ModelMetadata.model_validate_json(
                (Path(directory) / "metadata.json").read_text(encoding="utf-8")
            )
        except Exception:
            continue
        models[key] = metadata
    return models


def score_stream(
    config: StreamConfig,
    events: Iterable[Mapping[str, Any]],
    *,
    model_dirs: Mapping[str, Path] | None = None,
) -> list[DetectionEvent]:
    """Score raw events through the live batching path without Redis or ES.

    This is the in-process entry point the batch/stream parity test uses: the
    same ``_StreamProcessor`` the worker drives, fed from a recorded run's
    JSONL lines instead of the Redis queue.  ``events`` must be ordered by
    event time, as Filebeat delivers them.
    """

    models = (
        load_models(config.model_root, ml_only=config.ml_only)
        if model_dirs is None
        else dict(model_dirs)
    )
    processor = _StreamProcessor(config, models)
    try:
        scored = processor.feed(events)
        processor.flush()
        while processor.has_pending_scores:
            scored.extend(processor.drain_one())
        scored.extend(processor.finish())
    finally:
        processor.close()
    return scored


# ---------------------------------------------------------------------------
# Alert identity
# ---------------------------------------------------------------------------


@dataclass
class _OpenIncident:
    alert_id: str
    first_seen: datetime
    last_seen: datetime
    rule_only: bool
    rule_alerts: frozenset[str]


class _AlertIdentity:
    """Keep one alert id and ``first_seen`` per open incident across batches.

    ``build_alerts`` derives the id from the earliest seed still retained; as
    that seed ages out of the worker's recent-detection buffer the id would
    slide and index a new document for the same incident.  Incidents with a
    seed at least every ``RISK_WINDOW_SECONDS`` keep their original identity;
    a longer gap closes the incident and a resume gets a fresh alert.

    Identity is the exact full entity plus scenario.  A rule-only alert uses
    its scenario's ML entity shape, so the fused alert usually matches
    exactly.  When a rule seed lacks a field the ML shape has (a DNS notice
    has no domain), the fused alert may take over an open rule-only incident
    only when every ``evidence.rule_alerts`` id of that incident appears in
    the new alert, and at most one new alert may claim a given incident per
    batch.
    """

    def __init__(self, window_sec: float = RISK_WINDOW_SECONDS) -> None:
        self.window_sec = float(window_sec)
        self._open: dict[tuple, _OpenIncident] = {}

    @staticmethod
    def _key(alert: AlertEvent) -> tuple:
        return (tuple(sorted(alert.entities.items())), alert.scenario or "")

    @staticmethod
    def _is_rule_only(alert: AlertEvent) -> bool:
        return not alert.evidence.get("detections")

    @staticmethod
    def _rule_alert_ids(alert: AlertEvent) -> frozenset[str]:
        return frozenset(alert.evidence.get("rule_alerts", ()))

    def _claim_rule_only(
        self,
        alert: AlertEvent,
        records: Mapping[tuple, _OpenIncident],
        claimed: set[tuple],
        now: float,
    ) -> tuple[tuple, _OpenIncident] | None:
        """Find an open rule-only incident this fused alert completes."""

        if self._is_rule_only(alert):
            return None
        rule_ids = self._rule_alert_ids(alert)
        if not rule_ids:
            return None
        for key, record in records.items():
            if key in claimed or not record.rule_only:
                continue
            if key[1] != (alert.scenario or ""):
                continue
            if now - record.last_seen.timestamp() > self.window_sec:
                continue
            if record.rule_alerts and record.rule_alerts <= rule_ids:
                return key, record
        return None

    def stabilize(
        self, alerts: Sequence[AlertEvent], *, now: float | None
    ) -> list[AlertEvent]:
        if now is None:
            return list(alerts)
        kept: dict[tuple, _OpenIncident] = {}
        claimed: set[tuple] = set()
        result: list[AlertEvent] = []
        for alert in alerts:
            last_seen = alert.last_seen or alert.timestamp
            if now - last_seen.timestamp() > self.window_sec:
                # The incident is over; stop re-indexing it.
                continue
            records = dict(self._open)
            records.update(kept)
            key = self._key(alert)
            existing = records.get(key)
            if (
                existing is not None
                and now - existing.last_seen.timestamp() > self.window_sec
            ):
                existing = None
            if existing is None:
                claim = self._claim_rule_only(alert, records, claimed, now)
                if claim is not None:
                    claimed.add(claim[0])
                    existing = claim[1]
            if existing is None:
                result.append(alert)
                kept[key] = _OpenIncident(
                    alert_id=alert.alert_id,
                    first_seen=alert.first_seen or alert.timestamp,
                    last_seen=last_seen,
                    rule_only=self._is_rule_only(alert),
                    rule_alerts=self._rule_alert_ids(alert),
                )
            else:
                claimed.add(key)
                result.append(
                    alert.model_copy(
                        update={
                            "alert_id": existing.alert_id,
                            "first_seen": existing.first_seen,
                        }
                    )
                )
                # A reconciled alert moves to its exact entity key.
                key = self._key(alert)
                kept[key] = _OpenIncident(
                    alert_id=existing.alert_id,
                    first_seen=existing.first_seen,
                    last_seen=max(existing.last_seen, last_seen),
                    rule_only=self._is_rule_only(alert),
                    rule_alerts=self._rule_alert_ids(alert),
                )
        self._open = kept
        return result


# ---------------------------------------------------------------------------
# Redis transport (small RESP client; no external dependency)
# ---------------------------------------------------------------------------


class RedisError(RuntimeError):
    """Raised when the Redis connection or protocol fails."""


def _encode_command(parts: Sequence[str | bytes]) -> bytes:
    chunks = [f"*{len(parts)}\r\n".encode("ascii")]
    for part in parts:
        data = part if isinstance(part, bytes) else str(part).encode("utf-8")
        chunks.append(f"${len(data)}\r\n".encode("ascii"))
        chunks.append(data)
        chunks.append(b"\r\n")
    return b"".join(chunks)


def _read_reply(stream: Any) -> Any:
    line = stream.readline()
    if not line:
        raise RedisError("connection closed by Redis")
    prefix, body = line[:1], line[1:].rstrip(b"\r\n")
    if prefix == b"+":
        return body.decode("utf-8", errors="replace")
    if prefix == b"-":
        raise RedisError(body.decode("utf-8", errors="replace"))
    if prefix == b":":
        return int(body)
    if prefix == b"$":
        length = int(body)
        if length < 0:
            return None
        data = stream.read(length + 2)
        if len(data) < length + 2:
            raise RedisError("truncated Redis bulk reply")
        return data[:length]
    if prefix == b"*":
        count = int(body)
        if count < 0:
            return None
        return [_read_reply(stream) for _ in range(count)]
    raise RedisError(f"unexpected Redis reply prefix {prefix!r}")


class RedisClient:
    """Minimal RESP client for the three commands the worker needs."""

    def __init__(self, url: str, *, timeout: float = 10.0) -> None:
        parsed = urlsplit(url)
        if parsed.scheme != "redis":
            raise ValueError(f"unsupported Redis URL scheme {parsed.scheme!r}")
        self.host = parsed.hostname or "localhost"
        self.port = parsed.port or 6379
        self.db = int(parsed.path.strip("/") or 0) if parsed.path.strip("/") else 0
        self.password = parsed.password
        self.username = parsed.username
        self.timeout = timeout
        self._sock: socket.socket | None = None
        self._stream: Any = None

    def _connect(self) -> None:
        try:
            self._sock = socket.create_connection(
                (self.host, self.port), timeout=self.timeout
            )
            self._stream = self._sock.makefile("rb")
            if self.password is not None:
                auth: list[str | bytes] = ["AUTH"]
                if self.username:
                    auth.append(self.username)
                auth.append(self.password)
                self._command(*auth)
            if self.db:
                self._command("SELECT", str(self.db))
        except OSError as exc:
            self.close()
            raise RedisError(f"Redis connect failed: {exc}") from exc

    def _command(self, *parts: str | bytes) -> Any:
        if self._sock is None:
            self._connect()
        try:
            assert self._sock is not None and self._stream is not None
            self._sock.sendall(_encode_command(parts))
            return _read_reply(self._stream)
        except OSError as exc:
            self.close()
            raise RedisError(f"Redis command failed: {exc}") from exc
        except RedisError:
            self.close()
            raise

    def lmove(
        self,
        source: str,
        destination: str,
        *,
        timeout: float = _BLOCK_TIMEOUT_SEC,
    ) -> str | bytes | None:
        return self._command(
            "BLMOVE",
            source,
            destination,
            "RIGHT",
            "LEFT",
            str(int(math.ceil(timeout))),
        )

    def lrange(self, key: str) -> list[str | bytes]:
        reply = self._command("LRANGE", key, "0", "-1")
        return list(reply) if isinstance(reply, list) else []

    def lrem(self, key: str, count: int, value: str | bytes) -> int:
        return int(self._command("LREM", key, str(count), value) or 0)

    def close(self) -> None:
        stream, sock = self._stream, self._sock
        self._stream = None
        self._sock = None
        if stream is not None:
            try:
                stream.close()
            except OSError:
                pass
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass


def _redis_from_url(url: str) -> RedisClient:
    return RedisClient(url, timeout=_BLOCK_TIMEOUT_SEC + 5.0)


# ---------------------------------------------------------------------------
# State rebuild from Elasticsearch
# ---------------------------------------------------------------------------

#: Raw-record validators, one per log family, reusing the exact parsers the
#: batch feature builders apply.  Filebeat's zeek/suricata modules write
#: ECS-shaped documents (``source.ip``, ``zeek.session_id`` instead of
#: ``uid``/``ts``/``proto``/``id.*``); ingesting one would poison the scratch
#: run and make every later scoring pass raise, so only documents a live
#: scoring pass could read may enter the rebuilt state.
_REBUILD_VALIDATORS: dict[str, Callable[[dict[str, Any]], object | None]] = {
    "conn": parse_conn_obj,
    "dns": parse_dns_obj,
    "http": parse_http_obj,
    "ssh": parse_ssh_obj,
    "ftp": parse_ftp_obj,
    "files": parse_files_obj,
    "ssl": parse_ssl_obj,
    "smb_mapping": parse_smb_mapping_obj,
    "smb_files": parse_smb_files_obj,
    "dce_rpc": parse_dce_rpc_obj,
    "intel": parse_intel_obj,
    "notice": parse_notice,
    "eve": parse_alert,
}

#: Families a detector can consume; ``other`` is the parking file and the
#: ``eve`` family only contributes its alerts.
_CONSUMED_FAMILIES: frozenset[str] = frozenset(LOG_FILES) - {"other"}

#: Top-level raw fields that identify a consumed family's record.  ECS
#: Filebeat documents carry these nested (``suricata.eve.event_type``,
#: ``zeek.notice.note``), so a parser that returns ``None`` for a document
#: missing them is a shape failure, not ordinary unconsumed traffic.
_SHAPE_IDENTITY_FIELDS: dict[str, tuple[str, ...]] = {
    "conn": ("uid", "ts"),
    "dns": ("uid", "ts"),
    "ssh": ("uid", "ts"),
    "notice": ("note",),
    "eve": ("event_type",),
}

_SHAPE_VALID = "valid"
_SHAPE_UNCONSUMED = "unconsumed"
_SHAPE_MALFORMED = "malformed"


def _classify_shape(event: dict[str, Any]) -> str:
    """Classify a raw record for state ingestion.

    ``valid`` records belong to a consumed family and pass its live parser.
    ``unconsumed`` records are raw logs no detector reads — ``other`` Zeek
    families and non-alert eve flows — so they are skipped silently and never
    count against the rebuild page rule.  ``malformed`` records claim a
    consumed family but their record is not raw-shaped — the parser rejects
    it, or its identifying top-level field is missing (ECS ``source.ip`` docs
    and ``suricata.eve.event_type``-only documents); only those are shape
    failures, and they are the ones that would poison scoring.
    """

    family = log_type_of(event)
    if family not in _CONSUMED_FAMILIES:
        return _SHAPE_UNCONSUMED
    validator = _REBUILD_VALIDATORS.get(family)
    if validator is None:
        return _SHAPE_UNCONSUMED
    required = _SHAPE_IDENTITY_FIELDS.get(family, ())
    if any(name not in event for name in required):
        return _SHAPE_MALFORMED
    try:
        record = validator(event)
    except (TypeError, ValueError):
        return _SHAPE_MALFORMED
    if record is None:
        # parse_notice/parse_alert return None for raw records no detector
        # reads (a notice without a source, a non-alert eve flow).
        return _SHAPE_UNCONSUMED
    return _SHAPE_VALID


def _rebuild_events(
    config: StreamConfig, *, now: float | None = None
) -> tuple[list[dict[str, Any]], bool, int]:
    """Query the last horizon of Filebeat documents for a restart rebuild.

    Elasticsearch 9 disables fielddata on ``_id``, so pagination sorts on
    ``@timestamp`` with ``_shard_doc`` as the tiebreaker inside a
    point-in-time search.  Records are returned by timestamp; each document
    of a consumed log family must pass that family's live parser, and
    documents that fail are skipped and counted.  Records no detector reads
    (``other`` families, non-alert eve flows) are skipped without counting.  A
    failed page keeps the pages already read (``rebuild_ok`` is then
    ``False``), and so does a page mostly made of malformed consumed-family
    documents — the symptom of querying ECS-shaped indices.
    """

    moment = time.time() if now is None else now
    start = datetime.fromtimestamp(moment - config.horizon_sec, tz=UTC)
    end = datetime.fromtimestamp(moment, tz=UTC)
    try:
        body = post_json(
            config.es,
            f"{RAW_HISTORY_INDEX}/_pit?keep_alive=1m"
            if config.ml_only else "filebeat-*,logs-zeek.*/_pit?keep_alive=1m",
            b"",
        )
        pit = json.loads(body).get("id")
    except (RuntimeError, ValueError, AttributeError) as exc:
        logger.warning("state rebuild unavailable: %s", exc)
        return [], False, 0
    if not isinstance(pit, str) or not pit:
        logger.warning("state rebuild unavailable: no point-in-time id")
        return [], False, 0

    events: list[dict[str, Any]] = []
    search_after: list[Any] | None = None
    ok = False
    failed = False
    shape_failed = False
    skipped_shape = 0
    try:
        while True:
            query: dict[str, Any] = {
                "size": _REBUILD_PAGE_SIZE,
                "track_total_hits": False,
                "pit": {"id": pit, "keep_alive": "1m"},
                "sort": [{"@timestamp": "asc"}, {"_shard_doc": "asc"}],
                "query": {
                    "bool": {
                        "filter": [
                            {
                                "range": {
                                    "@timestamp": {
                                        "gte": start.isoformat(),
                                        "lte": end.isoformat(),
                                    }
                                }
                            }
                        ]
                    }
                },
            }
            if search_after is not None:
                query["search_after"] = search_after
            try:
                body = post_json(
                    config.es,
                    "_search",
                    json.dumps(query).encode("utf-8"),
                )
                response = json.loads(body)
            except (RuntimeError, ValueError) as exc:
                logger.warning("state rebuild stopped early: %s", exc)
                failed = True
                break
            if not isinstance(response, dict):
                failed = True
                logger.warning(
                    "state rebuild stopped early: search response was %s: %r",
                    type(response).__name__,
                    body[:200],
                )
                break
            ok = True
            refreshed = response.get("pit_id")
            if isinstance(refreshed, str) and refreshed:
                pit = refreshed
            hits_block = response.get("hits")
            hits = (
                hits_block.get("hits", [])
                if isinstance(hits_block, dict)
                else []
            )
            if not isinstance(hits, list) or not hits:
                break
            page_failed = 0
            page_consumed = 0
            for hit in hits:
                source = hit.get("_source") if isinstance(hit, dict) else None
                if not isinstance(source, dict):
                    page_failed += 1
                    page_consumed += 1
                    skipped_shape += 1
                    continue
                try:
                    raw = json.loads(source["record"]) if config.ml_only else dict(source)
                    event = normalize_event(raw)
                except (KeyError, TypeError, ValueError):
                    page_failed += 1
                    page_consumed += 1
                    skipped_shape += 1
                    continue
                if config.ml_only and log_type_of(event) not in _ML_FAMILIES:
                    continue
                shape = _classify_shape(event)
                if shape == _SHAPE_MALFORMED:
                    page_failed += 1
                    page_consumed += 1
                    skipped_shape += 1
                    continue
                if shape != _SHAPE_VALID:
                    # Raw logs no detector reads cost nothing and stay out of
                    # the ratio; only consumed-family documents define it.
                    continue
                page_consumed += 1
                events.append(event)
            if page_consumed and page_failed * 2 > page_consumed:
                shape_failed = True
                logger.warning(
                    "rebuild_ok=false: %d of %d consumed-family documents in "
                    "one page failed raw-shape validation "
                    "(rebuild_skipped_shape=%d); the queried indices are "
                    "likely ECS-shaped — Filebeat's zeek/suricata modules "
                    "write source.ip/zeek.session_id and nest event_type "
                    "instead of uid/ts/proto/id.*. Keeping the %d validated "
                    "records read so far; fix the index that feeds the "
                    "rebuild, not the worker.",
                    page_failed,
                    page_consumed,
                    skipped_shape,
                    len(events),
                )
                break
            if len(hits) < _REBUILD_PAGE_SIZE:
                break
            sort_values = (
                hits[-1].get("sort") if isinstance(hits[-1], dict) else None
            )
            if not isinstance(sort_values, list) or not sort_values:
                break
            search_after = sort_values
    finally:
        try:
            delete_json(
                config.es,
                "_pit",
                json.dumps({"id": pit}).encode("utf-8"),
            )
        except (RuntimeError, ValueError, AttributeError) as exc:
            logger.warning("could not close the rebuild point-in-time: %s", exc)
    events.sort(key=lambda event: float(event["ts"]))
    return events, ok and not failed and not shape_failed, skipped_shape


# ---------------------------------------------------------------------------
# Worker loop
# ---------------------------------------------------------------------------


def _heartbeat(
    sink: ElasticSink,
    processor: _StreamProcessor,
    *,
    now: float,
    rebuilt_events: int,
    rebuild_ok: bool,
    rebuild_skipped_shape: int,
    started: float,
) -> None:
    elapsed = max(now - started, 1e-9)
    max_ts = processor.max_ts_seen
    payload = {
        "ts": now,
        "@timestamp": datetime.fromtimestamp(now, tz=UTC).isoformat(),
        "host": socket.gethostname(),
        "events": processor.events,
        "records_per_sec": processor.events / elapsed,
        "lag_sec": None if max_ts is None else max(0.0, now - max_ts),
        "dropped_late": processor.dropped_late,
        "skipped_rebuilt": processor.skipped_rebuilt,
        "skipped_unconsumed": processor.skipped_unconsumed,
        "scoring_errors": processor.scoring_errors,
        "evicted": processor.state.evicted,
        "batches": processor.batches,
        "detections": processor.detections,
        "spool_pending": sink.spool_pending,
        "dead_letters": sink.dead_letters,
        "model_versions": {
            key: metadata.version for key, metadata in processor.model_metadata.items()
        },
        "model_contract": "zeek-ml-v1" if processor.config.ml_only else "legacy",
        "missing_detectors": [
            detector
            for detector in DETECTOR_KEYS
            if (not processor.config.ml_only or detector != "D4")
            and DETECTOR_MODELS[detector] not in processor.model_dirs
        ],
        "rebuilt_events": rebuilt_events,
        "rebuild_ok": rebuild_ok,
        "rebuild_skipped_shape": rebuild_skipped_shape,
    }
    try:
        sink.heartbeat(payload)
    except Exception as exc:  # heartbeat must never stop ingestion
        logger.warning("heartbeat failed: %s", exc)


def _load_recent_alerts(path: Path) -> deque[DetectionEvent]:
    if not path.is_file():
        return deque()
    with path.open(encoding="utf-8") as handle:
        return deque(DetectionEvent.model_validate_json(line) for line in handle)


def _save_recent_alerts(path: Path, recent: deque[DetectionEvent]) -> None:
    temp = path.with_suffix(".tmp")
    unique = {(event.rule.id, event.snapshot_id): event for event in recent}
    with temp.open("w", encoding="utf-8") as handle:
        for event in unique.values():
            handle.write(event.model_dump_json() + "\n")
        handle.flush()
        os.fsync(handle.fileno())
    temp.replace(path)


def _trim_alerts(
    recent: deque[DetectionEvent], *, latest: float | None, whole_buckets: bool = False
) -> None:
    """Drop detections and rule seeds too old to join a future group.

    Detections arrive grouped by detector, not by time, so the deque is not
    ordered; filter it rather than inspecting only the left edge.
    """

    if latest is None or not recent:
        return
    cutoff = latest - _ALERT_RETENTION_SEC
    if whole_buckets:
        cutoff = math.floor(cutoff / ALERT_BUCKET_SECONDS) * ALERT_BUCKET_SECONDS
    kept = [
        event
        for event in recent
        if event.timestamp.timestamp() >= cutoff
    ]
    if len(kept) != len(recent):
        recent.clear()
        recent.extend(kept)


def run_worker(
    config: StreamConfig,
    *,
    stop: threading.Event | None = None,
    max_batches: int | None = None,
    client: RedisClient | None = None,
    sink: ElasticSink | None = None,
    rebuild: Callable[
        [StreamConfig], tuple[list[dict[str, Any]], bool, int]
    ]
    | None = None,
) -> None:
    """Consume raw records until ``stop`` (or ``max_batches`` for tests).

    A Redis entry is acknowledged (``LREM``) only after the batch that
    contains it has been scored and written, so a crash leaves the entry in
    ``processing_list`` for replay.  Scoring failures keep the entry queued
    and back off; an Elasticsearch failure spools and ingestion continues.
    """

    if config.ml_only:
        indexes = {config.detections_index, config.alerts_index, config.health_index}
        if len(indexes) != 3 or any(
            not index.startswith("ndr-ml-")
            or index in {"ndr-ml-triage", RAW_HISTORY_INDEX}
            for index in indexes
        ):
            raise ValueError("ML-only worker requires distinct analyst-only ndr-ml-* indexes")
    stop = stop or threading.Event()
    started = time.time()
    model_dirs = load_models(config.model_root, ml_only=config.ml_only)
    workdir = Path(config.workdir)
    workdir.mkdir(parents=True, exist_ok=True)
    processor = _StreamProcessor(config, model_dirs)
    sink = sink or ElasticSink(
        config.es,
        workdir / "spool",
        detections_index=config.detections_index,
        alerts_index=config.alerts_index,
        health_index=config.health_index,
        ml_only=config.ml_only,
        feature_versions={
            model.model_name: model.feature_set_version
            for model in processor.model_metadata.values()
        } if config.ml_only else None,
    )
    owned_client = client is None
    connection = client if client is not None else _redis_from_url(config.redis_url)

    rebuilt, rebuild_ok, rebuild_skipped_shape = (
        rebuild or _rebuild_events
    )(config)
    if rebuilt:
        processor.seed(rebuilt, now=time.time())
    logger.info(
        "rebuilt_events=%d rebuild_ok=%s rebuild_skipped_shape=%d",
        len(rebuilt),
        rebuild_ok,
        rebuild_skipped_shape,
    )
    replay: deque[str | bytes] = deque()

    def scan_processing_list() -> bool:
        """Read crash leftovers once, retrying until Redis answers."""

        attempt = 0
        while True:
            attempt += 1
            try:
                stored = connection.lrange(config.processing_list)
            except (RedisError, OSError) as exc:
                logger.warning(
                    "processing_list scan attempt %d failed: %s", attempt, exc
                )
                heartbeat(time.time())
                if stop.is_set():
                    return False
                stop.wait(_REPLAY_RETRY_SEC)
                continue
            if stored:
                # BLMOVE pushes each entry to the left, so the oldest is
                # rightmost; replay oldest-first.
                replay.extend(reversed(stored))
                logger.info(
                    "processing_list scan succeeded on attempt %d: "
                    "replaying_processing_entries=%d",
                    attempt,
                    len(stored),
                )
            else:
                logger.info(
                    "processing_list scan succeeded on attempt %d: empty",
                    attempt,
                )
            return True

    last_heartbeat = 0.0
    alert_history_path = workdir / "ml-alert-history.json"
    recent: deque[DetectionEvent] = (
        _load_recent_alerts(alert_history_path) if config.ml_only else deque()
    )
    rule_seeds: deque[DetectionEvent] = deque()
    identity = _AlertIdentity()
    acks: list[tuple[float, str | bytes]] = []
    history: list[tuple[float, dict[str, Any]]] = []
    history_blocked = False

    def remember_rule(event: Mapping[str, Any]) -> None:
        if config.ml_only:
            return
        seed = _rule_seed_from_event(event)
        if seed is not None:
            rule_seeds.append(seed)

    # Recovered notices/alerts are history like any other record: a window
    # that closes after the restart may still be corroborated by one.
    for event in rebuilt:
        remember_rule(event)

    def heartbeat(now: float, *, force: bool = False) -> None:
        nonlocal last_heartbeat
        if not force and now - last_heartbeat < _HEARTBEAT_SEC:
            return
        _heartbeat(
            sink,
            processor,
            now=now,
            rebuilt_events=len(rebuilt),
            rebuild_ok=rebuild_ok,
            rebuild_skipped_shape=rebuild_skipped_shape,
            started=started,
        )
        last_heartbeat = now

    def bucket_end(ts: float) -> float:
        return (
            math.floor(ts / config.batch_sec) * config.batch_sec
            + config.batch_sec
        )

    def discard(value: str | bytes) -> None:
        try:
            connection.lrem(config.processing_list, 1, value)
        except (RedisError, OSError) as exc:
            logger.warning("LREM failed for a processed entry: %s", exc)

    def ack_through(limit: float | None) -> bool:
        nonlocal history_blocked
        if limit is None:
            return True
        if history:
            ready = [event for close, event in history if close <= limit]
            if ready and not sink.index_history(ready):
                # Keep the raw entries in Redis, not in an unbounded ES spool.
                history_blocked = True
                return False
            if ready:
                history[:] = [(close, event) for close, event in history if close > limit]
        history_blocked = False
        remaining: list[tuple[float, str | bytes]] = []
        for entry_end, value in acks:
            if entry_end <= limit:
                try:
                    connection.lrem(config.processing_list, 1, value)
                except (RedisError, OSError) as exc:
                    logger.warning("LREM failed after write: %s", exc)
                    remaining.append((entry_end, value))
            else:
                remaining.append((entry_end, value))
        acks[:] = remaining
        return True

    def write(detections: Sequence[DetectionEvent]) -> None:
        if not detections:
            return
        sink.flush_spool()
        by_level: dict[str | None, list[DetectionEvent]] = {}
        for event in detections:
            by_level.setdefault(detection_level(event), []).append(event)
        for level, events in by_level.items():
            sink.index_detections(events, level=level)
        new_alerts = [event for event in detections if event.is_alert]
        if config.ml_only and not new_alerts:
            return
        recent.extend(new_alerts)
        _trim_alerts(
            recent, latest=processor.max_ts_seen, whole_buckets=config.ml_only
        )
        if config.ml_only:
            # Persist evidence before publishing so the deterministic id
            # cannot be replaced by only post-restart hits.
            _save_recent_alerts(alert_history_path, recent)
            alerts = build_ml_alerts(list(recent))
        else:
            _trim_alerts(rule_seeds, latest=processor.max_ts_seen)
            alerts = identity.stabilize(
                build_alerts(list(recent), rule_alerts=list(rule_seeds)),
                now=processor.max_ts_seen,
            )
        if alerts:
            sink.index_alerts(alerts)

    def pump() -> bool:
        """Score and write every queued batch; ``False`` means retry later."""

        if history_blocked and not ack_through(processor.scored_through):
            return False
        while processor.has_pending_scores:
            try:
                detections = processor.drain_one()
            except Exception as exc:  # scoring failure: keep the raw entries
                processor.scoring_errors += 1
                logger.exception(
                    "scoring failed for a closed batch; entries stay queued: %s",
                    exc,
                )
                return False
            write(detections)
            if not ack_through(processor.scored_through):
                return False
        return True

    def consume(value: str | bytes) -> None:
        """Ingest one raw entry; ``LREM`` only after handled or written."""

        try:
            payload = json.loads(value)
            event = normalize_event(payload)
        except (ValueError, TypeError) as exc:
            logger.warning("dropping invalid queue entry: %s", exc)
            discard(value)
            return
        shape = (
            _classify_shape(event)
            if processor._accepts_family(event) else _SHAPE_UNCONSUMED
        )
        if shape != _SHAPE_VALID:
            # Unconsumed logs (other Zeek families, non-alert eve flows) are
            # ordinary traffic: drop them quietly, counting them for health.
            # A malformed record of a consumed family would sit in the
            # scratch run and make every later scoring pass raise, blocking
            # the queue forever, so it is dropped with a warning.
            if shape == _SHAPE_MALFORMED:
                logger.warning(
                    "dropping queue entry its detector parser rejects: %r",
                    value[:120],
                )
            else:
                processor.skipped_unconsumed += 1
            discard(value)
            return
        status = processor.ingest(event)
        if status != _INGEST_LATE and status != _INGEST_SKIPPED:
            remember_rule(event)
        if status == _INGEST_BATCH:
            close = bucket_end(event["ts"])
            if config.ml_only:
                history.append((close, event))
            acks.append((close, value))
            if not pump():
                stop.wait(_SCORING_BACKOFF_SEC)
        elif status == _INGEST_LATE:
            # Dropped before entering any window; the heartbeat counter
            # already includes it.
            discard(value)
        else:
            if config.ml_only and status == _INGEST_FEATURE:
                close = bucket_end(processor.max_ts_seen or float(event["ts"]))
                history.append((close, event))
                acks.append((close, value))
                return
            # Rebuilt duplicate or a long-connection feature-only arrival:
            # handled, no future batch depends on it.
            discard(value)

    if config.ml_only and recent:
        _trim_alerts(recent, latest=time.time(), whole_buckets=True)
        if recent:
            sink.index_alerts(build_ml_alerts(list(recent)))
    heartbeat(time.time(), force=True)
    scan_processing_list()

    try:
        while not stop.is_set():
            if max_batches is not None and processor.batches >= max_batches:
                break
            if (processor.has_pending_scores or history_blocked) and not pump():
                heartbeat(time.time())
                stop.wait(_SCORING_BACKOFF_SEC)
                continue
            if replay:
                consume(replay.popleft())
                heartbeat(time.time())
                continue
            try:
                value = connection.lmove(
                    config.raw_list,
                    config.processing_list,
                    timeout=_BLOCK_TIMEOUT_SEC,
                )
            except (RedisError, OSError) as exc:
                logger.warning("Redis unavailable: %s", exc)
                heartbeat(time.time())
                stop.wait(_BLOCK_TIMEOUT_SEC)
                continue

            now = time.time()
            if value is not None:
                consume(value)

            if value is None:
                sink.flush_spool()
            heartbeat(now)

        processor.flush()
        if pump():
            try:
                final = processor.finish()
            except Exception as exc:
                processor.scoring_errors += 1
                logger.exception("final scoring failed; entries stay queued: %s", exc)
            else:
                write(final)
                ack_through(math.inf)
    finally:
        processor.close()
        heartbeat(time.time(), force=True)
        if owned_client:
            connection.close()

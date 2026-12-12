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

from ndr.contracts import DetectionEvent, GroundTruthRun, ModelMetadata
from ndr.elk import ElkConfig, post_json
from ndr.features.beacon import BEACON_FEATURE_SET_VERSION, BEACON_LEVELS
from ndr.features.brute import BRUTE_FEATURE_SET_VERSION
from ndr.features.conn import FEATURE_SET_VERSION
from ndr.features.dns import DNS_FEATURE_SET_VERSION
from ndr.features.lateral import LATERAL_FEATURE_SET_VERSION
from ndr.features.malware import MALWARE_FEATURE_SET_VERSION
from ndr.features.scan import SCAN_FEATURE_SET_VERSION
from ndr.risk.engine import RISK_WINDOW_SECONDS, build_alerts
from ndr.runtime import (
    DETECTOR_FILES,
    DETECTOR_KEYS,
    DETECTOR_MODELS,
    MODEL_KEYS,
    model_dirs_from_root,
    score_snapshots,
)
from ndr.stream.sink import (
    ALERTS_INDEX,
    DETECTIONS_INDEX,
    HEALTH_INDEX,
    ElasticSink,
)
from ndr.stream.window import RollingState, batch_events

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

_ALERT_RETENTION_SEC = 2 * RISK_WINDOW_SECONDS
_HEARTBEAT_SEC = 60.0
_BLOCK_TIMEOUT_SEC = 1.0
_REBUILD_PAGE_SIZE = 10_000
_REBUILD_MAX_PAGES = 100
_BEACON_LEVEL_BY_WINDOW = {
    window_sec: level for level, window_sec in BEACON_LEVELS.items()
}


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


def _verify_checksums(model_root: Path) -> None:
    checksums = model_root / "SHA256SUMS"
    if not checksums.is_file():
        raise FileNotFoundError(checksums)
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


def _calibration_source(metadata: ModelMetadata) -> str | None:
    top = getattr(metadata, "calibration_source", None)
    if top:
        return str(top)
    source = metadata.training.get("calibration_source")
    return str(source) if source is not None else None


def load_models(model_root: Path) -> dict[str, Path]:
    """Validate a deployment model root and return its detector directories.

    The verification order is fixed by the deployment contract: the root must
    exist, ``SHA256SUMS`` must verify every listed artifact, each detector's
    ``metadata.json`` must parse, its ``feature_set_version`` must equal the
    code constant that will score it, and it must record
    ``calibration_source == "target"``.  A public or lab calibration is a
    deployment error, never a silent fallback.
    """

    model_root = Path(model_root)
    if not model_root.is_dir():
        raise FileNotFoundError(f"{model_root}: model directory not found")
    _verify_checksums(model_root)
    dirs = model_dirs_from_root(model_root)
    for key in MODEL_KEYS:
        directory = dirs.get(key)
        if directory is None:
            continue
        metadata_path = directory / "metadata.json"
        try:
            metadata = ModelMetadata.model_validate_json(
                metadata_path.read_text(encoding="utf-8")
            )
        except Exception as exc:
            raise ValueError(f"{key}: cannot read metadata.json: {exc}") from exc
        expected = DETECTOR_FEATURE_VERSIONS[key]
        if metadata.feature_set_version != expected:
            raise ValueError(
                f"{key}: feature_set_version {metadata.feature_set_version} "
                f"!= {expected}"
            )
        source = _calibration_source(metadata)
        if source != "target":
            raise ValueError(
                f"{key}: calibration_source {source!r} != 'target'"
            )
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


# ---------------------------------------------------------------------------
# Scratch run directory
# ---------------------------------------------------------------------------


class _RunWriter:
    """Append replayed records to a scratch prepared run directory.

    The batch scorers consume a directory, not an in-memory sequence, so the
    worker keeps one append-only scratch run and periodically compacts it to
    the rolling state.  Compaction is not needed for correctness — records
    older than the horizon cannot fall inside a new window — only to bound
    disk use.
    """

    def __init__(self, base: Path) -> None:
        self.runs_dir = Path(base) / "runs"
        self.run_dir = self.runs_dir / "stream"
        self.detections_dir = Path(base) / "detections"
        self.run_dir.mkdir(parents=True, exist_ok=True)
        self.detections_dir.mkdir(parents=True, exist_ok=True)
        self._handles: dict[str, Any] = {}
        for name in LOG_FILES:
            (self.run_dir / f"{name}.jsonl").touch()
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
        self.events = 0
        self.batches = 0
        self.detections = 0
        self.model_versions = _model_versions(self.model_dirs)

    # -- ingest ---------------------------------------------------------

    def seed(self, events: Iterable[Mapping[str, Any]]) -> None:
        """Rebuild state and scratch files from a recovered event sequence."""

        ordered = sorted(events, key=lambda event: float(event["ts"]))
        for event in ordered:
            before = self.state.dropped_late
            self.state.add(dict(event))
            if self.state.dropped_late == before:
                self.writer.append(event)
        self.max_ts_seen = self.state.max_ts_seen
        self.events += len(ordered)

    def feed(
        self, events: Iterable[Mapping[str, Any]]
    ) -> list[DetectionEvent]:
        """Add arrivals and score every window they close."""

        scored: list[DetectionEvent] = []
        for raw in events:
            event = normalize_event(dict(raw))
            before = self.state.dropped_late
            self.state.add(event)
            if self.state.dropped_late == before:
                self.writer.append(event)
            self.events += 1

            stream = batch_events(
                [event],
                batch_sec=self.config.batch_sec,
                lateness_sec=self.config.lateness_sec,
                pending=self.pending,
                last_emitted_end=self.last_emitted_end,
                max_ts_seen=self.max_ts_seen,
            )
            self.pending = stream.pending
            self.last_emitted_end = stream.last_emitted_end
            self.max_ts_seen = stream.max_ts_seen

            for batch in stream:
                self.batches += 1
                scored.extend(self._score(batch.end))
        self.detections += len(scored)
        return scored

    def finish(self) -> list[DetectionEvent]:
        """Flush the open trailing batch and score every remaining window."""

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
        self.batches += sum(1 for _ in stream)
        if self.max_ts_seen is None:
            return []
        scored = self._score(None)
        self.detections += len(scored)
        return scored

    # -- scoring --------------------------------------------------------

    def _score(self, end: float | None) -> list[DetectionEvent]:
        self.writer.flush()
        start_dt = (
            None
            if self.scored_through is None
            else datetime.fromtimestamp(self.scored_through, tz=UTC)
        )
        end_dt = None if end is None else datetime.fromtimestamp(end, tz=UTC)
        scored: list[DetectionEvent] = []
        for detector in DETECTOR_KEYS:
            key = DETECTOR_MODELS[detector]
            model_dir = self.model_dirs.get(key)
            if model_dir is None:
                continue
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
        if end is not None:
            self.scored_through = end
            self._compact(end)
        elif self.max_ts_seen is not None:
            self.scored_through = self.max_ts_seen
        return scored

    def _compact(self, end: float) -> None:
        retained = self.state.snapshot(end)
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


def _model_versions(model_dirs: Mapping[str, Path]) -> dict[str, str]:
    versions: dict[str, str] = {}
    for key, directory in model_dirs.items():
        try:
            metadata = ModelMetadata.model_validate_json(
                (Path(directory) / "metadata.json").read_text(encoding="utf-8")
            )
        except Exception:
            continue
        versions[key] = metadata.version
    return versions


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
        load_models(config.model_root)
        if model_dirs is None
        else dict(model_dirs)
    )
    processor = _StreamProcessor(config, models)
    try:
        scored = processor.feed(events)
        scored.extend(processor.finish())
    finally:
        processor.close()
    return scored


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


def _rebuild_events(
    config: StreamConfig, *, now: float | None = None
) -> tuple[list[dict[str, Any]], bool]:
    """Query the last horizon of Filebeat documents for a restart rebuild."""

    moment = time.time() if now is None else now
    start = datetime.fromtimestamp(moment - config.horizon_sec, tz=UTC)
    end = datetime.fromtimestamp(moment, tz=UTC)
    events: list[dict[str, Any]] = []
    search_after: list[Any] | None = None
    ok = False
    for _page in range(_REBUILD_MAX_PAGES):
        query: dict[str, Any] = {
            "size": _REBUILD_PAGE_SIZE,
            "track_total_hits": False,
            "sort": [{"@timestamp": "asc"}, {"_id": "asc"}],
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
                "filebeat-*,logs-zeek.*/_search?ignore_unavailable=true",
                json.dumps(query).encode("utf-8"),
            )
            response = json.loads(body)
        except (RuntimeError, ValueError) as exc:
            logger.warning("state rebuild stopped early: %s", exc)
            break
        ok = True
        hits = response.get("hits", {}).get("hits", [])
        if not isinstance(hits, list) or not hits:
            break
        for hit in hits:
            source = hit.get("_source") if isinstance(hit, dict) else None
            if not isinstance(source, dict):
                continue
            try:
                events.append(normalize_event(dict(source)))
            except ValueError as exc:
                logger.warning("skipping rebuild document: %s", exc)
        if len(hits) < _REBUILD_PAGE_SIZE:
            break
        sort_values = hits[-1].get("sort") if isinstance(hits[-1], dict) else None
        if not isinstance(sort_values, list) or not sort_values:
            break
        search_after = sort_values
    else:
        logger.warning(
            "state rebuild stopped at the %d-page cap", _REBUILD_MAX_PAGES
        )
    events.sort(key=lambda event: float(event["ts"]))
    return events, ok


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
        "dropped_late": processor.state.dropped_late,
        "evicted": processor.state.evicted,
        "batches": processor.batches,
        "detections": processor.detections,
        "spool_pending": sink.spool_pending,
        "dead_letters": sink.dead_letters,
        "model_versions": dict(processor.model_versions),
        "rebuilt_events": rebuilt_events,
        "rebuild_ok": rebuild_ok,
    }
    try:
        sink.heartbeat(payload)
    except Exception as exc:  # heartbeat must never stop ingestion
        logger.warning("heartbeat failed: %s", exc)


def _trim_alerts(
    recent: deque[DetectionEvent], *, latest: float | None
) -> None:
    """Drop detections too old to join a future alert group.

    Detections arrive grouped by detector, not by time, so the deque is not
    ordered; filter it rather than inspecting only the left edge.
    """

    if latest is None or not recent:
        return
    cutoff = latest - _ALERT_RETENTION_SEC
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
        [StreamConfig], tuple[list[dict[str, Any]], bool]
    ]
    | None = None,
) -> None:
    """Consume raw records until ``stop`` (or ``max_batches`` for tests).

    Each consumed entry is batched, the windows it closes are scored through
    :func:`ndr.runtime.score_snapshots`, detections and fused alerts go to
    :class:`ElasticSink`, and only then is the entry removed from
    ``processing_list``.  An Elasticsearch failure spools and the loop keeps
    consuming; a Redis failure backs off and retries.
    """

    stop = stop or threading.Event()
    model_dirs = load_models(config.model_root)
    workdir = Path(config.workdir)
    workdir.mkdir(parents=True, exist_ok=True)
    sink = sink or ElasticSink(
        config.es,
        workdir / "spool",
        detections_index=config.detections_index,
        alerts_index=config.alerts_index,
        health_index=config.health_index,
    )
    processor = _StreamProcessor(config, model_dirs)
    owned_client = client is None
    connection = client if client is not None else _redis_from_url(config.redis_url)

    rebuilt, rebuild_ok = (rebuild or _rebuild_events)(config)
    if rebuilt:
        processor.seed(rebuilt)
    logger.info(
        "rebuilt_events=%d rebuild_ok=%s", len(rebuilt), rebuild_ok
    )

    started = time.time()
    last_heartbeat = 0.0
    recent: deque[DetectionEvent] = deque()

    def write(detections: Sequence[DetectionEvent]) -> None:
        if not detections:
            return
        sink.flush_spool()
        by_level: dict[str | None, list[DetectionEvent]] = {}
        for event in detections:
            by_level.setdefault(detection_level(event), []).append(event)
        for level, events in by_level.items():
            sink.index_detections(events, level=level)
        recent.extend(detections)
        _trim_alerts(
            recent,
            latest=processor.max_ts_seen,
        )
        alerts = build_alerts(list(recent))
        if alerts:
            sink.index_alerts(alerts)

    try:
        while not stop.is_set():
            if max_batches is not None and processor.batches >= max_batches:
                break
            try:
                value = connection.lmove(
                    config.raw_list,
                    config.processing_list,
                    timeout=_BLOCK_TIMEOUT_SEC,
                )
            except (RedisError, OSError) as exc:
                logger.warning("Redis unavailable: %s", exc)
                stop.wait(_BLOCK_TIMEOUT_SEC)
                continue

            now = time.time()
            if value is not None:
                try:
                    payload = json.loads(value)
                    detections = processor.feed([payload])
                except (ValueError, TypeError) as exc:
                    logger.warning("dropping invalid queue entry: %s", exc)
                    try:
                        connection.lrem(config.processing_list, 1, value)
                    except (RedisError, OSError):
                        pass
                else:
                    write(detections)
                    try:
                        connection.lrem(config.processing_list, 1, value)
                    except (RedisError, OSError) as exc:
                        logger.warning("LREM failed after processing: %s", exc)

            if now - last_heartbeat >= _HEARTBEAT_SEC:
                _heartbeat(
                    sink,
                    processor,
                    now=now,
                    rebuilt_events=len(rebuilt),
                    rebuild_ok=rebuild_ok,
                    started=started,
                )
                last_heartbeat = now

        write(processor.finish())
    finally:
        processor.close()
        _heartbeat(
            sink,
            processor,
            now=time.time(),
            rebuilt_events=len(rebuilt),
            rebuild_ok=rebuild_ok,
            started=started,
        )
        if owned_client:
            connection.close()

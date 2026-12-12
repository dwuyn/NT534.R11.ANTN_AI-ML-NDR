from __future__ import annotations

import hashlib
import json
import threading
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from ndr.contracts import DetectionEvent, Entity, ModelInfo, Rarity, RuleInfo, Window
from ndr.elk import ElkConfig
from ndr.features.scan import SCAN_FEATURE_SET_VERSION
from ndr.stream.worker import (
    LOG_TYPE_KEY,
    StreamConfig,
    load_models,
    log_type_of,
    normalize_event,
    run_worker,
)

MOMENT = 1020.0


def _write_checksums(root: Path) -> None:
    lines = []
    for path in sorted(root.rglob("*")):
        if path.is_file() and path.name != "SHA256SUMS":
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
            lines.append(f"{digest}  {path.relative_to(root).as_posix()}")
    (root / "SHA256SUMS").write_text("\n".join(lines) + "\n", encoding="utf-8")


def _write_model(
    root: Path,
    *,
    key: str = "scan",
    feature_set_version: str = SCAN_FEATURE_SET_VERSION,
    calibration_source: str | None = "target",
) -> Path:
    directory = root / key
    directory.mkdir(parents=True)
    training: dict = {}
    if calibration_source is not None:
        training["calibration_source"] = calibration_source
    metadata = {
        "schema_version": "1.0",
        "model_name": "scan_heuristic",
        "version": "0.1.0",
        "created_at": "2026-01-01T00:00:00Z",
        "stage": "staging",
        "feature_set_version": feature_set_version,
        "features": [],
        "threshold": 0.9,
        "normalization": {},
        "training": training,
        "metrics": {},
    }
    (directory / "metadata.json").write_text(
        json.dumps(metadata), encoding="utf-8"
    )
    (directory / "artifact.bin").write_bytes(b"model")
    return directory


def test_load_models_refuses_public_calibration(tmp_path: Path) -> None:
    root = tmp_path / "models"
    _write_model(root, calibration_source="public")
    _write_checksums(root)

    with pytest.raises(ValueError, match="calibration_source"):
        load_models(root)


def test_load_models_refuses_feature_version_mismatch(tmp_path: Path) -> None:
    root = tmp_path / "models"
    _write_model(root, feature_set_version="9.9.9")
    _write_checksums(root)

    with pytest.raises(ValueError, match="feature_set_version"):
        load_models(root)


def test_load_models_refuses_a_tampered_artifact(tmp_path: Path) -> None:
    root = tmp_path / "models"
    _write_model(root)
    _write_checksums(root)
    (root / "scan" / "artifact.bin").write_bytes(b"tampered")

    with pytest.raises(ValueError, match="SHA256 mismatch"):
        load_models(root)


def test_load_models_accepts_a_target_root(tmp_path: Path) -> None:
    root = tmp_path / "models"
    _write_model(root)
    _write_checksums(root)

    assert load_models(root) == {"scan": root / "scan"}


def test_stream_config_reads_toml_and_env_overrides(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    config_path = tmp_path / "stream.toml"
    config_path.write_text(
        "\n".join(
            [
                'redis_url = "redis://toml:6379/1"',
                'raw_list = "ndr:raw"',
                'processing_list = "ndr:processing"',
                f'model_root = "{tmp_path / "models"}"',
                f'workdir = "{tmp_path / "work"}"',
                "batch_sec = 60",
                "lateness_sec = 120",
                "horizon_sec = 21600",
                "[es]",
                'url = "https://toml:9200"',
                'api_key = "toml-key"',
            ]
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("NDR_REDIS_URL", "redis://env:6379/2")
    monkeypatch.setenv("NDR_ES_URL", "https://env:9200")
    monkeypatch.setenv("NDR_ES_INDEX_DETECTIONS", "custom-detections")

    config = StreamConfig.load(config_path)

    assert config.redis_url == "redis://env:6379/2"
    assert config.es.url == "https://env:9200"
    assert config.es.api_key == "toml-key"
    assert config.detections_index == "custom-detections"
    assert config.model_root == tmp_path / "models"


def test_normalize_event_derives_the_eve_timestamp() -> None:
    event = normalize_event(
        {
            "event_type": "alert",
            "timestamp": "2026-12-12T10:00:00.500000Z",
            "src_ip": "10.0.0.1",
        }
    )

    expected = datetime(2026, 12, 12, 10, 0, 0, 500000, tzinfo=UTC).timestamp()
    assert event["ts"] == pytest.approx(expected)
    assert event[LOG_TYPE_KEY] == "eve"


def test_normalize_event_rejects_a_missing_timestamp() -> None:
    with pytest.raises(ValueError, match="missing or invalid ts"):
        normalize_event({"uid": "C1"})


@pytest.mark.parametrize(
    ("event", "expected"),
    [
        ({"ts": 1.0, "uid": "C1", "id": {}, "proto": "tcp"}, "conn"),
        ({"ts": 1.0, "query": "a.example", "id": {}}, "dns"),
        ({"ts": 1.0, "method": "GET", "id": {}}, "http"),
        ({"ts": 1.0, "fuid": "F1", "filename": "a.bin"}, "files"),
        ({"ts": 1.0, "note": "NDR::Port_Scan", "src": "10.0.0.1"}, "notice"),
        ({"ts": 1.0, "indicator": "1.2.3.4", "indicator_type": "Intel::ADDR"}, "intel"),
        ({"ts": 1.0, "foo": "bar"}, "other"),
    ],
)
def test_log_type_inference(event: dict, expected: str) -> None:
    assert log_type_of(event) == expected


def _detection(end: float) -> DetectionEvent:
    moment = datetime.fromtimestamp(end, tz=UTC)
    return DetectionEvent(
        timestamp=moment,
        rule=RuleInfo(id="NDR-ML-SCAN-001", name="ML Port Scan", version="0.1.0"),
        model=ModelInfo(name="scan_heuristic", version="0.1.0", type="scorecard"),
        score=0.99,
        threshold=0.9,
        is_alert=True,
        top_features=[],
        entity=Entity(src_ip="10.0.0.1"),
        window=Window(start=moment, end=moment, size_sec=60),
        uids=["C1"],
        snapshot_id=f"fs-{int(end)}",
        rarity=Rarity(
            p_value=0.001, expected_fp_per_day=0.1, beyond_benign_range=True
        ),
    )


class FakeRedis:
    def __init__(self, entries: list[str], stop=None) -> None:
        self.entries = list(entries)
        self.removed: list[str] = []
        self.stop = stop

    def lmove(self, source: str, destination: str, *, timeout: float = 1.0):
        if not self.entries:
            if self.stop is not None:
                self.stop.set()
            return None
        return self.entries.pop(0)

    def lrem(self, key: str, count: int, value: str) -> int:
        self.removed.append(value)
        return 1

    def close(self) -> None:
        pass


class FakeSink:
    def __init__(self) -> None:
        self.calls: list[str] = []
        self.detections: list[DetectionEvent] = []
        self.alerts: list = []
        self.heartbeats: list[dict] = []
        self.spool_pending = 0
        self.dead_letters = 0

    def flush_spool(self) -> int:
        self.calls.append("flush_spool")
        return 0

    def index_detections(self, events, *, level=None) -> int:
        self.calls.append("index_detections")
        self.detections.extend(events)
        return len(events)

    def index_alerts(self, alerts) -> int:
        self.calls.append("index_alerts")
        self.alerts.extend(alerts)
        return len(alerts)

    def heartbeat(self, payload: dict) -> None:
        self.calls.append("heartbeat")
        self.heartbeats.append(payload)


def _config(tmp_path: Path, root: Path) -> StreamConfig:
    return StreamConfig(
        redis_url="redis://localhost:6379/0",
        raw_list="ndr:raw",
        processing_list="ndr:processing",
        es=ElkConfig(url="https://elk:9200", api_key="secret"),
        model_root=root,
        batch_sec=60,
        lateness_sec=120,
        horizon_sec=21600,
        workdir=tmp_path / "work",
    )


def _conn(ts: float, uid: str = "C1") -> dict:
    return {
        "ts": ts,
        "uid": uid,
        "id": {"orig_h": "10.0.0.1", "orig_p": 49152,
               "resp_h": "10.0.0.2", "resp_p": 443},
        "proto": "tcp",
        "service": "https",
        "orig_bytes": 10,
        "resp_bytes": 20,
        "conn_state": "SF",
    }


def test_worker_consumes_batches_and_acknowledges_entries(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "models"
    _write_model(root)
    _write_checksums(root)

    def fake_score(detector, input_dir, model_dir, out_path):
        if detector == "D2":
            return [_detection(MOMENT)]
        return []

    monkeypatch.setattr(
        "ndr.stream.worker.score_snapshots", fake_score
    )
    entries = [json.dumps(_conn(1000.0, "C1")), json.dumps(_conn(1085.0, "C2"))]
    stop = threading.Event()
    client = FakeRedis(entries, stop)
    sink = FakeSink()

    run_worker(
        _config(tmp_path, root),
        stop=stop,
        client=client,
        sink=sink,
        rebuild=lambda config: ([], True),
        max_batches=1,
    )

    assert client.removed == entries
    assert [event.snapshot_id for event in sink.detections] == ["fs-1020"]
    assert len(sink.alerts) == 1
    assert "flush_spool" in sink.calls
    assert sink.calls.index("flush_spool") < sink.calls.index("index_detections")
    heartbeat = sink.heartbeats[-1]
    assert heartbeat["batches"] >= 1
    assert heartbeat["rebuild_ok"] is True


def test_worker_drops_and_counts_late_events(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "models"
    _write_model(root)
    _write_checksums(root)
    monkeypatch.setattr(
        "ndr.stream.worker.score_snapshots",
        lambda detector, input_dir, model_dir, out_path: [],
    )
    entries = [
        json.dumps(_conn(5000.0, "C1")),
        json.dumps(_conn(4000.0, "C2")),
    ]
    stop = threading.Event()
    client = FakeRedis(entries, stop)
    sink = FakeSink()

    run_worker(
        _config(tmp_path, root),
        stop=stop,
        client=client,
        sink=sink,
        rebuild=lambda config: ([], True),
        max_batches=1,
    )

    assert sink.heartbeats[-1]["dropped_late"] == 1


def test_worker_discards_an_invalid_queue_entry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "models"
    _write_model(root)
    _write_checksums(root)
    monkeypatch.setattr(
        "ndr.stream.worker.score_snapshots",
        lambda detector, input_dir, model_dir, out_path: [],
    )
    stop = threading.Event()
    client = FakeRedis(['{"uid": "no-ts"}'], stop)
    sink = FakeSink()

    run_worker(
        _config(tmp_path, root),
        stop=stop,
        client=client,
        sink=sink,
        rebuild=lambda config: ([], True),
        max_batches=1,
    )

    assert client.removed == ['{"uid": "no-ts"}']
    assert sink.detections == []


def _rebuild_config(tmp_path: Path, root: Path) -> StreamConfig:
    return _config(tmp_path, root)


def test_rebuild_maps_documents_and_normalises_their_timestamps(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from ndr.stream.worker import _rebuild_events

    root = tmp_path / "models"
    _write_model(root)
    _write_checksums(root)
    moment = datetime(2026, 12, 12, 10, 5, tzinfo=UTC)
    response = {
        "hits": {
            "hits": [
                {
                    "_source": {
                        "@timestamp": "2026-12-12T10:00:30Z",
                        "event_type": "alert",
                        "timestamp": "2026-12-12T10:00:30Z",
                        "src_ip": "10.0.0.1",
                    }
                },
                {
                    "_source": {
                        "@timestamp": "2026-12-12T10:00:00Z",
                        "uid": "C1",
                        "id": {"orig_h": "10.0.0.1", "resp_h": "10.0.0.2"},
                        "proto": "tcp",
                    }
                },
            ]
        }
    }
    monkeypatch.setattr(
        "ndr.stream.worker.post_json",
        lambda config, path, payload: json.dumps(response).encode("utf-8"),
    )

    events, ok = _rebuild_events(
        _rebuild_config(tmp_path, root), now=moment.timestamp()
    )

    assert ok is True
    assert [event["ts"] for event in events] == sorted(
        event["ts"] for event in events
    )
    assert [event[LOG_TYPE_KEY] for event in events] == ["conn", "eve"]


def test_rebuild_failure_returns_an_empty_state(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from ndr.stream.worker import _rebuild_events

    root = tmp_path / "models"
    _write_model(root)
    _write_checksums(root)

    def unavailable(config, path, payload):
        raise RuntimeError("ELK export failed: refused")

    monkeypatch.setattr("ndr.stream.worker.post_json", unavailable)

    events, ok = _rebuild_events(
        _rebuild_config(tmp_path, root),
        now=datetime(2026, 12, 12, 10, 5, tzinfo=UTC).timestamp(),
    )

    assert events == []
    assert ok is False


def test_detection_level_names_the_d5_window() -> None:
    from ndr.stream.worker import detection_level

    def beacon(size_sec: int) -> DetectionEvent:
        moment = datetime(2026, 12, 12, 10, 0, tzinfo=UTC)
        event = _detection(moment.timestamp())
        return event.model_copy(
            update={
                "rule": RuleInfo(
                    id="NDR-ML-BEACON-001", name="ML C2 Beaconing", version="1"
                ),
                "window": Window(
                    start=moment,
                    end=moment + timedelta(seconds=size_sec),
                    size_sec=size_sec,
                ),
            }
        )

    assert detection_level(beacon(900)) == "suspicion"
    assert detection_level(beacon(3600)) == "confirmed"
    assert detection_level(_detection(1020.0)) is None

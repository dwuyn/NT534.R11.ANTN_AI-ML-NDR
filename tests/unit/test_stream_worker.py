from __future__ import annotations

import hashlib
import json
import logging
import math
import threading
import time
from collections import deque
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from ndr.contracts import DetectionEvent, Entity, ModelInfo, Rarity, RuleInfo, Window
from ndr.risk.engine import ANOMALY_RULE_ID
from ndr.elk import ElkConfig
from ndr.features.scan import SCAN_FEATURE_SET_VERSION
from ndr.risk.engine import build_alerts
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


def test_ml_only_loader_rejects_legacy_target_bundle(tmp_path: Path) -> None:
    root = tmp_path / "models"
    _write_model(root)
    _write_checksums(root)

    with pytest.raises(ValueError, match="ML-only"):
        load_models(root, ml_only=True)


def test_ml_alerts_require_a_learned_crossing_and_group_replay() -> None:
    from ndr.stream.ml_alerts import build_ml_alerts
    from ndr.stream.sink import alert_doc

    learned = _detection(1020).model_copy(
        update={"model": ModelInfo(name="scan_learned", version="1.0", type="classification")}
    )
    # Neither an anomaly without a detector alert nor a legacy scorecard
    # can create the analyst alert.
    anomaly = learned.model_copy(
        update={"rule": RuleInfo(id=ANOMALY_RULE_ID, name="Anomaly", version="1.0")}
    )
    assert build_ml_alerts([_detection(1020), anomaly]) == []
    alert, = build_ml_alerts([learned, learned])
    assert alert.count == 1
    assert alert.evidence["detections"] == ["fs-1020"]
    assert alert.alert_id == build_ml_alerts([learned])[0].alert_id
    document = alert_doc(alert, ml_only=True)
    assert document["event"]["module"] == "ndr-ml"
    assert "ndr.risk" not in document
    assert "response" not in document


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
    def __init__(
        self, entries: list[str], stop=None, timeline=None, processing=None
    ) -> None:
        self.entries = list(entries)
        self.removed: list[str] = []
        self.stop = stop
        self.timeline = timeline
        self.processing = list(processing or [])

    def lrange(self, key: str) -> list[str]:
        return list(self.processing)

    def lmove(self, source: str, destination: str, *, timeout: float = 1.0):
        if not self.entries:
            if self.stop is not None:
                self.stop.set()
            return None
        return self.entries.pop(0)

    def lrem(self, key: str, count: int, value: str) -> int:
        self.removed.append(value)
        if self.timeline is not None:
            self.timeline.append(("lrem", value))
        return 1

    def close(self) -> None:
        pass


class FakeSink:
    def __init__(self, timeline=None) -> None:
        self.calls: list[str] = []
        self.detections: list[DetectionEvent] = []
        self.alerts: list = []
        self.heartbeats: list[dict] = []
        self.spool_pending = 0
        self.history: list[dict] = []
        self.history_failures = 0
        self.dead_letters = 0
        self.timeline = timeline

    def flush_spool(self) -> int:
        self.calls.append("flush_spool")
        return 0

    def index_detections(self, events, *, level=None) -> int:
        self.calls.append("index_detections")
        self.detections.extend(events)
        if self.timeline is not None:
            self.timeline.append(
                ("index", [event.snapshot_id for event in events])
            )
        return len(events)

    def index_alerts(self, alerts) -> int:
        self.calls.append("index_alerts")
        self.alerts.extend(alerts)
        if self.timeline is not None:
            self.timeline.append(("alert", [a.alert_id for a in alerts]))
        return len(alerts)

    def index_history(self, events) -> bool:
        if self.history_failures:
            self.history_failures -= 1
            return False
        self.history.extend(events)
        if self.timeline is not None:
            self.timeline.append(("raw", [event["uid"] for event in events]))
        return True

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
        ml_only=False,
    )


def _conn(ts: float, uid: str = "C1", *, duration: float | None = None) -> dict:
    event = {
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
    if duration is not None:
        event["duration"] = duration
    return event


def test_ml_restart_keeps_evidence_and_never_warms_up_from_rules(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = tmp_path / "models"
    model = _write_model(root)
    monkeypatch.setattr("ndr.stream.worker.load_models", lambda *a, **kw: {"scan": model})
    monkeypatch.setattr("ndr.stream.worker._SCORING_BACKOFF_SEC", 0)
    config = replace(_config(tmp_path, root), ml_only=True)
    base = math.floor(time.time() / 900) * 900
    model_info = ModelInfo(name="scan_learned", version="1.0", type="classification")

    def stream(end: float, tag: str, *, inject_rule: bool) -> FakeSink:
        event = _detection(end).model_copy(update={"model": model_info})
        monkeypatch.setattr("ndr.stream.worker.score_snapshots", lambda *a: [event])
        records = [_conn(end - 1, tag)]
        if inject_rule:
            records.append({"ts": end + 3600, "note": "NDR::Port_Scan", "src": "10.0.0.1"})
        records.append(_conn(end + 181, f"{tag}-later"))
        timeline: list = []
        stop = threading.Event()
        fake = FakeSink(timeline)
        fake.history_failures = 1
        client = FakeRedis([json.dumps(record) for record in records], stop, timeline)
        run_worker(config, stop=stop, client=client, sink=fake, rebuild=lambda _: ([], True, 0))
        assert {record["uid"] for record in fake.history} == {tag, f"{tag}-later"}
        assert next(
            i for i, item in enumerate(timeline) if item[0] == "raw" and tag in item[1]
        ) < next(
            i for i, item in enumerate(timeline)
            if item[0] == "lrem" and json.loads(item[1]).get("uid") == tag
        )
        return fake

    before = stream(base + 60, "first", inject_rule=True).alerts[-1]
    after = stream(base + 240, "second", inject_rule=False).alerts[-1]
    assert after.alert_id == before.alert_id
    assert after.first_seen == before.first_seen
    assert after.count == 2
    assert set(after.evidence["detections"]) == {
        f"fs-{int(base + 60)}",
        f"fs-{int(base + 240)}",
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
        rebuild=lambda config: ([], True, 0),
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


def test_worker_passes_a_live_notice_seed_to_build_alerts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "models"
    _write_model(root)
    _write_checksums(root)

    monkeypatch.setattr(
        "ndr.stream.worker.score_snapshots",
        lambda detector, input_dir, model_dir, out_path: (
            [_detection(MOMENT)] if detector == "D2" else []
        ),
    )
    notice = {
        "ts": 1000.0,
        "src": "10.0.0.1",
        "dst": "10.0.0.2",
        "note": "NDR::Port_Scan",
    }
    entries = [
        json.dumps(notice),
        json.dumps(_conn(1000.0, "C1")),
        json.dumps(_conn(1085.0, "C2")),
    ]
    stop = threading.Event()
    client = FakeRedis(entries, stop)
    sink = FakeSink()

    run_worker(
        _config(tmp_path, root),
        stop=stop,
        client=client,
        sink=sink,
        rebuild=lambda config: ([], True, 0),
        max_batches=1,
    )

    assert sink.alerts
    assert len({alert.alert_id for alert in sink.alerts}) == 1
    alert = sink.alerts[-1]
    assert alert.scenario == "port_scan"
    assert alert.evidence["rule_alerts"] == [
        "rule-zeek:NDR::Port_Scan-1000"
    ]
    assert alert.count == 2


def test_worker_passes_a_rebuilt_eve_seed_to_build_alerts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "models"
    _write_model(root)
    _write_checksums(root)

    moment = time.time()
    monkeypatch.setattr(
        "ndr.stream.worker.score_snapshots",
        lambda detector, input_dir, model_dir, out_path: (
            [_detection(moment)] if detector == "D2" else []
        ),
    )
    eve = {
        "ts": moment - 5.0,
        "event_type": "alert",
        "src_ip": "10.0.0.1",
        "dest_ip": "10.0.0.2",
        "alert": {
            "signature_id": 2001219,
            "category": "A Network Trojan was detected",
            "severity": 1,
        },
    }
    stop = threading.Event()
    sink = FakeSink()

    run_worker(
        _config(tmp_path, root),
        stop=stop,
        client=FakeRedis([], stop),
        sink=sink,
        rebuild=lambda config: ([normalize_event(eve)], True, 0),
        max_batches=0,
    )

    by_scenario = {alert.scenario: alert for alert in sink.alerts}
    assert "malware_download" in by_scenario
    assert by_scenario["malware_download"].evidence["rule_alerts"] == [
        f"rule-suricata:2001219-{int(moment - 5.0)}"
    ]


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
        rebuild=lambda config: ([], True, 0),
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
        rebuild=lambda config: ([], True, 0),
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
                        "id": {
                            "orig_h": "10.0.0.1",
                            "orig_p": 49152,
                            "resp_h": "10.0.0.2",
                            "resp_p": 443,
                        },
                        "proto": "tcp",
                    }
                },
            ]
        }
    }
    def fake_post(config, path, payload):
        if path.endswith("/_pit?keep_alive=1m"):
            return json.dumps({"id": "pit-1"}).encode("utf-8")
        return json.dumps(response).encode("utf-8")

    monkeypatch.setattr("ndr.stream.worker.post_json", fake_post)
    monkeypatch.setattr(
        "ndr.stream.worker.delete_json",
        lambda config, path, payload: b"{}",
    )

    events, ok, skipped = _rebuild_events(
        _rebuild_config(tmp_path, root), now=moment.timestamp()
    )

    assert ok is True
    assert skipped == 0
    assert [event["ts"] for event in events] == sorted(
        event["ts"] for event in events
    )
    assert [event[LOG_TYPE_KEY] for event in events] == ["conn", "eve"]


def _ecs_conn(index: int) -> dict:
    return {
        "_source": {
            "@timestamp": f"2026-12-12T10:00:{index:02d}Z",
            "event": {"dataset": "zeek.conn", "module": "zeek"},
            "source": {"ip": "10.0.0.1", "port": 49152},
            "destination": {"ip": "10.0.0.2", "port": 22},
            "network": {"transport": "tcp"},
            "zeek": {"session_id": f"ECS-{index}"},
        }
    }


def _ecs_ssh(index: int) -> dict:
    return {
        "_source": {
            "@timestamp": f"2026-12-12T10:00:{index:02d}Z",
            "event": {"dataset": "zeek.ssh", "module": "zeek"},
            "source": {"ip": "10.0.0.1", "port": 51000 + index},
            "destination": {"ip": "10.0.0.2", "port": 22},
            "zeek": {"session_id": f"ECS-SSH-{index}"},
        }
    }


def _ecs_eve(index: int, kind: str = "flow") -> dict:
    """An ECS Suricata document: family eve, but only nested ``event_type``."""

    return {
        "_source": {
            "@timestamp": f"2026-12-12T10:00:{index:02d}Z",
            "event": {"dataset": "suricata.eve", "module": "suricata"},
            "suricata": {"eve": {"event_type": kind}},
            "source": {"ip": "10.0.0.1"},
            "destination": {"ip": "10.0.0.2"},
        }
    }


def _raw_conn(index: int) -> dict:
    return {
        "_source": {
            "ts": 1_800_000_000.0 + index,
            "uid": f"RAW-{index}",
            "id": {
                "orig_h": "10.0.0.1",
                "orig_p": 49152,
                "resp_h": "10.0.0.2",
                "resp_p": 443,
            },
            "proto": "tcp",
            "service": "ssl",
        }
    }


def _eve_flow(index: int) -> dict:
    """A raw Suricata flow record: eve family, but no detector reads it."""

    return {
        "_source": {
            "@timestamp": f"2026-12-12T10:00:{index:02d}Z",
            "event_type": "flow",
            "src_ip": "10.0.0.1",
            "dest_ip": "10.0.0.2",
            "flow": {"bytes_toserver": 100, "bytes_toclient": 200},
        }
    }


def _other_log(index: int) -> dict:
    """A raw Zeek log family no detector consumes (e.g. weird/x509)."""

    return {
        "_source": {
            "@timestamp": f"2026-12-12T10:00:{index:02d}Z",
            "weird": f"unexpected_{index}",
            "src": "10.0.0.1",
        }
    }


def _stub_rebuild_search(
    monkeypatch: pytest.MonkeyPatch, hits: list[dict]
) -> None:
    def fake_post(config, path, payload):
        if path.endswith("/_pit?keep_alive=1m"):
            return json.dumps({"id": "pit-1"}).encode("utf-8")
        return json.dumps({"hits": {"hits": hits}}).encode("utf-8")

    monkeypatch.setattr("ndr.stream.worker.post_json", fake_post)
    monkeypatch.setattr(
        "ndr.stream.worker.delete_json",
        lambda config, path, payload: b"{}",
    )


def test_rebuild_skips_ecs_shaped_documents_without_raising(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    from ndr.stream.worker import _rebuild_events

    root = tmp_path / "models"
    _write_model(root)
    _write_checksums(root)
    _stub_rebuild_search(
        monkeypatch, [_ecs_conn(1), _ecs_ssh(2)]
    )

    with caplog.at_level(logging.WARNING, logger="ndr.stream.worker"):
        events, ok, skipped = _rebuild_events(
            _rebuild_config(tmp_path, root),
            now=datetime(2026, 12, 12, 10, 5, tzinfo=UTC).timestamp(),
        )

    assert events == []
    assert ok is False
    assert skipped == 2
    warnings = [record.message for record in caplog.records]
    assert any("rebuild_ok=false" in message for message in warnings)
    assert any("ECS-shaped" in message for message in warnings)


def test_rebuild_aborts_on_a_page_of_ecs_conn_and_eve_documents(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from ndr.stream.worker import _rebuild_events

    root = tmp_path / "models"
    _write_model(root)
    _write_checksums(root)
    page = [_ecs_conn(index) for index in range(1, 5)] + [
        _ecs_eve(index) for index in range(5, 11)
    ]
    _stub_rebuild_search(monkeypatch, page)

    events, ok, skipped = _rebuild_events(
        _rebuild_config(tmp_path, root),
        now=datetime(2026, 12, 12, 10, 5, tzinfo=UTC).timestamp(),
    )

    assert events == []
    assert ok is False
    assert skipped == 10


def test_rebuild_aborts_when_ecs_alerts_are_most_consumed_documents(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from ndr.stream.worker import _rebuild_events

    root = tmp_path / "models"
    _write_model(root)
    _write_checksums(root)
    page = (
        [_ecs_conn(index) for index in range(1, 5)]
        + [_ecs_ssh(index) for index in range(5, 9)]
        + [_ecs_eve(9, "alert"), _ecs_eve(10, "alert")]
    )
    _stub_rebuild_search(monkeypatch, page)

    events, ok, skipped = _rebuild_events(
        _rebuild_config(tmp_path, root),
        now=datetime(2026, 12, 12, 10, 5, tzinfo=UTC).timestamp(),
    )

    assert events == []
    assert ok is False
    assert skipped == 10


def test_rebuild_keeps_raw_documents_from_a_mixed_page(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from ndr.stream.worker import _rebuild_events

    root = tmp_path / "models"
    _write_model(root)
    _write_checksums(root)
    _stub_rebuild_search(
        monkeypatch,
        [_raw_conn(1), _ecs_conn(2), _raw_conn(3), _ecs_ssh(4)],
    )

    events, ok, skipped = _rebuild_events(
        _rebuild_config(tmp_path, root),
        now=datetime(2026, 12, 12, 10, 5, tzinfo=UTC).timestamp(),
    )

    # Exactly half the page is unusable, which is below the abort threshold:
    # the raw documents are kept and the ECS ones are only counted.
    assert ok is True
    assert skipped == 2
    assert [event["uid"] for event in events] == ["RAW-1", "RAW-3"]


def test_rebuild_ignores_unconsumed_families_in_the_page_ratio(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Flow/non-alert eve/other logs are normal traffic, not shape failures."""

    from ndr.stream.worker import _rebuild_events

    root = tmp_path / "models"
    _write_model(root)
    _write_checksums(root)
    page = (
        [_eve_flow(index) for index in range(1, 7)]
        + [_other_log(index) for index in range(7, 10)]
        + [_raw_conn(1)]
    )
    _stub_rebuild_search(monkeypatch, page)

    with caplog.at_level(logging.WARNING, logger="ndr.stream.worker"):
        events, ok, skipped = _rebuild_events(
            _rebuild_config(tmp_path, root),
            now=datetime(2026, 12, 12, 10, 5, tzinfo=UTC).timestamp(),
        )

    assert ok is True
    assert skipped == 0
    assert [event["uid"] for event in events] == ["RAW-1"]
    assert not any(
        "rebuild_ok=false" in record.message for record in caplog.records
    )


def test_worker_scores_the_first_batch_after_an_ecs_shaped_rebuild(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An ECS-shaped rebuild must not deadlock the queue (ruling R61)."""

    root = tmp_path / "models"
    _write_model(root)
    _write_checksums(root)
    _stub_rebuild_search(monkeypatch, [_ecs_conn(1), _ecs_ssh(2)])
    monkeypatch.setattr(
        "ndr.stream.worker.score_snapshots",
        lambda detector, input_dir, model_dir, out_path: (
            [_detection(MOMENT)] if detector == "D2" else []
        ),
    )
    # The crash leftover is replayed before the live queue is read, so this
    # starts from the worst state: a failed rebuild, a backlog entry and one
    # fresh raw record.
    entries = [json.dumps(_conn(1000.0, "C1"))]
    backlog = [json.dumps(_conn(1085.0, "REPLAY"))]
    stop = threading.Event()
    client = FakeRedis(entries, stop, processing=backlog)
    sink = FakeSink()

    run_worker(
        _config(tmp_path, root),
        stop=stop,
        client=client,
        sink=sink,
        max_batches=1,
    )

    heartbeat = sink.heartbeats[-1]
    assert heartbeat["rebuilt_events"] == 0
    assert heartbeat["rebuild_ok"] is False
    assert heartbeat["rebuild_skipped_shape"] == 2
    assert sorted(json.loads(value)["uid"] for value in client.removed) == [
        "C1",
        "REPLAY",
    ]
    assert [event.snapshot_id for event in sink.detections] == ["fs-1020"]

    # The old deadlock showed up as ECS documents in the scratch run, where
    # the next scoring pass could not parse them; prove the files parse.
    from ndr.zeek import iter_conn_jsonl, iter_ssh_jsonl

    run_dir = tmp_path / "work" / "scoring" / "runs" / "stream"
    assert {record.uid for record in iter_conn_jsonl(run_dir / "conn.jsonl")} == {
        "C1",
        "REPLAY",
    }
    assert list(iter_ssh_jsonl(run_dir / "ssh.jsonl")) == []


def test_live_guard_drops_a_malformed_conn_and_scores_the_next_batch(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    root = tmp_path / "models"
    _write_model(root)
    _write_checksums(root)
    monkeypatch.setattr(
        "ndr.stream.worker.score_snapshots",
        lambda detector, input_dir, model_dir, out_path: (
            [_detection(MOMENT)] if detector == "D2" else []
        ),
    )
    bad = json.dumps(_ecs_conn(1)["_source"])
    entries = [
        bad,
        json.dumps(_conn(1000.0, "C1")),
        json.dumps(_conn(1085.0, "C2")),
    ]
    stop = threading.Event()
    client = FakeRedis(entries, stop)
    sink = FakeSink()

    with caplog.at_level(logging.WARNING, logger="ndr.stream.worker"):
        run_worker(
            _config(tmp_path, root),
            stop=stop,
            client=client,
            sink=sink,
            rebuild=lambda config: ([], True, 0),
            max_batches=1,
        )

    assert bad in client.removed
    assert [json.loads(value)["uid"] for value in client.removed[1:]] == [
        "C1",
        "C2",
    ]
    assert [event.snapshot_id for event in sink.detections] == ["fs-1020"]
    assert sink.heartbeats[-1]["scoring_errors"] == 0
    assert any(
        "detector parser rejects" in record.message
        for record in caplog.records
    )
    scratch = (
        tmp_path / "work" / "scoring" / "runs" / "stream" / "conn.jsonl"
    ).read_text(encoding="utf-8")
    assert "ECS-1" in bad
    assert "ECS-1" not in scratch


def test_live_guard_drops_unconsumed_records_without_a_warning(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    root = tmp_path / "models"
    _write_model(root)
    _write_checksums(root)
    monkeypatch.setattr(
        "ndr.stream.worker.score_snapshots",
        lambda detector, input_dir, model_dir, out_path: (
            [_detection(MOMENT)] if detector == "D2" else []
        ),
    )
    entries = [
        json.dumps(_eve_flow(1)["_source"]),
        json.dumps(_other_log(2)["_source"]),
        json.dumps(_conn(1000.0, "C1")),
        json.dumps(_conn(1085.0, "C2")),
    ]
    stop = threading.Event()
    client = FakeRedis(entries, stop)
    sink = FakeSink()

    with caplog.at_level(logging.WARNING, logger="ndr.stream.worker"):
        run_worker(
            _config(tmp_path, root),
            stop=stop,
            client=client,
            sink=sink,
            rebuild=lambda config: ([], True, 0),
            max_batches=1,
        )

    assert sink.heartbeats[-1]["skipped_unconsumed"] == 2
    assert not any(
        "detector parser rejects" in record.message
        for record in caplog.records
    )
    assert [event.snapshot_id for event in sink.detections] == ["fs-1020"]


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

    events, ok, skipped = _rebuild_events(
        _rebuild_config(tmp_path, root),
        now=datetime(2026, 12, 12, 10, 5, tzinfo=UTC).timestamp(),
    )

    assert events == []
    assert ok is False
    assert skipped == 0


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


def _processor(tmp_path: Path, root: Path | None = None):
    from ndr.stream.worker import _StreamProcessor

    return _StreamProcessor(_config(tmp_path, root or tmp_path / "models"), {})


def test_scratch_is_truncated_on_restart(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "models"
    _write_model(root)
    _write_checksums(root)
    monkeypatch.setattr(
        "ndr.stream.worker.score_snapshots",
        lambda detector, input_dir, model_dir, out_path: [],
    )
    run_dir = tmp_path / "work" / "scoring" / "runs" / "stream"
    run_dir.mkdir(parents=True)
    (run_dir / "conn.jsonl").write_text('{"ts": 1.0, "stale": true}\n', encoding="utf-8")
    stop = threading.Event()

    run_worker(
        _config(tmp_path, root),
        stop=stop,
        client=FakeRedis([], stop),
        sink=FakeSink(),
        rebuild=lambda config: ([], True, 0),
    )

    assert "stale" not in (run_dir / "conn.jsonl").read_text(encoding="utf-8")


def test_restart_emits_only_windows_after_the_rebuilt_watermark(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "models"
    _write_model(root)
    _write_checksums(root)
    moment = math.floor(time.time() / 60) * 60.0
    seed = [
        normalize_event(_conn(moment - 600, "C1")),
        normalize_event(_conn(moment - 515, "C2")),
    ]

    def fake_score(detector, input_dir, model_dir, out_path):
        if detector == "D2":
            return [_detection(moment - 540), _detection(moment)]
        return []

    monkeypatch.setattr("ndr.stream.worker.score_snapshots", fake_score)
    entries = [
        json.dumps(_conn(moment - 60, "C3")),
        json.dumps(_conn(moment, "C4")),
    ]
    stop = threading.Event()
    sink = FakeSink()

    run_worker(
        _config(tmp_path, root),
        stop=stop,
        client=FakeRedis(entries, stop),
        sink=sink,
        rebuild=lambda config: (seed, True, 0),
        max_batches=1,
    )

    assert [event.snapshot_id for event in sink.detections] == [
        f"fs-{int(moment)}"
    ]


def test_rebuilt_backlog_is_skipped_without_counting_it_late(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "models"
    _write_model(root)
    _write_checksums(root)
    monkeypatch.setattr(
        "ndr.stream.worker.score_snapshots",
        lambda detector, input_dir, model_dir, out_path: [],
    )
    moment = math.floor(time.time() / 60) * 60.0
    seed = [normalize_event(_conn(moment - 1000, "C1"))]
    entries = [
        json.dumps(_conn(moment - 1200, "C2")),
        json.dumps(_conn(moment - 60, "C3")),
    ]
    stop = threading.Event()
    sink = FakeSink()

    run_worker(
        _config(tmp_path, root),
        stop=stop,
        client=FakeRedis(entries, stop),
        sink=sink,
        rebuild=lambda config: (seed, True, 0),
        max_batches=1,
    )

    assert sink.heartbeats[-1]["skipped_rebuilt"] == 1
    assert sink.heartbeats[-1]["dropped_late"] == 0


def test_late_arrival_past_the_emitted_end_is_not_stored_and_counted_once(
    tmp_path: Path,
) -> None:
    processor = _processor(tmp_path)
    try:
        for ts in range(0, 1601, 60):
            processor.ingest(normalize_event(_conn(float(ts), f"C{ts}")))
        dns = normalize_event(
            {
                "ts": 1400.0,
                "uid": "DNS-LATE",
                "id": {"orig_h": "10.0.0.1", "resp_h": "10.0.0.30"},
                "query": "late.example",
            }
        )

        status = processor.ingest(dns)

        assert status == "late"
        assert processor.dropped_late == 1
        processor.writer.flush()
        text = (processor.writer.run_dir / "dns.jsonl").read_text(
            encoding="utf-8"
        )
        assert "DNS-LATE" not in text
    finally:
        processor.close()


def test_window_waits_for_logs_that_arrive_within_the_lateness(
    tmp_path: Path,
) -> None:
    # Zeek logs an unanswered UDP probe about a minute after it was sent, long
    # after another flow opened a later minute. Its window must still hold it.
    processor = _processor(tmp_path)
    try:
        processor.ingest(normalize_event(_conn(1000.0, "OPEN")))
        processor.ingest(normalize_event(_conn(1085.0, "NEXT")))

        assert not processor.has_pending_scores
        assert processor.ingest(normalize_event(_conn(1010.0, "UDP"))) == "batch"
        assert processor.dropped_late == 0

        processor.ingest(normalize_event(_conn(1140.0, "CLOSES")))
        assert list(processor._pending_ends) == [1020.0]
    finally:
        processor.close()


def test_long_connection_arriving_at_close_is_accepted_once(
    tmp_path: Path,
) -> None:
    processor = _processor(tmp_path)
    try:
        for ts in range(0, 1601, 60):
            processor.ingest(normalize_event(_conn(float(ts), f"C{ts}")))
        long_conn = normalize_event(
            _conn(1000.0, "LONG", duration=600.0)
        )

        status = processor.ingest(long_conn)

        assert status == "feature"
        assert processor.dropped_late == 0
        processor.writer.flush()
        text = (processor.writer.run_dir / "conn.jsonl").read_text(
            encoding="utf-8"
        )
        assert text.count('"LONG"') == 1
    finally:
        processor.close()


def test_entry_is_acknowledged_only_after_its_batch_is_written(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "models"
    _write_model(root)
    _write_checksums(root)

    def fake_score(self, end):
        if end is None:
            return []
        return [_detection(end)]

    monkeypatch.setattr(
        "ndr.stream.worker._StreamProcessor._score", fake_score
    )
    timeline: list[tuple] = []
    entries = [
        json.dumps(_conn(1000.0, "C1")),
        json.dumps(_conn(1085.0, "C2")),
    ]
    stop = threading.Event()
    client = FakeRedis(entries, stop, timeline)
    sink = FakeSink(timeline)

    run_worker(
        _config(tmp_path, root),
        stop=stop,
        client=client,
        sink=sink,
        rebuild=lambda config: ([], True, 0),
        max_batches=1,
    )

    assert client.removed == entries
    first_index = timeline.index(("index", ["fs-1020"]))
    first_lrem = timeline.index(("lrem", entries[0]))
    assert first_index < first_lrem
    second_index = timeline.index(("index", ["fs-1140"]))
    second_lrem = timeline.index(("lrem", entries[1]))
    assert second_index < second_lrem


def test_scoring_failure_keeps_entries_queued(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "models"
    _write_model(root)
    _write_checksums(root)
    monkeypatch.setattr("ndr.stream.worker._SCORING_BACKOFF_SEC", 0.0)

    def boom(self, end):
        raise ValueError("bad feature")

    monkeypatch.setattr("ndr.stream.worker._StreamProcessor._score", boom)
    entries = [
        json.dumps(_conn(1000.0, "C1")),
        json.dumps(_conn(1085.0, "C2")),
    ]
    stop = threading.Event()
    client = FakeRedis(entries, stop)
    sink = FakeSink()

    run_worker(
        _config(tmp_path, root),
        stop=stop,
        client=client,
        sink=sink,
        rebuild=lambda config: ([], True, 0),
        max_batches=1,
    )

    assert client.removed == []
    assert sink.heartbeats[-1]["scoring_errors"] >= 1


def test_alert_identity_survives_activity_longer_than_an_hour() -> None:
    from ndr.stream.worker import _AlertIdentity

    identity = _AlertIdentity()
    recent: deque[DetectionEvent] = deque()
    ids: list[str] = []
    firsts: list[datetime] = []
    base = 1_800_000_000.0
    for minute in range(91):
        timestamp = base + minute * 60
        recent.append(_detection(timestamp))
        while (
            recent
            and timestamp - recent[0].timestamp.timestamp() > 3600.0
        ):
            recent.popleft()
        alerts = identity.stabilize(
            build_alerts(list(recent)), now=timestamp
        )
        assert len(alerts) == 1
        ids.append(alerts[0].alert_id)
        firsts.append(alerts[0].first_seen)

    assert len(set(ids)) == 1
    assert len(set(firsts)) == 1

    resumed = base + 91 * 60 + 3600
    recent.clear()
    recent.append(_detection(resumed))
    alerts = identity.stabilize(build_alerts(list(recent)), now=resumed)
    assert alerts[0].alert_id != ids[-1]


def test_load_models_refuses_an_unlisted_model_file(tmp_path: Path) -> None:
    root = tmp_path / "models"
    _write_model(root)
    _write_checksums(root)
    (root / "scan" / "extra.bin").write_bytes(b"unlisted")

    with pytest.raises(ValueError, match="not listed"):
        load_models(root)


def test_rebuild_uses_a_point_in_time_refreshes_it_and_deletes_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from ndr.stream.worker import _rebuild_events

    root = tmp_path / "models"
    _write_model(root)
    _write_checksums(root)
    monkeypatch.setattr("ndr.stream.worker._REBUILD_PAGE_SIZE", 2)
    calls: list[tuple[str, bytes]] = []
    deleted: list[tuple[str, bytes]] = []

    def conn(ts: float, uid: str) -> dict:
        return {
            "_source": {
                "ts": ts,
                "uid": uid,
                "id": {
                    "orig_h": "10.0.0.1",
                    "orig_p": 49152,
                    "resp_h": "10.0.0.2",
                    "resp_p": 443,
                },
                "proto": "tcp",
            },
            "sort": [ts, uid],
        }

    def fake_post(config, path, payload):
        calls.append((path, payload))
        if path.endswith("/_pit?keep_alive=1m"):
            return json.dumps({"id": "pit-1"}).encode("utf-8")
        if len([call for call in calls if call[0] == "_search"]) == 1:
            return json.dumps(
                {
                    "pit_id": "pit-2",
                    "hits": {"hits": [conn(10.0, "C1"), conn(20.0, "C2")]},
                }
            ).encode("utf-8")
        return json.dumps(
            {"hits": {"hits": [conn(30.0, "C3")]}}
        ).encode("utf-8")

    def fake_delete(config, path, payload):
        deleted.append((path, payload))
        return b"{}"

    monkeypatch.setattr("ndr.stream.worker.post_json", fake_post)
    monkeypatch.setattr("ndr.stream.worker.delete_json", fake_delete)

    events, ok, skipped = _rebuild_events(
        _rebuild_config(tmp_path, root),
        now=datetime(2026, 12, 12, 10, 5, tzinfo=UTC).timestamp(),
    )

    assert ok is True
    assert skipped == 0
    assert [event["uid"] for event in events] == ["C1", "C2", "C3"]
    assert calls[0][0] == "filebeat-*,logs-zeek.*/_pit?keep_alive=1m"
    first = json.loads(calls[1][1])
    assert calls[1][0] == "_search"
    assert first["pit"]["id"] == "pit-1"
    assert first["sort"] == [
        {"@timestamp": "asc"},
        {"_shard_doc": "asc"},
    ]
    assert "_id" not in json.dumps(first["sort"])
    second = json.loads(calls[2][1])
    assert second["pit"]["id"] == "pit-2"
    assert second["search_after"] == [20.0, "C2"]
    assert deleted == [("_pit", json.dumps({"id": "pit-2"}).encode("utf-8"))]


def test_mixed_late_and_in_order_arrivals_count_correctly(
    tmp_path: Path,
) -> None:
    processor = _processor(tmp_path)
    try:
        statuses = [
            processor.ingest(normalize_event(_conn(ts, f"C{int(ts)}")))
            for ts in (5000.0, 4000.0, 6000.0, 4500.0, 7000.0)
        ]

        assert statuses == ["batch", "late", "batch", "late", "batch"]
        assert processor.dropped_late == 2
        processor.writer.flush()
        text = (processor.writer.run_dir / "conn.jsonl").read_text(
            encoding="utf-8"
        )
        for uid in ("C5000", "C6000", "C7000"):
            assert uid in text
        for uid in ("C4000", "C4500"):
            assert uid not in text
        assert [
            event["uid"] for event in processor.state.snapshot(7000.0)
        ] == ["C5000", "C6000", "C7000"]
    finally:
        processor.close()


def test_scoring_failure_does_not_advance_detector_watermarks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from ndr.stream.worker import _StreamProcessor

    root = tmp_path / "models"
    (root / "anomaly").mkdir(parents=True)
    (root / "scan").mkdir(parents=True)
    processor = _StreamProcessor(
        _config(tmp_path, root),
        {"anomaly": root / "anomaly", "scan": root / "scan"},
    )
    start = 1140.0
    end = 1200.0
    processor.max_ts_seen = end
    processor._detector_scored["D1"] = start
    processor._detector_scored["D2"] = start
    processor._pending_ends.append(end)
    attempts = {"scan": 0}

    def fake(detector, input_dir, model_dir, out_path):
        if detector == "D2":
            attempts["scan"] += 1
            if attempts["scan"] == 1:
                raise ValueError("boom")
        return [
            _detection(end).model_copy(
                update={"snapshot_id": f"fs-{detector}"}
            )
        ]

    monkeypatch.setattr("ndr.stream.worker.score_snapshots", fake)
    try:
        with pytest.raises(ValueError, match="boom"):
            processor.drain_one()
        assert processor._detector_scored["D1"] == start
        assert processor._detector_scored["D2"] == start

        scored = processor.drain_one()

        assert sorted(event.snapshot_id for event in scored) == [
            "fs-D1",
            "fs-D2",
        ]
        assert processor._detector_scored["D1"] == end
        assert processor._detector_scored["D2"] == end
    finally:
        processor.close()


def test_startup_replays_processing_entries_after_the_rebuilt_watermark(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "models"
    _write_model(root)
    _write_checksums(root)
    monkeypatch.setattr(
        "ndr.stream.worker.score_snapshots",
        lambda detector, input_dir, model_dir, out_path: [],
    )
    moment = math.floor(time.time() / 60) * 60.0
    seed = [normalize_event(_conn(moment - 600, "C1"))]
    old = json.dumps(_conn(moment - 1200, "OLD"))
    new = json.dumps(_conn(moment - 300, "NEW"))
    stop = threading.Event()
    client = FakeRedis([], stop, processing=[new, old])
    sink = FakeSink()

    run_worker(
        _config(tmp_path, root),
        stop=stop,
        client=client,
        sink=sink,
        rebuild=lambda config: (seed, True, 0),
        max_batches=1,
    )

    assert sink.heartbeats[-1]["skipped_rebuilt"] == 1
    assert client.removed == [old, new]
    text = (
        tmp_path / "work" / "scoring" / "runs" / "stream" / "conn.jsonl"
    ).read_text(encoding="utf-8")
    assert '"NEW"' in text
    assert '"OLD"' not in text


def test_long_connection_absent_from_rebuilt_uids_is_not_skipped(
    tmp_path: Path,
) -> None:
    processor = _processor(tmp_path)
    try:
        processor.seed(
            [normalize_event(_conn(1000.0, "C1"))], now=1000.0
        )
        assert processor.rebuilt_uids == {"C1"}

        long_conn = normalize_event(
            _conn(800.0, "NEWLONG", duration=600.0)
        )
        assert processor.ingest(long_conn) == "feature"
        assert processor.skipped_rebuilt == 0

        duplicate = normalize_event(_conn(900.0, "C1"))
        assert processor.ingest(duplicate) == "skipped"
        assert processor.skipped_rebuilt == 1
        processor.writer.flush()
        text = (processor.writer.run_dir / "conn.jsonl").read_text(
            encoding="utf-8"
        )
        assert '"NEWLONG"' in text
    finally:
        processor.close()


def test_long_connection_uid_only_matters_for_conn_records(
    tmp_path: Path,
) -> None:
    processor = _processor(tmp_path)
    try:
        ssl_session = normalize_event(
            {
                "ts": 805.0,
                "uid": "CLONG",
                "id": {
                    "orig_h": "10.0.0.1",
                    "orig_p": 49152,
                    "resp_h": "10.0.0.2",
                    "resp_p": 443,
                },
                "ja3": "deadbeef",
                "server_name": "example.test",
            }
        )
        processor.seed(
            [normalize_event(_conn(1000.0, "C1")), ssl_session],
            now=1000.0,
        )

        assert processor.rebuilt_uids == {"C1"}
        long_conn = normalize_event(
            _conn(800.0, "CLONG", duration=600.0)
        )

        assert processor.ingest(long_conn) == "feature"
        assert processor.skipped_rebuilt == 0
        processor.writer.flush()
        text = (processor.writer.run_dir / "conn.jsonl").read_text(
            encoding="utf-8"
        )
        assert text.count('"CLONG"') == 1
    finally:
        processor.close()


class FlakyLrangeRedis(FakeRedis):
    def __init__(self, *args, failures: int = 2, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self.failures = failures
        self.lrange_calls = 0

    def lrange(self, key: str) -> list[str]:
        self.lrange_calls += 1
        if self.lrange_calls <= self.failures:
            raise OSError("redis down")
        return super().lrange(key)


def test_processing_list_scan_retries_until_redis_answers(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    root = tmp_path / "models"
    _write_model(root)
    _write_checksums(root)
    monkeypatch.setattr(
        "ndr.stream.worker.score_snapshots",
        lambda detector, input_dir, model_dir, out_path: [],
    )
    from ndr.stream import worker as worker_module

    assert worker_module._REPLAY_RETRY_SEC == 5.0
    monkeypatch.setattr("ndr.stream.worker._REPLAY_RETRY_SEC", 0.0)
    moment = math.floor(time.time() / 60) * 60.0
    seed = [normalize_event(_conn(moment - 600, "C1"))]
    new = json.dumps(_conn(moment - 60, "NEW"))
    stop = threading.Event()
    client = FlakyLrangeRedis(
        [], stop, processing=[new], failures=2
    )
    sink = FakeSink()

    with caplog.at_level(logging.INFO, logger="ndr.stream.worker"):
        run_worker(
            _config(tmp_path, root),
            stop=stop,
            client=client,
            sink=sink,
            rebuild=lambda config: (seed, True, 0),
            max_batches=1,
        )

    assert client.lrange_calls == 3
    assert sink.heartbeats, "the retry loop must keep the heartbeat alive"
    assert any(
        "attempt 3" in record.message for record in caplog.records
    )
    assert client.removed == [new]
    text = (
        tmp_path / "work" / "scoring" / "runs" / "stream" / "conn.jsonl"
    ).read_text(encoding="utf-8")
    assert '"NEW"' in text


def test_rebuild_degrades_on_a_non_object_search_response(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from ndr.stream.worker import _rebuild_events

    root = tmp_path / "models"
    _write_model(root)
    _write_checksums(root)
    monkeypatch.setattr("ndr.stream.worker._REBUILD_PAGE_SIZE", 2)
    deleted: list[bytes] = []
    searches = {"count": 0}

    def conn(ts: float, uid: str) -> dict:
        return {
            "_source": {
                "ts": ts,
                "uid": uid,
                "id": {
                    "orig_h": "10.0.0.1",
                    "orig_p": 49152,
                    "resp_h": "10.0.0.2",
                    "resp_p": 443,
                },
                "proto": "tcp",
            },
            "sort": [ts, uid],
        }

    def fake_post(config, path, payload):
        if path.endswith("/_pit?keep_alive=1m"):
            return json.dumps({"id": "pit-1"}).encode("utf-8")
        searches["count"] += 1
        if searches["count"] == 1:
            return json.dumps(
                {"hits": {"hits": [conn(10.0, "C1"), conn(20.0, "C2")]}}
            ).encode("utf-8")
        return b"[]"

    def fake_delete(config, path, payload):
        deleted.append(payload)
        return b"{}"

    monkeypatch.setattr("ndr.stream.worker.post_json", fake_post)
    monkeypatch.setattr("ndr.stream.worker.delete_json", fake_delete)

    events, ok, skipped = _rebuild_events(
        _rebuild_config(tmp_path, root),
        now=datetime(2026, 12, 12, 10, 5, tzinfo=UTC).timestamp(),
    )

    assert ok is False
    assert skipped == 0
    assert [event["uid"] for event in events] == ["C1", "C2"]
    assert deleted == [json.dumps({"id": "pit-1"}).encode("utf-8")]

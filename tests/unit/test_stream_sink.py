from __future__ import annotations

import hashlib
import http.client
import json
import socket
import time
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from ndr.contracts import (
    AlertEvent,
    DetectionEvent,
    Entity,
    ModelInfo,
    ResponseRecommendation,
    RuleInfo,
    TopFeature,
    Window,
)
from ndr.elk import ElkConfig
from ndr.stream.sink import (
    ALERTS_INDEX,
    DETECTIONS_INDEX,
    HEALTH_INDEX,
    RAW_HISTORY_INDEX,
    ElasticSink,
    detection_doc_id,
)

MOMENT = datetime(2026, 12, 12, 10, 0, tzinfo=timezone.utc)


def _detection(offset_sec: int = 0) -> DetectionEvent:
    start = MOMENT + timedelta(seconds=offset_sec)
    return DetectionEvent(
        timestamp=start,
        rule=RuleInfo(id="NDR-ML-ANOM-001", name="ML Anomaly", version="0.1.0"),
        model=ModelInfo(name="anomaly_iforest", version="0.1.0", type="anomaly"),
        score=0.9,
        threshold=0.8,
        is_alert=True,
        top_features=[TopFeature(name="a", value=1.0, z=2.0)],
        entity=Entity(
            type="host_pair",
            src_ip="10.0.0.1",
            dst_ip="10.0.0.2",
            dst_port=443,
        ),
        window=Window(start=start, end=start + timedelta(seconds=60), size_sec=60),
        uids=["C1"],
        snapshot_id=f"fs-{offset_sec}",
    )


def _alert() -> AlertEvent:
    return AlertEvent(
        timestamp=MOMENT,
        alert_id="alrt-test",
        risk=90,
        level="critical",
        entities={"src_ip": "10.0.0.1"},
        evidence={"detections": ["fs-0"]},
        response=ResponseRecommendation(recommended="monitor"),
    )


class _Response:
    status = 200

    def __init__(self, body: bytes) -> None:
        self._body = body

    def __enter__(self) -> "_Response":
        return self

    def __exit__(self, *args: object) -> bool:
        return False

    def read(self) -> bytes:
        return self._body


class FakeES:
    """In-memory Elasticsearch bulk endpoint used instead of the network."""

    def __init__(self) -> None:
        self.available = True
        self.docs: dict[str, dict[str, dict]] = {}
        self.bulk_calls: list[list[tuple[str, str, dict]]] = []
        self.reject_status: dict[str, int] = {}
        self.raises: BaseException | None = None

    def config(self, **overrides: object) -> ElkConfig:
        values: dict[str, object] = {"url": "https://elk:9200", "api_key": "secret"}
        values.update(overrides)
        return ElkConfig(**values)  # type: ignore[arg-type]

    def down_config(self, **overrides: object) -> ElkConfig:
        self.available = False
        return self.config(**overrides)

    def up(self) -> None:
        self.available = True

    def documents(self, index: str) -> dict[str, dict]:
        return self.docs.get(index, {})

    def urlopen(self, request, context=None, timeout=None):
        if self.raises is not None:
            raise self.raises
        if not self.available:
            raise urllib.error.URLError(ConnectionRefusedError(111, "refused"))
        path = request.full_url.split("elk:9200", 1)[1]
        if not path.startswith("/_bulk"):
            raise AssertionError(
                f"unexpected Elasticsearch request: {request.full_url}"
            )
        return _Response(self._bulk(request.data))

    def _bulk(self, data: bytes) -> bytes:
        lines = [json.loads(line) for line in data.decode().splitlines() if line]
        assert len(lines) % 2 == 0, "bulk body must be action/document pairs"
        entries = [
            (lines[i]["index"]["_index"], lines[i]["index"]["_id"], lines[i + 1])
            for i in range(0, len(lines), 2)
        ]
        self.bulk_calls.append(entries)
        items = []
        errors = False
        for index, doc_id, doc in entries:
            status = self.reject_status.get(doc_id)
            if status is not None:
                errors = True
                items.append(
                    {
                        "index": {
                            "_index": index,
                            "_id": doc_id,
                            "status": status,
                            "error": {"type": "mapper_parsing_exception"},
                        }
                    }
                )
            else:
                self.docs.setdefault(index, {})[doc_id] = doc
                items.append(
                    {
                        "index": {
                            "_index": index,
                            "_id": doc_id,
                            "status": 201,
                            "result": "created",
                        }
                    }
                )
        return json.dumps({"took": 1, "errors": errors, "items": items}).encode()


@pytest.fixture()
def fake_es(monkeypatch: pytest.MonkeyPatch) -> FakeES:
    fake = FakeES()
    monkeypatch.setattr(urllib.request, "urlopen", fake.urlopen)
    return fake


@pytest.fixture()
def stream_event() -> DetectionEvent:
    return _detection()


def test_doc_id_is_stable_and_level_scoped(stream_event: DetectionEvent) -> None:
    assert detection_doc_id(stream_event) == detection_doc_id(stream_event)
    assert detection_doc_id(stream_event, level="suspicion") != detection_doc_id(
        stream_event, level="confirmed"
    )


def test_doc_id_matches_decided_key(stream_event: DetectionEvent) -> None:
    entity = stream_event.entity
    key = (
        f"{stream_event.rule.id}|{entity.type}|{entity.src_ip}|{entity.dst_ip}|"
        f"{entity.dst_port}|{stream_event.window.start.isoformat()}|confirmed"
    )
    expected = hashlib.sha256(key.encode("utf-8")).hexdigest()[:32]
    assert detection_doc_id(stream_event, level="confirmed") == expected


def test_index_detections_uses_bulk_ids(
    tmp_path: Path, fake_es: FakeES, stream_event: DetectionEvent
) -> None:
    sink = ElasticSink(fake_es.config(), tmp_path / "spool")

    assert sink.index_detections([stream_event]) == 1

    (index, doc_id, doc) = fake_es.bulk_calls[0][0]
    assert index == DETECTIONS_INDEX
    assert doc_id == detection_doc_id(stream_event)
    assert doc["@timestamp"] == doc["timestamp"]
    assert doc["snapshot_id"] == "fs-0"
    assert "ndr.level" not in doc
    assert list(fake_es.documents(DETECTIONS_INDEX)) == [doc_id]


def test_ml_warmup_history_retries_without_spooling_raw_records(
    tmp_path: Path, fake_es: FakeES,
) -> None:
    spool = tmp_path / "spool"
    sink = ElasticSink(fake_es.down_config(), spool, ml_only=True)
    event = {"ts": MOMENT.timestamp(), "uid": "C7", "_ndr_log_type": "conn",
             "id.orig_h": "192.0.2.1", "id.resp_h": "192.0.2.2"}
    assert not sink.index_history([event])
    assert sink.spool_pending == 0
    fake_es.up()
    restarted = ElasticSink(fake_es.config(), spool, ml_only=True)
    assert restarted.index_history([event])
    assert restarted.index_history([event])
    stored, = fake_es.documents(RAW_HISTORY_INDEX).values()
    assert stored["@timestamp"] == "2026-12-12T10:00:00Z"
    assert json.loads(stored["record"]) == event


def test_ml_alert_spool_preserves_update_order_and_stamps_late_delivery(
    tmp_path: Path, fake_es: FakeES,
) -> None:
    spool = tmp_path / "spool"
    sink = ElasticSink(fake_es.down_config(), spool, ml_only=True)
    alert = _alert()
    assert sink.index_alerts([alert]) == 0
    saved = next(spool.glob("*.jsonl")).read_text(encoding="utf-8")
    first_stamp = json.loads(saved)["doc"]["event"]["ingested"]
    fake_es.up()
    updated = alert.model_copy(update={"count": 2})
    assert sink.index_alerts([updated]) == 0
    assert sink.flush_spool() == 2
    doc = fake_es.documents(ALERTS_INDEX)[alert.alert_id]
    assert doc["alert"]["count"] == 2
    assert doc["event"]["ingested"] > first_stamp
    assert doc["event"]["created"] == first_stamp
    assert "ndr.risk" not in doc


def test_level_is_part_of_the_detection_doc_id(
    tmp_path: Path, fake_es: FakeES, stream_event: DetectionEvent
) -> None:
    sink = ElasticSink(fake_es.config(), tmp_path / "spool")

    assert sink.index_detections([stream_event], level="confirmed") == 1

    (_, doc_id, doc) = fake_es.bulk_calls[0][0]
    assert doc_id == detection_doc_id(stream_event, level="confirmed")
    assert doc["ndr.level"] == "confirmed"


def test_resending_a_detection_overwrites_same_document(
    tmp_path: Path, fake_es: FakeES, stream_event: DetectionEvent
) -> None:
    sink = ElasticSink(fake_es.config(), tmp_path / "spool")

    assert sink.index_detections([stream_event]) == 1
    assert sink.index_detections([stream_event]) == 1

    assert len(fake_es.documents(DETECTIONS_INDEX)) == 1


def test_es_failure_spools_and_flush_replays(
    tmp_path: Path, fake_es: FakeES, stream_event: DetectionEvent
) -> None:
    spool_dir = tmp_path / "spool"
    sink = ElasticSink(fake_es.down_config(), spool_dir)
    assert sink.index_detections([stream_event]) == 0
    spooled = list(spool_dir.glob("*.jsonl"))
    assert len(spooled) == 1
    fake_es.up()
    assert sink.flush_spool() == 1
    assert fake_es.documents(DETECTIONS_INDEX)
    assert list(spool_dir.glob("*.jsonl")) == []


def test_spooled_line_keeps_index_and_doc_id(
    tmp_path: Path, fake_es: FakeES, stream_event: DetectionEvent
) -> None:
    spool_dir = tmp_path / "spool"
    sink = ElasticSink(fake_es.down_config(), spool_dir)

    assert sink.index_detections([stream_event]) == 0

    record = json.loads(next(iter(spool_dir.glob("*.jsonl"))).read_text())
    assert record["index"] == {
        "_index": DETECTIONS_INDEX,
        "_id": detection_doc_id(stream_event),
    }
    assert record["doc"]["snapshot_id"] == "fs-0"


def test_spool_files_replay_oldest_first(
    tmp_path: Path, fake_es: FakeES
) -> None:
    spool_dir = tmp_path / "spool"
    sink = ElasticSink(fake_es.down_config(), spool_dir)
    first, second = _detection(0), _detection(60)

    assert sink.index_detections([first]) == 0
    assert sink.index_detections([second]) == 0
    assert len(list(spool_dir.glob("*.jsonl"))) == 2

    fake_es.up()
    assert sink.flush_spool() == 2

    replayed = [entry[1] for call in fake_es.bulk_calls for entry in call]
    assert replayed == [
        detection_doc_id(first),
        detection_doc_id(second),
    ]


def test_flush_keeps_spool_while_transport_is_down(
    tmp_path: Path, fake_es: FakeES, stream_event: DetectionEvent
) -> None:
    spool_dir = tmp_path / "spool"
    sink = ElasticSink(fake_es.down_config(), spool_dir)
    assert sink.index_detections([stream_event]) == 0
    assert sink.flush_spool() == 0
    assert len(list(spool_dir.glob("*.jsonl"))) == 1


def test_partial_bulk_failure_returns_accepted_and_respools(
    tmp_path: Path, fake_es: FakeES
) -> None:
    accepted_event, rejected_event = _detection(0), _detection(60)
    fake_es.reject_status = {detection_doc_id(rejected_event): 503}
    spool_dir = tmp_path / "spool"
    sink = ElasticSink(fake_es.config(), spool_dir)

    assert sink.index_detections([accepted_event, rejected_event]) == 1

    assert list(fake_es.documents(DETECTIONS_INDEX)) == [
        detection_doc_id(accepted_event)
    ]
    [spooled] = list(spool_dir.glob("*.jsonl"))
    records = [json.loads(line) for line in spooled.read_text().splitlines()]
    assert [record["index"]["_id"] for record in records] == [
        detection_doc_id(rejected_event)
    ]


def test_flush_retries_rejected_documents(tmp_path: Path, fake_es: FakeES) -> None:
    event = _detection()
    fake_es.reject_status = {detection_doc_id(event): 503}
    spool_dir = tmp_path / "spool"
    sink = ElasticSink(fake_es.config(), spool_dir)
    assert sink.index_detections([event]) == 0
    [spooled] = list(spool_dir.glob("*.jsonl"))

    assert sink.flush_spool() == 0
    assert spooled.exists()

    fake_es.reject_status.clear()
    assert sink.flush_spool() == 1
    assert not spooled.exists()
    assert fake_es.documents(DETECTIONS_INDEX)


def test_permanently_rejected_document_is_dead_lettered(
    tmp_path: Path, fake_es: FakeES, stream_event: DetectionEvent
) -> None:
    spool = tmp_path / "spool"
    sink = ElasticSink(fake_es.config(), spool)
    fake_es.reject_status = {detection_doc_id(stream_event): 400}

    assert sink.index_detections([stream_event]) == 0

    assert sink.spool_pending == 0
    assert sink.dead_letters == 1
    [dead] = list((spool / "dead").glob("*.jsonl"))
    record = json.loads(dead.read_text())
    assert record["index"]["_id"] == detection_doc_id(stream_event)


def test_permanent_rejection_does_not_block_later_spool_files(
    tmp_path: Path, fake_es: FakeES
) -> None:
    bad, good = _detection(0), _detection(60)
    spool = tmp_path / "spool"
    sink = ElasticSink(fake_es.down_config(), spool)
    assert sink.index_detections([bad]) == 0
    assert sink.index_detections([good]) == 0

    fake_es.up()
    fake_es.reject_status = {detection_doc_id(bad): 400}
    assert sink.flush_spool() == 1

    assert list(spool.glob("*.jsonl")) == []
    assert list(fake_es.documents(DETECTIONS_INDEX)) == [detection_doc_id(good)]
    [dead] = list((spool / "dead").glob("*.jsonl"))
    assert json.loads(dead.read_text())["index"]["_id"] == detection_doc_id(bad)


@pytest.mark.parametrize(
    "error",
    [
        TimeoutError("timed out"),
        http.client.RemoteDisconnected("remote closed"),
    ],
    ids=["timeout", "remote-disconnected"],
)
def test_transport_errors_spool_and_flush(
    tmp_path: Path,
    fake_es: FakeES,
    stream_event: DetectionEvent,
    error: BaseException,
) -> None:
    spool = tmp_path / "spool"
    sink = ElasticSink(fake_es.config(), spool)
    fake_es.raises = error

    assert sink.index_detections([stream_event]) == 0
    assert len(list(spool.glob("*.jsonl"))) == 1

    fake_es.raises = None
    assert sink.flush_spool() == 1
    assert fake_es.documents(DETECTIONS_INDEX)


def test_partial_flush_keeps_only_retryable_entries(
    tmp_path: Path, fake_es: FakeES
) -> None:
    accepted, retry = _detection(0), _detection(60)
    spool = tmp_path / "spool"
    sink = ElasticSink(fake_es.down_config(), spool)
    assert sink.index_detections([accepted, retry]) == 0
    [spooled] = list(spool.glob("*.jsonl"))

    fake_es.up()
    fake_es.reject_status = {detection_doc_id(retry): 503}
    assert sink.flush_spool() == 1

    assert spooled.exists()
    records = [json.loads(line) for line in spooled.read_text().splitlines()]
    assert [record["index"]["_id"] for record in records] == [
        detection_doc_id(retry)
    ]
    assert list(fake_es.documents(DETECTIONS_INDEX)) == [
        detection_doc_id(accepted)
    ]


def test_unreadable_spool_file_moves_to_dead_without_raising(
    tmp_path: Path, fake_es: FakeES
) -> None:
    spool = tmp_path / "spool"
    spool.mkdir()
    (spool / "20260101T000000000000Z-1.jsonl").write_text('{"index": ')
    good_path = spool / "20260101T000000010000Z-1.jsonl"
    good_path.write_text(
        json.dumps(
            {
                "index": {"_index": DETECTIONS_INDEX, "_id": "good-1"},
                "doc": {"snapshot_id": "good-1"},
            }
        )
        + "\n"
    )
    sink = ElasticSink(fake_es.config(), spool)

    assert sink.flush_spool() == 1

    assert list(spool.glob("*.jsonl")) == []
    [dead] = list((spool / "dead").glob("*.jsonl"))
    assert dead.read_text().startswith('{"index": ')
    assert list(fake_es.documents(DETECTIONS_INDEX)) == ["good-1"]


def test_spool_and_dead_letter_counts(
    tmp_path: Path, fake_es: FakeES, stream_event: DetectionEvent
) -> None:
    spool = tmp_path / "spool"
    sink = ElasticSink(fake_es.down_config(), spool)

    assert sink.index_detections([stream_event]) == 0
    assert sink.spool_pending == 1
    assert sink.dead_letters == 0

    fake_es.up()
    fake_es.reject_status = {detection_doc_id(stream_event): 400}
    assert sink.flush_spool() == 0
    assert sink.spool_pending == 0
    assert sink.dead_letters == 1


def test_index_alerts_uses_alert_id_and_alerts_index(
    tmp_path: Path, fake_es: FakeES
) -> None:
    sink = ElasticSink(fake_es.config(), tmp_path / "spool")

    assert sink.index_alerts([_alert()]) == 1

    (index, doc_id, doc) = fake_es.bulk_calls[0][0]
    assert index == ALERTS_INDEX
    assert doc_id == "alrt-test"
    assert doc["@timestamp"] == "2026-12-12T10:00:00Z"
    assert doc["ndr.alert_id"] == "alrt-test"
    assert doc["event"]["kind"] == "alert"
    assert doc["source"]["ip"] == "10.0.0.1"


def test_repeated_alerts_keep_first_ingest_and_skip_unchanged(
    tmp_path: Path, fake_es: FakeES
) -> None:
    sink = ElasticSink(fake_es.config(), tmp_path / "spool")
    alert = _alert()

    assert sink.index_alerts([alert]) == 1
    first = fake_es.bulk_calls[0][0][2]
    assert sink.index_alerts([alert]) == 0
    assert len(fake_es.bulk_calls) == 1

    changed = alert.model_copy(
        update={
            "count": 2,
            "last_seen": MOMENT + timedelta(seconds=60),
        }
    )
    assert sink.index_alerts([changed]) == 1
    second = fake_es.bulk_calls[1][0][2]
    assert second["event"]["ingested"] == first["event"]["ingested"]
    assert second["alert"]["count"] == 2

    # A restarted sink reads the persisted map: the unchanged document stays
    # skipped and a content change keeps the original ingestion time.
    restarted = ElasticSink(fake_es.config(), tmp_path / "spool")
    assert restarted.index_alerts([changed]) == 0
    assert len(fake_es.bulk_calls) == 2
    changed_again = changed.model_copy(
        update={
            "count": 3,
            "last_seen": MOMENT + timedelta(seconds=120),
        }
    )
    assert restarted.index_alerts([changed_again]) == 1
    third = fake_es.bulk_calls[2][0][2]
    assert third["event"]["ingested"] == first["event"]["ingested"]


def test_rising_risk_restamps_ingest_and_same_risk_keeps_it(
    tmp_path: Path, fake_es: FakeES
) -> None:
    sink = ElasticSink(fake_es.config(), tmp_path / "spool")
    rule_only = _alert().model_copy(update={"risk": 50, "level": "medium"})

    assert sink.index_alerts([rule_only]) == 1
    first = fake_es.bulk_calls[0][0][2]["event"]["ingested"]

    time.sleep(0.005)
    escalated = rule_only.model_copy(
        update={
            "risk": 80,
            "level": "high",
            "count": 2,
            "last_seen": MOMENT + timedelta(seconds=60),
        }
    )
    assert sink.index_alerts([escalated]) == 1
    second = fake_es.bulk_calls[1][0][2]["event"]["ingested"]
    assert second != first

    same_risk = escalated.model_copy(
        update={
            "count": 3,
            "last_seen": MOMENT + timedelta(seconds=120),
        }
    )
    assert sink.index_alerts([same_risk]) == 1
    third = fake_es.bulk_calls[2][0][2]["event"]["ingested"]
    assert third == second


def test_alert_failure_spools_and_replays(tmp_path: Path, fake_es: FakeES) -> None:
    spool_dir = tmp_path / "spool"
    sink = ElasticSink(fake_es.down_config(), spool_dir)

    assert sink.index_alerts([_alert()]) == 0
    [spooled] = list(spool_dir.glob("*.jsonl"))
    record = json.loads(spooled.read_text())
    assert record["index"]["_index"] == ALERTS_INDEX

    fake_es.up()
    assert sink.flush_spool() == 1
    assert list(fake_es.documents(ALERTS_INDEX)) == ["alrt-test"]


def test_heartbeat_uses_host_minute_id_and_unchanged_payload(
    tmp_path: Path, fake_es: FakeES
) -> None:
    sink = ElasticSink(fake_es.config(), tmp_path / "spool")
    payload = {"ts": 600.0, "lag": 3, "rebuilt_events": 0}

    sink.heartbeat(payload)

    (index, doc_id, doc) = fake_es.bulk_calls[0][0]
    assert index == HEALTH_INDEX
    assert doc_id == f"{socket.gethostname()}|10"
    assert doc == payload


def test_empty_input_never_touches_the_network(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        urllib.request,
        "urlopen",
        lambda *args, **kwargs: pytest.fail("unexpected network call"),
    )
    sink = ElasticSink(
        ElkConfig(url="https://elk:9200", api_key="secret"), tmp_path / "spool"
    )

    assert sink.index_detections([]) == 0
    assert sink.index_alerts([]) == 0
    assert sink.flush_spool() == 0
    assert sink.spool_pending == 0
    assert sink.dead_letters == 0


def test_spool_file_name_is_utc_timestamp_and_pid(
    tmp_path: Path, fake_es: FakeES, stream_event: DetectionEvent
) -> None:
    spool_dir = tmp_path / "spool"
    sink = ElasticSink(fake_es.down_config(), spool_dir)

    assert sink.index_detections([stream_event]) == 0

    [spooled] = list(spool_dir.glob("*.jsonl"))
    stamp, pid = spooled.stem.split("-")
    assert stamp.endswith("Z") and len(stamp) == 22
    assert int(pid) > 0


def test_spool_counters_tolerate_binary_lines(tmp_path: Path) -> None:
    spool = tmp_path / "spool"
    spool.mkdir()
    (spool / "live.jsonl").write_bytes(b'{"a": 1}\n\xff\xfe\n\n')
    dead = spool / "dead"
    dead.mkdir()
    (dead / "quarantine.jsonl").write_bytes(b'\xff\n{"b": 2}\n')

    sink = ElasticSink(
        ElkConfig(url="https://elk:9200", api_key="secret"), spool
    )

    assert sink.spool_pending == 2
    assert sink.dead_letters == 2

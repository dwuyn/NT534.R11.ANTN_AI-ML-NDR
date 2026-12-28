from __future__ import annotations

import json
import threading
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

from ndr.contracts import AlertEvent, Mitre, ResponseRecommendation
from ndr.elk import ElkConfig
from ndr.llm.es_consumer import (
    ALERTS_INDEX,
    RAW_INDEX,
    TRIAGE_INDEX,
    AlertDocError,
    AlertEnvelope,
    error_doc_id,
    fetch_raw_records,
    lookup_rule_refs,
    match_rule_document,
    parse_alert_document,
)
from ndr.llm.guardrail import validate_provider_output
from ndr.llm.minimization import (
    minimize_alert,
    minimize_rule_refs,
    playbook_for,
)
from ndr.llm.provider import (
    MockProvider,
    OpenAICompatibleProvider,
    TriageProvider,
    TriageRequest,
)
from ndr.llm.rag import PLAYBOOKS
from ndr.llm.triage_state import TriageState
from ndr.llm.worker import (
    DEFAULT_LOCAL_BASE_URL,
    TriageWorker,
    WorkerConfig,
    build_parser,
    build_provider,
    is_loopback_url,
    main,
    validate_provider_egress,
)
from ndr.stream.sink import alert_doc

MOMENT = datetime(2026, 12, 21, 10, 0, tzinfo=timezone.utc)


def _event(
    alert_id: str = "alrt-1",
    *,
    scenario: str = "port_scan",
    level: str = "high",
    risk: int = 90,
    evidence: dict[str, list[str]] | None = None,
    entities: dict[str, str] | None = None,
    reasons: list[str] | None = None,
) -> AlertEvent:
    return AlertEvent(
        timestamp=MOMENT,
        first_seen=MOMENT - timedelta(seconds=30),
        last_seen=MOMENT,
        alert_id=alert_id,
        risk=risk,
        level=level,
        confidence=0.95,
        reasons=reasons or ["ml_port_scan"],
        scenario=scenario,
        entities=entities
        or {"src_ip": "192.168.217.132", "dst_ip": "192.168.217.10", "dst_port": "443"},
        evidence=evidence
        or {
            "detections": ["fs-1", "fs-2"],
            "uids": ["C-1", "C-2"],
            "models": ["scan_lgbm"],
            "rules": ["NDR-ML-SCAN-001"],
            "anomaly_detections": [],
        },
        mitre=Mitre(tactic=["TA0007"], technique=["T1046"]),
        response=ResponseRecommendation(recommended="notify_and_request_approval"),
    )


def _doc(
    alert: AlertEvent,
    *,
    ingested: str = "2026-12-21T10:00:01.000000Z",
    module: str = "ndr-ml",
) -> dict[str, Any]:
    document = alert_doc(alert, ingested=ingested)
    document["event"]["module"] = module
    return document


class _Response:
    status = 200

    def __init__(self, body: bytes) -> None:
        self._body = body

    def read(self) -> bytes:
        return self._body

    def __enter__(self) -> "_Response":
        return self

    def __exit__(self, *args: object) -> bool:
        return False


class FakeES:
    """Minimal in-memory Elasticsearch double (search + bulk only)."""

    def __init__(self, *, base_url: str = "https://elk:9200") -> None:
        self.base_url = base_url
        self.docs: dict[str, dict[str, dict[str, Any]]] = {
            ALERTS_INDEX: {},
            TRIAGE_INDEX: {},
        }
        self.search_requests: list[tuple[str, dict[str, Any]]] = []
        self.bulk_calls: list[list[tuple[str, str, dict[str, Any]]]] = []
        self.fail_bulk = False
        self.fail_search = False
        self.reject_ids: dict[str, int] = {}
        self.rule_hits: list[dict[str, Any]] = []
        self.rule_error: Exception | None = None
        self.raw_records: list[dict[str, Any]] = []
        self.urlopen_calls = 0

    @property
    def config(self) -> ElkConfig:
        return ElkConfig(url=self.base_url, api_key="secret")

    def put_alert(self, doc_id: str, document: dict[str, Any]) -> None:
        self.docs.setdefault(ALERTS_INDEX, {})[doc_id] = document

    def triage_docs(self) -> dict[str, dict[str, Any]]:
        return self.docs.setdefault(TRIAGE_INDEX, {})

    def urlopen(self, request, context=None, timeout=None):
        self.urlopen_calls += 1
        path = request.full_url.split(self.base_url, 1)[1]
        if self.fail_bulk and path.startswith("/_bulk"):
            raise urllib.error.URLError(ConnectionRefusedError(111, "refused"))
        if self.fail_search and path.endswith("/_search"):
            raise urllib.error.URLError(ConnectionRefusedError(111, "refused"))
        if path.startswith("/_bulk"):
            return _Response(self._bulk(request.data))
        if path.endswith("/_search"):
            index = path[1:].split("/_search", 1)[0]
            body = json.loads(request.data or b"{}")
            self.search_requests.append((index, body))
            if index == ALERTS_INDEX:
                return _Response(self._search_alerts(body))
            if index == RAW_INDEX:
                return _Response(self._search_raw(body))
            if index not in {ALERTS_INDEX, TRIAGE_INDEX}:
                if self.rule_error is not None:
                    raise urllib.error.URLError("forbidden")
                return _Response(
                    json.dumps({"hits": {"hits": list(self.rule_hits)}}).encode()
                )
        raise AssertionError(f"unexpected Elasticsearch request: {request.full_url}")

    def _search_raw(self, body: dict[str, Any]) -> bytes:
        span = body["query"]["range"]["@timestamp"]
        start, end = (
            datetime.fromisoformat(span[key]).timestamp() for key in ("gte", "lt")
        )
        found = [r for r in self.raw_records if start <= r["ts"] < end]
        hits = [{"_source": {"record": json.dumps(r)}} for r in found[: body["size"]]]
        return json.dumps({"hits": {"hits": hits}}).encode()

    def _search_alerts(self, body: dict[str, Any]) -> bytes:
        docs = self.docs.get(ALERTS_INDEX, {})
        size = int(body.get("size", 10))
        search_after = body.get("search_after")

        def key(item: tuple[str, dict[str, Any]]) -> tuple[str, str]:
            doc_id, doc = item
            event = doc.get("event") if isinstance(doc.get("event"), dict) else {}
            alert = doc.get("alert") if isinstance(doc.get("alert"), dict) else {}
            ingested = event.get("ingested")
            alert_id = alert.get("id")
            return (
                ingested if isinstance(ingested, str) else "",
                alert_id if isinstance(alert_id, str) else doc_id,
            )

        items = [
            (doc_id, doc)
            for doc_id, doc in docs.items()
            if isinstance(doc.get("event"), dict)
            and doc["event"].get("module") == "ndr-ml"
        ]
        items.sort(key=key)
        if isinstance(search_after, list) and len(search_after) >= 2:
            after = (str(search_after[0]), str(search_after[1]))
            items = [item for item in items if key(item) > after]
        hits = []
        for doc_id, doc in items[:size]:
            hits.append(
                {
                    "_index": ALERTS_INDEX,
                    "_id": doc_id,
                    "_source": doc,
                    "sort": list(key((doc_id, doc))),
                }
            )
        return json.dumps({"hits": {"hits": hits}}).encode()

    def _bulk(self, data: bytes) -> bytes:
        lines = [json.loads(line) for line in data.decode().splitlines() if line]
        assert len(lines) % 2 == 0
        entries = [
            (lines[i]["index"]["_index"], lines[i]["index"]["_id"], lines[i + 1])
            for i in range(0, len(lines), 2)
        ]
        self.bulk_calls.append(entries)
        items = []
        errors = False
        for index, doc_id, doc in entries:
            status = self.reject_ids.get(doc_id)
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


class RecordingProvider(MockProvider):
    def __init__(self) -> None:
        self.requests: list[TriageRequest] = []

    def complete(self, request: TriageRequest) -> str:
        self.requests.append(request)
        return super().complete(request)


class ScriptedProvider:
    name = "scripted"

    def __init__(self, outcomes: dict[str, Any] | None = None) -> None:
        self.outcomes = dict(outcomes or {})
        self.requests: list[TriageRequest] = []
        self.calls: list[str] = []

    def complete(self, request: TriageRequest) -> str:
        alert_id = request.alert.alert_id
        self.requests.append(request)
        self.calls.append(alert_id)
        outcome = self.outcomes.get(alert_id, "ok")
        if isinstance(outcome, BaseException):
            raise outcome
        if outcome == "ok":
            return MockProvider().complete(request)
        if callable(outcome):
            return outcome(request)
        return str(outcome)


def _mock_output(request: TriageRequest) -> str:
    return MockProvider().complete(request)


def _bad_output(mutate):
    def complete(request: TriageRequest) -> str:
        payload = json.loads(_mock_output(request))
        mutate(payload)
        return json.dumps(payload)

    return complete


def _worker(
    tmp_path: Path,
    fake: FakeES,
    provider: TriageProvider,
    **config: Any,
) -> TriageWorker:
    rule_lookup = config.pop("rule_lookup", None)
    cfg = WorkerConfig(
        state_dir=config.pop("state_dir", tmp_path / "state"),
        **config,
    )
    state = TriageState.load(cfg.state_dir)
    return TriageWorker(
        cfg,
        fake.config,
        provider,
        state=state,
        rule_lookup=rule_lookup,
    )


# ---------------------------------------------------------------------------
# Document contract
# ---------------------------------------------------------------------------


def test_parse_alert_document_matches_sink_shape_and_marker() -> None:
    alert = _event()
    doc = _doc(alert)
    envelope = parse_alert_document(doc, source_id="doc-1")

    assert envelope.alert.alert_id == "alrt-1"
    assert envelope.alert.scenario == "port_scan"
    assert envelope.alert.level == "high"
    assert envelope.alert.evidence["detections"] == ["fs-1", "fs-2"]
    assert envelope.alert.entities["src_ip"] == "192.168.217.132"
    assert envelope.alert.entities["dst_ip"] == "192.168.217.10"
    assert envelope.ingested == "2026-12-21T10:00:01.000000Z"


@pytest.mark.parametrize(
    ("mutate", "match"),
    [
        (lambda d: d["event"].__setitem__("module", "ndr-risk"), "event.module"),
        (lambda d: d.__setitem__("event", {"ingested": "x"}), "event.module"),
        (
            lambda d: (
                d.__setitem__("event", {"ingested": "x"}),
                d.__setitem__("event.module", "ndr-ml"),
            ),
            "event.module",
        ),
        (lambda d: d.pop("ndr.scenario"), "ndr.scenario"),
        (lambda d: d.pop("ndr.evidence"), "ndr.evidence"),
        (lambda d: d["ndr.evidence"].pop("detections"), "detections"),
        (lambda d: d.pop("ndr.level"), "ndr.level"),
        (lambda d: d["alert"].pop("id"), "alert.id"),
        (lambda d: d.__setitem__("alert", {}), "alert.id"),
    ],
)
def test_parse_alert_document_requires_contract_fields(
    mutate, match: str
) -> None:
    doc = _doc(_event())
    mutate(doc)
    with pytest.raises(AlertDocError, match=match):
        parse_alert_document(doc)



def test_parse_alert_document_accepts_ml_only_sink_shape() -> None:
    alert = _event()
    doc = alert_doc(alert, ingested="2026-12-21T10:00:01Z", ml_only=True)
    assert doc["event"]["module"] == "ndr-ml"
    assert "ndr.risk" not in doc
    assert "response" not in doc
    assert doc["ndr.confidence"] == 0.95
    assert doc["ndr.level"] == "high"

    envelope = parse_alert_document(doc)

    assert envelope.alert.scenario == "port_scan"
    assert envelope.alert.level == "high"
    assert envelope.alert.risk == 95
    assert envelope.alert.confidence == pytest.approx(0.95)
    assert envelope.alert.evidence["detections"] == ["fs-1", "fs-2"]

def test_parse_alert_document_rejects_dotted_alert_id() -> None:
    doc = _doc(_event())
    doc["alert.id"] = doc["alert"].pop("id")
    with pytest.raises(AlertDocError, match="alert.id"):
        parse_alert_document(doc)


def test_parse_alert_document_requires_list_evidence_values() -> None:
    doc = _doc(_event())
    doc["ndr.evidence"]["detections"] = "fs-1"
    with pytest.raises(AlertDocError, match="ndr.evidence"):
        parse_alert_document(doc)


# ---------------------------------------------------------------------------
# Cursor, pagination, idempotency
# ---------------------------------------------------------------------------


def test_worker_uses_earliest_ingestion_cursor_and_pages_by_id(
    tmp_path: Path, fake_es: FakeES
) -> None:
    fake_es.put_alert("doc-c", _doc(_event("alrt-c"), ingested="2026-12-21T10:00:03Z"))
    fake_es.put_alert("doc-a", _doc(_event("alrt-a"), ingested="2026-12-21T10:00:01Z"))
    fake_es.put_alert("doc-b", _doc(_event("alrt-b"), ingested="2026-12-21T10:00:02Z"))
    # A legacy rule-shaped document must never enter triage.
    fake_es.put_alert(
        "legacy",
        _doc(_event("legacy"), ingested="2026-12-21T10:00:00Z", module="ndr-risk"),
    )
    provider = RecordingProvider()
    worker = _worker(tmp_path, fake_es, provider, page_size=1)

    summary = worker.run_once(now=MOMENT.timestamp())

    assert provider.requests and [r.alert.alert_id for r in provider.requests] == [
        "alrt-a",
        "alrt-b",
        "alrt-c",
    ]
    assert summary["success"] == 3
    assert set(fake_es.triage_docs()) == {"alrt-a", "alrt-b", "alrt-c"}
    for alert_id in ("alrt-a", "alrt-b", "alrt-c"):
        doc = fake_es.triage_docs()[alert_id]
        assert doc["alert_id"] == alert_id
        assert doc["ndr.level"] == "high"
        assert doc["ndr.scenario"] == "port_scan"
        assert doc["status"] == "ok"
        assert doc["provider"] == "mock"
        assert doc["model"] == "mock"
        assert doc["ai"]["summary"]
        assert doc["event"]["module"] == "ndr-ml-triage"
    # Search bodies show the repeatable cursor and deterministic tiebreaker.
    alert_searches = [
        body for index, body in fake_es.search_requests if index == ALERTS_INDEX
    ]
    assert alert_searches[0]["sort"][0]["event.ingested"]["order"] == "asc"
    assert "alert.id.keyword" in alert_searches[0]["sort"][1]
    assert "search_after" not in alert_searches[0]
    assert alert_searches[1]["search_after"] == [
        "2026-12-21T10:00:01Z",
        "alrt-a",
    ]

    # Second pass reads from the durable cursor and performs no new triage.
    calls_before = len(provider.requests)
    writes_before = len(fake_es.bulk_calls)
    second = worker.run_once(now=MOMENT.timestamp())
    assert second["fetched"] == 3
    assert second["skipped_success"] == 3
    assert second["success"] == 0
    assert len(provider.requests) == calls_before
    assert len(fake_es.bulk_calls) == writes_before

    # A later committed alert is picked up on the next pass.
    fake_es.put_alert("doc-d", _doc(_event("alrt-d"), ingested="2026-12-21T10:00:04Z"))
    third = worker.run_once(now=MOMENT.timestamp())
    assert third["success"] == 1
    assert [r.alert.alert_id for r in provider.requests][-1] == "alrt-d"


def test_results_are_dated_when_the_answer_arrives(
    tmp_path: Path, fake_es: FakeES, monkeypatch: pytest.MonkeyPatch
) -> None:
    clock = [1000.0]
    monkeypatch.setattr("ndr.llm.worker.time.monotonic", lambda: clock[0])

    class SlowProvider(RecordingProvider):
        def complete(self, request):
            clock[0] += 120.0
            if request.alert.alert_id == "alrt-c":
                raise TimeoutError("slow")
            return super().complete(request)

    for i, name in enumerate("abc"):
        fake_es.put_alert(
            f"doc-{name}",
            _doc(_event(f"alrt-{name}"), ingested=f"2026-12-21T10:00:0{i}Z"),
        )
    worker = _worker(tmp_path, fake_es, SlowProvider())

    worker.run_once(now=MOMENT.timestamp())

    delays = {
        alert_id: datetime.fromisoformat(doc["@timestamp"]) - MOMENT
        for alert_id, doc in fake_es.triage_docs().items()
    }
    assert {k: round(v.total_seconds()) for k, v in delays.items()} == {
        "alrt-a": 120,
        "alrt-b": 240,
        "alrt-c:error": 360,
    }


def test_worker_does_not_reprocess_or_overwrite_success(
    tmp_path: Path, fake_es: FakeES
) -> None:
    fake_es.put_alert("doc-a", _doc(_event("alrt-a")))
    provider = RecordingProvider()
    worker = _worker(tmp_path, fake_es, provider)
    worker.run_once(now=MOMENT.timestamp())
    original = dict(fake_es.triage_docs()["alrt-a"])
    assert len(provider.requests) == 1

    # Reset the cursor so the same alert is fetched again; state must still
    # skip it and never invoke the provider or rewrite the success doc.
    worker.state.cursor = None
    worker.state.save()
    provider2 = ScriptedProvider({"alrt-a": TimeoutError("should not be called")})
    worker2 = _worker(
        tmp_path,
        fake_es,
        provider2,
        state_dir=tmp_path / "state",
    )
    summary = worker2.run_once(now=MOMENT.timestamp())
    assert summary["skipped_success"] == 1
    assert provider2.calls == []
    assert fake_es.triage_docs()["alrt-a"] == original
    assert error_doc_id("alrt-a") not in fake_es.triage_docs()


def test_failed_error_record_uses_separate_id_and_preserves_success(
    tmp_path: Path, fake_es: FakeES
) -> None:
    fake_es.put_alert("doc-a", _doc(_event("alrt-a")))
    fake_es.triage_docs()["alrt-a"] = {
        "alert_id": "alrt-a",
        "status": "ok",
        "ai": {"summary": "existing success"},
    }
    provider = ScriptedProvider({"alrt-a": TimeoutError("provider timeout")})
    worker = _worker(tmp_path, fake_es, provider)
    summary = worker.run_once(now=MOMENT.timestamp())

    assert summary["errors"] == 1
    assert fake_es.triage_docs()["alrt-a"]["status"] == "ok"
    assert fake_es.triage_docs()["alrt-a"]["ai"] == {"summary": "existing success"}
    error_doc = fake_es.triage_docs()[error_doc_id("alrt-a")]
    assert error_doc["status"] == "error"
    assert error_doc["ai"] is None
    assert "timeout" in error_doc["error"].lower()


# ---------------------------------------------------------------------------
# Failure isolation, validation, retries
# ---------------------------------------------------------------------------


def test_timeout_and_malformed_output_do_not_block_next_alert(
    tmp_path: Path, fake_es: FakeES
) -> None:
    fake_es.put_alert("a", _doc(_event("alrt-a"), ingested="2026-12-21T10:00:01Z"))
    fake_es.put_alert("b", _doc(_event("alrt-b"), ingested="2026-12-21T10:00:02Z"))
    fake_es.put_alert("c", _doc(_event("alrt-c"), ingested="2026-12-21T10:00:03Z"))
    provider = ScriptedProvider(
        {
            "alrt-a": TimeoutError("timed out after 1s"),
            "alrt-b": "not json",
            "alrt-c": "ok",
        }
    )
    worker = _worker(tmp_path, fake_es, provider)
    summary = worker.run_once(now=MOMENT.timestamp())

    assert provider.calls[:3] == ["alrt-a", "alrt-b", "alrt-c"]
    assert summary["errors"] == 2
    assert summary["success"] == 1
    assert fake_es.triage_docs()[error_doc_id("alrt-a")]["status"] == "error"
    assert fake_es.triage_docs()[error_doc_id("alrt-b")]["status"] == "error"
    assert fake_es.triage_docs()["alrt-c"]["status"] == "ok"
    assert set(worker.state.retry) == {"alrt-a", "alrt-b"}
    assert set(worker.state.succeeded) == {"alrt-c"}
    attempts = {key: rec["attempts"] for key, rec in worker.state.retry.items()}
    assert attempts == {"alrt-a": 1, "alrt-b": 1}

    # Provider recovers: both independently retried while success stays fixed.
    success_c = dict(fake_es.triage_docs()["alrt-c"])
    provider.outcomes = {"alrt-a": "ok", "alrt-b": "ok", "alrt-c": "ok"}
    summary2 = worker.run_once(now=MOMENT.timestamp() + 3600)
    assert summary2["success"] == 2
    assert worker.state.retry == {}
    assert set(worker.state.succeeded) == {
        "alrt-a",
        "alrt-b",
        "alrt-c",
    }
    assert fake_es.triage_docs()[error_doc_id("alrt-a")]["status"] == "error"
    assert fake_es.triage_docs()["alrt-a"]["status"] == "ok"
    assert fake_es.triage_docs()["alrt-b"]["status"] == "ok"
    assert fake_es.triage_docs()["alrt-c"] == success_c


def test_minimization_strips_response_secrets_and_extra_evidence() -> None:
    alert = _event(
        evidence={
            "detections": ["fs-1"],
            "uids": ["C-1"],
            "models": ["scan_lgbm"],
            "rules": ["NDR-ML-SCAN-001"],
            "anomaly_detections": [],
            "rule_dst_ips": ["10.9.9.9"],
            "raw_payload": ["password=hunter2 token=abc"],
        },
        entities={
            "src_ip": "192.168.217.132",
            "dst_ip": "192.168.217.10",
            "internal_user": "bob",
        },
        reasons=["ml_port_scan token=abc123"],
    )
    minimal = minimize_alert(alert, {"targets_refused": 40})

    assert minimal.facts == {"targets_refused": 40, "alert_windows": 1}
    assert set(minimal.entities) == {"src_ip", "dst_ip"}
    serialized = minimal.model_dump_json()
    for secret in ("hunter2", "abc123", "10.9.9.9", "fs-1", "C-1", "internal_user", "bob"):
        assert secret not in serialized


def test_minimization_caps_rule_refs() -> None:
    refs = minimize_rule_refs(
        [
            {
                "rule_id": f"r-{i}",
                "name": "x" * 500,
                "timestamp": "2026-12-21T10:00:00Z",
                "matched_by": "community_id",
                "raw_payload": "secret",
            }
            for i in range(20)
        ]
    )
    assert len(refs) == 5
    assert all("raw_payload" not in ref for ref in refs)
    assert all(len(ref["name"]) <= 256 for ref in refs)


def test_es_write_failure_stages_result_and_retries_without_provider_call(
    tmp_path: Path, fake_es: FakeES
) -> None:
    fake_es.put_alert("doc-a", _doc(_event("alrt-a")))
    provider = RecordingProvider()
    worker = _worker(tmp_path, fake_es, provider)
    fake_es.fail_bulk = True

    summary = worker.run_once(now=MOMENT.timestamp())
    assert summary["pending_writes"] == 1
    assert summary["success"] == 0
    assert len(provider.requests) == 1
    assert "alrt-a" in worker.state.retry
    assert worker.state.retry["alrt-a"]["triage"]["status"] == "ok"
    assert "alrt-a" not in fake_es.triage_docs()
    assert worker.state.cursor is not None

    fake_es.fail_bulk = False
    # Provider is broken now; the staged provider success must be written
    # without calling it again.
    provider.outcomes = {}
    summary2 = worker.run_once(now=MOMENT.timestamp())
    assert summary2["success"] == 1
    assert len(provider.requests) == 1
    assert fake_es.triage_docs()["alrt-a"]["status"] == "ok"
    assert "alrt-a" not in worker.state.retry
    assert "alrt-a" in worker.state.succeeded


def test_malformed_alert_doc_is_recorded_and_does_not_block_next(
    tmp_path: Path, fake_es: FakeES
) -> None:
    bad = _doc(_event("alrt-bad"), ingested="2026-12-21T10:00:01Z")
    bad.pop("ndr.scenario")
    fake_es.put_alert("bad", bad)
    fake_es.put_alert(
        "good",
        _doc(_event("alrt-good"), ingested="2026-12-21T10:00:02Z"),
    )
    provider = RecordingProvider()
    worker = _worker(tmp_path, fake_es, provider)

    summary = worker.run_once(now=MOMENT.timestamp())

    assert summary["invalid"] == 1
    assert summary["success"] == 1
    assert [r.alert.alert_id for r in provider.requests] == ["alrt-good"]
    assert "bad" in worker.state.invalid
    assert "ndr.scenario" in worker.state.invalid["bad"]["error"]
    assert "alrt-good" in fake_es.triage_docs()
    assert worker.state.cursor == ["2026-12-21T10:00:02Z", "alrt-good"]


def test_invalid_stored_state_fails_closed(tmp_path: Path) -> None:
    state_dir = tmp_path / "state"
    state_dir.mkdir()
    (state_dir / "triage-state.json").write_text("not json", encoding="utf-8")
    with pytest.raises(ValueError, match="cannot read triage state"):
        TriageState.load(state_dir)


def test_success_state_is_bounded_by_actual_triaged_time(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("ndr.llm.triage_state.MAX_SUCCEEDED_ENTRIES", 3)
    state = TriageState(tmp_path / "state")
    # Insertion order differs from triaged_at order; pruning must use time.
    assert state.mark_succeeded(
        "middle", provider="mock", model="mock",
        now=datetime(2026, 1, 1, 0, 1, tzinfo=timezone.utc),
    )
    assert state.mark_succeeded(
        "oldest", provider="mock", model="mock",
        now=datetime(2026, 1, 1, 0, 0, tzinfo=timezone.utc),
    )
    assert state.mark_succeeded(
        "newest", provider="mock", model="mock",
        now=datetime(2026, 1, 1, 0, 3, tzinfo=timezone.utc),
    )
    assert state.mark_succeeded(
        "second", provider="mock", model="mock",
        now=datetime(2026, 1, 1, 0, 2, tzinfo=timezone.utc),
    )
    assert len(state.succeeded) == 3
    assert "oldest" not in state.succeeded
    assert set(state.succeeded) == {"middle", "newest", "second"}
    state.save()
    reloaded = TriageState.load(tmp_path / "state")
    assert len(reloaded.succeeded) == 3
    assert "oldest" not in reloaded.succeeded


def test_retry_does_not_starve_new_alerts_with_small_budget(
    tmp_path: Path, fake_es: FakeES
) -> None:
    fake_es.put_alert("a", _doc(_event("alrt-a"), ingested="2026-12-21T10:00:01Z"))
    fake_es.put_alert("b", _doc(_event("alrt-b"), ingested="2026-12-21T10:00:02Z"))
    fake_es.put_alert("c", _doc(_event("alrt-c"), ingested="2026-12-21T10:00:03Z"))
    provider = ScriptedProvider(
        {"alrt-a": TimeoutError("down"), "alrt-b": "ok", "alrt-c": "ok"}
    )
    worker = _worker(
        tmp_path, fake_es, provider, max_alerts=1, retry_delay_sec=0
    )

    first = worker.run_once(now=MOMENT.timestamp())
    assert provider.calls == ["alrt-a"]
    assert first["new_processed"] == 1
    assert set(worker.state.retry) == {"alrt-a"}

    second = worker.run_once(now=MOMENT.timestamp())
    assert provider.calls == ["alrt-a", "alrt-a", "alrt-b"]
    assert second["new_processed"] == 1
    assert second["errors"] == 1
    assert second["success"] == 1
    assert "alrt-b" in worker.state.succeeded
    assert "alrt-a" in worker.state.retry

    provider.outcomes["alrt-a"] = "ok"
    third = worker.run_once(now=MOMENT.timestamp())
    assert provider.calls[-2:] == ["alrt-a", "alrt-c"]
    assert third["success"] == 2
    assert set(worker.state.succeeded) == {"alrt-a", "alrt-b", "alrt-c"}
    assert worker.state.retry == {}


# ---------------------------------------------------------------------------
# Optional rule references
# ---------------------------------------------------------------------------


def _rule_doc(
    *,
    community_id: str | None = None,
    src_ip: str = "192.168.217.132",
    dst_ip: str = "192.168.217.10",
    timestamp: str = "2026-12-21T10:00:00Z",
) -> dict[str, Any]:
    doc: dict[str, Any] = {
        "@timestamp": timestamp,
        "rule": {"id": "suricata:2000001", "name": "ET SCAN suspicious"},
        "source": {"ip": src_ip},
        "destination": {"ip": dst_ip},
    }
    if community_id is not None:
        doc["network"] = {"community_id": community_id}
    return doc


def test_rule_refs_match_by_community_id_then_endpoint_time() -> None:
    alert = _event()
    envelope = AlertEnvelope(
        alert=alert,
        ingested=None,
        community_ids=("1:abc",),
    )
    community_match = match_rule_document(
        envelope, _rule_doc(community_id="1:abc")
    )
    assert community_match is not None
    assert community_match["matched_by"] == "community_id"
    assert community_match["rule_id"] == "suricata:2000001"
    assert "name" in community_match

    conflicting = match_rule_document(
        envelope, _rule_doc(community_id="1:other")
    )
    assert conflicting is None

    no_community = AlertEnvelope(alert=alert, ingested=None, community_ids=())
    endpoint_match = match_rule_document(no_community, _rule_doc())
    assert endpoint_match is not None
    assert endpoint_match["matched_by"] == "endpoint_time"

    assert (
        match_rule_document(
            no_community,
            _rule_doc(timestamp="2026-12-21T09:00:00Z"),
        )
        is None
    )
    assert (
        match_rule_document(
            no_community,
            _rule_doc(src_ip="192.168.217.99"),
        )
        is None
    )
    one_endpoint = _event(entities={"src_ip": "192.168.217.132"})
    assert (
        match_rule_document(
            AlertEnvelope(alert=one_endpoint, ingested=None, community_ids=()),
            _rule_doc(),
        )
        is None
    )


def test_lookup_rule_refs_is_best_effort_and_limited() -> None:
    alert = _event()
    envelope = AlertEnvelope(alert=alert, ingested=None, community_ids=("1:abc",))
    hits = {
        "hits": {
            "hits": [
                {"_source": _rule_doc(community_id="1:abc")},
                {"_source": _rule_doc(community_id="1:abc")},
            ]
        }
    }
    seen_bodies: list[dict[str, Any]] = []

    def search(index: str, body: dict[str, Any]) -> dict[str, Any]:
        assert index == "ndr-rule"
        seen_bodies.append(body)
        return hits

    refs = lookup_rule_refs(envelope, index="ndr-rule", search=search)
    assert len(refs) == 1
    assert refs[0]["matched_by"] == "community_id"
    assert refs[0]["count"] == "2"
    assert seen_bodies and seen_bodies[0]["size"] > 0

    def broken(index: str, body: dict[str, Any]) -> dict[str, Any]:
        raise RuntimeError("403 forbidden")

    assert lookup_rule_refs(envelope, index="ndr-rule", search=broken) == []


def test_rule_lookup_failure_does_not_lose_triage_and_refs_are_bounded(
    tmp_path: Path, fake_es: FakeES
) -> None:
    fake_es.put_alert("doc-a", _doc(_event("alrt-a")))
    provider = RecordingProvider()

    def broken(envelope: AlertEnvelope):
        raise RuntimeError("no rule read permission")

    worker = _worker(tmp_path, fake_es, provider, rule_lookup=broken)
    summary = worker.run_once(now=MOMENT.timestamp())
    assert summary["success"] == 1
    assert fake_es.triage_docs()["alrt-a"]["rule_refs"] == []

    # A reliable optional match is passed to the provider and stored as
    # limited metadata only.
    fake_es2 = FakeES()
    fake_es2.put_alert("doc-b", _doc(_event("alrt-b")))
    worker2 = _worker(
        tmp_path / "second",
        fake_es2,
        provider,
        rule_lookup=lambda envelope: [
            {
                "rule_id": "suricata:1",
                "name": "ET SCAN",
                "timestamp": "2026-12-21T10:00:00Z",
                "matched_by": "endpoint_time",
                "raw_payload": "must be dropped",
            }
        ],
    )
    # Use the fake for the second worker's Elasticsearch calls.
    monkeypatch = pytest.MonkeyPatch()
    monkeypatch.setattr(urllib.request, "urlopen", fake_es2.urlopen)
    try:
        summary2 = worker2.run_once(now=MOMENT.timestamp())
    finally:
        monkeypatch.undo()
    assert summary2["success"] == 1
    assert provider.requests[-1].rule_refs == (
        {
            "rule_id": "suricata:1",
            "name": "ET SCAN",
            "timestamp": "2026-12-21T10:00:00Z",
            "matched_by": "endpoint_time",
        },
    )
    stored = fake_es2.triage_docs()["alrt-b"]["rule_refs"]
    assert stored == [
        {
            "rule_id": "suricata:1",
            "name": "ET SCAN",
            "timestamp": "2026-12-21T10:00:00Z",
            "matched_by": "endpoint_time",
        }
    ]


# ---------------------------------------------------------------------------
# Provider egress policy, hardened transport, and entry point
# ---------------------------------------------------------------------------


class LocalHTTP:
    """Loopback-only HTTP test double recording every request."""

    def __init__(self, handler) -> None:
        self.requests: list[tuple[str, dict[str, str], bytes]] = []
        self.handler = handler
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", "0") or 0)
                body = self.rfile.read(length)
                headers = {key.lower(): value for key, value in self.headers.items()}
                outer.requests.append((self.path, headers, body))
                outer.handler(self, body)

            def log_message(self, fmt: str, *args: object) -> None:
                pass

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    def __enter__(self) -> "LocalHTTP":
        self.thread.start()
        return self

    def __exit__(self, *args: object) -> bool:
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(timeout=5)
        return False


def _send_json(handler: BaseHTTPRequestHandler, payload: object) -> None:
    body = json.dumps(payload).encode("utf-8")
    handler.send_response(200)
    handler.send_header("Content-Type", "application/json")
    handler.send_header("Content-Length", str(len(body)))
    handler.end_headers()
    handler.wfile.write(body)


def _triage_provider_handler(
    handler: BaseHTTPRequestHandler, body: bytes
) -> None:
    content = json.dumps(
        {
            "summary": "A port scan; review evidence.",
            "evidence": ["alert_windows"],
            "hypotheses": ["A port scan.", "An inventory job."],
            "actions": list(PLAYBOOKS["port_scan"]),
            "caveats": ["Local test double."],
        }
    )
    _send_json(handler, {"choices": [{"message": {"content": content}}]})


def _redirect_handler(target: str):
    def handler(http: BaseHTTPRequestHandler, body: bytes) -> None:
        http.send_response(302)
        http.send_header("Location", target)
        http.send_header("Content-Length", "0")
        http.end_headers()

    return handler


def _trap_handler(http: BaseHTTPRequestHandler, body: bytes) -> None:
    _send_json(http, {"choices": [{"message": {"content": "{}"}}]})


def test_egress_policy_requires_numeric_loopback_and_fails_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert is_loopback_url("http://127.0.0.1:8000/v1")
    assert is_loopback_url("http://127.0.0.2:8000/v1")
    assert is_loopback_url("http://[::1]:8000/v1")
    assert not is_loopback_url("http://localhost:8000/v1")
    assert not is_loopback_url("https://example.com/v1")
    assert not is_loopback_url("http://0.0.0.0:8000/v1")

    validate_provider_egress("http://127.0.0.1:1234/v1")
    with pytest.raises(ValueError, match="loopback"):
        validate_provider_egress("http://localhost:8000/v1")
    with pytest.raises(ValueError, match="loopback"):
        validate_provider_egress("https://example.com/v1")

    validate_provider_egress("https://example.com/v1", allowed_host="example.com")
    for url in (
        "https://example.com.evil.net/v1",
        "https://sub.example.com/v1",
        "https://example.com@evil.net/v1",
        "http://example.com/v1",
        "https://example.com:8443/v1",
        "https://user@example.com/v1",
    ):
        with pytest.raises(ValueError, match="provider base_url"):
            validate_provider_egress(url, allowed_host="example.com")

    monkeypatch.delenv("NDR_LLM_BASE_URL", raising=False)
    monkeypatch.setenv("NDR_LLM_MODEL", "local-model")
    provider = build_provider("local")
    assert isinstance(provider, OpenAICompatibleProvider)
    assert provider.base_url == DEFAULT_LOCAL_BASE_URL
    assert provider.name == "openai-compatible:local-model"
    assert provider.transport is not None

    with pytest.raises(ValueError, match="loopback"):
        build_provider(
            "openai",
            base_url="https://example.com/v1",
            model="m",
        )
    with pytest.raises(ValueError, match="loopback"):
        build_provider(
            "openai",
            base_url="http://localhost:8000/v1",
            model="m",
        )
    monkeypatch.delenv("NDR_LLM_API_KEY", raising=False)
    with pytest.raises(ValueError, match="NDR_LLM_API_KEY"):
        build_provider(
            "openai",
            base_url="https://example.com/v1",
            model="m",
            allowed_host="example.com",
        )
    # Production CLI has no mock default and no mock choice.
    assert build_parser().parse_args([]).provider is None


def _conn(ts: float, src: str, dst: str, port: int, state: str) -> dict[str, Any]:
    return {
        "_ndr_log_type": "conn",
        "ts": ts,
        "uid": f"C{ts}{port}",
        "id.orig_h": src,
        "id.orig_p": 40000,
        "id.resp_h": dst,
        "id.resp_p": port,
        "proto": "tcp",
        "conn_state": state,
    }


@pytest.mark.parametrize("source", ["10.77.0.1", "fe80::1"])
def test_external_provider_sees_aliases_and_analyst_sees_addresses(
    tmp_path: Path, fake_es: FakeES, source: str
) -> None:
    destination = f"{source}1"  # shares a prefix with the source
    fake_es.put_alert("doc-a", _doc(_event("alrt-a", entities={"src_ip": source})))
    fake_es.raw_records = [
        _conn(MOMENT.timestamp() - 60 + port, source, destination, port, "REJ")
        for port in range(1, 41)
    ]

    class ExternalProvider(RecordingProvider):
        base_url = "https://example.com/v1"

        def complete(self, request: TriageRequest) -> str:
            payload = json.loads(super().complete(request))
            host = request.alert.facts["per_host"][0]["host"]
            payload["summary"] = f"{request.alert.entities['src_ip']} probed {host}."
            return json.dumps(payload)

    provider = ExternalProvider()
    assert _worker(tmp_path, fake_es, provider).run_once()["success"] == 1

    assert source not in provider.requests[0].alert.model_dump_json()
    doc = fake_es.triage_docs()["alrt-a"]
    assert doc["ai"]["summary"] == f"{source} probed {destination}."
    assert doc["facts"]["targets_refused"] == 40
    assert doc["facts"]["per_host"][0]["host"] == destination


def test_growing_alert_is_triaged_again_once_it_settles(
    tmp_path: Path, fake_es: FakeES
) -> None:
    alert = _event("alrt-a", entities={"src_ip": "10.77.0.11"})
    fake_es.put_alert("doc-a", _doc(alert))
    start = MOMENT.timestamp() - 100
    fake_es.raw_records = [
        _conn(start + 10 * port, "10.77.0.11", "10.77.0.10", port, "REJ")
        for port in range(1, 41)
    ]
    provider = ScriptedProvider()
    worker = _worker(tmp_path, fake_es, provider, settle_sec=300)

    assert worker.run_once(now=MOMENT.timestamp())["success"] == 1
    first = fake_es.triage_docs()["alrt-a"]
    assert first["facts"]["targets_refused"] == 9

    grown = alert.model_copy(
        update={"last_seen": MOMENT + timedelta(seconds=400), "count": 7}
    )
    fake_es.put_alert("doc-a", _doc(grown))
    settled = grown.last_seen.timestamp() + 300
    assert worker.run_once(now=settled - 1)["skipped_success"] == 1

    # A failed refresh keeps the first answer and is tried again.
    provider.outcomes["alrt-a"] = TimeoutError("down")
    assert worker.run_once(now=settled)["refresh_errors"] == 1
    assert fake_es.triage_docs() == {"alrt-a": first}

    provider.outcomes.clear()
    assert worker.run_once(now=settled + 30)["refreshed"] == 1
    second = fake_es.triage_docs()["alrt-a"]
    assert second["facts"]["targets_refused"] == 40
    assert second["first_triaged_at"] == first["first_triaged_at"]
    assert second["covers_until"] > first["covers_until"]
    assert worker.run_once(now=settled + 60)["skipped_success"] == 1


def test_zeek_history_larger_than_one_search_is_read_completely(
    fake_es: FakeES, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("ndr.llm.es_consumer.MAX_RAW_RECORDS", 10)
    begin = MOMENT.timestamp()
    fake_es.raw_records = [
        _conn(begin + port, "10.77.0.11", "10.77.0.10", port, "REJ") for port in range(95)
    ]
    records = fetch_raw_records(
        fake_es.config, RAW_INDEX, start=MOMENT, end=MOMENT + timedelta(seconds=95)
    )
    assert [record["id.resp_p"] for record in records] == list(range(95))

    fake_es.raw_records = [_conn(begin, "a", "b", port, "REJ") for port in range(10)]
    with pytest.raises(RuntimeError, match="one second"):
        list(
            fetch_raw_records(
                fake_es.config, RAW_INDEX, start=MOMENT, end=MOMENT + timedelta(seconds=9)
            )
        )


def test_rule_alerts_match_the_hosts_a_scan_contacted() -> None:
    envelope = AlertEnvelope(
        alert=_event(entities={"src_ip": "192.168.217.132"}), ingested=None
    )
    # Before first_seen: detections are stamped with the end of their window.
    during = _rule_doc(timestamp="2026-12-21T09:57:00Z")
    response = {"hits": {"hits": [{"_source": during}, {"_source": during}]}}

    def lookup(destinations: set[str]) -> list[dict[str, str]]:
        return lookup_rule_refs(
            envelope,
            index="ndr-rule",
            search=lambda index, body: response,
            start=MOMENT - timedelta(seconds=330),
            destinations=destinations,
        )

    assert lookup({"192.168.217.10", "192.168.217.132"})[0]["count"] == "2"
    assert lookup({"192.168.217.11"}) == []


def test_loopback_provider_blocks_redirect_and_does_not_leak_credentials() -> None:
    with LocalHTTP(_trap_handler) as trap:
        with LocalHTTP(
            _redirect_handler(f"http://127.0.0.1:{trap.port}/trap")
        ) as redirector:
            provider = build_provider(
                "local",
                base_url=f"http://127.0.0.1:{redirector.port}/v1",
                model="m",
                api_key="secret-token",
            )
            assert provider.transport is not None
            request = TriageRequest(
                alert=minimize_alert(_event()),
                playbook=playbook_for("port_scan"),
            )
            with pytest.raises(RuntimeError, match="redirects are disabled"):
                provider.complete(request)
            assert len(redirector.requests) == 1
            assert (
                redirector.requests[0][1].get("authorization")
                == "Bearer secret-token"
            )
            assert trap.requests == []


def test_loopback_provider_ignores_proxy_environment(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with LocalHTTP(_triage_provider_handler) as provider_http, LocalHTTP(
        _trap_handler
    ) as proxy_trap:
        proxy = f"http://127.0.0.1:{proxy_trap.port}"
        monkeypatch.setenv("HTTP_PROXY", proxy)
        monkeypatch.setenv("HTTPS_PROXY", proxy)
        monkeypatch.setenv("ALL_PROXY", proxy)
        monkeypatch.setenv("http_proxy", proxy)
        monkeypatch.setenv("https_proxy", proxy)
        monkeypatch.setenv("all_proxy", proxy)
        monkeypatch.delenv("NO_PROXY", raising=False)
        monkeypatch.delenv("no_proxy", raising=False)
        provider = build_provider(
            "local",
            base_url=f"http://127.0.0.1:{provider_http.port}/v1",
            model="m",
            api_key="secret-token",
        )
        request = TriageRequest(
            alert=minimize_alert(_event()),
            playbook=playbook_for("port_scan"),
        )
        raw = provider.complete(request)
        assert validate_provider_output(raw).evidence == ["alert_windows"]
        assert len(provider_http.requests) == 1
        assert provider_http.requests[0][1].get("authorization") == "Bearer secret-token"
        assert proxy_trap.requests == []


def test_main_stock_run_fails_cleanly_without_real_provider_config(
    tmp_path: Path, fake_es: FakeES, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    for name in (
        "NDR_LLM_PROVIDER",
        "NDR_LLM_MODEL",
        "NDR_LLM_BASE_URL",
        "NDR_LLM_ALLOW_EXTERNAL_EGRESS",
    ):
        monkeypatch.delenv(name, raising=False)
    fake_es.put_alert("doc-a", _doc(_event("alrt-a")))
    code = main(
        [
            "--es-url",
            "https://elk:9200",
            "--es-api-key",
            "secret",
            "--state-dir",
            str(tmp_path / "state"),
        ]
    )
    assert code == 2
    assert "NDR_LLM_MODEL" in capsys.readouterr().err
    assert fake_es.urlopen_calls == 0
    assert fake_es.triage_docs() == {}

    # MockProvider is not hidden behind an env default either.
    monkeypatch.setenv("NDR_LLM_PROVIDER", "mock")
    monkeypatch.setenv("NDR_LLM_MODEL", "m")
    code = main(
        [
            "--es-url",
            "https://elk:9200",
            "--es-api-key",
            "secret",
            "--state-dir",
            str(tmp_path / "state2"),
        ]
    )
    assert code == 2
    assert "mock provider" in capsys.readouterr().err
    assert fake_es.urlopen_calls == 0

    monkeypatch.delenv("NDR_LLM_PROVIDER", raising=False)
    code = main(
        [
            "--es-url",
            "https://elk:9200",
            "--es-api-key",
            "secret",
            "--state-dir",
            str(tmp_path / "state3"),
            "--provider",
            "mock",
            "--model",
            "m",
        ]
    )
    assert code == 2
    assert "mock provider" in capsys.readouterr().err
    assert fake_es.urlopen_calls == 0


def test_main_requires_local_provider_and_runs_against_local_double(
    tmp_path: Path, fake_es: FakeES, capsys: pytest.CaptureFixture[str]
) -> None:
    fake_es.put_alert("doc-a", _doc(_event("alrt-a")))
    base = [
        "--es-url",
        "https://elk:9200",
        "--es-api-key",
        "secret",
        "--state-dir",
        str(tmp_path / "state"),
    ]
    with LocalHTTP(_triage_provider_handler) as provider_http:
        code = main(
            [
                *base,
                "--provider",
                "local",
                "--base-url",
                f"http://127.0.0.1:{provider_http.port}/v1",
                "--model",
                "test-model",
                "--api-key",
                "local-secret",
            ]
        )
    assert code == 0
    summary = json.loads(capsys.readouterr().out)
    assert summary["success"] == 1
    assert fake_es.triage_docs()["alrt-a"]["status"] == "ok"
    assert fake_es.triage_docs()["alrt-a"]["provider"] == "openai-compatible:test-model"
    assert len(provider_http.requests) == 1
    assert (
        provider_http.requests[0][1].get("authorization")
        == "Bearer local-secret"
    )

    calls_before = fake_es.urlopen_calls
    code = main(
        [
            *base,
            "--state-dir",
            str(tmp_path / "state2"),
            "--provider",
            "openai",
            "--base-url",
            "https://example.com/v1",
            "--model",
            "m",
        ]
    )
    assert code == 2
    assert "loopback" in capsys.readouterr().err
    assert fake_es.urlopen_calls == calls_before


def test_overlap_lookback_processes_late_older_alert_without_rewinding_cursor(
    tmp_path: Path, fake_es: FakeES
) -> None:
    fake_es.put_alert(
        "b", _doc(_event("alrt-b"), ingested="2026-12-21T10:10:00Z")
    )
    provider = RecordingProvider()
    worker = _worker(tmp_path, fake_es, provider)
    assert worker.run_once(now=MOMENT.timestamp())["success"] == 1
    assert worker.state.cursor == ["2026-12-21T10:10:00Z", "alrt-b"]

    original_b = dict(fake_es.triage_docs()["alrt-b"])
    # Both a late new alert and a late duplicate of an already successful
    # alert appear with producer-stamped ingestion older than the cursor.
    fake_es.put_alert(
        "late-a", _doc(_event("alrt-a"), ingested="2026-12-21T10:05:00Z")
    )
    fake_es.put_alert(
        "late-b", _doc(_event("alrt-b"), ingested="2026-12-21T10:04:00Z")
    )
    summary = worker.run_once(now=MOMENT.timestamp())

    assert [request.alert.alert_id for request in provider.requests] == [
        "alrt-b",
        "alrt-a",
    ]
    assert summary["success"] == 1
    assert summary["skipped_success"] >= 1
    assert worker.state.cursor == ["2026-12-21T10:10:00Z", "alrt-b"]
    assert fake_es.triage_docs()["alrt-a"]["status"] == "ok"
    assert fake_es.triage_docs()["alrt-b"] == original_b


def test_periodic_bounded_rescan_catches_late_older_alert_without_rewind(
    tmp_path: Path, fake_es: FakeES
) -> None:
    fake_es.put_alert(
        "b", _doc(_event("alrt-b"), ingested="2026-12-21T10:10:00Z")
    )
    provider = RecordingProvider()
    worker = _worker(
        tmp_path,
        fake_es,
        provider,
        overlap_lookback_sec=0,
        rescan_every_passes=1,
        rescan_max_pages=2,
        rescan_lookback_sec=3600,
    )
    assert worker.run_once(now=MOMENT.timestamp())["success"] == 1
    fake_es.put_alert(
        "late-a", _doc(_event("alrt-a"), ingested="2026-12-21T10:05:00Z")
    )
    summary = worker.run_once(now=MOMENT.timestamp())

    assert summary["rescan_pages"] >= 1
    assert summary["success"] == 1
    assert [request.alert.alert_id for request in provider.requests] == [
        "alrt-b",
        "alrt-a",
    ]
    assert worker.state.cursor == ["2026-12-21T10:10:00Z", "alrt-b"]
    assert fake_es.triage_docs()["alrt-a"]["status"] == "ok"


def test_rule_metadata_handles_epoch_millis_and_bad_hits_per_record() -> None:
    alert = _event()
    envelope = AlertEnvelope(
        alert=alert, ingested=None, community_ids=("1:abc",)
    )
    good = _rule_doc(community_id="1:abc")
    good["@timestamp"] = int(MOMENT.timestamp() * 1000)
    bad_overlap = {
        "@timestamp": 10**24,
        "rule": {"id": "bad-overflow"},
        "source": {"ip": alert.entities["src_ip"]},
        "destination": {"ip": alert.entities["dst_ip"]},
    }
    bad_shape = {"@timestamp": {"bad": "object"}, "rule": {"id": "bad-shape"}}
    response = {
        "hits": {
            "hits": [
                {"_source": bad_shape},
                {"_source": bad_overlap},
                {"_source": good},
            ]
        }
    }
    refs = lookup_rule_refs(
        envelope,
        index="ndr-rule",
        search=lambda index, body: response,
    )
    assert refs == [
        {
            "matched_by": "community_id",
            "timestamp": "2026-12-21T10:00:00Z",
            "rule_id": "suricata:2000001",
            "name": "ET SCAN suspicious",
            "community_id": "1:abc",
            "count": "1",
        }
    ]


def test_retry_backoff_cap_and_no_reprocess_after_exhaustion(
    tmp_path: Path, fake_es: FakeES
) -> None:
    fake_es.put_alert("a", _doc(_event("alrt-a")))
    provider = ScriptedProvider({"alrt-a": TimeoutError("down")})
    worker = _worker(
        tmp_path,
        fake_es,
        provider,
        retry_delay_sec=10,
        max_retry_attempts=2,
    )
    t0 = MOMENT.timestamp()
    first = worker.run_once(now=t0)
    assert first["errors"] == 1
    assert provider.calls == ["alrt-a"]
    record = worker.state.retry["alrt-a"]
    assert record["attempts"] == 1
    assert record["next_retry_at"] == pytest.approx(t0 + 10)

    second = worker.run_once(now=t0 + 5)
    assert second["errors"] == 0
    assert provider.calls == ["alrt-a"]
    assert "alrt-a" in worker.state.retry

    third = worker.run_once(now=t0 + 10)
    assert third["errors"] == 1
    assert third["exhausted"] == 1
    assert provider.calls == ["alrt-a", "alrt-a"]
    assert "alrt-a" not in worker.state.retry
    assert "alrt-a" in worker.state.exhausted

    fourth = worker.run_once(now=t0 + 1000)
    assert fourth["skipped_exhausted"] >= 1
    assert provider.calls == ["alrt-a", "alrt-a"]


def test_polling_catches_transient_es_failures_but_oneshot_fails(
    tmp_path: Path,
    fake_es: FakeES,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    fake_es.fail_search = True
    monkeypatch.delenv("NDR_LLM_PROVIDER", raising=False)
    monkeypatch.delenv("NDR_LLM_MODEL", raising=False)
    monkeypatch.delenv("NDR_LLM_BASE_URL", raising=False)

    def stop_loop(_seconds: float) -> None:
        raise KeyboardInterrupt

    monkeypatch.setattr("ndr.llm.worker.time.sleep", stop_loop)
    base = [
        "--es-url",
        "https://elk:9200",
        "--es-api-key",
        "secret",
        "--provider",
        "local",
        "--base-url",
        "http://127.0.0.1:9/v1",
        "--model",
        "m",
    ]
    code = main(
        [
            *base,
            "--state-dir",
            str(tmp_path / "poll-state"),
            "--poll-sec",
            "1",
        ]
    )
    assert code == 0
    assert "poll pass failed" in capsys.readouterr().err

    code = main(
        [
            *base,
            "--state-dir",
            str(tmp_path / "oneshot-state"),
        ]
    )
    assert code == 1
    assert "ELK export failed" in capsys.readouterr().err

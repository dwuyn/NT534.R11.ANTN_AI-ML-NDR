"""Elasticsearch consumer/writer for committed ML alerts and triage results."""

from __future__ import annotations

import json
import logging
from collections import Counter
from collections.abc import Callable, Collection, Iterator, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

from ndr.contracts import AlertEvent, Mitre, ResponseRecommendation
from ndr.elk import ElkConfig, post_json
from ndr.llm.guardrail import redact

logger = logging.getLogger(__name__)

ALERTS_INDEX = "ndr-ml-alerts"
TRIAGE_INDEX = "ndr-ml-triage"
RAW_INDEX = "ndr-ml-raw"
#: Elasticsearch's default result window; one search cannot return more.
MAX_RAW_RECORDS = 10_000
BULK_PATH = "_bulk?refresh=true"

LEVELS = frozenset({"low", "medium", "high", "critical"})
_NON_ML_MODULE = "not-ndr-ml"
_MAX_NAME_LEN = 120
_RULE_PAGE_SIZE = 500


class AlertDocError(ValueError):
    """The stored document does not satisfy the production alert contract."""


class TriageWriteError(RuntimeError):
    """Writing a triage document to Elasticsearch failed."""


@dataclass(frozen=True)
class AlertEnvelope:
    alert: AlertEvent
    ingested: str | None
    community_ids: tuple[str, ...] = ()
    source_id: str | None = None


def _mapping(value: Any, name: str) -> dict[str, Any]:
    if not isinstance(value, Mapping):
        raise AlertDocError(f"{name} must be an object")
    return dict(value)


def _require_str(doc: Mapping[str, Any], key: str) -> str:
    value = doc.get(key)
    if not isinstance(value, str) or not value.strip():
        raise AlertDocError(f"{key} is required and must be a non-empty string")
    return value


def _parse_datetime(value: Any, field: str) -> datetime:
    if not isinstance(value, str) or not value.strip():
        raise AlertDocError(f"{field} is required and must be an ISO timestamp")
    try:
        parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError as exc:
        raise AlertDocError(f"{field} is not a valid ISO timestamp") from exc
    if parsed.tzinfo is None:
        raise AlertDocError(f"{field} must be timezone-aware")
    return parsed.astimezone(timezone.utc)


def _optional_datetime(value: Any, field: str) -> datetime | None:
    if value is None:
        return None
    return _parse_datetime(value, field)


def _evidence_list(value: str) -> list[str]:
    if not isinstance(value, list) or any(not isinstance(item, str) for item in value):
        raise AlertDocError("ndr.evidence values must be lists of strings")
    return list(value)


def _risk_value(value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise AlertDocError("ndr.risk is required and must be numeric")
    if isinstance(value, float) and not value.is_integer():
        raise AlertDocError("ndr.risk must be an integer")
    risk = int(value)
    if not 0 <= risk <= 100:
        raise AlertDocError("ndr.risk must be between 0 and 100")
    return risk


def _string_list(value: Any, field: str) -> list[str]:
    if value is None:
        return []
    if not isinstance(value, list) or any(not isinstance(item, str) for item in value):
        raise AlertDocError(f"{field} must be a list of strings")
    return list(value)


def _nested_or_dotted(
    doc: Mapping[str, Any], *paths: tuple[str, ...]
) -> Any:
    for path in paths:
        current: Any = doc
        found = True
        for part in path:
            if isinstance(current, Mapping) and part in current:
                current = current[part]
            else:
                found = False
                break
        if found and current is not None:
            return current
    return None


def _community_ids(doc: Mapping[str, Any], evidence: Mapping[str, list[str]]) -> tuple[str, ...]:
    values: list[str] = []

    def add(value: Any) -> None:
        if isinstance(value, str) and value.strip() and value.strip() not in values:
            values.append(value.strip())

    add(
        _nested_or_dotted(
            doc,
            ("network", "community_id"),
            ("network.community_id",),
            ("community_id",),
        )
    )
    for key in ("community_ids", "community_id"):
        for item in evidence.get(key, []):
            add(item)
    return tuple(values)


def parse_alert_document(
    document: Mapping[str, Any], *, source_id: str | None = None
) -> AlertEnvelope:
    """Validate the production ``ndr-ml-alerts`` document shape.

    The marker ``event.module`` must be nested under ``event`` and equal to
    ``ndr-ml``; ``ndr.scenario``, ``ndr.evidence``, ``ndr.level`` and
    ``alert.id`` are dotted/nested exactly as written by
    :func:`ndr.stream.sink.alert_doc`.
    """

    if not isinstance(document, Mapping):
        raise AlertDocError("alert document must be an object")
    doc = dict(document)

    event = _mapping(doc.get("event"), "event")
    if event.get("module") != "ndr-ml":
        raise AlertDocError("event.module must be ndr-ml")
    ingested = event.get("ingested")
    if not isinstance(ingested, str) or not ingested.strip():
        ingested = None

    alert_block = _mapping(doc.get("alert"), "alert")
    raw_alert_id = alert_block.get("id")
    if not isinstance(raw_alert_id, str) or not raw_alert_id.strip():
        raise AlertDocError(
            "alert.id is required and must be a non-empty string"
        )
    alert_id = raw_alert_id

    scenario = doc.get("ndr.scenario")
    if not isinstance(scenario, str) or not scenario.strip():
        raise AlertDocError("ndr.scenario is required and must be a non-empty string")

    raw_evidence = doc.get("ndr.evidence")
    if not isinstance(raw_evidence, Mapping):
        raise AlertDocError("ndr.evidence is required and must be an object")
    evidence: dict[str, list[str]] = {}
    for key, value in raw_evidence.items():
        if not isinstance(key, str):
            raise AlertDocError("ndr.evidence keys must be strings")
        evidence[key] = _evidence_list(value)
    if "detections" not in evidence:
        raise AlertDocError("ndr.evidence.detections is required")

    level = doc.get("ndr.level")
    if not isinstance(level, str) or level not in LEVELS:
        raise AlertDocError("ndr.level is required and must be a known level")

    timestamp = _parse_datetime(
        doc.get("@timestamp") or doc.get("timestamp"), "@timestamp"
    )
    first_seen = _optional_datetime(alert_block.get("first_seen"), "alert.first_seen")
    last_seen = _optional_datetime(alert_block.get("last_seen"), "alert.last_seen")

    status = alert_block.get("status", "open")
    if status not in {"open", "closed"}:
        raise AlertDocError("alert.status must be open or closed")
    count = alert_block.get("count", 1)
    if isinstance(count, bool) or not isinstance(count, int) or count < 1:
        raise AlertDocError("alert.count must be a positive integer")

    confidence_value = doc.get("ndr.confidence", doc.get("confidence"))
    confidence: float | None = None
    if confidence_value is not None:
        if isinstance(confidence_value, bool) or not isinstance(
            confidence_value, (int, float)
        ):
            raise AlertDocError("ndr.confidence must be numeric")
        confidence = float(confidence_value)
        if not 0.0 <= confidence <= 1.0:
            raise AlertDocError("ndr.confidence must be between 0 and 1")

    raw_risk = doc.get("ndr.risk")
    if raw_risk is None:
        # Newer ML-only alert docs omit the legacy risk/response fields and
        # carry confidence instead; keep a deterministic internal risk.
        if confidence is not None:
            risk = round(confidence * 100)
        else:
            risk = {"low": 25, "medium": 50, "high": 75, "critical": 90}[level]
    else:
        risk = _risk_value(raw_risk)

    entities: dict[str, str] = {}
    source = doc.get("source")
    if source is not None:
        source_map = _mapping(source, "source")
        ip = source_map.get("ip")
        if ip is not None:
            if not isinstance(ip, str) or not ip.strip():
                raise AlertDocError("source.ip must be a non-empty string")
            entities["src_ip"] = ip
    destination = doc.get("destination")
    if destination is not None:
        dest_map = _mapping(destination, "destination")
        ip = dest_map.get("ip")
        if ip is not None:
            if not isinstance(ip, str) or not ip.strip():
                raise AlertDocError("destination.ip must be a non-empty string")
            entities["dst_ip"] = ip
        port = dest_map.get("port")
        if port is not None:
            if isinstance(port, bool) or not isinstance(port, (int, str)):
                raise AlertDocError("destination.port must be an integer or string")
            entities["dst_port"] = str(port)
        domain = dest_map.get("domain")
        if isinstance(domain, str) and domain.strip():
            entities["domain"] = domain
    network = doc.get("network")
    if network is not None:
        network_map = _mapping(network, "network")
        proto = network_map.get("transport")
        if proto is not None:
            if not isinstance(proto, str) or not proto.strip():
                raise AlertDocError("network.transport must be a non-empty string")
            entities["proto"] = proto

    mitre_doc = doc.get("mitre")
    if mitre_doc is None:
        mitre = Mitre()
    else:
        mitre_map = _mapping(mitre_doc, "mitre")
        mitre = Mitre(
            tactic=_string_list(mitre_map.get("tactic"), "mitre.tactic"),
            technique=_string_list(mitre_map.get("technique"), "mitre.technique"),
        )

    response_doc = doc.get("response")
    if response_doc is None:
        response = ResponseRecommendation(
            recommended="not_available", auto_action=None, approval_required=True
        )
    else:
        response_map = _mapping(response_doc, "response")
        recommended = response_map.get("recommended", "not_available")
        if not isinstance(recommended, str):
            raise AlertDocError("response.recommended must be a string")
        auto_action = response_map.get("auto_action")
        if auto_action is not None and not isinstance(auto_action, str):
            raise AlertDocError("response.auto_action must be a string or null")
        approval_required = response_map.get("approval_required", True)
        if not isinstance(approval_required, bool):
            raise AlertDocError("response.approval_required must be a boolean")
        response = ResponseRecommendation(
            recommended=recommended,
            auto_action=auto_action,
            approval_required=approval_required,
        )

    reasons = _string_list(doc.get("reasons"), "reasons")

    try:
        alert = AlertEvent(
            timestamp=timestamp,
            first_seen=first_seen,
            last_seen=last_seen,
            alert_id=alert_id,
            status=status,
            risk=risk,
            level=level,
            count=count,
            confidence=confidence,
            reasons=reasons,
            scenario=scenario,
            entities=entities,
            evidence=evidence,
            mitre=mitre,
            response=response,
            ai=None,
        )
    except Exception as exc:
        raise AlertDocError(f"invalid alert document: {exc}") from exc

    return AlertEnvelope(
        alert=alert,
        ingested=ingested,
        community_ids=_community_ids(doc, evidence),
        source_id=source_id,
    )


def _module_filter() -> dict[str, Any]:
    # Works whether event.module is dynamically mapped as text (.keyword)
    # or explicitly mapped as keyword by an index template.
    return {
        "bool": {
            "should": [
                {"term": {"event.module.keyword": "ndr-ml"}},
                {"term": {"event.module": "ndr-ml"}},
                {"match_phrase": {"event.module": "ndr-ml"}},
            ],
            "minimum_should_match": 1,
        }
    }


def search_alerts(
    config: ElkConfig,
    index: str,
    *,
    search_after: Sequence[Any] | None,
    size: int,
) -> list[dict[str, Any]]:
    """Fetch one oldest-ingestion-first page of ML alerts."""

    body: dict[str, Any] = {
        "size": size,
        "track_total_hits": False,
        "query": {"bool": {"filter": [_module_filter()]}},
        "sort": [
            {"event.ingested": {"order": "asc", "unmapped_type": "date"}},
            {"alert.id.keyword": {"order": "asc", "unmapped_type": "keyword"}},
        ],
    }
    if search_after is not None:
        body["search_after"] = list(search_after)
    raw = post_json(config, f"{index}/_search", json.dumps(body).encode("utf-8"))
    try:
        response = json.loads(raw)
    except (ValueError, TypeError) as exc:
        raise RuntimeError("invalid Elasticsearch search response") from exc
    if not isinstance(response, dict):
        raise RuntimeError("invalid Elasticsearch search response")
    hits_block = response.get("hits")
    if not isinstance(hits_block, dict):
        raise RuntimeError("Elasticsearch search response missing hits")
    hits = hits_block.get("hits")
    if not isinstance(hits, list):
        raise RuntimeError("Elasticsearch search response missing hits list")
    return [hit for hit in hits if isinstance(hit, dict)]


def fetch_raw_records(
    config: ElkConfig, index: str, *, start: datetime, end: datetime
) -> Iterator[dict[str, Any]]:
    """Zeek records with ``start <= ts < end``, as the stream worker stored them.

    The stored record is one unindexed string, so the caller matches the
    source host. A span with more records than one search returns (a full port
    scan) is read in halves.
    """

    body = {
        "size": MAX_RAW_RECORDS,
        "track_total_hits": False,
        "query": {
            "range": {"@timestamp": {"gte": start.isoformat(), "lt": end.isoformat()}}
        },
        "_source": ["record"],
    }
    raw = post_json(config, f"{index}/_search", json.dumps(body).encode("utf-8"))
    try:
        hits = json.loads(raw)["hits"]["hits"]
        if len(hits) < MAX_RAW_RECORDS:
            for hit in hits:
                yield json.loads(hit["_source"]["record"])
            return
    except (KeyError, TypeError, ValueError) as exc:
        raise RuntimeError("invalid Zeek history response") from exc
    if end - start < timedelta(seconds=1):
        raise RuntimeError(f"more than {MAX_RAW_RECORDS} Zeek records in one second")
    middle = start + (end - start) / 2
    yield from fetch_raw_records(config, index, start=start, end=middle)
    yield from fetch_raw_records(config, index, start=middle, end=end)


def hit_cursor(hit: Mapping[str, Any]) -> list[Any] | None:
    sort_values = hit.get("sort")
    if isinstance(sort_values, list) and sort_values:
        return sort_values
    source = hit.get("_source")
    if not isinstance(source, Mapping):
        return None
    event = source.get("event")
    alert = source.get("alert")
    ingested = event.get("ingested") if isinstance(event, Mapping) else None
    alert_id = alert.get("id") if isinstance(alert, Mapping) else None
    if isinstance(ingested, str) and isinstance(alert_id, str):
        return [ingested, alert_id]
    return None


def success_doc_id(alert_id: str) -> str:
    return alert_id


def error_doc_id(alert_id: str) -> str:
    # A distinct deterministic id keeps a later provider failure from ever
    # overwriting a previously successful triage document.
    return f"{alert_id}:error"


def _encode_bulk(doc_id: str, index: str, document: Mapping[str, Any]) -> bytes:
    action = {"index": {"_index": index, "_id": doc_id}}
    return (
        json.dumps(action)
        + "\n"
        + json.dumps(dict(document))
        + "\n"
    ).encode("utf-8")


def write_triage_document(
    config: ElkConfig,
    index: str,
    doc_id: str,
    document: Mapping[str, Any],
) -> None:
    """Idempotently index one triage document by deterministic document id."""

    try:
        raw = post_json(
            config,
            BULK_PATH,
            _encode_bulk(doc_id, index, document),
        )
        response = json.loads(raw)
    except (RuntimeError, ValueError, TypeError) as exc:
        raise TriageWriteError(str(exc)) from exc
    if not isinstance(response, dict):
        raise TriageWriteError("invalid Elasticsearch bulk response")
    if response.get("errors") is True:
        raise TriageWriteError("Elasticsearch rejected triage document")
    items = response.get("items")
    if isinstance(items, list) and items:
        first = items[0]
        outcome = next(iter(first.values()), {}) if isinstance(first, dict) else {}
        if not isinstance(outcome, dict) or outcome.get("error") is not None:
            raise TriageWriteError("Elasticsearch rejected triage document")


# ---------------------------------------------------------------------------
# Optional rule reference enrichment
# ---------------------------------------------------------------------------


def _parse_iso(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return None
    return parsed.astimezone(timezone.utc)


def _parse_epoch(value: Any) -> datetime | None:
    """Parse epoch seconds/millis/micros/nanos without overflowing."""

    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    number = float(value)
    if not number == number or number in {float("inf"), float("-inf")}:
        return None
    magnitude = abs(number)
    if magnitude >= 1e17:  # nanoseconds
        number /= 1e9
    elif magnitude >= 1e14:  # microseconds
        number /= 1e6
    elif magnitude >= 1e11:  # milliseconds
        number /= 1e3
    try:
        return datetime.fromtimestamp(number, tz=timezone.utc)
    except (ValueError, OverflowError, OSError):
        return None


def _parse_rule_timestamp(value: Any) -> datetime | None:
    if isinstance(value, str):
        return _parse_iso(value)
    return _parse_epoch(value)


def _metadata_text(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    cleaned = redact(value).strip()
    return cleaned[:_MAX_NAME_LEN] if cleaned else None


def rule_document_metadata(doc: Mapping[str, Any]) -> dict[str, Any]:
    """Extract only bounded rule-event metadata from a search hit source."""

    rule_id = _nested_or_dotted(
        doc,
        ("rule", "id"),
        ("rule.id",),
        ("suricata", "eve", "alert", "signature_id"),
        ("suricata.eve.alert.signature_id",),
        ("alert", "signature_id"),
        ("alert.signature_id",),
        ("signature_id",),
    )
    name = _nested_or_dotted(
        doc,
        ("rule", "name"),
        ("rule.name",),
        ("suricata", "eve", "alert", "signature"),
        ("suricata.eve.alert.signature",),
        ("alert", "signature"),
        ("alert.signature",),
        ("signature",),
        ("message",),
    )
    timestamp_value = doc.get("@timestamp")
    if timestamp_value is None:
        timestamp_value = doc.get("timestamp")
    timestamp = _parse_rule_timestamp(timestamp_value)
    if timestamp is not None:
        timestamp_text = timestamp.isoformat().replace("+00:00", "Z")
    else:
        timestamp_text = None
    community_id = _nested_or_dotted(
        doc,
        ("network", "community_id"),
        ("network.community_id",),
        ("community_id",),
    )
    src_ip = _nested_or_dotted(
        doc,
        ("source", "ip"),
        ("source.ip",),
        ("src_ip",),
        ("id", "orig_h"),
    )
    dst_ip = _nested_or_dotted(
        doc,
        ("destination", "ip"),
        ("destination.ip",),
        ("dst_ip",),
        ("id", "resp_h"),
    )
    first_seen = _parse_iso(
        _nested_or_dotted(doc, ("alert", "first_seen"), ("alert.first_seen",))
    )
    last_seen = _parse_iso(
        _nested_or_dotted(doc, ("alert", "last_seen"), ("alert.last_seen",))
    )
    return {
        "rule_id": str(rule_id) if isinstance(rule_id, (str, int)) else None,
        "name": _metadata_text(name),
        "timestamp": timestamp,
        "timestamp_text": timestamp_text,
        "community_id": str(community_id) if isinstance(community_id, str) else None,
        "src_ip": str(src_ip) if isinstance(src_ip, str) else None,
        "dst_ip": str(dst_ip) if isinstance(dst_ip, str) else None,
        "first_seen": first_seen,
        "last_seen": last_seen,
    }


def _time_overlap(
    alert: AlertEvent, meta: Mapping[str, Any], start: datetime | None = None
) -> bool:
    alert_start = start or alert.first_seen or alert.timestamp
    alert_end = alert.last_seen or alert.timestamp
    rule_start = meta.get("first_seen") or meta.get("timestamp")
    rule_end = meta.get("last_seen") or meta.get("timestamp")
    if not isinstance(rule_start, datetime) or not isinstance(rule_end, datetime):
        return False
    if rule_end < rule_start:
        rule_start, rule_end = rule_end, rule_start
    return rule_start <= alert_end and alert_start <= rule_end


def match_rule_document(
    envelope: AlertEnvelope,
    doc: Mapping[str, Any],
    *,
    start: datetime | None = None,
    destinations: Collection[str] = (),
) -> dict[str, str] | None:
    """Return safe metadata only for a reliable rule-event match.

    ``destinations`` are the hosts the source is known to have contacted, for
    alerts (scan, brute force) that have no single destination.
    """

    meta = rule_document_metadata(doc)
    alert = envelope.alert
    rule_id = meta.get("rule_id")
    name = meta.get("name")
    if not rule_id and not name:
        return None

    if not _time_overlap(alert, meta, start):
        return None

    rule_community = meta.get("community_id")
    matched_by: str | None = None
    if envelope.community_ids:
        if rule_community:
            if rule_community not in envelope.community_ids:
                return None
            matched_by = "community_id"
        else:
            # Fall back to endpoint+time only when the rule event lacks a
            # community id; a conflicting community id is never overridden.
            matched_by = "endpoint_time"
    else:
        matched_by = "endpoint_time"

    if matched_by == "endpoint_time":
        alert_src = alert.entities.get("src_ip")
        allowed = _destinations(alert, destinations)
        if not alert_src or not allowed:
            return None
        if meta.get("src_ip") != alert_src or meta.get("dst_ip") not in allowed:
            return None

    ref: dict[str, str] = {
        "matched_by": matched_by,
        "timestamp": str(
            meta.get("timestamp_text")
            or (
                meta["timestamp"].isoformat().replace("+00:00", "Z")
                if isinstance(meta.get("timestamp"), datetime)
                else ""
            )
        ),
    }
    if rule_id:
        ref["rule_id"] = rule_id
    if name:
        ref["name"] = name
    if rule_community:
        ref["community_id"] = rule_community
    if not ref.get("rule_id") and not ref.get("name"):
        return None
    return ref


def _destinations(alert: AlertEvent, contacted: Collection[str]) -> list[str]:
    single = alert.entities.get("dst_ip")
    return [single] if single else sorted(set(contacted) - {alert.entities.get("src_ip")})


SearchHook = Callable[[str, dict[str, Any]], dict[str, Any]]


def _default_rule_search(config: ElkConfig) -> SearchHook:
    def search(index: str, body: dict[str, Any]) -> dict[str, Any]:
        raw = post_json(config, f"{index}/_search", json.dumps(body).encode("utf-8"))
        result = json.loads(raw)
        if not isinstance(result, dict):
            raise RuntimeError("invalid rule search response")
        return result

    return search


def _rule_query_body(
    envelope: AlertEnvelope,
    size: int,
    start_at: datetime | None,
    destinations: Collection[str],
) -> dict[str, Any]:
    alert = envelope.alert
    start = (start_at or alert.first_seen or alert.timestamp).isoformat().replace("+00:00", "Z")
    end = (alert.last_seen or alert.timestamp).isoformat().replace("+00:00", "Z")
    filters: list[dict[str, Any]] = [
        {"range": {"@timestamp": {"gte": start, "lte": end}}}
    ]
    community_ids = list(envelope.community_ids)
    src = alert.entities.get("src_ip")
    dst = _destinations(alert, destinations)
    match_clauses: list[dict[str, Any]] = []
    if community_ids:
        match_clauses.append(
            {
                "bool": {
                    "should": [
                        {"terms": {"network.community_id.keyword": community_ids}},
                        {"terms": {"network.community_id": community_ids}},
                        {"terms": {"community_id.keyword": community_ids}},
                        {"terms": {"community_id": community_ids}},
                    ],
                    "minimum_should_match": 1,
                }
            }
        )
    if src and dst:
        match_clauses.append(
            {
                "bool": {
                    "filter": [
                        {
                            "bool": {
                                "should": [
                                    {"term": {"source.ip.keyword": src}},
                                    {"term": {"source.ip": src}},
                                    {"term": {"src_ip.keyword": src}},
                                    {"term": {"src_ip": src}},
                                    {"term": {"id.orig_h": src}},
                                ],
                                "minimum_should_match": 1,
                            }
                        },
                        {
                            "bool": {
                                "should": [
                                    {"terms": {"destination.ip.keyword": dst}},
                                    {"terms": {"destination.ip": dst}},
                                    {"terms": {"dst_ip.keyword": dst}},
                                    {"terms": {"dst_ip": dst}},
                                    {"terms": {"id.resp_h": dst}},
                                ],
                                "minimum_should_match": 1,
                            }
                        },
                    ]
                }
            }
        )
    if not match_clauses:
        return {}
    if len(match_clauses) == 1:
        filters.append(match_clauses[0])
    else:
        filters.append(
            {
                "bool": {
                    "should": match_clauses,
                    "minimum_should_match": 1,
                }
            }
        )
    return {
        "size": size,
        "track_total_hits": False,
        "sort": [{"@timestamp": {"order": "asc", "unmapped_type": "date"}}],
        "_source": [
            "@timestamp",
            "timestamp",
            "rule.id",
            "rule.name",
            "network.community_id",
            "community_id",
            "source.ip",
            "destination.ip",
            "src_ip",
            "dst_ip",
            "id.orig_h",
            "id.resp_h",
            "alert.first_seen",
            "alert.last_seen",
            "alert.signature",
            "alert.signature_id",
            "suricata.eve.alert.signature",
            "suricata.eve.alert.signature_id",
        ],
        "query": {"bool": {"filter": filters}},
    }


def lookup_rule_refs(
    envelope: AlertEnvelope,
    *,
    config: ElkConfig | None = None,
    index: str | None = None,
    search: SearchHook | None = None,
    max_refs: int = 5,
    start: datetime | None = None,
    destinations: Collection[str] = (),
) -> list[dict[str, str]]:
    """Matching rule alerts, one entry per signature; never raises into triage.

    ``count`` is limited to the events of one search page.
    """

    if search is None:
        if config is None or not index:
            return []
        search = _default_rule_search(config)
    body = _rule_query_body(envelope, _RULE_PAGE_SIZE, start, destinations)
    if not body:
        return []
    query_index = index or ""
    try:
        response = search(query_index, body)
    except Exception as exc:  # missing read permission must not break triage
        logger.warning("optional rule reference lookup failed: %s", exc)
        return []
    if not isinstance(response, dict):
        return []
    hits_block = response.get("hits")
    hits = hits_block.get("hits") if isinstance(hits_block, dict) else None
    if not isinstance(hits, list):
        return []
    refs: dict[tuple[str | None, str | None], dict[str, str]] = {}
    counts: Counter[tuple[str | None, str | None]] = Counter()
    for hit in hits:
        if not isinstance(hit, dict):
            continue
        source = hit.get("_source")
        if not isinstance(source, Mapping):
            continue
        try:
            ref = match_rule_document(
                envelope, source, start=start, destinations=destinations
            )
        except Exception as exc:
            logger.warning("skipping malformed optional rule hit: %s", exc)
            continue
        if ref is None:
            continue
        signature = (ref.get("rule_id"), ref.get("name"))
        refs.setdefault(signature, ref)
        counts[signature] += 1
    return [
        {**refs[signature], "count": str(count)}
        for signature, count in counts.most_common(max_refs)
    ]

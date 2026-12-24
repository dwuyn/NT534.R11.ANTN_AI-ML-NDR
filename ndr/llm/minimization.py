"""Minimise alert data before provider calls and validate provider output."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from collections.abc import Mapping, Sequence
from typing import Any

from ndr.contracts import AiSummary, AlertEvent, Mitre
from ndr.llm.contracts import MinimalAlert, TriageOutput
from ndr.llm.guardrail import ipv4_addresses, redact, validate_provider_output
from ndr.llm.rag import PLAYBOOKS

#: Evidence keys that are safe metadata/IDs for the provider.  Raw log
#: payloads, rule destinations and any other evidence key never leave the
#: consumer.
EVIDENCE_KEYS: tuple[str, ...] = (
    "detections",
    "uids",
    "models",
    "rules",
    "anomaly_detections",
    "ml_anomalies",
    "rule_alerts",
    "top_features",
)
ENTITY_KEYS: tuple[str, ...] = (
    "src_ip",
    "dst_ip",
    "dst_port",
    "proto",
    "domain",
)

MAX_EVIDENCE_ITEMS = 50
MAX_EVIDENCE_ID_LEN = 256
MAX_ENTITY_VALUE_LEN = 256
MAX_REASON_ITEMS = 20
MAX_REASON_LEN = 200
MAX_SCENARIO_LEN = 100
MAX_RULE_REFS = 5
MAX_OUTPUT_TEXT_LEN = 4000
MAX_OUTPUT_ITEM_LEN = 1000

_CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


#: Completed containment. Triage has no response tools, so any such claim is
#: invented; "should be blocked" or "not isolated yet" is fine.
_RESPONSE_DONE_RE = re.compile(
    r"\b(?:rate[- ]limited|isolated|blocked|locked|quarantined|sinkholed|"
    r"disabled|contained|mitigated)\b",
    re.IGNORECASE,
)
_NOT_DONE_RE = re.compile(
    r"\b(?:should|must|could|can|cannot|may|might|to|if|whether|not|no|never|"
    r"before|until|unless|recommend\w*|consider)\b",
    re.IGNORECASE,
)


class ProviderOutputError(ValueError):
    """Raised when provider output fails the stricter triage checks."""


def _clean_text(value: Any, *, limit: int) -> str:
    if not isinstance(value, str):
        return ""
    value = _CONTROL_RE.sub(" ", value).strip()
    value = redact(value)
    if len(value) > limit:
        value = value[:limit]
    return value


def minimize_alert(alert: AlertEvent) -> MinimalAlert:
    """Build the strict allowlist view sent to an LLM provider.

    The alert's ``response`` recommendation, raw evidence payloads, internal
    identities and any unknown keys are intentionally absent.
    """

    evidence: dict[str, list[str]] = {}
    for key in EVIDENCE_KEYS:
        raw = alert.evidence.get(key)
        if raw is None:
            continue
        if not isinstance(raw, list):
            raise ValueError(f"evidence.{key} must be a list of strings")
        cleaned: list[str] = []
        for item in raw:
            if not isinstance(item, str):
                raise ValueError(f"evidence.{key} must contain only strings")
            text = _clean_text(item, limit=MAX_EVIDENCE_ID_LEN)
            if text:
                cleaned.append(text)
            if len(cleaned) >= MAX_EVIDENCE_ITEMS:
                break
        evidence[key] = cleaned

    if "detections" not in evidence:
        raise ValueError("alert evidence must include detections")

    entities: dict[str, str] = {}
    for key in ENTITY_KEYS:
        raw = alert.entities.get(key)
        if not isinstance(raw, str):
            continue
        text = _clean_text(raw, limit=MAX_ENTITY_VALUE_LEN)
        if text:
            entities[key] = text

    reasons = [
        text
        for text in (
            _clean_text(item, limit=MAX_REASON_LEN) for item in alert.reasons[:MAX_REASON_ITEMS]
        )
        if text
    ]

    return MinimalAlert(
        alert_id=_clean_text(alert.alert_id, limit=MAX_EVIDENCE_ID_LEN),
        timestamp=alert.timestamp,
        first_seen=alert.first_seen,
        last_seen=alert.last_seen,
        risk=alert.risk,
        level=alert.level,
        scenario=_clean_text(alert.scenario or "default", limit=MAX_SCENARIO_LEN)
        or "default",
        count=alert.count,
        confidence=alert.confidence,
        reasons=reasons,
        entities=entities,
        evidence=evidence,
        mitre=alert.mitre,
    )


def minimize_rule_refs(refs: Sequence[Mapping[str, Any]]) -> list[dict[str, str]]:
    """Allowlist the limited metadata of optional matching rule events."""

    allowed = ("rule_id", "name", "timestamp", "matched_by", "community_id")
    result: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for ref in refs:
        if not isinstance(ref, Mapping):
            continue
        clean: dict[str, str] = {}
        for key in allowed:
            value = ref.get(key)
            if value is None:
                continue
            text = _clean_text(str(value), limit=MAX_EVIDENCE_ID_LEN)
            if text:
                clean[key] = text
        if not clean:
            continue
        identity = (clean.get("rule_id", ""), clean.get("timestamp", ""))
        if identity in seen:
            continue
        seen.add(identity)
        result.append(clean)
        if len(result) >= MAX_RULE_REFS:
            break
    return result


def playbook_for(scenario: str | None) -> str:
    steps = PLAYBOOKS.get(scenario or "", PLAYBOOKS["default"])
    return "\n".join(f"- {step}" for step in steps)


def playbook_actions(scenario: str | None) -> list[str]:
    return list(PLAYBOOKS.get(scenario or "", PLAYBOOKS["default"]))


def allowed_evidence_ids(alert: AlertEvent | MinimalAlert) -> set[str]:
    ids: set[str] = set()
    for key in ("detections", "uids"):
        raw = alert.evidence.get(key) or []
        ids.update(str(item) for item in raw if isinstance(item, str))
    return ids


def _allowed_ips(alert: AlertEvent | MinimalAlert) -> set[str]:
    allowed: set[str] = set()
    for value in alert.entities.values():
        if not isinstance(value, str):
            continue
        try:
            allowed.add(str(ipaddress.ip_address(value)))
        except ValueError:
            pass
    raw_rule_ips = alert.evidence.get("rule_dst_ips") or []
    for value in raw_rule_ips:
        if not isinstance(value, str):
            continue
        try:
            allowed.add(str(ipaddress.ip_address(value)))
        except ValueError:
            pass
    return allowed


def _validate_evidence_ids(output: TriageOutput, alert: AlertEvent | MinimalAlert) -> None:
    allowed = allowed_evidence_ids(alert)
    for item in output.evidence:
        if not item.strip():
            raise ProviderOutputError("provider evidence contains an empty id")
        if item not in allowed:
            raise ProviderOutputError(
                f"provider cited evidence id not present in alert: {item[:80]!r}"
            )


def _validate_actions(output: TriageOutput, scenario: str | None) -> None:
    allowed = set(playbook_actions(scenario))
    for action in output.actions:
        if action not in allowed:
            raise ProviderOutputError(
                f"provider action is not in the supplied playbook: {action[:80]!r}"
            )


def _validate_mitre(output: TriageOutput, alert: AlertEvent | MinimalAlert) -> None:
    if output.mitre != alert.mitre:
        raise ProviderOutputError("provider mitre does not match the alert")


def _validate_ips(output: TriageOutput, alert: AlertEvent | MinimalAlert) -> None:
    allowed = _allowed_ips(alert)
    parts = [output.summary, *output.evidence, *output.hypotheses, *output.caveats]
    found: set[str] = set()
    for text in parts:
        found.update(ipv4_addresses(text))
    unknown = found - allowed
    if unknown:
        raise ProviderOutputError(
            "provider output contains addresses absent from the alert: "
            + ", ".join(sorted(unknown)[:5])
        )


def _validate_no_claimed_response(output: TriageOutput) -> None:
    for text in (output.summary, *output.hypotheses, *output.caveats):
        for match in _RESPONSE_DONE_RE.finditer(text):
            clause = re.split(r"[.;]", text[: match.start()])[-1]
            if not _NOT_DONE_RE.search(clause):
                raise ProviderOutputError(
                    "provider claims a response that never happened: "
                    f"{text[max(0, match.start() - 60) : match.end()]!r}"
                )


def validate_triage_output(
    raw: str,
    alert: AlertEvent | MinimalAlert,
    *,
    provider_name: str,
) -> tuple[AiSummary, TriageOutput]:
    """Strictly validate provider JSON and return the safe ``AiSummary``."""

    try:
        output = validate_provider_output(raw)
    except ValueError as exc:
        raise ProviderOutputError(str(exc)) from exc
    if not output.summary.strip():
        raise ProviderOutputError("provider summary is empty")
    _validate_mitre(output, alert)
    _validate_evidence_ids(output, alert)
    _validate_actions(output, alert.scenario)
    _validate_ips(output, alert)
    _validate_no_claimed_response(output)

    ai = AiSummary(
        summary=_clean_text(output.summary, limit=MAX_OUTPUT_TEXT_LEN),
        model=provider_name,
        confidence=output.confidence,
        evidence=[
            _clean_text(item, limit=MAX_OUTPUT_ITEM_LEN)
            for item in output.evidence
        ],
        hypotheses=[
            _clean_text(item, limit=MAX_OUTPUT_ITEM_LEN)
            for item in output.hypotheses
        ],
        actions=list(output.actions),
        mitre=output.mitre,
        caveats=[
            _clean_text(item, limit=MAX_OUTPUT_ITEM_LEN)
            for item in output.caveats
        ],
    )
    return ai, output


def prompt_sha256(
    alert: MinimalAlert,
    playbook: str,
    rule_refs: Sequence[Mapping[str, str]] = (),
) -> str:
    payload = {
        "alert": alert.model_dump(mode="json"),
        "playbook": playbook,
        "rule_refs": list(rule_refs),
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(encoded).hexdigest()



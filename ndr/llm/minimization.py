"""Minimise alert data before provider calls and validate provider output."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from collections.abc import Mapping, Sequence
from datetime import timedelta
from typing import Any

from ndr.contracts import AiSummary, AlertEvent
from ndr.llm.contracts import MinimalAlert, TriageOutput
from ndr.llm.facts import WINDOW_SEC
from ndr.llm.guardrail import (
    ip_addresses,
    known_numbers,
    quoted_numbers,
    redact,
    replace_addresses,
    validate_provider_output,
)
from ndr.llm.rag import PLAYBOOKS

ENTITY_KEYS: tuple[str, ...] = (
    "src_ip",
    "dst_ip",
    "dst_port",
    "proto",
    "domain",
)

MAX_EVIDENCE_ID_LEN = 256
MAX_ENTITY_VALUE_LEN = 256
MAX_SCENARIO_LEN = 100
MAX_RULE_REFS = 5
MAX_OUTPUT_TEXT_LEN = 4000
MAX_OUTPUT_ITEM_LEN = 1000
#: Citable like a fact when Suricata alerts were matched.
RULE_REFS_FACT = "rule_refs"

_CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")

#: RFC 2544 benchmark range: IPv4-shaped, so the output checks still apply.
_ALIAS_BASE = ipaddress.IPv4Address("198.18.0.0")


#: Completed containment. Triage has no response tools, so any such claim is
#: invented; "should be blocked" or "not isolated yet" is fine.
_RESPONSE_DONE_RE = re.compile(
    r"\b(?:rate[- ]limited|isolated|blocked|locked|quarantined|sinkholed|"
    r"disabled|contained|mitigated)\b",
    re.IGNORECASE,
)
#: An instruction to the analyst ("Ensure the scanner is rate-limited") asks for
#: the state, it does not claim it. "check" and "confirm" count only as the verb
#: that opens the clause; elsewhere they are often nouns or reports.
_NOT_DONE_RE = re.compile(
    r"^\W*(?:verify|confirm|check)\b|"
    r"\b(?:should|must|could|can|cannot|may|might|to|if|whether|not|no|never|"
    r"before|until|unless|recommend\w*|consider|ensure)\b",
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


def minimize_alert(
    alert: AlertEvent, facts: Mapping[str, Any] | None = None
) -> MinimalAlert:
    """Build the strict allowlist view sent to an LLM provider.

    Without log facts the model still gets the detector's own feature values;
    scores, ids, the response recommendation and unknown keys never leave.
    """

    measured = dict(facts or {})
    if not measured:
        measured["model_features"] = [
            _clean_text(item, limit=MAX_EVIDENCE_ID_LEN)
            for item in alert.evidence.get("top_features", [])[:MAX_RULE_REFS]
        ]
    measured["alert_windows"] = alert.count

    entities: dict[str, str] = {}
    for key in ENTITY_KEYS:
        text = _clean_text(alert.entities.get(key), limit=MAX_ENTITY_VALUE_LEN)
        if text:
            entities[key] = text

    return MinimalAlert(
        alert_id=alert.alert_id,
        scenario=_clean_text(alert.scenario, limit=MAX_SCENARIO_LEN) or "default",
        observed_from=(alert.first_seen or alert.timestamp) - timedelta(seconds=WINDOW_SEC),
        observed_to=alert.last_seen or alert.timestamp,
        entities=entities,
        mitre=alert.mitre,
        facts=measured,
    )


def minimize_rule_refs(refs: Sequence[Mapping[str, Any]]) -> list[dict[str, str]]:
    """Allowlist the limited metadata of optional matching rule events."""

    allowed = ("rule_id", "name", "timestamp", "matched_by", "count", "community_id")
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


def alias_addresses(
    alert: MinimalAlert, rule_refs: Sequence[Mapping[str, str]]
) -> tuple[MinimalAlert, list[dict[str, str]], dict[str, str]]:
    """Replace every IP with an alias before anything leaves the box.

    Returns the alias-to-address map for :func:`restore_addresses`. Community
    ids are dropped: they are an unsalted hash of the addresses.
    """

    aliases: dict[str, str] = {}

    def swap(address: str) -> str:
        return aliases.setdefault(address, str(_ALIAS_BASE + len(aliases) + 1))

    aliased = MinimalAlert.model_validate_json(
        replace_addresses(alert.model_dump_json(), swap)
    )
    refs = [
        {
            key: replace_addresses(value, swap)
            for key, value in ref.items()
            if key != "community_id"
        }
        for ref in rule_refs
    ]
    return aliased, refs, {alias: address for address, alias in aliases.items()}


def restore_addresses(ai: AiSummary, aliases: Mapping[str, str]) -> AiSummary:
    """Put the real addresses back into validated provider output."""

    return AiSummary.model_validate_json(
        replace_addresses(ai.model_dump_json(), lambda ip: aliases.get(ip, ip))
    )


def playbook_for(scenario: str | None) -> str:
    steps = PLAYBOOKS.get(scenario or "", PLAYBOOKS["default"])
    return "\n".join(f"- {step}" for step in steps)


def playbook_actions(scenario: str | None) -> list[str]:
    return list(PLAYBOOKS.get(scenario or "", PLAYBOOKS["default"]))


def prompt_input(
    alert: MinimalAlert, rule_refs: Sequence[Mapping[str, str]] = ()
) -> str:
    """The alert data exactly as the model reads it."""

    payload = alert.model_dump(mode="json", exclude={"alert_id", "mitre"})
    if rule_refs:
        payload[RULE_REFS_FACT] = list(rule_refs)
    return json.dumps(payload, separators=(",", ":"), sort_keys=True)


def citable_facts(
    alert: MinimalAlert, rule_refs: Sequence[Mapping[str, str]] = ()
) -> list[str]:
    return [*alert.facts, *([RULE_REFS_FACT] if rule_refs else [])]


def _reject_unknown(kind: str, found: set, allowed: set) -> None:
    unknown = found - allowed
    if unknown:
        raise ProviderOutputError(
            f"provider output contains {kind} absent from the alert: "
            + ", ".join(sorted(str(item)[:80] for item in unknown)[:5])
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
    alert: MinimalAlert,
    *,
    provider_name: str,
    rule_refs: Sequence[Mapping[str, str]] = (),
) -> AiSummary:
    """Strictly validate provider JSON and return the safe ``AiSummary``."""

    try:
        output = validate_provider_output(raw)
    except ValueError as exc:
        raise ProviderOutputError(str(exc)) from exc
    if not output.summary.strip():
        raise ProviderOutputError("provider summary is empty")
    given = prompt_input(alert, rule_refs)
    written = "\n".join([output.summary, *output.hypotheses, *output.caveats])
    _reject_unknown("facts", set(output.evidence), set(citable_facts(alert, rule_refs)))
    _reject_unknown("actions", set(output.actions), set(playbook_actions(alert.scenario)))
    _reject_unknown("addresses", ip_addresses(written), ip_addresses(given))
    _reject_unknown("numbers", quoted_numbers(written), known_numbers(given))
    _validate_no_claimed_response(output)

    def items(values: Sequence[str]) -> list[str]:
        return [_clean_text(value, limit=MAX_OUTPUT_ITEM_LEN) for value in values]

    return AiSummary(
        summary=_clean_text(output.summary, limit=MAX_OUTPUT_TEXT_LEN),
        model=provider_name,
        evidence=list(output.evidence),
        hypotheses=items(output.hypotheses),
        actions=list(output.actions),
        mitre=alert.mitre,
        caveats=items(output.caveats),
    )


def prompt_sha256(
    alert: MinimalAlert,
    playbook: str,
    rule_refs: Sequence[Mapping[str, str]] = (),
) -> str:
    text = f"{playbook}\n{prompt_input(alert, rule_refs)}"
    return hashlib.sha256(text.encode()).hexdigest()

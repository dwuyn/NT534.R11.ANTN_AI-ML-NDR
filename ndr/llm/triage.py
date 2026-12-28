"""Ask a provider about one alert, for the stream worker and the batch CLI."""

from __future__ import annotations

import logging
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from ndr.contracts import AiSummary, AlertEvent
from ndr.llm.audit import write_audit
from ndr.llm.contracts import MinimalAlert, TriageResult
from ndr.llm.minimization import (
    alias_addresses,
    minimize_alert,
    playbook_for,
    prompt_sha256,
    restore_addresses,
    validate_triage_output,
)
from ndr.llm.provider import TriageProvider, TriageRequest, is_loopback_url

logger = logging.getLogger(__name__)

TRIAGE_LEVELS = frozenset({"high", "critical"})


def ask(
    provider: TriageProvider,
    alert: MinimalAlert,
    rule_refs: Sequence[Mapping[str, str]] = (),
    *,
    audit_path: Path | None = None,
    timestamp: str | None = None,
) -> AiSummary:
    """One validated answer; raises on provider errors and rejected output."""

    base_url = getattr(provider, "base_url", None)
    aliases: dict[str, str] = {}
    refs = [dict(ref) for ref in rule_refs]
    # Internal addresses never leave the box; the answer is mapped back.
    if base_url and not is_loopback_url(base_url):
        alert, refs, aliases = alias_addresses(alert, refs)
    playbook = playbook_for(alert.scenario)
    record: dict[str, Any] = {
        "timestamp": timestamp,
        "alert_id": alert.alert_id,
        "provider": provider.name,
        "prompt_sha256": prompt_sha256(alert, playbook, refs),
    }
    error: str | None = None
    try:
        raw = provider.complete(
            TriageRequest(alert=alert, playbook=playbook, rule_refs=tuple(refs))
        )
        ai = validate_triage_output(
            raw, alert, provider_name=provider.name, rule_refs=refs
        )
    except Exception as exc:
        error = str(exc)
        raise
    finally:
        if audit_path is not None:
            try:
                write_audit(audit_path, {**record, "ok": error is None, "error": error})
            except OSError as exc:
                logger.warning("could not write LLM triage audit: %s", exc)
    return restore_addresses(ai, aliases)


def triage_alert(
    alert: AlertEvent,
    provider: TriageProvider,
    audit_path: Path | None = None,
) -> TriageResult:
    if alert.level not in TRIAGE_LEVELS:
        raise ValueError("LLM triage only for high/critical")
    ai = ask(
        provider,
        minimize_alert(alert),
        audit_path=audit_path,
        timestamp=alert.timestamp.isoformat(),
    )
    return TriageResult(alert_id=alert.alert_id, ai=ai)


def triage_alerts(
    alerts: Sequence[AlertEvent],
    provider: TriageProvider,
    audit_path: Path | None = None,
) -> list[TriageResult]:
    eligible = [alert for alert in alerts if alert.level in TRIAGE_LEVELS]
    eligible.sort(key=lambda alert: (-alert.risk, alert.alert_id))
    return [
        triage_alert(alert, provider, audit_path=audit_path) for alert in eligible
    ]

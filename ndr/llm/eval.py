"""Deterministic evaluation harness for the mock LLM triage path."""

from __future__ import annotations

import logging
from collections.abc import Sequence
from datetime import datetime, timedelta, timezone

from ndr.contracts import AlertEvent, Mitre, ResponseRecommendation
from ndr.llm.contracts import TriageResult
from ndr.llm.minimization import ProviderOutputError
from ndr.llm.provider import TriageProvider
from ndr.llm.triage import triage_alert
from ndr.risk.engine import ALERT_RULES, risk_level

logger = logging.getLogger(__name__)

_EVAL_BASE = datetime(2026, 2, 1, tzinfo=timezone.utc)

_EVAL_SPECS: tuple[tuple[str, str, str, str, int], ...] = (
    ("port_scan", "NDR-ML-SCAN-001", "192.168.217.132", "192.168.217.10", 90),
    ("brute_force", "NDR-ML-BRUTE-001", "192.168.217.132", "192.168.217.20", 78),
    ("malware_download", "NDR-ML-MALWARE-001", "192.168.217.50", "203.0.113.44", 82),
    ("c2_beaconing", "NDR-ML-BEACON-001", "192.168.217.60", "198.51.100.7", 93),
    ("lateral_movement", "NDR-ML-LATERAL-001", "192.168.217.132", "192.168.217.129", 91),
    ("dns_tunneling", "NDR-ML-DNS-001", "192.168.217.70", "192.168.217.2", 80),
)


def build_eval_alerts() -> list[AlertEvent]:
    alerts: list[AlertEvent] = []
    for index, (scenario, rule_id, src_ip, dst_ip, risk) in enumerate(_EVAL_SPECS):
        meta = ALERT_RULES[rule_id]
        timestamp = _EVAL_BASE + timedelta(minutes=index)
        slug = scenario.replace("_", "-")
        alerts.append(
            AlertEvent(
                timestamp=timestamp,
                first_seen=timestamp,
                last_seen=timestamp,
                alert_id=f"eval-{slug}",
                status="open",
                risk=risk,
                level=risk_level(risk),
                count=1,
                confidence=0.95,
                reasons=[meta.reason],
                scenario=scenario,
                entities={"src_ip": src_ip, "dst_ip": dst_ip},
                evidence={
                    "detections": [
                        f"fs-{slug}-001",
                        f"fs-{slug}-002",
                        f"fs-{slug}-003",
                    ],
                    "uids": [f"C-{index:02d}0001", f"C-{index:02d}0002"],
                    "models": [f"{scenario}_lgbm"],
                    "rules": [rule_id],
                    "anomaly_detections": [],
                },
                mitre=Mitre(
                    tactic=list(meta.tactic),
                    technique=list(meta.technique),
                ),
                response=ResponseRecommendation(
                    recommended="notify_and_request_approval",
                    auto_action=None,
                    approval_required=True,
                ),
            )
        )
    return alerts


def summarize_triage(
    alerts: Sequence[AlertEvent],
    results: Sequence[TriageResult],
) -> dict:
    """Share of alerts with an accepted answer, and what those answers contain."""

    count = len(results)
    return {
        "triage_count": count,
        "valid_rate": count / len(alerts) if alerts else 0.0,
        "evidence_rate": sum(bool(r.ai.evidence) for r in results) / count if count else 0.0,
        "action_rate": sum(bool(r.ai.actions) for r in results) / count if count else 0.0,
    }


def evaluate_triage(
    alerts: Sequence[AlertEvent],
    provider: TriageProvider,
) -> dict:
    results: list[TriageResult] = []
    for alert in alerts:
        try:
            results.append(triage_alert(alert, provider))
        except ProviderOutputError as exc:
            logger.warning("%s: %s", alert.alert_id, exc)
    return summarize_triage(alerts, results)

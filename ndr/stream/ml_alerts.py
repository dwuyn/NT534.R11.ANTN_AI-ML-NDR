"""Group learned detections without a rule seed or a second alert gate."""

from __future__ import annotations

import hashlib
import json
from collections import defaultdict
from collections.abc import Sequence

from ndr.contracts import AlertEvent, DetectionEvent, Mitre, ResponseRecommendation
from ndr.risk.engine import ALERT_RULES, ANOMALY_RULE_ID

ALERT_BUCKET_SECONDS = 900


def build_ml_alerts(detections: Sequence[DetectionEvent]) -> list[AlertEvent]:
    groups: dict[tuple, dict[str, DetectionEvent]] = defaultdict(dict)
    anomalies: dict[str, list[DetectionEvent]] = defaultdict(list)
    for event in detections:
        if not event.is_alert or event.rarity is None:
            continue
        if event.rule.id == ANOMALY_RULE_ID:
            anomalies[event.entity.src_ip].append(event)
            continue
        if (
            event.rule.id not in ALERT_RULES
            or event.rule.id == "NDR-ML-MALWARE-001"
            or event.model.type == "scorecard"
        ):
            continue
        entity = event.entity
        bucket = int(event.timestamp.timestamp() // ALERT_BUCKET_SECONDS)
        key = (event.rule.id, entity.src_ip, entity.dst_ip, entity.dst_port,
               entity.proto, entity.domain, bucket)
        groups[key][event.snapshot_id] = event

    alerts: list[AlertEvent] = []
    for key, unique in groups.items():
        events = sorted(unique.values(), key=lambda event: (event.timestamp, event.snapshot_id))
        first, last = events[0], events[-1]
        best = max(events, key=lambda event: event.score)
        meta = ALERT_RULES[first.rule.id]
        alert_id = hashlib.sha256(json.dumps(key).encode()).hexdigest()[:32]
        first_window = min(event.window.start for event in events)
        last_window = max(event.window.end for event in events)
        supplemental = sorted({
            event.snapshot_id
            for event in anomalies.get(first.entity.src_ip, ())
            if event.window.start < last_window and event.window.end > first_window
        })
        entities = {
            name: str(value)
            for name, value in first.entity.model_dump(exclude={"type"}).items()
            if value is not None
        }
        alerts.append(AlertEvent(
            alert_id=alert_id,
            timestamp=first.timestamp,
            first_seen=first.timestamp,
            last_seen=last.timestamp,
            risk=round(100 * best.score),
            level="high",
            count=len(events),
            confidence=best.score,
            reasons=[meta.reason],
            scenario=meta.scenario,
            entities=entities,
            evidence={
                "detections": sorted(unique),
                "ml_anomalies": supplemental,
                "uids": sorted({uid for event in events for uid in event.uids}),
                "models": sorted({f"{event.model.name}:{event.model.version}" for event in events}),
                "top_features": [f"{item.name}={item.value:.5g}" for item in best.top_features],
            },
            mitre=Mitre(tactic=list(meta.tactic), technique=list(meta.technique)),
            response=ResponseRecommendation(recommended="analyst_review"),
        ))
    return sorted(alerts, key=lambda alert: (alert.timestamp, alert.alert_id))

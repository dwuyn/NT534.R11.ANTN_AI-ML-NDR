"""Deduplicate detections and fuse them into risk-scored alerts."""

from __future__ import annotations

import hashlib
import json
import math
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field

from ndr.contracts import (
    AlertEvent,
    DetectionEvent,
    Entity,
    Mitre,
    ModelInfo,
    ResponseRecommendation,
    RuleInfo,
    Window,
)
from ndr.features.layer0 import notice_slug, suricata_category_slug

RISK_WINDOW_SECONDS = 1800
INTEL_BONUS = 10
ASSET_BONUS = 10
AGREEMENT_BONUS = 10
RULE_AGREEMENT_BONUS = 10
RULE_BASE_RISK = 50.0
ANOMALY_BONUS = 10
KILL_CHAIN_BONUS = 5
ALLOWLIST_PENALTY = 10
FP_PENALTY = 10
FP_RATE_THRESHOLD = 0.5
RARITY_FLOOR = 0.01

ANOMALY_RULE_ID = "NDR-ML-ANOM-001"

#: Zeek notice slug (``notice_slug``) -> D8 alert scenario.
NOTICE_SCENARIOS: dict[str, str] = {
    "port_scan": "port_scan",
    "ssh_bruteforce": "brute_force",
    "ftp_bruteforce": "brute_force",
    "c2_beacon": "c2_beaconing",
    "dns_tunneling": "dns_tunneling",
    "intel": "intel",
    "other": "zeek_notice",
}

#: Suricata category slug (``suricata_category_slug``) -> D8 alert scenario.
SURICATA_SCENARIOS: dict[str, str] = {
    "attempted_admin": "brute_force",
    "policy_violation": "policy_violation",
    "trojan": "malware_download",
    "malware": "malware_download",
    "other": "suricata_alert",
}

#: Rule sources without a specific scenario; they may corroborate any ML group.
GENERIC_RULE_SCENARIOS = frozenset({"zeek_notice", "suricata_alert"})


@dataclass(frozen=True)
class DetectorMeta:
    scenario: str
    tactic: tuple[str, ...]
    technique: tuple[str, ...]
    stage: int
    reason: str


ALERT_RULES: dict[str, DetectorMeta] = {
    "NDR-ML-SCAN-001": DetectorMeta(
        scenario="port_scan",
        tactic=("TA0007",),
        technique=("T1046",),
        stage=1,
        reason="ml_port_scan",
    ),
    "NDR-ML-BRUTE-001": DetectorMeta(
        scenario="brute_force",
        tactic=("TA0006",),
        technique=("T1110",),
        stage=2,
        reason="ml_brute_force",
    ),
    "NDR-ML-MALWARE-001": DetectorMeta(
        scenario="malware_download",
        tactic=("TA0011",),
        technique=("T1105",),
        stage=3,
        reason="ml_malware_download",
    ),
    "NDR-ML-BEACON-001": DetectorMeta(
        scenario="c2_beaconing",
        tactic=("TA0011",),
        technique=("T1071.001", "T1573"),
        stage=4,
        reason="ml_c2_beaconing",
    ),
    "NDR-ML-LATERAL-001": DetectorMeta(
        scenario="lateral_movement",
        tactic=("TA0008", "TA0002"),
        technique=("T1021.002", "T1569.002"),
        stage=5,
        reason="ml_lateral_movement",
    ),
    "NDR-ML-DNS-001": DetectorMeta(
        scenario="dns_tunneling",
        tactic=("TA0010", "TA0011"),
        technique=("T1048", "T1071.004"),
        stage=6,
        reason="ml_dns_tunneling",
    ),
}


class EntityEnrichment(BaseModel):
    model_config = ConfigDict(extra="forbid")

    asset_critical: bool = False
    intel_match: bool = False
    allowlisted: bool = False
    historical_fp_rate: float = Field(default=0.0, ge=0.0, le=1.0)


def load_enrichment(path: Path | None) -> dict[str, EntityEnrichment]:
    if path is None:
        return {}
    if not path.is_file():
        raise FileNotFoundError(path)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"{path}: invalid JSON: {exc.msg}") from exc
    if not isinstance(data, dict):
        raise ValueError(f"{path}: expected a JSON object")

    enrichment: dict[str, EntityEnrichment] = {}
    for address, raw in data.items():
        if not isinstance(raw, dict):
            raise ValueError(f"{path}: expected an object for {address}")
        try:
            enrichment[str(address)] = EntityEnrichment.model_validate(raw)
        except Exception as exc:
            raise ValueError(f"{path}: {exc}") from exc
    return enrichment


def demo_enrichment() -> dict[str, EntityEnrichment]:
    return {
        "192.168.217.132": EntityEnrichment(
            intel_match=True, asset_critical=True
        ),
        "192.168.217.129": EntityEnrichment(asset_critical=True),
        "192.168.217.101": EntityEnrichment(allowlisted=True),
        "192.168.217.102": EntityEnrichment(historical_fp_rate=0.8),
    }


def _scenario_for_rule(rule_id: str, name: str) -> str:
    """Derive the D8 scenario from a notice name or Suricata category.

    The rule source is the id prefix (``zeek``/``suricata``); the name is a
    Zeek notice (``NDR::Port_Scan``) or a Suricata category.  Unknown names
    fall back to the source's generic scenario.
    """

    source = rule_id.split(":", 1)[0]
    if source == "suricata":
        slug = suricata_category_slug(name)
        return SURICATA_SCENARIOS.get(slug, "suricata_alert")
    slug = notice_slug(name)
    return NOTICE_SCENARIOS.get(slug, "zeek_notice")


def rule_seed(
    ts: float,
    src_ip: str,
    dst_ip: str,
    *,
    name: str,
    scenario: str = "",
    score: float = 1.0,
    signature_id: int | None = None,
) -> DetectionEvent:
    """Build a detections-shaped seed for a Zeek notice or Suricata alert.

    ``scenario`` is an optional hint: :func:`_scenario_for_rule` derives the
    real scenario from the rule id/name and may override it.  The hint cannot
    be stored because ``DetectionEvent`` has no scenario field and the name is
    authoritative; it survives only in the decided call shape.

    A Zeek notice name carries a ``::`` namespace (``NDR::Port_Scan``); a
    Suricata event passes its numeric ``signature_id`` and keeps the category
    as ``name``.
    """

    moment = datetime.fromtimestamp(float(ts), tz=timezone.utc)
    if signature_id is not None:
        source = "suricata"
        rule_id = f"suricata:{signature_id}"
    elif "::" in name:
        source = "zeek"
        rule_id = f"zeek:{name}"
    else:
        source = "suricata"
        rule_id = f"suricata:{name}"
    # ``scenario`` stays in the decided call shape, but the rule name is
    # authoritative: DetectionEvent has no scenario field, and an override
    # smuggled onto the model would vanish on a JSON round-trip.
    return DetectionEvent(
        timestamp=moment,
        rule=RuleInfo(id=rule_id, name=name, version="1"),
        model=ModelInfo(
            name="zeek_notice" if source == "zeek" else "suricata",
            version="1",
            type="scorecard",
        ),
        score=score,
        threshold=0.0,
        is_alert=True,
        top_features=[],
        entity=Entity(
            type="host_pair" if dst_ip else "host",
            src_ip=src_ip,
            dst_ip=dst_ip or None,
        ),
        window=Window(
            start=moment - timedelta(seconds=1),
            end=moment,
            size_sec=1,
        ),
        uids=[],
        snapshot_id=f"rule-{rule_id}-{int(ts)}",
    )


def load_detections(input_dir: Path) -> list[DetectionEvent]:
    paths = sorted(input_dir.glob("*.jsonl"))
    if not paths:
        raise ValueError(f"no detection jsonl under {input_dir}")

    detections: list[DetectionEvent] = []
    for path in paths:
        for lineno, line in enumerate(
            path.read_text(encoding="utf-8").splitlines(), start=1
        ):
            if not line.strip():
                continue
            try:
                detections.append(DetectionEvent.model_validate_json(line))
            except Exception as exc:
                raise ValueError(f"{path}:{lineno}: {exc}") from exc
    return sorted(
        detections,
        key=lambda event: (event.timestamp, event.rule.id, event.snapshot_id),
    )


def load_alerts(path: Path) -> list[AlertEvent]:
    if not path.is_file():
        raise FileNotFoundError(path)

    alerts: list[AlertEvent] = []
    for lineno, line in enumerate(
        path.read_text(encoding="utf-8").splitlines(), start=1
    ):
        if not line.strip():
            continue
        try:
            alerts.append(AlertEvent.model_validate_json(line))
        except Exception as exc:
            raise ValueError(f"{path}:{lineno}: {exc}") from exc
    return sorted(
        alerts, key=lambda alert: (alert.first_seen or alert.timestamp, alert.alert_id)
    )


def write_alerts(alerts: Sequence[AlertEvent], path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as handle:
        for alert in alerts:
            handle.write(alert.model_dump_json() + "\n")


def _entity_key(entity: Entity) -> tuple[str, str, str, str, str, str]:
    return (
        entity.type,
        entity.src_ip,
        entity.dst_ip or "",
        str(entity.dst_port or 0),
        entity.proto or "",
        entity.domain or "",
    )


@dataclass
class _Group:
    rule_id: str
    meta: DetectorMeta
    entity_key: tuple[str, str, str, str, str, str]
    seed_events: list[DetectionEvent]
    first_seen: datetime
    last_seen: datetime
    rule_events: list[DetectionEvent] = field(default_factory=list)

    @property
    def source_ip(self) -> str:
        events = self.seed_events or self.rule_events
        return events[0].entity.src_ip

    @property
    def all_events(self) -> list[DetectionEvent]:
        return [*self.seed_events, *self.rule_events]


def _interval_overlaps(
    first_start: datetime,
    first_end: datetime,
    second_start: datetime,
    second_end: datetime,
) -> bool:
    slack = timedelta(seconds=RISK_WINDOW_SECONDS)
    return first_start <= second_end + slack and second_start <= first_end + slack


def rarity_base(expected_fp_per_day: float) -> float:
    base = 70.0 - 15.0 * math.log10(max(expected_fp_per_day, RARITY_FLOOR))
    return max(0.0, min(100.0, base))


def risk_level(risk: int) -> str:
    if risk >= 85:
        return "critical"
    if risk >= 70:
        return "high"
    if risk >= 40:
        return "medium"
    return "low"


def response_for(risk: int) -> ResponseRecommendation:
    level = risk_level(risk)
    if level == "critical":
        return ResponseRecommendation(
            recommended="block_source_and_notify",
            auto_action=None,
            approval_required=True,
        )
    if level == "high":
        return ResponseRecommendation(
            recommended="notify_and_request_approval",
            auto_action=None,
            approval_required=True,
        )
    if level == "medium":
        return ResponseRecommendation(
            recommended="queue_for_investigation",
            auto_action=None,
            approval_required=False,
        )
    return ResponseRecommendation(
        recommended="log_and_hunt",
        auto_action=None,
        approval_required=False,
    )


def _build_groups(seeds: Sequence[DetectionEvent]) -> list[_Group]:
    groups: list[_Group] = []
    for event in seeds:
        meta = ALERT_RULES[event.rule.id]
        entity_key = _entity_key(event.entity)
        if groups:
            last = groups[-1]
            within_window = (
                event.timestamp - last.last_seen
            ).total_seconds() <= RISK_WINDOW_SECONDS
            if (
                last.rule_id == event.rule.id
                and last.entity_key == entity_key
                and within_window
            ):
                last.seed_events.append(event)
                last.first_seen = min(last.first_seen, event.timestamp)
                last.last_seen = max(last.last_seen, event.timestamp)
                continue
        groups.append(
            _Group(
                rule_id=event.rule.id,
                meta=meta,
                entity_key=entity_key,
                seed_events=[event],
                first_seen=event.timestamp,
                last_seen=event.timestamp,
            )
        )
    return groups


def _event_scenario(event: DetectionEvent) -> str:
    """Scenario derived from the rule id/name (no hidden model state)."""

    return _scenario_for_rule(event.rule.id, event.rule.name)


def _rule_meta(event: DetectionEvent) -> DetectorMeta:
    scenario = _event_scenario(event)
    source = event.rule.id.split(":", 1)[0]
    for meta in ALERT_RULES.values():
        if meta.scenario == scenario:
            # Keep the scenario's MITRE/stage, but a rule-only alert must not
            # claim an ML reason.
            return DetectorMeta(
                scenario=meta.scenario,
                tactic=meta.tactic,
                technique=meta.technique,
                stage=meta.stage,
                reason=f"{source}_rule",
            )
    return DetectorMeta(
        scenario=scenario,
        tactic=(),
        technique=(),
        stage=0,
        reason=f"{source}_rule",
    )


def _groups_overlap(group: _Group, event: DetectionEvent) -> bool:
    return group.source_ip == event.entity.src_ip and _interval_overlaps(
        group.first_seen, group.last_seen, event.timestamp, event.timestamp
    )


def _match_ml_group(
    groups: Sequence[_Group], event: DetectionEvent
) -> _Group | None:
    """Find an ML group a rule seed may corroborate.

    The spec groups by machine and scenario, so fold only when the scenarios
    agree; a generic rule source (an unclassified notice/alert) corroborates
    any scenario.
    """

    scenario = _event_scenario(event)
    generic = scenario in GENERIC_RULE_SCENARIOS
    for group in groups:
        if not group.seed_events or not _groups_overlap(group, event):
            continue
        if generic or group.meta.scenario == scenario:
            return group
    return None


def _rule_entity_shape(event: DetectionEvent) -> Entity:
    """Entity shape of the scenario's ML detector for a rule-only group.

    Rule records know fields their ML counterpart does not (a scan notice has
    a destination, an ML scan only the source host), so shape the group entity
    like the detector that would emit the fused alert.  The original record
    stays in ``evidence.rule_alerts``.
    """

    scenario = _event_scenario(event)
    entity = event.entity
    if scenario in {
        "port_scan",
        "brute_force",
        "lateral_movement",
        "malware_download",
    }:
        return Entity(type="host", src_ip=entity.src_ip)
    if scenario == "c2_beaconing":
        return Entity(
            type="host_pair", src_ip=entity.src_ip, dst_ip=entity.dst_ip
        )
    if scenario == "dns_tunneling":
        return Entity(
            type="host_domain", src_ip=entity.src_ip, domain=entity.domain
        )
    return entity


def _match_rule_group(
    groups: Sequence[_Group], event: DetectionEvent
) -> _Group | None:
    """Find an existing rule-only group for the same incident."""

    scenario = _event_scenario(event)
    entity_key = _entity_key(_rule_entity_shape(event))
    for group in groups:
        if group.seed_events or not _groups_overlap(group, event):
            continue
        if group.entity_key != entity_key:
            continue
        if group.rule_id == event.rule.id or group.meta.scenario == scenario:
            return group
    return None


def _merge_rule_alerts(
    groups: list[_Group], rule_alerts: Sequence[DetectionEvent]
) -> None:
    seen: set[tuple[tuple[str, str, str, str, str, str], str, str]] = set()
    seeds: list[DetectionEvent] = []
    for event in rule_alerts:
        if not event.is_alert:
            continue
        key = (
            _entity_key(event.entity),
            event.rule.id,
            event.snapshot_id,
        )
        if key in seen:
            continue
        seen.add(key)
        seeds.append(event)
    seeds.sort(
        key=lambda event: (
            _entity_key(event.entity),
            event.timestamp,
            event.snapshot_id,
        )
    )

    for event in seeds:
        group = _match_ml_group(groups, event) or _match_rule_group(
            groups, event
        )
        if group is None:
            shaped = _rule_entity_shape(event)
            groups.append(
                _Group(
                    rule_id=event.rule.id,
                    meta=_rule_meta(event),
                    entity_key=_entity_key(shaped),
                    seed_events=[],
                    first_seen=event.timestamp,
                    last_seen=event.timestamp,
                    rule_events=[event],
                )
            )
            continue
        group.rule_events.append(event)
        group.first_seen = min(group.first_seen, event.timestamp)
        group.last_seen = max(group.last_seen, event.timestamp)


def _matching_anomalies(
    group: _Group, valid: Sequence[DetectionEvent]
) -> list[DetectionEvent]:
    slack = timedelta(seconds=RISK_WINDOW_SECONDS)
    anomalies: list[DetectionEvent] = []
    seen: set[str] = set()
    for event in valid:
        if event.rule.id != ANOMALY_RULE_ID:
            continue
        if event.entity.src_ip != group.source_ip:
            continue
        if not (
            event.window.start <= group.last_seen + slack
            and event.window.end >= group.first_seen - slack
        ):
            continue
        if event.snapshot_id in seen:
            continue
        seen.add(event.snapshot_id)
        anomalies.append(event)
    return anomalies


def _agreement_models(
    group: _Group, valid: Sequence[DetectionEvent]
) -> set[str]:
    if not group.seed_events:
        # Rule-only groups never count as ML agreement.
        return set()
    slack = timedelta(seconds=RISK_WINDOW_SECONDS)
    start = group.first_seen - slack
    end = group.last_seen + slack
    source_ip = group.source_ip
    return {
        event.model.name
        for event in valid
        if event.rule.id != ANOMALY_RULE_ID
        and event.entity.src_ip == source_ip
        and start <= event.timestamp <= end
    }


def _kill_chain_advances(group: _Group, groups: Sequence[_Group]) -> bool:
    if not group.seed_events:
        # Rule-only groups carry no ML stage; they never advance the chain.
        return False
    source_ip = group.source_ip
    for other in groups:
        if other is group or not other.seed_events:
            continue
        if other.source_ip != source_ip:
            continue
        if other.meta.scenario == group.meta.scenario:
            continue
        if other.meta.stage >= group.meta.stage:
            continue
        if _interval_overlaps(
            group.first_seen,
            group.last_seen,
            other.first_seen,
            other.last_seen,
        ):
            return True
    return False


def _group_base(group: _Group) -> float:
    if not group.seed_events:
        return RULE_BASE_RISK
    lowest = math.inf
    for event in group.seed_events:
        if event.rarity is None:
            raise ValueError(
                f"seed detection {event.snapshot_id} is missing rarity"
            )
        lowest = min(lowest, event.rarity.expected_fp_per_day)
    return rarity_base(lowest)


def _risk_for_group(
    group: _Group,
    anomalies: Sequence[DetectionEvent],
    enrich: EntityEnrichment,
    detectors_agree: bool,
    rule_agreement: bool,
    kill_chain_advance: bool,
) -> int:
    risk = _group_base(group)
    if anomalies:
        risk += ANOMALY_BONUS
    if enrich.intel_match:
        risk += INTEL_BONUS
    if enrich.asset_critical:
        risk += ASSET_BONUS
    if detectors_agree:
        risk += AGREEMENT_BONUS
    if rule_agreement:
        risk += RULE_AGREEMENT_BONUS
    if kill_chain_advance:
        risk += KILL_CHAIN_BONUS
    if enrich.allowlisted:
        risk -= ALLOWLIST_PENALTY
    if enrich.historical_fp_rate > FP_RATE_THRESHOLD:
        risk -= FP_PENALTY
    return int(round(max(0.0, min(100.0, risk))))


def _reasons_for(
    group: _Group,
    anomalies: Sequence[DetectionEvent],
    detectors_agree: bool,
    rule_agreement: bool,
    kill_chain_advance: bool,
    enrich: EntityEnrichment,
) -> list[str]:
    reasons = [group.meta.reason]
    if anomalies:
        reasons.append("anomaly_corroboration")
    if detectors_agree:
        reasons.append("detectors_agree")
    if rule_agreement:
        reasons.append("rule_agreement")
    if enrich.intel_match:
        reasons.append("intel_match")
    if enrich.asset_critical:
        reasons.append("asset_critical")
    if kill_chain_advance:
        reasons.append("kill_chain_advance")
    if enrich.allowlisted:
        reasons.append("allowlisted")
    if enrich.historical_fp_rate > FP_RATE_THRESHOLD:
        reasons.append("historical_fp")
    return reasons


def _alert_entities(entity: Entity) -> dict[str, str]:
    entities = {"src_ip": entity.src_ip}
    if entity.dst_ip:
        entities["dst_ip"] = entity.dst_ip
    if entity.dst_port is not None:
        entities["dst_port"] = str(entity.dst_port)
    if entity.proto:
        entities["proto"] = entity.proto
    if entity.domain:
        entities["domain"] = entity.domain
    return entities


def _alert_id(group: _Group, rule_id: str, first_seen: datetime) -> str:
    entity_key = group.entity_key
    digest = hashlib.sha1(
        f"{rule_id}|{entity_key}|{int(first_seen.timestamp())}".encode("utf-8")
    ).hexdigest()
    return f"alrt-{digest[:12]}"


def build_alerts(
    detections: Sequence[DetectionEvent],
    enrichment: Mapping[str, EntityEnrichment] | None = None,
    *,
    rule_alerts: Sequence[DetectionEvent] | None = None,
) -> list[AlertEvent]:
    enrichment = enrichment or {}
    valid = [event for event in detections if event.is_alert]

    seeds: list[DetectionEvent] = []
    seen: set[tuple[str, str]] = set()
    for event in valid:
        if event.rule.id not in ALERT_RULES:
            continue
        key = (event.rule.id, event.snapshot_id)
        if key in seen:
            continue
        seen.add(key)
        seeds.append(event)
    seeds.sort(
        key=lambda event: (
            event.rule.id,
            _entity_key(event.entity),
            event.timestamp,
            event.snapshot_id,
        )
    )

    groups = _build_groups(seeds)
    _merge_rule_alerts(groups, rule_alerts or [])
    alerts: list[AlertEvent] = []
    for group in groups:
        source_ip = group.source_ip
        anomalies = _matching_anomalies(group, valid)
        agree_models = _agreement_models(group, valid)
        detectors_agree = len(agree_models) >= 2
        rule_agreement = bool(group.seed_events and group.rule_events)
        kill_chain_advance = _kill_chain_advances(group, groups)
        enrich = enrichment.get(source_ip, EntityEnrichment())
        risk = _risk_for_group(
            group,
            anomalies,
            enrich,
            detectors_agree,
            rule_agreement,
            kill_chain_advance,
        )
        confidence_events = [*group.seed_events, *anomalies]
        if not confidence_events:
            confidence_events = group.rule_events
        confidence = max(event.score for event in confidence_events)
        reasons = _reasons_for(
            group,
            anomalies,
            detectors_agree,
            rule_agreement,
            kill_chain_advance,
            enrich,
        )
        entity = (
            group.all_events[0].entity
            if group.seed_events
            else _rule_entity_shape(group.rule_events[0])
        )
        evidence = {
            "detections": sorted(
                {event.snapshot_id for event in group.seed_events}
            ),
            "rule_alerts": sorted(
                {event.snapshot_id for event in group.rule_events}
            ),
            "uids": sorted(
                {uid for event in group.all_events for uid in event.uids}
            ),
            "models": sorted(agree_models),
            "rules": sorted({event.rule.id for event in group.all_events}),
            "rule_dst_ips": sorted(
                {
                    event.entity.dst_ip
                    for event in group.rule_events
                    if event.entity.dst_ip
                }
            ),
            "rule_dst_ports": sorted(
                {
                    str(event.entity.dst_port)
                    for event in group.rule_events
                    if event.entity.dst_port is not None
                }
            ),
            "rule_domains": sorted(
                {
                    event.entity.domain
                    for event in group.rule_events
                    if event.entity.domain
                }
            ),
            "anomaly_detections": sorted(
                {event.snapshot_id for event in anomalies}
            ),
        }
        alerts.append(
            AlertEvent(
                timestamp=group.last_seen,
                first_seen=group.first_seen,
                last_seen=group.last_seen,
                alert_id=_alert_id(group, group.rule_id, group.first_seen),
                status="open",
                risk=risk,
                level=risk_level(risk),
                count=len(group.all_events),
                confidence=confidence,
                reasons=reasons,
                scenario=group.meta.scenario,
                entities=_alert_entities(entity),
                evidence=evidence,
                mitre=Mitre(
                    tactic=list(group.meta.tactic),
                    technique=list(group.meta.technique),
                ),
                response=response_for(risk),
                ai=None,
            )
        )

    return sorted(alerts, key=lambda alert: (alert.first_seen, alert.alert_id))

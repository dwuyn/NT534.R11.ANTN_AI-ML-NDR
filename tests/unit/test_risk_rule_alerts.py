from __future__ import annotations

from datetime import datetime, timezone

import pytest

from ndr.contracts import (
    DetectionEvent,
    Entity,
    ModelInfo,
    Rarity,
    RuleInfo,
    Window,
)
from ndr.risk.engine import build_alerts, rule_seed
from ndr.stream.sink import alert_doc
from ndr.stream.worker import _rule_seed_from_event, normalize_event


def _utc(timestamp: float) -> datetime:
    return datetime.fromtimestamp(timestamp, tz=timezone.utc)


@pytest.fixture()
def ml_detection() -> DetectionEvent:
    moment = _utc(1000.0)
    return DetectionEvent(
        timestamp=moment,
        rule=RuleInfo(id="NDR-ML-SCAN-001", name="ML Port Scan", version="0.1.0"),
        model=ModelInfo(name="scan_heuristic", version="0.1.0", type="scorecard"),
        score=0.9,
        threshold=0.5,
        is_alert=True,
        top_features=[],
        entity=Entity(src_ip="10.77.0.11"),
        window=Window(start=_utc(940.0), end=moment, size_sec=60),
        uids=["C1"],
        snapshot_id="fs-scan-1",
        rarity=Rarity(
            p_value=0.5, expected_fp_per_day=1.0, beyond_benign_range=True
        ),
    )


def _rule(name: str = "NDR::Port_Scan") -> DetectionEvent:
    return rule_seed(
        1000.0,
        "10.77.0.11",
        "10.77.0.10",
        name=name,
        scenario="",
    )


def test_rule_seed_matches_the_decided_contract() -> None:
    seed = _rule()

    assert seed.rule.id == "zeek:NDR::Port_Scan"
    assert seed.rule.name == "NDR::Port_Scan"
    assert seed.rule.version == "1"
    assert seed.model == ModelInfo(
        name="zeek_notice", version="1", type="scorecard"
    )
    assert seed.score == 1.0
    assert seed.threshold == 0.0
    assert seed.is_alert is True
    assert seed.uids == []
    assert seed.top_features == []
    assert seed.snapshot_id == "rule-zeek:NDR::Port_Scan-1000"
    assert seed.entity.src_ip == "10.77.0.11"
    assert seed.entity.dst_ip == "10.77.0.10"


def test_rule_only_group_still_alerts() -> None:
    seed = rule_seed(
        1000.0, "10.77.0.11", "10.77.0.10", name="NDR::Port_Scan", scenario=""
    )
    alerts = build_alerts([], rule_alerts=[seed])

    assert len(alerts) == 1
    assert alerts[0].response.recommended
    assert alerts[0].risk >= 40
    assert alerts[0].scenario == "port_scan"
    assert alerts[0].mitre.tactic == ["TA0007"]
    assert alerts[0].reasons == ["zeek_rule"]
    assert alerts[0].count == 1
    assert alerts[0].evidence["rule_alerts"] == [seed.snapshot_id]
    assert alerts[0].evidence["rules"] == ["zeek:NDR::Port_Scan"]


def test_notices_from_one_pair_group_into_one_alert() -> None:
    seeds = [
        rule_seed(
            float(1000 + offset),
            "10.77.0.11",
            "10.77.0.10",
            name="NDR::Port_Scan",
            scenario="",
        )
        for offset in (0, 10, 20)
    ]

    alerts = build_alerts([], rule_alerts=seeds)

    assert len(alerts) == 1
    assert alerts[0].count == 3
    assert alerts[0].scenario == "port_scan"
    assert alerts[0].evidence["rule_alerts"] == sorted(
        seed.snapshot_id for seed in seeds
    )


def test_notices_beyond_the_window_start_a_new_incident() -> None:
    early = rule_seed(
        1000.0, "10.77.0.11", "10.77.0.10", name="NDR::Port_Scan", scenario=""
    )
    late = rule_seed(
        2811.0, "10.77.0.11", "10.77.0.10", name="NDR::Port_Scan", scenario=""
    )

    assert len(build_alerts([], rule_alerts=[early, late])) == 2


def test_rule_plus_ml_raises_risk_above_ml_alone(
    ml_detection: DetectionEvent,
) -> None:
    alone = build_alerts([ml_detection])[0]
    fused = build_alerts(
        [ml_detection],
        rule_alerts=[
            rule_seed(
                1000.0,
                "10.77.0.11",
                "10.77.0.10",
                name="NDR::Port_Scan",
                scenario="",
            )
        ],
    )[0]

    assert fused.risk > alone.risk
    assert "rule_agreement" in fused.reasons
    assert fused.count == 2
    assert fused.evidence["detections"] == ["fs-scan-1"]
    assert fused.evidence["rule_alerts"] == [
        "rule-zeek:NDR::Port_Scan-1000"
    ]
    # Rule seeds never masquerade as a second ML detector.
    assert fused.evidence["models"] == ["scan_heuristic"]
    assert "detectors_agree" not in fused.reasons
    # Fused confidence stays the ML score, not the rule seed's 1.0.
    assert fused.confidence == ml_detection.score


def test_cross_scenario_rule_does_not_absorb_into_ml(
    ml_detection: DetectionEvent,
) -> None:
    trojan = rule_seed(
        1500.0,
        "10.77.0.11",
        "10.77.0.10",
        name="A Network Trojan was detected",
        scenario="",
        signature_id=2001219,
    )

    alerts = build_alerts([ml_detection], rule_alerts=[trojan])

    assert len(alerts) == 2
    by_scenario = {alert.scenario: alert for alert in alerts}
    assert set(by_scenario) == {"port_scan", "malware_download"}
    assert by_scenario["port_scan"].mitre.tactic == ["TA0007"]
    assert by_scenario["port_scan"].mitre.technique == ["T1046"]
    assert by_scenario["malware_download"].mitre.tactic == ["TA0011"]
    assert by_scenario["malware_download"].mitre.technique == ["T1105"]
    assert by_scenario["malware_download"].evidence["rule_alerts"] == [
        trojan.snapshot_id
    ]


def test_rule_only_alert_and_later_fused_alert_share_identity(
    ml_detection: DetectionEvent,
) -> None:
    from ndr.stream.worker import _AlertIdentity

    seed = _rule()
    identity = _AlertIdentity()

    first = identity.stabilize(
        build_alerts([], rule_alerts=[seed]), now=1000.0
    )
    second = identity.stabilize(
        build_alerts([ml_detection], rule_alerts=[seed]), now=1060.0
    )

    assert len(first) == len(second) == 1
    assert first[0].alert_id == second[0].alert_id
    assert second[0].count == 2
    assert second[0].risk > first[0].risk
    assert second[0].scenario == first[0].scenario == "port_scan"


def _beacon_detection(timestamp: float, destination: str) -> DetectionEvent:
    moment = _utc(timestamp)
    return DetectionEvent(
        timestamp=moment,
        rule=RuleInfo(id="NDR-ML-BEACON-001", name="ML C2 Beaconing", version="0.1.0"),
        model=ModelInfo(
            name="beaconing_lgbm_iforest", version="0.1.0", type="classification"
        ),
        score=0.8,
        threshold=0.5,
        is_alert=True,
        top_features=[],
        entity=Entity(
            type="host_pair",
            src_ip="10.77.0.11",
            dst_ip=destination,
            dst_port=443,
            proto="tcp",
        ),
        window=Window(start=_utc(timestamp - 600), end=moment, size_sec=600),
        uids=[f"C-{destination}"],
        snapshot_id=f"fs-beacon-{destination}",
        rarity=Rarity(
            p_value=0.5, expected_fp_per_day=1.0, beyond_benign_range=True
        ),
    )


def _malware_detection(timestamp: float) -> DetectionEvent:
    moment = _utc(timestamp)
    return DetectionEvent(
        timestamp=moment,
        rule=RuleInfo(
            id="NDR-ML-MALWARE-001", name="ML Malware Download", version="0.1.0"
        ),
        model=ModelInfo(
            name="malware_lgbm", version="0.1.0", type="classification"
        ),
        score=0.8,
        threshold=0.5,
        is_alert=True,
        top_features=[],
        entity=Entity(type="host", src_ip="10.77.0.11"),
        window=Window(start=_utc(timestamp - 300), end=moment, size_sec=300),
        uids=["C-malware"],
        snapshot_id="fs-malware",
        rarity=Rarity(
            p_value=0.5, expected_fp_per_day=1.0, beyond_benign_range=True
        ),
    )


def _dns_detection(timestamp: float, domain: str) -> DetectionEvent:
    moment = _utc(timestamp)
    return DetectionEvent(
        timestamp=moment,
        rule=RuleInfo(
            id="NDR-ML-DNS-001", name="ML DNS Tunneling", version="0.1.0"
        ),
        model=ModelInfo(
            name="dns_tunnel_lgbm", version="0.1.0", type="classification"
        ),
        score=0.8,
        threshold=0.5,
        is_alert=True,
        top_features=[],
        entity=Entity(
            type="host_domain", src_ip="10.77.0.11", domain=domain
        ),
        window=Window(start=_utc(timestamp - 300), end=moment, size_sec=300),
        uids=[f"C-{domain}"],
        snapshot_id=f"fs-dns-{domain}",
        rarity=Rarity(
            p_value=0.5, expected_fp_per_day=1.0, beyond_benign_range=True
        ),
    )


def test_separate_beacon_destinations_keep_separate_ids() -> None:
    from ndr.stream.worker import _AlertIdentity

    alerts = build_alerts(
        [
            _beacon_detection(1000.0, "1.2.3.4"),
            _beacon_detection(1000.0, "5.6.7.8"),
        ]
    )
    assert len(alerts) == 2

    stabilized = _AlertIdentity().stabilize(alerts, now=1000.0)

    assert len({alert.alert_id for alert in stabilized}) == 2


def test_trojan_rule_alerts_then_fused_ml_share_one_id() -> None:
    from ndr.stream.worker import _AlertIdentity

    seeds = [
        rule_seed(
            1000.0,
            "10.77.0.11",
            destination,
            name="A Network Trojan was detected",
            signature_id=2001219,
        )
        for destination in ("10.77.0.10", "10.77.0.20")
    ]
    identity = _AlertIdentity()

    first = identity.stabilize(
        build_alerts([], rule_alerts=seeds), now=1000.0
    )
    assert len(first) == 1
    assert first[0].count == 2
    assert first[0].reasons == ["suricata_rule"]

    second = identity.stabilize(
        build_alerts([_malware_detection(1060.0)], rule_alerts=seeds),
        now=1060.0,
    )

    assert len(second) == 1
    assert second[0].alert_id == first[0].alert_id
    assert second[0].count == 3
    assert second[0].scenario == "malware_download"


def test_src_only_dns_notice_does_not_claim_two_domains() -> None:
    from ndr.stream.worker import _AlertIdentity

    seed = rule_seed(
        1000.0, "10.77.0.11", "", name="NDR::DNS_Tunneling"
    )
    identity = _AlertIdentity()

    first = identity.stabilize(
        build_alerts([], rule_alerts=[seed]), now=1000.0
    )
    assert len(first) == 1

    second = identity.stabilize(
        build_alerts(
            [
                _dns_detection(1060.0, "evil.com"),
                _dns_detection(1060.0, "bad.net"),
            ],
            rule_alerts=[seed],
        ),
        now=1060.0,
    )

    assert len(second) == 2
    assert len({alert.alert_id for alert in second}) == 2


def test_dns_notice_with_destination_then_fused_alert_shares_one_id() -> None:
    from ndr.stream.worker import _AlertIdentity

    seed = rule_seed(
        1000.0,
        "10.77.0.11",
        "10.77.0.53",
        name="NDR::DNS_Tunneling",
    )
    identity = _AlertIdentity()

    first = identity.stabilize(
        build_alerts([], rule_alerts=[seed]), now=1000.0
    )
    second = identity.stabilize(
        build_alerts(
            [_dns_detection(1060.0, "evil.com")], rule_alerts=[seed]
        ),
        now=1060.0,
    )

    assert len(first) == len(second) == 1
    assert first[0].alert_id == second[0].alert_id
    assert second[0].count == 2


def test_rule_only_c2_alert_then_fused_beacon_share_one_id() -> None:
    from ndr.stream.worker import _AlertIdentity

    seed = rule_seed(
        1000.0,
        "10.77.0.11",
        "1.2.3.4",
        name="NDR::C2_Beacon",
    )
    beacon = _beacon_detection(1000.0, "1.2.3.4")
    identity = _AlertIdentity()

    first = identity.stabilize(
        build_alerts([], rule_alerts=[seed]), now=1000.0
    )
    second = identity.stabilize(
        build_alerts([beacon], rule_alerts=[seed]), now=1060.0
    )

    assert len(first) == len(second) == 1
    assert first[0].alert_id == second[0].alert_id
    assert second[0].count == 2
    assert second[0].risk > first[0].risk
    assert second[0].scenario == "c2_beaconing"


def test_suricata_seed_uses_signature_id() -> None:
    seed = rule_seed(
        1000.0,
        "10.77.0.11",
        "10.77.0.10",
        name="A Network Trojan was detected",
        scenario="malware_download",
        signature_id=2001219,
    )

    assert seed.rule.id == "suricata:2001219"
    assert seed.rule.name == "A Network Trojan was detected"
    assert seed.model.name == "suricata"


def test_alert_doc_carries_response_fields() -> None:
    alert = build_alerts(
        [],
        rule_alerts=[
            rule_seed(
                1000.0,
                "10.77.0.11",
                "10.77.0.10",
                name="NDR::C2_Beacon",
                scenario="",
            )
        ],
    )[0]
    doc = alert_doc(alert)

    assert doc["source"]["ip"] == "10.77.0.11"
    assert doc["destination"]["ip"] == "10.77.0.10"
    assert doc["response"]["recommended"] == alert.response.recommended
    assert doc["response"]["auto_action"] == alert.response.auto_action
    assert doc["event"]["kind"] == "alert"
    assert doc["event"]["dataset"] == "ndr.alerts"
    assert doc["ndr.risk"] == alert.risk
    assert doc["ndr.level"] == alert.level
    assert doc["ndr.scenario"] == "c2_beaconing"
    assert doc["ndr.alert_id"] == alert.alert_id
    assert doc["ndr.evidence"] == alert.evidence
    assert doc["mitre"] == {
        "tactic": list(alert.mitre.tactic),
        "technique": list(alert.mitre.technique),
    }
    assert doc["alert"]["id"] == alert.alert_id
    assert doc["rule"]["id"] == "zeek:NDR::C2_Beacon"
    assert doc["@timestamp"] == "1970-01-01T00:16:40Z"


def test_alert_doc_restores_port_scan_destination() -> None:
    alert = build_alerts(
        [],
        rule_alerts=[
            rule_seed(
                1000.0,
                "10.77.0.11",
                "10.77.0.10",
                name="NDR::Port_Scan",
            )
        ],
    )[0]

    assert alert.entities == {"src_ip": "10.77.0.11"}
    assert alert.evidence["rule_dst_ips"] == ["10.77.0.10"]
    assert alert_doc(alert)["destination"]["ip"] == "10.77.0.10"


def test_trojan_rule_only_doc_keeps_server_destination() -> None:
    alert = build_alerts(
        [],
        rule_alerts=[
            rule_seed(
                1000.0,
                "10.77.0.11",
                "10.77.0.10",
                name="A Network Trojan was detected",
                signature_id=2001219,
            )
        ],
    )[0]

    assert alert.entities == {"src_ip": "10.77.0.11"}
    assert alert_doc(alert)["destination"]["ip"] == "10.77.0.10"


def test_fused_alert_keeps_rule_destination_when_ml_entity_is_src_only() -> None:
    trojan = rule_seed(
        1000.0,
        "10.77.0.11",
        "10.77.0.10",
        name="A Network Trojan was detected",
        signature_id=2001219,
    )
    (alert,) = build_alerts(
        [_malware_detection(1060.0)], rule_alerts=[trojan]
    )

    assert "dst_ip" not in alert.entities
    assert alert.evidence["rule_dst_ips"] == ["10.77.0.10"]
    assert alert_doc(alert)["destination"]["ip"] == "10.77.0.10"


def test_rule_group_reports_all_destinations_and_doc_uses_first() -> None:
    seeds = [
        rule_seed(
            1000.0,
            "10.77.0.11",
            destination,
            name="A Network Trojan was detected",
            signature_id=2001219,
        )
        for destination in ("10.77.0.10", "10.77.0.20")
    ]
    (alert,) = build_alerts([], rule_alerts=seeds)

    assert alert.evidence["rule_dst_ips"] == ["10.77.0.10", "10.77.0.20"]
    assert alert_doc(alert)["destination"]["ip"] == "10.77.0.10"


def test_alert_doc_maps_known_network_fields() -> None:
    alert = build_alerts([], rule_alerts=[_rule()])[0]
    alert = alert.model_copy(
        update={
            "entities": {
                **alert.entities,
                "dst_port": "22",
                "proto": "tcp",
            }
        }
    )

    doc = alert_doc(alert)

    assert doc["destination"]["port"] == 22
    assert doc["network"]["transport"] == "tcp"


def test_worker_builds_a_zeek_seed_from_a_notice() -> None:
    event = normalize_event(
        {
            "ts": 1000.0,
            "src": "10.77.0.11",
            "dst": "10.77.0.10",
            "note": "NDR::Port_Scan",
        }
    )
    seed = _rule_seed_from_event(event)
    assert seed is not None

    alert = build_alerts([], rule_alerts=[seed])[0]
    assert seed.rule.id == "zeek:NDR::Port_Scan"
    assert alert.scenario == "port_scan"


def test_worker_builds_a_suricata_seed_from_an_eve_alert() -> None:
    event = normalize_event(
        {
            "ts": 1000.0,
            "event_type": "alert",
            "src_ip": "10.77.0.11",
            "dest_ip": "10.77.0.10",
            "alert": {
                "signature_id": 2001219,
                "category": "A Network Trojan was detected",
                "severity": 1,
            },
        }
    )
    seed = _rule_seed_from_event(event)
    assert seed is not None

    alert = build_alerts([], rule_alerts=[seed])[0]
    assert seed.rule.id == "suricata:2001219"
    assert seed.rule.name == "A Network Trojan was detected"
    assert alert.scenario == "malware_download"


def test_non_alert_events_make_no_rule_seed() -> None:
    assert _rule_seed_from_event(normalize_event({"ts": 1.0, "uid": "C1"})) is None
    assert (
        _rule_seed_from_event(
            normalize_event({"ts": 1.0, "event_type": "flow", "src_ip": "10.0.0.1"})
        )
        is None
    )

"""Contract for the VMware deployment bundle (task 14).

The bundle under ``deploy/vmware/`` is configuration only; these tests pin the
values the worker, the second Filebeat instance, the Kibana rule and the
teammate's response worker depend on.
"""

from __future__ import annotations

import ipaddress
import json
import tomllib
from pathlib import Path

import yaml

DEPLOY = Path(__file__).resolve().parents[2] / "deploy" / "vmware"


def _yaml(name: str) -> dict:
    return yaml.safe_load((DEPLOY / name).read_text(encoding="utf-8"))


def _json(name: str) -> dict:
    return json.loads((DEPLOY / name).read_text(encoding="utf-8"))


def _toml(name: str) -> dict:
    return tomllib.loads((DEPLOY / name).read_text(encoding="utf-8"))


# Subset of response/response.py WHITELIST_NETS that matters for the lab.
_WHITELIST_NETS = (
    ipaddress.ip_network("192.168.217.0/24"),
    ipaddress.ip_network("192.168.230.0/24"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
)


def _whitelisted(address: str) -> bool:
    ip = ipaddress.ip_address(address)
    return any(ip in net for net in _WHITELIST_NETS)


# response.py: BLOCKABLE_NETS and the WAN infrastructure entries of
# WHITELIST_IPS; an example source must be routable yet not one of these.
_BLOCKABLE_NETS = (ipaddress.ip_network("192.168.85.0/24"),)
_WHITELIST_IPS = {"192.168.85.1", "192.168.85.2", "192.168.85.87"}


def test_filebeat_second_instance_targets_redis():
    config = _yaml("filebeat-ndr-ml.yml")
    # Default topology: Filebeat runs on the ML VM beside Redis.
    assert config["output"]["redis"]["hosts"] == ["127.0.0.1:6379"]
    assert config["filebeat"]["registry.path"].startswith("/var/lib/filebeat-ndr-ml")
    assert set(config["filebeat"]["inputs"][0]["paths"]) == {
        "/opt/zeek/logs/current/*.log"
    }


def test_filebeat_is_an_isolated_raw_instance():
    config = _yaml("filebeat-ndr-ml.yml")
    assert "elasticsearch" not in config["output"]
    assert "modules" not in config["filebeat"]
    assert config["output"]["redis"]["key"] == "ndr:raw"
    assert config["output"]["redis"]["db"] == 0
    assert config["queue.disk"]["path"].startswith("/var/lib/filebeat-ndr-ml")
    assert config["logging.files"]["path"] == "/var/log/filebeat-ndr-ml"

    inputs = config["filebeat"]["inputs"]
    # Raw Zeek/Suricata fields stay at the document root so the worker's
    # normalizer sees what replay sees.
    assert all(i["parsers"] == [{"ndjson": {"target": ""}}] for i in inputs)
    assert {p for i in inputs for p in i["paths"]} == {
        "/opt/zeek/logs/current/*.log",
        "/var/log/suricata/eve.json",
    }


def test_compose_pins_limits_and_indexes():
    compose = _yaml("docker-compose.yml")
    assert set(compose["services"]) == {"redis", "worker"}
    assert (
        compose["services"]["worker"]["deploy"]["resources"]["limits"]["memory"]
        == "6g"
    )
    assert (
        "ndr-ml-alerts"
        in compose["services"]["worker"]["environment"]["NDR_ES_INDEX"]
    )


def test_compose_redis_is_local_and_appendonly():
    compose = _yaml("docker-compose.yml")
    redis = compose["services"]["redis"]
    assert redis["ports"] == ["127.0.0.1:6379:6379"]
    command = " ".join(redis["command"])
    assert "appendonly" in command
    assert "noeviction" in command


def test_compose_worker_runs_stream_with_alerts_index():
    worker = _yaml("docker-compose.yml")["services"]["worker"]
    assert worker["command"] == ["stream", "--config", "/etc/ndr/stream.toml"]
    assert worker["environment"]["NDR_ES_INDEX_ALERTS"] == "ndr-ml-alerts"
    assert worker["restart"] == "unless-stopped"


def test_kibana_rule_queries_ml_alerts():
    rule = _json("kibana-rule-ndr-ml.json")
    assert rule["index"] == ["ndr-ml-alerts"]
    # The alert document stores the fused risk as ``ndr.risk`` only.
    assert "ndr.risk" in rule["query"]
    assert [entry["tactic"]["id"] for entry in rule["threat"]] == [
        "TA0007",
        "TA0006",
        "TA0011",
        "TA0008",
        "TA0010",
    ]


def test_kibana_rule_matches_detection_engine_payload():
    rule = _json("kibana-rule-ndr-ml.json")
    assert rule["rule_id"] == "ndr-ml-high-risk"
    assert rule["name"] == "NDR - ML high risk"
    assert rule["type"] == "query"
    assert rule["query"] == "ndr.risk >= 60"
    assert rule["language"] == "kuery"
    assert rule["severity"] == "high"
    assert rule["risk_score"] == 73
    assert rule["interval"] == "1m"
    assert rule["from"] == "now-5m"
    assert rule["throttle"] == "1m"
    # The alert doc must carry ``event.ingested`` (lane stream) or Kibana
    # falls back to the alert's own ``@timestamp``.
    assert rule["timestamp_override"] == "event.ingested"
    assert rule["enabled"] is True
    assert rule["max_signals"] == 100
    assert rule["actions"] == []

    # Kibana's schema allows exactly one tactic object per threat entry.
    assert "mitre" not in rule
    for entry in rule["threat"]:
        assert entry["framework"] == "MITRE ATT&CK"
        assert isinstance(entry["tactic"], dict)
        assert entry["tactic"]["id"].startswith("TA")
        assert entry["technique"]
    # Blocking is an explicit opt-in: the default rule is alert-only.
    assert "ndr-alert-only" in rule["tags"]
    assert not {"ndr-auto-block", "ndr-auto-block-dst"} & set(rule["tags"])


def test_health_rule_alerts_when_heartbeat_is_missing():
    rule = _json("kibana-rule-ndr-ml-health.json")
    # The alerting API accepts exactly these top-level keys; ``description`` is
    # a Detection Engine field and makes the POST fail.
    assert set(rule) == {
        "name",
        "enabled",
        "consumer",
        "tags",
        "schedule",
        "actions",
        "rule_type_id",
        "params",
    }
    assert rule["rule_type_id"] == ".index-threshold"
    params = rule["params"]
    assert params["index"] == ["ndr-ml-health"]
    assert params["timeField"] == "@timestamp"
    assert params["aggType"] == "count"
    assert params["timeWindowSize"] == 5
    assert params["timeWindowUnit"] == "m"
    assert params["thresholdComparator"] == "<"
    assert params["threshold"] == [1]
    assert rule["schedule"]["interval"] == "1m"
    assert rule["enabled"] is True


def _matching_playbooks(policy: dict, event: dict) -> list[str]:
    """Mirror cases_worker.plan() matching for a staged event."""

    return [
        name
        for name, playbook in policy.get("playbooks", {}).items()
        if event.get("policy_rule_id") == playbook["rule"]
        and event.get("status") == playbook["status"]
        and all(
            event.get(field) == playbook[field]
            for field in ("source_ip", "severity", "direction")
            if field in playbook
        )
    ]


def test_response_policy_snippet_has_no_active_playbooks():
    # R57: appending nothing is the default; no playbook may be able to queue
    # an action for an ML alert.
    policy = _toml("response-policy-snippet.toml")
    assert policy.get("playbooks", {}) == {}
    for event in (
        {"policy_rule_id": "ndr-ml-c2-beaconing", "status": "alert_only"},
        {"policy_rule_id": "ndr-ml-lan-scan", "status": "blocked"},
        {
            "policy_rule_id": "ndr-ml-lateral",
            "status": "alert_only",
            "severity": "high",
        },
    ):
        assert _matching_playbooks(policy, event) == []


def test_response_policy_optin_examples_pass_consumer_validation():
    """Mirror cases_worker.py:192-201 and the response.py decision semantics."""

    policy = _toml("response-policy-optin.toml")
    assets = {"victim": {"actions": ["Isolate", "BlockPeerIP"]}}
    rules: set[str] = set()
    kinds: set[str] = set()
    for name, playbook in policy["playbooks"].items():
        assert playbook["rule"].startswith("ndr-ml-"), name
        assert playbook["rule"] not in rules, f"duplicate rule in {name}"
        rules.add(playbook["rule"])
        assert 30 <= playbook["ttl"] <= 600, name
        assert 1 <= playbook["max_age"] <= 180, name
        assert playbook["action"] in {"Isolate", "BlockPeerIP"}, name
        if playbook["action"] == "BlockPeerIP":
            ipaddress.IPv4Address(playbook["source_ip"])
            assert playbook["asset"] in assets, name

        if name == "c2-block":
            assert playbook["action"] == "Isolate"
            assert "source_ip" not in playbook
            assert "asset" not in playbook
            assert playbook["direction"] == "destination"
            kinds.add("destination")
            continue

        if playbook["status"] == "blocked":
            # decide() only blocks sources inside BLOCKABLE_NETS and outside
            # WHITELIST_IPS/NETS.
            address = ipaddress.ip_address(playbook["source_ip"])
            assert any(address in net for net in _BLOCKABLE_NETS), name
            assert str(address) not in _WHITELIST_IPS, name
            assert not _whitelisted(playbook["source_ip"]), name
            assert playbook["direction"] == "source", name
            kinds.add("wan")
        else:
            # LAN sources are whitelisted; the teammate's pattern is
            # alert_only + endpoint inventory action, and response.py yields
            # direction None from the ndr-alert-only tag, so the playbook
            # must omit direction.
            assert playbook["status"] == "alert_only", name
            assert "direction" not in playbook, name
            assert _whitelisted(playbook["source_ip"]), name
            assert playbook["asset"] in assets, name
            kinds.add("endpoint")

    assert kinds == {"wan", "endpoint", "destination"}


def test_dns_tunnel_has_no_playbook():
    # R54/R57: no playbook for DNS tunneling, so the resolver 10.77.0.30 can
    # never be blocked; response.py finishes the alert as alert_only.
    for name in ("response-policy-snippet.toml", "response-policy-optin.toml"):
        playbooks = _toml(name).get("playbooks", {})
        assert "dns-tunnel" not in playbooks
        assert not any("dns" in key for key in playbooks)


def test_stream_example_config_parses():
    config = _toml("stream.example.toml")
    assert config["raw_list"] == "ndr:raw"
    assert config["alerts_index"] == "ndr-ml-alerts"
    assert config["model_root"] == "/models"
    assert config["es"]["url"].startswith("https://192.168.230.131:9200")


def test_runbook_recalibrates_before_starting_worker():
    text = (DEPLOY / "runbook.md").read_text(encoding="utf-8")
    assert "recalibrate" in text
    assert text.index("recalibrate") < text.index("docker compose up -d")
    assert "192.168.230.133" in text
    assert "rollback" in text.lower()
    assert "del(.mitre)" not in text
    assert "docker compose exec redis redis-cli" in text
    assert "ndr-auto-block-dst" in text
    assert "WHITELIST_IPS" in text
    assert "response-policy-optin.toml" in text
    assert "/opt/ndr/models-target" in text
    assert "risk >= 80" in text
    assert "DOCKER-USER" in text
    assert "0.0.0.0" not in text
    assert "Bo qua muc nay" not in text


def test_runbook_has_one_model_source_and_the_real_resolver():
    text = (DEPLOY / "runbook.md").read_text(encoding="utf-8")
    # One path: split-v3 from the variant map, then lab-train from the
    # generated RunSplit manifest, then recalibrate on target benign.
    assert "models-lab-v3" in text
    assert "ndr split-v3 --runs data/lab-v3" in text
    assert "--variants configs/lab-v3-splits.json --out data/lab-v3/splits.json" in text
    assert "lab-train --runs data/lab-v3" in text
    assert "--splits data/lab-v3/splits.json" in text
    assert "configs/lab-v3-splits.json" in text
    assert "models-public" not in text
    assert "lab-splits.json" not in text
    assert "models-raw" in text
    # VMware resolver is already whitelisted; 10.77.0.30 belongs to the PVE
    # lab only.
    assert "192.168.85.2" in text
    assert "heartbeat" in text.lower()
    assert "kibana-rule-ndr-ml-health.json" in text
    # Either the general rule or the four scenario rules, never both.
    assert "khong tao dong thoi" in text.lower()

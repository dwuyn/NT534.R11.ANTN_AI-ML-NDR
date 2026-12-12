"""Contract for the VMware deployment bundle (task 14).

The bundle under ``deploy/vmware/`` is configuration only; these tests pin the
values the worker, the second Filebeat instance and the teammate's response
worker depend on.
"""

from __future__ import annotations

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


def test_filebeat_second_instance_targets_redis():
    config = _yaml("filebeat-ndr-ml.yml")
    assert config["output"]["redis"]["hosts"] == ["192.168.230.133:6379"]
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
    assert "ndr.risk" in rule["query"]
    assert rule["mitre"]["tactic"] == [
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
    assert rule["enabled"] is True
    assert rule["max_signals"] == 100
    assert rule["actions"] == []
    assert [t["id"] for t in rule["threat"][0]["tactic"]] == rule["mitre"]["tactic"]


def test_response_policy_parses():
    policy = _toml("response-policy-snippet.toml")
    assert {"lan-scan", "bruteforce", "c2", "lateral", "dns-tunnel"} <= set(
        policy["playbooks"]
    )
    assert policy["playbooks"]["c2"]["rule"] == "ndr-ml-c2-beaconing"


def test_response_policy_playbooks_are_ml_scoped():
    playbooks = _toml("response-policy-snippet.toml")["playbooks"]
    for name in ("lan-scan", "bruteforce", "c2", "lateral", "dns-tunnel"):
        playbook = playbooks[name]
        assert playbook["rule"].startswith("ndr-ml-")
        assert playbook["ttl"] == 600
        assert playbook["max_age"] == 300
    for name in ("lan-scan", "bruteforce", "c2", "lateral"):
        playbook = playbooks[name]
        assert playbook["direction"] in {"source", "destination"}
        assert playbook["action"] in {"BlockPeerIP", "Isolate"}


def test_dns_tunnel_playbook_never_blocks():
    # R53: a fused DNS alert can put the internal resolver 10.77.0.30 in
    # destination.ip; blocking it would break DNS for the whole lab.
    playbook = _toml("response-policy-snippet.toml")["playbooks"]["dns-tunnel"]
    assert playbook["status"] == "alert_only"
    assert playbook["direction"] == "none"
    assert playbook["action"] not in {"BlockPeerIP", "Isolate"}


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

"""The files a teammate deploys straight from a clone."""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))

from promote_bundles import promote


def test_committed_bundle_is_complete_and_promotes(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.chdir(ROOT)
    evidence = json.loads(
        (ROOT / "deploy/bundles/round3/evidence-pve.json").read_text(encoding="utf-8")
    )

    # Promotion loads both detectors the way the worker does, hashes included.
    assert sorted(promote(evidence, tmp_path / "models")) == ["brute", "scan"]


def test_health_rule_alerts_when_heartbeat_is_missing() -> None:
    rule = json.loads(
        (ROOT / "deploy/vmware/kibana-rule-ndr-ml-health.json").read_text(encoding="utf-8")
    )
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
    params = rule["params"]
    assert params["index"] == ["ndr-ml-health"]
    assert params["thresholdComparator"] == "<"
    assert params["threshold"] == [1]

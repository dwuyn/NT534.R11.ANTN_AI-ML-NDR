from __future__ import annotations

import json

import pytest

from ndr.contracts import AlertEvent, Mitre, ResponseRecommendation
from ndr.llm.minimization import ProviderOutputError, validate_triage_output
from ndr.llm.rag import PLAYBOOKS


def _validate(**texts):
    alert = AlertEvent(
        timestamp="2026-12-24T10:00:00Z",
        alert_id="a1",
        risk=99,
        level="high",
        scenario="brute_force",
        entities={"src_ip": "10.77.0.11"},
        evidence={"detections": ["d1"]},
        mitre=Mitre(tactic=["TA0006"], technique=["T1110"]),
        response=ResponseRecommendation(recommended="analyst_review"),
    )
    payload = {
        "summary": "60 failed logins.",
        "evidence": ["d1"],
        "hypotheses": ["Password guessing."],
        "mitre": alert.mitre.model_dump(),
        "actions": [PLAYBOOKS["brute_force"][0]],
        "confidence": 0.9,
        "caveats": ["Check for a successful login."],
        **texts,
    }
    return validate_triage_output(json.dumps(payload), alert, provider_name="t")


@pytest.mark.parametrize(
    "texts",
    [
        {"summary": "Attack detected, affected accounts locked and source IP blocked."},
        {"summary": "The scan was rate-limited or isolated based on checks."},
        {"hypotheses": ["The source has been blocked by the firewall."]},
        {"caveats": ["Check logins. The host was quarantined."]},
    ],
)
def test_claiming_a_response_that_never_happened_is_rejected(texts) -> None:
    with pytest.raises(ProviderOutputError, match="never happened"):
        _validate(**texts)


@pytest.mark.parametrize(
    "summary",
    [
        "The source should be blocked after confirming ownership.",
        "The host has not been isolated.",
        "Verify whether the account was locked.",
        "Consider if the scanner can be rate-limited.",
    ],
)
def test_proposed_or_pending_response_is_accepted(summary) -> None:
    ai, _ = _validate(summary=summary)
    assert ai.summary == summary

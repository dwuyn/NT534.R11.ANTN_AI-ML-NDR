from __future__ import annotations

import json

import pytest

from ndr.contracts import AlertEvent, Mitre, ResponseRecommendation
from ndr.llm.minimization import (
    ProviderOutputError,
    minimize_alert,
    validate_triage_output,
)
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
    facts = {
        "ssh_targets": ["10.77.0.10:22", "[fe80::10]:22"],
        "ssh_failed_logins": 60,
        "ssh_median_gap_seconds": 18.2,
        "ssh_from": "2026-12-24T09:55:07Z",
    }
    payload = {
        "summary": "60 failed logins.",
        "evidence": ["ssh_failed_logins"],
        "hypotheses": ["Password guessing.", "A stale credential."],
        "actions": [PLAYBOOKS["brute_force"][0]],
        "caveats": ["Check for a successful login."],
        **texts,
    }
    return validate_triage_output(
        json.dumps(payload), minimize_alert(alert, facts), provider_name="t"
    )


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
        "Ensure the scanner is rate-limited.",
        "Ensure affected accounts are locked.",
        "Verify that accounts are secured and that the source address is blocked.",
        "Check that the source is isolated.",
    ],
)
def test_proposed_or_pending_response_is_accepted(summary) -> None:
    assert _validate(summary=summary).summary == summary


@pytest.mark.parametrize(
    ("texts", "message"),
    [
        ({"summary": "61 failed logins."}, "numbers"),
        ({"summary": "60 failed logins every 18 seconds."}, "numbers"),
        ({"caveats": ["Compare with 1,200 earlier logins."]}, "numbers"),
        ({"hypotheses": ["Guessing on port 3389.", "A stale job."]}, "numbers"),
        ({"summary": "10.77.0.99 failed to log in."}, "addresses"),
        ({"summary": "fe80::99 failed to log in."}, "addresses"),
        ({"evidence": ["ftp_failed_logins"]}, "facts"),
        ({"actions": ["Turn off the firewall"]}, "actions"),
        ({"summary": " "}, "summary is empty"),
        ({"confidence": 0.9}, "invalid triage output"),
    ],
)
def test_claims_without_a_source_in_the_alert_are_rejected(texts, message) -> None:
    with pytest.raises(ProviderOutputError, match=message):
        _validate(**texts)


@pytest.mark.parametrize(
    "summary",
    [
        "From 09:55:07, 10.77.0.11 failed 60 logins on 10.77.0.10:22 (T1110).",
        "The median gap was 18.2s on [fe80::10]:22, first at 2026-12-24T09:55:07Z.",
    ],
)
def test_numbers_and_addresses_copied_from_the_facts_are_accepted(summary) -> None:
    assert _validate(summary=summary).summary == summary

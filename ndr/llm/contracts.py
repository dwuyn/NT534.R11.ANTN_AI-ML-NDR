"""Strict contracts for the LLM triage boundary."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import Field

from ndr.contracts import AiSummary, Mitre, StrictModel, UtcDatetime


class TriageOutput(StrictModel):
    """What the model writes. ``evidence`` names the facts it relied on."""

    summary: str
    evidence: list[str]
    hypotheses: list[str]
    actions: list[str]
    caveats: list[str]


class TriageResult(StrictModel):
    alert_id: str
    ai: AiSummary


class MinimalAlert(StrictModel):
    """Everything about an alert that a provider may receive.

    The detector's score is left out on purpose: it is the same for every
    alert of a detector, so it only pushes the model towards "severe".
    ``alert_id`` is for bookkeeping and never put in the prompt.
    """

    alert_id: str
    scenario: str
    observed_from: UtcDatetime
    observed_to: UtcDatetime
    entities: dict[str, str]
    mitre: Mitre = Field(default_factory=Mitre)
    facts: dict[str, Any]


class TriageRecord(StrictModel):
    """Validated shape of a record written to ``ndr-ml-triage``."""

    alert_id: str
    timestamp: UtcDatetime
    provider: str
    model: str
    status: Literal["ok", "error"]
    level: Literal["low", "medium", "high", "critical"]
    scenario: str
    ai: AiSummary | None = None
    error: str | None = None
    attempts: int = Field(default=1, ge=1)
    rule_refs: list[dict[str, str]] = Field(default_factory=list)
    #: Measured activity the text explains, and the alert time it covers.
    facts: dict[str, Any] = Field(default_factory=dict)
    covers_until: UtcDatetime | None = None
    first_triaged_at: UtcDatetime | None = None

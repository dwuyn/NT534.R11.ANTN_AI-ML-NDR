"""Strict contracts for the mock LLM triage boundary."""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import Field

from ndr.contracts import AiSummary, Mitre, StrictModel, UtcDatetime


class TriageOutput(StrictModel):
    summary: str
    evidence: list[str]
    hypotheses: list[str]
    mitre: Mitre
    actions: list[str]
    confidence: float = Field(ge=0.0, le=1.0)
    caveats: list[str]


class TriageResult(StrictModel):
    alert_id: str
    ai: AiSummary


class MinimalAlert(StrictModel):
    """The only alert fields a triage provider is allowed to receive."""

    alert_id: str
    timestamp: UtcDatetime
    first_seen: UtcDatetime | None = None
    last_seen: UtcDatetime | None = None
    risk: int = Field(ge=0, le=100)
    level: Literal["low", "medium", "high", "critical"]
    scenario: str
    count: int = Field(default=1, ge=1)
    confidence: float | None = Field(default=None, ge=0.0, le=1.0)
    reasons: list[str] = Field(default_factory=list)
    entities: dict[str, str]
    evidence: dict[str, list[str]]
    mitre: Mitre = Field(default_factory=Mitre)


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

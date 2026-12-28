"""Durable, independent retry/error state for the LLM triage consumer."""

from __future__ import annotations

import json
import os
from collections.abc import Mapping
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

STATE_VERSION = 1
STATE_FILENAME = "triage-state.json"
MAX_INVALID_ENTRIES = 1000
MAX_SUCCEEDED_ENTRIES = 10_000
MAX_EXHAUSTED_ENTRIES = 10_000


def _utc_now(now: datetime | None = None) -> str:
    value = datetime.now(timezone.utc) if now is None else now.astimezone(timezone.utc)
    return value.isoformat().replace("+00:00", "Z")


class TriageState:
    """Local durable success/cursor/retry bookkeeping.

    A provider failure can never replace a success marker (nor the success
    document in Elasticsearch, which uses a separate error document id); only
    a new success that covers more of the same alert does.
    """

    def __init__(self, state_dir: Path) -> None:
        self.state_dir = Path(state_dir)
        self.path = self.state_dir / STATE_FILENAME
        self.cursor: list[Any] | None = None
        self.passes: int = 0
        self.succeeded: dict[str, dict[str, Any]] = {}
        self.retry: dict[str, dict[str, Any]] = {}
        self.invalid: dict[str, dict[str, Any]] = {}
        self.exhausted: dict[str, dict[str, Any]] = {}

    @classmethod
    def load(cls, state_dir: Path) -> TriageState:
        state = cls(state_dir)
        if not state.path.exists():
            return state
        try:
            raw = json.loads(state.path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise ValueError(f"cannot read triage state {state.path}: {exc}") from exc
        if not isinstance(raw, dict):
            raise ValueError(f"invalid triage state {state.path}: expected object")
        version = raw.get("version", STATE_VERSION)
        if version != STATE_VERSION:
            raise ValueError(f"unsupported triage state version: {version!r}")
        cursor = raw.get("cursor")
        if cursor is not None and not isinstance(cursor, list):
            raise ValueError("invalid triage state cursor")
        state.cursor = cursor
        passes = raw.get("passes", 0)
        if isinstance(passes, bool) or not isinstance(passes, int) or passes < 0:
            raise ValueError("invalid triage state passes")
        state.passes = passes
        for field_name in ("succeeded", "retry", "invalid", "exhausted"):
            value = raw.get(field_name, {})
            if not isinstance(value, dict):
                raise ValueError(f"invalid triage state {field_name}")
            setattr(state, field_name, {str(k): v for k, v in value.items() if isinstance(v, dict)})
        return state

    def _prune_succeeded(self) -> None:
        excess = len(self.succeeded) - MAX_SUCCEEDED_ENTRIES
        if excess <= 0:
            return
        ordered = sorted(
            self.succeeded.items(),
            key=lambda item: str(item[1].get("triaged_at", "")),
            reverse=True,
        )
        self.succeeded = dict(ordered[:MAX_SUCCEEDED_ENTRIES])

    def _prune_exhausted(self) -> None:
        excess = len(self.exhausted) - MAX_EXHAUSTED_ENTRIES
        if excess <= 0:
            return
        ordered = sorted(
            self.exhausted.items(),
            key=lambda item: str(item[1].get("exhausted_at", "")),
            reverse=True,
        )
        self.exhausted = dict(ordered[:MAX_EXHAUSTED_ENTRIES])

    def to_dict(self) -> dict[str, Any]:
        self._prune_succeeded()
        self._prune_exhausted()
        return {
            "version": STATE_VERSION,
            "cursor": self.cursor,
            "passes": self.passes,
            "succeeded": self.succeeded,
            "retry": self.retry,
            "invalid": self.invalid,
            "exhausted": self.exhausted,
        }

    def save(self) -> None:
        self._prune_succeeded()
        self._prune_exhausted()
        self.state_dir.mkdir(parents=True, exist_ok=True)
        temporary = self.path.with_name(f".{self.path.name}.tmp")
        with temporary.open("w", encoding="utf-8") as handle:
            json.dump(self.to_dict(), handle, sort_keys=True, separators=(",", ":"))
            handle.flush()
            os.fsync(handle.fileno())
        temporary.replace(self.path)
        try:
            descriptor = os.open(self.state_dir, os.O_RDONLY)
        except OSError:
            return
        try:
            os.fsync(descriptor)
        except OSError:
            pass
        finally:
            os.close(descriptor)

    def is_succeeded(self, alert_id: str) -> bool:
        return alert_id in self.succeeded

    def mark_succeeded(
        self,
        alert_id: str,
        *,
        provider: str,
        model: str,
        covers_until: str | None = None,
        now: datetime | None = None,
    ) -> bool:
        previous = self.succeeded.get(alert_id)
        # Only an answer about a longer stretch of the alert may replace one.
        if previous is not None and (covers_until or "") <= (
            previous.get("covers_until") or ""
        ):
            self.retry.pop(alert_id, None)
            return False
        triaged_at = _utc_now(now)
        self.succeeded[alert_id] = {
            "triaged_at": triaged_at,
            "first_triaged_at": (previous or {}).get("first_triaged_at", triaged_at),
            "covers_until": covers_until,
            "provider": provider,
            "model": model,
        }
        self.retry.pop(alert_id, None)
        self._prune_succeeded()
        return True

    def stage_pending_success(
        self,
        alert_id: str,
        *,
        triage_document: Mapping[str, Any],
        provider: str,
        model: str,
        now: datetime | None = None,
    ) -> bool:
        if alert_id in self.succeeded:
            return False
        record = self.retry.setdefault(alert_id, {})
        record.update(
            {
                "triage": dict(triage_document),
                "provider": provider,
                "model": model,
                "staged_at": _utc_now(now),
            }
        )
        # A staged provider result is self-contained; keep only its document
        # until Elasticsearch accepts it instead of duplicating the alert.
        record.pop("alert", None)
        record.pop("community_ids", None)
        return True

    def stage_retry_failure(
        self,
        alert_id: str,
        *,
        alert: Mapping[str, Any],
        community_ids: list[str],
        error: str,
        attempts: int,
        next_retry_at: float,
        now: datetime | None = None,
    ) -> bool:
        if alert_id in self.succeeded:
            return False
        existing = self.retry.get(alert_id, {})
        existing.update(
            {
                "alert": dict(alert),
                "community_ids": list(community_ids),
                "last_error": error[:1000],
                "attempts": max(1, int(attempts)),
                "next_retry_at": float(next_retry_at),
                "failed_at": _utc_now(now),
            }
        )
        # A provider result waiting for an Elasticsearch retry must survive a
        # later failure bookkeeping update until it is actually written.
        existing.pop("triage", None)
        self.retry[alert_id] = existing
        return True

    def clear_retry(self, alert_id: str) -> None:
        self.retry.pop(alert_id, None)

    def is_exhausted(self, alert_id: str) -> bool:
        return alert_id in self.exhausted

    def mark_exhausted(
        self,
        alert_id: str,
        *,
        error: str,
        now: datetime | None = None,
    ) -> None:
        if alert_id in self.succeeded:
            return
        self.retry.pop(alert_id, None)
        self.exhausted[alert_id] = {
            "error": error[:1000],
            "exhausted_at": _utc_now(now),
        }
        self._prune_exhausted()

    def due_retry_ids(self, now: float) -> list[str]:
        due: list[str] = []
        for alert_id, record in self.retry.items():
            if alert_id in self.succeeded or alert_id in self.exhausted:
                continue
            next_at = record.get("next_retry_at")
            if isinstance(next_at, (int, float)) and float(next_at) > now:
                continue
            due.append(alert_id)
        return due

    def record_invalid(
        self,
        key: str,
        *,
        error: str,
        source_id: str | None = None,
        now: datetime | None = None,
    ) -> None:
        self.invalid[key] = {
            "error": error[:1000],
            "at": _utc_now(now),
            "source_id": source_id,
        }
        if len(self.invalid) > MAX_INVALID_ENTRIES:
            ordered = sorted(
                self.invalid.items(),
                key=lambda item: str(item[1].get("at", "")),
            )
            self.invalid = dict(ordered[-MAX_INVALID_ENTRIES:])

"""Independent Elasticsearch -> LLM triage consumer for committed ML alerts.

This process only reads ``ndr-ml-alerts`` and writes ``ndr-ml-triage``.  It
never changes ML alerts, never performs response actions, and treats provider
failures as per-alert retry state so the next alert is always processed.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import logging
import os
import sys
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from ndr.contracts import AiSummary, AlertEvent
from ndr.elk import ElkConfig
from ndr.llm.contracts import MinimalAlert, TriageRecord
from ndr.llm.es_consumer import (
    ALERTS_INDEX,
    RAW_INDEX,
    TRIAGE_INDEX,
    AlertDocError,
    AlertEnvelope,
    TriageWriteError,
    error_doc_id,
    fetch_raw_records,
    hit_cursor,
    lookup_rule_refs,
    parse_alert_document,
    search_alerts,
    success_doc_id,
    write_triage_document,
)
from ndr.llm.facts import build_facts, supported
from ndr.llm.guardrail import ip_addresses, redact
from ndr.llm.minimization import minimize_alert, minimize_rule_refs
from ndr.llm.provider import (
    MockProvider,
    OpenAICompatibleProvider,
    TriageProvider,
    hardened_transport,
    is_loopback_url,
)
from ndr.llm.triage import ask
from ndr.llm.triage_state import TriageState

logger = logging.getLogger(__name__)

DEFAULT_LOCAL_BASE_URL = "http://127.0.0.1:8000/v1"
DEFAULT_STATE_DIR = "data/llm-triage-state"
DEFAULT_PAGE_SIZE = 100
DEFAULT_RETRY_DELAY_SEC = 30.0
DEFAULT_MAX_RETRY_ATTEMPTS = 5
DEFAULT_OVERLAP_LOOKBACK_SEC = 3600.0
DEFAULT_RESCAN_EVERY_PASSES = 60
DEFAULT_RESCAN_MAX_PAGES = 5
DEFAULT_RESCAN_LOOKBACK_SEC = 86400.0
#: A growing alert is rewritten about every minute, at most 240 s after its
#: ``last_seen`` (120 s lateness, 60 s batch, 60 s hop).
DEFAULT_SETTLE_SEC = 300.0

RuleLookup = Callable[[AlertEnvelope], Sequence[Mapping[str, Any]]]


@dataclass(frozen=True)
class WorkerConfig:
    alerts_index: str = ALERTS_INDEX
    triage_index: str = TRIAGE_INDEX
    state_dir: Path = Path(DEFAULT_STATE_DIR)
    page_size: int = DEFAULT_PAGE_SIZE
    max_pages: int = 0
    max_alerts: int = 0
    retry_delay_sec: float = DEFAULT_RETRY_DELAY_SEC
    max_retry_attempts: int = DEFAULT_MAX_RETRY_ATTEMPTS
    overlap_lookback_sec: float = DEFAULT_OVERLAP_LOOKBACK_SEC
    rescan_every_passes: int = DEFAULT_RESCAN_EVERY_PASSES
    rescan_max_pages: int = DEFAULT_RESCAN_MAX_PAGES
    rescan_lookback_sec: float = DEFAULT_RESCAN_LOOKBACK_SEC
    rule_index: str | None = None
    raw_index: str | None = RAW_INDEX
    settle_sec: float = DEFAULT_SETTLE_SEC
    audit_path: Path | None = None

    def __post_init__(self) -> None:
        if not 1 <= self.page_size <= 1000:
            raise ValueError("page_size must be between 1 and 1000")
        if self.max_pages < 0:
            raise ValueError("max_pages must be >= 0")
        if self.max_alerts < 0:
            raise ValueError("max_alerts must be >= 0")
        if self.retry_delay_sec < 0:
            raise ValueError("retry_delay_sec must be >= 0")
        if self.max_retry_attempts < 1:
            raise ValueError("max_retry_attempts must be >= 1")
        if self.overlap_lookback_sec < 0:
            raise ValueError("overlap_lookback_sec must be >= 0")
        if self.rescan_every_passes < 0:
            raise ValueError("rescan_every_passes must be >= 0")
        if self.rescan_max_pages < 1:
            raise ValueError("rescan_max_pages must be >= 1")
        if self.settle_sec < 0:
            raise ValueError("settle_sec must be >= 0")
        if self.rescan_lookback_sec < 0:
            raise ValueError("rescan_lookback_sec must be >= 0")


def _iso(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _utc_datetime(epoch: float) -> datetime:
    return datetime.fromtimestamp(epoch, tz=timezone.utc)


def _epoch_scale(value: float) -> float:
    magnitude = abs(value)
    if magnitude >= 1e17:
        return 1e9
    if magnitude >= 1e14:
        return 1e6
    if magnitude >= 1e11:
        return 1e3
    return 1.0


def _cursor_seconds(value: Any) -> float | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return float(value) / _epoch_scale(float(value))
    if isinstance(value, str) and value.strip():
        try:
            parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
        except ValueError:
            return None
        if parsed.tzinfo is None:
            return None
        return parsed.astimezone(timezone.utc).timestamp()
    return None


def _cursor_lookback(cursor: Sequence[Any] | None, lookback_sec: float) -> list[Any] | None:
    """Return a search_after bound that re-includes the overlap window."""

    if not cursor:
        return None
    first = cursor[0]
    lookback = max(0.0, float(lookback_sec))
    if not isinstance(first, bool) and isinstance(first, (int, float)):
        scale = _epoch_scale(float(first))
        lower_number = float(first) - lookback * scale
        if isinstance(first, int) and lower_number.is_integer():
            lower: Any = int(lower_number)
        else:
            lower = lower_number
    elif isinstance(first, str) and first.strip():
        try:
            parsed = datetime.fromisoformat(first.strip().replace("Z", "+00:00"))
        except ValueError:
            return list(cursor)
        if parsed.tzinfo is None:
            return list(cursor)
        lower_dt = parsed.astimezone(timezone.utc) - timedelta(seconds=lookback)
        lower = lower_dt.isoformat(timespec="microseconds").replace("+00:00", "Z")
    else:
        return list(cursor)
    return [lower, ""]


def _cursor_newer(candidate: Sequence[Any] | None, current: Sequence[Any] | None) -> bool:
    if not candidate:
        return False
    if not current:
        return True
    cand_ts = _cursor_seconds(candidate[0])
    curr_ts = _cursor_seconds(current[0])
    if cand_ts is not None and curr_ts is not None:
        if cand_ts != curr_ts:
            return cand_ts > curr_ts
        cand_id = str(candidate[1]) if len(candidate) > 1 else ""
        curr_id = str(current[1]) if len(current) > 1 else ""
        return cand_id > curr_id
    return list(candidate) > list(current)


def _safe_error(exc: BaseException) -> str:
    text = str(exc).replace("\n", " ").strip()
    text = redact(text)
    if len(text) > 500:
        text = text[:500]
    name = type(exc).__name__
    return f"{name}: {text}" if text else name


def _provider_identity(provider: TriageProvider) -> tuple[str, str]:
    name = str(getattr(provider, "name", "unknown"))
    model = getattr(provider, "model", None)
    if not isinstance(model, str) or not model.strip():
        model = name
    return name, model


def validate_provider_egress(base_url: str, *, allowed_host: str | None = None) -> None:
    """Allow loopback, or HTTPS to the one host the deployment names."""

    parsed = urlparse(base_url)
    if parsed.scheme not in {"http", "https"}:
        raise ValueError("provider base_url must start with http:// or https://")
    if not parsed.hostname:
        raise ValueError("provider base_url must include a host")
    if is_loopback_url(base_url):
        return
    if not allowed_host or parsed.hostname != allowed_host.strip().lower():
        raise ValueError(
            "provider base_url must be a numeric loopback address or the host "
            "named by --allow-host"
        )
    if parsed.scheme != "https" or parsed.port not in {None, 443} or parsed.username:
        raise ValueError(
            "external provider base_url must be plain https:// on port 443 "
            "without credentials"
        )


def build_provider(
    provider_name: str,
    *,
    base_url: str | None = None,
    model: str | None = None,
    api_key: str | None = None,
    timeout: float | None = None,
    max_tokens: int | None = None,
    json_mode: bool = True,
    allowed_host: str | None = None,
) -> TriageProvider:
    """Build the worker's provider; any host not explicitly allowed fails closed."""

    name = (provider_name or "local").strip().lower()
    if name == "mock":
        return MockProvider()
    if name not in {"openai", "local"}:
        raise ValueError(f"unknown provider: {provider_name!r}")
    resolved_base = (
        base_url
        or os.environ.get("NDR_LLM_BASE_URL")
        or DEFAULT_LOCAL_BASE_URL
    )
    validate_provider_egress(resolved_base, allowed_host=allowed_host)
    resolved_model = model or os.environ.get("NDR_LLM_MODEL")
    if not resolved_model or not resolved_model.strip():
        raise ValueError("NDR_LLM_MODEL or --model is required for an HTTP provider")
    provider = OpenAICompatibleProvider.from_env(
        base_url=resolved_base,
        model=resolved_model,
        api_key=api_key,
        timeout=timeout,
        max_tokens=max_tokens,
        json_mode=json_mode,
        transport=hardened_transport(),
    )
    if provider.api_key is None and not is_loopback_url(resolved_base):
        raise ValueError("NDR_LLM_API_KEY is required for an external provider")
    return provider


def _build_triage_document(
    alert: AlertEvent,
    *,
    now: datetime,
    provider_name: str,
    model: str,
    status: str,
    ai: AiSummary | None,
    error: str | None,
    attempts: int,
    rule_refs: Sequence[Mapping[str, str]],
    facts: Mapping[str, Any],
    first_triaged_at: str | None = None,
) -> dict[str, Any]:
    timestamp = _iso(now)
    record = TriageRecord(
        alert_id=alert.alert_id,
        timestamp=now,
        provider=provider_name,
        model=model,
        status=status,  # type: ignore[arg-type]
        level=alert.level,
        scenario=alert.scenario or "default",
        ai=ai,
        error=error,
        attempts=max(1, int(attempts)),
        rule_refs=[dict(ref) for ref in rule_refs],
        facts=dict(facts),
        covers_until=alert.last_seen or alert.timestamp,
        first_triaged_at=first_triaged_at or timestamp,
    ).model_dump(mode="json")
    record["timestamp"] = timestamp
    document: dict[str, Any] = {
        "@timestamp": timestamp,
        "timestamp": timestamp,
        "event": {
            "kind": "event",
            "module": "ndr-ml-triage",
            "dataset": "ndr.triage",
            "ingested": timestamp,
        },
        "alert": {
            "id": alert.alert_id,
            "level": alert.level,
            "scenario": alert.scenario,
        },
        "alert_id": alert.alert_id,
        "ndr.alert_id": alert.alert_id,
        "ndr.level": alert.level,
        "ndr.scenario": alert.scenario,
    }
    document.update(record)
    return document


class TriageWorker:
    """One-pass/triable consumer over committed ML alerts."""

    def __init__(
        self,
        config: WorkerConfig,
        elk_config: ElkConfig,
        provider: TriageProvider,
        *,
        state: TriageState | None = None,
        rule_lookup: RuleLookup | None = None,
    ) -> None:
        self.config = config
        self.elk = elk_config
        self.provider = provider
        self.state = state if state is not None else TriageState.load(config.state_dir)
        self.rule_lookup = rule_lookup
        self._pass_started = time.monotonic()

    # -- rule refs ---------------------------------------------------------

    def _rule_refs(
        self, envelope: AlertEnvelope, observed: MinimalAlert
    ) -> list[dict[str, str]]:
        refs: Sequence[Mapping[str, Any]] = ()
        try:
            if self.rule_lookup is not None:
                refs = self.rule_lookup(envelope)
            elif self.config.rule_index:
                refs = lookup_rule_refs(
                    envelope,
                    config=self.elk,
                    index=self.config.rule_index,
                    start=observed.observed_from,
                    destinations=ip_addresses(json.dumps(observed.facts)),
                )
        except Exception as exc:
            logger.warning("optional rule reference lookup failed: %s", exc)
        return minimize_rule_refs(refs)

    # -- provider attempt --------------------------------------------------

    def _observe(self, alert: AlertEvent) -> MinimalAlert:
        """Measure the alert's activity from the Zeek history index."""

        observed = minimize_alert(alert)
        if not self.config.raw_index or not supported(alert.scenario):
            return observed
        records = fetch_raw_records(
            self.elk,
            self.config.raw_index,
            start=observed.observed_from,
            end=observed.observed_to,
        )
        facts = build_facts(alert.scenario, alert.entities.get("src_ip"), records)
        return minimize_alert(alert, facts)

    def _triage_alert(
        self,
        envelope: AlertEnvelope,
        *,
        now_epoch: float,
        now: datetime,
        summary: dict[str, Any],
        retry_record: Mapping[str, Any] | None = None,
    ) -> None:
        alert = envelope.alert
        alert_id = alert.alert_id
        refresh = self.state.succeeded.get(alert_id)
        provider_name, model = _provider_identity(self.provider)
        prior_attempts = 0
        if retry_record is not None:
            raw_attempts = retry_record.get("attempts", 0)
            if isinstance(raw_attempts, int) and raw_attempts >= 0:
                prior_attempts = raw_attempts

        facts: dict[str, Any] = {}
        rule_refs: list[dict[str, str]] = []
        failure: Exception | None = None
        try:
            observed = self._observe(alert)
            facts = observed.facts
            rule_refs = self._rule_refs(envelope, observed)
            ai = ask(
                self.provider,
                observed,
                rule_refs,
                audit_path=self.config.audit_path,
                timestamp=_iso(now),
            )
        except Exception as exc:
            failure = exc
        # A local model takes minutes per alert, so results are dated when the
        # answer arrived, not when the pass started.
        now += timedelta(seconds=time.monotonic() - self._pass_started)
        if failure is not None and refresh is not None:
            # The earlier answer stays; try again while the alert is in reach.
            refresh["refresh_failures"] = refresh.get("refresh_failures", 0) + 1
            summary["refresh_errors"] += 1
            logger.warning("could not refresh %s: %s", alert_id, _safe_error(failure))
            return
        if failure is not None:
            error = _safe_error(failure)
            attempts = prior_attempts + 1
            error_document = _build_triage_document(
                alert,
                now=now,
                provider_name=provider_name,
                model=model,
                status="error",
                ai=None,
                error=error,
                attempts=attempts,
                rule_refs=rule_refs,
                facts=facts,
            )
            try:
                write_triage_document(
                    self.elk,
                    self.config.triage_index,
                    error_doc_id(alert_id),
                    error_document,
                )
            except TriageWriteError as write_exc:
                summary["write_errors"] += 1
                logger.warning("could not write triage error document: %s", write_exc)
            if attempts >= self.config.max_retry_attempts:
                self.state.mark_exhausted(
                    alert_id,
                    error=f"retry limit {self.config.max_retry_attempts} reached: {error}",
                    now=now,
                )
                summary["exhausted"] += 1
            else:
                delay = self.config.retry_delay_sec * (
                    2 ** min(attempts - 1, 6)
                )
                next_retry = now_epoch + delay
                self.state.stage_retry_failure(
                    alert_id,
                    alert=alert.model_dump(mode="json"),
                    community_ids=list(envelope.community_ids),
                    error=error,
                    attempts=attempts,
                    next_retry_at=next_retry,
                    now=now,
                )
            summary["errors"] += 1
            return

        success_document = _build_triage_document(
            alert,
            now=now,
            provider_name=provider_name,
            model=model,
            status="ok",
            ai=ai,
            error=None,
            attempts=prior_attempts + 1,
            rule_refs=rule_refs,
            facts=facts,
            first_triaged_at=refresh and refresh.get("first_triaged_at"),
        )
        try:
            write_triage_document(
                self.elk,
                self.config.triage_index,
                success_doc_id(alert_id),
                success_document,
            )
        except TriageWriteError as exc:
            if refresh is not None:
                summary["write_errors"] += 1
                logger.warning("could not write refreshed triage document: %s", exc)
                return
            logger.warning("could not write triage success document; will retry: %s", exc)
            self.state.stage_pending_success(
                alert_id,
                triage_document=success_document,
                provider=provider_name,
                model=model,
                now=now,
            )
            summary["pending_writes"] += 1
            return
        self.state.mark_succeeded(
            alert_id,
            provider=provider_name,
            model=model,
            covers_until=success_document["covers_until"],
            now=now,
        )
        summary["success" if refresh is None else "refreshed"] += 1

    def _needs_refresh(self, alert: AlertEvent, now_epoch: float) -> bool:
        """An alert keeps growing for minutes after its first triage.

        Triage it once more when it has stopped changing, so the stored text
        describes the whole activity and not its first window.
        """

        done = self.state.succeeded[alert.alert_id]
        covered = done.get("covers_until")
        last_seen = alert.last_seen or alert.timestamp
        return (
            isinstance(covered, str)
            and last_seen > datetime.fromisoformat(covered)
            and now_epoch >= last_seen.timestamp() + self.config.settle_sec
            and done.get("refresh_failures", 0) < self.config.max_retry_attempts
        )

    # -- retries -----------------------------------------------------------

    def _process_retry(
        self, alert_id: str, *, now_epoch: float, now: datetime, summary: dict[str, Any]
    ) -> None:
        if self.state.is_succeeded(alert_id):
            self.state.clear_retry(alert_id)
            summary["skipped_success"] += 1
            return
        if self.state.is_exhausted(alert_id):
            self.state.clear_retry(alert_id)
            summary["skipped_exhausted"] += 1
            return
        record = self.state.retry.get(alert_id)
        if not isinstance(record, dict):
            return
        pending = record.get("triage")
        if isinstance(pending, Mapping):
            provider_name, model = _provider_identity(self.provider)
            stored_provider = record.get("provider")
            stored_model = record.get("model")
            written_provider = (
                stored_provider if isinstance(stored_provider, str) and stored_provider else provider_name
            )
            written_model = (
                stored_model if isinstance(stored_model, str) and stored_model else model
            )
            try:
                write_triage_document(
                    self.elk,
                    self.config.triage_index,
                    success_doc_id(alert_id),
                    pending,
                )
            except TriageWriteError as exc:
                summary["write_errors"] += 1
                logger.warning("could not write staged triage success: %s", exc)
                return
            self.state.mark_succeeded(
                alert_id,
                provider=written_provider,
                model=written_model,
                covers_until=pending.get("covers_until"),
                now=now,
            )
            summary["success"] += 1
            return
        try:
            alert = AlertEvent.model_validate(record.get("alert"))
        except Exception as exc:
            self.state.record_invalid(
                f"retry:{alert_id}",
                error=f"invalid stored alert payload: {exc}",
                source_id=alert_id,
                now=now,
            )
            self.state.clear_retry(alert_id)
            summary["invalid"] += 1
            return
        community_ids = tuple(
            str(item)
            for item in (record.get("community_ids") or [])
            if isinstance(item, str)
        )
        envelope = AlertEnvelope(
            alert=alert,
            ingested=None,
            community_ids=community_ids,
            source_id=alert_id,
        )
        self._triage_alert(
            envelope,
            now_epoch=now_epoch,
            now=now,
            summary=summary,
            retry_record=record,
        )

    # -- new documents -----------------------------------------------------

    def _process_hit(
        self,
        hit: Mapping[str, Any],
        *,
        now_epoch: float,
        now: datetime,
        summary: dict[str, Any],
    ) -> bool:
        """Process one hit; return True when it consumes new-alert budget."""

        summary["fetched"] += 1
        source_id = hit.get("_id")
        if not isinstance(source_id, str) or not source_id:
            source_id = None
        source = hit.get("_source")
        if not isinstance(source, Mapping):
            key = source_id or hashlib.sha256(
                json.dumps(hit, sort_keys=True, default=str).encode()
            ).hexdigest()[:32]
            self.state.record_invalid(
                key,
                error="search hit missing _source",
                source_id=source_id,
                now=now,
            )
            summary["invalid"] += 1
            return False
        try:
            envelope = parse_alert_document(source, source_id=source_id)
        except AlertDocError as exc:
            key = source_id or hashlib.sha256(
                json.dumps(dict(source), sort_keys=True, default=str).encode()
            ).hexdigest()[:32]
            self.state.record_invalid(
                key,
                error=str(exc),
                source_id=source_id,
                now=now,
            )
            summary["invalid"] += 1
            logger.warning("skipping invalid ML alert document: %s", exc)
            return False

        alert_id = envelope.alert.alert_id
        if self.state.is_succeeded(alert_id):
            if not self._needs_refresh(envelope.alert, now_epoch):
                summary["skipped_success"] += 1
                return False
        elif self.state.is_exhausted(alert_id):
            summary["skipped_exhausted"] += 1
            return False
        if alert_id in self.state.retry:
            # It was already handled in this pass's independent retry phase
            # (or awaits a later retry); never overwrite its success/state.
            summary["skipped_pending"] += 1
            return False
        self._triage_alert(
            envelope,
            now_epoch=now_epoch,
            now=now,
            summary=summary,
        )
        return True

    def _scan_pages(
        self,
        *,
        start_after: Sequence[Any] | None,
        max_pages: int,
        apply_new_budget: bool,
        advance_cursor: bool,
        now_epoch: float,
        now: datetime,
        summary: dict[str, Any],
    ) -> None:
        search_after = list(start_after) if start_after is not None else None
        pages = 0
        while True:
            if max_pages and pages >= max_pages:
                break
            if apply_new_budget and self.config.max_alerts and (
                summary["new_processed"] >= self.config.max_alerts
            ):
                break
            hits = search_alerts(
                self.elk,
                self.config.alerts_index,
                search_after=search_after,
                size=self.config.page_size,
            )
            pages += 1
            summary["pages"] += 1
            if not hits:
                break
            stopped_early = False
            for hit in hits:
                if apply_new_budget and self.config.max_alerts and (
                    summary["new_processed"] >= self.config.max_alerts
                ):
                    stopped_early = True
                    break
                cursor = hit_cursor(hit)
                consumed = self._process_hit(
                    hit,
                    now_epoch=now_epoch,
                    now=now,
                    summary=summary,
                )
                if apply_new_budget and consumed:
                    summary["new_processed"] += 1
                if (
                    advance_cursor
                    and cursor is not None
                    and _cursor_newer(cursor, self.state.cursor)
                ):
                    self.state.cursor = list(cursor)
                self.state.save()
            if stopped_early:
                break
            next_cursor = hit_cursor(hits[-1])
            if (
                len(hits) < self.config.page_size
                or next_cursor is None
                or next_cursor == search_after
            ):
                break
            search_after = next_cursor

    def run_once(self, *, now: float | None = None) -> dict[str, Any]:
        now_epoch = time.time() if now is None else float(now)
        now_dt = _utc_datetime(now_epoch)
        summary: dict[str, Any] = {
            "pages": 0,
            "fetched": 0,
            "new_processed": 0,
            "rescan_pages": 0,
            "success": 0,
            "refreshed": 0,
            "errors": 0,
            "refresh_errors": 0,
            "invalid": 0,
            "exhausted": 0,
            "skipped_success": 0,
            "skipped_pending": 0,
            "skipped_exhausted": 0,
            "pending_writes": 0,
            "write_errors": 0,
        }
        self.state.passes += 1
        self._pass_started = time.monotonic()

        retry_ids = self.state.due_retry_ids(now_epoch)
        for alert_id in retry_ids:
            self._process_retry(
                alert_id,
                now_epoch=now_epoch,
                now=now_dt,
                summary=summary,
            )
            self.state.save()

        overlap_start = _cursor_lookback(
            self.state.cursor, self.config.overlap_lookback_sec
        )
        self._scan_pages(
            start_after=overlap_start,
            max_pages=self.config.max_pages,
            apply_new_budget=True,
            advance_cursor=True,
            now_epoch=now_epoch,
            now=now_dt,
            summary=summary,
        )

        if (
            self.state.cursor is not None
            and self.config.rescan_every_passes > 0
            and self.state.passes % self.config.rescan_every_passes == 0
        ):
            rescan_start = _cursor_lookback(
                self.state.cursor, self.config.rescan_lookback_sec
            )
            before_pages = summary["pages"]
            self._scan_pages(
                start_after=rescan_start,
                max_pages=self.config.rescan_max_pages,
                apply_new_budget=False,
                advance_cursor=False,
                now_epoch=now_epoch,
                now=now_dt,
                summary=summary,
            )
            summary["rescan_pages"] = summary["pages"] - before_pages

        self.state.save()
        summary["cursor"] = self.state.cursor
        return summary


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m ndr.llm.worker",
        description=(
            "Consume committed ML alerts from ndr-ml-alerts and write "
            "independent idempotent triage records to ndr-ml-triage."
        ),
    )
    parser.add_argument(
        "--alerts-index",
        default=os.environ.get("NDR_ES_INDEX_ALERTS")
        or os.environ.get("NDR_ES_INDEX")
        or ALERTS_INDEX,
        help="source Elasticsearch index (default: ndr-ml-alerts)",
    )
    parser.add_argument(
        "--triage-index",
        default=os.environ.get("NDR_LLM_TRIAGE_INDEX")
        or os.environ.get("NDR_ES_INDEX_TRIAGE")
        or os.environ.get("NDR_TRIAGE_INDEX")
        or TRIAGE_INDEX,
        help="destination triage index (default: ndr-ml-triage)",
    )
    parser.add_argument(
        "--state-dir",
        default=os.environ.get("NDR_LLM_STATE_DIR")
        or os.environ.get("NDR_TRIAGE_STATE_DIR")
        or DEFAULT_STATE_DIR,
        help="directory for durable cursor/retry/success state",
    )
    parser.add_argument(
        "--page-size", type=int, default=DEFAULT_PAGE_SIZE, help="Elasticsearch page size"
    )
    parser.add_argument(
        "--max-pages", type=int, default=0, help="maximum pages per pass (0 = unlimited)"
    )
    parser.add_argument(
        "--max-alerts",
        type=int,
        default=0,
        help="maximum new alerts per pass (0 = unlimited; independent retries still run)",
    )
    parser.add_argument(
        "--retry-delay-sec",
        type=float,
        default=DEFAULT_RETRY_DELAY_SEC,
        help="base retry delay; exponential backoff per failed attempt (default: 30)",
    )
    parser.add_argument(
        "--max-retry-attempts",
        type=int,
        default=DEFAULT_MAX_RETRY_ATTEMPTS,
        help="maximum provider attempts per alert before giving up (default: 5)",
    )
    parser.add_argument(
        "--overlap-lookback-sec",
        type=float,
        default=DEFAULT_OVERLAP_LOOKBACK_SEC,
        help="re-read ingestion overlap per pass to catch late alerts (default: 3600)",
    )
    parser.add_argument(
        "--rescan-every-passes",
        type=int,
        default=DEFAULT_RESCAN_EVERY_PASSES,
        help="periodically rescan bounded history every N passes (0 disables; default: 60)",
    )
    parser.add_argument(
        "--rescan-max-pages",
        type=int,
        default=DEFAULT_RESCAN_MAX_PAGES,
        help="maximum pages per periodic historical rescan (default: 5)",
    )
    parser.add_argument(
        "--rescan-lookback-sec",
        type=float,
        default=DEFAULT_RESCAN_LOOKBACK_SEC,
        help="history lookback behind the cursor for periodic rescans (default: 86400)",
    )
    parser.add_argument(
        "--rule-index",
        default=os.environ.get("NDR_LLM_RULE_INDEX") or None,
        help="optional rule index for safe metadata enrichment; disabled by default",
    )
    parser.add_argument(
        "--raw-index",
        default=RAW_INDEX,
        help=f"Zeek history measured for the prompt (default: {RAW_INDEX}; empty disables)",
    )
    parser.add_argument(
        "--audit",
        default=None,
        help="optional local JSONL audit path for triage provider attempts",
    )
    parser.add_argument(
        "--poll-sec",
        type=float,
        default=None,
        help="poll continuously with this interval (default: one pass then exit)",
    )
    parser.add_argument(
        "--once",
        action="store_true",
        help="run one pass and exit (the default when --poll-sec is unset)",
    )

    es = parser.add_argument_group("Elasticsearch")
    es.add_argument("--es-url", default=os.environ.get("NDR_ES_URL"))
    es.add_argument("--es-api-key", default=os.environ.get("NDR_ES_API_KEY"))
    es.add_argument("--es-user", default=os.environ.get("NDR_ES_USER"))
    es.add_argument("--es-password", default=os.environ.get("NDR_ES_PASSWORD"))
    es.add_argument("--es-ca-cert", default=os.environ.get("NDR_ES_CA_CERT"))
    es.add_argument("--es-timeout", type=float, default=30.0)

    provider = parser.add_argument_group("LLM provider")
    provider.add_argument(
        "--provider",
        default=None,
        metavar="{local,openai}",
        help=(
            "local loopback server (default; model required) or the "
            "OpenAI-compatible server on --allow-host; MockProvider is not a CLI mode"
        ),
    )
    provider.add_argument(
        "--base-url",
        default=None,
        help=(
            "loopback provider URL, or https:// on --allow-host "
            f"(default: NDR_LLM_BASE_URL or {DEFAULT_LOCAL_BASE_URL})"
        ),
    )
    provider.add_argument("--model", default=None, help="default: NDR_LLM_MODEL")
    provider.add_argument("--api-key", default=None, help="default: NDR_LLM_API_KEY")
    provider.add_argument("--timeout", type=float, default=None)
    provider.add_argument("--max-tokens", type=int, default=None)
    provider.add_argument(
        "--json-mode",
        action=argparse.BooleanOptionalAction,
        default=True,
    )
    provider.add_argument(
        "--allow-host",
        default=None,
        help="the only non-loopback host alert data may be sent to (default: none)",
    )
    return parser


def _elk_from_args(args: argparse.Namespace) -> ElkConfig:
    if not args.es_url:
        raise ValueError("NDR_ES_URL or --es-url is required")
    ca_cert = Path(args.es_ca_cert) if args.es_ca_cert else None
    return ElkConfig(
        url=args.es_url,
        index=args.alerts_index,
        api_key=args.es_api_key,
        username=args.es_user,
        password=args.es_password,
        ca_cert=ca_cert,
        timeout=args.es_timeout,
    )


def _config_from_args(args: argparse.Namespace) -> WorkerConfig:
    return WorkerConfig(
        alerts_index=args.alerts_index,
        triage_index=args.triage_index,
        state_dir=Path(args.state_dir),
        page_size=args.page_size,
        max_pages=args.max_pages,
        max_alerts=args.max_alerts,
        retry_delay_sec=args.retry_delay_sec,
        max_retry_attempts=args.max_retry_attempts,
        overlap_lookback_sec=args.overlap_lookback_sec,
        rescan_every_passes=args.rescan_every_passes,
        rescan_max_pages=args.rescan_max_pages,
        rescan_lookback_sec=args.rescan_lookback_sec,
        rule_index=args.rule_index,
        raw_index=args.raw_index or None,
        audit_path=Path(args.audit) if args.audit else None,
    )


def _provider_from_args(args: argparse.Namespace) -> TriageProvider:
    raw = args.provider or os.environ.get("NDR_LLM_PROVIDER") or "local"
    provider_name = raw.strip().lower()
    if provider_name == "mock":
        raise ValueError(
            "mock provider is only for explicit unit/synthetic tests; "
            "configure --provider local --model ... --base-url http://127.0.0.1:..."
        )
    if provider_name not in {"local", "openai"}:
        raise ValueError(f"unknown provider: {raw!r}")
    return build_provider(
        provider_name,
        base_url=args.base_url,
        model=args.model,
        api_key=args.api_key,
        timeout=args.timeout,
        max_tokens=args.max_tokens,
        json_mode=args.json_mode,
        allowed_host=args.allow_host,
    )


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        config = _config_from_args(args)
        provider = _provider_from_args(args)
        elk = _elk_from_args(args)
        state = TriageState.load(config.state_dir)
    except (ValueError, FileNotFoundError, OSError) as exc:
        print(f"ndr llm worker: {exc}", file=sys.stderr)
        return 2

    worker = TriageWorker(config, elk, provider, state=state)
    try:
        if args.poll_sec is not None and args.poll_sec > 0:
            while True:
                try:
                    summary = worker.run_once()
                    print(json.dumps(summary, sort_keys=True), flush=True)
                except (RuntimeError, OSError) as exc:
                    print(
                        f"ndr llm worker: poll pass failed: {exc}",
                        file=sys.stderr,
                        flush=True,
                    )
                time.sleep(args.poll_sec)
        summary = worker.run_once()
        print(json.dumps(summary, sort_keys=True))
        return 0
    except (RuntimeError, OSError) as exc:
        print(f"ndr llm worker: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))

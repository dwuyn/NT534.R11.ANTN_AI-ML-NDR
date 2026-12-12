"""Layer-0 detector evidence: Zeek notices, Suricata alerts, heuristic total.

The learned detectors read the capture's own telemetry. The lab sensor also
runs the teammate's Zeek notice policies and Suricata rules, whose findings
are a strong layer-0 signal: an ``NDR::Port_Scan`` notice and a scan-shaped
connection window are the same event seen twice. These features carry that
evidence into every D2/D3/D5/D6/D7 snapshot without hiding it from the model.

The builders emit thousands of overlapping windows per run, so the log files
are parsed once (:func:`load_layer0`) and indexed by source host
(:class:`Layer0Index`): each host's timestamps per notice/category are sorted
and every window query is two bisects. A missing log is an empty list, so a
run captured without the notice/suricata policies simply carries zeros.

``l0_heuristic`` is not a log count: it repeats the detector's own fixed-weight
heuristic score so a learned model can use the semantic evidence. Builders
compute it from the snapshot's non-layer-0 features *before* merging this
block, so it can never read a layer-0 key.
"""

from __future__ import annotations

import json
from bisect import bisect_left, bisect_right
from collections.abc import Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

LAYER0_VERSION = "0.1.0"

NOTICE_SLUGS: tuple[str, ...] = (
    "port_scan",
    "ssh_bruteforce",
    "ftp_bruteforce",
    "c2_beacon",
    "dns_tunneling",
    "intel",
)
SURICATA_SEVERITIES: tuple[int, ...] = (1, 2, 3)
SURICATA_CATEGORIES: tuple[str, ...] = (
    "attempted_admin",
    "policy_violation",
    "trojan",
    "malware",
    "other",
)

#: Feature keys produced by :func:`layer0_features`, in merge order.
LAYER0_FEATURES: tuple[str, ...] = (
    ("l0_notice_total",)
    + tuple(f"l0_notice_{slug}" for slug in NOTICE_SLUGS)
    + ("l0_notice_other",)
    + ("l0_suricata_total",)
    + tuple(f"l0_suricata_sev_{severity}" for severity in SURICATA_SEVERITIES)
    + tuple(f"l0_suricata_cat_{category}" for category in SURICATA_CATEGORIES)
)

#: The detector heuristic total repeated as a learnable feature (D2-D7 only).
LAYER0_HEURISTIC_FEATURE = "l0_heuristic"

#: Every layer-0 key a snapshot carries, in declared order.
LAYER0_ALL_FEATURES: tuple[str, ...] = LAYER0_FEATURES + (
    LAYER0_HEURISTIC_FEATURE,
)


@dataclass(frozen=True)
class NoticeRecord:
    ts: float
    src: str
    note: str
    sub: str


@dataclass(frozen=True)
class SuricataAlert:
    ts: float
    src: str
    dst: str
    signature_id: int
    category: str
    severity: int


def notice_slug(note: str) -> str:
    """Map a Zeek notice name to its feature slug by suffix match.

    ``NDR::Port_Scan`` -> ``port_scan``, ``Intel::Notice`` -> ``intel``;
    anything the lab policies do not define is ``other``.
    """

    lowered = note.strip().lower()
    for slug in NOTICE_SLUGS:
        if lowered.endswith(slug):
            return slug
    if lowered.endswith("intel::notice"):
        return "intel"
    return "other"


def suricata_category_slug(category: str) -> str:
    """Map a Suricata ``alert.category`` to its coarse feature slug."""

    lowered = category.strip().lower()
    if "attempted administrator" in lowered or "attempted admin" in lowered:
        return "attempted_admin"
    if "policy" in lowered or "violation" in lowered:
        return "policy_violation"
    if "trojan" in lowered:
        return "trojan"
    if "malware" in lowered:
        return "malware"
    return "other"


def _as_float(value: Any) -> float | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str):
        try:
            return float(value)
        except ValueError:
            return None
    return None


def _as_int(value: Any, default: int = 0) -> int:
    number = _as_float(value)
    return default if number is None else int(number)


def _parse_timestamp(value: Any) -> float | None:
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.timestamp()


def _iter_jsonl(path: Path) -> Iterator[dict[str, Any]]:
    if not path.is_file():
        return
    with path.open("r", encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if not line:
                continue
            try:
                payload = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(payload, dict):
                yield payload


def parse_notice(payload: Mapping[str, Any]) -> NoticeRecord | None:
    ts = _as_float(payload.get("ts"))
    # SumStats notices carry ``src``; conn-derived notices only ``id.orig_h``.
    src = payload.get("src") or payload.get("id.orig_h")
    note = payload.get("note")
    if ts is None or not isinstance(src, str) or not src:
        return None
    if not isinstance(note, str) or not note:
        return None
    sub = payload.get("sub")
    return NoticeRecord(ts, src, note, str(sub) if sub is not None else "")


def parse_alert(payload: Mapping[str, Any]) -> SuricataAlert | None:
    if payload.get("event_type") != "alert":
        return None
    # The prep step derives a numeric ``ts`` from the ISO ``timestamp``;
    # prefer it and fall back for raw eve.json captures.
    ts = _as_float(payload.get("ts"))
    if ts is None:
        ts = _parse_timestamp(payload.get("timestamp"))
    src = payload.get("src_ip")
    if ts is None or not isinstance(src, str) or not src:
        return None
    dst = payload.get("dest_ip")
    alert = payload.get("alert")
    if not isinstance(alert, dict):
        alert = {}
    category = alert.get("category")
    return SuricataAlert(
        ts=ts,
        src=src,
        dst=str(dst) if dst is not None else "",
        signature_id=_as_int(alert.get("signature_id")),
        category=str(category) if category is not None else "",
        severity=_as_int(alert.get("severity")),
    )


def load_layer0(run_dir: Path) -> tuple[list[NoticeRecord], list[SuricataAlert]]:
    """Read ``notice.jsonl`` and ``eve.jsonl`` from a prepared run directory.

    Missing files yield empty lists; malformed lines and records without a
    timestamp or source host are skipped.
    """

    notices = [
        record
        for payload in _iter_jsonl(run_dir / "notice.jsonl")
        if (record := parse_notice(payload)) is not None
    ]
    alerts = [
        record
        for payload in _iter_jsonl(run_dir / "eve.jsonl")
        if (record := parse_alert(payload)) is not None
    ]
    return notices, alerts


def _count_in_range(values: Sequence[float], start: float, end: float) -> float:
    if not values:
        return 0.0
    return float(bisect_right(values, end) - bisect_left(values, start))


def _group(
    values: Iterable[tuple[str, str | int, float]],
) -> dict[str, dict[str | int, list[float]]]:
    grouped: dict[str, dict[str | int, list[float]]] = {}
    for src, key, ts in values:
        grouped.setdefault(src, {}).setdefault(key, []).append(ts)
    for buckets in grouped.values():
        for timestamps in buckets.values():
            timestamps.sort()
    return grouped


class Layer0Index:
    """Per-source layer-0 counts answered by sorted timestamps + bisect."""

    def __init__(
        self,
        notices: Iterable[NoticeRecord] = (),
        alerts: Iterable[SuricataAlert] = (),
    ) -> None:
        self._notices = _group(
            (record.src, notice_slug(record.note), record.ts)
            for record in notices
        )
        self._alert_severities = _group(
            (record.src, record.severity, record.ts) for record in alerts
        )
        self._alert_categories = _group(
            (record.src, suricata_category_slug(record.category), record.ts)
            for record in alerts
        )

    @classmethod
    def from_run_dir(cls, run_dir: Path) -> "Layer0Index":
        """Load the run's notice/eve logs once and build the query index."""

        notices, alerts = load_layer0(run_dir)
        return cls(notices, alerts)

    def features(
        self, src_ip: str, *, start: float, end: float
    ) -> dict[str, float]:
        notices = self._notices.get(src_ip, {})
        slug_counts = {
            slug: _count_in_range(notices.get(slug, ()), start, end)
            for slug in NOTICE_SLUGS
        }
        other = _count_in_range(notices.get("other", ()), start, end)

        severities = self._alert_severities.get(src_ip, {})
        severity_counts = {
            severity: _count_in_range(severities.get(severity, ()), start, end)
            for severity in SURICATA_SEVERITIES
        }
        alert_total = sum(
            _count_in_range(timestamps, start, end)
            for timestamps in severities.values()
        )
        categories = self._alert_categories.get(src_ip, {})
        category_counts = {
            category: _count_in_range(
                categories.get(category, ()), start, end
            )
            for category in SURICATA_CATEGORIES
        }

        features: dict[str, float] = {
            "l0_notice_total": sum(slug_counts.values()) + other
        }
        features.update(
            {f"l0_notice_{slug}": count for slug, count in slug_counts.items()}
        )
        features["l0_notice_other"] = other
        features["l0_suricata_total"] = alert_total
        features.update(
            {
                f"l0_suricata_sev_{severity}": count
                for severity, count in severity_counts.items()
            }
        )
        features.update(
            {
                f"l0_suricata_cat_{category}": count
                for category, count in category_counts.items()
            }
        )
        return features


def zero_layer0_features() -> dict[str, float]:
    """All layer-0 counts zero, in declared order (a run without the logs)."""

    return {name: 0.0 for name in LAYER0_FEATURES}


def layer0_features(
    notices: Sequence[NoticeRecord],
    alerts: Sequence[SuricataAlert],
    *,
    src_ip: str,
    start: float,
    end: float,
) -> dict[str, float]:
    """Layer-0 counts for one source host over ``[start, end]``.

    ``start``/``end`` are inclusive epoch seconds: a notice whose timestamp is
    exactly the window end belongs to the window, matching the snapshot's
    closed time range.
    """

    return Layer0Index(notices, alerts).features(src_ip, start=start, end=end)

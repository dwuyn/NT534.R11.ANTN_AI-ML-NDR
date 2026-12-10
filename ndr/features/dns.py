"""D7 DNS tunneling features over (host, parent domain) windows."""

from __future__ import annotations

import math
from collections import Counter
from datetime import datetime, timezone
from functools import lru_cache
from statistics import fmean
from typing import TYPE_CHECKING, Iterable, Sequence

from ndr.contracts import Entity, FeatureSnapshot, Window
from ndr.features.conn import interval_cv
from ndr.features.windows import (
    DNS_MIN_EVENTS,
    DNS_WINDOW_HOP_SECONDS,
    DNS_WINDOW_SECONDS,
    group_dns_windows,
    select_window_pairs,
    window_type,
)
from ndr.zeek import DnsRecord

if TYPE_CHECKING:
    from ndr.features.dns_baseline import DnsBaselineProfile

DNS_FEATURE_SET_VERSION = "v0.4.0"

DNS_FEATURE_NAMES: tuple[str, ...] = (
    "query_count",
    "query_rate",
    "unique_subdomains",
    "unique_subdomain_ratio",
    "query_len_mean",
    "query_len_max",
    "label_count_mean",
    "label_count_max",
    "first_label_len_mean",
    "first_label_len_max",
    "entropy_mean",
    "entropy_max",
    "unique_char_ratio_mean",
    "digit_ratio_mean",
    "vowel_ratio_mean",
    "consonant_ratio_mean",
    "txt_ratio",
    "null_ratio",
    "nxdomain_ratio",
    "answer_count_mean",
    "ttl_mean",
    "interval_cv",
    "parent_rarity",
    "subdomain_rarity_mean",
    "dga_like_score_mean",
    "tunnel_score",
)

VOWELS = frozenset("aeiou")


def _normalize(query: str) -> str:
    text = query.strip().lower()
    if text.endswith("."):
        text = text[:-1]
    return text


def query_labels(query: str) -> list[str]:
    return [label for label in _normalize(query).split(".") if label]


def parent_domain(query: str) -> str:
    labels = query_labels(query)
    if len(labels) < 2:
        return _normalize(query)
    return ".".join(labels[-2:])


def subdomain(query: str) -> str:
    labels = query_labels(query)
    if len(labels) <= 2:
        return ""
    return ".".join(labels[:-2])


def lexical_text(query: str) -> str:
    labels = query_labels(query)
    sub = subdomain(query)
    if sub:
        return sub
    if labels:
        return labels[0]
    return _normalize(query)


def subdomain_or_first_label(query: str) -> str:
    return subdomain(query) or lexical_text(query)


def char_entropy(text: str) -> float:
    if not text:
        return 0.0
    total = len(text)
    counts = Counter(text)
    return float(
        -sum((count / total) * math.log2(count / total) for count in counts.values())
    )


def _clamp01(value: float) -> float:
    return max(0.0, min(1.0, value))


def _lexical_stats(query: str) -> dict[str, float]:
    text = lexical_text(query)
    length = max(1, len(text))
    entropy = char_entropy(text)
    unique_char_ratio = len(set(text)) / length
    digit_ratio = sum(character.isdigit() for character in text) / length
    vowel_ratio = sum(character in VOWELS for character in text) / length
    consonant_ratio = (
        sum(character.isalpha() and character not in VOWELS for character in text)
        / length
    )
    dga_like = _clamp01(
        0.5 * min(entropy / 5.0, 1.0)
        + 0.3 * digit_ratio
        + 0.2 * (1.0 - vowel_ratio)
    )
    return {
        "entropy": entropy,
        "unique_char_ratio": unique_char_ratio,
        "digit_ratio": digit_ratio,
        "vowel_ratio": vowel_ratio,
        "consonant_ratio": consonant_ratio,
        "dga_like": dga_like,
    }


@lru_cache(maxsize=100_000)
def _query_metrics(query: str) -> tuple[float, ...]:
    """Per-query metrics shared by every overlapping window.

    ``compute_dns_features`` runs once per 300 s window but a DNS row belongs
    to five sliding windows; recomputing the lexical statistics for each
    occurrence dominated D7 training/audit time. The values are identical to
    the inline computations this replaces.
    """

    normalized = _normalize(query)
    labels = query_labels(query)
    lexical = _lexical_stats(query)
    return (
        float(len(normalized)),
        float(len(labels)),
        float(len(labels[0])) if labels else 0.0,
        float(lexical["entropy"]),
        float(lexical["unique_char_ratio"]),
        float(lexical["digit_ratio"]),
        float(lexical["vowel_ratio"]),
        float(lexical["consonant_ratio"]),
        float(lexical["dga_like"]),
        subdomain_or_first_label(query),
    )


def clear_dns_feature_cache() -> None:
    """Drop the per-query cache (tests and long-lived processes)."""

    _query_metrics.cache_clear()


def compute_dns_features(
    records: Sequence[DnsRecord],
    baseline: DnsBaselineProfile,
    start_ts: float,
    window_sec: int = DNS_WINDOW_SECONDS,
) -> dict[str, float]:
    if not records:
        raise ValueError("cannot compute dns features for an empty window")

    count = float(len(records))
    metrics = [_query_metrics(record.query) for record in records]
    query_lengths = [row[0] for row in metrics]
    label_counts = [row[1] for row in metrics]
    first_label_lengths = [row[2] for row in metrics]
    answer_counts = [len(record.answers) for record in records]
    ttls = [fmean(record.ttls) if record.ttls else 0.0 for record in records]
    subdomain_names = [row[9] for row in metrics]
    unique_subdomains = float(len(set(subdomain_names)))

    query_len_mean = float(fmean(query_lengths))
    entropy_mean = float(fmean(row[3] for row in metrics))
    query_rate = count / window_sec
    unique_subdomain_ratio = unique_subdomains / count
    parent = parent_domain(records[0].query)

    return {
        "query_count": count,
        "query_rate": query_rate,
        "unique_subdomains": unique_subdomains,
        "unique_subdomain_ratio": unique_subdomain_ratio,
        "query_len_mean": query_len_mean,
        "query_len_max": float(max(query_lengths)),
        "label_count_mean": float(fmean(label_counts)),
        "label_count_max": float(max(label_counts)),
        "first_label_len_mean": float(fmean(first_label_lengths)),
        "first_label_len_max": float(max(first_label_lengths)),
        "entropy_mean": entropy_mean,
        "entropy_max": float(max(row[3] for row in metrics)),
        "unique_char_ratio_mean": float(fmean(row[4] for row in metrics)),
        "digit_ratio_mean": float(fmean(row[5] for row in metrics)),
        "vowel_ratio_mean": float(fmean(row[6] for row in metrics)),
        "consonant_ratio_mean": float(fmean(row[7] for row in metrics)),
        "txt_ratio": sum(
            1 for record in records if record.qtype_name == "TXT"
        )
        / count,
        "null_ratio": sum(
            1 for record in records if record.qtype_name == "NULL"
        )
        / count,
        "nxdomain_ratio": sum(
            1 for record in records if record.rcode_name == "NXDOMAIN"
        )
        / count,
        "answer_count_mean": float(fmean(answer_counts)),
        "ttl_mean": float(fmean(ttls)),
        "interval_cv": interval_cv([record.ts for record in records]),
        "parent_rarity": float(-math.log2(baseline.parent_freq(parent))),
        "subdomain_rarity_mean": float(
            fmean(
                -math.log2(baseline.subdomain_freq(name))
                for name in subdomain_names
            )
        ),
        "dga_like_score_mean": float(fmean(row[8] for row in metrics)),
        "tunnel_score": _clamp01(
            0.4 * min(query_len_mean / 60.0, 1.0)
            + 0.3 * min(entropy_mean / 5.0, 1.0)
            + 0.2 * min(query_rate / 1.0, 1.0)
            + 0.1 * unique_subdomain_ratio
        ),
    }


def _utc(timestamp: float) -> datetime:
    return datetime.fromtimestamp(timestamp, tz=timezone.utc)


def build_dns_snapshots(
    records: Iterable[DnsRecord],
    baseline: DnsBaselineProfile,
    min_events: int = DNS_MIN_EVENTS,
    window_sec: int = DNS_WINDOW_SECONDS,
    hop_sec: int = DNS_WINDOW_HOP_SECONDS,
    limit: int | None = None,
    seed: int = 0,
    stats: dict | None = None,
) -> list[FeatureSnapshot]:
    snapshots: list[FeatureSnapshot] = []
    pairs, total = select_window_pairs(
        (
            pair
            for pair in group_dns_windows(
                records, window_sec=window_sec, hop_sec=hop_sec
            )
            if len(pair[1]) >= min_events
        ),
        limit,
        seed,
    )
    if stats is not None:
        stats["total_windows"] = total
    for key, window_records in pairs:
        snapshots.append(
            FeatureSnapshot(
                snapshot_id=(
                    f"fs-dns-{int(key.start_ts)}-{window_sec}-"
                    f"{key.src_ip}-{key.parent_domain}"
                ),
                feature_set_version=DNS_FEATURE_SET_VERSION,
                window=Window(
                    start=_utc(key.start_ts),
                    end=_utc(key.start_ts + window_sec),
                    size_sec=window_sec,
                    type=window_type(window_sec, hop_sec),
                ),
                entity=Entity(
                    type="host_domain",
                    src_ip=key.src_ip,
                    domain=key.parent_domain,
                ),
                features=compute_dns_features(
                    window_records, baseline, key.start_ts, window_sec
                ),
                context={
                    "query_count": len(window_records),
                    "uids": sorted({record.uid for record in window_records})[:100],
                },
            )
        )
    return snapshots

"""D7 DNS tunneling features over (host, parent domain) windows."""

from __future__ import annotations

import ipaddress
import math
from collections import Counter
from datetime import datetime, timezone
from functools import lru_cache
from statistics import fmean
from typing import TYPE_CHECKING, Collection, Iterable, Sequence

from publicsuffix2 import PublicSuffixList

from ndr.contracts import Entity, FeatureSnapshot, Window
from ndr.features.conn import interval_cv
from ndr.features.heuristics import dns_contributions, raw_score
from ndr.features.layer0 import (
    LAYER0_ALL_FEATURES,
    LAYER0_HEURISTIC_FEATURE,
    Layer0Index,
    zero_layer0_features,
)
from ndr.features.long_window import (
    LONG_WINDOW_DNS_ENTITY_FEATURES,
    LONG_WINDOW_DNS_FEATURES,
    LongWindowDnsEntityIndex,
    LongWindowDnsIndex,
)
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

DNS_FEATURE_SET_VERSION = "v0.7.0"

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
    "non_ip_type_ratio",
    "resolved_ratio",
    "empty_answer_ratio",
    "answer_ip_entropy",
    "answer_count_mean",
    "ttl_mean",
    "interval_cv",
    "parent_rarity",
    "subdomain_rarity_mean",
    "dga_like_score_mean",
    "tunnel_score",
) + LONG_WINDOW_DNS_FEATURES + LONG_WINDOW_DNS_ENTITY_FEATURES + LAYER0_ALL_FEATURES

#: D7's learned-arm input. ``l0_heuristic`` is exactly the DNS heuristic score
#: the separate heuristic component consumes, so feeding it to the LGBM would
#: make the two Bonferroni-combined p-values depend on the same evidence
#: (double counting; it also widened the benign false-positive tail, 14 vs 11
#: alerts on the synthetic pre-lab corpus). The layer-0 log counts stay in the
#: matrix so a lab capture with the notice/suricata policies can use them.
#: Snapshots still carry every ``DNS_FEATURE_NAMES`` key and Task 7's
#: supervised lab models consume ``l0_heuristic`` directly.
DNS_LGBM_FEATURES: tuple[str, ...] = tuple(
    name for name in DNS_FEATURE_NAMES if name != LAYER0_HEURISTIC_FEATURE
)

VOWELS = frozenset("aeiou")
NON_TUNNEL_SUFFIXES = frozenset({"arpa", "local"})
_PSL = PublicSuffixList()


def _normalize(query: str) -> str:
    text = query.strip().lower()
    if text.endswith("."):
        text = text[:-1]
    return text


def query_labels(query: str) -> list[str]:
    return [label for label in _normalize(query).split(".") if label]


@lru_cache(maxsize=200_000)
def parent_domain(query: str) -> str:
    """Registered domain (eTLD+1) of ``query``.

    The public-suffix list keeps multi-label suffixes such as ``co.uk`` and
    private suffixes such as ``s3.amazonaws.com`` from merging unrelated
    domains into one window; the old last-two-labels rule did exactly that.
    """

    labels = query_labels(query)
    if len(labels) < 2:
        return _normalize(query)
    registered = _PSL.get_sld(_normalize(query), strict=True)
    if registered:
        return registered.lower()
    # Unknown/no public suffix (private TLDs such as ``corp``/``lan`` or an
    # IP literal): strict mode returns None instead of collapsing to the bare
    # last label, so fall back to the last two labels.
    return ".".join(labels[-2:])


def subdomain(query: str) -> str:
    labels = query_labels(query)
    parent = parent_domain(query).split(".")
    if len(labels) <= len(parent):
        return ""
    return ".".join(labels[: -len(parent)])


def is_tunnel_candidate(query: str) -> bool:
    """Whether a query can belong to a DNS tunnel at all.

    Single-label names (LLMNR/mDNS/NetBIOS), reverse lookups (``.arpa``) and
    link-local names (``.local``) cannot be attacker-controlled tunnel domains;
    keeping them only inflates benign windows with local noise.
    """

    if len(query_labels(query)) < 2:
        return False
    parent = parent_domain(query).split(".")
    return parent[-1] not in NON_TUNNEL_SUFFIXES


def dns_candidates(records: Iterable[DnsRecord]) -> Iterable[DnsRecord]:
    """DNS records that can carry a tunnel: port 53, routable query name."""

    for record in records:
        if record.resp_p != 53:
            continue
        if not is_tunnel_candidate(record.query):
            continue
        yield record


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
    parent_domain.cache_clear()


@lru_cache(maxsize=100_000)
def _is_ip(answer: str) -> bool:
    try:
        ipaddress.ip_address(answer)
    except ValueError:
        return False
    return True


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
    non_ip_types = sum(
        1 for record in records if record.qtype_name not in {"A", "AAAA"}
    )
    resolved = sum(
        1
        for record in records
        if record.rcode_name == "NOERROR" and record.answers
    )
    empty_answers = sum(
        1
        for record in records
        if record.rcode_name == "NOERROR" and not record.answers
    )
    answer_ips = [
        answer
        for record in records
        if record.qtype_name in {"A", "AAAA"}
        for answer in record.answers
        if _is_ip(answer)
    ]
    distinct_ips = set(answer_ips)
    if distinct_ips:
        counts = Counter(answer_ips)
        total_ips = float(len(answer_ips))
        entropy = -sum(
            (count / total_ips) * math.log2(count / total_ips)
            for count in counts.values()
        )
        answer_ip_entropy = entropy / math.log2(max(2, len(distinct_ips)))
    else:
        answer_ip_entropy = 0.0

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
        "non_ip_type_ratio": non_ip_types / count,
        "resolved_ratio": resolved / count,
        "empty_answer_ratio": empty_answers / count,
        "answer_ip_entropy": _clamp01(answer_ip_entropy),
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
    resolvers: Collection[str] = (),
    layer0: Layer0Index | None = None,
) -> list[FeatureSnapshot]:
    """Build (host, parent domain) DNS snapshots.

    ``resolvers`` names the internal caching/forwarding hosts. The spec
    scores client queries only, so a resolver source is dropped from the
    entity set entirely instead of teaching D7 that its upstream fan-out is a
    tunnel.
    """

    snapshots: list[FeatureSnapshot] = []
    excluded = set(resolvers)
    candidates = list(
        dns_candidates(
            record for record in records if record.orig_h not in excluded
        )
    )
    long_window = LongWindowDnsIndex(candidates, exclude_hosts=excluded)
    entity_long_window = LongWindowDnsEntityIndex(candidates)
    long_window_cache: dict[tuple[str, float], dict[str, float]] = {}
    entity_long_window_cache: dict[
        tuple[str, str, float], dict[str, float]
    ] = {}
    pairs, total = select_window_pairs(
        group_dns_windows(
            candidates,
            window_sec=window_sec,
            hop_sec=hop_sec,
            min_events=min_events,
            entity_min_events=min_events,
        ),
        limit,
        seed,
    )
    if stats is not None:
        stats["total_windows"] = total
    for key, window_records in pairs:
        end_ts = key.start_ts + window_sec
        features = compute_dns_features(
            window_records, baseline, key.start_ts, window_sec
        )
        cached = long_window_cache.get((key.src_ip, end_ts))
        if cached is None:
            cached = long_window.features(key.src_ip, end_ts=end_ts)
            long_window_cache[(key.src_ip, end_ts)] = cached
        features.update(cached)
        entity_key = (key.src_ip, key.parent_domain, end_ts)
        entity_cached = entity_long_window_cache.get(entity_key)
        if entity_cached is None:
            entity_cached = entity_long_window.features(
                key.src_ip, key.parent_domain, end_ts=end_ts
            )
            entity_long_window_cache[entity_key] = entity_cached
        features.update(entity_cached)
        heuristic = raw_score(dns_contributions(features))
        features.update(
            layer0.features(key.src_ip, start=key.start_ts, end=end_ts)
            if layer0 is not None
            else zero_layer0_features()
        )
        features["l0_heuristic"] = heuristic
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
                features=features,
                context={
                    "query_count": len(window_records),
                    "uids": sorted({record.uid for record in window_records})[:100],
                },
            )
        )
    return snapshots

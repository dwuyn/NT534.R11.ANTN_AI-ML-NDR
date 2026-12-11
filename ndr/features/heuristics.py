"""Fixed-weight heuristic raw scores for D2/D3/D5/D7 detectors.

Each ``*_contributions`` function returns the per-feature term of the spec
formula, so the detector can report the terms as its explanation. The raw
score is their sum. Weights are starting points fixed in code; they are not
fit on the report corpus.
"""

from __future__ import annotations

import math
from collections.abc import Mapping, Sequence

BEACON_TIME_WEIGHT = 0.7
BEACON_SIZE_WEIGHT = 0.3

SCAN_GUARD_THRESHOLD = 10
BRUTE_GUARD_THRESHOLD = 5
BEACON_GUARD_THRESHOLD = 8
DNS_GUARD_THRESHOLD = 10


def scan_contributions(f: Mapping[str, float]) -> dict[str, float]:
    """D2 terms: fan-out shape + 2·failed + syn + novelty + 3·TRW alert.

    Scale-free fan-out replaces the old ``log1p(unique_ports/hosts)`` counts,
    which ranked a busy benign host above a vertical scanner. The TRW term is
    the sequential-test evidence bounded at the paper's alert threshold.
    """
    return {
        "scan_fanout_shape": 1.0 * f["scan_fanout_shape"],
        "scan_failed_ratio": 2.0 * f["scan_failed_ratio"],
        "scan_syn_ratio": 1.0 * f["scan_syn_ratio"],
        "scan_novel_dst_ratio": 1.0 * f["scan_novel_dst_ratio"],
        "scan_trw_alert": 3.0 * f["scan_trw_alert"],
    }


def brute_contributions(f: Mapping[str, float]) -> dict[str, float]:
    """D3 terms: ``log1p(fail_count) + 2·fail_ratio + regular + 2·success_after_burst``.

    ``auth_fail_count`` counts failed *attempts* (Zeek ``auth_attempts``), not
    failed connections; ``auth_success_after_burst`` requires at least
    :data:`ndr.features.brute.SUCCESS_BURST_FAILURES` failures in the preceding
    minute, so a typo followed by the correct password does not fire it.
    """
    return {
        "auth_fail_count": math.log1p(f["auth_fail_count"]),
        "auth_fail_ratio": 2.0 * f["auth_fail_ratio"],
        "auth_interval_cv": 1.0 if f["auth_interval_cv"] < 0.3 else 0.0,
        "auth_success_after_burst": 2.0 * f["auth_success_after_burst"],
    }


def beacon_contributions(f: Mapping[str, float]) -> dict[str, float]:
    """D5 terms: timing features weight 0.7/3 each, size features 0.3/2 each."""
    return {
        "ts_skew": (BEACON_TIME_WEIGHT / 3.0) * f["ts_skew"],
        "ts_madm": (BEACON_TIME_WEIGHT / 3.0) * f["ts_madm"],
        "ts_conn": (BEACON_TIME_WEIGHT / 3.0) * f["ts_conn"],
        "ds_skew": (BEACON_SIZE_WEIGHT / 2.0) * f["ds_skew"],
        "ds_madm": (BEACON_SIZE_WEIGHT / 2.0) * f["ds_madm"],
    }


def beacon_novelty_contributions(f: Mapping[str, float]) -> dict[str, float]:
    """D5 novelty terms: destination rarity and host-pair novelty.

    The beacon's *shape* cannot separate a jittered implant from perfectly
    regular benign services (NTP, updates, monitoring), and an Isolation
    Forest cannot rank a destination rarer than every benign rehearsal at the
    top. These two terms score how novel the destination is instead.
    """

    return {
        "dst_rarity": float(f["dst_rarity"]),
        "host_pair_novelty_ratio": float(f["host_pair_novelty_ratio"]),
    }


def beacon_novelty(f: Mapping[str, float]) -> float:
    """D5 destination-novelty raw score (sum of the novelty terms)."""

    return raw_score(beacon_novelty_contributions(f))


def dns_contributions(f: Mapping[str, float]) -> dict[str, float]:
    """D7 heuristic ``log1p(unique_subdomains) × entropy_mean``, split in two."""
    heuristic = math.log1p(f["unique_subdomains"]) * f["entropy_mean"]
    half = heuristic / 2.0
    return {"unique_subdomains": half, "entropy_mean": half}


def raw_score(contrib: Mapping[str, float]) -> float:
    return float(sum(contrib.values()))


def contribution_vector(
    contrib: Mapping[str, float], names: Sequence[str]
) -> list[float]:
    """Align a contribution dict with a feature-name order, zero-filling.

    Heuristic scorers use a subset of the detector feature set; the vector
    keeps ``TopFeature.shap`` aligned with the model's declared features.
    """

    return [float(contrib.get(name, 0.0)) for name in names]


def scan_guard(f: Mapping[str, float]) -> bool:
    return f["scan_unique_ports"] >= SCAN_GUARD_THRESHOLD or (
        f["scan_unique_hosts"] >= SCAN_GUARD_THRESHOLD
    )


def brute_guard(f: Mapping[str, float]) -> bool:
    return f["auth_fail_count"] >= BRUTE_GUARD_THRESHOLD


def beacon_guard(f: Mapping[str, float]) -> bool:
    return f["conn_count"] >= BEACON_GUARD_THRESHOLD


def dns_guard(f: Mapping[str, float]) -> bool:
    return f["unique_subdomains"] >= DNS_GUARD_THRESHOLD

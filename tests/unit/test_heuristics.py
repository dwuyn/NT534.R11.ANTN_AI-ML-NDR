from __future__ import annotations

import math

import pytest

from ndr.beacon.model import component_contributions
from ndr.features.heuristics import (
    BEACON_ALLOWLIST_FANOUT,
    BEACON_ALLOWLIST_MULTIPLIER,
    beacon_allowlist_factor,
    beacon_contributions,
    beacon_heuristic_score,
    beacon_novelty,
    beacon_novelty_contributions,
    brute_contributions,
    brute_guard,
    dns_contributions,
    dns_guard,
    raw_score,
    scan_contributions,
    scan_guard,
)


def test_scan_contributions_values() -> None:
    f = {
        "scan_unique_ports": 99,
        "scan_unique_hosts": 0,
        "scan_failed_ratio": 0.5,
        "scan_syn_ratio": 1.0,
        "scan_new_host_ratio": 0.0,
    }
    assert raw_score(scan_contributions(f)) == pytest.approx(math.log(100) + 1.0 + 1.0)


def test_brute_guard() -> None:
    assert not brute_guard({"auth_fail_count": 4})
    assert brute_guard({"auth_fail_count": 5})


def test_brute_contributions_values() -> None:
    f = {
        "auth_fail_count": 99,
        "auth_fail_ratio": 0.5,
        "auth_interval_cv": 0.2,
        "auth_success_after_fail": 1.0,
    }
    assert raw_score(brute_contributions(f)) == pytest.approx(
        math.log(100) + 1.0 + 1.0 + 2.0
    )


def test_beacon_contributions_weights() -> None:
    f = {
        "ts_skew": 1.0,
        "ts_madm": 1.0,
        "ts_conn": 1.0,
        "ds_skew": 1.0,
        "ds_madm": 1.0,
        "ds_smallness": 1.0,
    }
    assert raw_score(beacon_contributions(f)) == pytest.approx(1.0)
    assert beacon_contributions(f)["ts_skew"] == pytest.approx(0.7 / 3)
    assert beacon_contributions(f)["ds_madm"] == pytest.approx(0.3 / 3)
    assert beacon_contributions(f)["ds_smallness"] == pytest.approx(0.3 / 3)


def test_beacon_novelty_sums_environment_rarity() -> None:
    assert beacon_novelty(
        {"dst_rarity": 11.5, "host_pair_novelty_ratio": 1.0}
    ) == pytest.approx(12.5)
    assert beacon_novelty(
        {"dst_rarity": 3.9, "host_pair_novelty_ratio": 0.0}
    ) == pytest.approx(3.9)


def test_beacon_novelty_contributions_sum_to_raw() -> None:
    f = {"dst_rarity": 11.5, "host_pair_novelty_ratio": 1.0}
    contributions = beacon_novelty_contributions(f)
    assert contributions == {
        "dst_rarity": pytest.approx(11.5),
        "host_pair_novelty_ratio": pytest.approx(1.0),
    }
    assert raw_score(contributions) == pytest.approx(beacon_novelty(f))


def test_dns_contributions_split_heuristic() -> None:
    contributions = dns_contributions({"unique_subdomains": 99, "entropy_mean": 4.0})
    heuristic = math.log1p(99) * 4.0
    assert contributions["unique_subdomains"] == pytest.approx(heuristic / 2)
    assert contributions["entropy_mean"] == pytest.approx(heuristic / 2)
    assert raw_score(contributions) == pytest.approx(heuristic)


def test_scan_and_dns_guards() -> None:
    assert not scan_guard({"scan_unique_ports": 9, "scan_unique_hosts": 9})
    assert scan_guard({"scan_unique_ports": 10, "scan_unique_hosts": 0})
    assert scan_guard({"scan_unique_ports": 0, "scan_unique_hosts": 10})
    assert not dns_guard({"unique_subdomains": 9})
    assert dns_guard({"unique_subdomains": 10})


def test_component_contributions_scale_within_component() -> None:
    scaled = component_contributions(
        {
            "heuristic": {"ts_skew": 0.28, "ds_madm": 0.03},
            "novelty": {"dst_rarity": 3.0, "host_pair_novelty_ratio": 1.0},
        },
        {"heuristic": 0.35, "novelty": 6.0},
    )

    assert scaled["ts_skew"] == pytest.approx(0.8)
    assert scaled["ds_madm"] == pytest.approx(0.03 / 0.35)
    assert scaled["dst_rarity"] == pytest.approx(0.5)
    assert scaled["host_pair_novelty_ratio"] == pytest.approx(1.0 / 6.0)
    # The unbounded novelty term no longer outranks a strong heuristic term
    # merely because its raw scale is larger.
    assert abs(scaled["ts_skew"]) > abs(scaled["dst_rarity"])


def test_component_contributions_keep_terms_without_a_range() -> None:
    scaled = component_contributions(
        {"novelty": {"dst_rarity": 4.0}}, {"novelty": 0.0}
    )
    assert scaled == {"dst_rarity": 4.0}


def _perfect_beacon() -> dict[str, float]:
    return {
        "ts_skew": 1.0,
        "ts_madm": 1.0,
        "ts_conn": 1.0,
        "ds_skew": 1.0,
        "ds_madm": 1.0,
        "ds_smallness": 1.0,
        "periodic_service": 0.0,
        "dst_source_fanout": 1.0,
    }


def test_beacon_allowlist_suppresses_periodic_services() -> None:
    features = _perfect_beacon()
    full = raw_score(beacon_contributions(features))
    assert beacon_heuristic_score(features) == pytest.approx(full)

    features["periodic_service"] = 1.0
    assert beacon_allowlist_factor(features) == pytest.approx(
        BEACON_ALLOWLIST_MULTIPLIER
    )
    # The allowlist demotes the window to zero; the event is still emitted.
    assert beacon_heuristic_score(features) == pytest.approx(0.0)


def test_beacon_allowlist_suppresses_popular_destinations() -> None:
    features = _perfect_beacon()
    features["dst_source_fanout"] = float(BEACON_ALLOWLIST_FANOUT - 1)
    assert beacon_allowlist_factor(features) == pytest.approx(1.0)
    features["dst_source_fanout"] = float(BEACON_ALLOWLIST_FANOUT)
    assert beacon_allowlist_factor(features) == pytest.approx(
        BEACON_ALLOWLIST_MULTIPLIER
    )

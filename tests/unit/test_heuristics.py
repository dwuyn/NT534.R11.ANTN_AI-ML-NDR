from __future__ import annotations

import math

import pytest

from ndr.beacon.model import component_contributions
from ndr.features.heuristics import (
    BEACON_ALLOWLIST_FANOUT,
    BEACON_ALLOWLIST_MULTIPLIER,
    MALWARE_RARITY_CAP,
    MALWARE_SCRIPT_WEIGHT,
    beacon_allowlist_factor,
    beacon_contributions,
    beacon_heuristic_score,
    beacon_novelty,
    beacon_novelty_contributions,
    brute_contributions,
    brute_guard,
    dns_contributions,
    dns_guard,
    lateral_contributions,
    lateral_guard,
    malware_contributions,
    malware_guard,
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
        "scan_fanout_shape": 2.0,
        "scan_novel_dst_ratio": 0.25,
        "scan_trw_alert": 0.5,
    }
    contributions = scan_contributions(f)
    assert contributions["scan_fanout_shape"] == pytest.approx(2.0)
    assert contributions["scan_trw_alert"] == pytest.approx(1.5)
    assert raw_score(contributions) == pytest.approx(1.0 + 1.0 + 2.0 + 0.25 + 1.5)


def test_brute_guard() -> None:
    assert not brute_guard({"auth_fail_count": 4})
    assert brute_guard({"auth_fail_count": 5})


def test_brute_contributions_values() -> None:
    f = {
        "auth_fail_count": 99,
        "auth_fail_ratio": 0.5,
        "auth_interval_cv": 0.2,
        "auth_success_after_burst": 1.0,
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


def test_malware_contributions_cap_rarity_weight_payload() -> None:
    f = {
        "host_rarity": 12.0,
        "user_agent_rarity": 9.0,
        "file_ext_executable": 1.0,
        "file_ext_script": 0.0,
        "mime_exec": 1.0,
        "content_type_mismatch": 1.0,
        "first_seen_file": 1.0,
        "url_payload_novel": 0.0,
        "host_ip_novel": 1.0,
        "ua_given_host_novel": 0.0,
    }
    contributions = malware_contributions(f)
    assert contributions["host_rarity"] == MALWARE_RARITY_CAP
    assert contributions["user_agent_rarity"] == MALWARE_RARITY_CAP
    assert contributions["mime_exec"] == 2.0
    assert contributions["content_type_mismatch"] == 2.0
    assert contributions["host_ip_novel"] == 1.0
    assert malware_guard(f) is True


def test_malware_script_extension_weighs_less_than_binary() -> None:
    base = {
        "host_rarity": 0.0,
        "user_agent_rarity": 0.0,
        "file_ext_executable": 0.0,
        "file_ext_script": 1.0,
        "mime_exec": 0.0,
        "content_type_mismatch": 0.0,
        "first_seen_file": 0.0,
        "url_payload_novel": 0.0,
        "host_ip_novel": 0.0,
        "ua_given_host_novel": 0.0,
    }
    script = malware_contributions(base)["file_ext_script"]
    binary = malware_contributions(
        {**base, "file_ext_script": 0.0, "file_ext_executable": 1.0}
    )["file_ext_executable"]
    assert script == MALWARE_SCRIPT_WEIGHT
    assert binary == 2.0
    assert script < binary


def test_lateral_contributions_chain_dominates_and_guard() -> None:
    f = {
        "psexec_chain": 1.0,
        "exec_without_write": 0.0,
        "service_binary_write_count": 1.0,
        "admin_connect": 1.0,
        "svc_creation_count": 1.0,
        "task_creation_count": 0.0,
        "wmi_exec_count": 0.0,
        "wmi_event_count": 0.0,
        "dcom_activate": 0.0,
        "atsvc_count": 0.0,
        "psexec_pipe": 1.0,
        "new_host_pair_count": 2.0,
        "dst_criticality": 0.0,
    }
    contributions = lateral_contributions(f)
    assert contributions["psexec_chain"] == 3.0
    assert contributions["exec_without_write"] == 0.0
    assert raw_score(contributions) == pytest.approx(3 + 2 + 1 + 2 + 1 + 1)
    assert lateral_guard(f) is True

    benign = dict(f)
    benign.update(
        psexec_chain=0.0, service_binary_write_count=0.0, admin_connect=0.0,
        svc_creation_count=0.0, psexec_pipe=0.0,
    )
    assert lateral_guard(benign) is False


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

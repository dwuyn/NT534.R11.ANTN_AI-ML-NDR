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

# Spec §5.3 allowlist hard negative. A window whose traffic is a known
# periodic infrastructure service, or whose destination is contacted by at
# least this many internal sources in the benign baseline (BAYWATCH-style
# popularity), keeps none of its raw score. The event is still emitted (score
# 0, never an alert); a real C2 over an allowlisted port is demoted rather
# than deleted.
BEACON_ALLOWLIST_FANOUT = 3
BEACON_ALLOWLIST_MULTIPLIER = 0.0

SCAN_GUARD_THRESHOLD = 10
BRUTE_GUARD_THRESHOLD = 5
BEACON_GUARD_THRESHOLD = 8
DNS_GUARD_THRESHOLD = 10

# Rarity saturates at ``log2(corpus)`` for an unseen value, so a busy
# browsing capture would out-score a malicious host on rarity alone. Cap the
# rarity terms and weight protocol evidence above them: they are semantic
# (content type, payload existence), not corpus scale.
MALWARE_RARITY_CAP = 4.0
MALWARE_PAYLOAD_WEIGHT = 2.0
MALWARE_SCRIPT_WEIGHT = 1.0
MALWARE_NOVELTY_WEIGHT = 1.0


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
    """D5 terms: timing features weight 0.7/3 each, size features 0.3/3 each.

    The size triad completes RITA's data-size score: ``ds_smallness``
    separates small C2 check-ins from large backup/update flows, while
    ``ds_skew`` and ``ds_madm`` measure payload regularity.
    """
    return {
        "ts_skew": (BEACON_TIME_WEIGHT / 3.0) * f["ts_skew"],
        "ts_madm": (BEACON_TIME_WEIGHT / 3.0) * f["ts_madm"],
        "ts_conn": (BEACON_TIME_WEIGHT / 3.0) * f["ts_conn"],
        "ds_skew": (BEACON_SIZE_WEIGHT / 3.0) * f["ds_skew"],
        "ds_madm": (BEACON_SIZE_WEIGHT / 3.0) * f["ds_madm"],
        "ds_smallness": (BEACON_SIZE_WEIGHT / 3.0) * f["ds_smallness"],
    }


def beacon_allowlist_factor(f: Mapping[str, float]) -> float:
    """Multiplier for a periodic-service or popular-destination window.

    ``periodic_service`` is the share of the window's connections on an
    allowlisted service port (NTP, NetBIOS, DNS, mDNS, SSDP, LLMNR);
    ``dst_source_fanout`` is the number of distinct originators that
    contacted the destination in the benign baseline.
    """

    if f.get("periodic_service", 0.0) >= 0.5:
        return BEACON_ALLOWLIST_MULTIPLIER
    if f.get("dst_source_fanout", 0.0) >= BEACON_ALLOWLIST_FANOUT:
        return BEACON_ALLOWLIST_MULTIPLIER
    return 1.0


def beacon_heuristic_score(f: Mapping[str, float]) -> float:
    """D5 heuristic raw score after the periodic-service allowlist."""

    return raw_score(beacon_contributions(f)) * beacon_allowlist_factor(f)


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


def malware_contributions(f: Mapping[str, float]) -> dict[str, float]:
    """D4 terms (spec §5.5) with the AMICO/Nazca prevalence corrections.

    ``host_rarity``/``user_agent_rarity`` keep the spec terms but are capped:
    their uncapped value grows with corpus size, so a benign one-off image
    request would score like a malicious executable. Payload evidence
    (executable MIME, extension, declared/inferred MIME mismatch, first-seen
    hash) and prevalence novelty carry the decision. A binary executable
    extension weighs twice a script extension: benign web JavaScript is
    ubiquitous, so ``.js`` alone is weak evidence and would otherwise
    saturate the benign calibration score.
    """
    return {
        "host_rarity": min(MALWARE_RARITY_CAP, max(0.0, f["host_rarity"])),
        "user_agent_rarity": min(
            MALWARE_RARITY_CAP, max(0.0, f["user_agent_rarity"])
        ),
        "file_ext_executable": MALWARE_PAYLOAD_WEIGHT
        * f["file_ext_executable"],
        "file_ext_script": MALWARE_SCRIPT_WEIGHT * f["file_ext_script"],
        "mime_exec": MALWARE_PAYLOAD_WEIGHT * f["mime_exec"],
        "content_type_mismatch": MALWARE_PAYLOAD_WEIGHT
        * f["content_type_mismatch"],
        "first_seen_file": MALWARE_PAYLOAD_WEIGHT * f["first_seen_file"],
        "url_payload_novel": MALWARE_PAYLOAD_WEIGHT * f["url_payload_novel"],
        "host_ip_novel": MALWARE_NOVELTY_WEIGHT * f["host_ip_novel"],
        "ua_given_host_novel": MALWARE_NOVELTY_WEIGHT
        * f["ua_given_host_novel"],
    }


def lateral_contributions(f: Mapping[str, float]) -> dict[str, float]:
    """D6 rule chain (BZAR / ATT&CK DET0530) plus graph novelty.

    The chain is the same-destination sequence SMB admin-share write or
    IPC$/svcctl connect -> service, task or WMI execution within 10 minutes.
    Half-chains score separately because real captures (OTRF) expose
    svcctl/WMI execution without the file write in ``smb_files.log``.
    """
    return {
        "psexec_chain": 3.0 * f["psexec_chain"],
        "exec_without_write": 2.0 * f["exec_without_write"],
        "service_binary_write": 2.0
        * min(1.0, f["service_binary_write_count"]),
        "admin_connect": 1.0 * f["admin_connect"],
        "svc_creation_count": 2.0 * f["svc_creation_count"],
        "task_creation_count": 2.0 * f["task_creation_count"],
        "wmi_exec_count": 2.0 * f["wmi_exec_count"],
        "wmi_event_count": 2.0 * f["wmi_event_count"],
        "dcom_activate": 2.0 * f["dcom_activate"],
        "atsvc_count": 1.0 * f["atsvc_count"],
        "psexec_pipe": 1.0 * f["psexec_pipe"],
        "new_host_pair_count": 0.5 * f["new_host_pair_count"],
        "dst_criticality": 0.5 * f["dst_criticality"],
    }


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
    """D5 guard follows the emission gate: a slow beacon window that holds
    fewer than eight connections still passes when its host pair has eight
    contacts over the 6 h (``lwp_count``)."""

    return (
        f["conn_count"] >= BEACON_GUARD_THRESHOLD
        or f.get("lwp_count", 0.0) >= BEACON_GUARD_THRESHOLD
    )


def dns_guard(
    f: Mapping[str, float], *, min_unique: float = DNS_GUARD_THRESHOLD
) -> bool:
    """D7 guard follows the emission gate: a 1-query/60 s exfil window that
    holds fewer than ten queries still passes when its (source, domain) entity
    has ten unique names over the 6 h (``lwd_unique_names``).

    Lab models lower ``min_unique`` with their calibration ``min_events``
    (R69); public models keep ``DNS_GUARD_THRESHOLD``.
    """

    return (
        f["unique_subdomains"] >= min_unique
        or f.get("lwd_unique_names", 0.0) >= min_unique
    )


def malware_guard(f: Mapping[str, float]) -> bool:
    """D4 windows are downloads by construction (``is_download`` gate).

    A second executable-only guard would hide the benign download population
    (images, archives, updates) that the FP budget must be measured on.
    """
    return True


def lateral_guard(f: Mapping[str, float]) -> bool:
    """Alert only when a DCE-RPC execution primitive is present."""
    return (
        f["psexec_chain"] > 0.0
        or f["exec_without_write"] > 0.0
        or f["service_binary_write_count"] > 0.0
        or f["svc_creation_count"] > 0.0
        or f["task_creation_count"] > 0.0
        or f["wmi_exec_count"] > 0.0
        or f["wmi_event_count"] > 0.0
        or f["dcom_activate"] > 0.0
        or f["atsvc_count"] > 0.0
    )

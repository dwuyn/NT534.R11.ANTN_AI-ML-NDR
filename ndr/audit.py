"""Detector-generic public-corpus audit (spec §6.4, §7).

The audit answers three questions per detector before a learned scorer trained
on public traffic may replace the heuristic:

1. **Environment probe** — can a classifier recover the source from benign
   windows? Grouped k-fold by run, with the raw feature set and two corrected
   sets (per-environment rank-normalized and behavioral-only). ROC-AUC above
   :data:`PROBE_AUC_GATE` means the features still encode the capture setup.
2. **Held-out ranking** — leave-one-family-out, leave-one-source-out (target
   threshold calibrated on one disjoint half of the target's own benign runs)
   and unseen-tool arms compare the learned scorer with the heuristic at the
   detector's FP budget.
3. **Robustness** — hard-negative FPR and the no-volume ablation show whether
   a win is just capture volume/size.

Methodology corrections from the two D7 spike reviews are structural here:
folds are grouped by run, thresholds come only from benign windows of
train/calibration folds, percentile tables are fitted per environment on those
folds (never by label), rank ties are broken with a seeded draw, rarity
baselines are fitted on other benign runs of the same environment (target LOSO
rebuilds use the calibration half only), QC-failed sources never enter a
benign role, and attack-only sources are excluded from LOSO directions.

Every detector contributes one :class:`DetectorSpec` to :data:`DETECTORS`:
window builder and defaults, feature names, environment-dependent and volume
feature lists, heuristic scorer, guard, and an optional learned-scorer kind.
Tasks 4–7 extend that registry; this module does not special-case detectors.
"""

from __future__ import annotations

import copy
import json
import math
import time
import zlib
from collections import Counter, defaultdict
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, fields, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.metrics import average_precision_score, roc_auc_score
from sklearn.model_selection import GroupKFold, StratifiedGroupKFold
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import RobustScaler

from ndr.contracts import FeatureSnapshot, GroundTruthRun
from ndr.dataqc import qc_run
from ndr.features.baseline import BaselineProfile, build_raw_profile
from ndr.features.beacon import (
    BEACON_FEATURE_NAMES,
    BEACON_FEATURE_SET_VERSION,
    BEACON_IFOREST_FEATURES,
    BEACON_LEVEL_HOP_SECONDS,
    BEACON_LEVELS,
    build_beacon_snapshots,
)
from ndr.features.brute import (
    BRUTE_FEATURE_NAMES,
    BRUTE_FEATURE_SET_VERSION,
    BruteBaselineProfile,
    build_brute_snapshots,
    build_raw_brute_profile,
    load_auth_records,
)
from ndr.features.calibration import (
    BenignCalibrator,
    InsufficientBenignWindows,
)
from ndr.features.conn import FEATURE_NAMES as CONN_FEATURE_NAMES
from ndr.features.conn import FEATURE_SET_VERSION as CONN_FEATURE_SET_VERSION
from ndr.features.conn import build_snapshots
from ndr.features.dns import (
    DNS_FEATURE_NAMES,
    DNS_FEATURE_SET_VERSION,
    DNS_LGBM_FEATURES,
    build_dns_snapshots,
)
from ndr.features.dns_baseline import (
    DnsBaselineProfile,
    build_raw_dns_profile,
)
from ndr.features.heuristics import (
    beacon_guard,
    beacon_heuristic_score,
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
from ndr.features.lateral import (
    LATERAL_FEATURE_NAMES,
    LATERAL_FEATURE_SET_VERSION,
    LateralBaselineProfile,
    build_lateral_snapshots,
    build_raw_lateral_profile,
    load_lateral_events,
)
from ndr.features.layer0 import Layer0Index
from ndr.features.lgbm import fit_lgbm
from ndr.features.lgbm import raw_scores as lgbm_raw_scores
from ndr.features.malware import (
    MALWARE_FEATURE_NAMES,
    MALWARE_FEATURE_SET_VERSION,
    DownloadBaselineProfile,
    build_download_snapshots,
    build_raw_download_profile,
)
from ndr.features.scan import (
    SCAN_FEATURE_NAMES,
    SCAN_FEATURE_SET_VERSION,
    build_scan_snapshots,
)
from ndr.features.source_norm import SourceNormalizer
from ndr.features.windows import (
    BEACON_MIN_EVENTS,
    BEACON_WINDOW_HOP_SECONDS,
    BEACON_WINDOW_SECONDS,
    MIN_EVENTS,
    WINDOW_HOP_SECONDS,
    WINDOW_SECONDS,
)
from ndr.public import discover_run_dirs
from ndr.zeek import iter_conn_jsonl, iter_dns_jsonl

AUDIT_VERSION = "1.0"
PROBE_AUC_GATE = 0.75
ALPHA_MAX = 0.01
HARD_NEGATIVE_PATTERNS = ("wildcard", "hard-negative", "hard_negative")
DEFAULT_MAX_WINDOWS_PER_RUN = 10_000
DEFAULT_FOLDS = 5


# ---------------------------------------------------------------------------
# Detector registry
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class DetectorSpec:
    detector: str
    name: str
    run_filename: str
    window_seconds: int
    hop_seconds: int | None
    min_events: int
    feature_names: tuple[str, ...]
    feature_set_version: str
    env_features: tuple[str, ...]
    volume_features: tuple[str, ...]
    heuristic: Callable[[Mapping[str, float]], float] | None
    guard: Callable[[Mapping[str, float]], bool]
    build: Callable[[Path, object], list[FeatureSnapshot]]
    baseline: Callable[[Path], object]
    empty_baseline: Callable[[], object]
    learned: str | None = None
    learned_features: tuple[str, ...] | None = None
    behavioral_features: tuple[str, ...] | None = None
    hard_negative_patterns: tuple[str, ...] = HARD_NEGATIVE_PATTERNS
    default_fp_budget_per_day: float = 1.0
    notes: str = ""


def _build_conn(
    run_dir: Path,
    baseline,
    limit: int | None = None,
    seed: int = 0,
    stats: dict | None = None,
) -> list[FeatureSnapshot]:
    return build_snapshots(
        iter_conn_jsonl(run_dir / "conn.jsonl"),
        baseline,
        limit=limit,
        seed=seed,
        stats=stats,
    )


def _build_scan(
    run_dir: Path,
    baseline,
    limit: int | None = None,
    seed: int = 0,
    stats: dict | None = None,
) -> list[FeatureSnapshot]:
    return build_scan_snapshots(
        iter_conn_jsonl(run_dir / "conn.jsonl"),
        baseline,
        limit=limit,
        seed=seed,
        stats=stats,
        layer0=Layer0Index.from_run_dir(run_dir),
    )


def _build_brute(
    run_dir: Path,
    baseline,
    limit: int | None = None,
    seed: int = 0,
    stats: dict | None = None,
) -> list[FeatureSnapshot]:
    return build_brute_snapshots(
        load_auth_records(run_dir),
        baseline,
        limit=limit,
        seed=seed,
        stats=stats,
        layer0=Layer0Index.from_run_dir(run_dir),
    )


def _build_malware(
    run_dir: Path,
    baseline,
    limit: int | None = None,
    seed: int = 0,
    stats: dict | None = None,
) -> list[FeatureSnapshot]:
    return build_download_snapshots(
        run_dir, baseline, limit=limit, seed=seed, stats=stats
    )


def _beacon_builder(level: str):
    window_sec = BEACON_LEVELS[level]

    def build(
        run_dir: Path,
        baseline,
        limit: int | None = None,
        seed: int = 0,
        stats: dict | None = None,
    ) -> list[FeatureSnapshot]:
        return build_beacon_snapshots(
            iter_conn_jsonl(run_dir / "conn.jsonl"),
            baseline,
            min_events=BEACON_MIN_EVENTS,
            window_sec=window_sec,
            hop_sec=BEACON_LEVEL_HOP_SECONDS,
            level=level,
            limit=limit,
            seed=seed,
            stats=stats,
            layer0=Layer0Index.from_run_dir(run_dir),
        )

    return build


_build_beacon = _beacon_builder("suspicion")


def _build_lateral(
    run_dir: Path,
    baseline,
    limit: int | None = None,
    seed: int = 0,
    stats: dict | None = None,
) -> list[FeatureSnapshot]:
    return build_lateral_snapshots(
        load_lateral_events(run_dir),
        baseline,
        limit=limit,
        seed=seed,
        stats=stats,
        layer0=Layer0Index.from_run_dir(run_dir),
    )


def _build_dns(
    run_dir: Path,
    baseline,
    limit: int | None = None,
    seed: int = 0,
    stats: dict | None = None,
) -> list[FeatureSnapshot]:
    return build_dns_snapshots(
        iter_dns_jsonl(run_dir / "dns.jsonl"),
        baseline,
        limit=limit,
        seed=seed,
        stats=stats,
        layer0=Layer0Index.from_run_dir(run_dir),
    )


def _conn_baseline(run_dir: Path) -> BaselineProfile:
    return build_raw_profile(iter_conn_jsonl(run_dir / "conn.jsonl"))


def _brute_baseline(run_dir: Path) -> BruteBaselineProfile:
    return build_raw_brute_profile(load_auth_records(run_dir))


def _malware_baseline(run_dir: Path) -> DownloadBaselineProfile:
    from ndr.features.malware import load_downloads

    return build_raw_download_profile(load_downloads(run_dir))


def _lateral_baseline(run_dir: Path) -> LateralBaselineProfile:
    return build_raw_lateral_profile(load_lateral_events(run_dir))


def _dns_baseline(run_dir: Path) -> DnsBaselineProfile:
    return build_raw_dns_profile(iter_dns_jsonl(run_dir / "dns.jsonl"))


DETECTORS: dict[str, DetectorSpec] = {
    "D1": DetectorSpec(
        detector="D1",
        name="anomaly (conn, iforest)",
        run_filename="conn.jsonl",
        window_seconds=WINDOW_SECONDS,
        hop_seconds=WINDOW_HOP_SECONDS,
        min_events=MIN_EVENTS,
        feature_names=CONN_FEATURE_NAMES,
        feature_set_version=CONN_FEATURE_SET_VERSION,
        env_features=(
            "dst_host_diversity",
            "dst_port_diversity",
            "bytes_out_per_conn",
            "bytes_in_per_conn",
            "bytes_ratio",
            "bytes_per_pkt",
        ),
        # Scale-free by construction: the public feature set carries no
        # absolute volume/rate term, so a volume-only win is impossible.
        volume_features=(),
        heuristic=None,
        guard=lambda f: True,
        build=_build_conn,
        baseline=_conn_baseline,
        empty_baseline=lambda: build_raw_profile([]),
        learned="iforest",
        notes=(
            "iforest is the production scorer; no heuristic baseline exists. "
            "Features are per-connection ratios (v0.3.1) so the environment "
            "probe can pass without per-source rank tables."
        ),
    ),
    "D2": DetectorSpec(
        detector="D2",
        name="port scan (conn)",
        run_filename="conn.jsonl",
        window_seconds=300,
        hop_seconds=60,
        min_events=10,
        feature_names=SCAN_FEATURE_NAMES,
        feature_set_version=SCAN_FEATURE_SET_VERSION,
        env_features=(
            "scan_unique_ports",
            "scan_unique_hosts",
            "scan_port_entropy",
            "scan_host_entropy",
            "scan_rate",
        ),
        volume_features=("scan_rate",),
        heuristic=lambda f: raw_score(scan_contributions(f)),
        guard=scan_guard,
        build=_build_scan,
        baseline=_conn_baseline,
        empty_baseline=lambda: build_raw_profile([]),
        learned="iforest",
        notes=(
            "TRW first-contact walk + corrected RSTO/RSTR failure + scale-free "
            "fan-out (v0.7.0); iforest is audited only as the learned arm."
        ),
    ),
    "D3": DetectorSpec(
        detector="D3",
        name="brute force (auth)",
        run_filename="ssh.jsonl",
        window_seconds=300,
        hop_seconds=60,
        min_events=5,
        feature_names=BRUTE_FEATURE_NAMES,
        feature_set_version=BRUTE_FEATURE_SET_VERSION,
        env_features=(
            "auth_conn_count",
            "auth_unique_dst",
            "auth_bytes_per_attempt",
            "ssh_client_banner_rarity",
        ),
        volume_features=(
            "auth_conn_count",
            "auth_fail_count",
            "auth_fails_before_success",
            "auth_bytes_per_attempt",
        ),
        heuristic=lambda f: raw_score(brute_contributions(f)),
        guard=brute_guard,
        build=_build_brute,
        baseline=_brute_baseline,
        empty_baseline=lambda: build_raw_brute_profile([]),
        learned="lgbm",
        default_fp_budget_per_day=1.0,
    ),
    "D4": DetectorSpec(
        detector="D4",
        name="malware download (http/files)",
        run_filename="http.jsonl",
        window_seconds=1,
        hop_seconds=None,
        min_events=1,
        feature_names=MALWARE_FEATURE_NAMES,
        feature_set_version=MALWARE_FEATURE_SET_VERSION,
        env_features=(
            "host_rarity",
            "user_agent_rarity",
            "mime_rarity",
            "ja3_rarity",
            "ja4_rarity",
            "sni_rarity",
            "struct_rarity",
            "file_client_count",
            "file_prevalence",
            "resp_body_len",
            "file_size",
            "uri_length",
        ),
        volume_features=("resp_body_len", "file_size", "uri_length"),
        heuristic=lambda f: raw_score(malware_contributions(f)),
        guard=malware_guard,
        build=_build_malware,
        baseline=_malware_baseline,
        empty_baseline=lambda: build_raw_download_profile([]),
        learned="lgbm",
        behavioral_features=(
            "http_method_get",
            "http_method_post",
            "http_status_class",
            "uri_entropy",
            "uri_depth",
            "uri_has_query",
            "mime_exec",
            "file_ext_executable",
            "file_ext_script",
            "file_ext_archive",
            "file_ext_other",
            "content_type_mismatch",
            "file_known",
            "first_seen_file",
            "url_key_seen",
            "url_payload_novel",
            "host_ip_novel",
            "ua_given_host_novel",
        ),
        default_fp_budget_per_day=0.5,
    ),
    "D5": DetectorSpec(
        detector="D5",
        name="beaconing (host pair)",
        run_filename="conn.jsonl",
        window_seconds=BEACON_WINDOW_SECONDS,
        hop_seconds=BEACON_WINDOW_HOP_SECONDS,
        min_events=BEACON_MIN_EVENTS,
        feature_names=BEACON_FEATURE_NAMES,
        feature_set_version=BEACON_FEATURE_SET_VERSION,
        env_features=(
            "conn_count",
            "conn_rate",
            "interval_mean",
            "interval_std",
            "interval_median",
            "interval_mad",
            "interval_min",
            "interval_max",
            "bytes_out_mean",
            "bytes_in_mean",
            "dst_rarity",
            "host_pair_novelty_ratio",
        ),
        volume_features=(
            "conn_count",
            "conn_rate",
            "interval_mean",
            "bytes_out_mean",
            "bytes_in_mean",
        ),
        heuristic=beacon_heuristic_score,
        guard=beacon_guard,
        build=_build_beacon,
        baseline=_conn_baseline,
        empty_baseline=lambda: build_raw_profile([]),
        learned="iforest",
        learned_features=BEACON_IFOREST_FEATURES,
        behavioral_features=(
            "interval_cv",
            "autocorr_lag1",
            "fft_peak_ratio",
            "fft_entropy",
            "acf_peak",
            "acf_multi",
            "n_periods",
            "coverage",
            "same_size_ratio",
            "bytes_cv",
            "orig_share",
            "duration_cv",
            "periodicity_score",
            "ts_skew",
            "ts_madm",
            "ts_conn",
            "ds_skew",
            "ds_madm",
            "ds_smallness",
        ),
        default_fp_budget_per_day=1.0,
        notes="audit arms are single scorers (m=1); --level selects suspicion (900 s) or confirmed (3600 s)",
    ),
    "D6": DetectorSpec(
        detector="D6",
        name="lateral movement (SMB/DCE-RPC)",
        run_filename="smb_mapping.jsonl",
        window_seconds=600,
        hop_seconds=60,
        min_events=3,
        feature_names=LATERAL_FEATURE_NAMES,
        feature_set_version=LATERAL_FEATURE_SET_VERSION,
        env_features=(
            "smb_mapping_rarity",
            "graph_out_degree",
            "dst_criticality",
        ),
        volume_features=(
            "smb_unique_dsts",
            "svc_creation_count",
            "task_creation_count",
            "wmi_exec_count",
            "atsvc_count",
            "graph_out_degree",
        ),
        heuristic=lambda f: raw_score(lateral_contributions(f)),
        guard=lateral_guard,
        build=_build_lateral,
        baseline=_lateral_baseline,
        empty_baseline=lambda: build_raw_lateral_profile([]),
        learned="lgbm",
        behavioral_features=(
            "smb_admin_share_count",
            "admin_connect",
            "service_binary_write_count",
            "svc_creation_count",
            "task_creation_count",
            "wmi_exec_count",
            "wmi_event_count",
            "dcom_activate",
            "atsvc_count",
            "psexec_pipe",
            "psexec_chain",
            "chain_delta",
            "exec_without_write",
            "new_host_pair_count",
            "graph_new_edges",
        ),
        default_fp_budget_per_day=0.5,
    ),
    "D7": DetectorSpec(
        detector="D7",
        name="DNS tunnelling (host, parent domain)",
        run_filename="dns.jsonl",
        window_seconds=300,
        hop_seconds=60,
        min_events=10,
        feature_names=DNS_FEATURE_NAMES,
        feature_set_version=DNS_FEATURE_SET_VERSION,
        env_features=(
            "query_count",
            "query_rate",
            "unique_subdomains",
            "unique_subdomain_ratio",
            "answer_count_mean",
            "ttl_mean",
            "resolved_ratio",
            "empty_answer_ratio",
            "answer_ip_entropy",
            "interval_cv",
            "parent_rarity",
            "subdomain_rarity_mean",
        ),
        volume_features=(
            "query_count",
            "query_rate",
            "unique_subdomains",
            "tunnel_score",
        ),
        heuristic=lambda f: raw_score(dns_contributions(f)),
        guard=dns_guard,
        build=_build_dns,
        baseline=_dns_baseline,
        empty_baseline=lambda: build_raw_dns_profile([]),
        learned="lgbm",
        learned_features=DNS_LGBM_FEATURES,
        behavioral_features=(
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
            "dga_like_score_mean",
            "txt_ratio",
            "null_ratio",
            "nxdomain_ratio",
            "non_ip_type_ratio",
        ),
        default_fp_budget_per_day=1.0,
    ),
}


# ---------------------------------------------------------------------------
# Baselines
# ---------------------------------------------------------------------------


def _merge_counts(target: dict, source: Mapping) -> None:
    for key, value in source.items():
        target[key] = target.get(key, 0) + int(value)


def combine_baselines(
    contributions: Sequence[object], empty: Callable[[], object]
) -> object:
    """Add the raw count contributions of several benign runs."""

    if not contributions:
        return empty()
    base = copy.deepcopy(contributions[0])
    for other in contributions[1:]:
        for item in fields(base):
            current = getattr(base, item.name)
            incoming = getattr(other, item.name)
            if item.name in {"feature_mean", "feature_std", "_dst_source_index"}:
                continue
            if isinstance(current, dict):
                _merge_counts(current, incoming)
            elif isinstance(current, set):
                current.update(incoming)
            elif isinstance(current, int) and not isinstance(current, bool):
                setattr(base, item.name, current + int(incoming))
    if isinstance(base, BaselineProfile):
        base.num_ports = len(base.port_counts)
        base._dst_source_index = None
    return base


# ---------------------------------------------------------------------------
# Loading and roles
# ---------------------------------------------------------------------------


@dataclass
class RunEntry:
    run: GroundTruthRun
    run_dir: Path
    source: str
    dataset: str
    family: str
    tool: str
    flags: tuple[str, ...]
    hard_negative: bool
    role: str
    environment_inferred: bool = False


@dataclass
class RunFeatures:
    entry: RunEntry
    x: np.ndarray
    labels: np.ndarray
    guard: np.ndarray
    total_windows: int
    sampled: bool
    baseline_note: str = "source_benign_leave_one_run_out"

    @property
    def sample_fraction(self) -> float:
        if self.total_windows <= 0:
            return 1.0
        return self.x.shape[0] / self.total_windows

    @property
    def run_id(self) -> str:
        return self.entry.run.run_id

    @property
    def source(self) -> str:
        return self.entry.source

    @property
    def family(self) -> str:
        return self.entry.family

    @property
    def cv_group(self) -> str:
        return self.entry.run.cv_group or self.run_id

    @property
    def dataset(self) -> str:
        return self.entry.dataset

    @property
    def tool(self) -> str:
        return self.entry.tool

    @property
    def kind(self) -> str:
        return self.entry.run.kind


def _collect_run_dirs(roots: Sequence[Path]) -> list[Path]:
    paths: list[Path] = []
    seen: set[Path] = set()
    for root in roots:
        root = Path(root)
        if (root / "run.json").is_file():
            candidates = [root]
        else:
            candidates = discover_run_dirs(root)
        for path in candidates:
            resolved = path.resolve()
            if resolved not in seen:
                seen.add(resolved)
                paths.append(path)
    if not paths:
        raise ValueError("audit: no run.json found under --runs")
    run_ids: dict[str, Path] = {}
    for path in paths:
        run_id = GroundTruthRun.model_validate_json(
            (path / "run.json").read_text(encoding="utf-8")
        ).run_id
        if run_id in run_ids:
            raise ValueError(
                f"duplicate run_id {run_id!r} under {run_ids[run_id]} and {path}"
            )
        run_ids[run_id] = path
    return sorted(paths, key=lambda path: str(path))


def _qc_flag_map(roots: Sequence[Path], run_dirs: Sequence[Path]) -> dict[str, tuple[str, ...]]:
    """Map prepared run directories to QC flags.

    Task 1 writes one ``data/runs-v3/qc.json`` above the per-detector
    directories, so the nearest ``qc.json`` in the root or its parents is the
    authority; its flags already include cross-run checks such as
    ``duplicate_capture`` and ``attack_peer_contact``.
    """

    flags: dict[str, tuple[str, ...]] = {}
    seen_reports: set[Path] = set()
    for root in roots:
        root = Path(root)
        if (root / "run.json").is_file():
            continue
        qc_root = None
        candidate = root if root.is_dir() else root.parent
        for parent in (candidate, *candidate.parents):
            if (parent / "qc.json").is_file():
                qc_root = parent
                break
        if qc_root is None or qc_root in seen_reports:
            continue
        seen_reports.add(qc_root)
        qc_path = qc_root / "qc.json"
        try:
            report = json.loads(qc_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            continue
        for item in report.get("runs", {}).values():
            resolved = (qc_root / str(item.get("run_dir", ""))).resolve()
            value = tuple(str(flag) for flag in item.get("flags", []))
            flags[str(resolved)] = value
            run_id = str(item.get("run_id", ""))
            if run_id:
                flags.setdefault(f"id:{run_id}", value)
    for run_dir in run_dirs:
        key = str(run_dir.resolve())
        if key in flags:
            continue
        run = GroundTruthRun.model_validate_json(
            (run_dir / "run.json").read_text(encoding="utf-8")
        )
        by_id = flags.get(f"id:{run.run_id}")
        if by_id is not None:
            flags[key] = by_id
            continue
        flags[key] = tuple(qc_run(run_dir)["flags"])
    return flags


def _load_entries(roots: Sequence[Path]) -> list[RunEntry]:
    run_dirs = _collect_run_dirs(roots)
    flags = _qc_flag_map(roots, run_dirs)
    entries: list[RunEntry] = []
    for run_dir in run_dirs:
        run = GroundTruthRun.model_validate_json(
            (run_dir / "run.json").read_text(encoding="utf-8")
        )
        environment_inferred = run.environment is None
        source = run.environment or run.source or run.variant
        dataset = run.source or run.variant
        family = run.variant
        haystack = f"{run.run_id} {run.variant} {source}".lower()
        hard_negative = any(
            pattern in haystack for pattern in HARD_NEGATIVE_PATTERNS
        )
        entries.append(
            RunEntry(
                run=run,
                run_dir=run_dir,
                source=source,
                dataset=dataset,
                family=family,
                tool=run.tool,
                flags=flags.get(str(run_dir.resolve()), ()),
                hard_negative=hard_negative,
                role="",
                environment_inferred=environment_inferred,
            )
        )
    return entries


def _assign_roles(
    entries: Sequence[RunEntry], detector: str
) -> dict[str, dict]:
    by_source: dict[str, list[RunEntry]] = defaultdict(list)
    for entry in entries:
        by_source[entry.source].append(entry)
    sources: dict[str, dict] = {}
    for source, source_entries in sorted(by_source.items()):
        benign = [entry for entry in source_entries if entry.run.kind == "benign"]
        attack = [entry for entry in source_entries if entry.run.kind == "attack"]
        eligible_attack = [
            entry
            for entry in attack
            if not entry.run.expected_detection
            or detector in entry.run.expected_detection
        ]
        qc_failed_benign = any(entry.flags for entry in benign)
        qc_failed_attack = any(entry.flags for entry in attack)
        hard_negative = [entry for entry in benign if entry.hard_negative]
        eligible_benign = [
            entry
            for entry in benign
            if not entry.flags and not entry.hard_negative
        ]
        exclusions: list[str] = []
        if not benign:
            exclusions.append("attack_only")
        if qc_failed_benign:
            exclusions.append("qc_failed_benign")
        if benign and not eligible_benign:
            exclusions.append("no_benign_run")
        if benign and all(entry.hard_negative for entry in benign):
            exclusions.append("hard_negative_only")
        benign_role = bool(eligible_benign) and not qc_failed_benign
        sources[source] = {
            "datasets": sorted({entry.dataset for entry in source_entries}),
            "runs": len(source_entries),
            "benign_runs": len(benign),
            "attack_runs": len(attack),
            "eligible_attack_runs": len(eligible_attack),
            "hard_negative_runs": len(hard_negative),
            "attack_only": not benign,
            "qc_failed_benign": qc_failed_benign,
            "qc_failed_attack": qc_failed_attack,
            "benign_role": benign_role,
            "single_class": not benign or not eligible_attack,
            "environment_inferred": any(
                entry.environment_inferred for entry in source_entries
            ),
            "exclusions": exclusions,
        }
        for entry in source_entries:
            if entry.run.kind == "attack":
                expected = entry.run.expected_detection
                entry.role = (
                    "attack"
                    if not expected or detector in expected
                    else "excluded"
                )
            elif entry.hard_negative:
                entry.role = "hard_negative"
            elif benign_role and not entry.flags:
                entry.role = "benign"
            else:
                entry.role = "excluded"
    return sources


# ---------------------------------------------------------------------------
# Feature building
# ---------------------------------------------------------------------------


def _build_features(
    spec: DetectorSpec,
    entry: RunEntry,
    baseline: object,
    seed: int,
    cap: int | None,
    baseline_note: str = "source_benign_leave_one_run_out",
) -> RunFeatures:
    stats: dict = {}
    snapshots = spec.build(
        entry.run_dir,
        baseline,
        limit=cap,
        seed=seed ^ zlib.crc32(entry.run.run_id.encode("utf-8")),
        stats=stats,
    )
    total = int(stats.get("total_windows", len(snapshots)))
    sampled = total > len(snapshots)
    names = spec.feature_names
    if snapshots:
        x = np.asarray(
            [[snapshot.features[name] for name in names] for snapshot in snapshots],
            dtype=np.float32,
        )
    else:
        x = np.empty((0, len(names)), dtype=np.float32)
    if entry.run.kind == "attack" and entry.run.attacker_ip is None:
        # Without an attacker entity every window of the run is a positive;
        # the caller records the warning so the metric is read with care.
        pass
    labels = np.asarray(
        [
            1
            if entry.run.kind == "attack"
            and (
                entry.run.attacker_ip is None
                or snapshot.entity.src_ip == entry.run.attacker_ip
            )
            else 0
            for snapshot in snapshots
        ],
        dtype=np.int8,
    )
    guard = np.asarray(
        [bool(spec.guard(snapshot.features)) for snapshot in snapshots],
        dtype=bool,
    )
    return RunFeatures(
        entry=entry,
        x=x,
        labels=labels,
        guard=guard,
        total_windows=total,
        sampled=sampled,
        baseline_note=baseline_note,
    )


def _heuristic_raw(
    spec: DetectorSpec, x: np.ndarray, drop_volume: bool = False
) -> np.ndarray:
    if spec.heuristic is None:
        raise ValueError(f"{spec.detector}: no heuristic scorer")
    names = spec.feature_names
    if x.size == 0:
        return np.empty(0, dtype=float)
    volume = set(spec.volume_features) if drop_volume else set()
    raw = np.empty(x.shape[0], dtype=float)
    for index, row in enumerate(x):
        features = {
            name: 0.0 if name in volume else float(row[position])
            for position, name in enumerate(names)
        }
        raw[index] = spec.heuristic(features)
    return raw


def _fit_learned(
    spec: DetectorSpec,
    x_train: np.ndarray,
    y_train: np.ndarray,
    seed: int,
    drop_volume: bool = False,
) -> Callable[[np.ndarray], np.ndarray] | None:
    if spec.learned is None or x_train.size == 0:
        return None
    names = spec.learned_features or spec.feature_names
    dropped = set(spec.volume_features) if drop_volume else set()
    columns = [
        spec.feature_names.index(name)
        for name in names
        if name not in dropped
    ]
    if not columns:
        return None
    x_train = x_train[:, columns]
    if spec.learned == "iforest":
        pipeline = Pipeline(
            steps=[
                ("scaler", RobustScaler()),
                (
                    "iforest",
                    IsolationForest(
                        n_estimators=200,
                        max_samples="auto",
                        random_state=seed,
                        n_jobs=-1,
                    ),
                ),
            ]
        )
        pipeline.fit(x_train)
        return lambda matrix: -pipeline.decision_function(
            matrix[:, columns]
        )
    if len(np.unique(y_train)) < 2:
        return None
    model, _ = fit_lgbm(x_train, y_train, seed)
    return lambda matrix: lgbm_raw_scores(model, matrix[:, columns])


def _p_values(calibrator: BenignCalibrator, raw: np.ndarray) -> np.ndarray:
    if raw.size == 0:
        return np.empty(0, dtype=float)
    count = calibrator.benign.size
    k = count - np.searchsorted(calibrator.benign, raw, side="left")
    return (k + 1.0) / (count + 1.0)


def _scaled_days(runs: Sequence[RunFeatures]) -> float:
    """Observed days scaled by each run's sampled-window fraction.

    The conformal calibrator derives ``W_day = |B| / days``; with sampled
    windows both ``|B|`` and the effective calendar span shrink by the same
    fraction, so the true windows/day rate (and alpha) is preserved.
    """

    seconds = 0.0
    for run in runs:
        declared = (
            run.entry.run.end_ts - run.entry.run.start_ts
        ).total_seconds()
        seconds += declared * run.sample_fraction
    return seconds / 86400.0


def _stack(runs: Sequence[RunFeatures]) -> np.ndarray:
    if not runs:
        return np.empty((0, 0), dtype=np.float32)
    return np.vstack([run.x for run in runs])


def _concat(arrays: Sequence[np.ndarray], width: int) -> np.ndarray:
    if not arrays:
        return np.empty((0, width), dtype=np.float32)
    return np.concatenate(arrays, axis=0)


def _evaluate_arm(
    spec: DetectorSpec,
    scorer: Callable[[np.ndarray], np.ndarray],
    calibration_runs: Sequence[RunFeatures],
    test_benign: Sequence[RunFeatures],
    positive_runs: Sequence[RunFeatures],
    budget: float,
    name: str,
) -> dict:
    x_calibration = _stack(calibration_runs)
    raw_calibration = scorer(x_calibration) if x_calibration.size else np.empty(0)
    benign_x = _stack(test_benign)
    benign_raw = scorer(benign_x) if benign_x.size else np.empty(0)
    benign_guard = (
        np.concatenate([run.guard for run in test_benign])
        if test_benign
        else np.empty(0, dtype=bool)
    )

    positive_x: list[np.ndarray] = []
    positive_guard: list[np.ndarray] = []
    positive_run_ids: list[str] = []
    attack_runs_total = 0
    for run in positive_runs:
        attack_runs_total += 1
        mask = run.labels == 1
        if mask.any():
            positive_x.append(run.x[mask])
            positive_guard.append(run.guard[mask])
            positive_run_ids.extend([run.run_id] * int(mask.sum()))
    positives = _concat(positive_x, x_calibration.shape[1] if x_calibration.ndim == 2 else 0)
    pos_raw = scorer(positives) if positives.size else np.empty(0)
    pos_guard = (
        np.concatenate(positive_guard) if positive_guard else np.empty(0, dtype=bool)
    )

    result: dict[str, Any] = {
        "name": name,
        "calibration_windows": int(raw_calibration.size),
        "benign_windows": int(benign_raw.size),
        "positive_windows": int(pos_raw.size),
        "attack_runs": attack_runs_total,
        "status": "ok",
        "pr_auc": None,
        "recall": None,
        "fpr": None,
        "fp_per_day": None,
        "run_recall": None,
        "detected_runs": 0,
        "alpha": None,
        "threshold": None,
    }
    if pos_raw.size and benign_raw.size:
        labels = np.concatenate(
            [np.ones(pos_raw.size, dtype=int), np.zeros(benign_raw.size, dtype=int)]
        )
        result["pr_auc"] = float(
            average_precision_score(labels, np.concatenate([pos_raw, benign_raw]))
        )
    try:
        calibrator = BenignCalibrator.fit(
            raw_calibration,
            _scaled_days(calibration_runs),
            name,
        )
        threshold = calibrator.threshold(budget)
    except (ValueError, InsufficientBenignWindows) as exc:
        result["status"] = "insufficient_calibration"
        result["reason"] = str(exc)
        result["pr_auc"] = result["pr_auc"]
        return result

    alpha = 1.0 - threshold
    result["alpha"] = float(alpha)
    result["threshold"] = float(threshold)
    benign_alerts = int(
        np.sum((_p_values(calibrator, benign_raw) <= alpha) & benign_guard)
    ) if benign_raw.size else 0
    benign_count = int(benign_raw.size)
    result["fpr"] = benign_alerts / benign_count if benign_count else None
    days = _scaled_days(test_benign)
    result["fp_per_day"] = float(benign_alerts / days) if days > 0 else None

    if pos_raw.size:
        pos_alerts = (
            _p_values(calibrator, pos_raw) <= alpha
        ) & pos_guard
        result["recall"] = float(np.mean(pos_alerts)) if pos_alerts.size else 0.0
        detected: set[str] = set()
        for run_id, alert in zip(positive_run_ids, pos_alerts):
            if alert:
                detected.add(run_id)
        result["detected_runs"] = len(detected)
        result["run_recall"] = (
            len(detected) / attack_runs_total if attack_runs_total else None
        )
    else:
        result["recall"] = 0.0 if attack_runs_total else None
        result["run_recall"] = 0.0 if attack_runs_total else None
    return result


# ---------------------------------------------------------------------------
# Folds
# ---------------------------------------------------------------------------


def _make_folds(
    runs: Sequence[RunFeatures],
    n_splits: int,
    seed: int,
    stratify: bool,
    group_key: str = "cv_group",
) -> tuple[list[list[RunFeatures]], str]:
    if len(runs) < 2:
        return [], "need >= 2 benign runs for folds"
    if group_key == "run":
        groups = np.asarray([run.run_id for run in runs])
    else:
        groups = np.asarray([run.cv_group for run in runs])
    group_count = len(set(groups.tolist()))
    if group_count < 2:
        return [], f"need >= 2 CV groups, got {group_count}"
    n = max(2, min(n_splits, len(runs), group_count))
    features = np.zeros((len(runs), 1))
    labels = np.asarray([run.source for run in runs])
    if stratify and len(set(labels)) >= 2 and min(Counter(labels).values()) >= n:
        splitter = StratifiedGroupKFold(
            n_splits=n, shuffle=True, random_state=seed
        )
        try:
            splits = list(splitter.split(features, labels, groups))
        except ValueError:
            splits = None
    else:
        splits = None
    method = "stratified_group_kfold"
    if splits is None:
        n = min(n, len(runs), group_count)
        splitter = GroupKFold(n_splits=n)
        splits = list(splitter.split(features, labels, groups))
        method = "group_kfold"
    folds: list[list[RunFeatures]] = []
    for _, test_index in splits:
        folds.append([runs[int(index)] for index in test_index])
    return folds, method


def _probe_sets(spec: DetectorSpec) -> dict[str, tuple[tuple[str, ...], bool]]:
    names = list(spec.feature_names)
    behavioral = list(
        spec.behavioral_features
        or [name for name in names if name not in set(spec.env_features)]
    )
    no_volume = [name for name in names if name not in set(spec.volume_features)]
    sets = {
        "raw": (tuple(names), False),
        "env_normalized": (tuple(names), True),
        "behavioral": (tuple(behavioral), False),
        "behavioral_env": (tuple(behavioral), True),
        "no_volume": (tuple(no_volume), True),
    }
    if (
        spec.learned_features is not None
        and tuple(spec.learned_features) != tuple(names)
    ):
        sets["learned"] = (tuple(spec.learned_features), False)
    return sets


def _fit_normalizer(
    spec: DetectorSpec,
    runs: Sequence[RunFeatures],
    names: Sequence[str],
    seed: int,
) -> SourceNormalizer:
    # Fit on the same subset columns that _normalize_runs transforms; using
    # the first len(names) columns corrupts every non-prefix subset.
    indices = _column_indices(spec, names)
    tables: dict[str, dict[str, np.ndarray]] = {}
    by_source: dict[str, list[np.ndarray]] = defaultdict(list)
    for run in runs:
        by_source[run.source].append(run.x)
    for source, matrices in by_source.items():
        matrix = np.vstack(matrices)[:, indices]
        tables[source] = {
            name: np.sort(matrix[:, position].astype(float))
            for position, name in enumerate(names)
        }
    return SourceNormalizer(feature_names=tuple(names), tables=tables, seed=seed)


def _column_indices(spec: DetectorSpec, names: Sequence[str]) -> list[int]:
    order = {name: index for index, name in enumerate(spec.feature_names)}
    return [order[name] for name in names]


def _normalize_runs(
    normalizer: SourceNormalizer,
    runs: Sequence[RunFeatures],
    names: Sequence[str],
    spec: DetectorSpec,
    seed: int,
    warnings: list[str],
    label: str,
) -> np.ndarray:
    indices = _column_indices(spec, names)
    arrays: list[np.ndarray] = []
    missing: set[str] = set()
    for run in runs:
        matrix = run.x[:, indices]
        try:
            arrays.append(normalizer.transform_matrix(run.source, matrix))
        except KeyError:
            missing.add(run.source)
            arrays.append(matrix.astype(float))
    if missing:
        warnings.append(
            f"probe set {label}: environment(s) {', '.join(sorted(missing))} "
            "had no benign train-fold table; their windows kept raw values"
        )
    if not arrays:
        return np.empty((0, len(names)), dtype=float)
    return np.vstack(arrays)


def _mean_abs_shap(model, matrix: np.ndarray, names: Sequence[str]) -> list[dict]:
    contributions = np.asarray(model.predict(matrix, pred_contrib=True), dtype=float)
    classes = len(getattr(model, "classes_", []))
    if contributions.ndim == 2:
        width = len(names) + 1
        if classes > 2 and contributions.shape[1] == width * classes:
            # LightGBM flattens multiclass contributions as
            # (n_samples, (n_features + 1) * n_classes).
            contributions = contributions.reshape(
                contributions.shape[0], width, classes
            )[:, :-1, :]
            mean = np.abs(contributions).mean(axis=(0, 2))
        else:
            if contributions.shape[1] == width:
                contributions = contributions[:, :-1]
            mean = np.abs(contributions).mean(axis=0)
    elif contributions.ndim == 3:
        width = len(names) + 1
        if contributions.shape[1] == width:
            contributions = contributions[:, :-1, :]
        elif contributions.shape[2] == width:
            contributions = contributions[:, :, :-1]
        mean = np.abs(contributions).mean(axis=(0, 2))
    else:
        return []
    ordered = np.argsort(mean)[::-1][:5]
    return [
        {
            "feature": str(names[int(index)]),
            "mean_abs_shap": float(mean[int(index)]),
        }
        for index in ordered
    ]


def _macro_ovr_auc(encoded: np.ndarray, scores: np.ndarray) -> float:
    """Macro one-vs-rest AUC over the environments present in the fold.

    ``scores`` has one column per known environment, but a grouped fold need
    not contain every environment; sklearn's multiclass ``roc_auc_score``
    rejects that shape mismatch. Averaging binary AUCs over the present
    classes keeps the source-recovery gate defined.
    """

    encoded = np.asarray(encoded, dtype=int)
    classes = sorted(set(int(value) for value in encoded))
    if len(classes) < 2:
        return float("nan")
    aucs: list[float] = []
    for environment in classes:
        binary = (encoded == environment).astype(int)
        if binary.min() == binary.max():
            return float("nan")
        aucs.append(float(roc_auc_score(binary, scores[:, environment])))
    return float(np.mean(aucs))


def _environment_probe(
    spec: DetectorSpec,
    benign_runs: Sequence[RunFeatures],
    folds_requested: int,
    seed: int,
    warnings: list[str],
) -> dict:
    # Environments whose benign runs never pass the detector's window floor
    # carry no rows, so they cannot be a class in the probe (and would leave
    # every training fold "missing" that environment).
    runs = [run for run in benign_runs if run.x.shape[0] > 0]
    counts = Counter(run.source for run in runs)
    eligible = sorted(source for source, count in counts.items() if count >= 2)
    if len(eligible) < 2:
        return {
            "available": False,
            "reason": (
                "need >= 2 benign environments with >= 2 runs each that produce "
                "windows; got "
                + ", ".join(f"{source}:{count}" for source, count in sorted(counts.items()))
            ),
            "gate_auc_max": PROBE_AUC_GATE,
        }
    runs = [run for run in runs if run.source in eligible]
    # Every environment must appear in each training fold. A grouped split can
    # isolate both runs of a 2-run environment in one test fold, leaving the
    # other training folds without that class; the fold count therefore cannot
    # exceed the smallest eligible environment's run count.
    probe_folds = min(
        folds_requested, min(Counter(run.source for run in runs).values())
    )
    if probe_folds < folds_requested:
        warnings.append(
            f"probe: folds reduced from {folds_requested} to {probe_folds} so "
            "every environment appears in each training fold (smallest "
            f"eligible environment has {probe_folds} runs)"
        )
    folds, method = _make_folds(
        runs, probe_folds, seed, stratify=True, group_key="run"
    )
    if len(folds) < 2:
        return {
            "available": False,
            "reason": "grouped folds could not be built",
            "gate_auc_max": PROBE_AUC_GATE,
        }

    sets = _probe_sets(spec)
    environments = sorted({run.source for run in runs})
    environment_index = {
        name: index for index, name in enumerate(environments)
    }
    results: dict[str, dict] = {}
    for set_name, (names, normalize) in sets.items():
        indices = _column_indices(spec, names)
        y_all: list[int] = []
        proba_all: list[np.ndarray] = []
        fold_aucs: list[float] = []
        shap_rows: list[list[dict]] = []
        fold_errors: list[str] = []
        for fold_number, test_fold in enumerate(folds):
            test_runs = list(test_fold)
            train_runs = [
                run
                for fold in folds
                if fold is not test_fold
                for run in fold
            ]
            if normalize:
                normalizer = _fit_normalizer(spec, train_runs, names, seed)
                x_train = _normalize_runs(
                    normalizer, train_runs, names, spec, seed, warnings, set_name
                )
                x_test = _normalize_runs(
                    normalizer, test_runs, names, spec, seed, warnings, set_name
                )
            else:
                x_train = np.vstack([run.x[:, indices] for run in train_runs])
                x_test = np.vstack([run.x[:, indices] for run in test_runs])
            y_train = np.asarray(
                [run.source for run in train_runs for _ in range(run.x.shape[0])]
            )
            y_test = np.asarray(
                [run.source for run in test_runs for _ in range(run.x.shape[0])]
            )
            if (
                set(y_train) != set(environments)
                or len(set(y_test) | set(y_train)) < 2
                or x_train.size == 0
                or x_test.size == 0
            ):
                fold_errors.append(
                    f"fold {fold_number}: train fold is missing an environment"
                )
                continue
            model, _ = fit_lgbm(x_train, y_train, seed)
            proba = model.predict_proba(x_test)
            aligned = np.zeros((x_test.shape[0], len(environments)))
            for column, name in enumerate(model.classes_):
                if str(name) in environment_index:
                    aligned[:, environment_index[str(name)]] = proba[:, column]
            encoded = np.asarray(
                [environment_index[str(name)] for name in y_test], dtype=int
            )
            try:
                fold_auc = _macro_ovr_auc(encoded, aligned)
            except ValueError:
                fold_auc = float("nan")
            fold_aucs.append(fold_auc)
            proba_all.append(aligned)
            y_all.extend(int(value) for value in encoded)
            shap_items = _mean_abs_shap(model, x_test, names)
            if shap_items:
                shap_rows.append(shap_items)
        finite = [value for value in fold_aucs if math.isfinite(value)]
        if not finite or not proba_all:
            results[set_name] = {
                "features": len(names),
                "roc_auc": None,
                "pass": None,
                "reason": "; ".join(fold_errors) or "no folds",
            }
            continue
        stacked = np.vstack(proba_all)
        try:
            pooled = _macro_ovr_auc(np.asarray(y_all), stacked)
        except ValueError:
            pooled = float("nan")
        if not math.isfinite(pooled):
            pooled = float(np.mean(finite))
        top_shap: list[dict] = []
        if shap_rows:
            accumulated: dict[str, list[float]] = defaultdict(list)
            for row in shap_rows:
                for item in row:
                    accumulated[item["feature"]].append(item["mean_abs_shap"])
            ranked = sorted(
                (
                    (feature, float(np.mean(values)))
                    for feature, values in accumulated.items()
                ),
                key=lambda item: item[1],
                reverse=True,
            )[:5]
            top_shap = [
                {"feature": feature, "mean_abs_shap": value}
                for feature, value in ranked
            ]
        results[set_name] = {
            "features": len(names),
            "n_windows": len(y_all),
            "n_environments": len(set(y_all)),
            "roc_auc": pooled,
            "fold_mean": float(np.mean(finite)),
            "fold_sd": float(np.std(finite)),
            "fold_aucs": [float(value) for value in fold_aucs],
            "pass": bool(pooled <= PROBE_AUC_GATE),
            "top_shap": top_shap,
            "fold_errors": fold_errors,
        }
    raw_pass = results.get("raw", {}).get("pass")
    return {
        "available": True,
        "gate_auc_max": PROBE_AUC_GATE,
        "folds": len(folds),
        "fold_method": method,
        "environments": eligible,
        "sets": results,
        "verdict": "pass" if raw_pass else "fail" if raw_pass is not None else "unknown",
    }


# ---------------------------------------------------------------------------
# Held-out arms
# ---------------------------------------------------------------------------


def _hash_choice(value: str, modulo: int) -> int:
    return zlib.crc32(value.encode("utf-8")) % modulo


def _runs_overlap(left: RunFeatures, right: RunFeatures) -> bool:
    a, b = left.entry.run, right.entry.run
    return a.start_ts < b.end_ts and b.start_ts < a.end_ts


def _nested_training_attacks(
    test_attack: Sequence[RunFeatures],
    train_attack: Sequence[RunFeatures],
) -> list[RunFeatures]:
    """Drop training runs nested in a held-out test capture.

    Serial captures such as IoT-23's ``mirai-c_c`` include the later
    ``mirai-c_c-filedownload`` (and ``okiru-attack`` sits inside ``okiru``).
    Training on them leaks the test attack's cv_group/peers into the model.
    """

    groups = {run.cv_group for run in test_attack}
    kept: list[RunFeatures] = []
    for run in train_attack:
        if run.cv_group in groups:
            continue
        nested = any(
            run.entry.run.attacker_ip is not None
            and run.entry.run.attacker_ip == test.entry.run.attacker_ip
            and _runs_overlap(run, test)
            for test in test_attack
        )
        if nested:
            continue
        kept.append(run)
    return kept


def _held_out_arm(
    spec: DetectorSpec,
    held_value: str,
    attribute: str,
    attack_runs: Sequence[RunFeatures],
    benign_folds: Sequence[Sequence[RunFeatures]],
    budget: float,
    seed: int,
    learned_enabled: bool,
    warnings: list[str],
) -> dict | None:
    if len(benign_folds) < 2:
        return None
    test_attack = [
        run for run in attack_runs if getattr(run, attribute) == held_value
    ]
    candidate_attack = [
        run for run in attack_runs if getattr(run, attribute) != held_value
    ]
    train_attack = _nested_training_attacks(test_attack, candidate_attack)
    if not test_attack:
        return None
    threshold_fold = _hash_choice(held_value, len(benign_folds))
    test_fold = (threshold_fold + 1) % len(benign_folds)
    train_folds = [
        index
        for index in range(len(benign_folds))
        if index not in (threshold_fold, test_fold)
    ]
    calibration = list(benign_folds[threshold_fold])
    test_benign = list(benign_folds[test_fold])
    result: dict[str, Any] = {
        "held_out": held_value,
        "runs": len(test_attack),
        "threshold_fold": threshold_fold,
        "test_fold": test_fold,
        "train_folds": train_folds,
        "excluded_nested_runs": sorted(
            run.run_id
            for run in candidate_attack
            if run.run_id not in {kept.run_id for kept in train_attack}
        ),
    }
    if spec.heuristic is not None:
        result["heuristic"] = _evaluate_arm(
            spec,
            lambda x: _heuristic_raw(spec, x),
            calibration,
            test_benign,
            test_attack,
            budget,
            f"{spec.detector}-heuristic-{held_value}",
        )
        if spec.volume_features:
            result["heuristic_no_volume"] = _evaluate_arm(
                spec,
                lambda x: _heuristic_raw(spec, x, drop_volume=True),
                calibration,
                test_benign,
                test_attack,
                budget,
                f"{spec.detector}-heuristic-novol-{held_value}",
            )
    if spec.learned is not None and learned_enabled:
        train_benign = [
            run for index in train_folds for run in benign_folds[index]
        ]
        if len(train_folds) == 0:
            warnings.append(
                f"{attribute}={held_value}: no benign train fold; learned arm skipped"
            )
        else:
            x_train = _stack(train_benign + list(train_attack))
            y_train = np.concatenate(
                [
                    np.zeros(
                        sum(run.x.shape[0] for run in train_benign), dtype=int
                    ),
                    *[run.labels for run in train_attack],
                ]
            )
            if spec.learned == "iforest":
                scorer = _fit_learned(spec, _stack(train_benign), None, seed)
            else:
                scorer = _fit_learned(spec, x_train, y_train, seed)
            if scorer is None:
                result["learned"] = {
                    "status": "unavailable",
                    "reason": "training data has fewer than two classes",
                }
            else:
                result["learned"] = _evaluate_arm(
                    spec,
                    scorer,
                    calibration,
                    test_benign,
                    test_attack,
                    budget,
                    f"{spec.detector}-learned-{held_value}",
                )
                if spec.volume_features:
                    if spec.learned == "iforest":
                        base_scorer = _fit_learned(
                            spec,
                            _stack(train_benign),
                            None,
                            seed,
                            drop_volume=True,
                        )
                    else:
                        base_scorer = _fit_learned(
                            spec, x_train, y_train, seed, drop_volume=True
                        )
                    if base_scorer is not None:
                        result["learned_no_volume"] = _evaluate_arm(
                            spec,
                            base_scorer,
                            calibration,
                            test_benign,
                            test_attack,
                            budget,
                            f"{spec.detector}-learned-novol-{held_value}",
                        )
    return result


def _mean_present(values: Sequence[Any]) -> float | None:
    present = [float(value) for value in values if value is not None]
    return float(np.mean(present)) if present else None


def _aggregate_arms(
    arms: Sequence[dict], key: str, required: Sequence[str] = ()
) -> dict | None:
    values = [
        arm[key]
        for arm in arms
        if all(
            isinstance(arm.get(name), dict)
            and arm[name].get("status") == "ok"
            and arm[name].get("recall") is not None
            for name in (key, *required)
        )
    ]
    if not values:
        return None
    return {
        "arms": len(values),
        "mean_recall": float(np.mean([value["recall"] for value in values])),
        "mean_pr_auc": _mean_present([value.get("pr_auc") for value in values]),
        "mean_fpr": _mean_present([value.get("fpr") for value in values]),
        "mean_run_recall": _mean_present(
            [value.get("run_recall") for value in values]
        ),
    }


# ---------------------------------------------------------------------------
# Leave-one-source-out
# ---------------------------------------------------------------------------


def _split_halves(runs: Sequence[RunFeatures]) -> tuple[list[RunFeatures], list[RunFeatures]]:
    ordered = sorted(runs, key=lambda run: run.run_id)
    return ordered[::2], ordered[1::2]


def _loso(
    spec: DetectorSpec,
    sources: Mapping[str, dict],
    benign_runs: Sequence[RunFeatures],
    attack_runs: Sequence[RunFeatures],
    contributions: Mapping[str, object],
    seed: int,
    cap: int | None,
    budget: float,
    warnings: list[str],
) -> dict:
    by_source_benign: dict[str, list[RunFeatures]] = defaultdict(list)
    by_source_attack: dict[str, list[RunFeatures]] = defaultdict(list)
    for run in benign_runs:
        by_source_benign[run.source].append(run)
    for run in attack_runs:
        by_source_attack[run.source].append(run)

    directions: list[dict] = []
    eligible_sources = [
        source
        for source in sorted(by_source_benign)
        if sources.get(source, {}).get("benign_role")
        and len(by_source_benign[source]) >= 2
    ]
    if len(eligible_sources) < 2:
        return {
            "available": False,
            "reason": (
                "need >= 2 benign sources with >= 2 runs each to leave one out"
            ),
            "directions": [],
            "excluded_sources": sorted(
                source
                for source, info in sources.items()
                if info.get("attack_only") or not info.get("benign_role")
            ),
        }
    for source in eligible_sources:
        target_benign = by_source_benign[source]
        other_benign = [
            run for run in benign_runs if run.source != source
        ]
        other_attack = [
            run for run in attack_runs if run.source != source
        ]
        halves = _split_halves(target_benign)
        rotations: list[dict] = []
        for calibration_half, test_half in ((0, 1), (1, 0)):
            calibration_base = list(halves[calibration_half])
            test_base = list(halves[test_half])
            if not calibration_base or not test_base:
                continue
            half_contributions = [
                (run.run_id, contributions[run.run_id])
                for run in calibration_base
                if run.run_id in contributions
            ]
            half_baseline = combine_baselines(
                [contribution for _, contribution in half_contributions],
                spec.empty_baseline,
            )
            pooled_other = [
                contributions[run.run_id]
                for run in benign_runs
                if run.source != source and run.run_id in contributions
            ]
            if len(calibration_base) == 1 and not pooled_other:
                rotations.append(
                    {
                        "calibration_half": calibration_half,
                        "test_half": test_half,
                        "status": "insufficient_calibration_baseline",
                        "reason": (
                            "single-run calibration half has no benign "
                            "history and no other environment to pool"
                        ),
                    }
                )
                if "other_environments_pooled" not in warnings:
                    warnings.append("other_environments_pooled")
                continue
            pooled_eval = len(calibration_base) == 1 and bool(pooled_other)
            eval_baseline = (
                combine_baselines(pooled_other, spec.empty_baseline)
                if pooled_eval
                else half_baseline
            )
            eval_note = (
                "other_environments_pooled"
                if pooled_eval
                else "target_calibration_half"
            )
            rebuilt: dict[str, RunFeatures] = {}

            def _rebuild(
                run: RunFeatures,
                baseline,
                note: str,
                _rebuilt: dict[str, RunFeatures] = rebuilt,
            ) -> RunFeatures:
                cached = _rebuilt.get(run.run_id)
                if cached is None or cached.baseline_note != note:
                    cached = _build_features(
                        spec, run.entry, baseline, seed, cap, note
                    )
                    _rebuilt[run.run_id] = cached
                return cached

            for run in list(test_base) + list(
                by_source_attack.get(source, [])
            ):
                _rebuild(run, eval_baseline, eval_note)
            # Each calibration run is scored with a baseline that excludes its
            # own contribution: fitting the target table on itself would leak
            # that run's rarity into its own p-value.
            calibration = []
            calibration_note = "target_calibration_half_leave_one_run_out"
            for run in calibration_base:
                others = [
                    contribution
                    for run_id, contribution in half_contributions
                    if run_id != run.run_id
                ]
                note = calibration_note
                if not others and pooled_other:
                    # A single-run calibration half has no history of its
                    # own; pooling other environments avoids constant rarity.
                    others = pooled_other
                    note = "other_environments_pooled"
                baseline = combine_baselines(others, spec.empty_baseline)
                calibration.append(
                    _build_features(
                        spec, run.entry, baseline, seed, cap, note
                    )
                )
            rebuilt.update({run.run_id: run for run in calibration})
            test_benign = [rebuilt[run.run_id] for run in test_base]
            target_attack = [
                rebuilt[run.run_id]
                for run in by_source_attack.get(source, [])
            ]
            rotation: dict[str, Any] = {
                "calibration_half": calibration_half,
                "test_half": test_half,
                "calibration_windows": sum(
                    run.x.shape[0] for run in calibration
                ),
                "test_windows": sum(run.x.shape[0] for run in test_benign),
                "attack_runs": len(target_attack),
                "calibration_baseline": (
                    calibration[0].baseline_note if calibration else None
                ),
                "test_baseline": (
                    test_benign[0].baseline_note if test_benign else None
                ),
            }
            if spec.heuristic is not None:
                rotation["heuristic"] = _evaluate_arm(
                    spec,
                    lambda x: _heuristic_raw(spec, x),
                    calibration,
                    test_benign,
                    target_attack,
                    budget,
                    f"{spec.detector}-loso-heuristic-{source}",
                )
            if spec.learned is not None:
                x_train = _stack(list(other_benign) + list(other_attack))
                y_train = np.concatenate(
                    [
                        np.zeros(
                            sum(run.x.shape[0] for run in other_benign),
                            dtype=int,
                        ),
                        *[run.labels for run in other_attack],
                    ]
                ) if (other_benign or other_attack) else np.empty(0, dtype=int)
                scorer = (
                    _fit_learned(spec, _stack(list(other_benign)), None, seed)
                    if spec.learned == "iforest"
                    else _fit_learned(spec, x_train, y_train, seed)
                )
                if scorer is None:
                    rotation["learned"] = {
                        "status": "unavailable",
                        "reason": "no training runs outside the target source",
                    }
                else:
                    rotation["learned"] = _evaluate_arm(
                        spec,
                        scorer,
                        calibration,
                        test_benign,
                        target_attack,
                        budget,
                        f"{spec.detector}-loso-learned-{source}",
                    )
            rotations.append(rotation)
        directions.append(
            {
                "source": source,
                "benign_runs": len(target_benign),
                "attack_runs": len(by_source_attack.get(source, [])),
                "rotations": rotations,
                "mean": {
                    "heuristic": _aggregate_arms(rotations, "heuristic"),
                    "learned": _aggregate_arms(rotations, "learned"),
                },
            }
        )
    return {
        "available": bool(directions),
        "directions": directions,
        "excluded_sources": sorted(
            source
            for source, info in sources.items()
            if info.get("attack_only") or not info.get("benign_role")
        ),
    }


# ---------------------------------------------------------------------------
# Audit driver
# ---------------------------------------------------------------------------


def _decision(
    spec: DetectorSpec,
    probe: Mapping,
    lofo: Mapping,
    loso: Mapping,
    no_volume: Mapping,
) -> dict:
    raw_pass = None
    if probe.get("available"):
        sets = probe.get("sets", {})
        raw_pass = sets.get("learned", sets.get("raw", {})).get("pass")
    lofo_heuristic = _aggregate_arms(
        list((lofo.get("families") or {}).values()),
        "heuristic",
        ("learned",),
    )
    lofo_learned = _aggregate_arms(
        list((lofo.get("families") or {}).values()),
        "learned",
        ("heuristic",),
    )
    loso_heuristic = _aggregate_arms(
        [rotation for direction in loso.get("directions", []) for rotation in direction["rotations"]],
        "heuristic",
    )
    loso_learned = _aggregate_arms(
        [rotation for direction in loso.get("directions", []) for rotation in direction["rotations"]],
        "learned",
    )

    def _beats(learned: Mapping | None, heuristic: Mapping | None) -> bool | None:
        if not learned or not heuristic:
            return None
        if (
            learned.get("mean_pr_auc") is None
            or heuristic.get("mean_pr_auc") is None
        ):
            return None
        return bool(
            learned["mean_pr_auc"] >= heuristic["mean_pr_auc"]
            and learned["mean_recall"] >= heuristic["mean_recall"] - 1e-9
            and learned["mean_fpr"] <= max(heuristic["mean_fpr"], 0.01)
        )

    lofo_wins = _beats(lofo_learned, lofo_heuristic)
    loso_wins = _beats(loso_learned, loso_heuristic)
    if spec.learned is None:
        recommendation = "heuristic" if spec.heuristic is not None else "insufficient-evidence"
        reason = "detector has no learned scorer in the audit registry"
    elif spec.heuristic is None:
        recommendation = "insufficient-evidence"
        reason = "detector has no heuristic baseline to compare against"
    elif no_volume.get("verdict") == "volume_dependent":
        recommendation = "heuristic"
        reason = (
            "learned advantage disappears without volume features "
            "(review focus 2)"
        )
    elif raw_pass is True and lofo_wins and loso_wins:
        recommendation = "learned"
        reason = "probe, leave-one-family-out and leave-one-source-out all pass"
    else:
        recommendation = "heuristic"
        failures = []
        if raw_pass is not True:
            failures.append("environment probe not passed on the scorer feature set")
        if lofo_wins is not True:
            failures.append("learned does not beat heuristic across families")
        if loso_wins is not True:
            failures.append("learned does not beat heuristic across sources")
        reason = "; ".join(failures) or "held-out comparisons unavailable"
    return {
        "recommendation": recommendation,
        "reason": reason,
        "environment_probe_pass": raw_pass,
        "lofo_learned_beats_heuristic": lofo_wins,
        "loso_learned_beats_heuristic": loso_wins,
        "lofo_heuristic": lofo_heuristic,
        "lofo_learned": lofo_learned,
        "loso_heuristic": loso_heuristic,
        "loso_learned": loso_learned,
        "no_volume_verdict": no_volume.get("verdict"),
    }


def run_audit(
    detector: str,
    runs: Sequence[Path],
    out_dir: Path,
    *,
    folds: int = DEFAULT_FOLDS,
    seed: int = 42,
    fp_budget_per_day: float | None = None,
    max_windows_per_run: int | None = DEFAULT_MAX_WINDOWS_PER_RUN,
    level: str | None = None,
) -> dict:
    """Run every §6.4 audit experiment for ``detector`` and write the report.

    ``level`` selects D5's window level (``suspicion`` 900 s or ``confirmed``
    3600 s); the two levels are separate detectors at runtime and must be
    audited separately.
    """

    started = time.perf_counter()
    spec = DETECTORS.get(detector)
    if spec is None:
        raise ValueError(
            f"unknown detector {detector!r}; choose one of "
            f"{', '.join(sorted(DETECTORS))}"
        )
    if level is not None:
        if detector != "D5" or level not in BEACON_LEVELS:
            raise ValueError(
                f"level {level!r} is only supported for D5 "
                f"({', '.join(BEACON_LEVELS)})"
            )
        spec = replace(
            spec,
            name=f"{spec.name} [{level}]",
            window_seconds=BEACON_LEVELS[level],
            hop_seconds=BEACON_LEVEL_HOP_SECONDS,
            build=_beacon_builder(level),
        )
    if folds < 2:
        raise ValueError(f"folds must be >= 2, got {folds}")
    if max_windows_per_run is not None and max_windows_per_run < 1:
        raise ValueError(
            f"max_windows_per_run must be >= 1 or None, got {max_windows_per_run}"
        )
    budget = float(
        fp_budget_per_day
        if fp_budget_per_day is not None
        else spec.default_fp_budget_per_day
    )
    if not np.isfinite(budget) or budget <= 0.0:
        raise ValueError(f"fp_budget_per_day must be > 0, got {budget}")

    warnings: list[str] = []
    entries = _load_entries(runs)
    sources = _assign_roles(entries, detector)

    contributions: dict[str, object] = {}
    contributions_by_source: dict[str, list[tuple[str, object]]] = defaultdict(list)
    for entry in entries:
        if entry.role != "benign":
            continue
        contribution = spec.baseline(entry.run_dir)
        contributions[entry.run.run_id] = contribution
        contributions_by_source[entry.source].append(
            (entry.run.run_id, contribution)
        )

    pooled_benign = [
        contribution
        for per_source in contributions_by_source.values()
        for _, contribution in per_source
    ]
    run_features: dict[str, RunFeatures] = {}
    for entry in entries:
        if entry.role not in {"benign", "hard_negative", "attack"}:
            continue
        others = [
            contribution
            for run_id, contribution in contributions_by_source[entry.source]
            if run_id != entry.run.run_id
        ]
        if others:
            baseline = combine_baselines(others, spec.empty_baseline)
            note = "source_benign_leave_one_run_out"
        elif pooled_benign:
            # An attack-only environment has no benign history of its own.
            # Pool the benign history of the other environments instead of
            # leaving rarity features constant (which would be label-as-source)
            # and record the substitution in every run report.
            baseline = combine_baselines(pooled_benign, spec.empty_baseline)
            note = "other_environments_pooled"
        else:
            baseline = spec.empty_baseline()
            note = "empty"
        if entry.run.kind == "attack" and note == "other_environments_pooled":
            warnings.append(
                f"{entry.run.run_id}: attack-only environment; rarity "
                "baseline pooled from other environments"
            )
        run_features[entry.run.run_id] = _build_features(
            spec, entry, baseline, seed, max_windows_per_run, note
        )

    benign_runs = [
        run for run in run_features.values() if run.entry.role == "benign"
    ]
    hard_negative_runs = [
        run for run in run_features.values() if run.entry.role == "hard_negative"
    ]
    attack_runs = [
        run for run in run_features.values() if run.entry.role == "attack"
    ]
    for run in attack_runs:
        if run.x.shape[0] == 0:
            warnings.append(
                f"{run.run_id}: attack run produced no window at the "
                f"{spec.detector} defaults (min_events {spec.min_events})"
            )
        elif not run.labels.any():
            warnings.append(
                f"{run.run_id}: no window entity matches attacker_ip "
                f"{run.entry.run.attacker_ip!r}; window-level recall is 0"
            )

    for source, info in sources.items():
        source_benign = [
            run for run in benign_runs if run.source == source
        ]
        source_attack = [
            run for run in attack_runs if run.source == source
        ]
        info["benign_windows"] = int(
            sum(run.x.shape[0] for run in source_benign)
        )
        info["attack_windows"] = int(
            sum(run.x.shape[0] for run in source_attack)
        )
        if info["benign_role"] and not source_benign:
            warnings.append(
                f"{source}: benign role eligible but no benign window passed "
                "the detector defaults; source removed from benign roles"
            )
            info["benign_role"] = False
            info["exclusions"].append("no_benign_windows")
            for run in benign_runs:
                if run.source == source:
                    run.entry.role = "excluded"
    empty_benign = [
        run
        for run in benign_runs
        if run.entry.role == "benign" and run.x.shape[0] == 0
    ]
    for run in empty_benign:
        run.entry.role = "excluded"
        warnings.append(
            f"{run.run_id}: benign run produced no window at the "
            f"{spec.detector} defaults; excluded from benign roles"
        )
    benign_runs = [
        run
        for run in benign_runs
        if run.entry.role == "benign" and run.x.shape[0] > 0
    ]

    benign_folds, fold_method = _make_folds(benign_runs, folds, seed, stratify=True)
    probe = _environment_probe(spec, benign_runs, folds, seed, warnings)

    families = sorted({run.family for run in attack_runs})
    lofo: dict[str, Any] = {
        "available": bool(benign_folds) and bool(families),
        "fold_method": fold_method,
        "families": {},
    }
    if benign_folds and families:
        for family in families:
            arm = _held_out_arm(
                spec,
                family,
                "family",
                attack_runs,
                benign_folds,
                budget,
                seed,
                learned_enabled=len(benign_folds) >= 3,
                warnings=warnings,
            )
            if arm is not None:
                lofo["families"][family] = arm
    else:
        lofo["reason"] = "need >= 2 benign runs and >= 1 attack run"

    loso = _loso(
        spec,
        sources,
        benign_runs,
        attack_runs,
        contributions,
        seed,
        max_windows_per_run,
        budget,
        warnings,
    )

    tools = sorted({run.tool for run in attack_runs})
    unseen: dict[str, Any] = {
        "available": len(tools) >= 2 and bool(benign_folds),
        "tools": {},
    }
    if unseen["available"]:
        for tool in tools:
            arm = _held_out_arm(
                spec,
                tool,
                "tool",
                attack_runs,
                benign_folds,
                budget,
                seed,
                learned_enabled=len(benign_folds) >= 3,
                warnings=warnings,
            )
            if arm is not None:
                unseen["tools"][tool] = arm
    elif not benign_folds:
        unseen["reason"] = "need >= 2 benign runs for threshold/test folds"
    else:
        unseen["reason"] = "need >= 2 attack tools"

    heuristic_baseline: dict[str, Any] = {"available": False}
    if spec.heuristic is not None and len(benign_runs) >= 2 and attack_runs:
        rotations = []
        halves = _split_halves(benign_runs)
        for calibration_half, test_half in ((0, 1), (1, 0)):
            calibration = list(halves[calibration_half])
            test_benign = list(halves[test_half])
            if not calibration or not test_benign:
                continue
            rotations.append(
                {
                    "calibration_half": calibration_half,
                    "test_half": test_half,
                    **_evaluate_arm(
                        spec,
                        lambda x: _heuristic_raw(spec, x),
                        calibration,
                        test_benign,
                        attack_runs,
                        budget,
                        f"{spec.detector}-heuristic-baseline",
                    ),
                }
            )
        heuristic_baseline = {
            "available": bool(rotations),
            "rotations": rotations,
            "mean": {
                "recall": _mean_present([r.get("recall") for r in rotations]),
                "fpr": _mean_present([r.get("fpr") for r in rotations]),
                "pr_auc": _mean_present([r.get("pr_auc") for r in rotations]),
                "run_recall": _mean_present(
                    [r.get("run_recall") for r in rotations]
                ),
            },
            "budget_fp_per_day": budget,
        }
    elif spec.heuristic is None:
        heuristic_baseline["reason"] = "detector has no heuristic scorer"
    else:
        heuristic_baseline["reason"] = (
            "need >= 2 benign runs and >= 1 attack run"
        )

    hard_negative: dict[str, Any] = {
        "available": bool(hard_negative_runs),
        "groups": {},
    }
    if hard_negative_runs:
        calibration = benign_runs
        if not calibration:
            hard_negative["available"] = False
            hard_negative["reason"] = (
                "hard-negative runs exist but no benign run is available "
                "for the threshold"
            )
        if calibration:
            try:
                scorer = lambda x: _heuristic_raw(spec, x)
                learned_scorer = None
                learned_calibration: list[RunFeatures] = []
                if spec.learned is not None:
                    # The learned scorer must not be thresholded on the same
                    # benign windows it was trained on.
                    learned_train = list(calibration[::2])
                    learned_calibration = list(calibration[1::2])
                    hard_negative_ids = {
                        run.run_id for run in hard_negative_runs
                    }
                    other_attack = [
                        run for run in attack_runs
                        if run.entry.role == "attack"
                        and run.run_id not in hard_negative_ids
                    ]
                    if not learned_calibration:
                        warnings.append(
                            "hard-negative: need >= 2 benign runs to train "
                            "and calibrate the learned scorer on disjoint sets"
                        )
                    elif spec.learned == "iforest":
                        learned_scorer = _fit_learned(
                            spec, _stack(learned_train), None, seed
                        )
                    else:
                        x_train = _stack(learned_train + other_attack)
                        y_train = np.concatenate(
                            [
                                np.zeros(
                                    sum(
                                        run.x.shape[0]
                                        for run in learned_train
                                    ),
                                    dtype=int,
                                ),
                                *[run.labels for run in other_attack],
                            ]
                        )
                        learned_scorer = _fit_learned(
                            spec, x_train, y_train, seed
                        )
                calibration_raw = (
                    scorer(_stack(calibration)) if spec.heuristic is not None else None
                )
                if calibration_raw is not None:
                    calibrator = BenignCalibrator.fit(
                        calibration_raw,
                        _scaled_days(calibration),
                        f"{spec.detector}-hard-negative",
                    )
                    threshold = calibrator.threshold(budget)
                    alpha = 1.0 - threshold
                    for run in hard_negative_runs:
                        group = f"{run.source}:{run.family}"
                        raw = scorer(run.x)
                        alerts = int(
                            np.sum(
                                (_p_values(calibrator, raw) <= alpha) & run.guard
                            )
                        )
                        entry = hard_negative["groups"].setdefault(
                            group,
                            {
                                "source": run.source,
                                "family": run.family,
                                "runs": 0,
                                "windows": 0,
                                "alerts": 0,
                                "fpr": 0.0,
                            },
                        )
                        entry["runs"] += 1
                        entry["windows"] += int(raw.size)
                        entry["alerts"] += alerts
                    for entry in hard_negative["groups"].values():
                        entry["fpr"] = (
                            entry["alerts"] / entry["windows"]
                            if entry["windows"]
                            else None
                        )
                if spec.learned is not None and learned_scorer is not None:
                    learned_cal_raw = learned_scorer(
                        _stack(learned_calibration)
                    )
                    learned_cal = BenignCalibrator.fit(
                        learned_cal_raw,
                        _scaled_days(learned_calibration),
                        f"{spec.detector}-hard-negative-learned",
                    )
                    learned_alpha = 1.0 - learned_cal.threshold(budget)
                    for run in hard_negative_runs:
                        group = f"{run.source}:{run.family}"
                        raw = learned_scorer(run.x)
                        alerts = int(
                            np.sum(
                                (_p_values(learned_cal, raw) <= learned_alpha)
                                & run.guard
                            )
                        )
                        entry = hard_negative["groups"].get(group)
                        if entry is not None:
                            entry["learned_alerts"] = (
                                entry.get("learned_alerts", 0) + alerts
                            )
                    for entry in hard_negative["groups"].values():
                        windows = entry.get("windows", 0)
                        entry["learned_fpr"] = (
                            entry.get("learned_alerts", 0) / windows
                            if windows
                            else None
                        )
            except (ValueError, InsufficientBenignWindows) as exc:
                hard_negative["available"] = False
                hard_negative["reason"] = str(exc)
    else:
        hard_negative["reason"] = "no run matches the hard-negative patterns"

    univariate: dict[str, float | None] = {}
    positives = [
        run for run in attack_runs if run.labels.any()
    ]
    negatives = benign_runs
    if positives and negatives:
        y = np.concatenate(
            [
                np.ones(sum(int(run.labels.sum()) for run in positives), dtype=int),
                np.zeros(sum(run.x.shape[0] for run in negatives), dtype=int),
            ]
        )
        for name in spec.volume_features:
            column = spec.feature_names.index(name)
            values = np.concatenate(
                [
                    *(run.x[run.labels == 1][:, column] for run in positives),
                    *(run.x[:, column] for run in negatives),
                ]
            )
            try:
                univariate[name] = (
                    float(roc_auc_score(y, values))
                    if len(set(y.tolist())) > 1
                    else None
                )
            except ValueError:
                univariate[name] = None
    no_volume = {
        "univariate": univariate,
        "families": {
            family: {
                key: arm.get(key)
                for key in (
                    "heuristic",
                    "heuristic_no_volume",
                    "learned",
                    "learned_no_volume",
                )
            }
            for family, arm in (lofo.get("families") or {}).items()
        },
    }
    if spec.learned is not None and lofo.get("families"):
        paired = [
            arm
            for arm in lofo["families"].values()
            if all(
                isinstance(arm.get(name), dict)
                and arm[name].get("status") == "ok"
                and arm[name].get("recall") is not None
                for name in (
                    "learned",
                    "learned_no_volume",
                    "heuristic",
                    "heuristic_no_volume",
                )
            )
        ]
        full = _aggregate_arms(paired, "learned")
        novol = _aggregate_arms(paired, "learned_no_volume")
        heuristic = _aggregate_arms(paired, "heuristic")
        heuristic_novol = _aggregate_arms(paired, "heuristic_no_volume")
        if not paired:
            no_volume["paired_families"] = []
        else:
            no_volume["paired_families"] = sorted(
                family
                for family, arm in lofo["families"].items()
                if arm in paired
            )
        no_volume["summary"] = {
            "learned_full": full,
            "learned_no_volume": novol,
            "heuristic_full": heuristic,
            "heuristic_no_volume": heuristic_novol,
        }
        if full and novol and heuristic and heuristic_novol:
            gain_full = (full.get("mean_pr_auc") or 0.0) - (
                heuristic.get("mean_pr_auc") or 0.0
            )
            gain_novol = (novol.get("mean_pr_auc") or 0.0) - (
                heuristic_novol.get("mean_pr_auc") or 0.0
            )
            no_volume["verdict"] = (
                "volume_dependent"
                if gain_full > 0.0 and gain_novol <= 0.0
                else "not_volume_only"
            )
        else:
            no_volume["verdict"] = "insufficient"
    else:
        no_volume["verdict"] = "insufficient"

    decision = _decision(spec, probe, lofo, loso, no_volume)
    warnings = list(dict.fromkeys(warnings))

    report = {
        "schema_version": AUDIT_VERSION,
        "generated_at": datetime.now(UTC).isoformat(),
        "detector": detector,
        "level": level,
        "name": spec.name,
        "run_filename": spec.run_filename,
        "window_seconds": spec.window_seconds,
        "hop_seconds": spec.hop_seconds,
        "min_events": spec.min_events,
        "feature_set_version": spec.feature_set_version,
        "features": list(spec.feature_names),
        "env_features": list(spec.env_features),
        "volume_features": list(spec.volume_features),
        "seed": seed,
        "folds_requested": folds,
        "fp_budget_per_day": budget,
        "calibration_components": 1,
        "baseline_scope": "source_benign_leave_one_run_out",
        "family_key": "variant",
        "loso_target_baseline_scope": "target_calibration_half",
        "max_windows_per_run": max_windows_per_run,
        "n_runs": len(entries),
        "runs": {
            entry.run.run_id: {
                "source": entry.source,
                "dataset": entry.dataset,
                "cv_group": entry.run.cv_group,
                "family": entry.family,
                "tool": entry.tool,
                "kind": entry.run.kind,
                "role": entry.role,
                "environment_inferred": entry.environment_inferred,
                "expected_detection": list(entry.run.expected_detection),
                "qc_flags": list(entry.flags),
                "windows": (
                    run_features[entry.run.run_id].x.shape[0]
                    if entry.run.run_id in run_features
                    else 0
                ),
                "total_windows": (
                    run_features[entry.run.run_id].total_windows
                    if entry.run.run_id in run_features
                    else 0
                ),
                "sampled": (
                    run_features[entry.run.run_id].sampled
                    if entry.run.run_id in run_features
                    else False
                ),
                "baseline_note": (
                    run_features[entry.run.run_id].baseline_note
                    if entry.run.run_id in run_features
                    else None
                ),
            }
            for entry in entries
        },
        "sources": sources,
        "qc_excluded_sources": sorted(
            source for source, info in sources.items() if not info["benign_role"]
        ),
        "environment_probe": probe,
        "leave_one_family_out": lofo,
        "leave_one_source_out": loso,
        "unseen_tools": unseen,
        "hard_negative_fpr": hard_negative,
        "no_volume_ablation": no_volume,
        "heuristic_baseline": heuristic_baseline,
        "decision": decision,
        "recommendation": decision["recommendation"],
        "warnings": warnings,
        "runtime_seconds": round(time.perf_counter() - started, 3),
    }
    _write_report(report, Path(out_dir))
    return report


# ---------------------------------------------------------------------------
# Rendering
# ---------------------------------------------------------------------------


def _fmt(value: Any, digits: int = 3) -> str:
    if value is None:
        return "—"
    if isinstance(value, bool):
        return "yes" if value else "no"
    if isinstance(value, float):
        return f"{value:.{digits}f}"
    return str(value)


def _render_markdown(report: Mapping) -> str:
    lines: list[str] = []
    lines.append(f"# Audit {report['detector']} — {report['name']}")
    lines.append("")
    lines.append(
        f"Generated {report['generated_at']} · seed {report['seed']} · "
        f"window {report['window_seconds']}s / hop {report['hop_seconds']}s / "
        f"min_events {report['min_events']} · FP budget "
        f"{report['fp_budget_per_day']}/day · calibrators use one component "
        f"(each scorer ranked independently)"
    )
    lines.append(
        f"Feature set {report['feature_set_version']} ({len(report['features'])} features) · "
        f"max windows/run {report['max_windows_per_run']} · "
        f"runtime {report['runtime_seconds']}s"
    )
    lines.append(
        "Rarity baseline: other benign runs of the same environment "
        "(no self-contribution); LOSO target windows are rebuilt with the "
        "calibration-half benign only. Percentile tables are fitted per "
        "environment on benign windows of the fold's train/calibration runs."
    )
    lines.append("")

    lines.append("## Sources and QC")
    lines.append("")
    lines.append("| source | runs | benign | attack | benign role | QC benign | exclusions |")
    lines.append("|---|---|---|---|---|---|---|")
    for source, info in sorted(report["sources"].items()):
        lines.append(
            f"| {source} | {info['runs']} | {info['benign_runs']} | "
            f"{info['attack_runs']} | {_fmt(info['benign_role'])} | "
            f"{'failed' if info['qc_failed_benign'] else 'ok'} | "
            f"{', '.join(info['exclusions']) or '—'} |"
        )
    if report["qc_excluded_sources"]:
        lines.append("")
        lines.append(
            "QC-excluded from benign roles: "
            + ", ".join(report["qc_excluded_sources"])
        )
    lines.append("")

    probe = report["environment_probe"]
    lines.append("## Environment probe (§6.4)")
    lines.append("")
    if not probe.get("available"):
        lines.append(f"Not available: {probe.get('reason')}")
    else:
        lines.append(
            f"Benign-only source classifier, {probe['folds']} folds "
            f"({probe['fold_method']}), gate ROC-AUC ≤ {probe['gate_auc_max']}."
        )
        lines.append("")
        lines.append("| set | features | windows | ROC-AUC | fold sd | pass | top SHAP |")
        lines.append("|---|---|---|---|---|---|---|")
        for name, result in probe["sets"].items():
            top = ", ".join(
                f"{item['feature']} {item['mean_abs_shap']:.2f}"
                for item in (result.get("top_shap") or [])[:3]
            )
            lines.append(
                f"| {name} | {result.get('features')} | "
                f"{result.get('n_windows')} | {_fmt(result.get('roc_auc'))} | "
                f"{_fmt(result.get('fold_sd'))} | {_fmt(result.get('pass'))} | "
                f"{top or '—'} |"
            )
        lines.append("")
        lines.append(f"Verdict: **{probe.get('verdict', 'unknown')}**")
    lines.append("")

    lofo = report["leave_one_family_out"]
    lines.append("## Leave-one-family-out")
    lines.append("")
    if not lofo.get("available"):
        lines.append(f"Not available: {lofo.get('reason')}")
    else:
        lines.append("| family | runs | heuristic PR / recall / FPR | learned PR / recall / FPR |")
        lines.append("|---|---|---|---|")

        def _cell(arm: Mapping) -> str:
            if not arm:
                return "—"
            return (
                f"{_fmt(arm.get('pr_auc'))} / {_fmt(arm.get('recall'))} / "
                f"{_fmt(arm.get('fpr'), 4)}"
            )

        for family, arm in sorted(lofo["families"].items()):
            lines.append(
                f"| {family} | {arm.get('runs')} | {_cell(arm.get('heuristic'))} | "
                f"{_cell(arm.get('learned'))} |"
            )
    lines.append("")

    loso = report["leave_one_source_out"]
    lines.append("## Leave-one-source-out")
    lines.append("")
    if not loso.get("available"):
        lines.append("Not available: no source with >= 2 benign runs.")
    else:
        lines.append(
            "Target benign runs are split into two run-disjoint halves; each "
            "rotation calibrates on one half (including a target-only rarity "
            "baseline) and evaluates on the other."
        )
        lines.append("")
        lines.append("| source | rotation | heuristic PR / recall / FPR | learned PR / recall / FPR |")
        lines.append("|---|---|---|---|")

        def _cell(arm: Mapping | None) -> str:
            if not arm or arm.get("status") != "ok":
                return "—"
            return (
                f"{_fmt(arm.get('pr_auc'))} / {_fmt(arm.get('recall'))} / "
                f"{_fmt(arm.get('fpr'), 4)}"
            )

        for direction in loso["directions"]:
            for index, rotation in enumerate(direction["rotations"]):
                lines.append(
                    f"| {direction['source']} | {index} | "
                    f"{_cell(rotation.get('heuristic'))} | "
                    f"{_cell(rotation.get('learned'))} |"
                )
        excluded = loso.get("excluded_sources") or []
        if excluded:
            lines.append("")
            lines.append(
                "Held out of LOSO directions (attack-only or no benign role): "
                + ", ".join(excluded)
            )
    lines.append("")

    unseen = report["unseen_tools"]
    lines.append("## Unseen tools")
    lines.append("")
    if not unseen.get("available"):
        lines.append(f"Not available: {unseen.get('reason')}")
    else:
        lines.append("| tool | runs | heuristic PR / recall | learned PR / recall |")
        lines.append("|---|---|---|---|")

        def _tool_cell(arm: Mapping | None) -> str:
            if not arm or arm.get("status") != "ok":
                return "—"
            return f"{_fmt(arm.get('pr_auc'))} / {_fmt(arm.get('recall'))}"

        for tool, arm in sorted(unseen["tools"].items()):
            lines.append(
                f"| {tool} | {arm.get('runs')} | "
                f"{_tool_cell(arm.get('heuristic'))} | "
                f"{_tool_cell(arm.get('learned'))} |"
            )
    lines.append("")

    negative = report["hard_negative_fpr"]
    lines.append("## Hard-negative FPR")
    lines.append("")
    if not negative.get("available"):
        lines.append(f"Not available: {negative.get('reason')}")
    else:
        lines.append("| group | runs | windows | heuristic alerts | FPR |")
        lines.append("|---|---|---|---|---|")
        for group, item in sorted(negative["groups"].items()):
            lines.append(
                f"| {group} | {item['runs']} | {item['windows']} | "
                f"{item['alerts']} | {_fmt(item.get('fpr'), 4)} |"
            )
    lines.append("")

    ablation = report["no_volume_ablation"]
    lines.append("## No-volume ablation")
    lines.append("")
    if ablation.get("univariate"):
        lines.append("Single-volume-feature ROC-AUC (attack vs benign windows):")
        lines.append("")
        lines.append("| feature | ROC-AUC |")
        lines.append("|---|---|")
        for feature, value in sorted(ablation["univariate"].items()):
            lines.append(f"| {feature} | {_fmt(value)} |")
        lines.append("")
    summary = ablation.get("summary") or {}
    if summary:
        lines.append("| arm | mean PR-AUC | mean recall | mean FPR |")
        lines.append("|---|---|---|---|")
        for name in ("learned_full", "learned_no_volume", "heuristic_full", "heuristic_no_volume"):
            arm = summary.get(name)
            if arm:
                lines.append(
                    f"| {name} | {_fmt(arm.get('mean_pr_auc'))} | "
                    f"{_fmt(arm.get('mean_recall'))} | {_fmt(arm.get('mean_fpr'), 4)} |"
                )
        lines.append("")
    lines.append(f"Verdict: **{ablation.get('verdict', 'insufficient')}**")
    lines.append("")

    baseline = report["heuristic_baseline"]
    lines.append("## Heuristic baseline")
    lines.append("")
    if not baseline.get("available"):
        lines.append(f"Not available: {baseline.get('reason')}")
    else:
        mean = baseline.get("mean") or {}
        lines.append(
            f"At {baseline.get('budget_fp_per_day')} FP/day, target-style "
            f"half/half benign rotations: recall {_fmt(mean.get('recall'))}, "
            f"PR-AUC {_fmt(mean.get('pr_auc'))}, FPR {_fmt(mean.get('fpr'), 4)}, "
            f"run recall {_fmt(mean.get('run_recall'))}."
        )
    lines.append("")

    decision = report["decision"]
    lines.append("## Decision")
    lines.append("")
    lines.append(
        f"Recommendation: **{decision['recommendation']}** — {decision['reason']}."
    )
    lines.append("")
    if report.get("warnings"):
        lines.append("## Warnings")
        lines.append("")
        for warning in report["warnings"]:
            lines.append(f"- {warning}")
        lines.append("")
    return "\n".join(lines) + "\n"


def _jsonable(value: Any) -> Any:
    if isinstance(value, dict):
        return {str(key): _jsonable(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_jsonable(item) for item in value]
    if isinstance(value, (np.integer,)):
        return int(value)
    if isinstance(value, (np.floating,)):
        return float(value)
    if isinstance(value, np.ndarray):
        return value.tolist()
    if isinstance(value, (np.bool_,)):
        return bool(value)
    if isinstance(value, Path):
        return str(value)
    return value


def _write_report(report: Mapping, out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "audit.json").write_text(
        json.dumps(_jsonable(dict(report)), indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    (out_dir / "audit.md").write_text(
        _render_markdown(report), encoding="utf-8"
    )

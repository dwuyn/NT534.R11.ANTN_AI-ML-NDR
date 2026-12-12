"""D6 lateral-movement features over source-host SMB/DCE windows.

Window: 600 s with a 60 s hop (spec §5.5), so a PsExec chain split across a
tumbling boundary is still visible. The rule chain follows MITRE BZAR and
ATT&CK detection strategy DET0530: an SMB admin-share write (or IPC$/svcctl
connect) followed by a service/task/WMI execution against the *same*
destination within 10 minutes. Half-chains score separately because Zeek's
``smb_files.log`` often reports the payload as ``SMB::FILE_OPEN`` and real
captures (OTRF) expose svcctl/WMI execution with no file record at all.

Asset criticality is a train-time in-degree percentile of the destination in
the benign SMB graph, never a literal IP.
"""

from __future__ import annotations

import json
import math
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from statistics import fmean
from typing import Iterable, Sequence

import numpy as np

from ndr.contracts import Entity, FeatureSnapshot, Window
from ndr.features.heuristics import lateral_contributions, raw_score
from ndr.features.layer0 import (
    LAYER0_ALL_FEATURES,
    Layer0Index,
    zero_layer0_features,
)
from ndr.features.long_window import (
    LONG_WINDOW_CONN_FEATURES,
    LongWindowIndex,
)
from ndr.features.windows import record_window_starts, select_window_pairs
from ndr.zeek import (
    ConnRecord,
    iter_dce_rpc_jsonl,
    iter_smb_files_jsonl,
    iter_smb_mapping_jsonl,
)

LATERAL_WINDOW_SECONDS = 600
LATERAL_HOP_SECONDS = 60
LATERAL_MIN_EVENTS = 3
LATERAL_CHAIN_SECONDS = 600
LATERAL_FEATURE_SET_VERSION = "v0.10.0"

LATERAL_FEATURE_NAMES: tuple[str, ...] = (
    "smb_unique_dsts",
    "smb_admin_share_count",
    "smb_mapping_rarity",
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
    "graph_out_degree",
    "graph_new_edges",
    "dst_criticality",
) + LONG_WINDOW_CONN_FEATURES + LAYER0_ALL_FEATURES

EXECUTABLE_EXTENSIONS = frozenset({"exe", "dll", "ps1", "bat", "js", "vbs", "scr"})
SERVICE_BINARY_EXTENSIONS = frozenset(
    {"exe", "dll", "ps1", "bat", "js", "vbs", "scr", "tmp", "dat", "bin", ""}
)
WRITE_ACTIONS = frozenset(
    {
        "write",
        "create",
        "smb::file_write",
        "smb::file_create",
        "smb::file_open",
        "smb::file_truncate",
    }
)
SERVICE_DIR_HINTS = (
    "\\WINDOWS\\",
    "\\TEMP\\",
    "\\USERS\\PUBLIC\\",
    "\\PROGRAMDATA\\",
)

SVC_EXEC_OPERATIONS = frozenset(
    {
        "createservicew",
        "createservicea",
        "startservicew",
        "startservicea",
    }
)
TASK_EXEC_OPERATIONS = frozenset(
    {"schrpcregistertask", "schrpcrun", "schrpcenabletask"}
)
WMI_EXEC_OPERATIONS = frozenset({"execmethod", "execmethodasync"})
WMI_EVENT_OPERATIONS = frozenset({"putinstance"})
DCOM_ACTIVATE_OPERATIONS = frozenset(
    {"remotecreateinstance", "remotegetclassobject"}
)
ATSVC_EXEC_OPERATIONS = frozenset({"netrjobadd", "netrjobdel"})

PSEXEC_PIPE = re.compile(r"(?i)(psexec|svcctl|ntsvcs|atsvc)")


@dataclass(frozen=True)
class LateralEvent:
    ts: float
    uid: str
    src_ip: str
    dst_ip: str
    kind: str
    path: str | None = None
    action: str | None = None
    name: str | None = None
    size: int = 0
    endpoint: str | None = None
    operation: str | None = None
    named_pipe: str | None = None


@dataclass
class LateralBaselineProfile:
    feature_set_version: str
    path_counts: dict[str, int]
    host_pairs: set[str]
    total_events: int
    dst_in_degree: dict[str, int] = field(default_factory=dict)
    feature_mean: dict[str, float] = field(default_factory=dict)
    feature_std: dict[str, float] = field(default_factory=dict)

    def path_freq(self, path: str) -> float:
        denominator = self.total_events + len(self.path_counts)
        if denominator <= 0:
            return 1.0
        return (self.path_counts.get(path, 0) + 1) / denominator

    def dst_criticality(self, dst_ip: str | None) -> float:
        """Percentile rank of the destination's benign in-degree.

        An unseen destination is not "critical"; it is novel, and novelty is
        scored by the host-pair terms.
        """
        if not dst_ip or not self.dst_in_degree:
            return 0.0
        value = self.dst_in_degree.get(dst_ip)
        if value is None:
            return 0.0
        below = sum(
            1 for degree in self.dst_in_degree.values() if degree <= value
        )
        return below / len(self.dst_in_degree)

    def to_json(self) -> dict:
        return {
            "feature_set_version": self.feature_set_version,
            "path_counts": dict(sorted(self.path_counts.items())),
            "host_pairs": sorted(self.host_pairs),
            "total_events": self.total_events,
            "dst_in_degree": dict(sorted(self.dst_in_degree.items())),
            "feature_mean": dict(self.feature_mean),
            "feature_std": dict(self.feature_std),
        }

    @classmethod
    def from_json(cls, data: dict) -> "LateralBaselineProfile":
        return cls(
            feature_set_version=str(data["feature_set_version"]),
            path_counts={
                str(name): int(count)
                for name, count in data.get("path_counts", {}).items()
            },
            host_pairs={str(pair) for pair in data.get("host_pairs", [])},
            total_events=int(data.get("total_events", 0)),
            dst_in_degree={
                str(host): int(value)
                for host, value in data.get("dst_in_degree", {}).items()
            },
            feature_mean={
                key: float(value)
                for key, value in data.get("feature_mean", {}).items()
            },
            feature_std={
                key: float(value)
                for key, value in data.get("feature_std", {}).items()
            },
        )


def load_lateral_events(run_dir: Path) -> list[LateralEvent]:
    """Load SMB mapping/file and DCE-RPC events for one run directory.

    ``smb_mapping.jsonl`` is required; missing ``smb_files.jsonl`` and
    ``dce_rpc.jsonl`` files are treated as empty logs.
    """
    events: list[LateralEvent] = []

    mapping_path = run_dir / "smb_mapping.jsonl"
    for record in iter_smb_mapping_jsonl(mapping_path):
        events.append(
            LateralEvent(
                ts=record.ts,
                uid=record.uid,
                src_ip=record.orig_h,
                dst_ip=record.resp_h,
                kind="mapping",
                path=record.path,
            )
        )

    files_path = run_dir / "smb_files.jsonl"
    if files_path.is_file():
        for record in iter_smb_files_jsonl(files_path):
            events.append(
                LateralEvent(
                    ts=record.ts,
                    uid=record.uid,
                    src_ip=record.orig_h,
                    dst_ip=record.resp_h,
                    kind="file",
                    path=record.path,
                    action=record.action,
                    name=record.name,
                    size=record.size,
                )
            )

    dce_path = run_dir / "dce_rpc.jsonl"
    if dce_path.is_file():
        for record in iter_dce_rpc_jsonl(dce_path):
            events.append(
                LateralEvent(
                    ts=record.ts,
                    uid=record.uid,
                    src_ip=record.orig_h,
                    dst_ip=record.resp_h,
                    kind="dce_rpc",
                    endpoint=record.endpoint,
                    operation=record.operation,
                    named_pipe=record.named_pipe,
                )
            )

    return sorted(events, key=lambda event: (event.ts, event.uid, event.kind))


def build_raw_lateral_profile(
    events: Iterable[LateralEvent],
) -> LateralBaselineProfile:
    path_counts: dict[str, int] = {}
    host_pairs: set[str] = set()
    dst_sources: dict[str, set[str]] = {}
    total = 0
    for event in events:
        total += 1
        host_pairs.add(f"{event.src_ip}|{event.dst_ip}")
        dst_sources.setdefault(event.dst_ip, set()).add(event.src_ip)
        if event.kind == "mapping":
            path = event.path or ""
            path_counts[path] = path_counts.get(path, 0) + 1
    return LateralBaselineProfile(
        feature_set_version=LATERAL_FEATURE_SET_VERSION,
        path_counts=path_counts,
        host_pairs=host_pairs,
        total_events=total,
        dst_in_degree={
            dst: len(sources) for dst, sources in dst_sources.items()
        },
    )


def finalize_lateral_profile(
    profile: LateralBaselineProfile, snapshots: Sequence[FeatureSnapshot]
) -> LateralBaselineProfile:
    if not snapshots:
        raise ValueError("finalize_lateral_profile requires at least one snapshot")
    names = list(snapshots[0].features.keys())
    for name in names:
        values = np.asarray(
            [snapshot.features[name] for snapshot in snapshots], dtype=float
        )
        profile.feature_mean[name] = float(np.mean(values))
        std = float(np.std(values, ddof=0))
        profile.feature_std[name] = std if std > 0.0 else 1.0
    return profile


def save_lateral_profile(
    profile: LateralBaselineProfile, path: Path
) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(profile.to_json(), indent=2, sort_keys=True),
        encoding="utf-8",
    )


def load_lateral_profile(path: Path) -> LateralBaselineProfile:
    return LateralBaselineProfile.from_json(
        json.loads(path.read_text(encoding="utf-8"))
    )


@dataclass(frozen=True)
class LateralWindowKey:
    src_ip: str
    start_ts: float


def group_lateral_windows(
    events: Iterable[LateralEvent],
    window_sec: int = LATERAL_WINDOW_SECONDS,
    hop_sec: int | None = LATERAL_HOP_SECONDS,
) -> Iterable[tuple[LateralWindowKey, list[LateralEvent]]]:
    buckets: dict[LateralWindowKey, list[LateralEvent]] = {}
    for event in events:
        for start in record_window_starts(event.ts, window_sec, hop_sec):
            key = LateralWindowKey(src_ip=event.src_ip, start_ts=float(start))
            buckets.setdefault(key, []).append(event)
    for key in sorted(buckets, key=lambda item: (item.start_ts, item.src_ip)):
        yield key, sorted(
            buckets[key], key=lambda event: (event.ts, event.uid, event.kind)
        )


def _extension(event: LateralEvent) -> str:
    candidate = event.name or ""
    if not candidate and event.path:
        candidate = event.path.replace("\\", "/").rsplit("/", 1)[-1]
    if "." not in candidate:
        return ""
    return candidate.rsplit(".", 1)[-1].lower()


def _full_path(event: LateralEvent) -> str:
    return f"{event.path or ''}\\{event.name or ''}".replace("/", "\\")


def is_executable_write(event: LateralEvent) -> bool:
    if event.kind != "file" or (event.action or "").lower() not in WRITE_ACTIONS:
        return False
    return _extension(event) in EXECUTABLE_EXTENSIONS


def is_service_binary_write(event: LateralEvent) -> bool:
    """Extension-agnostic payload write into an admin share (BZAR/PsExec).

    PsExec and many loaders drop a randomly named temporary binary, so a
    known executable extension is not required; the directory hint and the
    5 MB protocol-scale cap carry the precision.
    """
    if event.kind != "file" or (event.action or "").lower() not in WRITE_ACTIONS:
        return False
    path = (event.path or "").upper()
    if "ADMIN$" not in path and "C$" not in path:
        return False
    if event.size and event.size > 5_000_000:
        return False
    full = _full_path(event).upper()
    extension = _extension(event)
    if any(hint in full for hint in SERVICE_DIR_HINTS):
        return extension in SERVICE_BINARY_EXTENSIONS
    # A root-of-share drop (ADMIN$\PSEXESVC.exe) has no directory hint; a
    # known executable/script extension still marks it.
    return extension in EXECUTABLE_EXTENSIONS


def _is_admin_share(event: LateralEvent) -> bool:
    path = (event.path or "").upper()
    return "ADMIN$" in path or "C$" in path


def is_admin_connect(event: LateralEvent) -> bool:
    if event.kind not in {"mapping", "file"}:
        return False
    path = (event.path or "").upper()
    return "ADMIN$" in path or "C$" in path or "IPC$" in path


def _endpoint_operation(event: LateralEvent) -> tuple[str, str]:
    return (
        (event.endpoint or "").strip().lower(),
        (event.operation or "").strip().lower(),
    )


def rpc_exec_kind(event: LateralEvent) -> str | None:
    """Exact BZAR allowlist; no substring ``create`` matches."""
    if event.kind != "dce_rpc":
        return None
    endpoint, operation = _endpoint_operation(event)
    # Operations are globally unique to their interface; the endpoint is
    # corroboration, not the key. Zeek reports the Task Scheduler interface
    # either as ``ITaskSchedulerService`` or through the ``atsvc`` pipe.
    if operation in TASK_EXEC_OPERATIONS:
        return "task"
    if operation in ATSVC_EXEC_OPERATIONS:
        return "atsvc"
    if endpoint == "svcctl" and operation in SVC_EXEC_OPERATIONS:
        return "svc"
    if endpoint == "iwbemservices" and operation in WMI_EXEC_OPERATIONS:
        return "wmi"
    if endpoint == "iwbemservices" and operation in WMI_EVENT_OPERATIONS:
        return "wmi_event"
    if (
        endpoint == "iremotescmactivator"
        and operation in DCOM_ACTIVATE_OPERATIONS
    ):
        return "dcom"
    return None


def is_service_event(event: LateralEvent) -> bool:
    return rpc_exec_kind(event) is not None


def has_psexec_pipe(event: LateralEvent) -> bool:
    if event.kind != "dce_rpc" or not event.named_pipe:
        return False
    return bool(PSEXEC_PIPE.search(str(event.named_pipe)))


def compute_lateral_features(
    events: Sequence[LateralEvent],
    baseline: LateralBaselineProfile,
    start_ts: float,
) -> dict[str, float]:
    if not events:
        raise ValueError("cannot compute lateral features for an empty window")

    mapping_events = [event for event in events if event.kind == "mapping"]
    file_events = [event for event in events if event.kind == "file"]
    dce_events = [event for event in events if event.kind == "dce_rpc"]

    # Graph metrics use each unique host pair once, regardless of how many
    # log lines touched it in the window.
    edges = list(
        dict.fromkeys((event.src_ip, event.dst_ip) for event in events)
    )
    destinations = sorted({event.dst_ip for event in events})
    smb_destinations = {
        event.dst_ip
        for event in events
        if event.kind in {"mapping", "file"}
    }
    new_edges = [
        edge
        for edge in edges
        if f"{edge[0]}|{edge[1]}" not in baseline.host_pairs
    ]

    mapping_paths = [event.path or "" for event in mapping_events]
    mapping_rarity = (
        float(
            fmean(
                -math.log2(baseline.path_freq(path))
                for path in mapping_paths
            )
        )
        if mapping_paths
        else 0.0
    )

    svc_events: list[LateralEvent] = []
    task_events: list[LateralEvent] = []
    wmi_events: list[LateralEvent] = []
    wmi_event_writes: list[LateralEvent] = []
    dcom_events: list[LateralEvent] = []
    atsvc_events: list[LateralEvent] = []
    pipe_events = 0
    for event in dce_events:
        kind = rpc_exec_kind(event)
        if kind == "svc":
            svc_events.append(event)
        elif kind == "task":
            task_events.append(event)
        elif kind == "wmi":
            wmi_events.append(event)
        elif kind == "wmi_event":
            wmi_event_writes.append(event)
        elif kind == "dcom":
            dcom_events.append(event)
        elif kind == "atsvc":
            atsvc_events.append(event)
        if has_psexec_pipe(event):
            pipe_events += 1

    service_writes = [
        event for event in file_events if is_service_binary_write(event)
    ]
    admin_connects = [
        event for event in mapping_events if is_admin_connect(event)
    ]

    exec_events = (
        svc_events
        + task_events
        + wmi_events
        + wmi_event_writes
        + dcom_events
        + atsvc_events
    )
    chain_deltas: list[float] = []
    for write in admin_connects + service_writes:
        for execution in exec_events:
            if execution.dst_ip != write.dst_ip:
                continue
            delta = execution.ts - write.ts
            if 0.0 < delta <= LATERAL_CHAIN_SECONDS:
                chain_deltas.append(delta)
    psexec_chain = 1.0 if chain_deltas else 0.0
    chain_delta = float(min(chain_deltas)) if chain_deltas else 0.0
    exec_without_write = (
        1.0 if exec_events and not psexec_chain else 0.0
    )

    source = events[0].src_ip
    return {
        "smb_unique_dsts": float(len(smb_destinations)),
        "smb_admin_share_count": float(
            sum(1 for event in events if _is_admin_share(event))
        ),
        "smb_mapping_rarity": mapping_rarity,
        "admin_connect": 1.0 if admin_connects else 0.0,
        "service_binary_write_count": float(len(service_writes)),
        "svc_creation_count": float(len(svc_events)),
        "task_creation_count": float(len(task_events)),
        "wmi_exec_count": float(len(wmi_events)),
        "wmi_event_count": float(len(wmi_event_writes)),
        "dcom_activate": 1.0 if dcom_events else 0.0,
        "atsvc_count": float(len(atsvc_events)),
        "psexec_pipe": 1.0 if pipe_events else 0.0,
        "psexec_chain": psexec_chain,
        "chain_delta": chain_delta,
        "exec_without_write": exec_without_write,
        "new_host_pair_count": float(len(new_edges)),
        "graph_out_degree": float(len(destinations)),
        "graph_new_edges": float(len(new_edges)),
        "dst_criticality": (
            baseline.dst_criticality(destinations[0])
            if len(destinations) == 1
            else float(
                np.mean(
                    [baseline.dst_criticality(dst) for dst in destinations]
                )
            )
        ),
    }


def _utc(timestamp: float) -> datetime:
    return datetime.fromtimestamp(timestamp, tz=timezone.utc)


#: SMB mapping/file events travel on 445, DCE-RPC endpoints on the RPC
#: endpoint mapper port; the long-window index only needs the service class.
_LATERAL_PORTS = {"mapping": 445, "file": 445, "dce_rpc": 135}


def _conn_view(event: LateralEvent) -> ConnRecord:
    return ConnRecord(
        ts=event.ts,
        uid=event.uid,
        orig_h=event.src_ip,
        orig_p=0,
        resp_h=event.dst_ip,
        resp_p=_LATERAL_PORTS.get(event.kind, 0),
        proto="tcp",
        service=None,
        duration=None,
        orig_bytes=max(0, event.size),
        resp_bytes=0,
        orig_pkts=0,
        resp_pkts=0,
        conn_state="SF",
        history=None,
    )


def build_lateral_snapshots(
    events: Iterable[LateralEvent],
    baseline: LateralBaselineProfile,
    min_events: int = LATERAL_MIN_EVENTS,
    window_sec: int = LATERAL_WINDOW_SECONDS,
    hop_sec: int | None = LATERAL_HOP_SECONDS,
    limit: int | None = None,
    seed: int = 0,
    stats: dict | None = None,
    layer0: Layer0Index | None = None,
) -> list[FeatureSnapshot]:
    snapshots: list[FeatureSnapshot] = []
    all_events = list(events)
    long_window = LongWindowIndex(
        _conn_view(event) for event in all_events
    )
    long_window_cache: dict[tuple[str, float], dict[str, float]] = {}
    pairs, total = select_window_pairs(
        (
            pair
            for pair in group_lateral_windows(
                all_events, window_sec=window_sec, hop_sec=hop_sec
            )
            if len(pair[1]) >= min_events
        ),
        limit,
        seed,
    )
    if stats is not None:
        stats["total_windows"] = total
    for key, window_events in pairs:
        end_ts = key.start_ts + window_sec
        features = compute_lateral_features(
            window_events, baseline, key.start_ts
        )
        cached = long_window_cache.get((key.src_ip, end_ts))
        if cached is None:
            cached = long_window.features(key.src_ip, end_ts=end_ts)
            long_window_cache[(key.src_ip, end_ts)] = cached
        features.update(cached)
        heuristic = raw_score(lateral_contributions(features))
        features.update(
            layer0.features(key.src_ip, start=key.start_ts, end=end_ts)
            if layer0 is not None
            else zero_layer0_features()
        )
        features["l0_heuristic"] = heuristic
        snapshots.append(
            FeatureSnapshot(
                snapshot_id=(
                    f"fs-lateral-{int(key.start_ts)}-{key.src_ip}"
                ),
                feature_set_version=LATERAL_FEATURE_SET_VERSION,
                window=Window(
                    start=_utc(key.start_ts),
                    end=_utc(key.start_ts + window_sec),
                    size_sec=window_sec,
                ),
                entity=Entity(type="host", src_ip=key.src_ip),
                features=features,
                context={
                    "event_count": len(window_events),
                    "uids": sorted(
                        {event.uid for event in window_events}
                    )[:100],
                },
            )
        )
    return snapshots

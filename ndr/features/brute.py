"""D3 brute-force features over (source host, service) auth windows."""

from __future__ import annotations

import json
import math
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from statistics import fmean
from typing import Iterable, Iterator, Sequence

import numpy as np

from ndr.contracts import Entity, FeatureSnapshot, Window
from ndr.features.conn import interval_cv
from ndr.features.heuristics import brute_contributions, raw_score
from ndr.features.layer0 import (
    LAYER0_ALL_FEATURES,
    Layer0Index,
    zero_layer0_features,
)
from ndr.features.long_window import (
    LONG_WINDOW_CONN_FEATURES,
    LongWindowIndex,
)
from ndr.features.windows import record_window_starts, select_window_pairs, window_type
from ndr.zeek import ConnRecord, iter_conn_jsonl, iter_ftp_jsonl, iter_ssh_jsonl

BRUTE_WINDOW_SECONDS = 300
BRUTE_WINDOW_HOP_SECONDS = 60
BRUTE_MIN_EVENTS = 5
BRUTE_FEATURE_SET_VERSION = "v0.10.0"

BRUTE_FEATURE_NAMES: tuple[str, ...] = (
    "auth_fail_count",
    "auth_fail_ratio",
    "auth_conn_count",
    "auth_unique_dst",
    "auth_interval_cv",
    "auth_bytes_per_attempt",
    "ssh_client_banner_rarity",
    "ftp_530_ratio",
    "auth_fails_before_success",
    "auth_success_after_burst",
    "ssh_unresolved_count",
) + LONG_WINDOW_CONN_FEATURES + LAYER0_ALL_FEATURES

SSH_SERVICE = "ssh"
FTP_SERVICE = "ftp"
FTP_AUTH_COMMANDS = frozenset({"USER", "PASS"})
SUCCESS_BURST_FAILURES = 3
SUCCESS_LOOKBACK_SECONDS = 60.0


@dataclass(frozen=True)
class AuthRecord:
    ts: float
    uid: str
    src_ip: str
    dst_ip: str
    dst_port: int
    service: str
    success: bool
    failed: bool
    attempts: int
    client: str | None
    reply_code: int | None
    orig_bytes: int
    command: str | None = None

    @property
    def failed_attempts(self) -> float:
        """Failed authentication attempts carried by this record.

        Zeek reports ``auth_attempts`` per *connection*: one SSH connection can
        carry many password guesses. Counting a failed connection as one
        attempt undercounts guessing by orders of magnitude, so the failed
        attempts are ``attempts`` minus the one that succeeded (if any).

        FTP commands are single-shot (``USER``/``PASS``): a ``USER`` answered
        with 331 is not a failure and a ``PASS`` answered with 421 is not a
        530, so the per-record failure bit is the only correct source.
        """

        if self.service == FTP_SERVICE:
            return float(self.failed)
        return float(max(0, self.attempts - (1 if self.success else 0)))


def load_auth_records(
    run_dir: Path, *, include_unresolved: bool = False
) -> list[AuthRecord]:
    """Load SSH and FTP auth records from one run directory.

    ``include_unresolved`` keeps SSH sessions for which Zeek reached no
    verdict (``attempts == 0``). Zeek cannot tell a wrong password from a
    closed session with recent OpenSSH, so a whole brute force looks like
    this; the sessions only feed ``ssh_unresolved_count``.

    ``conn.jsonl`` is optional; when present it supplies ``orig_bytes``
    keyed by connection UID. Missing auth logs simply produce no records.
    """
    run_dir = Path(run_dir)
    conn_bytes: dict[str, int] = {}
    conn_path = run_dir / "conn.jsonl"
    if conn_path.is_file():
        for record in iter_conn_jsonl(conn_path):
            conn_bytes[record.uid] = record.orig_bytes

    records: list[AuthRecord] = []
    ssh_path = run_dir / "ssh.jsonl"
    if ssh_path.is_file():
        for record in iter_ssh_jsonl(ssh_path):
            if record.auth_attempts <= 0 and not include_unresolved:
                # A connection that closed before authenticating is not an
                # auth attempt; counting it inflates the benign failure rate.
                continue
            records.append(
                AuthRecord(
                    ts=record.ts,
                    uid=record.uid,
                    src_ip=record.orig_h,
                    dst_ip=record.resp_h,
                    dst_port=record.resp_p,
                    service=SSH_SERVICE,
                    success=record.auth_success,
                    failed=record.auth_attempts > 0 and not record.auth_success,
                    attempts=record.auth_attempts,
                    client=record.client,
                    reply_code=None,
                    orig_bytes=conn_bytes.get(record.uid, 0),
                )
            )

    ftp_path = run_dir / "ftp.jsonl"
    if ftp_path.is_file():
        for record in iter_ftp_jsonl(ftp_path):
            command = (record.command or "").upper() or None
            if command not in FTP_AUTH_COMMANDS:
                # PASV/STOR/SYST/... are not authentication attempts.
                continue
            records.append(
                AuthRecord(
                    ts=record.ts,
                    uid=record.uid,
                    src_ip=record.orig_h,
                    dst_ip=record.resp_h,
                    dst_port=record.resp_p,
                    service=FTP_SERVICE,
                    success=record.reply_code == 230,
                    failed=record.reply_code == 530,
                    attempts=1,
                    client=None,
                    reply_code=record.reply_code,
                    orig_bytes=conn_bytes.get(record.uid, 0),
                    command=command,
                )
            )

    records.sort(key=lambda item: (item.ts, item.src_ip, item.service, item.uid))
    return records


@dataclass(frozen=True)
class AuthKey:
    src_ip: str
    service: str
    start_ts: float


def group_auth_windows(
    records: Iterable[AuthRecord],
    window_sec: int = BRUTE_WINDOW_SECONDS,
    hop_sec: int | None = None,
) -> Iterator[tuple[AuthKey, list[AuthRecord]]]:
    buckets: dict[AuthKey, list[AuthRecord]] = {}
    for record in records:
        for start in record_window_starts(record.ts, window_sec, hop_sec):
            key = AuthKey(
                src_ip=record.src_ip,
                service=record.service,
                start_ts=start,
            )
            buckets.setdefault(key, []).append(record)

    for key in sorted(
        buckets, key=lambda item: (item.start_ts, item.src_ip, item.service)
    ):
        yield key, sorted(buckets[key], key=lambda record: (record.ts, record.uid))


def compute_brute_features(
    records: Sequence[AuthRecord], baseline: "BruteBaselineProfile"
) -> dict[str, float]:
    if not records:
        raise ValueError("cannot compute features for an empty auth window")

    unresolved = sum(1 for record in records if record.attempts <= 0)
    if unresolved:
        records = [record for record in records if record.attempts > 0]
    count = float(len(records))
    failed_attempts = sum(record.failed_attempts for record in records)
    total_attempts = sum(max(0, record.attempts) for record in records)
    total_bytes = sum(max(0, record.orig_bytes) for record in records)
    ssh_records = [record for record in records if record.service == SSH_SERVICE]
    ftp_records = [record for record in records if record.service == FTP_SERVICE]

    if ssh_records:
        rarity = fmean(
            0.0
            if record.client is None
            else -math.log2(baseline.client_freq(record.client))
            for record in ssh_records
        )
    else:
        rarity = 0.0

    ordered = sorted(records, key=lambda item: (item.ts, item.uid))
    by_dst: dict[str, list[AuthRecord]] = {}
    for record in ordered:
        by_dst.setdefault(record.dst_ip, []).append(record)

    fails_before_success = 0.0
    for record in ordered:
        if not record.success:
            continue
        burst = sum(
            other.failed_attempts
            for other in by_dst[record.dst_ip]
            if record.ts - SUCCESS_LOOKBACK_SECONDS <= other.ts <= record.ts
        )
        fails_before_success = max(fails_before_success, burst)

    ftp_attempts = sum(max(0, record.attempts) for record in ftp_records)
    return {
        "auth_fail_count": float(failed_attempts),
        "auth_fail_ratio": (
            failed_attempts / total_attempts if total_attempts > 0 else 0.0
        ),
        "auth_conn_count": count,
        "auth_unique_dst": float(len({record.dst_ip for record in records})),
        "auth_interval_cv": interval_cv([record.ts for record in records]),
        "auth_bytes_per_attempt": total_bytes / max(1, total_attempts),
        "ssh_client_banner_rarity": float(rarity),
        "ftp_530_ratio": (
            sum(record.failed_attempts for record in ftp_records) / ftp_attempts
            if ftp_attempts
            else 0.0
        ),
        "auth_fails_before_success": float(fails_before_success),
        "auth_success_after_burst": (
            1.0 if fails_before_success >= SUCCESS_BURST_FAILURES else 0.0
        ),
        "ssh_unresolved_count": float(unresolved),
    }


def _utc(timestamp: float) -> datetime:
    return datetime.fromtimestamp(timestamp, tz=timezone.utc)


def _conn_view(record: AuthRecord) -> ConnRecord:
    """Connection shape of one auth event for the long-window index.

    D3 loads auth records, not ``conn.log``: the long view needs only the
    source, destination, service port and success/failure, all of which the
    auth record carries.
    """

    return ConnRecord(
        ts=record.ts,
        uid=record.uid,
        orig_h=record.src_ip,
        orig_p=0,
        resp_h=record.dst_ip,
        resp_p=record.dst_port,
        proto="tcp",
        service=record.service,
        duration=None,
        orig_bytes=record.orig_bytes,
        resp_bytes=0,
        orig_pkts=0,
        resp_pkts=0,
        conn_state="S0" if record.failed else "SF",
        history=None,
    )


def build_brute_snapshots(
    records: Iterable[AuthRecord],
    baseline: "BruteBaselineProfile",
    min_events: int = BRUTE_MIN_EVENTS,
    window_sec: int = BRUTE_WINDOW_SECONDS,
    hop_sec: int = BRUTE_WINDOW_HOP_SECONDS,
    limit: int | None = None,
    seed: int = 0,
    stats: dict | None = None,
    layer0: Layer0Index | None = None,
) -> list[FeatureSnapshot]:
    snapshots: list[FeatureSnapshot] = []
    all_records = list(records)
    long_window = LongWindowIndex(
        _conn_view(record) for record in all_records
    )
    long_window_cache: dict[tuple[str, float], dict[str, float]] = {}
    pairs, total = select_window_pairs(
        (
            pair
            for pair in group_auth_windows(
                all_records, window_sec=window_sec, hop_sec=hop_sec
            )
            if len(pair[1]) >= min_events
        ),
        limit,
        seed,
    )
    if stats is not None:
        stats["total_windows"] = total
    for key, window_records in pairs:
        start = key.start_ts
        end_ts = start + window_sec
        features = compute_brute_features(window_records, baseline)
        cached = long_window_cache.get((key.src_ip, end_ts))
        if cached is None:
            cached = long_window.features(key.src_ip, end_ts=end_ts)
            long_window_cache[(key.src_ip, end_ts)] = cached
        features.update(cached)
        heuristic = raw_score(brute_contributions(features))
        features.update(
            layer0.features(key.src_ip, start=start, end=end_ts)
            if layer0 is not None
            else zero_layer0_features()
        )
        features["l0_heuristic"] = heuristic
        snapshots.append(
            FeatureSnapshot(
                snapshot_id=(
                    f"fs-brute-{int(start)}-{window_sec}-{key.src_ip}-{key.service}"
                ),
                feature_set_version=BRUTE_FEATURE_SET_VERSION,
                window=Window(
                    start=_utc(start),
                    end=_utc(start + window_sec),
                    size_sec=window_sec,
                    type=window_type(window_sec, hop_sec),
                ),
                entity=Entity(src_ip=key.src_ip),
                features=features,
                context={
                    "service": key.service,
                    "auth_events": len(window_records),
                    "uids": sorted({record.uid for record in window_records})[:100],
                },
            )
        )
    return snapshots


@dataclass
class BruteBaselineProfile:
    feature_set_version: str
    client_counts: dict[str, int]
    total_auth: int
    feature_mean: dict[str, float] = field(default_factory=dict)
    feature_std: dict[str, float] = field(default_factory=dict)

    def client_freq(self, client: str) -> float:
        denominator = self.total_auth + len(self.client_counts)
        if denominator <= 0:
            return 1.0
        return (self.client_counts.get(client, 0) + 1) / denominator

    def to_json(self) -> dict:
        return {
            "feature_set_version": self.feature_set_version,
            "client_counts": dict(sorted(self.client_counts.items())),
            "total_auth": self.total_auth,
            "feature_mean": dict(self.feature_mean),
            "feature_std": dict(self.feature_std),
        }

    @classmethod
    def from_json(cls, data: dict) -> "BruteBaselineProfile":
        return cls(
            feature_set_version=str(data["feature_set_version"]),
            client_counts={
                str(name): int(count)
                for name, count in data.get("client_counts", {}).items()
            },
            total_auth=int(data.get("total_auth", 0)),
            feature_mean={
                key: float(value)
                for key, value in data.get("feature_mean", {}).items()
            },
            feature_std={
                key: float(value)
                for key, value in data.get("feature_std", {}).items()
            },
        )


def build_raw_brute_profile(
    records: Iterable[AuthRecord],
) -> BruteBaselineProfile:
    client_counts: dict[str, int] = {}
    total = 0
    for record in records:
        total += 1
        if record.service == SSH_SERVICE and record.client:
            client_counts[record.client] = (
                client_counts.get(record.client, 0) + 1
            )
    return BruteBaselineProfile(
        feature_set_version=BRUTE_FEATURE_SET_VERSION,
        client_counts=client_counts,
        total_auth=total,
    )


def finalize_brute_profile(
    profile: BruteBaselineProfile, snapshots: Sequence[FeatureSnapshot]
) -> BruteBaselineProfile:
    if not snapshots:
        raise ValueError("finalize_brute_profile requires at least one snapshot")
    names = list(snapshots[0].features.keys())
    for name in names:
        values = np.asarray(
            [snapshot.features[name] for snapshot in snapshots], dtype=float
        )
        profile.feature_mean[name] = float(np.mean(values))
        std = float(np.std(values, ddof=0))
        profile.feature_std[name] = std if std > 0.0 else 1.0
    return profile


def save_brute_profile(profile: BruteBaselineProfile, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(profile.to_json(), indent=2, sort_keys=True), encoding="utf-8"
    )


def load_brute_profile(path: Path) -> BruteBaselineProfile:
    return BruteBaselineProfile.from_json(
        json.loads(path.read_text(encoding="utf-8"))
    )

"""Baseline profile for rarity and novelty features."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Sequence

import numpy as np

from ndr.contracts import FeatureSnapshot
from ndr.zeek import ConnRecord

#: A destination is a *first contact* again after this quiet period.
FIRST_CONTACT_HORIZON_SECONDS = 86400.0


@dataclass
class BaselineProfile:
    feature_set_version: str
    port_counts: dict[int, int]
    total_conns: int
    num_ports: int
    host_pairs: set[str]
    dst_host_counts: dict[str, int] = field(default_factory=dict)
    feature_mean: dict[str, float] = field(default_factory=dict)
    feature_std: dict[str, float] = field(default_factory=dict)
    # First-contact outcomes on the benign corpus, the only environment
    # variable TRW needs (Jung et al., S&P 2004): a filtered network has a
    # different benign first-contact success rate.
    first_contact_failures: int = 0
    first_contact_observations: int = 0
    _dst_source_index: dict[str, set[str]] | None = field(
        default=None, repr=False, compare=False
    )

    def dst_source_fanout(self, host: str) -> int:
        """Distinct originators that contacted ``host`` in the baseline.

        Counts the ``orig_h`` values on baseline connections, including
        external originators on inbound connection records; it is not a count
        of internal assets. Derived lazily from ``host_pairs`` so the
        serialized profile keeps its shape. C2 destinations are typically
        contacted by one originator; shared infrastructure (NTP, updates,
        monitoring, CDNs) is contacted by many and is a benign periodic-service
        candidate.
        """

        if self._dst_source_index is None:
            index: dict[str, set[str]] = {}
            for pair in self.host_pairs:
                src, dst = pair.split("|", 1)
                index.setdefault(dst, set()).add(src)
            self._dst_source_index = index
        return len(self._dst_source_index.get(host, ()))

    def port_freq(self, port: int) -> float:
        denominator = self.total_conns + self.num_ports
        if denominator <= 0:
            return 1.0
        return (self.port_counts.get(port, 0) + 1) / denominator

    def first_contact_success(self, default: float = 0.8) -> float:
        """Benign first-contact success probability, clamped to ``0.5..0.95``."""

        if self.first_contact_observations <= 0:
            return default
        success = 1.0 - (
            self.first_contact_failures / self.first_contact_observations
        )
        return min(0.95, max(0.5, success))

    def dst_host_freq(self, host: str) -> float:
        denominator = self.total_conns + len(self.dst_host_counts)
        if denominator <= 0:
            return 1.0
        return (self.dst_host_counts.get(host, 0) + 1) / denominator

    def to_json(self) -> dict:
        return {
            "feature_set_version": self.feature_set_version,
            "port_counts": {str(port): count for port, count in sorted(self.port_counts.items())},
            "total_conns": self.total_conns,
            "num_ports": self.num_ports,
            "host_pairs": sorted(self.host_pairs),
            "dst_host_counts": dict(sorted(self.dst_host_counts.items())),
            "feature_mean": dict(self.feature_mean),
            "feature_std": dict(self.feature_std),
            "first_contact_failures": self.first_contact_failures,
            "first_contact_observations": self.first_contact_observations,
        }

    @classmethod
    def from_json(cls, data: dict) -> "BaselineProfile":
        return cls(
            feature_set_version=str(data["feature_set_version"]),
            port_counts={int(port): int(count) for port, count in data["port_counts"].items()},
            total_conns=int(data["total_conns"]),
            num_ports=int(data["num_ports"]),
            host_pairs=set(data["host_pairs"]),
            dst_host_counts={
                str(host): int(count)
                for host, count in data.get("dst_host_counts", {}).items()
            },
            feature_mean={key: float(value) for key, value in data.get("feature_mean", {}).items()},
            feature_std={key: float(value) for key, value in data.get("feature_std", {}).items()},
            first_contact_failures=int(data.get("first_contact_failures", 0)),
            first_contact_observations=int(data.get("first_contact_observations", 0)),
        )


def build_raw_profile(records: Iterable[ConnRecord]) -> BaselineProfile:
    from ndr.features.conn import FEATURE_SET_VERSION, is_failed_conn

    port_counts: dict[int, int] = {}
    dst_host_counts: dict[str, int] = {}
    host_pairs: set[str] = set()
    last_seen: dict[str, dict[str, float]] = {}
    first_contact_failures = 0
    first_contact_observations = 0
    total = 0
    for record in records:
        port_counts[record.resp_p] = port_counts.get(record.resp_p, 0) + 1
        dst_host_counts[record.resp_h] = dst_host_counts.get(record.resp_h, 0) + 1
        host_pairs.add(f"{record.orig_h}|{record.resp_h}")
        per_source = last_seen.get(record.orig_h)
        if per_source is None:
            per_source = {}
            last_seen[record.orig_h] = per_source
        previous = per_source.get(record.resp_h)
        if (
            previous is None
            or record.ts - previous > FIRST_CONTACT_HORIZON_SECONDS
        ):
            first_contact_observations += 1
            if is_failed_conn(record):
                first_contact_failures += 1
        per_source[record.resp_h] = record.ts
        total += 1
    return BaselineProfile(
        feature_set_version=FEATURE_SET_VERSION,
        port_counts=port_counts,
        total_conns=total,
        num_ports=len(port_counts),
        host_pairs=host_pairs,
        dst_host_counts=dst_host_counts,
        first_contact_failures=first_contact_failures,
        first_contact_observations=first_contact_observations,
    )


def finalize_profile(
    profile: BaselineProfile, snapshots: Sequence[FeatureSnapshot]
) -> BaselineProfile:
    if not snapshots:
        raise ValueError("finalize_profile requires at least one snapshot")
    names = list(snapshots[0].features.keys())
    for name in names:
        values = np.asarray([snapshot.features[name] for snapshot in snapshots], dtype=float)
        profile.feature_mean[name] = float(np.mean(values))
        std = float(np.std(values, ddof=0))
        profile.feature_std[name] = std if std > 0.0 else 1.0
    return profile


def save_profile(profile: BaselineProfile, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(profile.to_json(), indent=2, sort_keys=True), encoding="utf-8")


def load_profile(path: Path) -> BaselineProfile:
    return BaselineProfile.from_json(json.loads(path.read_text(encoding="utf-8")))

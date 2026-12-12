"""Build the daily lab run manifest from the day's attack labels.

The function is pure so the hour splitting and the attack exclusion window can
be tested without a lab: ``daily.sh`` calls it through ``ndr labgen
day-manifest`` after the day's captures have been replayed and prepared.
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path

from ndr.contracts import GroundTruthRun
from ndr.labgen.benign import LAB_GUESTS

DAY_SECONDS = 86_400.0
HOUR_SECONDS = 3600.0
# An attack contaminates a benign window when it is within five minutes of it.
ATTACK_MARGIN = 300.0
RUN_ID_UNSAFE = re.compile(r"[^A-Za-z0-9._-]+")

# LAN hosts that get one benign run per hour (the attacker has no benign
# generator, but the collection manifest still covers its hour windows).
LAN_HOSTS: dict[str, str] = {
    "victim": LAB_GUESTS["victim"].address,
    "service": LAB_GUESTS["service"].address,
    "client1": LAB_GUESTS["client1"].address,
    "client2": LAB_GUESTS["client2"].address,
    "client3": LAB_GUESTS["client3"].address,
    "windows": LAB_GUESTS["windows"].address,
    "attacker": LAB_GUESTS["attacker"].address,
}


def _utc(timestamp: float) -> datetime:
    return datetime.fromtimestamp(timestamp, UTC)


def _hour_overlaps(
    hour_start: float, hour_end: float, attack: GroundTruthRun
) -> bool:
    window_start = attack.start_ts.timestamp() - ATTACK_MARGIN
    window_end = attack.end_ts.timestamp() + ATTACK_MARGIN
    return hour_start < window_end and hour_end > window_start


def _safe(value: str) -> str:
    return RUN_ID_UNSAFE.sub("-", value).strip("-") or "host"


def build_day_manifest(
    day: str,
    labels: Sequence[GroundTruthRun],
    hosts: Mapping[str, str],
    *,
    hours: Sequence[int] | None = None,
) -> list[GroundTruthRun]:
    """Return one-hour benign runs per host plus the day's attack runs.

    ``day`` is an ISO date (``today``/``yesterday`` are accepted too). Hours
    overlapping an attack window by five minutes are dropped **only for that
    attack's attacker/victim hosts**; all other hosts keep the hour. ``hours``
    restricts the split for partial collection days (a normal day passes all
    0-23).
    """

    from ndr.labgen.day import day_start_for

    day_start = day_start_for(day)
    day_date = datetime.fromtimestamp(day_start).date().isoformat()
    selected_hours = list(range(24)) if hours is None else list(hours)
    attacks = [label for label in labels if label.kind == "attack"]

    runs: list[GroundTruthRun] = []
    for name, address in hosts.items():
        for hour in selected_hours:
            start = day_start + hour * HOUR_SECONDS
            end = start + HOUR_SECONDS
            blocked = any(
                address in {attack.attacker_ip, attack.victim_ip}
                and _hour_overlaps(start, end, attack)
                for attack in attacks
            )
            if blocked:
                continue
            run_id = f"benign-{day_date}-{_safe(name)}-{hour:02d}"
            runs.append(
                GroundTruthRun(
                    run_id=run_id,
                    scenario="benign",
                    kind="benign",
                    variant="daily",
                    start_ts=_utc(start),
                    end_ts=_utc(end),
                    attacker_ip=None,
                    victim_ip=address,
                    tool="labgen",
                    source="lab-v3",
                    expected_detection=[],
                    notes="",
                    environment="pve",
                )
            )

    runs.extend(attacks)
    return runs


def labels_from_file(path: Path) -> list[GroundTruthRun]:
    """Load a labels file for the daily manifest (empty when absent)."""

    from ndr.lab import load_lab_manifest

    path = Path(path)
    if not path.is_file():
        return []
    return load_lab_manifest(path)

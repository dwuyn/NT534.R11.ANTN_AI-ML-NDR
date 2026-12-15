"""Build the daily lab run manifest from the day's attack labels.

The function is pure so the hour splitting and the attack exclusion window can
be tested without a lab: ``daily.sh`` calls it through ``ndr labgen
day-manifest`` after the day's captures have been replayed and prepared.
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping, Sequence
from bisect import bisect_left
from datetime import UTC, date, datetime, timedelta
from pathlib import Path

from ndr.contracts import GroundTruthRun
from ndr.labgen.benign import LAB_GUESTS

DAY_SECONDS = 86_400.0
HOUR_SECONDS = 3600.0
# A capture modified this recently is still being written; the day must not be
# replayed until the file is closed.
OPEN_CAPTURE_SECONDS = 600.0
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
    failed: Sequence[GroundTruthRun] = (),
) -> list[GroundTruthRun]:
    """Return one-hour benign runs per host plus the day's attack runs.

    ``day`` is an ISO date (``today``/``yesterday`` are accepted too). Hours
    overlapping an attack window by five minutes are dropped **only for that
    attack's attacker/victim hosts**; all other hosts keep the hour. Failed
    unlabelled runs (``failed_exit=`` notes) quarantine the same hosts/window
    but are never emitted as labelled attacks. ``hours`` restricts the split
    for partial collection days (a normal day passes all 0-23).
    """

    from ndr.labgen.day import day_start_for

    day_start = day_start_for(day)
    day_date = datetime.fromtimestamp(day_start).date().isoformat()
    selected_hours = list(range(24)) if hours is None else list(hours)
    attacks = [label for label in labels if label.kind == "attack"]
    labelled_ids = {label.run_id for label in labels}
    exclusions = list(attacks)
    exclusions.extend(
        run
        for run in failed
        if run.kind == "attack"
        and run.run_id not in labelled_ids
        and "failed_exit=" in (run.notes or "")
    )

    runs: list[GroundTruthRun] = []
    for name, address in hosts.items():
        for hour in selected_hours:
            start = day_start + hour * HOUR_SECONDS
            end = start + HOUR_SECONDS
            blocked = any(
                address in {attack.attacker_ip, attack.victim_ip}
                and _hour_overlaps(start, end, attack)
                for attack in exclusions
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


def _keep_record(record: dict, host_ip: str, host_ips: set[str]) -> bool:
    """Return whether a prepared record belongs to this benign host's run.

    Zeek records carry ``id.orig_h``. Suricata ``eve`` records carry
    ``src_ip``/``dest_ip``; they belong to the source host's run, and an alert
    whose source is not a lab host belongs to the destination host's run so it
    is still represented exactly once.
    """

    if "id.orig_h" in record:
        return record.get("id.orig_h") == host_ip
    source = record.get("src_ip")
    if source is None:
        return False
    if source == host_ip:
        return True
    return (
        record.get("event_type") == "alert"
        and record.get("dest_ip") == host_ip
        and source not in host_ips
    )


def slice_benign_run(
    run_dir: Path, host_ip: str, *, host_ips: set[str] | None = None
) -> int:
    """Keep only records originated by ``host_ip`` in a prepared benign run.

    ``prepare_lab_runs`` slices by time only, so the seven per-host windows of
    one hour share the whole hour's traffic (including an attack flow). Keeping
    records with ``id.orig_h`` equal to the run's host makes every flow appear
    in exactly one benign run, and attack traffic only in the attacker's run
    (which the manifest drops around the attack window).
    """

    run_dir = Path(run_dir)
    peers = set(host_ips or (host_ip,))
    kept_total = 0
    for path in sorted(run_dir.glob("*.jsonl")):
        kept: list[str] = []
        for line in path.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                continue
            if _keep_record(record, host_ip, peers):
                kept.append(line)
        path.write_text(
            "\n".join(kept) + ("\n" if kept else ""), encoding="utf-8"
        )
        kept_total += len(kept)
    return kept_total


def slice_benign_runs(
    prepared: Sequence[Path], runs: Sequence[GroundTruthRun]
) -> dict[str, int]:
    """Apply :func:`slice_benign_run` to every benign run; return counts."""

    by_id = {path.name: Path(path) for path in prepared}
    host_ips = {
        run.victim_ip
        for run in runs
        if run.kind == "benign" and run.victim_ip
    }
    counts: dict[str, int] = {}
    for run in runs:
        if run.kind != "benign" or not run.victim_ip:
            continue
        path = by_id.get(run.run_id)
        if path is None:
            continue
        counts[run.run_id] = slice_benign_run(
            path, run.victim_ip, host_ips=host_ips
        )
    return counts


def filter_runs_with_conn(
    runs: Sequence[GroundTruthRun], times: Sequence[float]
) -> tuple[list[GroundTruthRun], list[str]]:
    """Drop windows without conn events; report attack windows that are empty.

    Attack runs must never be dropped silently: the caller fails the day when
    ``missing_attacks`` is non-empty.
    """

    ordered = sorted(times)
    kept: list[GroundTruthRun] = []
    missing_attacks: list[str] = []
    for run in runs:
        start = bisect_left(ordered, run.start_ts.timestamp())
        end = bisect_left(ordered, run.end_ts.timestamp())
        if end > start:
            kept.append(run)
        elif run.kind == "attack":
            missing_attacks.append(run.run_id)
    return kept, missing_attacks


def pending_days(
    pcap_root: Path,
    runs_root: Path,
    today: date,
    window: int = 7,
) -> list[date]:
    """Days in ``[today-window, today-1]`` that still need a prepared run.

    A day is pending when it has at least one capture under
    ``pcap/{internal,external}`` and either no ``runs/<day>`` directory or a
    ``runs/<day>`` without ``qc.json``. Days whose captures are all still open
    (modified within :data:`OPEN_CAPTURE_SECONDS`) are skipped so an in-flight
    capture is never replayed; one closed file is enough to consider the day.
    """

    first = today - timedelta(days=window)
    last = today - timedelta(days=1)
    cutoff = datetime.now(UTC).timestamp() - OPEN_CAPTURE_SECONDS
    captures: dict[date, list[Path]] = {}
    for stream in ("internal", "external"):
        directory = pcap_root / stream
        for path in sorted(directory.glob("*.pcap*")):
            try:
                file_day = date(
                    int(path.name[0:4]),
                    int(path.name[4:6]),
                    int(path.name[6:8]),
                )
            except ValueError:
                continue
            if first <= file_day <= last:
                captures.setdefault(file_day, []).append(path)

    pending: list[date] = []
    for file_day in sorted(captures):
        if (runs_root / file_day.isoformat() / "qc.json").is_file():
            continue
        closed = False
        for path in captures[file_day]:
            try:
                if path.stat().st_mtime <= cutoff:
                    closed = True
                    break
            except OSError:
                continue
        if closed:
            pending.append(file_day)
    return pending


def retention_candidates(
    pcap_root: Path,
    raw_root: Path,
    qc_history_root: Path,
    day: str,
) -> list[Path]:
    """Uncompressed captures safe to compress under R34.

    Only days strictly earlier than ``day`` qualify; every captured hour of
    that day must have a ``.complete`` replay marker and the day must have a QC
    history entry. The day being processed is never touched.
    """

    target = date.fromisoformat(day)
    candidates: list[Path] = []
    by_day: dict[date, list[Path]] = {}
    for directory in (pcap_root / "internal", pcap_root / "external"):
        for path in sorted(directory.glob("*.pcap")):
            try:
                file_day = datetime.strptime(
                    path.name[:8], "%Y%m%d"
                ).date()
            except ValueError:
                continue
            if file_day >= target:
                continue
            by_day.setdefault(file_day, []).append(path)

    for file_day, files in sorted(by_day.items()):
        hours = {path.name[9:11] for path in files}
        raw_day = raw_root / file_day.isoformat()
        if not all(
            (raw_day / hour / ".complete").is_file() for hour in hours
        ):
            continue
        history = qc_history_root / f"{file_day.isoformat()}.jsonl"
        if not history.is_file() or history.stat().st_size == 0:
            continue
        candidates.extend(files)
    return candidates


def labels_from_file(path: Path) -> list[GroundTruthRun]:
    """Load a labels file for the daily manifest (empty when absent)."""

    from ndr.lab import load_lab_manifest

    path = Path(path)
    if not path.is_file():
        return []
    return load_lab_manifest(path)


def failed_runs_from_attack_root(
    attack_root: Path,
    *,
    day_start: float,
    labelled_ids: set[str] | None = None,
) -> list[GroundTruthRun]:
    """Load unlabelled failed runs kept under the attack root for one day."""

    root = Path(attack_root)
    if not root.is_dir():
        return []
    labelled = labelled_ids or set()
    day_end = day_start + DAY_SECONDS
    failed: list[GroundTruthRun] = []
    for path in sorted(root.glob("*/run.json")):
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        notes = payload.get("notes") or ""
        if "failed_exit=" not in notes:
            continue
        run_id = payload.get("run_id") or path.parent.name
        if run_id in labelled:
            continue
        payload["run_id"] = run_id
        try:
            run = GroundTruthRun.model_validate(payload)
        except ValueError:
            continue
        start = run.start_ts.timestamp()
        if day_start <= start < day_end:
            failed.append(run)
    return failed

"""Synthetic run builders shared by the two-component lab tests.

The lab-v3 corpus does not exist yet, so these helpers build tiny prepared
runs in the same shape the real pipeline produces. Snapshots are always built
through the detector builders, never hand-written dicts, so feature order and
the long-window/layer-0 merge are exercised.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

from ndr.contracts import GroundTruthRun
from ndr.lab import train_lab_detector
from ndr.splits import RunSplit
from ndr.two_component import snapshots_for_run

BASE_TS = 1770000000.0
BENIGN_SRC = "10.77.0.11"
ATTACK_SRC = "10.88.0.20"
VICTIM = "10.77.0.10"
RESOLVER = "10.77.0.30"
RUN_SECONDS = 1800
DAY_SECONDS = 93600.0


def _iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, UTC).isoformat()


def _conn(ts, uid, src, dst, port, *, state="SF", history="ShADadFf", service="ssl"):
    return {
        "ts": ts,
        "uid": uid,
        "id.orig_h": src,
        "id.orig_p": 40000 + abs(hash(uid)) % 20000,
        "id.resp_h": dst,
        "id.resp_p": port,
        "proto": "tcp",
        "service": service,
        "duration": 0.1,
        "orig_bytes": 100,
        "resp_bytes": 200,
        "orig_pkts": 3,
        "resp_pkts": 3,
        "conn_state": state,
        "history": history,
    }


def _events(
    detector: str,
    start: float,
    duration: float,
    attack: bool,
    step: float | None,
    source: str | None = None,
    same_query: bool = False,
):
    out: dict[str, list[dict]] = {
        key: []
        for key in ("conn", "ssh", "dns", "smb_mapping", "smb_files", "dce_rpc")
    }
    src = source or (ATTACK_SRC if attack else BENIGN_SRC)
    if detector in ("D2", "D5"):
        interval = step or (30.0 if not attack else 10.0)
        t = start
        index = 0
        while t < start + duration:
            if detector == "D2" and attack:
                dst = f"10.77.0.{(index % 200) + 1}"
                out["conn"].append(
                    _conn(
                        t,
                        f"C{index}",
                        src,
                        dst,
                        1 + (index * 7) % 10000,
                        state="S0",
                        history="S",
                        service=None,
                    )
                )
            else:
                out["conn"].append(_conn(t, f"C{index}", src, VICTIM, 443))
            t += interval
            index += 1
    if detector == "D3":
        interval = step or (60.0 if not attack else 30.0)
        t = start
        index = 0
        while t < start + duration:
            out["ssh"].append(
                {
                    "ts": t,
                    "uid": f"S{index}",
                    "id.orig_h": src,
                    "id.orig_p": 40000 + index % 1000,
                    "id.resp_h": VICTIM,
                    "id.resp_p": 22,
                    "auth_success": not attack,
                    "auth_attempts": 1 if not attack else 3,
                    "client": "ssh",
                }
            )
            t += interval
            index += 1
    if detector == "D7":
        interval = step or 30.0
        t = start
        index = 0
        while t < start + duration:
            if same_query:
                label = "svc.example.com"
            elif attack:
                label = f"{'a' * 30}{index:04d}.exfil.lab"
            else:
                label = f"svc{index % 10}.example.com"
            out["dns"].append(
                {
                    "ts": t,
                    "uid": f"D{index}",
                    "id.orig_h": src,
                    "id.orig_p": 53000 + index % 1000,
                    "id.resp_h": RESOLVER,
                    "id.resp_p": 53,
                    "proto": "udp",
                    "query": label,
                    "qtype_name": "A",
                    "rcode_name": "NOERROR",
                    "answers": ["198.51.100.10"],
                    "ttls": [60],
                }
            )
            t += interval
            index += 1
    if detector == "D6":
        interval = step or 60.0
        t = start
        index = 0
        while t < start + duration:
            path = "\\\\10.77.0.10\\ADMIN$" if attack else "\\\\10.77.0.10\\share"
            out["smb_mapping"].append(
                {
                    "ts": t,
                    "uid": f"M{index}",
                    "id.orig_h": src,
                    "id.orig_p": 40000 + index % 1000,
                    "id.resp_h": VICTIM,
                    "id.resp_p": 445,
                    "path": path,
                    "service": "SMB",
                }
            )
            if attack:
                out["smb_files"].append(
                    {
                        "ts": t + 1,
                        "uid": f"F{index}",
                        "id.orig_h": src,
                        "id.orig_p": 40001 + index % 1000,
                        "id.resp_h": VICTIM,
                        "id.resp_p": 445,
                        "action": "write",
                        "path": "\\\\10.77.0.10\\ADMIN$",
                        "name": "svc.exe",
                        "size": 2048,
                    }
                )
                out["dce_rpc"].append(
                    {
                        "ts": t + 2,
                        "uid": f"R{index}",
                        "id.orig_h": src,
                        "id.orig_p": 40002 + index % 1000,
                        "id.resp_h": VICTIM,
                        "id.resp_p": 445,
                        "endpoint": "svcctl",
                        "operation": "CreateServiceW",
                        "named_pipe": "\\svcctl",
                    }
                )
            t += interval
            index += 1
    return out


_SCENARIOS = {
    "D2": "port_scan",
    "D3": "brute_force",
    "D5": "c2_beaconing",
    "D6": "lateral_movement",
    "D7": "dns_tunneling",
}


def write_run(
    root: Path,
    run_id: str,
    detector: str,
    *,
    kind: str,
    variant: str,
    start: float,
    duration: float,
    attack: bool = False,
    step: float | None = None,
    source: str | None = None,
    same_query: bool = False,
) -> Path:
    run_dir = Path(root) / run_id
    run_dir.mkdir(parents=True)
    scenario = _SCENARIOS[detector] if attack else "benign"
    run = GroundTruthRun(
        run_id=run_id,
        scenario=scenario,
        kind=kind,
        variant=variant,
        start_ts=_iso(start),
        end_ts=_iso(start + duration),
        attacker_ip=ATTACK_SRC if attack else None,
        victim_ip=VICTIM,
        tool="synthetic_lab",
        source="lab-v3",
        expected_detection=[detector] if attack else [],
        notes="",
    )
    (run_dir / "run.json").write_text(run.model_dump_json(), encoding="utf-8")
    for name, events in _events(
        detector, start, duration, attack, step, source, same_query
    ).items():
        (run_dir / f"{name}.jsonl").write_text(
            "".join(json.dumps(event) + "\n" for event in events),
            encoding="utf-8",
        )
    return run_dir


def build_training_corpus(
    root: Path,
    detector: str,
    *,
    sparse_calibration: bool = False,
) -> tuple[list[Path], list[Path], list[Path]]:
    """Two benign train runs, two attack variants and two calibration runs."""

    root = Path(root)
    benign = [
        write_run(
            root,
            f"{detector}-bt{index}",
            detector,
            kind="benign",
            variant="browsing",
            start=BASE_TS + index * 4000,
            duration=RUN_SECONDS,
        )
        for index in range(2)
    ]
    attacks = [
        write_run(
            root,
            f"{detector}-at{index}",
            detector,
            kind="attack",
            variant=f"variant-{index}",
            start=BASE_TS + 10000 + index * 4000,
            duration=RUN_SECONDS,
            attack=True,
        )
        for index in range(2)
    ]
    calibration = [
        write_run(
            root,
            f"{detector}-bc{index}",
            detector,
            kind="benign",
            variant="browsing",
            start=BASE_TS + 86400 + index * DAY_SECONDS,
            duration=DAY_SECONDS,
        )
        for index in range(2)
    ]
    if sparse_calibration:
        calibration.append(
            write_run(
                root,
                f"{detector}-sparse",
                detector,
                kind="benign",
                variant="browsing",
                start=BASE_TS + 300000,
                duration=DAY_SECONDS,
                step=30.0 if detector == "D7" else 180.0,
                same_query=detector == "D7",
            )
        )
    return benign, attacks, calibration


def train_detector_fixture(
    out_dir: Path,
    detector: str,
    *,
    sparse_calibration: bool = False,
    fp_budget_per_day: float = 1.0,
):
    root = Path(out_dir) / "runs"
    benign, attacks, calibration = build_training_corpus(
        root, detector, sparse_calibration=sparse_calibration
    )
    split = RunSplit(train=benign + attacks, calibration=calibration, report=[])
    return train_lab_detector(
        detector,
        split,
        Path(out_dir),
        fp_budget_per_day=fp_budget_per_day,
    )


def write_target_runs(root: Path, detector: str, run_ids: tuple[str, ...]) -> list[Path]:
    root = Path(root)
    return [
        write_run(
            root,
            run_id,
            detector,
            kind="benign",
            variant="target",
            start=BASE_TS + 400000 + index * DAY_SECONDS,
            duration=DAY_SECONDS,
            source=f"10.77.0.{20 + index}",
        )
        for index, run_id in enumerate(run_ids)
    ]


def run_snapshots(model_dir: Path, detector: str, run_id: str, runs_root: Path):
    return snapshots_for_run(detector, model_dir, Path(runs_root) / run_id)

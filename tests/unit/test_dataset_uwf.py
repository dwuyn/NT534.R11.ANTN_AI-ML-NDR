from __future__ import annotations

import csv
import json
from datetime import UTC, datetime
from pathlib import Path

from ndr.contracts import GroundTruthRun
from ndr.datasets import D1_UWF_BENIGN_RUNS, _d1_runs, _prepare_uwf
from ndr.features.baseline import build_raw_profile
from ndr.features.scan import build_scan_snapshots
from ndr.lab import prepare_lab_runs
from ndr.splits import observed_days, ordered_split
from ndr.zeek import iter_conn_jsonl

HEADERS = [
    "community_id",
    "conn_state",
    "duration",
    "history",
    "src_ip_zeek",
    "src_port_zeek",
    "dest_ip_zeek",
    "dest_port_zeek",
    "local_orig",
    "local_resp",
    "missed_bytes",
    "orig_bytes",
    "orig_ip_bytes",
    "orig_pkts",
    "proto",
    "resp_bytes",
    "resp_ip_bytes",
    "resp_pkts",
    "service",
    "ts",
    "uid",
    "datetime",
    "label_tactic",
    "label_technique",
    "label_binary",
    "label_cve",
]


def _write_csv(path: Path, rows: list[dict[str, str]]) -> None:
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=HEADERS)
        writer.writeheader()
        writer.writerows(rows)


def _row(ts: str, uid: str, tactic: str, binary: str) -> dict[str, str]:
    return {
        "community_id": "1:test",
        "conn_state": "S0",
        "duration": "",
        "history": "D",
        "src_ip_zeek": "10.0.0.1",
        "src_port_zeek": "40000",
        "dest_ip_zeek": "10.0.0.2",
        "dest_port_zeek": "80",
        "local_orig": "true",
        "local_resp": "false",
        "missed_bytes": "0",
        "orig_bytes": "10",
        "orig_ip_bytes": "20",
        "orig_pkts": "1",
        "proto": "tcp",
        "resp_bytes": "0",
        "resp_ip_bytes": "0",
        "resp_pkts": "0",
        "service": "",
        "ts": ts,
        "uid": uid,
        "datetime": "",
        "label_tactic": tactic,
        "label_technique": "T1595" if tactic != "none" else "none",
        "label_binary": binary,
        "label_cve": "none",
    }


def test_uwf_conversion_dedup_and_runs(tmp_path: Path) -> None:
    benign = tmp_path / "uwf" / "Benign"
    recon = tmp_path / "uwf" / "Reconnaissance"
    benign.mkdir(parents=True)
    recon.mkdir(parents=True)
    _write_csv(
        benign / "part.csv",
        [
            _row("1000", "b1", "none", "False"),
            _row("1001", "b2", "none", "False"),
            _row("1001", "b2", "none", "False"),
        ],
    )
    _write_csv(
        recon / "part.csv",
        [
            _row(str(1000 + index), f"r{index}", "Reconnaissance", "True")
            for index in range(12)
        ],
    )

    data = _prepare_uwf(tmp_path)

    raw_lines = [
        json.loads(line)
        for line in (data.raw_root / "conn.log").read_text(encoding="utf-8").splitlines()
        if line
    ]
    assert len(raw_lines) == 14
    assert len(data.benign_runs) == 1
    assert len(data.attack_runs) == 1
    attack = data.attack_runs[0]
    assert attack.kind == "attack"
    assert attack.scenario == "port_scan"
    assert attack.attacker_ip == "10.0.0.1"
    assert attack.expected_detection == ["D2"]


def _run_stub(run_id: str, seconds: int) -> GroundTruthRun:
    start = 1_800_000_000.0
    return GroundTruthRun(
        run_id=run_id,
        scenario="benign",
        kind="benign",
        variant="test",
        start_ts=datetime.fromtimestamp(start, tz=UTC),
        end_ts=datetime.fromtimestamp(start + seconds, tz=UTC),
        tool="test",
    )


def _write_run_manifest(root: Path, run: GroundTruthRun) -> None:
    run_dir = root / run.run_id
    run_dir.mkdir(parents=True)
    (run_dir / "run.json").write_text(run.model_dump_json(), encoding="utf-8")


def test_d1_corpus_calibration_quarter_covers_two_over_fp_days(
    tmp_path: Path,
) -> None:
    benign = tmp_path / "uwf" / "Benign"
    recon = tmp_path / "uwf" / "Reconnaissance"
    benign.mkdir(parents=True)
    recon.mkdir(parents=True)
    _write_csv(
        benign / "part.csv",
        [
            _row(str(index * 600), f"b{index}", "none", "False")
            for index in range(D1_UWF_BENIGN_RUNS + 5)
        ],
    )
    _write_csv(
        recon / "part.csv",
        [
            _row(str(1000 + index), f"r{index}", "Reconnaissance", "True")
            for index in range(12)
        ],
    )

    uwf = _prepare_uwf(tmp_path)
    # D3/D5 benign windows mirror production durations (1200 s / 600 s).
    d3_benign = [_run_stub(f"d3-benign-{index:02d}", 1200) for index in range(6)]
    d5_benign = [_run_stub(f"d5-benign-{index:02d}", 600) for index in range(6)]
    runs = _d1_runs(uwf, d3_benign, d5_benign)
    assert len(runs) == D1_UWF_BENIGN_RUNS + 12

    runs_dir = tmp_path / "d1"
    for run in runs:
        _write_run_manifest(runs_dir, run)
    split = ordered_split(runs_dir)
    calibration = [
        GroundTruthRun.model_validate_json(
            (path / "run.json").read_text(encoding="utf-8")
        )
        for path in split.calibration
    ]
    assert observed_days(calibration) >= 0.4


def test_d2_corpus_calibration_quarter_holds_conformal_floor(
    tmp_path: Path,
) -> None:
    """The public D2 quarter must hold >= 2/alpha_max benign scan windows."""

    benign = tmp_path / "uwf" / "Benign"
    recon = tmp_path / "uwf" / "Reconnaissance"
    benign.mkdir(parents=True)
    recon.mkdir(parents=True)
    rows: list[dict[str, str]] = []
    for index in range(D1_UWF_BENIGN_RUNS):
        # One UWF 10-minute bucket with a busy host: ~30 connections per
        # 5-minute scan window, so every window yields a snapshot.
        base = 1_700_000_000 + index * 600
        for offset in range(0, 600, 10):
            row = _row(str(base + offset), f"b{index}-{offset}", "none", "False")
            row["dest_port_zeek"] = str(80 + (offset // 10) % 20)
            rows.append(row)
    _write_csv(benign / "part.csv", rows)
    _write_csv(
        recon / "part.csv",
        [
            _row(str(1000 + index), f"r{index}", "Reconnaissance", "True")
            for index in range(12)
        ],
    )

    uwf = _prepare_uwf(tmp_path)
    d3_benign = [_run_stub(f"d3-benign-{index:02d}", 1200) for index in range(6)]
    d5_benign = [_run_stub(f"d5-benign-{index:02d}", 600) for index in range(6)]
    runs = _d1_runs(uwf, d3_benign, d5_benign)

    runs_dir = tmp_path / "d1"
    for run in runs:
        _write_run_manifest(runs_dir, run)
    split = ordered_split(runs_dir)
    calibration_ids = {path.name for path in split.calibration}

    materialized = tmp_path / "materialized"
    prepare_lab_runs([uwf.raw_root], uwf.benign_runs, materialized)
    profile = build_raw_profile(
        list(iter_conn_jsonl(uwf.raw_root / "conn.log"))
    )
    calibration_runs = [
        run for run in uwf.benign_runs if run.run_id in calibration_ids
    ]
    # The calibration quarter holds 60 UWF 10-minute buckets plus three
    # runs from the second benign variant.
    assert len(calibration_runs) == 60
    windows = sum(
        len(
            build_scan_snapshots(
                list(
                    iter_conn_jsonl(
                        materialized / run.run_id / "conn.jsonl"
                    )
                ),
                profile,
            )
        )
        for run in calibration_runs
    )
    assert windows >= 200

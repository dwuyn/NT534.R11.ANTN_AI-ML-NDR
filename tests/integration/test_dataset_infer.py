from __future__ import annotations

import json
import math
import shutil
from datetime import UTC, datetime
from pathlib import Path

from ndr.beacon.score import score_beacon
from ndr.contracts import AlertEvent, DetectionEvent
from ndr.lab import LAB_LOG_TYPES
from ndr.runtime import LOOKBACK_SECONDS, run_infer


def test_run_infer_scores_all_detectors(tmp_path: Path, prelab_run) -> None:
    prelab = prelab_run.workdir

    attack = None
    for run_json in sorted((prelab / "d7" / "synthetic").glob("*/run.json")):
        data = json.loads(run_json.read_text(encoding="utf-8"))
        if data["kind"] == "attack":
            attack = run_json.parent
            break
    assert attack is not None

    runs = tmp_path / "runs"
    run_dir = runs / attack.name
    shutil.copytree(attack, run_dir)
    for log_type in LAB_LOG_TYPES:
        path = run_dir / f"{log_type}.jsonl"
        if not path.exists():
            path.write_text("", encoding="utf-8")

    workdir = tmp_path / "out"
    summary = run_infer(
        runs_dir=runs,
        workdir=workdir,
        model_dirs={
            "anomaly": prelab / "d1" / "model",
            "scan": prelab / "d2" / "model",
            "brute": prelab / "d3" / "model",
            "malware": prelab / "d4" / "model",
            "beacon": prelab / "d5" / "model",
            "lateral": prelab / "d6" / "model",
            "dns": prelab / "d7" / "model",
        },
    )

    assert list(summary["detectors"]) == ["D1", "D2", "D3", "D4", "D5", "D6", "D7"]
    assert summary["total_detections"] >= 1
    for name in (
        "anomaly",
        "scan",
        "brute",
        "malware",
        "beacon",
        "lateral",
        "dns",
    ):
        assert (workdir / "detections" / f"{name}.jsonl").is_file()
    assert summary["detectors"]["D7"]["detections"] > 0
    for line in (workdir / "alerts.jsonl").read_text(encoding="utf-8").splitlines():
        if line:
            AlertEvent.model_validate_json(line)


def test_run_infer_builds_hour_windows_from_lookback_and_emits_slice(
    tmp_path: Path, prelab_run
) -> None:
    prelab = prelab_run.workdir
    attack = None
    for run_json in sorted((prelab / "d5" / "synthetic").glob("*/run.json")):
        data = json.loads(run_json.read_text(encoding="utf-8"))
        if data["kind"] == "attack":
            attack = run_json.parent
            break
    assert attack is not None

    records = [
        json.loads(line)
        for line in (attack / "conn.jsonl").read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    records.sort(key=lambda item: item["ts"])
    base = records[0]["ts"]
    slice_end_ts = math.ceil((base + 3600.0) / 300.0) * 300.0
    lookback_start_ts = slice_end_ts - LOOKBACK_SECONDS

    runs = tmp_path / "runs"
    run_dir = runs / attack.name
    run_dir.mkdir(parents=True)
    shifted = [
        {
            **record,
            "ts": record["ts"] + offset,
            "uid": f"{record['uid']}-{int(offset)}",
        }
        for offset in (-1800.0, 1800.0)
        for record in records
        if lookback_start_ts <= record["ts"] + offset < slice_end_ts
    ]
    lines = [
        json.dumps(record, sort_keys=True)
        for record in records + shifted
        if lookback_start_ts <= record["ts"] < slice_end_ts
    ]
    (run_dir / "conn.jsonl").write_text("\n".join(lines) + "\n", encoding="utf-8")
    run = json.loads((attack / "run.json").read_text(encoding="utf-8"))
    run["start_ts"] = datetime.fromtimestamp(
        lookback_start_ts, tz=UTC
    ).isoformat()
    run["end_ts"] = datetime.fromtimestamp(slice_end_ts, tz=UTC).isoformat()
    (run_dir / "run.json").write_text(json.dumps(run), encoding="utf-8")

    model_dirs = {"beacon": prelab / "d5" / "model"}
    slice_start = datetime.fromtimestamp(slice_end_ts - 600.0, tz=UTC)
    slice_end = datetime.fromtimestamp(slice_end_ts, tz=UTC)
    workdir = tmp_path / "out"
    summary = run_infer(
        runs_dir=runs,
        workdir=workdir,
        model_dirs=model_dirs,
        emit_start=slice_start,
        emit_end=slice_end,
    )

    assert summary["detectors"].keys() == {"D5"}
    assert summary["missing_detectors"] == [
        "anomaly",
        "brute",
        "dns",
        "lateral",
        "malware",
        "scan",
    ]
    emitted = [
        DetectionEvent.model_validate_json(line)
        for line in (workdir / "detections" / "beacon.jsonl")
        .read_text(encoding="utf-8")
        .splitlines()
        if line
    ]
    assert emitted
    assert any(
        event.window.size_sec == 3600 and event.window.end == slice_end
        for event in emitted
    )
    assert all(
        slice_start < event.window.end <= slice_end for event in emitted
    )
    # Every emitted window starts inside the 22200 s lookback and spans its
    # full 3600 s, so no confirmed window is built from truncated data.
    assert min(event.window.start.timestamp() for event in emitted) >= (
        lookback_start_ts
    )
    assert all(
        (event.window.end - event.window.start).total_seconds()
        == event.window.size_sec
        for event in emitted
    )

    raw = score_beacon(runs, prelab / "d5" / "model", tmp_path / "raw.jsonl")
    earlier = {event.snapshot_id for event in raw if event.window.end <= slice_start}
    assert earlier
    assert earlier.isdisjoint({event.snapshot_id for event in emitted})

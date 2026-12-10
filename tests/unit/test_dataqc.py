from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

from ndr.cli import main
from ndr.contracts import GroundTruthRun
from ndr.dataqc import QC_THRESHOLDS, qc_run, qc_runs

BASE_TS = 1_800_000_000.0


def _write_run(
    root: Path,
    run_id: str,
    seconds: float,
    conn: list[dict],
    dns: list[dict] | None = None,
    *,
    source: str = "test-source",
) -> Path:
    run_dir = root / run_id
    run_dir.mkdir(parents=True)
    run = GroundTruthRun(
        run_id=run_id,
        scenario="benign",
        kind="benign",
        variant=source,
        start_ts=datetime.fromtimestamp(BASE_TS, tz=UTC),
        end_ts=datetime.fromtimestamp(BASE_TS + seconds, tz=UTC),
        tool="test",
    )
    (run_dir / "run.json").write_text(
        run.model_dump_json(), encoding="utf-8"
    )
    _write_jsonl(run_dir / "conn.jsonl", conn)
    _write_jsonl(run_dir / "dns.jsonl", dns or [])
    return run_dir


def _write_jsonl(path: Path, rows: list[dict]) -> None:
    path.write_text(
        "".join(json.dumps(row, sort_keys=True) + "\n" for row in rows),
        encoding="utf-8",
    )


def _conn(start: float, end: float, step: float = 10.0) -> list[dict]:
    rows = []
    ts = start
    while ts < end:
        rows.append({"ts": ts, "uid": f"c{int(ts)}"})
        ts += step
    return rows


def test_qc_run_clean_hour_passes(tmp_path: Path) -> None:
    run_dir = _write_run(
        tmp_path, "clean", 3600, _conn(BASE_TS, BASE_TS + 3600)
    )
    report = qc_run(run_dir)

    assert report["logs"]["conn"]["rows"] == 360
    assert report["logs"]["conn"]["distinct_ts_ratio"] == 1.0
    assert report["logs"]["conn"]["exact_duplicate_ratio"] == 0.0
    assert report["dns"]["split_ratio"] == 0.0
    assert report["coverage"]["fraction"] >= 0.9
    assert report["flags"] == []


def test_qc_run_flags_short_slice_coverage(tmp_path: Path) -> None:
    run_dir = _write_run(
        tmp_path, "short", 600, _conn(BASE_TS, BASE_TS + 600)
    )
    report = qc_run(run_dir)

    assert report["coverage"]["fraction"] < QC_THRESHOLDS["window_coverage"]
    assert "window_coverage" in report["flags"]


def test_qc_run_flags_collapsed_timestamps(tmp_path: Path) -> None:
    dns = [
        {
            "ts": BASE_TS + 10,
            "uid": f"d{index}",
            "id.orig_h": "10.0.0.1",
            "id.orig_p": 5353,
            "trans_id": index,
            "query": f"host{index}.example",
        }
        for index in range(100)
    ]
    run_dir = _write_run(
        tmp_path,
        "collapsed",
        600,
        _conn(BASE_TS, BASE_TS + 600),
        dns,
    )
    report = qc_run(run_dir)

    assert report["logs"]["dns"]["distinct_ts_ratio"] < 0.5
    assert "distinct_ts:dns" in report["flags"]


def test_qc_run_flags_exact_duplicate_rows(tmp_path: Path) -> None:
    conn = _conn(BASE_TS, BASE_TS + 600)
    conn.append(dict(conn[0]))
    run_dir = _write_run(tmp_path, "duplicates", 600, conn)
    report = qc_run(run_dir)

    assert report["logs"]["conn"]["exact_duplicate_ratio"] > 0.01
    assert "exact_duplicates:conn" in report["flags"]


def test_qc_run_flags_dns_request_response_split(tmp_path: Path) -> None:
    key = {
        "id.orig_h": "10.0.0.1",
        "id.orig_p": 5353,
        "trans_id": 7,
        "query": "beacon.example",
    }
    dns = [
        {**key, "ts": BASE_TS + 10, "uid": "request"},
        {
            **key,
            "ts": BASE_TS + 10.2,
            "uid": "response",
            "answers": ["203.0.113.5"],
            "rcode": 0,
        },
    ]
    run_dir = _write_run(
        tmp_path,
        "split",
        600,
        _conn(BASE_TS, BASE_TS + 600),
        dns,
    )
    report = qc_run(run_dir)

    assert report["dns"] == {
        "keys": 1,
        "split_keys": 1,
        "split_ratio": 1.0,
    }
    assert "dns_split" in report["flags"]


def test_qc_runs_aggregates_per_source(tmp_path: Path) -> None:
    _write_run(
        tmp_path,
        "a",
        3600,
        _conn(BASE_TS, BASE_TS + 3600),
        source="clean-source",
    )
    _write_run(
        tmp_path,
        "b",
        600,
        _conn(BASE_TS + 7200, BASE_TS + 7800),
        source="slice-source",
    )
    report = qc_runs(tmp_path)

    assert set(report["runs"]) == {"a", "b"}
    assert report["sources"]["clean-source"]["runs"] == 1
    assert report["sources"]["clean-source"]["flags"] == []
    assert "window_coverage" in report["sources"]["slice-source"]["flags"]
    assert report["flagged_runs"] == ["b"]
    assert report["flagged_sources"] == ["slice-source"]


def test_dataset_qc_cli_writes_report(tmp_path: Path, capsys) -> None:
    _write_run(tmp_path / "runs", "a", 3600, _conn(BASE_TS, BASE_TS + 3600))
    out = tmp_path / "qc.json"

    assert main(["dataset-qc", "--runs", str(tmp_path / "runs"), "--json", str(out)]) == 0

    report = json.loads(out.read_text(encoding="utf-8"))
    assert report["runs"]["a"]["run_id"] == "a"
    printed = json.loads(capsys.readouterr().out)
    assert printed["runs"] == 1
    assert printed["flagged_sources"] == []


def test_qc_runs_keeps_copied_runs_under_a_stable_key(tmp_path: Path) -> None:
    for corpus in ("d1", "d3"):
        _write_run(
            tmp_path / corpus,
            "shared",
            3600,
            _conn(BASE_TS, BASE_TS + 3600),
        )
    report = qc_runs(tmp_path)

    assert "shared" in report["runs"]
    assert len(report["runs"]) == 2
    assert any(key.startswith("shared@") for key in report["runs"])
    assert report["sources"]["test-source"]["runs"] == 2

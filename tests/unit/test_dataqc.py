from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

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
    start: float = BASE_TS,
) -> Path:
    run_dir = root / run_id
    run_dir.mkdir(parents=True)
    run = GroundTruthRun(
        run_id=run_id,
        scenario="benign",
        kind="benign",
        variant=source,
        start_ts=datetime.fromtimestamp(start, tz=UTC),
        end_ts=datetime.fromtimestamp(start + seconds, tz=UTC),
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
    assert report["coverage"] == {
        "windows": 12,
        "covered_windows": 12,
        "fraction": 1.0,
        "max_gap_seconds": 10.0,
    }
    assert report["flags"] == []


def test_qc_run_flags_internal_gap(tmp_path: Path) -> None:
    conn = [
        *_conn(BASE_TS, BASE_TS + 1500),
        *_conn(BASE_TS + 3300, BASE_TS + 3600),
    ]
    run_dir = _write_run(tmp_path, "gap", 3600, conn)
    report = qc_run(run_dir)

    assert report["coverage"]["fraction"] < QC_THRESHOLDS["window_coverage"]
    assert report["coverage"]["max_gap_seconds"] == pytest.approx(1810.0)
    assert "window_coverage" in report["flags"]


def test_qc_run_records_raw_sha256_per_log(tmp_path: Path) -> None:
    run_dir = _write_run(
        tmp_path, "hash", 3600, _conn(BASE_TS, BASE_TS + 3600)
    )
    report = qc_run(run_dir)

    assert report["logs"]["conn"]["sha256"] == hashlib.sha256(
        (run_dir / "conn.jsonl").read_bytes()
    ).hexdigest()


def test_qc_run_reports_invalid_utf8_path_and_line(tmp_path: Path) -> None:
    run_dir = _write_run(
        tmp_path, "bad-utf8", 3600, _conn(BASE_TS, BASE_TS + 3600)
    )
    (run_dir / "conn.jsonl").write_bytes(b'{"ts": 1.0}\n\xff\n')

    with pytest.raises(ValueError, match=f"conn.jsonl:2: invalid UTF-8"):
        qc_run(run_dir)


def test_qc_run_flags_a_log_that_stops_before_the_run_bounds(
    tmp_path: Path,
) -> None:
    run_dir = _write_run(
        tmp_path, "short-http", 3600, _conn(BASE_TS, BASE_TS + 3600)
    )
    _write_jsonl(
        run_dir / "http.jsonl",
        [{"ts": BASE_TS + index, "uid": f"h{index}"} for index in range(300)],
    )
    report = qc_run(run_dir)

    assert "log_coverage:http" in report["warnings"]
    assert "log_coverage:http" not in report["flags"]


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

    assert report["dns"]["keys"] == 1
    assert report["dns"]["split_keys"] == 1
    assert report["dns"]["split_ratio"] == 1.0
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
        _conn(BASE_TS + 7200, BASE_TS + 7500),
        source="slice-source",
    )
    report = qc_runs(tmp_path)

    assert set(report["runs"]) == {"a", "b"}
    assert report["sources"]["clean-source/clean-source"]["runs"] == 1
    assert report["sources"]["clean-source/clean-source"]["flags"] == []
    assert (
        "window_coverage"
        in report["sources"]["slice-source/slice-source"]["flags"]
    )
    assert report["flagged_runs"] == ["b"]
    assert report["flagged_sources"] == ["slice-source/slice-source"]


def test_dataset_qc_cli_writes_report(tmp_path: Path, capsys) -> None:
    _write_run(tmp_path / "runs", "a", 3600, _conn(BASE_TS, BASE_TS + 3600))
    out = tmp_path / "qc.json"

    assert main(["dataset-qc", "--runs", str(tmp_path / "runs"), "--json", str(out)]) == 0

    report = json.loads(out.read_text(encoding="utf-8"))
    assert report["runs"]["a"]["run_id"] == "a"
    printed = json.loads(capsys.readouterr().out)
    assert printed["runs"] == 1
    assert printed["flagged_sources"] == []


def test_qc_runs_dedupes_copied_runs(tmp_path: Path) -> None:
    for corpus in ("d1", "d3"):
        _write_run(
            tmp_path / corpus,
            "shared",
            3600,
            _conn(BASE_TS, BASE_TS + 3600),
        )
    report = qc_runs(tmp_path)

    assert set(report["runs"]) == {"shared"}
    assert report["sources"]["test-source/test-source"]["runs"] == 1


def test_qc_run_flags_broadcast_victim_and_self_attack(tmp_path: Path) -> None:
    run_dir = _write_run(tmp_path, "attack", 3600, _conn(BASE_TS, BASE_TS + 3600))
    manifest = json.loads((run_dir / "run.json").read_text(encoding="utf-8"))
    manifest.update(
        {
            "kind": "attack",
            "attacker_ip": "10.0.0.5",
            "victim_ip": "147.32.84.255",
            "tool": "test",
        }
    )
    (run_dir / "run.json").write_text(json.dumps(manifest), encoding="utf-8")
    report = qc_run(run_dir)

    assert "broadcast_victim" in report["flags"]

    manifest["victim_ip"] = "10.0.0.5"
    (run_dir / "run.json").write_text(json.dumps(manifest), encoding="utf-8")
    report = qc_run(run_dir)
    assert "attacker_equals_victim" in report["flags"]


def _write_attack_run(
    root: Path,
    run_id: str,
    start: float,
    seconds: float,
    attacker: str,
    victim: str,
    conn: list[dict],
    scenario: str = "port_scan",
) -> None:
    run_dir = _write_run(root, run_id, seconds, conn, start=start)
    manifest = json.loads((run_dir / "run.json").read_text(encoding="utf-8"))
    manifest.update(
        {
            "kind": "attack",
            "scenario": scenario,
            "attacker_ip": attacker,
            "victim_ip": victim,
            "source": "shared-source",
            "variant": "attack-v",
            "tool": "test",
        }
    )
    (run_dir / "run.json").write_text(json.dumps(manifest), encoding="utf-8")


def test_qc_runs_flags_benign_contact_with_attack_peer(tmp_path: Path) -> None:
    root = tmp_path / "runs"
    root.mkdir()
    benign_dir = _write_run(
        root,
        "benign",
        3600,
        [
            {"ts": BASE_TS + 10, "uid": "b1", "id.orig_h": "10.0.0.1",
             "id.resp_h": "203.0.113.9"},
            {"ts": BASE_TS + 20, "uid": "b2", "id.orig_h": "10.0.0.1",
             "id.resp_h": "10.0.0.50"},
        ],
    )
    manifest = json.loads((benign_dir / "run.json").read_text(encoding="utf-8"))
    manifest.update({"source": "shared-source", "variant": "benign-v"})
    (benign_dir / "run.json").write_text(json.dumps(manifest), encoding="utf-8")
    _write_attack_run(
        root,
        "attack",
        BASE_TS,
        600,
        "203.0.113.9",
        "10.0.0.50",
        _conn(BASE_TS, BASE_TS + 600),
    )
    report = qc_runs(root)

    assert "attack_peer_contact" in report["runs"]["benign"]["flags"]
    assert report["runs"]["benign"]["contamination"]["peers"] == ["203.0.113.9"]
    assert (
        "attack_peer_contact"
        in report["sources"]["shared-source/benign-v"]["flags"]
    )


def test_qc_runs_ignores_attack_peers_outside_benign_time(tmp_path: Path) -> None:
    root = tmp_path / "runs"
    root.mkdir()
    benign_dir = _write_run(
        root,
        "benign",
        3600,
        [
            {"ts": BASE_TS + 10, "uid": "b1", "id.orig_h": "10.0.0.1",
             "id.resp_h": "203.0.113.9"},
        ],
    )
    manifest = json.loads((benign_dir / "run.json").read_text(encoding="utf-8"))
    manifest.update({"source": "shared-source", "variant": "benign-v"})
    (benign_dir / "run.json").write_text(json.dumps(manifest), encoding="utf-8")
    _write_attack_run(
        root / "later",
        "attack",
        BASE_TS + 7200,
        600,
        "203.0.113.9",
        "10.0.0.50",
        _conn(BASE_TS + 7200, BASE_TS + 7800),
    )
    report = qc_runs(root)

    assert "attack_peer_contact" not in report["runs"]["benign"]["flags"]


def test_qc_runs_flags_duplicate_capture_content(tmp_path: Path) -> None:
    conn = _conn(BASE_TS, BASE_TS + 600)
    _write_run(tmp_path / "a", "first", 600, conn)
    _write_run(tmp_path / "b", "second", 600, conn)
    report = qc_runs(tmp_path)

    assert report["duplicate_captures"] == [["first", "second"]]
    assert "duplicate_capture" in report["runs"]["first"]["flags"]
    assert "duplicate_capture" in report["runs"]["second"]["flags"]


def test_qc_run_thresholds_are_configurable(tmp_path: Path) -> None:
    run_dir = _write_run(tmp_path, "clean", 3600, _conn(BASE_TS, BASE_TS + 3600))
    report = qc_run(run_dir, thresholds={"distinct_ts_ratio": 0.0})
    assert report["flags"] == []
    report = qc_run(run_dir, thresholds={"distinct_ts_ratio": 1.1})
    assert "distinct_ts:conn" in report["flags"]


def test_qc_run_flags_benign_internal_gap(tmp_path: Path) -> None:
    conn = [
        *_conn(BASE_TS, BASE_TS + 6000),
        *_conn(BASE_TS + 7000, BASE_TS + 4 * 3600),
    ]
    run_dir = _write_run(tmp_path, "gap", 4 * 3600, conn)
    report = qc_run(run_dir)

    assert report["coverage"]["fraction"] >= 0.8
    assert report["coverage"]["max_gap_seconds"] == pytest.approx(1010.0)
    assert "internal_gap" in report["flags"]
    assert "window_coverage" not in report["flags"]

    manifest = json.loads((run_dir / "run.json").read_text(encoding="utf-8"))
    manifest["kind"] = "attack"
    (run_dir / "run.json").write_text(json.dumps(manifest), encoding="utf-8")
    assert "internal_gap" not in qc_run(run_dir)["flags"]


def test_qc_gates_benign_roles_by_source_and_variant(
    tmp_path: Path,
) -> None:
    benign_dir = _write_run(
        tmp_path, "benign", 3600, _conn(BASE_TS, BASE_TS + 3600)
    )
    manifest = json.loads((benign_dir / "run.json").read_text(encoding="utf-8"))
    manifest.update({"source": "dataset-x", "variant": "benign-v"})
    (benign_dir / "run.json").write_text(json.dumps(manifest), encoding="utf-8")
    attack_dir = _write_run(
        tmp_path / "a",
        "attack",
        3600,
        _conn(BASE_TS + 7200, BASE_TS + 7200 + 3600),
        start=BASE_TS + 7200,
    )
    manifest = json.loads((attack_dir / "run.json").read_text(encoding="utf-8"))
    manifest.update(
        {
            "kind": "attack",
            "scenario": "port_scan",
            "source": "dataset-x",
            "variant": "attack-v",
            "attacker_ip": "10.0.0.5",
            "victim_ip": "147.32.84.255",
        }
    )
    (attack_dir / "run.json").write_text(json.dumps(manifest), encoding="utf-8")
    report = qc_runs(tmp_path)

    assert set(report["sources"]) == {
        "dataset-x/benign-v",
        "dataset-x/attack-v",
    }
    assert report["sources"]["dataset-x/benign-v"]["flags"] == []
    assert "broadcast_victim" in report["sources"]["dataset-x/attack-v"]["flags"]
    assert report["flagged_sources"] == ["dataset-x/attack-v"]

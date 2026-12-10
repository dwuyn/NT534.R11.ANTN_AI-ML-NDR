from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from ndr.cli import main
from ndr.public import load_public_labels, prepare_public_source

BASE_TS = 1_800_000_000.0


def _utc(timestamp: float) -> str:
    return datetime.fromtimestamp(timestamp, tz=UTC).isoformat()


def _labels(*runs: dict, **extra: object) -> dict:
    payload = {
        "schema_version": "1.0",
        "source": "tiny",
        "license": "CC-BY-4.0",
        "citation": "tiny citation",
        "raw": "raw/<scenario>/*.log",
        "runs": list(runs),
    }
    payload.update(extra)
    return payload


def _run(
    run_id: str,
    *,
    kind: str = "benign",
    variant: str = "tiny-benign",
    family: str = "benign",
    start: float = BASE_TS,
    end: float = BASE_TS + 600,
    raw_dir: str | None = "raw/a",
    **extra: object,
) -> dict:
    item = {
        "run_id": run_id,
        "source": "tiny",
        "scenario": "scenario-a",
        "kind": kind,
        "variant": variant,
        "family": family,
        "tool": "benign" if kind == "benign" else "test-tool",
        "attacker_ip": None if kind == "benign" else "10.0.0.66",
        "victim_ip": None if kind == "benign" else "10.0.0.1",
        "start_ts": _utc(start),
        "end_ts": _utc(end),
        "expected_detection": ["D1"] if kind == "benign" else ["D2"],
        "notes": "tiny",
        "citation": "tiny citation",
        "raw_dir": raw_dir,
        "environment": "tiny-env",
        "cv_group": "tiny-cv",
    }
    item.update(extra)
    return item


def _write_raw(
    root: Path,
    scenario: str,
    start: float,
    end: float,
    step: float = 10.0,
    *,
    collapse: bool = False,
) -> Path:
    raw = root / "raw" / scenario
    raw.mkdir(parents=True, exist_ok=True)
    rows = []
    timestamp = start
    index = 0
    while timestamp < end:
        rows.append(
            {
                "ts": start if collapse else timestamp,
                "uid": f"C{scenario}-{index}",
                "id": {
                    "orig_h": "10.0.0.1",
                    "orig_p": 50000 + index,
                    "resp_h": "10.0.0.2",
                    "resp_p": 80,
                },
                "proto": "tcp",
                "service": "http",
                "duration": 0.1,
                "orig_bytes": 10,
                "resp_bytes": 20,
                "orig_pkts": 1,
                "resp_pkts": 1,
                "conn_state": "SF",
            }
        )
        timestamp += step
        index += 1
    (raw / "conn.log").write_text(
        "".join(json.dumps(row, sort_keys=True) + "\n" for row in rows),
        encoding="utf-8",
    )
    return raw


def _source(
    tmp_path: Path, *, collapse: bool = False, **extra: object
) -> Path:
    root = tmp_path / "source"
    root.mkdir()
    (root / "labels.json").write_text(
        json.dumps(_labels(_run("tiny-run-a"), **extra)), encoding="utf-8"
    )
    _write_raw(
        root, "a", BASE_TS, BASE_TS + 600, collapse=collapse
    )
    return root


def test_load_public_labels_keeps_source_and_extra_fields(tmp_path: Path) -> None:
    root = _source(tmp_path)

    source = load_public_labels(root)

    assert source.source == "tiny"
    assert source.citation == "tiny citation"
    assert len(source.runs) == 1
    run = source.runs[0]
    assert run.source == "tiny"
    assert run.kind == "benign"
    assert run.variant == "tiny-benign"
    assert run.expected_detection == ["D1"]
    assert run.environment == "tiny-env"
    assert run.cv_group == "tiny-cv"


def test_load_public_labels_accepts_missing_source_on_a_run(tmp_path: Path) -> None:
    root = tmp_path / "source"
    root.mkdir()
    item = _run("tiny-run-a")
    item.pop("source")
    (root / "labels.json").write_text(
        json.dumps(_labels(item)), encoding="utf-8"
    )
    _write_raw(root, "a", BASE_TS, BASE_TS + 600)

    source = load_public_labels(root)

    assert source.runs[0].source == "tiny"


def test_load_public_labels_rejects_unknown_fields(tmp_path: Path) -> None:
    root = tmp_path / "source"
    root.mkdir()
    item = _run("tiny-run-a", surprise="x")
    (root / "labels.json").write_text(
        json.dumps(_labels(item)), encoding="utf-8"
    )

    with pytest.raises(ValueError, match="surprise"):
        load_public_labels(root)


def test_load_public_labels_rejects_missing_raw_directory(tmp_path: Path) -> None:
    root = tmp_path / "source"
    root.mkdir()
    (root / "labels.json").write_text(
        json.dumps(_labels(_run("tiny-run-a", raw_dir="raw/absent"))),
        encoding="utf-8",
    )

    with pytest.raises(FileNotFoundError, match="absent"):
        load_public_labels(root)


def test_prepare_public_source_materializes_runs_and_qc(tmp_path: Path) -> None:
    root = _source(tmp_path, collapse=True)
    out = tmp_path / "runs"

    summary = prepare_public_source(root, out)

    run_dir = out / "tiny-run-a"
    assert (run_dir / "run.json").is_file()
    assert (run_dir / "conn.jsonl").is_file()
    run = json.loads((run_dir / "run.json").read_text(encoding="utf-8"))
    assert run["source"] == "tiny"
    assert len(
        (run_dir / "conn.jsonl").read_text(encoding="utf-8").splitlines()
    ) == 60
    qc = json.loads((out / "qc.json").read_text(encoding="utf-8"))
    assert qc["runs"]["tiny-run-a"]["run_id"] == "tiny-run-a"
    # Collapsed timestamps are a real QC failure in the merged dataqc.
    assert "tiny-run-a" in qc["flagged_runs"]
    assert summary["runs"] == 1
    assert summary["source"] == "tiny"
    assert summary["flagged_runs"] == ["tiny-run-a"]


def test_prepare_public_source_groups_runs_by_raw_directory(tmp_path: Path) -> None:
    root = tmp_path / "source"
    root.mkdir()
    first = _run("tiny-run-a", raw_dir="raw/a")
    second = _run(
        "tiny-run-b",
        raw_dir="raw/b",
        variant="tiny-other",
        start=BASE_TS,
        end=BASE_TS + 600,
    )
    (root / "labels.json").write_text(
        json.dumps(_labels(first, second)), encoding="utf-8"
    )
    _write_raw(root, "a", BASE_TS, BASE_TS + 600)
    _write_raw(root, "b", BASE_TS, BASE_TS + 600)

    prepare_public_source(root, tmp_path / "runs")

    assert (tmp_path / "runs" / "tiny-run-a" / "conn.jsonl").is_file()
    assert (tmp_path / "runs" / "tiny-run-b" / "conn.jsonl").is_file()


def test_prepare_public_source_refuses_non_empty_output(
    tmp_path: Path,
) -> None:
    root = _source(tmp_path)
    out = tmp_path / "runs"
    out.mkdir()
    (out / "keep.txt").write_text("x", encoding="utf-8")

    with pytest.raises(ValueError, match="must be empty"):
        prepare_public_source(root, out)


def test_public_prep_cli(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    root = _source(tmp_path)
    out = tmp_path / "runs"

    code = main(["public-prep", "--source", str(root), "--out", str(out)])

    assert code == 0
    printed = json.loads(capsys.readouterr().out)
    assert printed["runs"] == 1
    assert (out / "qc.json").is_file()


def test_prepare_public_source_cleans_partial_output(tmp_path: Path) -> None:
    root = tmp_path / "source"
    root.mkdir()
    first = _run("tiny-run-a", raw_dir="raw/a")
    second = _run("tiny-run-b", raw_dir="raw/b", variant="tiny-other")
    (root / "labels.json").write_text(
        json.dumps(_labels(first, second)), encoding="utf-8"
    )
    _write_raw(root, "a", BASE_TS, BASE_TS + 600)
    (root / "raw" / "b").mkdir(parents=True)

    with pytest.raises(ValueError, match="no supported Zeek log files"):
        prepare_public_source(root, tmp_path / "runs")

    assert not (tmp_path / "runs").exists()

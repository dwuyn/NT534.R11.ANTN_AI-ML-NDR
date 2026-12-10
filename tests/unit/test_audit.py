from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from ndr.audit import DETECTORS, DetectorSpec, run_audit
from ndr.cli import main

BASE_TS = 1_800_000_000.0
HOUR = 3600.0


def _utc(timestamp: float) -> datetime:
    return datetime.fromtimestamp(timestamp, tz=UTC)


def _conn_rows(
    start: float,
    seconds: float,
    *,
    src: str,
    attacker: bool = False,
    step: float = 10.0,
    byte_scale: int = 1,
) -> list[dict]:
    rows: list[dict] = []
    timestamp = start
    index = 0
    while timestamp < start + seconds:
        if attacker:
            rows.append(
                {
                    "ts": timestamp,
                    "uid": f"C{src}-{index}",
                    "id": {
                        "orig_h": src,
                        "orig_p": 50000 + index % 1000,
                        "resp_h": f"10.9.0.{index % 200 + 1}",
                        "resp_p": index % 300 + 1,
                    },
                    "proto": "tcp",
                    "service": "-",
                    "duration": None,
                    "orig_bytes": 0,
                    "resp_bytes": 0,
                    "orig_pkts": 0,
                    "resp_pkts": 0,
                    "conn_state": "S0",
                }
            )
            timestamp += 0.2
        else:
            rows.append(
                {
                    "ts": timestamp,
                    "uid": f"C{src}-{index}",
                    "id": {
                        "orig_h": src,
                        "orig_p": 40000 + index,
                        "resp_h": f"198.18.0.{index % 7 + 1}",
                        "resp_p": (80, 443, 53, 8080)[index % 4],
                    },
                    "proto": "tcp",
                    "service": "http",
                    "duration": 0.2,
                    "orig_bytes": 100 * byte_scale,
                    "resp_bytes": 200 * byte_scale,
                    "orig_pkts": 1,
                    "resp_pkts": 1,
                    "conn_state": "SF",
                }
            )
            timestamp += step
        index += 1
    return rows


def _write_run(
    root: Path,
    run_id: str,
    *,
    kind: str,
    source: str,
    variant: str,
    tool: str,
    start: float,
    rows: list[dict],
    attacker: str | None = None,
    seconds: float = HOUR,
) -> Path:
    run_dir = root / source / run_id
    run_dir.mkdir(parents=True)
    from ndr.contracts import GroundTruthRun

    run = GroundTruthRun(
        run_id=run_id,
        scenario=variant,
        kind=kind,
        variant=variant,
        start_ts=_utc(start),
        end_ts=_utc(start + seconds),
        attacker_ip=attacker,
        victim_ip=None if attacker is None else "10.9.0.1",
        tool=tool,
        expected_detection=["D2"] if kind == "attack" else ["D1"],
        source=source,
    )
    (run_dir / "run.json").write_text(
        run.model_dump_json(indent=2), encoding="utf-8"
    )
    (run_dir / "conn.jsonl").write_text(
        "".join(json.dumps(row, sort_keys=True) + "\n" for row in rows),
        encoding="utf-8",
    )
    return run_dir


def _corpus(root: Path) -> Path:
    root.mkdir(parents=True)
    # Two environments with enough benign runs for a grouped probe.
    for index in range(4):
        start = BASE_TS + index * 7200
        _write_run(
            root,
            f"alpha-benign-{index}",
            kind="benign",
            source="alpha",
            variant="alpha-browsing",
            tool="benign",
            start=start,
            rows=_conn_rows(start, HOUR, src=f"10.0.0.{index + 1}"),
        )
        _write_run(
            root,
            f"delta-benign-{index}",
            kind="benign",
            source="delta",
            variant="delta-browsing",
            tool="benign",
            start=start,
            rows=_conn_rows(
                start,
                HOUR,
                src=f"10.2.0.{index + 1}",
                byte_scale=20,
            ),
        )
    for index in range(2):
        start = BASE_TS + index * 7200
        _write_run(
            root,
            f"alpha-scan-{index}",
            kind="attack",
            source="alpha",
            variant="alpha-scan",
            tool="nmap",
            start=start,
            seconds=600.0,
            attacker="10.0.0.66",
            rows=_conn_rows(
                start, 600.0, src="10.0.0.66", attacker=True
            ),
        )
        _write_run(
            root,
            f"delta-scan-{index}",
            kind="attack",
            source="delta",
            variant="delta-scan",
            tool="masscan",
            start=start,
            seconds=600.0,
            attacker="10.2.0.66",
            rows=_conn_rows(
                start, 600.0, src="10.2.0.66", attacker=True
            ),
        )
    # A benign run from a source whose benign data fails QC: one collapsed
    # timestamp invalidates the source's benign role.
    _write_run(
        root,
        "beta-benign-0",
        kind="benign",
        source="beta",
        variant="beta-browsing",
        tool="benign",
        start=BASE_TS,
        rows=_conn_rows(BASE_TS, 60.0, src="10.1.0.1", step=10.0),
    )
    beta_rows = _conn_rows(BASE_TS, HOUR, src="10.1.0.1")
    for row in beta_rows:
        row["ts"] = BASE_TS
    _write_run(
        root,
        "beta-collapsed",
        kind="benign",
        source="beta",
        variant="beta-browsing",
        tool="benign",
        start=BASE_TS,
        rows=beta_rows,
    )
    # Attack-only source: no benign runs, so it cannot be a LOSO direction.
    for index in range(2):
        start = BASE_TS + index * 7200
        _write_run(
            root,
            f"gamma-scan-{index}",
            kind="attack",
            source="gamma",
            variant="gamma-scan",
            tool="zmap",
            start=start,
            seconds=600.0,
            attacker="10.3.0.66",
            rows=_conn_rows(
                start, 600.0, src="10.3.0.66", attacker=True
            ),
        )
    # A named hard negative: it must not enter benign roles.
    _write_run(
        root,
        "alpha-wildcard-0",
        kind="benign",
        source="alpha",
        variant="alpha-wildcard",
        tool="benign",
        start=BASE_TS + 4 * 7200,
        rows=_conn_rows(
            BASE_TS + 4 * 7200, HOUR, src="10.0.0.99"
        ),
    )
    return root


def test_registry_covers_all_detectors() -> None:
    assert set(DETECTORS) == {"D1", "D2", "D3", "D4", "D5", "D6", "D7"}
    for detector, spec in DETECTORS.items():
        assert isinstance(spec, DetectorSpec)
        assert spec.detector == detector
        assert spec.feature_names
        assert len(set(spec.feature_names)) == len(spec.feature_names)
        assert spec.run_filename.endswith(".jsonl")
        assert spec.window_seconds > 0
        assert spec.min_events >= 1
        assert spec.baseline is not None
        assert spec.empty_baseline is not None
        assert spec.guard is not None
        assert spec.heuristic is not None or spec.learned is not None
        assert set(spec.env_features) <= set(spec.feature_names)
        assert set(spec.volume_features) <= set(spec.feature_names)


def test_audit_reports_every_experiment(tmp_path: Path) -> None:
    corpus = _corpus(tmp_path / "runs")
    out = tmp_path / "audit"

    report = run_audit(
        "D2",
        [corpus],
        out,
        folds=2,
        seed=7,
        fp_budget_per_day=50.0,
        max_windows_per_run=5000,
    )

    assert report["detector"] == "D2"
    assert report["window_seconds"] == 300
    assert report["runtime_seconds"] > 0
    assert (out / "audit.json").is_file()
    assert (out / "audit.md").is_file()

    sources = report["sources"]
    assert sources["alpha"]["benign_role"] is True
    assert sources["delta"]["benign_role"] is True
    assert sources["beta"]["benign_role"] is False
    assert any("qc" in reason for reason in sources["beta"]["exclusions"])
    assert sources["gamma"]["attack_only"] is True
    assert "gamma" not in [
        direction["source"]
        for direction in report["leave_one_source_out"]["directions"]
    ]

    roles = report["runs"]
    assert roles["alpha-wildcard-0"]["role"] == "hard_negative"
    assert roles["beta-collapsed"]["role"] == "excluded"

    probe = report["environment_probe"]
    assert probe["available"] is True
    assert {"raw", "env_normalized", "behavioral", "behavioral_env", "no_volume"} <= set(
        probe["sets"]
    )
    for result in probe["sets"].values():
        assert "roc_auc" in result
        assert "pass" in result

    assert report["leave_one_family_out"]["families"]
    lofo = report["leave_one_family_out"]
    family = next(iter(lofo["families"]))
    assert "heuristic" in lofo["families"][family]

    loso = report["leave_one_source_out"]
    assert {direction["source"] for direction in loso["directions"]} == {
        "alpha",
        "delta",
    }
    assert loso["directions"][0]["rotations"]

    assert report["unseen_tools"]["tools"]
    assert report["hard_negative_fpr"]["available"] is True
    assert report["hard_negative_fpr"]["groups"]
    assert "univariate" in report["no_volume_ablation"]
    assert report["heuristic_baseline"]["available"] is True
    assert report["recommendation"] in {
        "heuristic",
        "learned",
        "insufficient-evidence",
    }

    markdown = (out / "audit.md").read_text(encoding="utf-8")
    for heading in (
        "Environment probe",
        "Leave-one-family-out",
        "Leave-one-source-out",
        "Unseen tools",
        "Hard-negative FPR",
        "No-volume ablation",
        "Heuristic baseline",
    ):
        assert heading in markdown


def test_audit_handles_a_single_environment(tmp_path: Path) -> None:
    root = tmp_path / "runs"
    root.mkdir()
    for index in range(2):
        start = BASE_TS + index * 7200
        _write_run(
            root,
            f"only-benign-{index}",
            kind="benign",
            source="only",
            variant="only-browsing",
            tool="benign",
            start=start,
            rows=_conn_rows(start, HOUR, src=f"10.5.0.{index + 1}"),
        )
    _write_run(
        root,
        "only-scan",
        kind="attack",
        source="only",
        variant="only-scan",
        tool="nmap",
        start=BASE_TS,
        seconds=600.0,
        attacker="10.5.0.66",
        rows=_conn_rows(BASE_TS, 600.0, src="10.5.0.66", attacker=True),
    )

    report = run_audit(
        "D2", [root], tmp_path / "audit", folds=2, fp_budget_per_day=50.0
    )

    assert report["environment_probe"]["available"] is False
    assert report["leave_one_source_out"]["directions"] == []
    assert report["sources"]["only"]["benign_role"] is True


def test_audit_unknown_detector_raises(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="D9"):
        run_audit("D9", [tmp_path], tmp_path / "audit")


def test_audit_cli(tmp_path: Path) -> None:
    corpus = _corpus(tmp_path / "runs")
    out = tmp_path / "audit"

    code = main(
        [
            "audit",
            "--detector",
            "D2",
            "--runs",
            str(corpus),
            "--out",
            str(out),
            "--folds",
            "2",
            "--fp-budget",
            "50",
        ]
    )

    assert code == 0
    report = json.loads((out / "audit.json").read_text(encoding="utf-8"))
    assert report["detector"] == "D2"


def test_audit_compares_a_learned_scorer(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from dataclasses import replace

    monkeypatch.setitem(
        DETECTORS, "D2", replace(DETECTORS["D2"], learned="lgbm")
    )
    corpus = _corpus(tmp_path / "runs")

    report = run_audit(
        "D2",
        [corpus],
        tmp_path / "audit",
        folds=3,
        seed=7,
        fp_budget_per_day=50.0,
    )

    family = next(iter(report["leave_one_family_out"]["families"]))
    arm = report["leave_one_family_out"]["families"][family]
    assert "learned" in arm
    assert "learned_no_volume" in arm or arm["learned"].get("status") != "ok"
    assert "-novol-" in json.dumps(
        report["no_volume_ablation"]["families"][family]
    ) or report["no_volume_ablation"]["families"][family]["learned"] is not None

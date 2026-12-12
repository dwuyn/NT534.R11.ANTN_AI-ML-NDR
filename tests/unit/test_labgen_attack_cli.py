from __future__ import annotations

import json
from datetime import UTC, datetime

from ndr import cli
from ndr.contracts import GroundTruthRun
from ndr.labgen.attacks import AttackRun, LabRunAborted


def _attack_run(tag: str = "one", *, start: float = 1000.0) -> AttackRun:
    return AttackRun(
        detector="D2",
        variant_id="nmap_fast",
        evasive=False,
        attacker_ip="10.77.0.11",
        victim_ip="10.77.0.10",
        start_ts=start,
        end_ts=start + 60.0,
        params={"guest": 210, "duration": 60.0},
    )


def _label(run_id: str, *, start: float = 1000.0) -> GroundTruthRun:
    return GroundTruthRun(
        run_id=run_id,
        scenario="port_scan",
        kind="attack",
        variant="nmap_fast",
        start_ts=datetime.fromtimestamp(start, UTC),
        end_ts=datetime.fromtimestamp(start + 60.0, UTC),
        attacker_ip="10.77.0.11",
        victim_ip="10.77.0.10",
        tool="labgen",
        source="lab-v3",
        expected_detection=["D2"],
        environment="pve",
        cv_group="D2",
    )


def test_attack_dry_run_writes_labels_without_executing(monkeypatch, tmp_path, capsys):
    calls: list[bool] = []

    def fake_run(run, *, dry_run=False):
        calls.append(dry_run)
        return _label("lab-d2-nmap_fast-1000")

    monkeypatch.setattr("ndr.labgen.attacks.plan_attacks", lambda **kw: [_attack_run()])
    monkeypatch.setattr("ndr.labgen.attacks.run_attack", fake_run)

    code = cli.main(
        [
            "labgen",
            "attack",
            "--split",
            "train",
            "--day",
            "2026-12-12",
            "--seed",
            "7",
            "--dry-run",
            "--out",
            str(tmp_path),
        ]
    )

    assert code == 0
    assert calls == [True]
    labels = json.loads((tmp_path / "labels-2026-12-12.json").read_text())
    assert [item["run_id"] for item in labels] == ["lab-d2-nmap_fast-1000"]
    assert "planned lab-d2-nmap_fast-1000" in capsys.readouterr().out


def test_attack_aborts_are_logged_and_affect_exit_code(monkeypatch, tmp_path, capsys):
    runs = [_attack_run("one", start=1000.0), _attack_run("two", start=2000.0)]

    def fake_run(run, *, dry_run=False):
        if run.start_ts == 1000.0:
            raise LabRunAborted("CT 201 listener did not start")
        return _label("lab-d2-nmap_fast-2000", start=2000.0)

    monkeypatch.setattr("ndr.labgen.attacks.plan_attacks", lambda **kw: runs)
    monkeypatch.setattr("ndr.labgen.attacks.run_attack", fake_run)

    code = cli.main(
        [
            "labgen",
            "attack",
            "--split",
            "train",
            "--day",
            "2026-12-12",
            "--seed",
            "7",
            "--out",
            str(tmp_path),
        ]
    )

    assert code == 1
    assert "aborted D2/nmap_fast" in capsys.readouterr().err
    labels = json.loads((tmp_path / "labels-2026-12-12.json").read_text())
    assert [item["run_id"] for item in labels] == ["lab-d2-nmap_fast-2000"]


def test_attack_merges_with_earlier_labels(monkeypatch, tmp_path):
    earlier = _label("lab-d2-nmap_fast-500", start=500.0)
    (tmp_path / "labels-2026-12-12.json").write_text(
        json.dumps([earlier.model_dump(mode="json")]), encoding="utf-8"
    )

    def fake_run(run, *, dry_run=False):
        return _label("lab-d2-nmap_fast-1000", start=1000.0)

    monkeypatch.setattr("ndr.labgen.attacks.plan_attacks", lambda **kw: [_attack_run()])
    monkeypatch.setattr("ndr.labgen.attacks.run_attack", fake_run)

    assert (
        cli.main(
            [
                "labgen",
                "attack",
                "--split",
                "train",
                "--day",
                "2026-12-12",
                "--seed",
                "7",
                "--out",
                str(tmp_path),
            ]
        )
        == 0
    )

    labels = json.loads((tmp_path / "labels-2026-12-12.json").read_text())
    assert [item["run_id"] for item in labels] == [
        "lab-d2-nmap_fast-500",
        "lab-d2-nmap_fast-1000",
    ]

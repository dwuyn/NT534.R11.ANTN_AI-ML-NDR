from __future__ import annotations

import json
import time as clock
from datetime import UTC, datetime

import pytest

from ndr import cli
from ndr.contracts import GroundTruthRun
from ndr.labgen.attacks import AttackRun, LabRunAborted


def _attack_run(
    tag: str = "one",
    *,
    start: float | None = None,
    detector: str = "D2",
    variant: str = "nmap_fast",
) -> AttackRun:
    if start is None:
        start = clock.time()
    return AttackRun(
        detector=detector,
        variant_id=variant,
        evasive=False,
        attacker_ip="10.77.0.11",
        victim_ip="10.77.0.10",
        start_ts=start,
        end_ts=start + 60.0,
        params={"guest": 210, "duration": 60.0},
    )


def _label(
    run_id: str,
    *,
    start: float | None = None,
    notes: str = "evasive=false; exit_code=0",
) -> GroundTruthRun:
    if start is None:
        start = clock.time()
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
        notes=notes,
    )


def test_attack_dry_run_plans_without_writing_labels(
    monkeypatch, tmp_path, capsys
):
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
    # A dry run only prints the plan: no labels file may appear, not even at
    # the default --out.
    assert not list(tmp_path.iterdir())
    out = capsys.readouterr().out
    assert "planned lab-d2-nmap_fast-1000" in out
    assert "dry run, nothing written" in out


def test_attack_aborts_are_logged_and_affect_exit_code(monkeypatch, tmp_path, capsys):
    runs = [_attack_run("one"), _attack_run("two")]
    calls = 0

    def fake_run(run, *, dry_run=False):
        nonlocal calls
        calls += 1
        if calls == 1:
            raise LabRunAborted("CT 201 listener did not start")
        return _label("lab-d2-nmap_fast-2000")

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
    earlier = _label("lab-d2-nmap_fast-500")
    (tmp_path / "labels-2026-12-12.json").write_text(
        json.dumps([earlier.model_dump(mode="json")]), encoding="utf-8"
    )

    def fake_run(run, *, dry_run=False):
        return _label("lab-d2-nmap_fast-1000")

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


def test_attack_sleeps_for_planned_start_and_skips_past(monkeypatch, tmp_path, capsys):
    now = clock.time()
    runs = [
        _attack_run("future", start=now + 30),
        _attack_run("past", start=now - 1200),
    ]
    sleeps: list[float] = []
    calls: list[float] = []

    def fake_run(run, *, dry_run=False):
        calls.append(run.start_ts)
        return _label("lab-d2-nmap_fast-future")

    monkeypatch.setattr("ndr.labgen.attacks.plan_attacks", lambda **kw: runs)
    monkeypatch.setattr("ndr.labgen.attacks.run_attack", fake_run)
    monkeypatch.setattr("ndr.cli.time.sleep", lambda seconds: sleeps.append(seconds))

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

    assert code == 1  # an unlabelled past run is a missed run
    assert calls == [runs[0].start_ts]
    assert sleeps and 25 <= sleeps[0] <= 31
    err = capsys.readouterr().err
    assert "skipped_past" in err and '"already_labelled": false' in err
    labels = json.loads((tmp_path / "labels-2026-12-12.json").read_text())
    assert [item["run_id"] for item in labels] == ["lab-d2-nmap_fast-future"]


def _hydra_run() -> AttackRun:
    return AttackRun(
        detector="D3",
        variant_id="hydra_ssh",
        evasive=False,
        attacker_ip="10.77.0.11",
        victim_ip="10.77.0.10",
        start_ts=clock.time(),
        end_ts=clock.time() + 60.0,
        params={"guest": 210, "duration": 60.0},
    )


def test_attack_excludes_unexpected_exit(monkeypatch, tmp_path, capsys):
    def fake_run(run, *, dry_run=False):
        return _label("lab-d2-nmap_fast-bad", notes="evasive=false; exit_code=2")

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
            "--out",
            str(tmp_path),
        ]
    )

    assert code == 1
    assert "failed D2/nmap_fast" in capsys.readouterr().err
    labels = json.loads((tmp_path / "labels-2026-12-12.json").read_text())
    assert labels == []


def test_attack_accepts_zero_for_any_variant(monkeypatch, tmp_path):
    def fake_run(run, *, dry_run=False):
        return _label("lab-d2-nmap_fast-0", notes="evasive=false; exit_code=0")

    monkeypatch.setattr("ndr.labgen.attacks.plan_attacks", lambda **kw: [_attack_run()])
    monkeypatch.setattr("ndr.labgen.attacks.run_attack", fake_run)
    monkeypatch.setattr("ndr.cli.time.sleep", lambda seconds: None)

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
    assert [item["run_id"] for item in labels] == ["lab-d2-nmap_fast-0"]


@pytest.mark.parametrize(
    ("detector", "variant"),
    [
        ("D3", "hydra_slow"),
        ("D7", "iodine"),
        ("D7", "dnscat2"),
    ],
)
def test_attack_accepts_timeout_for_loop_variants(
    detector, variant, monkeypatch, tmp_path, capsys
):
    run_id = f"lab-{detector.lower()}-{variant}-124"

    def fake_run(run, *, dry_run=False):
        return _label(run_id, notes="evasive=false; exit_code=124")

    monkeypatch.setattr(
        "ndr.labgen.attacks.plan_attacks",
        lambda **kw: [_attack_run(detector=detector, variant=variant)],
    )
    monkeypatch.setattr("ndr.labgen.attacks.run_attack", fake_run)
    monkeypatch.setattr("ndr.cli.time.sleep", lambda seconds: None)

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
    assert [item["run_id"] for item in labels] == [run_id]
    out = capsys.readouterr().out
    assert "124 only for" in out
    assert variant in out


@pytest.mark.parametrize(
    ("detector", "variant"),
    [
        ("D2", "nmap_fast"),
        ("D7", "dns_fast"),
    ],
)
def test_attack_rejects_timeout_for_other_variants(
    detector, variant, monkeypatch, tmp_path
):
    run_id = f"lab-{detector.lower()}-{variant}-124"

    def fake_run(run, *, dry_run=False):
        return _label(run_id, notes="evasive=false; exit_code=124")

    monkeypatch.setattr(
        "ndr.labgen.attacks.plan_attacks",
        lambda **kw: [_attack_run(detector=detector, variant=variant)],
    )
    monkeypatch.setattr("ndr.labgen.attacks.run_attack", fake_run)
    monkeypatch.setattr("ndr.cli.time.sleep", lambda seconds: None)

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
        == 1
    )
    labels = json.loads((tmp_path / "labels-2026-12-12.json").read_text())
    assert labels == []


def test_attack_skip_past_is_not_fatal_when_already_labelled(
    monkeypatch, tmp_path, capsys
):
    now = clock.time()
    past = _attack_run("past", start=now - 1200)
    run_id = f"lab-d2-nmap_fast-{int(past.start_ts)}"
    (tmp_path / "labels-2026-12-12.json").write_text(
        json.dumps([_label(run_id, start=now - 1200).model_dump(mode="json")]),
        encoding="utf-8",
    )
    calls: list[float] = []

    def fake_run(run, *, dry_run=False):
        calls.append(run.start_ts)
        return _label("unexpected")

    monkeypatch.setattr("ndr.labgen.attacks.plan_attacks", lambda **kw: [past])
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
    assert calls == []
    out = capsys.readouterr().out
    assert "skipped_past" in out and '"already_labelled": true' in out


def test_attack_accepts_hydra_exit_one(monkeypatch, tmp_path):
    def fake_run(run, *, dry_run=False):
        return _label("lab-d3-hydra_ssh-1", notes="evasive=false; exit_code=1")

    monkeypatch.setattr("ndr.labgen.attacks.plan_attacks", lambda **kw: [_hydra_run()])
    monkeypatch.setattr("ndr.labgen.attacks.run_attack", fake_run)
    monkeypatch.setattr("ndr.cli.time.sleep", lambda seconds: None)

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
    assert [item["run_id"] for item in labels] == ["lab-d3-hydra_ssh-1"]


@pytest.mark.parametrize(
    ("detector", "variant"),
    [
        ("D2", "nmap_fast"),
        ("D7", "iodine"),
    ],
)
def test_attack_rejects_exit_one_outside_hydra_and_marks_run(
    detector, variant, monkeypatch, tmp_path, capsys
):
    attack_root = tmp_path / "attacks"
    run_id = f"lab-{detector.lower()}-{variant}-1"
    run_dir = attack_root / run_id
    run_dir.mkdir(parents=True)
    (run_dir / "run.json").write_text("{}\n", encoding="utf-8")
    monkeypatch.setattr("ndr.labgen.attacks.ATTACK_ROOT", attack_root)

    def fake_run(run, *, dry_run=False):
        return _label(run_id, notes="evasive=false; exit_code=1")

    monkeypatch.setattr(
        "ndr.labgen.attacks.plan_attacks",
        lambda **kw: [_attack_run(detector=detector, variant=variant)],
    )
    monkeypatch.setattr("ndr.labgen.attacks.run_attack", fake_run)
    monkeypatch.setattr("ndr.cli.time.sleep", lambda seconds: None)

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
        == 1
    )
    assert f"failed {detector}/{variant}" in capsys.readouterr().err
    labels = json.loads((tmp_path / "labels-2026-12-12.json").read_text())
    assert labels == []
    marked = json.loads((run_dir / "run.json").read_text())
    assert "failed_exit=1" in marked["notes"]

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from ndr.cli import main
from ndr.contracts import ModelMetadata
from ndr.recalibrate import recalibrate_model
from ndr.runtime import model_dirs_from_root, run_infer
from ndr.synth.beacon import generate_beacon_corpus
from ndr.synth.dns import generate_dns_corpus
from ndr.synth.scan import generate_scan_corpus

FP_BUDGET_PER_DAY = 50.0
SEED = 7


def _stage_corpus(
    corpus: Path, runs_root: Path, name: str, sections: tuple[list[Path], ...]
) -> dict[str, list[str]]:
    target = runs_root / name
    target.mkdir()
    staged: dict[str, list[str]] = {}
    for section, run_dirs in zip(("train", "calibration", "report"), sections):
        entries = []
        for run_dir in run_dirs:
            link = target / run_dir.name
            os.symlink(run_dir.resolve(), link)
            entries.append(f"{name}/{run_dir.name}")
        staged[section] = entries
    return staged


def _write_config(
    configs: Path,
    detector: str,
    runs: dict[str, list[str]],
    min_events: int,
) -> None:
    payload = {
        "detector": detector,
        "scorer": "heuristic",
        "fp_budget_per_day": FP_BUDGET_PER_DAY,
        "min_events": min_events,
        "train": runs["train"],
        "calibration": runs["calibration"],
        "report": runs["report"],
        "notes": "synthetic tiny public config",
    }
    (configs / f"{detector}.json").write_text(
        json.dumps(payload), encoding="utf-8"
    )
    (configs.parent / "audits" / f"{detector}.md").write_text(
        f"""# Audit {detector}

## 1. Nguồn

Tiny synthetic.

## 4. Quyết định

**Heuristic.** Tiny synthetic evidence.

## 5. Giới hạn

- Tiny synthetic.
""",
        encoding="utf-8",
    )


def _stage_runs(run_dirs: list[Path], destination: Path) -> Path:
    destination.mkdir()
    for run_dir in run_dirs:
        os.symlink(run_dir.resolve(), destination / run_dir.name)
    return destination


def _benign_dirs(corpus: Path) -> list[Path]:
    return sorted(
        path.parent
        for path in corpus.glob("*/run.json")
        if json.loads(path.read_text(encoding="utf-8"))["kind"] == "benign"
    )


def _attack_dirs(corpus: Path) -> list[Path]:
    return sorted(
        path.parent
        for path in corpus.glob("*/run.json")
        if json.loads(path.read_text(encoding="utf-8"))["kind"] == "attack"
    )


def _partition(corpus: Path) -> tuple[list[Path], list[Path], list[Path]]:
    benign = _benign_dirs(corpus)
    attacks = _attack_dirs(corpus)
    train = benign[:2] + attacks[:2]
    calibration = benign[2:6]
    report = benign[6:] + attacks[2:]
    return train, calibration, report


def test_public_train_d2_d5_d7_end_to_end(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    scans = tmp_path / "scans"
    beacons = tmp_path / "beacons"
    dns = tmp_path / "dns"
    generate_scan_corpus(scans, seed=SEED, benign_runs=8, attack_runs=6)
    generate_beacon_corpus(beacons, seed=SEED, benign_runs=8, attack_runs=6)
    generate_dns_corpus(dns, seed=SEED, benign_runs=8, attack_runs=6)

    runs_root = tmp_path / "runs"
    runs_root.mkdir()
    configs = tmp_path / "configs"
    configs.mkdir()
    (tmp_path / "audits").mkdir()

    scan_split = _partition(scans)
    beacon_split = _partition(beacons)
    dns_split = _partition(dns)
    _write_config(
        configs,
        "D2",
        _stage_corpus(scans, runs_root, "d2", scan_split),
        10,
    )
    _write_config(
        configs,
        "D5",
        _stage_corpus(beacons, runs_root, "d5", beacon_split),
        8,
    )
    _write_config(
        configs,
        "D7",
        _stage_corpus(dns, runs_root, "d7", dns_split),
        10,
    )

    models = tmp_path / "models-public"
    code = main(
        [
            "public-train",
            "--runs",
            str(runs_root),
            "--configs",
            str(configs),
            "--audits",
            str(tmp_path / "audits"),
            "--out",
            str(models),
            "--detectors",
            "D2",
            "D5",
            "D7",
            "--seed",
            str(SEED),
        ]
    )
    assert code == 0, capsys.readouterr().err

    assert set(model_dirs_from_root(models)) == {"scan", "beacon", "dns"}
    for key in ("scan", "beacon", "dns"):
        metadata = ModelMetadata.model_validate_json(
            (models / key / "metadata.json").read_text(encoding="utf-8")
        )
        assert metadata.training["calibration_source"] == "public"
        assert metadata.training["fp_budget_per_day"] == FP_BUDGET_PER_DAY

    evaluation = json.loads(
        (models / "public-eval.json").read_text(encoding="utf-8")
    )
    assert set(evaluation["detectors"]) == {"D2", "D5", "D7"}
    for entry in evaluation["detectors"].values():
        assert "run_recall" in entry
        assert entry["run_recall"]["ci_low"] <= entry["run_recall"]["value"]
        assert entry["alert_fp_per_day"]["ci_low"] <= entry["alert_fp_per_day"]["value"]

    manifest = json.loads((models / "MANIFEST.json").read_text(encoding="utf-8"))
    assert set(manifest["models"]) == {"scan", "beacon", "dns"}
    for entry in manifest["models"].values():
        assert entry["config_sha256"]
        assert entry["audit_doc"]
        assert "Heuristic" in entry["decision"]

    for detector, key, report_dirs in (
        ("D2", "scan", scan_split[2]),
        ("D5", "beacon", beacon_split[2]),
        ("D7", "dns", dns_split[2]),
    ):
        runs_dir = _stage_runs(
            report_dirs, tmp_path / f"infer-runs-{detector}"
        )
        summary = run_infer(
            runs_dir=runs_dir,
            workdir=tmp_path / f"infer-out-{detector}",
            model_dirs={key: models / key},
        )
        assert summary["detectors"][detector]["detections"] > 0
        assert summary["total_alerts"] >= 1

    for detector, key, corpus in (
        ("D2", "scan", scans),
        ("D5", "beacon", beacons),
        ("D7", "dns", dns),
    ):
        out = tmp_path / f"recalibrated-{detector}"
        metadata = recalibrate_model(
            models / key,
            _benign_dirs(corpus),
            out,
            fp_budget_per_day=FP_BUDGET_PER_DAY,
        )
        assert metadata.training["calibration_source"] == "target"
        reloaded = ModelMetadata.model_validate_json(
            (out / "metadata.json").read_text(encoding="utf-8")
        )
        assert reloaded == metadata
        rerun = run_infer(
            runs_dir=tmp_path / f"infer-runs-{detector}",
            workdir=tmp_path / f"recalibrated-out-{detector}",
            model_dirs={key: out},
        )
        assert rerun["detectors"][detector]["detections"] > 0

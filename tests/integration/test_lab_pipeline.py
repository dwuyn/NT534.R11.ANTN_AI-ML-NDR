from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from ndr.contracts import GroundTruthRun
from ndr.lab import prepare_lab_runs, run_lab_eval, train_lab_models
from ndr.synth.beacon import generate_beacon_corpus
from ndr.synth.brute import generate_brute_corpus
from ndr.synth.dns import generate_dns_corpus
from ndr.synth.generate import generate
from ndr.synth.scan import generate_scan_corpus

MODEL_NAMES = ("anomaly", "scan", "brute", "beacon", "dns")


def _manifest(prelab: Path) -> list[dict]:
    runs: list[dict] = []
    for detector in ("d2", "d3", "d5", "d7"):
        for path in sorted((prelab / detector / "synthetic").glob("*/run.json")):
            runs.append(json.loads(path.read_text(encoding="utf-8")))
    for path in sorted((prelab / "d1" / "synthetic").glob("*/run.json")):
        run = json.loads(path.read_text(encoding="utf-8"))
        if run["kind"] == "benign":
            runs.append(run)
    return runs


def _raw_logs(prelab: Path, raw: Path) -> None:
    raw.mkdir(parents=True)
    for log_type in ("conn", "dns", "ssh", "ftp"):
        with (raw / f"{log_type}.log").open("w", encoding="utf-8") as out:
            for detector in ("d1", "d2", "d3", "d5", "d7"):
                for run_dir in sorted(
                    (prelab / detector / "synthetic").glob("*")
                ):
                    path = run_dir / f"{log_type}.jsonl"
                    if path.is_file():
                        out.write(path.read_text(encoding="utf-8"))


def test_lab_prepare_end_to_end(tmp_path: Path, prelab_run) -> None:
    prelab = prelab_run.workdir

    manifest_data = _manifest(prelab)
    manifest = [GroundTruthRun.model_validate(item) for item in manifest_data]
    # 48 D1 benign runs + D2 8 benign/6 attack + D3 18/6 + D5 150/6 +
    # D7 60/6: 308 runs total.
    assert len(manifest) == 308

    raw = tmp_path / "raw"
    _raw_logs(prelab, raw)
    lab_runs = tmp_path / "lab-runs"
    paths = prepare_lab_runs([raw], manifest, lab_runs)
    assert len(paths) == 308
    assert all((path / "run.json").is_file() for path in paths)
    assert not (lab_runs / "d4").exists()
    assert not (lab_runs / "d6").exists()


def _write_splits(
    root: Path,
    plan: dict[str, tuple[str, int, int, int]],
) -> Path:
    """Write split entries: ``(subdir, benign_train, benign_cal, attack_train)``."""

    payload: dict[str, dict[str, list[str]]] = {}
    for detector, (subdir, benign_train, benign_cal, attack_train) in plan.items():
        records = [
            json.loads(path.read_text(encoding="utf-8"))
            for path in sorted((root / subdir).glob("*/run.json"))
        ]
        benign = sorted(
            record["run_id"] for record in records if record["kind"] == "benign"
        )
        attacks = sorted(
            record["run_id"] for record in records if record["kind"] == "attack"
        )
        payload[detector] = {
            "train": [
                f"{subdir}/{run_id}"
                for run_id in benign[:benign_train] + attacks[:attack_train]
            ],
            "calibration": [
                f"{subdir}/{run_id}"
                for run_id in benign[benign_train : benign_train + benign_cal]
            ],
            "report": [
                f"{subdir}/{run_id}"
                for run_id in benign[benign_train + benign_cal :]
                + attacks[attack_train:]
            ],
        }
    path = root.parent / "splits.json"
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return path


def build_lab_fixture(tmp_path: Path) -> tuple[Path, Path]:
    """Synthetic corpora long enough to resolve production FP budgets."""

    root = tmp_path / "lab"
    generate(out_dir=root / "d1", seed=42, benign_runs=48, attack_runs=4)
    generate_scan_corpus(
        out_dir=root / "d2", seed=42, benign_runs=104, attack_runs=8
    )
    generate_brute_corpus(
        out_dir=root / "d3", seed=42, benign_runs=104, attack_runs=8
    )
    generate_beacon_corpus(
        out_dir=root / "d5", seed=42, benign_runs=150, attack_runs=8
    )
    generate_dns_corpus(
        out_dir=root / "d7", seed=42, benign_runs=104, attack_runs=8
    )
    splits = _write_splits(
        root,
        {
            "D1": ("d1", 4, 42, 2),
            "D2": ("d2", 4, 98, 3),
            "D3": ("d3", 4, 98, 3),
            "D5": ("d5", 4, 144, 3),
            "D7": ("d7", 4, 98, 3),
        },
    )
    return root, splits


def _small_lab_fixture(tmp_path: Path) -> tuple[Path, Path]:
    root = tmp_path / "small"
    generate(out_dir=root / "d1", seed=42, benign_runs=6, attack_runs=4)
    generate_scan_corpus(out_dir=root / "d2", seed=42)
    generate_brute_corpus(out_dir=root / "d3", seed=42)
    generate_beacon_corpus(out_dir=root / "d5", seed=42)
    generate_dns_corpus(out_dir=root / "d7", seed=42)
    splits = _write_splits(
        root,
        {
            "D1": ("d1", 2, 2, 1),
            "D2": ("d2", 2, 2, 2),
            "D3": ("d3", 2, 2, 2),
            "D5": ("d5", 2, 2, 2),
            "D7": ("d7", 2, 2, 2),
        },
    )
    return root, splits


def _blank_section(
    root: Path, splits: Path, detectors: list[str], section: str
) -> None:
    """Replace one split section with a run whose logs hold no windows."""

    payload = json.loads(splits.read_text(encoding="utf-8"))
    for detector in detectors:
        donor = root / payload[detector]["train"][0]
        subdir = payload[detector]["train"][0].split("/")[0]
        record = json.loads((donor / "run.json").read_text(encoding="utf-8"))
        run_id = f"blank-{section}"
        record["run_id"] = run_id
        blank = root / subdir / run_id
        blank.mkdir()
        (blank / "run.json").write_text(json.dumps(record), encoding="utf-8")
        for name in ("conn.jsonl", "ssh.jsonl", "dns.jsonl"):
            (blank / name).write_text("", encoding="utf-8")
        payload[detector][section] = [f"{subdir}/{run_id}"]
    splits.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


def _mixed_lab_fixture(
    tmp_path: Path, blank_section: str = "calibration"
) -> tuple[Path, Path]:
    """D1 trainable; D2/D3/D5/D7 skip on an empty split section."""

    root = tmp_path / "mixed"
    generate(out_dir=root / "d1", seed=42, benign_runs=48, attack_runs=4)
    generate_scan_corpus(out_dir=root / "d2", seed=42)
    generate_brute_corpus(out_dir=root / "d3", seed=42)
    generate_beacon_corpus(out_dir=root / "d5", seed=42)
    generate_dns_corpus(out_dir=root / "d7", seed=42)
    splits = _write_splits(
        root,
        {
            "D1": ("d1", 4, 42, 2),
            "D2": ("d2", 2, 2, 2),
            "D3": ("d3", 2, 2, 2),
            "D5": ("d5", 2, 2, 2),
            "D7": ("d7", 2, 2, 2),
        },
    )
    _blank_section(root, splits, ["D2", "D3", "D5", "D7"], blank_section)
    return root, splits


def report_run_ids(splits: Path) -> set[str]:
    payload = json.loads(splits.read_text(encoding="utf-8"))
    return {
        Path(entry).name
        for split in payload.values()
        if isinstance(split, dict)
        for entry in split["report"]
    }


def report_run_ids_by_kind(root: Path, splits: Path, detector: str) -> tuple[set[str], set[str]]:
    payload = json.loads(splits.read_text(encoding="utf-8"))
    benign: set[str] = set()
    attack: set[str] = set()
    for entry in payload[detector]["report"]:
        record = json.loads((root / entry / "run.json").read_text(encoding="utf-8"))
        (benign if record["kind"] == "benign" else attack).add(Path(entry).name)
    return benign, attack


def test_lab_train_then_eval_uses_report_only(tmp_path: Path) -> None:
    root, splits = build_lab_fixture(tmp_path)
    summary = train_lab_models(root, splits, tmp_path / "models")
    models = tmp_path / "models"
    manifest = json.loads((models / "MANIFEST.json").read_text(encoding="utf-8"))

    assert manifest["splits_sha256"] == hashlib.sha256(splits.read_bytes()).hexdigest()
    assert len(manifest["commit"]) == 40
    assert manifest["created_at"]
    assert set(manifest["models"]) == set(MODEL_NAMES)
    for entry in manifest["models"].values():
        assert "status" not in entry, entry
        assert entry["scorer"]
        assert entry["calibration"]
    assert set(summary["models"]) == set(MODEL_NAMES)

    checksums = (models / "SHA256SUMS").read_text(encoding="utf-8")
    assert f"{hashlib.sha256((models / 'MANIFEST.json').read_bytes()).hexdigest()}  MANIFEST.json" in checksums
    assert "  cards/anomaly.md" in checksums
    assert sorted(path.name for path in (models / "cards").glob("*.md")) == sorted(
        f"{name}.md" for name in MODEL_NAMES
    )

    out = run_lab_eval(root, splits, models, tmp_path / "eval")
    evaluated = {run for entry in out["detectors"].values() for run in entry["runs"]}
    assert evaluated == report_run_ids(splits)
    assert "alert_fp_per_day" in out["total"]
    _, d1_attack = report_run_ids_by_kind(root, splits, "D1")
    assert set(out["total"]["runs"]) == report_run_ids(splits) - d1_attack
    assert set(out["detectors"]) == {"D1", "D2", "D3", "D5", "D7"}
    assert out["skipped"] == [
        {"detector": "D6", "reason": "not in split manifest"}
    ]
    assert (tmp_path / "eval" / "summary.json").is_file()
    d1 = out["detectors"]["D1"]
    assert "detector_fp_per_day" in d1
    assert "run_recall" not in d1
    assert "alert_fp_per_day" not in d1
    lab_report = (tmp_path / "eval" / "lab.md").read_text(encoding="utf-8")
    assert "| D1 |" in lab_report
    d5_report = json.loads(splits.read_text(encoding="utf-8"))["D5"]["report"]
    staged = tmp_path / "eval" / "report-runs" / "D5" / Path(d5_report[0]).name
    assert staged.is_symlink()


def test_lab_train_records_calibration_skips(tmp_path: Path) -> None:
    root, splits = _small_lab_fixture(tmp_path)
    summary = train_lab_models(root, splits, tmp_path / "models")

    manifest = json.loads(
        (tmp_path / "models" / "MANIFEST.json").read_text(encoding="utf-8")
    )
    assert set(summary["models"]) == set(MODEL_NAMES)
    for name, entry in manifest["models"].items():
        assert entry["status"] == "skipped", (name, entry)
        assert "insufficient benign windows for calibration" in entry["reason"]
        assert not (tmp_path / "models" / name).exists()

    out = run_lab_eval(root, splits, tmp_path / "models", tmp_path / "eval")
    assert out["detectors"] == {}
    assert {entry["detector"] for entry in out["skipped"]} == {
        "D1",
        "D2",
        "D3",
        "D5",
        "D6",
        "D7",
    }
    assert out["total"] is None
    lab_report = (tmp_path / "eval" / "lab.md").read_text(encoding="utf-8")
    assert "No detector trained; report metrics are null." in lab_report


def test_lab_train_skips_empty_calibration_windows(tmp_path: Path) -> None:
    root, splits = _small_lab_fixture(tmp_path)
    _blank_section(root, splits, ["D1", "D2", "D3", "D5", "D7"], "calibration")

    summary = train_lab_models(root, splits, tmp_path / "models")

    need = {
        "anomaly": 200,
        "scan": 200,
        "brute": 200,
        "beacon": 200,
        "dns": 200,
    }
    for name, entry in summary["models"].items():
        assert entry["status"] == "skipped", (name, entry)
        assert entry["reason"] == (
            "insufficient benign windows for calibration: "
            f"0 < {need[name]}"
        )
        assert not (tmp_path / "models" / name).exists()


def test_lab_eval_total_uses_trained_detectors_only(tmp_path: Path) -> None:
    root, splits = _mixed_lab_fixture(tmp_path)
    train_lab_models(root, splits, tmp_path / "models")
    manifest = json.loads(
        (tmp_path / "models" / "MANIFEST.json").read_text(encoding="utf-8")
    )
    assert "status" not in manifest["models"]["anomaly"]
    for name in ("scan", "brute", "beacon", "dns"):
        assert manifest["models"][name]["status"] == "skipped"

    out = run_lab_eval(root, splits, tmp_path / "models", tmp_path / "eval")

    payload = json.loads(splits.read_text(encoding="utf-8"))
    d1_benign, d1_attack = report_run_ids_by_kind(root, splits, "D1")
    assert set(out["detectors"]) == {"D1"}
    assert out["total"]["detectors"] == ["D1"]
    assert set(out["total"]["runs"]) == d1_benign
    assert d1_attack
    skipped_report = {
        Path(entry).name
        for detector in ("D2", "D3", "D5", "D7")
        for entry in payload[detector]["report"]
    }
    assert skipped_report.isdisjoint(out["total"]["runs"])


def test_lab_eval_requires_matching_manifest(tmp_path: Path) -> None:
    root, splits = _small_lab_fixture(tmp_path)
    train_lab_models(root, splits, tmp_path / "models")

    with pytest.raises(FileNotFoundError, match="MANIFEST.json"):
        run_lab_eval(
            root, splits, tmp_path / "empty-models", tmp_path / "eval-missing"
        )

    models = tmp_path / "models"
    stored = json.loads((models / "MANIFEST.json").read_text(encoding="utf-8"))[
        "splits_sha256"
    ]
    splits.write_text(splits.read_text(encoding="utf-8") + "\n", encoding="utf-8")
    computed = hashlib.sha256(splits.read_bytes()).hexdigest()

    with pytest.raises(ValueError) as info:
        run_lab_eval(root, splits, models, tmp_path / "eval-mismatch")
    message = str(info.value)
    assert stored in message
    assert computed in message


def test_lab_train_skips_empty_train_windows(tmp_path: Path) -> None:
    root, splits = _mixed_lab_fixture(tmp_path, blank_section="train")
    train_lab_models(root, splits, tmp_path / "models")
    manifest = json.loads(
        (tmp_path / "models" / "MANIFEST.json").read_text(encoding="utf-8")
    )
    assert "status" not in manifest["models"]["anomaly"]
    for name in ("scan", "brute", "beacon", "dns"):
        entry = manifest["models"][name]
        assert entry["status"] == "skipped", (name, entry)
        assert entry["reason"] == (
            "insufficient benign windows for calibration: 0 < 1"
        )

    out = run_lab_eval(root, splits, tmp_path / "models", tmp_path / "eval")
    d1_benign, _ = report_run_ids_by_kind(root, splits, "D1")
    assert set(out["detectors"]) == {"D1"}
    assert set(out["total"]["runs"]) == d1_benign

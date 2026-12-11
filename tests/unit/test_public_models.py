from __future__ import annotations

import hashlib
import json
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from ndr import public_models
from ndr.beacon.train import train_beacon
from ndr.contracts import ModelMetadata
from ndr.dns.train import train_dns, train_dns_heuristic
from ndr.features.calibration import InsufficientBenignWindows
from ndr.public_models import (
    PUBLIC_TRAINERS,
    build_split,
    load_public_configs,
    read_audit_doc,
    train_public_models,
)

BASE_TS = datetime(2026, 1, 1, tzinfo=UTC)
LOG_FILES = (
    "conn.jsonl",
    "ssh.jsonl",
    "dns.jsonl",
    "http.jsonl",
    "smb_mapping.jsonl",
)


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _write_run(
    runs_root: Path,
    relative: str,
    run_id: str,
    *,
    kind: str = "benign",
    source: str = "src",
) -> Path:
    run_dir = runs_root / relative
    run_dir.mkdir(parents=True)
    payload = {
        "schema_version": "1.0",
        "run_id": run_id,
        "scenario": "tiny",
        "kind": kind,
        "variant": "tiny-variant",
        "start_ts": BASE_TS.isoformat(),
        "end_ts": (BASE_TS + timedelta(hours=1)).isoformat(),
        "attacker_ip": "10.0.0.66" if kind == "attack" else None,
        "victim_ip": "10.0.0.1" if kind == "attack" else None,
        "tool": "tiny",
        "source": source,
        "mitre_tactic": [],
        "mitre_technique": [],
        "expected_detection": [] if kind == "benign" else ["D2"],
        "notes": "tiny",
    }
    (run_dir / "run.json").write_text(json.dumps(payload), encoding="utf-8")
    for name in LOG_FILES:
        (run_dir / name).write_text("", encoding="utf-8")
    return run_dir


def _write_config(configs: Path, name: str, **overrides: object) -> Path:
    payload = {
        "detector": name,
        "scorer": "heuristic",
        "fp_budget_per_day": 50.0,
        "min_events": 10,
        "train": ["tiny/benign-train"],
        "calibration": ["tiny/benign-calibration"],
        "report": ["tiny/benign-report", "tiny/attack-report"],
        "notes": "tiny config",
    }
    payload.update(overrides)
    path = configs / f"{name}.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


def _write_audit(audits: Path, detector: str) -> Path:
    path = audits / f"{detector}.md"
    path.write_text(
        f"""# Audit {detector}

## 1. Nguồn và QC

Nguồn nhỏ.

## 3. Report split

Recall 1/1.

## 4. Quyết định

**Heuristic.** Bằng chứng nhỏ.

## 5. Giới hạn

- Giới hạn nhỏ.
""",
        encoding="utf-8",
    )
    return path


def _tiny_tree(tmp_path: Path) -> tuple[Path, Path, Path]:
    runs = tmp_path / "runs"
    _write_run(runs, "tiny/benign-train", "tiny-benign-train")
    _write_run(runs, "tiny/benign-calibration", "tiny-benign-calibration")
    _write_run(runs, "tiny/attack-calibration", "tiny-attack-calibration", kind="attack")
    _write_run(runs, "tiny/benign-report", "tiny-benign-report")
    _write_run(runs, "tiny/attack-report", "tiny-attack-report", kind="attack")
    configs = tmp_path / "configs"
    configs.mkdir()
    audits = tmp_path / "audits"
    audits.mkdir()
    return runs, configs, audits


def _fake_metadata(model_name: str, scorer: str, **kwargs: object) -> ModelMetadata:
    return ModelMetadata(
        model_name=model_name,
        version="0.1.0",
        created_at=datetime.now(UTC),
        stage="staging",
        feature_set_version="v-test",
        features=["f"],
        threshold=0.5,
        normalization={},
        scorer=scorer,
        calibration={"fp_budget_per_day": float(kwargs.get("fp_budget_per_day", 0))},
        training={
            "runs": [],
            "calibration_runs": [],
            "fp_budget_per_day": kwargs.get("fp_budget_per_day"),
            "min_events": kwargs.get("min_events"),
        },
        metrics={},
        owner="test",
    )


def _fake_trainer(model_name: str, scorer: str, calls: dict):
    def train(split, out_dir: Path, **kwargs: object) -> ModelMetadata:
        calls[model_name] = kwargs
        metadata = _fake_metadata(model_name, scorer, **kwargs)
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / "metadata.json").write_text(
            metadata.model_dump_json(), encoding="utf-8"
        )
        (out_dir / "artifact.bin").write_bytes(b"artifact")
        return metadata

    return train


def _patch_trainers(monkeypatch: pytest.MonkeyPatch, calls: dict) -> None:
    for (detector, scorer), entry in list(PUBLIC_TRAINERS.items()):
        model_name = public_models.DETECTOR_MODELS[detector]
        monkeypatch.setitem(
            PUBLIC_TRAINERS,
            (detector, scorer),
            replace(
                entry,
                train=_fake_trainer(
                    model_name,
                    entry.metadata_scorer,
                    calls,
                ),
            ),
        )


def _noop_scorer(input_dir: Path, model_dir: Path, out_path: Path) -> list:
    out_path.write_text("", encoding="utf-8")
    return []


def test_trainer_table_is_the_single_mapping() -> None:
    assert PUBLIC_TRAINERS[("D5", "heuristic")].train is train_beacon
    assert PUBLIC_TRAINERS[("D7", "heuristic")].train is train_dns_heuristic
    assert PUBLIC_TRAINERS[("D7", "lgbm")].train is train_dns
    assert (
        public_models.DETECTOR_MODELS["D5"] == "beacon"
    ), "D5 keeps the runtime model-dir key"
    assert dict(PUBLIC_TRAINERS[("D5", "heuristic")].fixed) == {
        "scorer": "heuristic"
    }
    assert PUBLIC_TRAINERS[("D5", "heuristic")].metadata_scorer == "heuristic"
    assert PUBLIC_TRAINERS[("D7", "lgbm")].metadata_scorer == "lgbm+heuristic"
    assert PUBLIC_TRAINERS[("D1", "iforest")].fixed_min_events == 1
    assert PUBLIC_TRAINERS[("D4", "heuristic")].fixed_min_events == 1


def test_load_public_configs_records_sha_and_resolves_paths(tmp_path: Path) -> None:
    runs, configs, _ = _tiny_tree(tmp_path)
    path = _write_config(configs, "D2")

    loaded = load_public_configs(configs)

    assert set(loaded) == {"D2"}
    config = loaded["D2"]
    assert config.sha256 == _sha256(path)
    assert config.fp_budget_per_day == 50.0
    assert config.min_events == 10
    assert config.train == ("tiny/benign-train",)
    split = build_split(config, runs)
    assert split.train == [runs / "tiny" / "benign-train"]
    assert split.calibration == [runs / "tiny" / "benign-calibration"]
    assert config.filename == "D2.json"


def test_load_public_configs_rejects_detector_file_mismatch(tmp_path: Path) -> None:
    configs = tmp_path / "configs"
    configs.mkdir()
    _write_config(configs, "D2", detector="D3")
    with pytest.raises(ValueError, match="D2.json.*D3"):
        load_public_configs(configs)


def test_load_public_configs_rejects_unknown_scorer(tmp_path: Path) -> None:
    configs = tmp_path / "configs"
    configs.mkdir()
    _write_config(configs, "D7", scorer="iforest")
    with pytest.raises(ValueError, match="D7.*iforest"):
        load_public_configs(configs)


def test_load_public_configs_rejects_absolute_run_path(tmp_path: Path) -> None:
    configs = tmp_path / "configs"
    configs.mkdir()
    _write_config(configs, "D2", train=["/abs/run"])
    with pytest.raises(ValueError, match="relative"):
        load_public_configs(configs)


def test_load_public_configs_rejects_empty_section(tmp_path: Path) -> None:
    configs = tmp_path / "configs"
    configs.mkdir()
    _write_config(configs, "D2", calibration=[])
    with pytest.raises(ValueError, match="calibration"):
        load_public_configs(configs)


def test_build_split_rejects_a_run_in_two_sections(tmp_path: Path) -> None:
    runs, configs, _ = _tiny_tree(tmp_path)
    _write_config(
        configs,
        "D2",
        calibration=["tiny/benign-calibration", "tiny/benign-train"],
    )
    config = load_public_configs(configs)["D2"]
    with pytest.raises(ValueError, match="benign-train.*train.*calibration"):
        build_split(config, runs)


def test_build_split_rejects_missing_run_directory(tmp_path: Path) -> None:
    runs, configs, _ = _tiny_tree(tmp_path)
    _write_config(configs, "D2", report=["tiny/does-not-exist"])
    config = load_public_configs(configs)["D2"]
    with pytest.raises(FileNotFoundError, match="does-not-exist"):
        build_split(config, runs)


def test_read_audit_doc_keeps_decision_and_limits(tmp_path: Path) -> None:
    path = _write_audit(tmp_path, "D2")
    doc = read_audit_doc(path)
    assert "Heuristic" in doc.decision
    assert "Giới hạn nhỏ" in doc.limits
    assert "Recall 1/1" in doc.report
    assert "Nguồn nhỏ" not in doc.decision


def test_read_audit_doc_requires_a_decision(tmp_path: Path) -> None:
    path = tmp_path / "D2.md"
    path.write_text("# Audit D2\n\n## 1. Sources\n", encoding="utf-8")
    with pytest.raises(ValueError, match="decision"):
        read_audit_doc(path)


def test_train_public_models_wires_budget_min_events_and_artifacts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runs, configs, audits = _tiny_tree(tmp_path)
    _write_config(configs, "D2", fp_budget_per_day=24.0, min_events=10)
    _write_config(
        configs, "D7", fp_budget_per_day=12.0, min_events=4, scorer="heuristic"
    )
    _write_audit(audits, "D2")
    _write_audit(audits, "D7")
    calls: dict = {}
    _patch_trainers(monkeypatch, calls)
    for detector in ("D2", "D7"):
        monkeypatch.setitem(public_models.SCORERS, detector, _noop_scorer)
    out = tmp_path / "models"

    manifest = train_public_models(
        runs,
        configs,
        audits,
        out,
        seed=7,
        detectors={"D2", "D7"},
    )

    assert calls["scan"] == {"fp_budget_per_day": 24.0}
    assert calls["dns"] == {"fp_budget_per_day": 12.0, "min_events": 4}
    for key in ("scan", "dns"):
        metadata = ModelMetadata.model_validate_json(
            (out / key / "metadata.json").read_text(encoding="utf-8")
        )
        assert metadata.training["calibration_source"] == "public"
        assert metadata.training["config_sha256"] == _sha256(
            configs / f"{'D2' if key == 'scan' else 'D7'}.json"
        )
        card = (out / "cards" / f"{key}.md")
        assert card.is_file()
        text = card.read_text(encoding="utf-8")
        assert "public-eval" in text
        assert (
            "Ngưỡng hiệu chỉnh trên benign public — phải chạy `ndr recalibrate` "
            "trên benign của mạng đích trước khi triển khai" in text
        )
    entry = manifest["models"]["scan"]
    assert entry["detector"] == "D2"
    assert entry["fp_budget_per_day"] == 24.0
    assert entry["config_sha256"] == _sha256(configs / "D2.json")
    assert entry["audit_doc"].endswith("D2.md")
    assert "Heuristic" in entry["decision"]
    assert manifest["sources"]["src"]["runs"] == 4
    evaluation = json.loads((out / "public-eval.json").read_text(encoding="utf-8"))
    assert set(evaluation["detectors"]) == {"D2", "D7"}
    assert (out / "public-eval.md").is_file()
    sums = (out / "SHA256SUMS").read_text(encoding="utf-8").splitlines()
    assert any(line.endswith("  scan/metadata.json") for line in sums)
    assert any(line.endswith("  cards/scan.md") for line in sums)
    assert any(line.endswith("  public-eval.json") for line in sums)
    assert not any("SHA256SUMS" in line for line in sums)


def test_select_configs_returns_only_requested_detectors() -> None:
    configs = {
        detector: public_models.PublicConfig(
            detector=detector,
            scorer="heuristic",
            fp_budget_per_day=1.0,
            min_events=1,
            train=("a",),
            calibration=("b",),
            report=("c",),
            notes="",
            path=Path(f"{detector}.json"),
            sha256="0",
        )
        for detector in public_models.DETECTOR_KEYS
    }

    selected = public_models._select_configs(configs, {"D2", "D7"})

    assert [config.detector for config in selected] == ["D2", "D7"]


def test_enrich_benign_sources_rejects_an_unattributed_split(
    tmp_path: Path,
) -> None:
    from ndr.contracts import GroundTruthRun
    from ndr.public_models import PublicConfig, enrich_benign_sources

    runs_root = tmp_path / "runs"
    for name, source in (("r0", "src-a"), ("r1", "src-b")):
        run_dir = runs_root / name
        run_dir.mkdir(parents=True)
        run = GroundTruthRun(
            run_id=name,
            scenario="test",
            kind="benign",
            variant=source,
            start_ts=datetime(2026, 1, 1, tzinfo=UTC),
            end_ts=datetime(2026, 1, 2, tzinfo=UTC),
            source=source,
            tool="test",
        )
        (run_dir / "run.json").write_text(run.model_dump_json(), encoding="utf-8")
    config = PublicConfig(
        detector="D7",
        scorer="heuristic",
        fp_budget_per_day=24.0,
        min_events=10,
        train=("r0",),
        calibration=("r0",),
        report=("r0", "r1"),
        notes="",
        path=Path("D7.json"),
        sha256="0",
    )
    evaluations = {"D7": {"alert_fp_per_day": {"count": 2}}}

    with pytest.raises(ValueError, match="without per-source FP counts"):
        enrich_benign_sources(evaluations, {"D7": config}, runs_root)


def test_train_public_models_requires_all_detectors_by_default(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runs, configs, audits = _tiny_tree(tmp_path)
    _write_config(configs, "D2")
    _patch_trainers(monkeypatch, {})
    with pytest.raises(ValueError, match="missing D1, D3, D4, D5, D6, D7"):
        train_public_models(runs, configs, audits, tmp_path / "models")


def test_train_public_models_fails_loudly_on_calibration_floor(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runs, configs, audits = _tiny_tree(tmp_path)
    _write_config(configs, "D2")
    _write_audit(audits, "D2")

    def too_small(split, out_dir: Path, **kwargs: object) -> ModelMetadata:
        raise InsufficientBenignWindows("D2", 200, 5)

    entry = PUBLIC_TRAINERS[("D2", "heuristic")]
    monkeypatch.setitem(
        PUBLIC_TRAINERS, ("D2", "heuristic"), replace(entry, train=too_small)
    )
    with pytest.raises(ValueError) as caught:
        train_public_models(
            runs, configs, audits, tmp_path / "models", detectors={"D2"}
        )
    message = str(caught.value)
    assert "D2" in message
    assert "D2.json" in message
    assert "need >= 200" in message
    assert "got 5" in message


def test_train_public_models_rejects_a_min_events_mismatch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runs, configs, audits = _tiny_tree(tmp_path)
    _write_config(configs, "D7", min_events=4)
    _write_audit(audits, "D7")
    entry = PUBLIC_TRAINERS[("D7", "heuristic")]
    base = _fake_trainer("dns_tunnel_heuristic", "heuristic", {})

    def wrong_min_events(split, out_dir: Path, **kwargs: object) -> ModelMetadata:
        metadata = base(split, out_dir, **kwargs)
        metadata.training["min_events"] = 99
        (out_dir / "metadata.json").write_text(
            metadata.model_dump_json(), encoding="utf-8"
        )
        return metadata

    monkeypatch.setitem(
        PUBLIC_TRAINERS,
        ("D7", "heuristic"),
        replace(entry, train=wrong_min_events),
    )
    with pytest.raises(ValueError, match="min_events 4.*min_events 99"):
        train_public_models(
            runs, configs, audits, tmp_path / "models", detectors={"D7"}
        )


def test_train_public_models_rejects_fixed_min_events_mismatch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runs, configs, audits = _tiny_tree(tmp_path)
    _write_config(configs, "D1", scorer="iforest", min_events=2)
    _write_audit(audits, "D1")
    _patch_trainers(monkeypatch, {})
    with pytest.raises(ValueError, match="no min_events setting.*uses 1"):
        train_public_models(
            runs, configs, audits, tmp_path / "models", detectors={"D1"}
        )


def test_train_public_models_rejects_a_scorer_the_trainer_lacks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runs, configs, audits = _tiny_tree(tmp_path)
    _write_config(configs, "D2")
    _write_audit(audits, "D2")
    entry = PUBLIC_TRAINERS[("D2", "heuristic")]

    def strict_train(split, out_dir: Path, fp_budget_per_day: float):
        raise AssertionError("must not train")

    monkeypatch.setitem(
        PUBLIC_TRAINERS,
        ("D2", "heuristic"),
        replace(
            entry,
            train=strict_train,
            fixed=(("scorer", "heuristic"),),
        ),
    )
    with pytest.raises(ValueError, match="scorer='heuristic'.*does not accept"):
        train_public_models(
            runs, configs, audits, tmp_path / "models", detectors={"D2"}
        )
    assert not (tmp_path / "models").exists(), "must fail before building"


def test_train_public_models_rejects_a_wrong_metadata_scorer(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runs, configs, audits = _tiny_tree(tmp_path)
    _write_config(configs, "D2")
    _write_audit(audits, "D2")
    entry = PUBLIC_TRAINERS[("D2", "heuristic")]
    monkeypatch.setitem(
        PUBLIC_TRAINERS,
        ("D2", "heuristic"),
        replace(
            entry,
            train=_fake_trainer("scan_heuristic", "iforest", {}),
        ),
    )
    with pytest.raises(ValueError, match="metadata scorer 'heuristic'.*'iforest'"):
        train_public_models(
            runs, configs, audits, tmp_path / "models", detectors={"D2"}
        )


def test_train_public_models_rejects_an_attack_in_calibration(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runs, configs, audits = _tiny_tree(tmp_path)
    _write_config(
        configs,
        "D2",
        calibration=["tiny/benign-calibration", "tiny/attack-calibration"],
    )
    _write_audit(audits, "D2")
    _patch_trainers(monkeypatch, {})
    with pytest.raises(ValueError, match="calibration run tiny-attack-calibration"):
        train_public_models(
            runs, configs, audits, tmp_path / "models", detectors={"D2"}
        )


def test_train_public_models_rejects_a_report_without_benign(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runs, configs, audits = _tiny_tree(tmp_path)
    _write_config(configs, "D2", report=["tiny/attack-report"])
    _write_audit(audits, "D2")
    _patch_trainers(monkeypatch, {})
    with pytest.raises(ValueError, match="report split needs at least one benign"):
        train_public_models(
            runs, configs, audits, tmp_path / "models", detectors={"D2"}
        )


def test_train_public_models_rejects_preexisting_output(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runs, configs, audits = _tiny_tree(tmp_path)
    _write_config(configs, "D2")
    _write_audit(audits, "D2")
    out = tmp_path / "models"
    out.mkdir()
    (out / "stale.txt").write_text("x", encoding="utf-8")
    _patch_trainers(monkeypatch, {})
    with pytest.raises(ValueError, match="empty"):
        train_public_models(
            runs, configs, audits, out, detectors={"D2"}
        )

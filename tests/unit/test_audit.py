from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

import numpy as np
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
    assert sources["gamma"]["single_class"] is True
    assert report["runs"]["gamma-scan-0"]["baseline_note"] == (
        "other_environments_pooled"
    )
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


def test_sampled_windows_scale_calibration_days() -> None:
    from types import SimpleNamespace

    from ndr.audit import _scaled_days

    end = BASE_TS + 3600
    sampled = SimpleNamespace(
        entry=SimpleNamespace(
            run=SimpleNamespace(
                start_ts=_utc(BASE_TS), end_ts=_utc(end)
            )
        ),
        x=__import__("numpy").zeros((100, 1)),
        total_windows=1000,
        sample_fraction=0.1,
    )

    # 1 h declared, 10% of windows sampled -> 0.1 h of effective observation.
    assert _scaled_days([sampled]) == pytest.approx(360.0 / 86400.0)
    from ndr.features.calibration import BenignCalibrator

    calibrator = BenignCalibrator.fit(
        __import__("numpy").zeros(100), _scaled_days([sampled]), "test"
    )
    assert calibrator.windows_per_day == pytest.approx(24000.0)


def test_attack_runs_without_the_detector_in_expected_detection_are_excluded() -> None:
    from ndr.audit import RunEntry, _assign_roles
    from ndr.contracts import GroundTruthRun

    run = GroundTruthRun(
        run_id="scan-run",
        scenario="port_scan",
        kind="attack",
        variant="scan",
        start_ts=_utc(BASE_TS),
        end_ts=_utc(BASE_TS + 600),
        attacker_ip="10.0.0.9",
        tool="nmap",
        expected_detection=["D2"],
        source="alpha",
    )
    entry = RunEntry(
        run=run,
        run_dir=Path("/tmp/scan-run"),
        source="alpha",
        dataset="alpha",
        family="scan",
        tool="nmap",
        flags=(),
        hard_negative=False,
        role="",
    )

    _assign_roles([entry], "D7")

    assert entry.role == "excluded"


def test_nested_attack_runs_are_removed_from_training() -> None:
    from types import SimpleNamespace

    from ndr.audit import _nested_training_attacks

    def frame(run_id: str, cv_group: str, start: float, end: float):
        run = SimpleNamespace(
            run_id=run_id,
            cv_group=cv_group,
            entry=SimpleNamespace(
                run=SimpleNamespace(
                    start_ts=_utc(start),
                    end_ts=_utc(end),
                    attacker_ip="10.0.0.9",
                )
            ),
        )
        return run

    test_run = frame("outer-filedownload", "capture-1", BASE_TS, BASE_TS + 3600)
    nested = frame("outer-attack", "capture-1", BASE_TS + 60, BASE_TS + 600)
    independent = frame(
        "other", "capture-2", BASE_TS + 7200, BASE_TS + 7800
    )

    kept = _nested_training_attacks([test_run], [nested, independent])

    assert [run.run_id for run in kept] == ["other"]


def test_decision_rejects_a_volume_dependent_learned_win() -> None:
    from ndr.audit import _decision

    arm = {
        "status": "ok",
        "recall": 0.9,
        "fpr": 0.01,
        "pr_auc": 0.95,
        "run_recall": 1.0,
    }
    lofo = {
        "families": {
            "fam": {
                "heuristic": dict(arm, pr_auc=0.80),
                "learned": dict(arm, pr_auc=0.95),
                "heuristic_no_volume": dict(arm, pr_auc=0.80),
                "learned_no_volume": dict(arm, pr_auc=0.81),
            }
        }
    }
    loso = {
        "directions": [
            {
                "rotations": [
                    {
                        "heuristic": dict(arm, pr_auc=0.80),
                        "learned": dict(arm, pr_auc=0.95),
                    }
                ]
            }
        ]
    }
    probe = {"available": True, "sets": {"raw": {"pass": True}}}

    decision = _decision(
        DETECTORS["D2"],
        probe,
        lofo,
        loso,
        {"verdict": "volume_dependent"},
    )

    assert decision["recommendation"] == "heuristic"


def test_log_coverage_warning_keeps_the_source_benign_role(
    tmp_path: Path,
) -> None:
    from ndr.audit import _assign_roles, _load_entries
    from ndr.contracts import GroundTruthRun

    run_dir = tmp_path / "runs" / "benign-0"
    run_dir.mkdir(parents=True)
    run = GroundTruthRun(
        run_id="benign-0",
        scenario="test",
        kind="benign",
        variant="benign",
        start_ts=_utc(BASE_TS),
        end_ts=_utc(BASE_TS + HOUR),
        source="src",
        tool="test",
    )
    (run_dir / "run.json").write_text(run.model_dump_json(), encoding="utf-8")
    (run_dir / "conn.jsonl").write_text(
        "".join(
            json.dumps({"ts": BASE_TS + index * 10, "uid": f"c{index}"}) + "\n"
            for index in range(360)
        ),
        encoding="utf-8",
    )
    (run_dir / "smb_files.jsonl").write_text(
        '{"ts": 1800000001.0, "uid": "s1"}\n', encoding="utf-8"
    )

    entries = _load_entries([tmp_path / "runs"])
    roles = _assign_roles(entries, "D6")

    assert entries[0].flags == ()
    assert roles["src"]["benign_role"] is True


def test_qc_flags_are_found_in_a_parent_qc_json(tmp_path: Path) -> None:
    from ndr.audit import _qc_flag_map
    from ndr.contracts import GroundTruthRun

    root = tmp_path / "runs-v3"
    child = root / "d7"
    run_dir = child / "run-a"
    run_dir.mkdir(parents=True)
    run = GroundTruthRun(
        run_id="run-a",
        scenario="s",
        kind="benign",
        variant="v",
        start_ts=_utc(BASE_TS),
        end_ts=_utc(BASE_TS + 3600),
        tool="benign",
        source="env",
    )
    (run_dir / "run.json").write_text(run.model_dump_json(), encoding="utf-8")
    (root / "qc.json").write_text(
        json.dumps(
            {
                "runs": {
                    "run-a": {
                        "run_id": "run-a",
                        "run_dir": "d7/run-a",
                        "flags": ["duplicate_capture"],
                    }
                }
            }
        ),
        encoding="utf-8",
    )

    flags = _qc_flag_map([child], [run_dir])

    assert flags[str(run_dir.resolve())] == ("duplicate_capture",)


def test_loso_single_run_calibration_half_uses_pooled_baseline(
    tmp_path: Path,
) -> None:
    root = tmp_path / "runs"
    root.mkdir()
    for source, prefix in (("two", "10.7"), ("other", "10.8")):
        for index in range(2):
            start = BASE_TS + index * 7200
            _write_run(
                root,
                f"{source}-benign-{index}",
                kind="benign",
                source=source,
                variant=f"{source}-browsing",
                tool="benign",
                start=start,
                rows=_conn_rows(
                    start, HOUR, src=f"{prefix}.0.{index + 1}"
                ),
            )
    _write_run(
        root,
        "scanner",
        kind="attack",
        source="other",
        variant="other-scan",
        tool="nmap",
        start=BASE_TS,
        seconds=600.0,
        attacker="10.8.0.66",
        rows=_conn_rows(BASE_TS, 600.0, src="10.8.0.66", attacker=True),
    )

    report = run_audit(
        "D2",
        [root],
        tmp_path / "audit",
        folds=2,
        fp_budget_per_day=50.0,
    )

    direction = next(
        direction
        for direction in report["leave_one_source_out"]["directions"]
        if direction["source"] == "two"
    )
    assert direction["rotations"]
    assert all(
        rotation["calibration_baseline"] == "other_environments_pooled"
        and rotation["test_baseline"] == "other_environments_pooled"
        for rotation in direction["rotations"]
    )


def test_features_are_computed_only_for_sampled_window_keys(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from ndr.audit import DETECTORS as SPECS
    from ndr.audit import RunEntry, _build_features
    from ndr.contracts import GroundTruthRun
    import ndr.features.scan as scan_module

    run_dir = tmp_path / "dense"
    run_dir.mkdir()
    rows = _conn_rows(BASE_TS, 3600.0, src="10.9.0.1", step=2.0)
    (run_dir / "conn.jsonl").write_text(
        "".join(json.dumps(row, sort_keys=True) + "\n" for row in rows),
        encoding="utf-8",
    )
    run = GroundTruthRun(
        run_id="dense",
        scenario="benign",
        kind="benign",
        variant="dense-browsing",
        start_ts=_utc(BASE_TS),
        end_ts=_utc(BASE_TS + 3600),
        tool="benign",
        source="dense",
    )
    (run_dir / "run.json").write_text(run.model_dump_json(), encoding="utf-8")
    entry = RunEntry(
        run=run,
        run_dir=run_dir,
        source="dense",
        dataset="dense",
        family="dense-browsing",
        tool="benign",
        flags=(),
        hard_negative=False,
        role="benign",
    )
    computed: list[int] = []
    original = scan_module.compute_scan_features

    def counting(records, baseline, window_sec=300, **kwargs):
        computed.append(len(records))
        return original(records, baseline, window_sec, **kwargs)

    monkeypatch.setattr(scan_module, "compute_scan_features", counting)
    spec = SPECS["D2"]

    built = _build_features(
        spec, entry, spec.baseline(run_dir), seed=7, cap=5
    )

    assert 0 < len(computed) <= 5
    assert built.x.shape[0] == len(computed)
    assert built.total_windows > built.x.shape[0]
    assert built.sampled is True


def test_probe_normalizer_uses_subset_columns_not_prefixes() -> None:
    from types import SimpleNamespace

    import numpy as np
    from dataclasses import replace

    from ndr.audit import _environment_probe

    rng = np.random.default_rng(7)
    subset = ("scan_no_payload_ratio", "scan_failed_ratio")
    names = list(DETECTORS["D2"].feature_names)
    runs = []
    for environment in ("a", "b"):
        for index in range(4):
            x = rng.random((40, len(names))).astype(np.float32)
            # Make prefix columns perfectly environment-specific; the subset
            # columns stay random so a correct probe cannot separate the envs.
            x[:, 0] = 10.0 if environment == "a" else -10.0
            x[:, 1] = 5.0 if environment == "a" else -5.0
            runs.append(
                SimpleNamespace(
                    source=environment,
                    x=x,
                    cv_group=f"{environment}-{index}",
                    run_id=f"{environment}-{index}",
                )
            )
    spec = replace(
        DETECTORS["D2"], behavioral_features=subset
    )
    warnings: list[str] = []
    probe = _environment_probe(spec, runs, 2, 7, warnings)

    indices = [names.index(name) for name in subset]
    extracted = [
        SimpleNamespace(
            source=run.source,
            x=run.x[:, indices],
            cv_group=run.cv_group,
            run_id=run.run_id,
        )
        for run in runs
    ]
    subset_spec = replace(
        DETECTORS["D2"],
        feature_names=subset,
        behavioral_features=subset,
        env_features=(),
        volume_features=(),
    )
    extracted_probe = _environment_probe(
        subset_spec, extracted, 2, 7, []
    )

    assert probe["sets"]["behavioral"]["roc_auc"] == pytest.approx(
        extracted_probe["sets"]["raw"]["roc_auc"], abs=1e-6
    )
    assert probe["sets"]["behavioral"]["roc_auc"] < 0.8


def test_detector_spec_d5_learned_features() -> None:
    from ndr.features.beacon import (
        BEACON_IFOREST_FEATURES,
        BEACON_LEVELS,
    )

    spec = DETECTORS["D5"]
    assert spec.learned == "iforest"
    assert spec.learned_features == BEACON_IFOREST_FEATURES
    assert set(BEACON_LEVELS) == {"suspicion", "confirmed"}


def test_audit_confirmed_level_only_for_d5(tmp_path: Path) -> None:
    corpus = _corpus(tmp_path / "runs")
    report = run_audit(
        "D5",
        [corpus],
        tmp_path / "audit",
        folds=2,
        seed=7,
        fp_budget_per_day=50.0,
        max_windows_per_run=5000,
        level="confirmed",
    )
    assert report["level"] == "confirmed"
    assert report["window_seconds"] == 3600
    assert report["calibration_components"] == 1
    assert report["name"].endswith("[confirmed]")
    assert "suspicion" not in report["name"]
    markdown = (tmp_path / "audit" / "audit.md").read_text(encoding="utf-8")
    assert "each scorer ranked independently" in markdown
    with pytest.raises(ValueError):
        run_audit(
            "D2",
            [corpus],
            tmp_path / "audit-d2",
            folds=2,
            fp_budget_per_day=50.0,
            level="confirmed",
        )


def test_probe_uses_learned_feature_subset() -> None:
    from ndr.audit import _probe_sets

    sets = _probe_sets(DETECTORS["D5"])
    assert sets["learned"] == (DETECTORS["D5"].learned_features, False)


def test_macro_ovr_auc_ignores_absent_environments() -> None:
    from ndr.audit import _macro_ovr_auc

    encoded = np.asarray([0, 1, 0, 1])
    scores = np.asarray(
        [
            [0.90, 0.05, 0.05],
            [0.10, 0.80, 0.10],
            [0.80, 0.10, 0.10],
            [0.20, 0.70, 0.10],
        ]
    )
    # Environment 2 never appears in the test fold; its score column must not
    # make the macro one-vs-rest AUC fail.
    assert _macro_ovr_auc(encoded, scores) == pytest.approx(1.0)


def test_audit_excludes_benign_runs_with_no_windows(tmp_path: Path) -> None:
    corpus = _corpus(tmp_path / "runs")
    # Six connections in a minute cannot fill a single D5 window (min_events 8).
    _write_run(
        corpus,
        "alpha-empty-benign",
        kind="benign",
        source="alpha",
        variant="alpha-browsing",
        tool="benign",
        start=BASE_TS + 30 * 7200,
        seconds=60.0,
        rows=_conn_rows(
            BASE_TS + 30 * 7200, 60.0, src="10.0.0.77"
        ),
    )
    report = run_audit(
        "D5",
        [corpus],
        tmp_path / "audit",
        folds=2,
        seed=7,
        fp_budget_per_day=50.0,
        max_windows_per_run=5000,
    )
    assert report["runs"]["alpha-empty-benign"]["role"] == "excluded"
    assert any(
        "alpha-empty-benign" in warning and "no window" in warning
        for warning in report["warnings"]
    )


def test_decision_gate_uses_learned_probe_feature_set() -> None:
    from ndr.audit import _decision

    decision = _decision(
        DETECTORS["D5"],
        {
            "available": True,
            "sets": {"raw": {"pass": True}, "learned": {"pass": False}},
        },
        {},
        {},
        {},
    )
    # §6.4 gates the learned scorer on its own feature set, not on the raw set.
    assert decision["environment_probe_pass"] is False
    assert decision["recommendation"] == "heuristic"


def test_probe_folds_reduced_to_smallest_environment() -> None:
    """A 2-run environment must still appear in every training fold."""
    from types import SimpleNamespace

    import numpy as np

    from ndr.audit import _environment_probe

    rng = np.random.default_rng(11)
    names = list(DETECTORS["D2"].feature_names)
    counts = {"many": 5, "few": 2}
    runs = [
        SimpleNamespace(
            source=environment,
            x=rng.random((20, len(names))).astype(np.float32),
            cv_group=f"{environment}-{index}",
            run_id=f"{environment}-{index}",
        )
        for environment, count in counts.items()
        for index in range(count)
    ]
    # An environment with no qualifying window is not a probe class.
    runs.extend(
        SimpleNamespace(
            source="empty",
            x=np.empty((0, len(names)), dtype=np.float32),
            cv_group=f"empty-{index}",
            run_id=f"empty-{index}",
        )
        for index in range(2)
    )

    warnings: list[str] = []
    probe = _environment_probe(DETECTORS["D2"], runs, 3, 7, warnings)

    assert probe["available"] is True
    assert probe["folds"] == 2
    assert "empty" not in probe["environments"]
    assert all(
        payload["roc_auc"] is not None
        for payload in probe["sets"].values()
    )
    assert any("folds reduced from 3 to 2" in warning for warning in warnings)

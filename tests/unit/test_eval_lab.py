from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from ndr.eval_lab import ARM_NAMES, evaluate_lab

from two_component_helpers import (
    ATTACK_SRC,
    BENIGN_SRC,
    VICTIM,
    write_run,
)

DAY = datetime(2026, 3, 2, tzinfo=UTC).timestamp()
HOUR = 3600.0
DAY_SECONDS = 86400.0
RESOLVER = "10.77.0.30"


def _append(path: Path, payloads: list[dict]) -> None:
    with path.open("a", encoding="utf-8") as handle:
        for payload in payloads:
            handle.write(json.dumps(payload) + "\n")


def _notice(ts: float, src: str, note: str, dst: str | None) -> dict:
    payload = {"ts": ts, "uid": f"n-{int(ts)}", "src": src, "note": note}
    if dst is not None:
        payload["dst"] = dst
    return payload


def _eve(ts: float, src: str, dst: str, *, dns: bool = False) -> dict:
    payload = {
        "ts": ts,
        "timestamp": datetime.fromtimestamp(ts, UTC).isoformat(),
        "event_type": "alert",
        "src_ip": src,
        "dest_ip": dst,
        "alert": {
            "signature": "TEST alert",
            "signature_id": 1,
            "category": "Test",
            "severity": 2,
        },
    }
    if dns:
        payload.update({"proto": "udp", "src_port": 53})
    return payload


def fixture_corpus(tmp_path: Path) -> Path:
    root = tmp_path / "corpus"
    if (root / ".ready").is_file():
        return root
    root.mkdir()

    write_run(
        root, "train-benign-a", "D5", kind="benign", variant="browsing",
        start=DAY + 8 * HOUR, duration=1800,
    )
    write_run(
        root, "train-benign-b", "D5", kind="benign", variant="browsing",
        start=DAY + 9 * HOUR, duration=1800,
    )
    write_run(
        root, "train-attack-fast", "D5", kind="attack",
        variant="beacon_fast", start=DAY + 12 * HOUR, duration=900,
        attack=True,
    )
    write_run(
        root, "train-attack-jitter", "D5", kind="attack",
        variant="beacon_jitter", start=DAY + 13 * HOUR, duration=900,
        attack=True,
    )

    calibration_days = [DAY + offset * DAY_SECONDS for offset in (2, 3, 4)]
    calibration_runs = [
        write_run(
            root, f"cal-benign-{index}", "D5", kind="benign",
            variant="browsing", start=day_start + 8 * HOUR,
            duration=DAY_SECONDS,
        )
        for index, day_start in enumerate(calibration_days)
    ]
    _append(
        calibration_runs[-1] / "notice.jsonl",
        [_notice(calibration_days[-1] + 9 * HOUR, BENIGN_SRC,
                 "NDR::Port_Scan", VICTIM)],
    )

    report_day = DAY + 6 * DAY_SECONDS
    benign = write_run(
        root, "report-benign-a", "D5", kind="benign", variant="browsing",
        start=report_day + 8 * HOUR, duration=1800,
    )
    _append(
        benign / "notice.jsonl",
        [_notice(report_day + 8 * HOUR + 60, BENIGN_SRC,
                 "NDR::Port_Scan", VICTIM)],
    )
    _append(
        benign / "eve.jsonl",
        [_eve(report_day + 8 * HOUR + 120, BENIGN_SRC, VICTIM)],
    )
    benign_b = write_run(
        root, "report-benign-b", "D5", kind="benign", variant="browsing",
        start=report_day + 9 * HOUR, duration=1800,
    )
    _append(
        benign_b / "notice.jsonl",
        [_notice(report_day + 9 * HOUR + 60, BENIGN_SRC,
                 "NDR::C2_Beacon", VICTIM)],
    )

    attack = write_run(
        root, "report-attack", "D5", kind="attack", variant="beacon_https",
        start=report_day + 12 * HOUR, duration=900, attack=True,
    )
    note = attack / "run.json"
    payload = json.loads(note.read_text(encoding="utf-8"))
    payload["notes"] = "evasive=true"
    note.write_text(json.dumps(payload), encoding="utf-8")
    _append(
        attack / "notice.jsonl",
        [
            _notice(report_day + 12 * HOUR + 60, ATTACK_SRC,
                    "NDR::C2_Beacon", VICTIM),
            _notice(report_day + 12 * HOUR + 120, RESOLVER,
                    "NDR::DNS_Tunneling", VICTIM),
        ],
    )
    _append(
        attack / "eve.jsonl",
        [
            _eve(report_day + 12 * HOUR + 120, ATTACK_SRC, VICTIM),
            _eve(report_day + 12 * HOUR + 180, RESOLVER, "198.51.100.9", dns=True),
        ],
    )

    (root / ".ready").write_text("ready\n", encoding="utf-8")
    return root


def fixture_models(tmp_path: Path) -> Path:
    from ndr.lab import train_lab_detector
    from ndr.splits import RunSplit

    root = tmp_path / "models"
    beacon = root / "beacon"
    if (beacon / "metadata.json").is_file():
        return root
    corpus = fixture_corpus(tmp_path)
    split = RunSplit(
        train=[
            corpus / name
            for name in (
                "train-benign-a",
                "train-benign-b",
                "train-attack-fast",
                "train-attack-jitter",
            )
        ],
        calibration=[
            corpus / f"cal-benign-{index}" for index in range(3)
        ],
        report=[],
    )
    work = tmp_path / "model-work"
    train_lab_detector("D5", split, work, fp_budget_per_day=1.0)
    root.mkdir(parents=True, exist_ok=True)
    beacon.symlink_to(work.resolve())
    return root


def fixture_splits(tmp_path: Path) -> Path:
    path = tmp_path / "lab-v3-splits.json"
    if path.is_file():
        return path
    variants = {
        "beacon_fast": "train",
        "beacon_jitter": "train",
        "beacon_https": "report",
    }
    path.write_text(
        json.dumps({"variants": variants, "notes": {"split": "test"}}),
        encoding="utf-8",
    )
    return path


def _evaluate(tmp_path: Path, *, match_budget: bool = False) -> dict:
    return evaluate_lab(
        fixture_corpus(tmp_path),
        fixture_models(tmp_path),
        fixture_splits(tmp_path),
        out=tmp_path / "eval.json",
        budget=1.0,
        match_budget=match_budget,
    )


def test_eval_reports_exact_arm_metrics_and_evasive_split(
    tmp_path: Path,
) -> None:
    result = _evaluate(tmp_path)
    arms = result["arms"]

    assert set(arms) == set(ARM_NAMES)
    assert result["budget_used"] == 1.0
    assert result["budget_requested"] == 1.0
    assert result["match_budget"] is False
    assert result["match_budget_zero_fp"] is False

    # Two benign-origin notices and one benign-origin eve alert over the two
    # 30-minute report benign runs: 2 / (3600 / 86400) = 48 false positives
    # per observed day. The calibration-day notice is out of the report days.
    zeek = arms["zeek_script"]
    assert zeek["recall"] == 1.0
    assert zeek["detected"] == 1
    assert zeek["runs"] == 1
    assert zeek["alerts"] == 3
    assert zeek["fp_alerts"] == 2
    assert zeek["fp_per_day"] == 48.0
    assert zeek["mttd_sec"] == 60.0
    assert zeek["attack_unmatched"] == 0
    assert zeek["recall_ci"] == pytest.approx(
        [0.20654329147389294, 1.0]
    )
    assert zeek["fp_ci"] == pytest.approx(
        [5.813022685055162, 173.39250402537505]
    )
    assert zeek["plain"]["recall"] is None
    assert zeek["plain"]["detected"] == 0
    assert zeek["plain"]["runs"] == 0
    assert zeek["evasive"]["recall"] == 1.0
    assert zeek["evasive"]["detected"] == 1
    assert zeek["evasive"]["fp_per_day"] == 48.0
    assert zeek["excluded_resolver"] == 1

    suricata = arms["suricata"]
    assert suricata["recall"] == 1.0
    assert suricata["detected"] == 1
    assert suricata["alerts"] == 2
    assert suricata["fp_alerts"] == 1
    assert suricata["fp_per_day"] == 24.0
    assert suricata["mttd_sec"] == 120.0
    assert suricata["plain"]["recall"] is None
    assert suricata["plain"]["runs"] == 0
    assert suricata["evasive"]["recall"] == 1.0
    assert suricata["excluded_resolver"] == 1

    # The fixture's calibration leaves heuristic and Isolation-Forest-only
    # scores below their F=1 threshold, so only the fused full arm alerts.
    for name in ("heuristic", "iforest_only"):
        arm = arms[name]
        assert arm["recall"] == 0.0
        assert arm["detected"] == 0
        assert arm["alerts"] == 0
        assert arm["fp_alerts"] == 0
        assert arm["fp_per_day"] == 0.0
        assert arm["mttd_sec"] is None
        assert arm["plain"]["recall"] is None
        assert arm["evasive"]["recall"] == 0.0
        assert arm["attack_unmatched"] == 0

    full = arms["full"]
    assert full["recall"] == 1.0
    assert full["detected"] == 1
    assert full["alerts"] == 2
    assert full["fp_alerts"] == 0
    assert full["fp_per_day"] == 0.0
    assert full["fp_ci"] == pytest.approx([0.0, 88.53310689873446])
    assert full["mttd_sec"] == 300.0
    assert full["plain"]["recall"] is None
    assert full["plain"]["detected"] == 0
    assert full["evasive"]["recall"] == 1.0
    assert full["evasive"]["detected"] == 1
    assert full["evasive"]["mttd_sec"] == 300.0
    assert full["attack_unmatched"] == 0
    assert full["budgets"] == {"D5": 2.0}

    ablation = arms["full_no_layer0"]
    assert ablation["recall"] == 1.0
    assert ablation["fp_per_day"] == 0.0
    assert ablation["evasive"]["recall"] == 1.0
    assert ablation["plain"]["recall"] is None
    assert ablation["budgets"] == {"D5": 2.0}

    assert result["excluded_resolver"] == {
        "zeek_script": 1,
        "suricata": 1,
        "heuristic": 0,
        "iforest_only": 0,
        "full": 0,
        "full_no_layer0": 0,
    }
    assert result["days"]["benign"] == pytest.approx(1.0 / 24.0)
    assert result["days"]["attack"] == pytest.approx(900.0 / DAY_SECONDS)
    assert result["days"]["benign_runs"] == 2
    assert result["days"]["attack_runs"] == 1
    assert result["days"]["benign_days"] == 1
    assert result["days"]["ablation_calibration"] == "held-out"
    assert result["budget_applied"] == {
        "D2": 1.0, "D3": 1.0, "D5": 2.0, "D6": 1.0, "D7": 1.0,
    }
    assert result["budget_applied_per_level"]["D5:suspicion"] == 1.0
    assert result["budget_applied_per_level"]["D5:confirmed"] == 1.0
    assert result["budget_applied_scored"] == {"D5": 2.0}
    assert {
        entry["detector"]
        for entry in result["skipped"]
        if "arm" not in entry
    } == {"D2", "D3", "D6", "D7"}
    full_model = json.loads(
        (fixture_models(tmp_path) / "beacon" / "metadata.json").read_text(
            encoding="utf-8"
        )
    )["training"]
    for key in ("runs", "attack_runs", "calibration_runs"):
        assert result["ablation_training"]["D5"][key] == full_model[key]

    payload = json.loads((tmp_path / "eval.json").read_text(encoding="utf-8"))
    assert payload == result


def test_match_budget_uses_per_detector_zeek_fp_rates(
    tmp_path: Path,
) -> None:
    result = _evaluate(tmp_path, match_budget=True)

    zeek_fp = result["arms"]["zeek_script"]["plain"]["fp_per_day"]
    assert zeek_fp == 48.0
    per_level = result["budget_applied_per_level"]
    assert per_level == {
        "D2": 24.0,
        "D3": 1.0,
        "D5:suspicion": 12.0,
        "D5:confirmed": 12.0,
        "D6": 1.0,
        "D7": 1.0,
    }
    assert result["budget_used"] == per_level
    assert result["match_budget"] is True
    assert result["match_budget_zero_fp"] is False

    assert result["zeek_fp_per_detector"] == {
        "D2": 24.0,
        "D3": 0.0,
        "D5": 24.0,
        "D6": 0.0,
        "D7": 0.0,
    }
    assert (
        sum(result["zeek_fp_per_detector"].values())
        + result["zeek_fp_unmapped"]
    ) == pytest.approx(zeek_fp)
    details = result["match_budget_detectors"]
    assert details["D2"] == {
        "zeek_fp_per_day": 24.0, "budget": 24.0, "source": "zeek",
    }
    assert details["D5"] == {
        "zeek_fp_per_day": 24.0, "budget": 24.0, "source": "zeek",
    }
    assert details["D3"]["source"] == "zero_fp"
    assert details["D3"]["budget"] == 1.0
    assert details["D7"]["source"] == "zero_fp"
    assert details["D6"] == {
        "zeek_fp_per_day": None, "budget": 1.0, "source": "no_zeek_arm",
    }
    expected = {
        detector: (
            detail["zeek_fp_per_day"]
            if detail["source"] == "zeek"
            else 1.0
        )
        for detector, detail in details.items()
    }
    assert result["budget_applied"] == expected
    assert sum(result["budget_applied"].values()) == pytest.approx(
        sum(expected.values())
    )
    d5_levels = {
        key: value
        for key, value in per_level.items()
        if key.startswith("D5:")
    }
    assert d5_levels == {
        "D5:suspicion": 12.0, "D5:confirmed": 12.0,
    }
    assert sum(d5_levels.values()) == pytest.approx(
        result["zeek_fp_per_detector"]["D5"]
    )
    # Only the D5 model directory exists in the fixture, so its scored
    # levels carry the D5 Zeek rate, split evenly (R50).
    assert result["budget_applied_scored_per_level"] == d5_levels
    assert result["budget_applied_scored"] == {"D5": 24.0}
    assert sum(result["budget_applied_scored"].values()) == pytest.approx(
        result["zeek_fp_per_detector"]["D5"]
    )

    # The model arm is re-scored at the D5 Zeek rate, so it now alerts on
    # benign report windows (the F=1 run above had zero false positives).
    assert result["arms"]["full"]["evasive"]["recall"] == 1.0
    assert result["arms"]["full"]["budgets"] == {"D5": 24.0}
    assert result["arms"]["full"]["fp_per_day"] == 96.0
    assert result["arms"]["iforest_only"]["fp_per_day"] == 192.0
    assert result["arms"]["full_no_layer0"]["fp_per_day"] == 96.0


def test_match_budget_zero_zeek_fp_uses_f1(tmp_path: Path) -> None:
    root = fixture_corpus(tmp_path)
    (root / "report-benign-a" / "notice.jsonl").unlink()
    (root / "report-benign-b" / "notice.jsonl").unlink()

    plain = _evaluate(tmp_path)
    assert plain["match_budget_zero_fp"] is False

    result = _evaluate(tmp_path, match_budget=True)

    assert result["arms"]["zeek_script"]["fp_per_day"] == 0.0
    assert result["budget_used"] == result["budget_applied_per_level"]
    assert set(result["budget_used"].values()) == {1.0}
    assert result["match_budget"] is True
    assert result["match_budget_zero_fp"] is True
    assert result["match_budget_detectors"]["D5"]["source"] == "zero_fp"
    assert result["match_budget_detectors"]["D5"]["budget"] == 1.0
    assert result["budget_applied"]["D5"] == 2.0
    assert all(
        value == 1.0
        for key, value in result["budget_applied"].items()
        if key != "D5"
    )
    assert result["arms"]["full"]["evasive"]["recall"] == 1.0


def test_attack_origin_unmatched_is_not_a_benign_fp(tmp_path: Path) -> None:
    root = fixture_corpus(tmp_path)
    report_day = DAY + 6 * DAY_SECONDS
    _append(
        root / "report-attack" / "notice.jsonl",
        [_notice(report_day + 13 * HOUR, ATTACK_SRC,
                 "NDR::C2_Beacon", VICTIM)],
    )

    zeek = _evaluate(tmp_path)["arms"]["zeek_script"]

    assert zeek["recall"] == 1.0
    assert zeek["attack_unmatched"] == 1
    assert zeek["alerts"] == 4
    assert zeek["fp_alerts"] == 2
    assert zeek["fp_per_day"] == 48.0


def test_attack_run_without_evasive_note_raises(tmp_path: Path) -> None:
    root = fixture_corpus(tmp_path)
    note = root / "report-attack" / "run.json"
    payload = json.loads(note.read_text(encoding="utf-8"))
    payload["notes"] = ""
    note.write_text(json.dumps(payload), encoding="utf-8")

    with pytest.raises(ValueError, match="evasive"):
        _evaluate(tmp_path)


def test_overlapping_report_and_train_days_raise(tmp_path: Path) -> None:
    root = fixture_corpus(tmp_path)
    note = root / "report-attack" / "run.json"
    payload = json.loads(note.read_text(encoding="utf-8"))
    start = DAY + 12 * HOUR
    payload["start_ts"] = datetime.fromtimestamp(start, UTC).isoformat()
    payload["end_ts"] = datetime.fromtimestamp(
        start + 900, UTC
    ).isoformat()
    note.write_text(json.dumps(payload), encoding="utf-8")

    with pytest.raises(ValueError, match="share day"):
        _evaluate(tmp_path)


def test_day_membership_is_timezone_independent(tmp_path: Path) -> None:
    import os
    import time

    original = os.environ.get("TZ")
    results = []
    try:
        for zone in ("Pacific/Honolulu", "Asia/Ho_Chi_Minh"):
            os.environ["TZ"] = zone
            time.tzset()
            results.append(_evaluate(tmp_path))
    finally:
        if original is None:
            os.environ.pop("TZ", None)
        else:
            os.environ["TZ"] = original
        time.tzset()

    assert results[0]["days"] == results[1]["days"]
    assert results[0]["arms"] == results[1]["arms"]
    assert set(results[0]["days"]["report_dates"]).isdisjoint(
        results[0]["days"]["train_dates"]
    )
    # Membership is the fixed lab (+07) date, not the host zone: the fixture's
    # UTC-midnight day is 07:00 on the same lab date.
    assert results[0]["days"]["train_dates"] == ["2026-03-02"]
    assert results[0]["days"]["report_dates"] == ["2026-03-08"]


def test_run_day_uses_the_lab_local_date():
    from datetime import date

    from ndr.contracts import GroundTruthRun
    from ndr.eval_lab import _run_day

    def record(start: str, end: str) -> GroundTruthRun:
        return GroundTruthRun(
            run_id="boundary",
            scenario="test",
            kind="attack",
            variant="beacon_https",
            start_ts=datetime.fromisoformat(start),
            end_ts=datetime.fromisoformat(end),
            tool="pytest",
        )

    # 17:30Z on the 12th is local 00:30 on the 13th.
    assert _run_day(
        record("2026-12-13T00:30:00+07:00", "2026-12-13T01:00:00+07:00")
    ) == date(2026, 12, 13)
    assert _run_day(
        record("2026-12-12T23:30:00+07:00", "2026-12-13T00:30:00+07:00")
    ) == date(2026, 12, 12)
    assert _run_day(
        record("2026-12-12T17:30:00+00:00", "2026-12-12T18:00:00+00:00")
    ) == date(2026, 12, 13)


def test_cli_lab_eval_compare_defaults_and_out(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from ndr.cli import main

    corpus = fixture_corpus(tmp_path)
    models = fixture_models(tmp_path)
    splits = fixture_splits(tmp_path)
    configs = tmp_path / "configs"
    configs.mkdir()
    (configs / "lab-v3-splits.json").write_text(
        splits.read_text(encoding="utf-8"), encoding="utf-8"
    )
    monkeypatch.chdir(tmp_path)
    workdir = tmp_path / "cli-work"

    rc = main(
        [
            "lab-eval",
            "--compare",
            "--runs",
            str(corpus),
            "--models",
            str(models),
            "--workdir",
            str(workdir),
        ]
    )
    assert rc == 0
    default_out = workdir / "eval.json"
    assert default_out.is_file()
    payload = json.loads(default_out.read_text(encoding="utf-8"))
    assert set(payload["arms"]) == set(ARM_NAMES)

    custom = tmp_path / "custom-eval.json"
    rc = main(
        [
            "lab-eval",
            "--compare",
            "--runs",
            str(corpus),
            "--models",
            str(models),
            "--workdir",
            str(workdir),
            "--out",
            str(custom),
        ]
    )
    assert rc == 0
    assert custom.is_file()
    assert json.loads(custom.read_text(encoding="utf-8")) == payload


def test_ablation_skips_missing_full_training_run(tmp_path: Path) -> None:
    models = fixture_models(tmp_path)
    metadata_path = models / "beacon" / "metadata.json"
    payload = json.loads(metadata_path.read_text(encoding="utf-8"))
    payload["training"]["runs"].append("not-in-corpus")
    metadata_path.write_text(json.dumps(payload), encoding="utf-8")

    result = _evaluate(tmp_path)

    assert result["ablation_training"] == {}
    assert "missing from the corpus" in (
        result["arms"]["full_no_layer0"]["skipped"]
    )


def test_resolver_exclusion_only_drops_d7_notices(
    tmp_path: Path,
) -> None:
    root = fixture_corpus(tmp_path)
    report_day = DAY + 6 * DAY_SECONDS
    _append(
        root / "report-benign-a" / "notice.jsonl",
        [
            _notice(report_day + 8 * HOUR + 120, RESOLVER,
                    "NDR::Port_Scan", VICTIM),
            _notice(report_day + 8 * HOUR + 180, RESOLVER,
                    "NDR::DNS_Tunneling", VICTIM),
        ],
    )

    result = _evaluate(tmp_path, match_budget=True)
    zeek = result["arms"]["zeek_script"]

    # .30's inventory Port_Scan stays in D2; only the DNS notice is dropped.
    assert result["zeek_fp_per_detector"] == {
        "D2": 48.0,
        "D3": 0.0,
        "D5": 24.0,
        "D6": 0.0,
        "D7": 0.0,
    }
    assert result["match_budget_detectors"]["D2"] == {
        "zeek_fp_per_day": 48.0, "budget": 48.0, "source": "zeek",
    }
    assert result["budget_applied"]["D2"] == 48.0
    assert zeek["fp_per_day"] == 72.0
    assert zeek["alerts"] == 4
    # Base attack DNS notice plus the new benign DNS notice; the Port_Scan
    # and the non-DNS Suricata alert from .30 are not dropped.
    assert zeek["excluded_resolver"] == 2
    assert result["excluded_resolver"]["zeek_script"] == 2
    assert result["excluded_resolver"]["suricata"] == 1

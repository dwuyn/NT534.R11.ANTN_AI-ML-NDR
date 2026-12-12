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


def _eve(ts: float, src: str, dst: str) -> dict:
    return {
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
    write_run(
        root, "report-benign-b", "D5", kind="benign", variant="browsing",
        start=report_day + 9 * HOUR, duration=1800,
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
            _eve(report_day + 12 * HOUR + 180, RESOLVER, "198.51.100.9"),
        ],
    )

    (root / ".ready").write_text("ready\n", encoding="utf-8")
    return root


def fixture_models(tmp_path: Path) -> Path:
    from two_component_helpers import train_detector_fixture

    root = tmp_path / "models"
    beacon = root / "beacon"
    if (beacon / "metadata.json").is_file():
        return root
    root.mkdir(parents=True, exist_ok=True)
    train_detector_fixture(tmp_path / "model-work", "D5")
    beacon.symlink_to((tmp_path / "model-work").resolve())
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

    # One benign-origin notice and one benign-origin eve alert over the two
    # 30-minute report benign runs: 1 / (3600 / 86400) = 24 false positives
    # per observed day. The calibration-day notice is out of the report days.
    zeek = arms["zeek_script"]
    assert zeek["recall"] == 1.0
    assert zeek["detected"] == 1
    assert zeek["runs"] == 1
    assert zeek["alerts"] == 2
    assert zeek["fp_alerts"] == 1
    assert zeek["fp_per_day"] == 24.0
    assert zeek["mttd_sec"] == 60.0
    assert zeek["attack_unmatched"] == 0
    assert zeek["recall_ci"] == pytest.approx(
        [0.20654329147389294, 1.0]
    )
    assert zeek["fp_ci"] == pytest.approx(
        [0.6076273916229575, 133.71944138253357]
    )
    assert zeek["plain"]["recall"] == 0.0
    assert zeek["plain"]["detected"] == 0
    assert zeek["evasive"]["recall"] == 1.0
    assert zeek["evasive"]["detected"] == 1
    assert zeek["evasive"]["fp_per_day"] == 24.0
    assert zeek["excluded_resolver"] == 1

    suricata = arms["suricata"]
    assert suricata["recall"] == 1.0
    assert suricata["detected"] == 1
    assert suricata["alerts"] == 2
    assert suricata["fp_alerts"] == 1
    assert suricata["fp_per_day"] == 24.0
    assert suricata["mttd_sec"] == 120.0
    assert suricata["plain"]["recall"] == 0.0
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
        assert arm["plain"]["recall"] == 0.0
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
    assert full["plain"]["recall"] == 0.0
    assert full["plain"]["detected"] == 0
    assert full["evasive"]["recall"] == 1.0
    assert full["evasive"]["detected"] == 1
    assert full["evasive"]["mttd_sec"] == 300.0
    assert full["attack_unmatched"] == 0

    ablation = arms["full_no_layer0"]
    assert ablation["recall"] == 1.0
    assert ablation["fp_per_day"] == 0.0
    assert ablation["evasive"]["recall"] == 1.0
    assert ablation["plain"]["recall"] == 0.0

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
    assert {
        entry["detector"]
        for entry in result["skipped"]
        if "arm" not in entry
    } == {"D2", "D3", "D6", "D7"}

    payload = json.loads((tmp_path / "eval.json").read_text(encoding="utf-8"))
    assert payload == result


def test_match_budget_uses_zeek_fp_rate(tmp_path: Path) -> None:
    result = _evaluate(tmp_path, match_budget=True)

    zeek_fp = result["arms"]["zeek_script"]["plain"]["fp_per_day"]
    assert zeek_fp == 24.0
    assert result["budget_used"] == pytest.approx(zeek_fp)
    assert result["budget_used"] == 24.0
    assert result["match_budget"] is True
    assert result["match_budget_zero_fp"] is False

    # The model arms are re-scored at F=24/day, so they now alert on benign
    # report windows (the F=1 run above had zero false positives).
    assert result["arms"]["full"]["evasive"]["recall"] == 1.0
    assert result["arms"]["full"]["fp_per_day"] == 144.0
    assert result["arms"]["iforest_only"]["fp_per_day"] == 192.0
    assert result["arms"]["full_no_layer0"]["fp_per_day"] == 96.0


def test_match_budget_zero_zeek_fp_uses_f1(tmp_path: Path) -> None:
    root = fixture_corpus(tmp_path)
    (root / "report-benign-a" / "notice.jsonl").unlink()

    result = _evaluate(tmp_path, match_budget=True)

    assert result["arms"]["zeek_script"]["fp_per_day"] == 0.0
    assert result["budget_used"] == 1.0
    assert result["match_budget"] is True
    assert result["match_budget_zero_fp"] is True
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
    assert zeek["alerts"] == 3
    assert zeek["fp_alerts"] == 1
    assert zeek["fp_per_day"] == 24.0

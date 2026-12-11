"""Tests for the PVE lab attack runner, variants and ground-truth labels."""

from __future__ import annotations

import json
import subprocess
from dataclasses import replace
from datetime import UTC, datetime

import pytest

import ndr.labgen.attacks as attacks
from ndr.labgen.attacks import (
    VARIANTS,
    assert_lab_target,
    plan_attacks,
    run_attack,
)
from ndr.labgen.benign import LAB_GUESTS

CLIENTS = {"10.77.0.11", "10.77.0.12", "10.77.0.13"}
ATTACKER_BY_ADDRESS = {guest.address: guest.vmid for guest in LAB_GUESTS.values()}


def test_every_detector_has_evasive_variant():
    for detector in ("D2", "D3", "D5", "D6", "D7"):
        assert any(v.evasive for v in VARIANTS[detector]), detector


def test_evasive_params_sit_below_teammate_thresholds():
    assert all(v.params["interval_sec"] > 300 for v in VARIANTS["D5"] if v.evasive)
    assert all(v.params["attempts_per_min"] < 10 for v in VARIANTS["D3"] if v.evasive)
    assert all(v.params["query_interval_sec"] >= 10 for v in VARIANTS["D7"] if v.evasive)
    assert all(v.params.get("timing", "") in {"T1", "T2"} for v in VARIANTS["D2"] if v.evasive)


def test_attack_targets_are_lab_only():
    for ip in ("192.168.217.129", "8.8.8.8", "10.99.0.1"):
        with pytest.raises(ValueError):
            assert_lab_target(ip)
    assert_lab_target("10.77.0.10")
    assert_lab_target("10.88.0.20")


def test_run_attack_writes_labelled_run(tmp_path, monkeypatch):
    run = plan_attacks(split="train", day_start=0.0, seed=5)[0]
    monkeypatch.setattr(attacks, "_execute", lambda run, out: 0)
    ground_truth = run_attack(run, dry_run=True)
    assert ground_truth.kind == "attack"
    assert ground_truth.environment == "pve"
    assert ground_truth.cv_group == run.detector
    assert ground_truth.start_ts < ground_truth.end_ts


def test_variant_registry_rows_are_exact():
    assert {
        detector: tuple(variant.variant_id for variant in variants)
        for detector, variants in VARIANTS.items()
    } == {
        "D2": ("nmap_fast", "masscan", "nmap_slow", "nmap_horizontal"),
        "D3": (
            "hydra_ssh",
            "hydra_ftp",
            "spray",
            "hydra_slow",
            "success_after_fail",
        ),
        "D5": ("beacon_fast", "beacon_jitter", "beacon_https"),
        "D6": (
            "psexec",
            "smbexec",
            "wmiexec",
            "atexec",
            "smb_slow",
            "smb_valid_account",
        ),
        "D7": ("dns_fast", "dns_slow", "iodine", "dnscat2"),
    }
    assert VARIANTS["D5"][1].params == {"interval_sec": 600, "jitter": 0.5}
    assert VARIANTS["D6"][4].params == {"delay_sec": 120}
    assert VARIANTS["D7"][1].params == {
        "query_interval_sec": 30,
        "label_length": 24,
    }
    assert VARIANTS["D5"][2].params == {"interval_sec": 900}
    assert VARIANTS["D2"][2].params == {"timing": "T1"}


def test_planner_partitions_plain_train_and_evasive_report():
    train = plan_attacks(split="train", day_start=0.0, seed=5)
    report = plan_attacks(split="report", day_start=0.0, seed=5)
    assert {run.variant_id for run in train} == {
        variant.variant_id
        for variants in VARIANTS.values()
        for variant in variants
        if not variant.evasive
    }
    assert {run.variant_id for run in report} == {
        variant.variant_id
        for variants in VARIANTS.values()
        for variant in variants
        if variant.evasive
    }
    assert plan_attacks(split="calibration", day_start=0.0, seed=5) == []
    with pytest.raises(ValueError):
        plan_attacks(split="dev", day_start=0.0, seed=5)


def test_planner_is_seeded_deterministic_and_inside_working_hours():
    first = plan_attacks(split="train", day_start=1_000_000.0, seed=9)
    assert first == plan_attacks(split="train", day_start=1_000_000.0, seed=9)
    assert first != plan_attacks(split="train", day_start=1_000_000.0, seed=10)
    for run in first + plan_attacks(split="report", day_start=1_000_000.0, seed=9):
        offset = run.start_ts - 1_000_000.0
        assert 8 * 3600 <= offset < 19 * 3600
        assert 60 <= run.end_ts - run.start_ts <= 900
        assert run.attacker_ip in CLIENTS
        assert ATTACKER_BY_ADDRESS[run.attacker_ip] == run.params["guest"]


def test_planner_pairs_attacks_with_the_right_lab_victim():
    runs = plan_attacks(split="train", day_start=0.0, seed=5) + plan_attacks(
        split="report", day_start=0.0, seed=5
    )
    for run in runs:
        if run.detector in {"D5", "D7"}:
            assert run.victim_ip == "10.88.0.20"
        elif run.detector == "D6":
            assert run.victim_ip == "10.77.0.40"
        else:
            assert run.victim_ip == "10.77.0.10"


def test_beacon_jitter_command_reaches_wan_c2(monkeypatch, tmp_path):
    captured: list[list[str]] = []

    def fake_run(argv: list[str], **kwargs: object) -> subprocess.CompletedProcess:
        captured.append(argv)
        return subprocess.CompletedProcess(argv, 0)

    monkeypatch.setattr(attacks.subprocess, "run", fake_run)
    monkeypatch.setattr(attacks, "ATTACK_ROOT", tmp_path)
    run = next(
        run
        for run in plan_attacks(split="report", day_start=0.0, seed=5)
        if run.variant_id == "beacon_jitter"
    )
    ground_truth = run_attack(run)
    assert captured and captured[0][:2] == ["sh", "-c"]
    script = captured[0][2]
    assert "pct exec" in script
    assert "c2_listener.py" in script
    assert "beacon.py" in script
    assert "10.88.0.20" in script
    assert "--interval 600" in script
    assert "--jitter 300" in script
    assert ground_truth.notes.startswith("evasive=true")
    run_json = json.loads(
        (tmp_path / ground_truth.run_id / "run.json").read_text(encoding="utf-8")
    )
    assert run_json["environment"] == "pve"
    assert run_json["source"] == "lab-v3"
    assert run_json["cv_group"] == "D5"
    assert run_json["expected_detection"] == ["D5"]


def test_dns_slow_queries_resolver_with_short_labels(monkeypatch, tmp_path):
    captured: list[list[str]] = []

    def fake_run(argv: list[str], **kwargs: object) -> subprocess.CompletedProcess:
        captured.append(argv)
        return subprocess.CompletedProcess(argv, 0)

    monkeypatch.setattr(attacks.subprocess, "run", fake_run)
    monkeypatch.setattr(attacks, "ATTACK_ROOT", tmp_path)
    run = next(
        run
        for run in plan_attacks(split="report", day_start=0.0, seed=5)
        if run.variant_id == "dns_slow"
    )
    run_attack(run)
    script = captured[0][2]
    assert "dns_server.py" in script
    assert "--server 10.77.0.30" in script
    assert "--domain exfil.lab" in script
    assert "--label 24" in script
    assert "--rate 0.03333333333333333" in script


def test_lateral_commands_use_the_password_env(monkeypatch, tmp_path):
    captured: list[list[str]] = []

    def fake_run(argv: list[str], **kwargs: object) -> subprocess.CompletedProcess:
        captured.append(argv)
        return subprocess.CompletedProcess(argv, 0)

    monkeypatch.setattr(attacks.subprocess, "run", fake_run)
    monkeypatch.setattr(attacks, "ATTACK_ROOT", tmp_path)
    run = next(
        run
        for run in plan_attacks(split="train", day_start=0.0, seed=5)
        if run.detector == "D6"
    )
    ground_truth = run_attack(run)
    assert ground_truth.expected_detection == ["D6"]
    assert ground_truth.scenario == "lateral_movement"
    assert captured[0][:2] == ["pct", "exec"]
    script = " ".join(captured[0])
    assert "--keep-env 1" in script
    assert "NDR_LAB_SMB_PASSWORD" in script
    assert "10.77.0.40" in script


def test_run_attack_measures_actual_window(monkeypatch, tmp_path):
    times = iter([1000.0, 1005.0])
    monkeypatch.setattr(attacks, "_execute", lambda run, out: 0)
    monkeypatch.setattr(attacks.time, "time", lambda: next(times))
    monkeypatch.setattr(attacks, "ATTACK_ROOT", tmp_path)
    run = plan_attacks(split="train", day_start=0.0, seed=5)[0]
    ground_truth = run_attack(run)
    assert ground_truth.start_ts == datetime.fromtimestamp(1000.0, UTC)
    assert ground_truth.end_ts == datetime.fromtimestamp(1005.0, UTC)
    assert ground_truth.start_ts != run.start_ts


def test_run_attack_refuses_non_lab_targets_before_executing(monkeypatch):
    run = plan_attacks(split="train", day_start=0.0, seed=5)[0]
    executed: list[object] = []
    monkeypatch.setattr(
        attacks, "_execute", lambda run, out: executed.append(run) or 0
    )
    with pytest.raises(ValueError):
        run_attack(replace(run, victim_ip="8.8.8.8"))
    with pytest.raises(ValueError):
        run_attack(replace(run, attacker_ip="192.168.217.129"))
    assert executed == []

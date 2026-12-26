from __future__ import annotations

import importlib.util
import io
import itertools
import json
import sys
from collections import Counter
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from ndr.contracts import GroundTruthRun
from ndr.evaluation import poisson_rate_interval, wilson_interval

ROOT = Path(__file__).resolve().parents[2]


def _load(relative: str, name: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / relative)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


live = _load("lab/pve/live_attacks.py", "live_attacks_under_test")
ev = _load("scripts/eval_live.py", "eval_live_under_test")

T0 = datetime(2026, 12, 20, 10, 0, tzinfo=UTC)


def at(seconds: float) -> datetime:
    return T0 + timedelta(seconds=seconds)


def iso(moment: datetime) -> str:
    return moment.astimezone(UTC).isoformat().replace("+00:00", "Z")


def parse_iso(text: str) -> datetime:
    return datetime.fromisoformat(text)


# ---------------------------------------------------------------------------
# live_attacks.py
# ---------------------------------------------------------------------------


def test_plan_has_24_runs_all_variants_and_safe_targets():
    plans = live.build_plan(seed=7, gap=1200)
    assert len(plans) == 24
    variant_counts = Counter(plan.variant for plan in plans)
    assert set(variant_counts) == set(live.VARIANTS)
    assert set(variant_counts.values()) == {3}
    assert Counter(plan.detector for plan in plans) == {"D2": 12, "D3": 12}

    # Sources rotate over CT 210/211/212 in execution order.
    expected_clients = [
        live.CLIENTS[index % 3] for index in range(24)
    ]
    assert [
        (plan.client_name, plan.client_ct, plan.client_ip) for plan in plans
    ] == expected_clients

    for plan in plans:
        assert plan.client_ip in live.CLIENT_IPS
        assert plan.client_ip in live.LAB_IPS
        assert set(plan.target_ips) <= live.LAB_IPS
        assert plan.client_ip not in plan.target_ips
        assert plan.victim_ip in plan.target_ips
        assert plan.pct_argv[:6] == [
            "pct",
            "exec",
            str(plan.client_ct),
            "--keep-env",
            "0",
            "--",
        ]
        assert plan.run_id.startswith("pve-live-")

    service_runs = [plan for plan in plans if plan.variant == "service_sweep"]
    assert len(service_runs) == 3
    for plan in service_runs:
        assert set(plan.target_ips) == live.LAB_IPS - {plan.client_ip}
        assert "nmap -sS -Pn -n -p 22,80,443,3306,8080,9100 --scan-delay 2s" in (
            plan.guest_command
        )

    by_variant = {}
    for plan in plans:
        by_variant.setdefault(plan.variant, plan)
    assert "nmap -sT -Pn -n --top-ports 200 --scan-delay 1s 10.77.0.10" in (
        by_variant["connect_ports"].guest_command
    )
    assert "nmap -sU -Pn -n --top-ports 50 --max-retries 1 10.77.0.10" in (
        by_variant["udp_ports"].guest_command
    )
    assert "ftp://10.77.0.10/" in by_variant["ftp_slow"].guest_command
    assert "-t 2" in by_variant["ftp_users"].guest_command
    assert "ssh://10.77.0.30" in by_variant["ssh_new_target"].guest_command
    assert "StrictHostKeyChecking=accept-new" in (
        by_variant["ssh_openssh"].guest_command
    )
    python_cmd = by_variant["python_slow"].guest_command
    assert python_cmd.count(" ") > 40  # 40 distinct ports passed as arguments
    ports = [int(token) for token in python_cmd.split()[-40:]]
    assert len(set(ports)) == 40
    assert all(1024 <= port <= 65535 for port in ports)

    again = live.build_plan(seed=7, gap=1200)
    assert [plan.run_id for plan in again] == [plan.run_id for plan in plans]
    other = live.build_plan(seed=8, gap=1200)
    assert [plan.run_id for plan in other] != [plan.run_id for plan in plans]


def test_unseen_variants_have_safe_targets_and_distinct_commands():
    plans = live.build_plan(
        seed=20261228,
        gap=300,
        variants=live.UNSEEN_VARIANTS,
        repeats=live.UNSEEN_REPEATS,
    )
    assert len(plans) == 4
    assert {plan.variant for plan in plans} == set(live.UNSEEN_VARIANTS)
    assert Counter(plan.detector for plan in plans) == {"D2": 2, "D3": 2}
    by_variant = {plan.variant: plan for plan in plans}
    assert "timeout 2 nc -w 1" in by_variant["nc_sweep"].guest_command
    assert "nmap -sF" in by_variant["nmap_fin"].guest_command
    assert "lab-wrong-spray" in by_variant["ssh_user_spray"].guest_command
    assert "USER labraw" in by_variant["ftp_raw_slow"].guest_command
    for plan in plans:
        assert plan.client_ip not in plan.target_ips
        assert set(plan.target_ips) <= live.LAB_IPS
        assert plan.victim_ip in plan.target_ips


def test_cli_unseen_dry_run_selects_requested_variants(capsys):
    rc = live.main(
        [
            "--suite",
            "unseen",
            "--variants",
            "nc_sweep,ssh_user_spray,ftp_raw_slow",
            "--repeats",
            "1",
            "--seed",
            "20261228",
            "--gap",
            "300",
            "--dry-run",
        ]
    )
    assert rc == 0
    out = capsys.readouterr().out
    assert out.count("pct exec ") == 3
    for name in ("nc_sweep", "ssh_user_spray", "ftp_raw_slow"):
        assert name in out
    assert "nmap_fin" not in out


def test_lab_targets_outside_the_five_ips_are_refused():
    with pytest.raises(ValueError):
        live.assert_lab_target("10.77.0.40")
    with pytest.raises(ValueError):
        live.assert_lab_target("10.88.0.20")
    with pytest.raises(ValueError):
        live.validate_lab_targets(["10.88.0.20"])
    with pytest.raises(ValueError):
        live.validate_lab_targets(
            ["10.77.0.11"], source_ip="10.77.0.11"
        )
    with pytest.raises(ValueError):
        live.RunPlan(
            index=0,
            detector="D2",
            variant="connect_ports",
            repeat=1,
            client_name="client1",
            client_ct=210,
            client_ip="10.77.0.11",
            target_ips=("10.88.0.20",),
            victim_ip="10.77.0.10",
            guest_command="true",
            required_tools=("true",),
            timeout=1.0,
            estimated_duration=1.0,
        )


def test_dry_run_prints_plan_and_estimated_total_without_executing():
    plans = live.build_plan(seed=4, gap=1200)
    total = live.estimated_total_seconds(plans, 1200)
    assert 23 * 1200 < total < 12 * 3600
    assert live.estimated_total_seconds(plans, live.DEFAULT_GAP) < 6 * 3600
    buffer = io.StringIO()
    live.print_plan(plans, gap=1200, stream=buffer)
    text = buffer.getvalue()
    assert "estimated total:" in text
    assert "pct exec 210 --keep-env 0 --" in text
    assert text.count("pct exec ") == 24


def test_resume_skips_recorded_runs_with_fake_executor_and_clock(tmp_path):
    plans = live.build_plan(seed=3, gap=1200)
    out = tmp_path / "attacks.jsonl"

    class FakeClock:
        def __init__(self, start: float) -> None:
            self.now = start
            self.sleeps: list[float] = []

        def __call__(self) -> float:
            return self.now

        def sleep(self, seconds: float) -> None:
            self.sleeps.append(seconds)
            self.now += seconds

    clock = FakeClock(2_000_000_000.0)
    calls: list[str] = []

    def executor(plan):
        calls.append(plan.run_id)
        clock.now += 7.5
        return live.ExecutionResult("ok", 0)

    first = live.execute_plans(
        plans[:2],
        out=out,
        gap=1200,
        executor=executor,
        clock=clock,
        sleep=clock.sleep,
        echo=lambda _: None,
    )
    assert len(first) == 2
    assert calls == [plans[0].run_id, plans[1].run_id]
    assert clock.sleeps == [1200.0]
    first_lines = out.read_text(encoding="utf-8").splitlines()
    assert len(first_lines) == 2

    second = live.execute_plans(
        plans,
        out=out,
        gap=1200,
        executor=executor,
        clock=clock,
        sleep=clock.sleep,
        echo=lambda _: None,
    )
    assert len(second) == 22
    assert len(calls) == 24
    assert calls == [plan.run_id for plan in plans]
    lines = out.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 24
    assert lines[:2] == first_lines
    assert len(clock.sleeps) == 23

    records = [json.loads(line) for line in lines]
    assert len(
        {(record["variant"], record["repeat"]) for record in records}
    ) == 24
    for record in records:
        assert record["status"] == "ok"
        assert record["exit_code"] == 0
        run = record["run"]
        assert run["kind"] == "attack"
        assert run["source"] == "pve-live"
        assert run["environment"] == "pve"
        assert run["expected_detection"] == [record["detector"]]
        assert record["variant"] in live.VARIANTS
        assert run["attacker_ip"] in live.CLIENT_IPS
        assert run["victim_ip"] in live.LAB_IPS
    for previous, following in itertools.pairwise(records):
        gap = (
            parse_iso(following["run"]["start_ts"])
            - parse_iso(previous["run"]["end_ts"])
        ).total_seconds()
        assert gap >= 1200.0 - 1e-6
    # Across the restart too, a source never attacks again within the lookback.
    by_source: dict[str, list[dict]] = {}
    for record in records:
        by_source.setdefault(record["run"]["attacker_ip"], []).append(record["run"])
    assert len(by_source) == 3
    for runs in by_source.values():
        for previous, following in itertools.pairwise(runs):
            pause = parse_iso(following["start_ts"]) - parse_iso(previous["end_ts"])
            assert pause.total_seconds() >= live.SOURCE_GAP - 1e-6


def test_failed_and_tool_nonzero_runs_are_recorded(tmp_path):
    plans = live.build_plan(seed=11, gap=0)
    out = tmp_path / "runs.jsonl"

    class CounterClock:
        def __init__(self) -> None:
            self.now = 2_000_000_000.0

        def __call__(self) -> float:
            return self.now

        def sleep(self, seconds: float) -> None:
            self.now += seconds

    clock = CounterClock()

    def executor(plan):
        clock.now += 2.0
        if plan.index == 0:
            return live.ExecutionResult("failed", None, "missing tool")
        return live.ExecutionResult("ok", 255)

    live.execute_plans(
        plans[:2],
        out=out,
        gap=0,
        executor=executor,
        clock=clock,
        sleep=clock.sleep,
        echo=lambda _: None,
    )
    records = [
        json.loads(line)
        for line in out.read_text(encoding="utf-8").splitlines()
    ]
    assert records[0]["status"] == "failed"
    assert records[0]["exit_code"] is None
    assert records[1]["status"] == "ok"
    assert records[1]["exit_code"] == 255


# ---------------------------------------------------------------------------
# eval_live.py
# ---------------------------------------------------------------------------


def _record(
    run_id: str,
    variant: str,
    detector: str,
    attacker: str,
    start: datetime,
    end: datetime,
    *,
    status: str = "ok",
    exit_code: int | None = 0,
    repeat: int = 1,
    victim: str = "10.77.0.10",
):
    run = GroundTruthRun(
        run_id=run_id,
        scenario=live.DETECTOR_SCENARIO[detector],
        kind="attack",
        variant=variant,
        start_ts=start,
        end_ts=end,
        attacker_ip=attacker,
        victim_ip=victim,
        tool="pve-live",
        source="pve-live",
        expected_detection=[detector],
        environment="pve",
    )
    return ev.AttackRecord(
        status=status,
        exit_code=exit_code,
        detector=detector,
        variant=variant,
        repeat=repeat,
        run=run,
    )


def _alert(
    alert_id: str,
    src: str,
    scenario: str,
    first: datetime,
    last: datetime,
    *,
    created: datetime | None = None,
    timestamp: datetime | None = None,
    dotted: bool = False,
):
    moment = timestamp or first
    created_at = created or last
    if dotted:
        return {
            "@timestamp": iso(moment),
            "source.ip": src,
            "ndr.scenario": scenario,
            "alert.id": alert_id,
            "alert.first_seen": iso(first),
            "alert.last_seen": iso(last),
            "event.created": iso(created_at),
        }
    return {
        "@timestamp": iso(moment),
        "source": {"ip": src},
        "destination": {"ip": "10.77.0.10"},
        "ndr.scenario": scenario,
        "alert": {
            "id": alert_id,
            "first_seen": iso(first),
            "last_seen": iso(last),
        },
        "event": {"created": iso(created_at)},
    }


def _rule_doc(
    timestamp: datetime,
    src: str,
    *,
    rule_id: str = "2030000",
    rule_name: str = "ET SCAN",
    dotted: bool = False,
):
    if dotted:
        return {
            "@timestamp": iso(timestamp),
            "source.ip": src,
            "destination.ip": "10.77.0.10",
            "rule.id": rule_id,
            "rule.name": rule_name,
        }
    return {
        "@timestamp": iso(timestamp),
        "source": {"ip": src},
        "destination": {"ip": "10.77.0.10"},
        "rule": {"id": rule_id, "name": rule_name},
    }


def _triage_ok(alert_id: str, timestamp: datetime):
    return {
        "alert_id": alert_id,
        "timestamp": iso(timestamp),
        "@timestamp": iso(timestamp),
        "provider": "mock",
        "model": "mock-model",
        "status": "ok",
        "level": "high",
        "scenario": "port_scan",
        "ai": {
            "summary": "synthetic triage",
            "model": "mock-model",
            "confidence": 0.9,
        },
        "error": None,
        "attempts": 1,
        "rule_refs": [],
    }


def _triage_error(alert_id: str, timestamp: datetime):
    return {
        "alert_id": alert_id,
        "timestamp": iso(timestamp),
        "@timestamp": iso(timestamp),
        "status": "error",
        "error": "provider timeout",
    }


def test_match_requires_source_scenario_and_window():
    start, end = at(0), at(3600)
    run = _record(
        "run-match",
        "connect_ports",
        "D2",
        "10.77.0.11",
        at(100),
        at(400),
    )
    alerts = [
        # matched
        _alert(
            "a-match",
            "10.77.0.11",
            "port_scan",
            at(200),
            at(250),
            created=at(500),
        ),
        # wrong source while a run is active -> other_source
        _alert(
            "a-wrong-src",
            "10.77.0.12",
            "port_scan",
            at(150),
            at(200),
        ),
        # wrong scenario from the attacker inside the run -> attack_unmatched
        _alert(
            "a-wrong-scenario",
            "10.77.0.11",
            "brute_force",
            at(150),
            at(200),
        ),
        # same source, window starts after the run but its alert group may still hold the run
        _alert(
            "a-outside",
            "10.77.0.11",
            "port_scan",
            at(900),
            at(950),
        ),
        # same source/scenario, last window ended before the run -> FP
        _alert(
            "a-early",
            "10.77.0.11",
            "port_scan",
            at(50),
            at(90),
        ),
        # outside the observation window -> ignored entirely
        _alert(
            "a-before-window",
            "10.77.0.11",
            "port_scan",
            at(-200),
            at(-100),
            timestamp=at(-100),
        ),
    ]
    result = ev.evaluate_live(
        [run], alerts, [], [], start=start, end=end
    )
    variant = result["recall_by_variant"]["connect_ports"]
    assert variant["detected"] == 1
    assert variant["total"] == 1
    assert variant["value"] == 1.0
    low, high = wilson_interval(1, 1)
    assert variant["ci_low"] == pytest.approx(low)
    assert variant["ci_high"] == pytest.approx(high)

    assert result["fp"]["port_scan"]["alert_ids"] == ["a-early"]
    assert result["other_source"]["alert_ids"] == ["a-wrong-src"]
    assert result["residue"]["alert_ids"] == ["a-outside"]
    assert result["attack_unmatched"]["count"] == 1
    assert result["attack_unmatched"]["alert_ids"] == ["a-wrong-scenario"]
    assert result["attack_unmatched"]["by_scenario"] == {"brute_force": 1}
    assert result["delay_seconds"]["median"] == pytest.approx(400.0)
    assert result["delay_seconds"]["max"] == pytest.approx(400.0)


def test_short_run_is_detected_by_a_window_closing_after_it():
    # A 65 s sweep: the first alerting window ends 200 s after the run stopped
    # but still contains it.
    run = _record("short", "service_sweep", "D2", "10.77.0.11", at(100), at(165))
    alert = _alert("late", "10.77.0.11", "port_scan", at(365), at(365))
    result = ev.evaluate_live([run], [alert], [], [], start=at(0), end=at(3600))
    assert result["recall_by_variant"]["service_sweep"]["detected"] == 1
    assert result["fp"]["port_scan"]["count"] == 0


def test_one_alert_matches_nearest_run_and_recall_splits_d3():
    start, end = at(0), at(4000)
    runs = [
        _record(
            "run-a", "connect_ports", "D2", "10.77.0.11", at(100), at(300)
        ),
        _record(
            "run-b",
            "connect_ports",
            "D2",
            "10.77.0.11",
            at(500),
            at(700),
            repeat=2,
        ),
        _record(
            "run-ssh",
            "ssh_openssh",
            "D3",
            "10.77.0.12",
            at(1000),
            at(1200),
        ),
        _record(
            "run-ftp",
            "ftp_slow",
            "D3",
            "10.77.0.13",
            at(2000),
            at(2200),
        ),
        _record(
            "run-failed",
            "udp_ports",
            "D2",
            "10.77.0.13",
            at(3000),
            at(3200),
            status="failed",
            exit_code=None,
        ),
    ]
    alerts = [
        # Spans both run-a and run-b; nearest start is run-a.
        _alert(
            "a-wide",
            "10.77.0.11",
            "port_scan",
            at(150),
            at(550),
            created=at(600),
        ),
        # Matches the failed udp_ports run: reported separately, not FP.
        _alert(
            "a-failed",
            "10.77.0.13",
            "port_scan",
            at(3050),
            at(3100),
            created=at(3300),
        ),
        # Matches only the D3 ftp_slow run.
        _alert(
            "a-ftp",
            "10.77.0.13",
            "brute_force",
            at(2050),
            at(2100),
            created=at(2300),
        ),
    ]
    result = ev.evaluate_live(
        runs, alerts, [], [], start=start, end=end
    )
    assert result["runs"] == {"total": 5, "successful": 4, "failed": 1}
    assert [run["run_id"] for run in result["failed_runs"]] == ["run-failed"]
    assert result["failed_run_alerts"]["count"] == 1
    assert result["failed_run_alerts"]["alert_ids"] == ["a-failed"]
    assert result["failed_run_alerts"]["by_variant"] == {"udp_ports": 1}
    assert "udp_ports" not in result["recall_by_variant"]

    connect = result["recall_by_variant"]["connect_ports"]
    assert connect["detected"] == 1
    assert connect["total"] == 2
    assert connect["value"] == pytest.approx(0.5)
    low, high = wilson_interval(1, 2)
    assert connect["ci_low"] == pytest.approx(low)
    assert connect["ci_high"] == pytest.approx(high)

    assert result["recall_by_variant"]["ssh_openssh"]["detected"] == 0
    assert result["recall_by_variant"]["ftp_slow"]["detected"] == 1
    assert result["recall_by_detector"]["D2"]["detected"] == 1
    assert result["recall_by_detector"]["D2"]["total"] == 2
    assert result["recall_by_detector"]["D3"]["detected"] == 1
    assert result["recall_by_detector"]["D3"]["total"] == 2
    assert result["recall_by_detector"]["D3_with_ssh_openssh"]["value"] == (
        pytest.approx(0.5)
    )
    assert result["recall_by_detector"]["D3_without_ssh_openssh"][
        "detected"
    ] == 1
    assert result["recall_by_detector"]["D3_without_ssh_openssh"][
        "total"
    ] == 1
    assert result["recall_by_detector"]["D3_without_ssh_openssh"][
        "value"
    ] == pytest.approx(1.0)
    # a-failed is matched to the failed run, so it is not FP.
    assert result["fp"]["port_scan"]["count"] == 0
    assert result["delay_seconds"]["median"] == pytest.approx(400.0)
    assert result["delay_seconds"]["max"] == pytest.approx(500.0)
    assert result["delay_seconds"]["count"] == 2


def test_suricata_nested_and_dotted_fields_and_ml_vs_rule_sets():
    start, end = at(0), at(4000)
    runs = [
        _record(
            "run-both", "connect_ports", "D2", "10.77.0.11", at(100), at(300)
        ),
        _record(
            "run-ml", "python_slow", "D2", "10.77.0.12", at(1000), at(1200)
        ),
        _record(
            "run-rule",
            "service_sweep",
            "D2",
            "10.77.0.13",
            at(2000),
            at(2200),
        ),
        _record(
            "run-neither", "udp_ports", "D2", "10.77.0.11", at(3000), at(3200)
        ),
    ]
    alerts = [
        _alert(
            "a-both",
            "10.77.0.11",
            "port_scan",
            at(150),
            at(200),
            created=at(400),
        ),
        _alert(
            "a-ml",
            "10.77.0.12",
            "port_scan",
            at(1050),
            at(1100),
            created=at(1300),
            dotted=True,
        ),
    ]
    rules = [
        _rule_doc(at(250), "10.77.0.11"),  # nested -> run-both
        _rule_doc(at(1200 + 61), "10.77.0.12"),  # too late -> run-ml
        _rule_doc(at(2000 + 260), "10.77.0.13", dotted=True),  # boundary ok
    ]
    result = ev.evaluate_live(
        runs, alerts, rules, [], start=start, end=end
    )
    suricata = result["suricata"]
    assert suricata["ml_only"] == ["run-ml"]
    assert suricata["rule_only"] == ["run-rule"]
    assert suricata["both"] == ["run-both"]
    assert suricata["neither"] == ["run-neither"]
    assert suricata["counts"] == {
        "ml_only": 1,
        "rule_only": 1,
        "both": 1,
        "neither": 1,
    }


def test_fp_counts_only_time_no_attack_can_still_influence():
    # Clean: 0..1800 before the run and the last 1000 s after end + 20 min.
    start, end = at(0), at(2400 + 1200 + 1000)
    run = _record(
        "run-fp", "connect_ports", "D2", "10.77.0.11", at(1800), at(2400)
    )
    alerts = [
        _alert("fp-before", "10.77.0.12", "port_scan", at(100), at(150)),
        _alert("hit", "10.77.0.11", "port_scan", at(2500), at(2550)),
        _alert("mixed", "10.77.0.11", "brute_force", at(2450), at(2500)),
        _alert("residue", "10.77.0.11", "port_scan", at(3000), at(3050)),
        _alert("other", "10.77.0.13", "port_scan", at(3000), at(3050)),
        _alert("fp-after", "10.77.0.11", "port_scan", at(4000), at(4000)),
    ]
    result = ev.evaluate_live([run], alerts, [], [], start=start, end=end)
    port = result["fp"]["port_scan"]
    assert port["alert_ids"] == ["fp-before", "fp-after"]
    assert port["exposure_seconds"] == pytest.approx(2800.0)
    assert port["per_day"] == pytest.approx(2 * 86400.0 / 2800.0)
    low, high = poisson_rate_interval(2, 2800.0 / 86400.0)
    assert (port["ci_low"], port["ci_high"]) == pytest.approx((low, high))
    assert result["fp"]["brute_force"]["exposure_seconds"] == port["exposure_seconds"]
    assert result["attack_unmatched"]["alert_ids"] == ["mixed"]
    assert result["residue"]["alert_ids"] == ["residue"]
    assert result["other_source"]["alert_ids"] == ["other"]


def test_triage_success_error_missing_and_delay():
    start, end = at(0), at(3600)
    alerts = [
        _alert(
            "a1",
            "10.77.0.11",
            "port_scan",
            at(100),
            at(120),
            created=at(150),
        ),
        _alert(
            "a2",
            "10.77.0.12",
            "port_scan",
            at(200),
            at(220),
            created=at(300),
        ),
        _alert(
            "a3",
            "10.77.0.11",
            "port_scan",
            at(400),
            at(420),
            created=at(600),
        ),
        _alert(
            "a4",
            "10.77.0.12",
            "port_scan",
            at(500),
            at(520),
            created=at(550),
        ),
        # Invalid success schema (missing ai) -> invalid bucket.
        _alert(
            "a5",
            "10.77.0.13",
            "port_scan",
            at(700),
            at(720),
            created=at(750),
        ),
    ]
    triage = [
        _triage_ok("a1", at(200)),  # 50 s after ingested
        _triage_ok("a2", at(500)),  # 200 s
        _triage_error("a3", at(700)),  # 100 s
        {
            "alert_id": "a5",
            "timestamp": iso(at(800)),
            "status": "ok",
            # ai/provider/model/level/scenario missing -> invalid
        },
    ]
    result = ev.evaluate_live(
        [], alerts, [], triage, start=start, end=end
    )
    summary = result["triage"]
    assert summary["alerts"] == 5
    assert summary["success"] == 2
    assert summary["error"] == 1
    assert summary["none"] == 1
    assert summary["invalid"] == 1
    assert summary["success_fraction"] == pytest.approx(2 / 5)
    assert summary["error_fraction"] == pytest.approx(1 / 5)
    assert summary["none_fraction"] == pytest.approx(1 / 5)
    assert summary["invalid_fraction"] == pytest.approx(1 / 5)
    assert summary["delay_seconds"]["count"] == 3
    assert summary["delay_seconds"]["median"] == pytest.approx(100.0)


def test_offline_cli_writes_json_and_prints_table(tmp_path, capsys):
    attacks_path = tmp_path / "attacks.jsonl"
    alerts_path = tmp_path / "alerts.jsonl"
    rules_path = tmp_path / "rules.jsonl"
    triage_path = tmp_path / "triage.jsonl"
    out_path = tmp_path / "report.json"

    run = _record(
        "cli-run", "connect_ports", "D2", "10.77.0.11", at(100), at(300)
    )
    attacks_path.write_text(
        json.dumps(
            {
                "status": "ok",
                "exit_code": 0,
                "detector": "D2",
                "variant": "connect_ports",
                "repeat": 1,
                "run": run.run.model_dump(mode="json"),
            }
        )
        + "\n",
        encoding="utf-8",
    )
    alerts = [
        _alert(
            "cli-alert",
            "10.77.0.11",
            "port_scan",
            at(150),
            at(200),
            created=at(400),
        )
    ]
    alerts_path.write_text(
        "".join(json.dumps(doc) + "\n" for doc in alerts), encoding="utf-8"
    )
    rules_path.write_text(
        json.dumps(_rule_doc(at(250), "10.77.0.11")) + "\n",
        encoding="utf-8",
    )
    triage_path.write_text(
        json.dumps(_triage_ok("cli-alert", at(500))) + "\n",
        encoding="utf-8",
    )

    code = ev.main(
        [
            "--attacks",
            str(attacks_path),
            "--alerts-file",
            str(alerts_path),
            "--rules-file",
            str(rules_path),
            "--triage-file",
            str(triage_path),
            "--start",
            iso(at(0)),
            "--end",
            iso(at(3600)),
            "--out",
            str(out_path),
        ]
    )
    assert code == 0
    output = capsys.readouterr().out
    assert "Variant" in output
    assert "connect_ports" in output
    assert "Triage alerts=1 success=1" in output
    report = json.loads(out_path.read_text(encoding="utf-8"))
    assert report["recall_by_variant"]["connect_ports"]["detected"] == 1
    assert report["suricata"]["both"] == ["cli-run"]
    assert report["triage"]["success"] == 1
    assert report["delay_seconds"]["median"] == pytest.approx(300.0)

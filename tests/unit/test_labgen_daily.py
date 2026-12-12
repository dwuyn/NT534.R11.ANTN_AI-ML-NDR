from __future__ import annotations

from datetime import UTC, datetime

from ndr.contracts import GroundTruthRun
from ndr.labgen.daily import build_day_manifest
from ndr.labgen.day import day_start_for

DAY = "2026-12-12"
HOSTS = {
    "victim": "10.77.0.10",
    "client1": "10.77.0.11",
    "service": "10.77.0.30",
}


def _attack(
    *,
    attacker: str = "10.77.0.11",
    victim: str = "10.77.0.10",
    start_offset: float = 10 * 3600 + 20 * 60,
    duration: float = 300.0,
) -> GroundTruthRun:
    start = day_start_for(DAY) + start_offset
    return GroundTruthRun(
        run_id="lab-d2-nmap_fast-1797000000",
        scenario="port_scan",
        kind="attack",
        variant="nmap_fast",
        start_ts=datetime.fromtimestamp(start, UTC),
        end_ts=datetime.fromtimestamp(start + duration, UTC),
        attacker_ip=attacker,
        victim_ip=victim,
        tool="labgen",
        source="lab-v3",
        expected_detection=["D2"],
        environment="pve",
        cv_group="D2",
    )


def _benign(runs: list[GroundTruthRun]) -> list[GroundTruthRun]:
    return [run for run in runs if run.kind == "benign"]


def test_hour_splitting_per_host():
    runs = build_day_manifest(DAY, [], HOSTS)
    assert len(runs) == 24 * len(HOSTS)
    assert all(run.kind == "benign" for run in runs)
    assert {run.victim_ip for run in runs} == set(HOSTS.values())
    victim = [run for run in runs if run.victim_ip == HOSTS["victim"]]
    assert [run.run_id for run in victim[:2]] == [
        f"benign-{DAY}-victim-00",
        f"benign-{DAY}-victim-01",
    ]
    day_start = day_start_for(DAY)
    assert victim[0].start_ts.timestamp() == day_start
    assert victim[0].end_ts.timestamp() == day_start + 3600
    assert victim[23].end_ts.timestamp() == day_start + 24 * 3600
    assert victim[0].scenario == "benign"
    assert victim[0].variant == "daily"
    assert victim[0].attacker_ip is None
    assert victim[0].expected_detection == []


def test_attack_overlap_drops_hour_only_for_its_hosts():
    attack = _attack()
    runs = build_day_manifest(DAY, [attack], HOSTS)
    benign = _benign(runs)
    victim_hours = {
        run.run_id.rsplit("-", 1)[-1]
        for run in benign
        if run.victim_ip == HOSTS["victim"]
    }
    client_hours = {
        run.run_id.rsplit("-", 1)[-1]
        for run in benign
        if run.victim_ip == HOSTS["client1"]
    }
    service_hours = {
        run.run_id.rsplit("-", 1)[-1]
        for run in benign
        if run.victim_ip == HOSTS["service"]
    }
    # 10:20-10:25 +/- 5 min overlaps only the 10:00-11:00 hour.
    assert "10" not in victim_hours
    assert "10" not in client_hours
    assert "09" in victim_hours and "11" in victim_hours
    # Unrelated host keeps every hour.
    assert service_hours == {f"{hour:02d}" for hour in range(24)}


def test_attack_overlap_ignores_non_lan_peer():
    attack = _attack(victim="10.88.0.20")  # D5 C2 peer, not a LAN host
    runs = build_day_manifest(DAY, [attack], HOSTS)
    victim_hours = {
        run.run_id.rsplit("-", 1)[-1]
        for run in _benign(runs)
        if run.victim_ip == HOSTS["victim"]
    }
    client_hours = {
        run.run_id.rsplit("-", 1)[-1]
        for run in _benign(runs)
        if run.victim_ip == HOSTS["client1"]
    }
    assert len(victim_hours) == 24
    assert "10" not in client_hours


def test_attack_runs_are_appended_unchanged():
    attack = _attack()
    runs = build_day_manifest(DAY, [attack], HOSTS)
    assert runs[-1] is attack
    assert runs[-1].model_dump() == attack.model_dump()


def test_partial_day_can_restrict_hours():
    runs = build_day_manifest(DAY, [], HOSTS, hours=[6, 7])
    assert len(runs) == 2 * len(HOSTS)
    assert {run.run_id.rsplit("-", 1)[-1] for run in runs} == {"06", "07"}

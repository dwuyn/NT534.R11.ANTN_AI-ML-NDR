from __future__ import annotations

import json
from datetime import UTC, datetime

from ndr.contracts import GroundTruthRun
from ndr.labgen.daily import build_day_manifest, slice_benign_runs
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


def test_slice_benign_runs_puts_each_flow_in_one_host_run(tmp_path):
    client = "10.77.0.11"
    victim = "10.77.0.10"
    client_run = GroundTruthRun(
        run_id="benign-2026-12-12-client1-07",
        scenario="benign",
        kind="benign",
        variant="daily",
        start_ts=datetime.fromtimestamp(day_start_for(DAY) + 7 * 3600, UTC),
        end_ts=datetime.fromtimestamp(day_start_for(DAY) + 8 * 3600, UTC),
        victim_ip=client,
        tool="labgen",
        source="lab-v3",
        environment="pve",
    )
    victim_run = client_run.model_copy(
        update={"run_id": "benign-2026-12-12-victim-07", "victim_ip": victim}
    )
    client_dir = tmp_path / client_run.run_id
    victim_dir = tmp_path / victim_run.run_id
    for directory in (client_dir, victim_dir):
        directory.mkdir()
        (directory / "dns.jsonl").write_text("")
    records = [
        {"id.orig_h": client, "id.resp_h": victim, "note": "client->victim"},
        {"id.orig_h": victim, "id.resp_h": "10.77.0.30", "note": "victim->service"},
        {"id.orig_h": client, "id.resp_h": "10.77.0.40", "note": "attack"},
        {"no_id_orig": True, "note": "eve/notice record"},
    ]
    for directory in (client_dir, victim_dir):
        (directory / "conn.jsonl").write_text(
            "\n".join(json.dumps(record) for record in records) + "\n"
        )

    counts = slice_benign_runs([client_dir, victim_dir], [client_run, victim_run])

    client_records = [
        json.loads(line)
        for line in (client_dir / "conn.jsonl").read_text().splitlines()
    ]
    victim_records = [
        json.loads(line)
        for line in (victim_dir / "conn.jsonl").read_text().splitlines()
    ]
    assert counts == {client_run.run_id: 2, victim_run.run_id: 1}
    assert [record["note"] for record in client_records] == [
        "client->victim",
        "attack",
    ]
    assert [record["note"] for record in victim_records] == ["victim->service"]
    client_ids = {id(record) for record in client_records}
    assert client_ids.isdisjoint({id(record) for record in victim_records})
    assert not any(
        record.get("no_id_orig") for record in client_records + victim_records
    )

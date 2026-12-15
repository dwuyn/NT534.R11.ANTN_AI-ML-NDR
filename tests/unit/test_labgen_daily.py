from __future__ import annotations

import json
import os
from datetime import UTC, date, datetime
from pathlib import Path

from ndr.contracts import GroundTruthRun
from ndr.labgen.daily import (
    build_day_manifest,
    failed_runs_from_attack_root,
    filter_runs_with_conn,
    pending_days,
    retention_candidates,
    slice_benign_runs,
)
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


def test_failed_run_quarantines_host_hours_without_emitting_attack():
    failed = _attack().model_copy(
        update={
            "run_id": "lab-d7-iodine-1797000000",
            "notes": "evasive=false; exit_code=1; failed_exit=1",
        }
    )
    runs = build_day_manifest(DAY, [], HOSTS, failed=[failed])
    assert all(run.kind == "benign" for run in runs)
    assert all(run.run_id != failed.run_id for run in runs)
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
    assert "10" not in victim_hours
    assert "10" not in client_hours
    assert service_hours == {f"{hour:02d}" for hour in range(24)}


def test_labelled_run_wins_over_stale_failed_note():
    attack = _attack()
    stale = attack.model_copy(
        update={"notes": "evasive=false; exit_code=0; failed_exit=1"}
    )
    runs = build_day_manifest(DAY, [attack], HOSTS, failed=[stale])
    attacks = [run for run in runs if run.kind == "attack"]
    assert attacks == [attack]
    assert "10" not in {
        run.run_id.rsplit("-", 1)[-1]
        for run in _benign(runs)
        if run.victim_ip == HOSTS["victim"]
    }


def test_failed_runs_from_attack_root_selects_unlabelled_day_failures(tmp_path):
    failed = _attack().model_copy(
        update={
            "run_id": "lab-d7-iodine-1797000000",
            "notes": "evasive=false; exit_code=1; failed_exit=1",
        }
    )
    labelled = failed.model_copy(update={"run_id": "lab-d7-iodine-1797000001"})
    other_day = failed.model_copy(
        update={
            "run_id": "lab-d7-iodine-1797000002",
            "start_ts": datetime.fromtimestamp(
                day_start_for(DAY) - 3600, UTC
            ),
            "end_ts": datetime.fromtimestamp(
                day_start_for(DAY) - 3300, UTC
            ),
        }
    )
    healthy = _attack().model_copy(
        update={
            "run_id": "lab-d2-nmap_fast-1797000003",
            "notes": "evasive=false; exit_code=0",
        }
    )
    for run in (failed, labelled, other_day, healthy):
        directory = tmp_path / run.run_id
        directory.mkdir()
        (directory / "run.json").write_text(
            run.model_dump_json(), encoding="utf-8"
        )
    loaded = failed_runs_from_attack_root(
        tmp_path,
        day_start=day_start_for(DAY),
        labelled_ids={labelled.run_id},
    )
    assert [run.run_id for run in loaded] == [failed.run_id]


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


def test_slice_benign_runs_keeps_suricata_records_once(tmp_path):
    from ndr.labgen.daily import _keep_record

    client = "10.77.0.11"
    victim = "10.77.0.10"
    hosts = {client, victim}
    records = [
        # LAN alert: belongs to its source (client), not to the victim too.
        {"event_type": "alert", "src_ip": client, "dest_ip": victim},
        # Internet-sourced alert: belongs to the destination victim.
        {"event_type": "alert", "src_ip": "203.0.113.5", "dest_ip": victim},
        # Non-alert eve from the client stays with the client.
        {"event_type": "dns", "src_ip": client, "dest_ip": "10.77.0.30"},
        # Non-alert inbound eve with an external source is dropped.
        {"event_type": "dns", "src_ip": "203.0.113.5", "dest_ip": victim},
    ]
    client_kept = [
        record for record in records if _keep_record(record, client, hosts)
    ]
    victim_kept = [
        record for record in records if _keep_record(record, victim, hosts)
    ]
    assert client_kept == [records[0], records[2]]
    assert victim_kept == [records[1]]
    # The LAN alert appears in exactly one benign run.
    assert sum(
        record is records[0] for record in client_kept + victim_kept
    ) == 1


def test_filter_runs_with_conn_reports_empty_attack_runs():
    day_start = day_start_for(DAY)
    attack = _attack(start_offset=3600.0)
    benign = GroundTruthRun(
        run_id="benign-2026-12-12-victim-01",
        scenario="benign",
        kind="benign",
        variant="daily",
        start_ts=datetime.fromtimestamp(day_start + 7200.0, UTC),
        end_ts=datetime.fromtimestamp(day_start + 10800.0, UTC),
        victim_ip="10.77.0.10",
        tool="labgen",
        source="lab-v3",
        environment="pve",
    )
    kept, missing = filter_runs_with_conn(
        [attack, benign], [day_start + 3610.0]
    )
    assert [run.run_id for run in kept] == [attack.run_id]
    assert missing == []

    kept, missing = filter_runs_with_conn([attack, benign], [])
    assert kept == []
    assert missing == [attack.run_id]


def test_retention_candidates_need_earlier_day_complete_and_qc(tmp_path):
    pcap = tmp_path / "pcap"
    raw = tmp_path / "raw"
    qc = tmp_path / "qc-history"
    for name in ("20261210T100000", "20261210T110000"):
        (pcap / "internal").mkdir(parents=True, exist_ok=True)
        (pcap / "external").mkdir(parents=True, exist_ok=True)
        (pcap / "internal" / f"{name}.pcap").write_bytes(b"x")
        (pcap / "external" / f"{name}.pcap").write_bytes(b"x")
        for hour in ("10", "11"):
            marker = raw / "2026-12-10" / hour / ".complete"
            marker.parent.mkdir(parents=True, exist_ok=True)
            marker.write_text("ok\n")
    (qc / "2026-12-10.jsonl").parent.mkdir(parents=True, exist_ok=True)
    (qc / "2026-12-10.jsonl").write_text("{}\n")

    selected = retention_candidates(pcap, raw, qc, "2026-12-12")
    assert len(selected) == 4
    assert all("20261210" in path.name for path in selected)
    # The day being processed is never selected.
    (pcap / "internal" / "20261212T010000.pcap").write_bytes(b"x")
    (raw / "2026-12-12" / "01").mkdir(parents=True)
    (raw / "2026-12-12" / "01" / ".complete").write_text("ok\n")
    (qc / "2026-12-12.jsonl").write_text("{}\n")
    assert all(
        "20261212" not in path.name
        for path in retention_candidates(pcap, raw, qc, "2026-12-12")
    )
    # A missing hour marker blocks the whole day.
    (raw / "2026-12-10" / "11" / ".complete").unlink()
    assert retention_candidates(pcap, raw, qc, "2026-12-12") == []
    # A missing QC history also blocks it.
    (raw / "2026-12-10" / "11" / ".complete").write_text("ok\n")
    (qc / "2026-12-10.jsonl").unlink()
    assert retention_candidates(pcap, raw, qc, "2026-12-12") == []


def _capture(
    pcap: Path,
    day: date,
    *,
    hour: int = 10,
    stream: str = "internal",
    age_seconds: float = 3600.0,
) -> None:
    path = pcap / stream / f"{day:%Y%m%d}T{hour:02d}0000.pcap"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(b"x")
    stamp = datetime.now(UTC).timestamp() - age_seconds
    os.utime(path, (stamp, stamp))


def test_pending_days_missing_and_incomplete_runs(tmp_path):
    today = date(2026, 12, 12)
    pcap = tmp_path / "pcap"
    runs = tmp_path / "runs"

    _capture(pcap, date(2026, 12, 10))
    _capture(pcap, date(2026, 12, 11), stream="external")
    # A runs directory without qc.json is still pending.
    (runs / "2026-12-11").mkdir(parents=True)
    # A complete day is ignored even though its captures are still on disk.
    _capture(pcap, date(2026, 12, 9))
    (runs / "2026-12-09").mkdir(parents=True)
    (runs / "2026-12-09" / "qc.json").write_text("{}", encoding="utf-8")

    assert pending_days(pcap, runs, today) == [
        date(2026, 12, 10),
        date(2026, 12, 11),
    ]


def test_pending_days_window_open_captures_and_order(tmp_path):
    today = date(2026, 12, 12)
    pcap = tmp_path / "pcap"
    runs = tmp_path / "runs"

    # Outside the window: older than today-window and today itself.
    _capture(pcap, date(2026, 12, 4))
    _capture(pcap, date(2026, 12, 12))
    # The oldest day inside the window is included.
    _capture(pcap, date(2026, 12, 5))
    # Every capture still open: skipped until one file closes.
    _capture(pcap, date(2026, 12, 8), hour=1, age_seconds=60)
    _capture(pcap, date(2026, 12, 8), hour=2, stream="external", age_seconds=0)
    # Mixed day: one open file is tolerated when another is closed.
    _capture(pcap, date(2026, 12, 9), hour=1, age_seconds=0)
    _capture(pcap, date(2026, 12, 9), hour=2)
    # Inserted newest first to prove the result is sorted ascending.
    _capture(pcap, date(2026, 12, 11))
    _capture(pcap, date(2026, 12, 10))

    assert pending_days(pcap, runs, today) == [
        date(2026, 12, 5),
        date(2026, 12, 9),
        date(2026, 12, 10),
        date(2026, 12, 11),
    ]

    # Once a closed capture exists the all-open day becomes pending.
    _capture(pcap, date(2026, 12, 8), hour=3)
    assert pending_days(pcap, runs, today) == [
        date(2026, 12, 5),
        date(2026, 12, 8),
        date(2026, 12, 9),
        date(2026, 12, 10),
        date(2026, 12, 11),
    ]
